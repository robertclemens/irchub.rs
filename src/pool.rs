//! The hub side of the IRC server pool (2.5.4): hub_pool.c, rule for rule.
//!
//! Plan: irchub docs/plans/2026-10-29_server_pool_plan.md.  The N|/S| records
//! live in `global_entries` (storage.rs: `put_record`, validated by
//! pool_rec); this module holds what acts on them: the bots' NETWORK=
//! reports (CMD_SERVER_REPORT), learning the network's name and flagging an
//! entry wrongnet, the bots' IRC link state (CMD_BOT_IRC_LINK), the load
//! view the console shows, the bots' server orders (R|) and `server
//! rebalance force`.

use crate::consts::*;
use crate::cstr::trunc_string;
use crate::pool_rec::{
    self, POOL_DEFAULT_NET, POOL_NET_ID_MAX, POOL_NET_NAME_MAX, POOL_UUID_LEN, PoolNet, PoolSrv,
    PoolState,
};
use crate::state::{ClientType, HubState, Lane, QueuedMsg, lww_next_ts};
use crate::{mesh, queue, storage};

/// Volatile strike list per entry (§4.1): the distinct bots that reported it
/// wrong in the last POOL_STRIKE_WINDOW seconds.
const POOL_STRIKE_BOTS: usize = 4;
const POOL_STRIKE_WINDOW: i64 = 3600;
const POOL_STRIKES_NEEDED: usize = 2;

/// C `pool_strikes_t`; `HubState::pool_strikes` holds MAX_POOL_SERVERS.
#[derive(Clone, Debug, Default)]
pub struct PoolStrikes {
    uuid: String,
    bot: [String; POOL_STRIKE_BOTS],
    at: [i64; POOL_STRIKE_BOTS],
}

fn announce(state: &mut HubState, key: &str, value: &str, ts: i64) {
    let line = format!("{key}|{value}|{ts}\n");
    if line.len() < pool_rec::POOL_N_LINE_MAX + pool_rec::POOL_S_LINE_MAX {
        mesh::broadcast_sync_to_peers(state, &line, -1);
    }
    state.config_dirty = true;
    state.bot_config_pending = true;
}

/// hub_pool_net_get(): the stored N| of `net_id` and its stamp, or the
/// default (name not learned) with stamp 0.
pub fn net_get(state: &HubState, net_id: &str) -> (PoolNet, i64) {
    if let Some(i) = storage::global_find(state, "N", net_id)
        && let Some(n) = pool_rec::net_parse(&state.global_entries[i].value)
    {
        return (n, state.global_entries[i].timestamp);
    }
    let n = PoolNet {
        net_id: trunc_string(net_id, POOL_NET_ID_MAX + 1),
        label: trunc_string(net_id, pool_rec::POOL_NET_LABEL_MAX + 1),
        pace_gap: default_pace(),
        ..Default::default()
    };
    (n, 0)
}

/// hub_pool_net_put(): store + announce (peers, owed bot pushes) one N|,
/// stamped past the stored one.
pub fn net_put(state: &mut HubState, n: &PoolNet) -> bool {
    let (_, cur_ts) = net_get(state, &n.net_id);
    let Some(v) = pool_rec::net_format(n) else {
        return false;
    };
    let ts = lww_next_ts(cur_ts);
    if !storage::put_record(state, "N", &v, ts) {
        return false;
    }
    announce(state, "N", &v, ts);
    true
}

/// hub_pool_srv_put(): store + announce one S|, stamped past the stored one.
pub fn srv_put(state: &mut HubState, s: &PoolSrv) -> bool {
    let Some(v) = pool_rec::srv_format(s) else {
        return false;
    };
    let ts = lww_next_ts(storage::global_ts(state, "S", &v));
    if !storage::put_record(state, "S", &v, ts) {
        return false;
    }
    announce(state, "S", &v, ts);
    true
}

/// hub_pool_srv_get(): the S| stored under `uuid` (live or a tombstone).
pub fn srv_get(state: &HubState, uuid: &str) -> Option<PoolSrv> {
    let i = storage::global_find(state, "S", uuid)?;
    pool_rec::srv_parse(&state.global_entries[i].value)
}

/// The newest strike of a record (HP-4: slot 0 may be cleared or expired
/// while the others are fresh, so `at[0]` says nothing about its age).
fn strikes_newest(p: &PoolStrikes) -> i64 {
    let mut t = 0;
    for i in 0..POOL_STRIKE_BOTS {
        if !p.bot[i].is_empty() && p.at[i] > t {
            t = p.at[i];
        }
    }
    t
}

fn strikes_for<'a>(st: &'a mut [PoolStrikes], uuid: &str) -> &'a mut PoolStrikes {
    let mut free_slot = None;
    let mut oldest = 0;
    let mut oldest_at = strikes_newest(&st[0]);
    for (i, p) in st.iter().enumerate() {
        if p.uuid == uuid {
            return &mut st[i];
        }
        if p.uuid.is_empty() && free_slot.is_none() {
            free_slot = Some(i);
        }
        let pa = strikes_newest(p);
        if pa < oldest_at {
            oldest = i;
            oldest_at = pa;
        }
    }
    let p = &mut st[free_slot.unwrap_or(oldest)];
    *p = PoolStrikes {
        uuid: trunc_string(uuid, POOL_UUID_LEN + 1),
        ..Default::default()
    };
    p
}

/// Record bot `who` against entry `uuid`: the number of distinct bots now,
/// and whether `who` is new on it.
fn strike(state: &mut HubState, uuid: &str, who: &str, now: i64) -> (usize, bool) {
    let p = strikes_for(&mut state.pool_strikes, uuid);
    let mut slot = None;
    for i in 0..POOL_STRIKE_BOTS {
        if !p.bot[i].is_empty() && now - p.at[i] > POOL_STRIKE_WINDOW {
            p.bot[i].clear();
        }
        if !p.bot[i].is_empty() && p.bot[i] == who {
            slot = Some(i);
        }
    }
    let added = slot.is_none();
    if slot.is_none() {
        slot = (0..POOL_STRIKE_BOTS).find(|&i| p.bot[i].is_empty());
    }
    let slot = slot.unwrap_or(0);
    p.bot[slot] = trunc_string(who, 64);
    p.at[slot] = now;
    let n = p.bot.iter().filter(|b| !b.is_empty()).count();
    order_touch(state);
    (n, added)
}

/// hub_pool_strikes_clear().
/// C `linked_noted`: true when this entry was already noted linked under this
/// name; else notes it.  Volatile (`HubState::pool_linked`), so the warning is
/// logged once per name, once more after a restart; not the record's seen
/// field, which holds a wrongnet entry's name only.
fn linked_noted(state: &mut HubState, uuid: &str, network: &str) -> bool {
    let v = &mut state.pool_linked;
    if let Some(e) = v.iter_mut().find(|e| e.0 == uuid) {
        if e.1 == network {
            return true;
        }
        e.1 = network.to_string();
        return false;
    }
    if v.len() >= MAX_POOL_SERVERS {
        v[0] = (uuid.to_string(), network.to_string()); // full: more than the pool holds
    } else {
        v.push((uuid.to_string(), network.to_string()));
    }
    false
}

/// Bot `who` reported entry `uuid` wrong within POOL_STRIKE_WINDOW.
fn strike_live(state: &HubState, uuid: &str, who: &str, now: i64) -> bool {
    state
        .pool_strikes
        .iter()
        .find(|p| p.uuid == uuid)
        .is_some_and(|p| {
            (0..POOL_STRIKE_BOTS).any(|k| {
                !p.bot[k].is_empty() && p.bot[k] == who && now - p.at[k] <= POOL_STRIKE_WINDOW
            })
        })
}

pub fn strikes_clear(state: &mut HubState, uuid: &str) {
    let mut any = false;
    for p in state.pool_strikes.iter_mut().filter(|p| p.uuid == uuid) {
        *p = PoolStrikes::default();
        any = true;
    }
    if any {
        order_touch(state);
    }
}

fn active_bots(state: &HubState) -> usize {
    state.bots.iter().filter(|b| b.is_active).count()
}

/// Printable ASCII, no '|', at most cap-1 bytes: a server name for the log.
fn printable_field(s: &str, cap: usize) -> bool {
    s.len() < cap && s.bytes().all(|c| (0x20..0x7f).contains(&c))
}

/// A strike that is new here goes to every peer that keeps a pool except
/// the one it came from, which pass it on the same way: the two-bot
/// threshold is mesh-wide although each bot reports only to its own hub.  A
/// bot already struck against the entry is not forwarded again, which ends
/// the flood.
fn strike_forward(
    state: &mut HubState,
    from_fd: i32,
    bot: &str,
    uuid: &str,
    kind: &str,
    network: &str,
    server: &str,
) {
    let fw = format!(
        "{bot}|{uuid}|{kind}|{network}|{}",
        crate::cstr::trunc(server, 256)
    );
    if fw.len() >= 64 + POOL_UUID_LEN + POOL_NET_NAME_MAX + 300 {
        return;
    }
    for ci in state.peer_clients() {
        // review I3: only a peer whose version is known and current
        if state.clients[ci].fd == from_fd || crate::mesh::peer_version_level(state, ci) != 2 {
            continue;
        }
        if let Some(m) = QueuedMsg::new(CMD_SERVER_REPORT, Lane::Delta, fw.as_bytes())
            && !queue::enqueue(&mut state.clients[ci], m)
        {
            crate::hlog_warning!(
                "[POOL] Could not queue a report to {}\n",
                state.clients[ci].ip
            );
        }
    }
}

/// One report, from a local bot (from_fd = its fd) or a peer's forward.
#[allow(clippy::too_many_arguments)]
fn report_apply(
    state: &mut HubState,
    from_fd: i32,
    local: bool,
    bot: &str,
    who: &str,
    uuid: &str,
    kind: &str,
    network: &str,
    server: &str,
) {
    let Some(mut s) = srv_get(state, uuid).filter(|s| !s.deleted) else {
        return;
    };
    let (mut net, _) = net_get(state, &s.net_id);

    if kind == "ok" {
        if !local || network.is_empty() {
            return;
        }
        if net.name.is_empty() {
            // The first bot to register names the network; then it is
            // locked (plan D6).  A +s admin can change it or add aliases.
            net.name = trunc_string(network, POOL_NET_NAME_MAX + 1);
            net.deleted = false;
            if net_put(state, &net) {
                crate::hlog_info!(
                    "[POOL] Network {} learned as {network} (from {who} on {})\n",
                    net.net_id,
                    if server.is_empty() { &s.host } else { server }
                );
            }
        }
        if pool_rec::net_matches(&net, network) {
            strikes_clear(state, uuid);
        }
        return;
    }
    if kind == "linked" {
        // NETWORK= is not ours, but a trusted bot on a verified server proved
        // the link (ircbot pool::netproof_*): usable, and the admin is told
        // how to make it plain.  Noted once per name, never a strike.
        if !local || network.is_empty() || pool_rec::net_matches(&net, network) {
            return;
        }
        strikes_clear(state, uuid);
        if !linked_noted(state, uuid, network) {
            crate::hlog_warning!(
                "[POOL] Server {} ({uuid}) says NETWORK={network}, but {who} proved it linked to {}; \
                 to accept that name: server network set alias={}{}{network}\n",
                s.host,
                net.name,
                net.aliases,
                if net.aliases.is_empty() { "" } else { "," }
            );
        }
        return;
    }
    if kind != "wrongnet" && kind != "unverified" {
        return;
    }
    if net.name.is_empty() || s.state != PoolState::Ok {
        return; // nothing to be wrong against
    }
    if !network.is_empty() && pool_rec::net_matches(&net, network) {
        return; // a stale report
    }
    let (n, added) = strike(state, uuid, bot, crate::cstr::now());
    if added {
        strike_forward(state, from_fd, bot, uuid, kind, network, server);
    }
    if n < POOL_STRIKES_NEEDED && active_bots(state) > 1 {
        crate::hlog_info!(
            "[POOL] {who} reports {} ({uuid}) as {kind} (NETWORK={}); {n} of {POOL_STRIKES_NEEDED} bots so far\n",
            s.host,
            if network.is_empty() { "none" } else { network }
        );
        return;
    }
    s.state = PoolState::WrongNet;
    s.seen = trunc_string(network, POOL_NET_NAME_MAX + 1);
    if srv_put(state, &s) {
        crate::stats::pool_flagged();
        crate::hlog_warning!(
            "[POOL] Server {} ({uuid}) flagged wrong network: NETWORK={}, expected {} ({n} bot{}); 'server clear' or a network alias undoes it\n",
            s.host,
            if network.is_empty() { "none" } else { network },
            net.name,
            if n == 1 { "" } else { "s" }
        );
    }
    strikes_clear(state, uuid);
}

/// Split `payload` into exactly `want` '|' fields; the last may not hold
/// '|'.  None when the shape is wrong or it is cap bytes or longer.
fn report_fields(payload: &str, cap: usize, want: usize) -> Option<Vec<&str>> {
    if payload.len() >= cap {
        return None;
    }
    let f: Vec<&str> = payload.splitn(want, '|').collect();
    (f.len() == want && !f[want - 1].contains('|')).then_some(f)
}

fn report_shape_ok(uuid: &str, network: &str, server: &str) -> bool {
    uuid.len() == POOL_UUID_LEN
        && (network.is_empty() || pool_rec::net_name_ok(network))
        && printable_field(server, 256)
}

/// hub_pool_server_report(): a CMD_SERVER_REPORT from a local bot,
/// `<entry_uuid>|<kind>|<network>|<server>`.
pub fn server_report(state: &mut HubState, ci: usize, payload: &str) {
    let c = &state.clients[ci];
    if c.typ != ClientType::Bot || !c.authenticated {
        return;
    }
    let Some(f) = report_fields(payload, POOL_UUID_LEN + POOL_NET_NAME_MAX + 320, 4)
        .filter(|f| report_shape_ok(f[0], f[2], f[3]))
    else {
        // Once a link: a server name with a '|' in it (2.5.5 A3) would repeat.
        if !state.clients[ci].pool_report_bad_noted {
            crate::hlog_warning!(
                "[POOL] Ignored a malformed server report from {}\n",
                state.who_client(ci)
            );
        } else {
            crate::hlog_debug!(
                "[POOL] Ignored a malformed server report from {}\n",
                state.who_client(ci)
            );
        }
        state.clients[ci].pool_report_bad_noted = true;
        return;
    };
    crate::stats::pool_report();
    let who = trunc_string(&state.who_client(ci), 160);
    let (fd, id) = (state.clients[ci].fd, state.clients[ci].id.clone());
    report_apply(state, fd, true, &id, &who, f[0], f[1], f[2], f[3]);
}

/// hub_pool_peer_report(): a strike forwarded by a peer,
/// `<bot_uuid>|<entry>|<kind>|<network>|<server>`.
pub fn peer_report(state: &mut HubState, ci: usize, payload: &str) {
    let c = &state.clients[ci];
    if c.typ != ClientType::Hub || !c.authenticated {
        return;
    }
    let Some(f) = report_fields(payload, 64 + POOL_UUID_LEN + POOL_NET_NAME_MAX + 320, 5)
        .filter(|f| crate::access::uuid_shape(f[0]) && report_shape_ok(f[1], f[3], f[4]))
    else {
        crate::hlog_warning!(
            "[POOL] Ignored a malformed server report forwarded by {}\n",
            state.clients[ci].ip
        );
        return;
    };
    let bot_who = trunc_string(&state.who('b', f[0]), 128);
    let via = trunc_string(&state.who_client(ci), 128);
    let who = trunc_string(&format!("{bot_who} (via {via})"), 280);
    let fd = state.clients[ci].fd;
    report_apply(state, fd, false, f[0], &who, f[1], f[2], f[3], f[4]);
}

/// hub_pool_link_why_ok(): CMD_BOT_IRC_LINK field 5 (2.5.5), the words a
/// bot sends for an up link off its order's first server.
pub fn link_why_ok(w: &str) -> bool {
    matches!(
        w,
        "order" | "banned" | "throttled" | "wrongnet" | "failed" | "paced" | "jump" | "move"
    )
}

/// hub_pool_link_word_ok().
pub fn link_word_ok(w: &str) -> bool {
    matches!(w, "connecting" | "up" | "down" | "idle")
}

/// hub_pool_irc_link(): CMD_BOT_IRC_LINK, `<net_id>|<entry_uuid>|<link>|<vs>`:
/// store the bot's link state; true when it changed.
/// hub_pool_irc_src(): CMD_BOT_IRC_SRC -- store the bot's IRC source (its
/// vhost, canonical; "-" = none); true when it changed.
pub fn irc_src(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let c = &state.clients[ci];
    if c.typ != ClientType::Bot || !c.authenticated {
        return false;
    }
    // "-" = none; anything else must be an IPv4/IPv6 literal
    let src = if payload == "-" {
        String::new()
    } else {
        match (payload.len() < HUB_IP_INPUT_MAX)
            .then(|| crate::addr::ip_canon(payload))
            .flatten()
        {
            Some((_, t)) => t,
            None => {
                let who = state.who_client(ci);
                crate::hlog_debug!("[POOL] Malformed IRC source from {who} dropped\n");
                return false;
            }
        }
    };
    if state.clients[ci].bot_irc_src == src {
        return false;
    }
    state.clients[ci].bot_irc_src = src;
    order_touch(state);
    true
}

pub fn irc_link(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let c = &state.clients[ci];
    if c.typ != ClientType::Bot || !c.authenticated {
        return false;
    }
    if payload.len() >= POOL_NET_ID_MAX + POOL_UUID_LEN + POOL_LINK_WORD_MAX + 1100 {
        return false;
    }
    let f: Vec<&str> = payload.splitn(5, '|').collect();
    if f.len() < 3
        || !pool_rec::net_id_ok(f[0])
        || !link_word_ok(f[2])
        || (!f[1].is_empty() && f[1] != "-" && f[1].len() != POOL_UUID_LEN)
    {
        return false;
    }
    if !f[1]
        .bytes()
        .all(|q| q.is_ascii_digit() || (b'a'..=b'f').contains(&q) || q == b'-')
    {
        return false;
    }
    // 4th field (2.5.4): the server's NETWORK=, "-" while unknown; a bad one
    // reads as unknown, the rest of the report still counts.
    let net = if f.len() >= 4 && f[3] != "-" && pool_rec::net_name_ok(f[3]) {
        f[3]
    } else {
        ""
    };
    let ent = if f[1] == "-" { "" } else { f[1] };
    // 5th field (2.5.5): why an up link is off its order's first; an unknown
    // word reads as none
    let why = if f.len() == 5 && link_why_ok(f[4]) {
        f[4]
    } else {
        ""
    };
    let c = &mut state.clients[ci];
    let changed = c.bot_irc_entry != ent
        || c.bot_irc_link != f[2]
        || c.bot_irc_network != net
        || c.bot_irc_why != why;
    c.bot_irc_why = why.to_string();
    c.bot_irc_entry = ent.to_string();
    c.bot_irc_link = f[2].to_string();
    c.bot_irc_network = net.to_string();
    if changed && !ent.is_empty() && !net.is_empty() && f[2] == "up" {
        learn_from_link(state, ci, ent, net);
    }
    if changed {
        order_touch(state);
    }
    changed
}

/// A local bot up on pool entry `ent` whose server says NETWORK=`net`: the
/// first one names a network not learned yet, as an `ok` report does (plan
/// D6; 2.5.5 A2: a bot already on IRC when the pool arrives never sends one).
fn learn_from_link(state: &mut HubState, ci: usize, ent: &str, net: &str) {
    let Some(s) = srv_get(state, ent).filter(|s| !s.deleted) else {
        return;
    };
    let (mut n, _) = net_get(state, &s.net_id);
    if !n.name.is_empty() {
        return;
    }
    n.name = trunc_string(net, POOL_NET_NAME_MAX + 1);
    n.deleted = false;
    if net_put(state, &n) {
        let c = &state.clients[ci];
        let server = if c.bot_server.is_empty() {
            s.host.clone()
        } else {
            c.bot_server.clone()
        };
        crate::hlog_info!(
            "[POOL] Network {} learned as {net} (from {} on {server})\n",
            n.net_id,
            state.who_client(ci)
        );
    }
}

/// One channel name as RFC 2812 has it: a # & + ! start, then no NUL, BEL,
/// CR, LF, space, ',' or ':' (and no other control byte here), < MAX_CHAN.
fn chan_name_ok(s: &[u8]) -> bool {
    s.len() >= 2
        && s.len() < MAX_CHAN
        && b"#&+!".contains(&s[0])
        && s.iter()
            .all(|&c| c > 0x20 && c != 0x7f && c != b',' && c != b':')
}

/// CMD_BOT_CHAN_STATE / j|: every token valid or the list is refused whole.
pub fn chan_state_ok(s: &str) -> bool {
    if s.len() >= CHAN_STATE_MAX {
        return false;
    }
    if s.is_empty() {
        return true;
    }
    let toks: Vec<&[u8]> = s.as_bytes().split(|&c| c == b',').collect();
    for (i, t) in toks.iter().enumerate() {
        let last = i + 1 == toks.len();
        if t.is_empty() {
            return false;
        }
        if t[0] == b'~' {
            // the tail: N more, last token only
            if !last || t.len() < 2 || t.len() > 6 || !t[1..].iter().all(u8::is_ascii_digit) {
                return false;
            }
        } else if t[0] == b'-' {
            let Some(colon) = t.iter().position(|&c| c == b':') else {
                return false;
            };
            if !chan_name_ok(&t[1..colon]) {
                return false;
            }
            let why = &t[colon + 1..];
            if why.is_empty() || why.len() >= 16 {
                return false;
            }
            if !CHAN_STATE_WHYS.split(' ').any(|w| w.as_bytes() == why) {
                return false;
            }
        } else {
            let mut skip = usize::from(t[0] == b'@' || t[0] == b'%');
            // '+' is voice only when a channel name follows; "+chan" alone is
            // a +channel the bot is in
            if skip == 0 && t[0] == b'+' && t.len() > 2 && b"#&+!".contains(&t[1]) {
                skip = 1;
            }
            if !chan_name_ok(&t[skip..]) {
                return false;
            }
        }
    }
    true
}

/// hub_bot_chan_state(): keep a bot's channel list; true when it changed.
pub fn bot_chan_state(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let c = &state.clients[ci];
    if c.typ != ClientType::Bot || !c.authenticated || !chan_state_ok(payload) {
        return false;
    }
    if c.bot_chan_state == payload {
        return false;
    }
    state.clients[ci].bot_chan_state = payload.to_string();
    true
}

// ---- the load view: who is on which entry (console server list) -----------

struct ViewBot {
    bot: String,
    entry: String,
    server: String,
    /// else connecting
    up: bool,
    /// local reported_at, newest wins for a bot seen twice
    at: i64,
}

fn view_add(
    v: &mut Vec<ViewBot>,
    cap: usize,
    bot: &str,
    entry: &str,
    link: &str,
    server: &str,
    at: i64,
) {
    let up = link == "up";
    if entry.is_empty() || (!up && link != "connecting") {
        return;
    }
    let (bot, entry, server) = (
        trunc_string(bot, 64),
        trunc_string(entry, POOL_UUID_LEN + 1),
        trunc_string(server, ROSTER_SERVER_MAX + 1),
    );
    if let Some(b) = v.iter_mut().find(|b| b.bot == bot) {
        if at < b.at {
            return;
        }
        b.entry = entry;
        b.server = server;
        b.up = up;
        b.at = at;
        return;
    }
    if v.len() >= cap {
        return;
    }
    v.push(ViewBot {
        bot,
        entry,
        server,
        up,
        at,
    });
}

/// The view text's byte cap (C `text[]`).
const VIEW_CAP: usize = (MAX_POOL_SERVERS + MAX_POOL_TOMBS) * POOL_VIEW_LINE_MAX + 16;

/// The view text; None when it would not fit.
fn view_build(state: &HubState) -> Option<String> {
    let vcap = MAX_BOT_ROSTER + MAX_BOTS;
    let mut v: Vec<ViewBot> = Vec::new();
    let now = crate::cstr::now();
    for c in &state.clients {
        if c.typ == ClientType::Bot && c.authenticated && !c.retiring && !c.bot_irc_link.is_empty()
        {
            view_add(
                &mut v,
                vcap,
                &c.id,
                &c.bot_irc_entry,
                &c.bot_irc_link,
                &c.bot_server,
                now,
            );
        }
    }
    for r in &state.roster {
        if !r.irc_link.is_empty() {
            view_add(
                &mut v,
                vcap,
                &r.bot_uuid,
                &r.irc_entry,
                &r.irc_link,
                &r.server,
                r.reported_at,
            );
        }
    }
    // Distinct real servers (the 004 names) with the bots up on each, and
    // the server index of every bot that is up.
    let mut srv: Vec<&str> = Vec::new();
    let mut srv_up: Vec<usize> = Vec::new();
    let mut bot_srv: Vec<Option<usize>> = Vec::with_capacity(v.len());
    for b in &v {
        if !b.up || b.server.is_empty() {
            bot_srv.push(None);
            continue;
        }
        let k = match srv.iter().position(|s| s.eq_ignore_ascii_case(&b.server)) {
            Some(k) => k,
            None => {
                srv.push(&b.server);
                srv_up.push(0);
                srv.len() - 1
            }
        };
        srv_up[k] += 1;
        bot_srv.push(Some(k));
    }
    let mut out = String::new();
    for e in &state.global_entries {
        if e.key != "S" {
            continue;
        }
        let Some(s) = pool_rec::srv_parse(&e.value).filter(|s| !s.deleted) else {
            continue;
        };
        // up = the bots on every real server this entry leads to now (a
        // second name for one server shares its load), plus its own bots
        // whose server is not known yet; connecting = its own bots still
        // dialing.
        let (mut up, mut conn) = (0usize, 0usize);
        let mut mark = vec![false; srv.len()];
        for (i, b) in v.iter().enumerate() {
            if b.entry != s.uuid {
                continue;
            }
            if !b.up {
                conn += 1;
            } else {
                match bot_srv[i] {
                    None => up += 1,
                    Some(k) => mark[k] = true,
                }
            }
        }
        up += mark
            .iter()
            .zip(&srv_up)
            .filter(|(m, _)| **m)
            .map(|(_, n)| n)
            .sum::<usize>();
        let line = format!("E|{}|{up}|{conn}\n", s.uuid);
        if out.len() + line.len() >= VIEW_CAP {
            return None;
        }
        out.push_str(&line);
    }
    Some(out)
}

// ---- server order (plan 2026-11-24_server_order_plan.md) -------------------
//
// Every hub computes every bot's server order from replicated config only:
// the usable S| entries of POOL_DEFAULT_NET (weight, max), the active bots
// and the host of each bot's published hostmask (its origin: what the IRC
// server sees), and the network's pace gap.  The same input gives the same
// orders on every hub, so no hub asks another anything.
//
//  rank   weighted rendezvous: a server's score for a bot is the highest of
//         its `weight` hashes H(bot|server#k) (k = 0 is H(bot|server)), so
//         a server is a bot's best with odds in proportion to its weight.
//  first  bots in uuid order take their best server that no earlier bot of
//         the same origin took first and that is under its share
//         (floor(bots * w / W), capped by max, plus one more on as many
//         servers as bots are left over, first come); a sibling-free server beats
//         one under its share.
//  rest   position by position: the best server not yet in the order that
//         no earlier sibling holds at that position, so siblings that lose
//         their servers together fall back to different ones.
//  slot   siblings that share a first server get slot k of m: each dials
//         only in its own second of a (m * pace_gap) s cycle (ircbot).
//
// A bot dials in that order (ircbot pool.rs); a new order never moves a
// connected bot, it applies at its next connect.

/// s an input must hold still before a recompute.
const ORDER_DEBOUNCE: i64 = 2;
/// s between full looks with no event at all (HP-3).
const ORDER_BACKSTOP: i64 = 1800;
/// s up before an unset maxperhost is written.
const MPH_SETTLE: i64 = 300;
/// hosts kept for the console / the log.
const MPH_HOSTS_MAX: usize = 16;
/// s after unplaced bots left IRC before the next rebalance wave (2.5.5):
/// the recompute (2 s) and the push.
pub const ORDER_SETTLE_AFTER_LEAVE: i64 = 6;

/// One bot's computed order (C `ord_out_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderOut {
    pub uuid: String,
    /// to the bot: the servers it may dial now (no ids: unplaced, or every
    /// server of its order full of its host for now)
    pub line: String,
    /// the whole order (its rank order when unplaced): slot, `server order <bot>`
    pub whole: String,
    /// its computed first ("" = unplaced)
    pub first: String,
}

/// One host in the caps (C `hub_pool_cap_host_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapHost {
    pub origin: String,
    pub bots: i64,
    pub unplaced: i64,
    pub servers: i64,
}

/// The caps as the last recompute saw them (C `hub_pool_caps_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub mph: i32,
    pub mph_set: bool,
    pub need: i32,
    pub servers: i64,
    pub bots: i64,
    /// sum of max, -1 when a server has none
    pub room: i64,
    pub over: i64,
    pub unplaced: i64,
    pub unplaced_nohost: i64,
    pub hosts: Vec<CapHost>,
}

/// The orders this hub computed and the debounce state (C's file statics).
#[derive(Clone, Debug, Default)]
pub struct OrderState {
    /// one per bot, in bot uuid order.
    pub orders: Vec<OrderOut>,
    pub caps: Caps,
    input: u64,
    input_at: i64,
    /// C `g_order_dirty` inverted (a fresh state is dirty).
    clean: bool,
    last_tick: i64,
    /// HP-3 (C `g_touch` / `g_touch_seen`): bumped by `order_touch`; the
    /// tick looks again while it differs from what it last saw.  `looked`
    /// is false until the first look.
    touch: u64,
    touch_seen: u64,
    looked: bool,
    cfg_writes_seen: u64,
    cfg_digest: u64,
    full_at: i64,
    strike_due: i64,
    pub_seen: String,
}

struct OrdSrv {
    uuid: String,
    weight: i32,
    max: i32,
}

struct OrdBot {
    uuid: String,
    origin: String,
    /// the address it dials IRC from (vhost, else its link's), IPv6 as its
    /// /64; "" = unknown
    src: String,
    /// server it is on now
    seat: Option<usize>,
    /// None = unplaced
    first: Option<usize>,
    /// rank order, best first
    rk: Vec<usize>,
    /// the order
    pos: Vec<usize>,
    /// servers it reported wrong (wrongnet/unverified) in the last
    /// POOL_STRIKE_WINDOW: out of its own order, so its next server is sent
    /// at once instead of it waiting out its hold (2.5.7).  Cleared when
    /// every server is struck: then there is nothing better to send.
    struck: Vec<bool>,
}

fn fnv64(mut h: u64, s: &str) -> u64 {
    for &c in s.as_bytes() {
        h ^= u64::from(c);
        h = h.wrapping_mul(1099511628211);
    }
    h
}

/// The rendezvous hash of one (server, k): the first 8 bytes of
/// SHA-256("<bot>|<server>") for k = 0, of "<bot>|<server>#<k>" above.
fn ord_hash(bot: &str, srv: &str, k: i32) -> u64 {
    use sha2::{Digest, Sha256};
    let input = if k != 0 {
        format!("{bot}|{srv}#{k}")
    } else {
        format!("{bot}|{srv}")
    };
    if input.len() >= 160 {
        return 0;
    }
    let d = Sha256::digest(input.as_bytes());
    let mut v = 0u64;
    for b in &d[..8] {
        v = (v << 8) | u64::from(*b);
    }
    v
}

/// The origin of a "nick!ident@host" mask: "" without a host; an IPv6
/// address as its /64 ("2001:db8:1:2::/64"), anything else lower-cased (an
/// IPv4 address is its own /32).  What an ircd counts clones by.
fn ord_origin(mask: &str) -> String {
    match mask.rfind('@') {
        Some(at) if at + 1 < mask.len() => {
            let host = &mask[at + 1..];
            if host.contains(':')
                && let Ok(a6) = host.parse::<std::net::Ipv6Addr>()
            {
                let s = a6.segments();
                return format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]);
            }
            let h = &host.as_bytes()[..host.len().min(MAX_MASK_LEN - 1)];
            String::from_utf8_lossy(&h.to_ascii_lowercase()).into_owned()
        }
        _ => String::new(),
    }
}

/// Two bots of one host: the same IRC-visible host (h| mask), or the same
/// address they dial IRC from (vhost, else their link's address: known
/// before a new bot's first connect).  Bots with different vhosts on one
/// machine differ in both.  A bot with neither is its own.
fn ord_siblings(a: &OrdBot, b: &OrdBot) -> bool {
    (!a.origin.is_empty() && a.origin == b.origin) || (!a.src.is_empty() && a.src == b.src)
}

/// An address as maxperhost counts it: IPv6 as its /64, IPv4 as is; "" for
/// anything else.
fn ord_addr_key(ip: &str) -> String {
    if ip.parse::<std::net::Ipv4Addr>().is_ok() {
        return ip.to_string();
    }
    match ip.parse::<std::net::Ipv6Addr>() {
        Ok(a6) => {
            let s = a6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Err(_) => String::new(),
    }
}

/// The address a bot dials IRC from, as maxperhost counts it: its reported
/// vhost (CMD_BOT_IRC_SRC), else the address its hub link comes from; its
/// own link here first, else the newest roster row.  Known before the bot's
/// first IRC connect, unlike its h| mask.
fn ord_src(state: &HubState, bot_uuid: &str) -> String {
    if let Some(c) = state
        .clients
        .iter()
        .find(|c| c.typ == ClientType::Bot && c.authenticated && !c.retiring && c.id == bot_uuid)
    {
        return ord_addr_key(if c.bot_irc_src.is_empty() {
            state.bot_addr(c)
        } else {
            &c.bot_irc_src
        });
    }
    let mut out = String::new();
    let mut at = 0;
    for r in &state.roster {
        if r.bot_uuid != bot_uuid || r.reported_at < at {
            continue;
        }
        at = r.reported_at;
        out = ord_addr_key(if r.src.is_empty() { &r.ip } else { &r.src });
    }
    out
}

/// The maxperhost an unset network gets: the least that places every bot,
/// the most bots of one origin over the usable servers rounded up, 1 at
/// least.
fn ord_need(bots: &[OrdBot], ns: usize) -> i32 {
    let mut need = 1usize;
    if ns == 0 {
        return 1;
    }
    for b in 0..bots.len() {
        // counted at the first bot of its origin
        if (0..b).any(|o| ord_siblings(&bots[o], &bots[b])) {
            continue;
        }
        let c = (0..bots.len())
            .filter(|&o| o == b || ord_siblings(&bots[o], &bots[b]))
            .count();
        need = need.max(c.div_ceil(ns));
    }
    need.min(pool_rec::POOL_MAX_MAX as usize) as i32
}

/// The hub's maxperhost: (value, set) - set when hs|maxperhost is stamped;
/// unset, the test hook's value, else `need`.  0 = off.
fn ord_mph(state: &HubState, need: i32) -> (i32, bool) {
    if state.maxperhost_ts > 0 {
        return (state.maxperhost_setting, true);
    }
    #[cfg(feature = "test-hooks")]
    {
        // A testnet has every bot on one host: tests that add bots later
        // would find them unplaced.  test_64 sets maxperhost itself.
        if let Ok(v) = std::env::var("IRCHUB_TEST_POOL_MPH")
            && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            let n = crate::cstr::atoi(&v);
            if n <= pool_rec::POOL_MAX_MAX {
                return (n, false);
            }
        }
    }
    (need, false)
}

struct OrdIn {
    srv: Vec<OrdSrv>,
    bots: Vec<OrdBot>,
    gap: i32,
    mph: i32,
    mph_set: bool,
    need: i32,
    digest: u64,
}

/// The inputs, sorted, and their digest.
fn ord_inputs(state: &HubState, now: i64) -> OrdIn {
    let mut srv: Vec<OrdSrv> = Vec::new();
    for e in &state.global_entries {
        if srv.len() >= MAX_POOL_SERVERS {
            break;
        }
        if e.key != "S" {
            continue;
        }
        let Some(s) = pool_rec::srv_parse(&e.value) else {
            continue;
        };
        if s.deleted || s.state != PoolState::Ok || s.net_id != POOL_DEFAULT_NET {
            continue;
        }
        srv.push(OrdSrv {
            uuid: s.uuid,
            weight: s.weight.max(1),
            max: s.max,
        });
    }
    srv.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    let mut bots: Vec<OrdBot> = Vec::new();
    for b in &state.bots {
        if bots.len() >= MAX_BOTS {
            break;
        }
        if !b.is_active || b.uuid.len() != POOL_UUID_LEN {
            continue;
        }
        let origin = b
            .entries
            .iter()
            .rfind(|e| e.key == "h")
            .map(|e| ord_origin(&e.value))
            .unwrap_or_default();
        // its seat: up on IRC on a usable entry
        let (w, ent) = bot_link(state, &b.uuid);
        let seat = if w == "up" && !ent.is_empty() {
            srv.iter().position(|s| s.uuid == ent)
        } else {
            None
        };
        let mut struck: Vec<bool> = srv
            .iter()
            .map(|s| strike_live(state, &s.uuid, &b.uuid, now))
            .collect();
        if struck.iter().all(|&x| x) {
            struck.fill(false);
        }
        bots.push(OrdBot {
            uuid: trunc_string(&b.uuid, 64),
            origin,
            src: ord_src(state, &b.uuid),
            seat,
            first: None,
            rk: Vec::new(),
            pos: Vec::new(),
            struck,
        });
    }
    bots.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    let gap = net_get(state, POOL_DEFAULT_NET).0.pace_gap;
    let need = ord_need(&bots, srv.len());
    let (mph, mph_set) = ord_mph(state, need);
    let mut h: u64 = 14695981039346656037;
    h = fnv64(h, &format!("g{gap}|m{mph}\n"));
    for s in &srv {
        h = fnv64(fnv64(h, &s.uuid), &format!("|{}|{}\n", s.weight, s.max));
    }
    for b in &bots {
        let st: String = b
            .struck
            .iter()
            .map(|&x| if x { 'x' } else { '.' })
            .collect();
        h = fnv64(h, &st);
        let seat = b.seat.map_or(-1, |s| s as i64);
        h = fnv64(
            fnv64(
                fnv64(fnv64(fnv64(fnv64(h, &b.uuid), "|"), &b.origin), "|"),
                &b.src,
            ),
            &format!("|{seat}\n"),
        );
    }
    OrdIn {
        srv,
        bots,
        gap,
        mph,
        mph_set,
        need,
        digest: h,
    }
}

/// Bot b may have server s under maxperhost: its siblings' firsts there (of
/// the bots before b while firsts are being given, of all of them after)
/// stay under mph.  mph 0 = no cap.  Config only: where bots sit now filters
/// the order a bot is sent (ord_seat_ok), never the order itself.
/// C ord_hard_ok over the bot's sibling list (HP-2, see `ord_compute`).
fn ord_hard_ok(
    bots: &[OrdBot],
    sibs: &[usize],
    s: usize,
    mph: i32,
    all_firsts: bool,
    b: usize,
) -> bool {
    if mph <= 0 {
        return true;
    }
    let n = sibs
        .iter()
        .filter(|&&o| (all_firsts || o < b) && bots[o].first == Some(s))
        .count();
    (n as i64) < i64::from(mph)
}

/// Bot b may dial server s now: its siblings on s, plus those off IRC that
/// have s first (they go there next), stay under mph.  A connected bot does
/// not move, so one off its first, or over a cap lowered under it, holds its
/// server until it leaves.  A bot already on its own first keeps it: a
/// sibling still sitting there is the one leaving (it was sent an empty
/// order for ~70 s after maxperhost=1, fixshort 2026-12-01).
fn ord_seat_ok(bots: &[OrdBot], b: usize, s: usize, mph: i32) -> bool {
    if mph <= 0 {
        return true;
    }
    if bots[b].seat == Some(s) && bots[b].first == Some(s) {
        return true;
    }
    let n = (0..bots.len())
        .filter(|&o| {
            o != b
                && ord_siblings(&bots[o], &bots[b])
                && (bots[o].seat == Some(s) || (bots[o].seat.is_none() && bots[o].first == Some(s)))
        })
        .count();
    (n as i64) < i64::from(mph)
}

/// HP-2: ranks depend only on (bot uuid, server uuids, weights), never on seats
/// or maxperhost, so a reconnect wave that re-runs `ord_compute` reuses them.
/// One cache per server-set signature (FNV-1a 64 over the servers); a changed
/// set empties it.
#[derive(Default)]
struct RankCache {
    sig: u64,
    ranks: Vec<(String, Vec<usize>)>,
}

fn ord_srv_sig(srv: &[OrdSrv]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (s, v) in srv.iter().enumerate() {
        h = fnv64(h, &v.uuid);
        h ^= u64::from(v.weight as u32) + 0x100u64 * (s as u64 + 1);
        h = h.wrapping_mul(1099511628211);
    }
    h ^ srv.len() as u64
}

fn ord_compute(srv: &[OrdSrv], bots: &mut [OrdBot], mph: i32) {
    static RK: std::sync::Mutex<Option<RankCache>> = std::sync::Mutex::new(None);
    let ns = srv.len();
    let nb = bots.len();
    let sig = ord_srv_sig(srv);
    let mut guard = RK.lock().unwrap_or_else(|p| p.into_inner());
    let cache = guard.get_or_insert_with(RankCache::default);
    if sig != cache.sig || cache.ranks.len() > MAX_BOTS {
        cache.sig = sig;
        cache.ranks.clear();
    }
    // rank: each bot's servers by score, best first (ties: server uuid).
    for b in bots.iter_mut() {
        if let Some((_, rk)) = cache.ranks.iter().find(|(u, _)| *u == b.uuid) {
            b.rk = rk.clone();
            b.first = None;
            b.pos = Vec::new();
            continue;
        }
        let sc: Vec<u64> = srv
            .iter()
            .map(|s| {
                (0..s.weight)
                    .map(|k| ord_hash(&b.uuid, &s.uuid, k))
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        // insertion sort as C: equal scores keep uuid order (srv is sorted)
        let mut rank: Vec<usize> = Vec::with_capacity(ns);
        for s in 0..ns {
            let mut j = rank.len();
            rank.push(s);
            while j > 0 && sc[rank[j - 1]] < sc[s] {
                rank[j] = rank[j - 1];
                j -= 1;
            }
            rank[j] = s;
        }
        b.rk = rank;
        b.first = None;
        b.pos = Vec::new();
        if cache.ranks.len() < MAX_BOTS {
            // remember the ranks of this server set
            cache.ranks.push((b.uuid.clone(), b.rk.clone()));
        }
    }
    drop(guard);
    // HP-2 (review 2026-12-13, C ord_sibs_t): each bot's siblings, ascending,
    // worked out once.  The placement loops ask "is o a sibling of b" up to
    // nb x ns x ns x nb times (100 x 64 x 64 x 100: ~41M string compares,
    // about 120 ms per order at that size); with the lists they visit only
    // the siblings.  Same answers, same orders.
    let sibs: Vec<Vec<usize>> = (0..nb)
        .map(|b| {
            (0..nb)
                .filter(|&o| o != b && ord_siblings(&bots[o], &bots[b]))
                .collect()
        })
        .collect();
    let wsum: i64 = srv.iter().map(|s| i64::from(s.weight)).sum();
    let mut load = vec![0i64; ns];
    // the share: floor(nb * w / W) each (capped by max), and the bots that
    // leave over (`extra`, fewer than the servers) one more on as many
    // servers, first come: equal weights land within one of even (7 on 3:
    // 3,2,2, never 3,3,1).  A new order moves no connected bot, so a tight
    // bound costs nothing.
    let base: Vec<i64> = srv
        .iter()
        .map(|s| {
            let mut c = if wsum > 0 {
                nb as i64 * i64::from(s.weight) / wsum
            } else {
                nb as i64
            };
            if s.max > 0 && c > i64::from(s.max) {
                c = i64::from(s.max);
            }
            c
        })
        .collect();
    let given: i64 = base.iter().sum();
    let mut extra = (nb as i64 - given).max(0);
    // first: rank order within maxperhost, by class (see the top).
    for b in 0..nb {
        let mut pick: [Option<usize>; 5] = [None; 5];
        for r in 0..ns {
            let s = bots[b].rk[r];
            if bots[b].struck[s] || !ord_hard_ok(bots, &sibs[b], s, mph, false, b) {
                continue;
            }
            let sib = sibs[b]
                .iter()
                .take_while(|&&o| o < b)
                .any(|&o| bots[o].first == Some(s));
            let max = i64::from(srv[s].max);
            let room = srv[s].max <= 0 || load[s] < max;
            let under = load[s] < base[s] || (load[s] == base[s] && extra > 0 && room);
            let cls = if !sib && under {
                0
            } else if !sib && room {
                1
            } else if under {
                2
            } else if room {
                3
            } else {
                4
            };
            if cls == 4
                && let Some(q) = pick[4]
            {
                // least over its max for its weight: (over + 1) / weight
                let a = (load[s] - max + 1) * i64::from(srv[q].weight);
                let c = (load[q] - i64::from(srv[q].max) + 1) * i64::from(srv[s].weight);
                if a < c {
                    pick[4] = Some(s);
                }
                continue;
            }
            if pick[cls].is_none() {
                pick[cls] = Some(s);
            }
        }
        let f = pick.iter().flatten().next().copied();
        bots[b].first = f;
        let Some(f) = f else {
            continue; // unplaced
        };
        if load[f] >= base[f] && extra > 0 {
            extra -= 1;
        }
        load[f] += 1;
    }
    // the order: first, then position by position
    for b in 0..nb {
        let Some(f) = bots[b].first else {
            continue;
        };
        let mut out: Vec<usize> = Vec::with_capacity(ns);
        let mut used = vec![false; ns];
        out.push(f);
        used[f] = true;
        for r in 0..ns {
            let s = bots[b].rk[r];
            if !used[s] && (bots[b].struck[s] || !ord_hard_ok(bots, &sibs[b], s, mph, true, b)) {
                used[s] = true; // over maxperhost, or reported wrong: never in its order
            }
        }
        for p in out.len()..ns {
            // tiers: free of every earlier sibling at p > free of the
            // siblings that share this bot's order so far (they lose their
            // servers together) > any; under max before over it within each
            let mut tier: [Option<usize>; 6] = [None; 6];
            for r in 0..ns {
                let s = bots[b].rk[r];
                if used[s] {
                    continue;
                }
                let (mut held, mut close) = (false, false);
                for &o in sibs[b].iter().take_while(|&&o| o < b) {
                    if bots[o].pos.len() <= p || bots[o].pos[p] != s {
                        continue;
                    }
                    held = true;
                    if bots[o].pos[..p] == out[..p] {
                        close = true;
                    }
                }
                let full = srv[s].max > 0 && load[s] >= i64::from(srv[s].max);
                let t = (if !held {
                    0
                } else if !close {
                    2
                } else {
                    4
                }) + usize::from(full);
                if tier[t].is_none() {
                    tier[t] = Some(s);
                }
            }
            let Some(take) = tier.iter().flatten().next().copied() else {
                break;
            };
            out.push(take);
            used[take] = true;
        }
        // pos is the final order (earlier bots' finals are read above
        // through len > p)
        bots[b].pos = out;
    }
}

/// One bot's R| line from `order`.
fn ord_line(srv: &[OrdSrv], order: &[usize], slot: i32, slots: i32, gap: i32) -> Option<String> {
    let slots = slots.clamp(1, pool_rec::POOL_ORDER_SLOTS_MAX);
    let n = order.len().min(pool_rec::POOL_ORDER_MAX);
    let mut o = pool_rec::PoolOrder {
        generation: 0,
        slot: slot.min(slots - 1),
        slots,
        gap,
        ids: order[..n].iter().map(|&i| srv[i].uuid.clone()).collect(),
    };
    pool_rec::order_format(&mut o)
}

/// The caps after a recompute: overflow past max, unplaced bots, the hosts
/// that force maxperhost above 1; logged once when each starts and ends.
fn ord_caps(state: &mut HubState, inp: &OrdIn) {
    let (srv, bots) = (&inp.srv, &inp.bots);
    let ns = srv.len();
    let mut c = Caps {
        mph: inp.mph,
        mph_set: inp.mph_set,
        need: inp.need,
        servers: ns as i64,
        bots: bots.len() as i64,
        ..Caps::default()
    };
    let mut load = vec![0i64; ns];
    for b in bots {
        if let Some(f) = b.first {
            load[f] += 1;
        }
    }
    for (s, sv) in srv.iter().enumerate() {
        if sv.max <= 0 {
            c.room = -1;
        } else if c.room >= 0 {
            c.room += i64::from(sv.max);
        }
        if sv.max > 0 && load[s] > i64::from(sv.max) {
            c.over += load[s] - i64::from(sv.max);
        }
    }
    for b in 0..bots.len() {
        if (0..b).any(|o| ord_siblings(&bots[o], &bots[b])) {
            continue; // counted at its first bot
        }
        let group: Vec<usize> = (0..bots.len())
            .filter(|&o| o == b || ord_siblings(&bots[o], &bots[b]))
            .collect();
        let cnt = group.len() as i64;
        let unpl = group.iter().filter(|&&o| bots[o].first.is_none()).count() as i64;
        c.unplaced += unpl;
        // named by its IRC-visible host, else the address it dials from
        let label = if bots[b].origin.is_empty() {
            &bots[b].src
        } else {
            &bots[b].origin
        };
        if (cnt > ns as i64 || unpl > 0) && c.hosts.len() < MPH_HOSTS_MAX && !label.is_empty() {
            c.hosts.push(CapHost {
                origin: label.clone(),
                bots: cnt,
                unplaced: unpl,
                servers: ns as i64,
            });
        } else if unpl > 0 && label.is_empty() {
            c.unplaced_nohost += unpl;
        }
    }
    let prev = &state.pool_order.caps;
    if c.over > 0 && prev.over == 0 {
        crate::hlog_warning!(
            "[POOL] Every server is at its max: {} bot{} over (room for {} of {})\n",
            c.over,
            if c.over == 1 { "" } else { "s" },
            c.room,
            c.bots
        );
    } else if c.over == 0 && prev.over > 0 {
        crate::hlog_info!("[POOL] No server is over its max any more\n");
    }
    if c.unplaced > prev.unplaced {
        // as C: "<origin> (<n>)" joined while it fits in 256 bytes
        let mut hl = String::new();
        for h in c.hosts.iter().filter(|h| h.unplaced > 0) {
            let part = format!(
                "{}{} ({})",
                if hl.is_empty() { "" } else { ", " },
                h.origin,
                h.unplaced
            );
            if hl.len() + part.len() >= 256 {
                break;
            }
            hl.push_str(&part);
        }
        crate::hlog_warning!(
            "[POOL] {} bot{} unplaced: maxperhost {} on every server; host{} {}\n",
            c.unplaced,
            if c.unplaced == 1 { "" } else { "s" },
            c.mph,
            if c.hosts.len() == 1 { "" } else { "s" },
            if hl.is_empty() { "-" } else { hl.as_str() }
        );
    } else if c.unplaced == 0 && prev.unplaced > 0 {
        crate::hlog_info!(
            "[POOL] Every bot has a server again (maxperhost {})\n",
            c.mph
        );
    }
    state.pool_order.caps = c;
}

/// An unset maxperhost, once this hub has been up MPH_SETTLE (its config has
/// synced): stamped at the value that places every bot now, so later bots
/// do not raise it.  Every hub computes the same value from the same input;
/// a tie keeps the greater.
fn ord_mph_settle(state: &mut HubState, now: i64, ns: usize, nb: usize, need: i32) {
    if state.maxperhost_ts > 0 || ns == 0 || nb == 0 || now - state.hub_started < MPH_SETTLE {
        return;
    }
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("IRCHUB_TEST_POOL_MPH").is_some() {
        return;
    }
    crate::revoke::gsetting_set(state, "maxperhost", need);
    if let Some(line) = crate::revoke::gsetting_format(state, "maxperhost") {
        crate::mesh::broadcast_sync_to_peers(state, &line, -1);
    }
    if need > 1 {
        crate::hlog_warning!(
            "[POOL] maxperhost set to {need}: a host has more bots than there are servers \
             (server list names it; add servers or set maxperhost=1)\n"
        );
    } else {
        crate::hlog_info!("[POOL] maxperhost set to 1: every host has a server per bot\n");
    }
}

/// Recompute when the inputs changed and held still; true when any order
/// changed (the caller pushes configs).
fn ord_refresh(state: &mut HubState, now: i64) -> bool {
    let mut inp = ord_inputs(state, now);
    let os = &mut state.pool_order;
    if inp.digest != os.input {
        os.input = inp.digest;
        os.input_at = now;
        os.clean = false;
        return false;
    }
    if os.clean || now - os.input_at < ORDER_DEBOUNCE {
        return false;
    }
    os.clean = true;
    let ns = inp.srv.len();
    let mut next: Vec<OrderOut> = Vec::new();
    if ns > 0 {
        ord_compute(&inp.srv, &mut inp.bots, inp.mph);
        let (srv, bots) = (&inp.srv, &inp.bots);
        let nb = bots.len();
        for b in 0..nb {
            let (mut slot, mut slots) = (0i32, 0i32);
            if bots[b].first.is_some() {
                for x in 0..nb {
                    let same = x == b
                        || (ord_siblings(&bots[x], &bots[b]) && bots[x].first == bots[b].first);
                    slots += i32::from(same);
                    slot += i32::from(same && x < b);
                }
            }
            // the order as sent to the bot: the servers it may dial now
            let now_order: Vec<usize> = bots[b]
                .pos
                .iter()
                .copied()
                .filter(|&s| ord_seat_ok(bots, b, s, inp.mph))
                .collect();
            let Some(line) = ord_line(srv, &now_order, slot, slots, inp.gap) else {
                continue;
            };
            // the whole order, its rank order when unplaced
            let whole = if bots[b].pos.is_empty() {
                ord_line(srv, &bots[b].rk, 0, 1, inp.gap)
            } else {
                ord_line(srv, &bots[b].pos, slot, slots, inp.gap)
            };
            let Some(whole) = whole else {
                continue;
            };
            next.push(OrderOut {
                uuid: bots[b].uuid.clone(),
                line,
                whole,
                first: bots[b]
                    .first
                    .map(|f| srv[f].uuid.clone())
                    .unwrap_or_default(),
            });
        }
        ord_caps(state, &inp);
        ord_mph_settle(state, now, ns, inp.bots.len(), inp.need);
    } else {
        state.pool_order.caps = Caps::default();
    }
    let os = &mut state.pool_order;
    let changed = next != os.orders;
    if changed {
        let nn = next.len();
        os.orders = next;
        crate::stats::pool_order();
        crate::hlog_debug!(
            "[POOL] Server orders recomputed: {nn} bot{} over {ns} server{}\n",
            if nn == 1 { "" } else { "s" },
            if ns == 1 { "" } else { "s" }
        );
    }
    changed
}

/// hub_pool_order_tick(): once a second, recompute the bots' server orders
/// when their inputs changed (debounced) and owe every bot a config push when
/// one did.
///
/// HP-3 (review 2026-12-13), as hub_pool.c: looked at again only when an
/// input may have moved -- `order_touch` (bot links, the roster, strikes), a
/// config change (config_dirty or a new config_writes count, confirmed by
/// `ord_cfg_digest`), a strike leaving POOL_STRIKE_WINDOW, a new public
/// address -- or ORDER_BACKSTOP after the last look.
pub fn order_tick(state: &mut HubState, now: i64) {
    if now == state.pool_order.last_tick {
        return;
    }
    state.pool_order.last_tick = now;
    let os = &state.pool_order;
    let mut look = !os.clean
        || !os.looked
        || os.touch != os.touch_seen
        || now - os.full_at >= ORDER_BACKSTOP
        || (os.strike_due != 0 && now >= os.strike_due)
        || os.pub_seen != state.public_ip;
    let mut cfg = os.cfg_digest;
    if look || state.config_dirty || state.config_writes != os.cfg_writes_seen {
        cfg = ord_cfg_digest(state);
        look = look || cfg != state.pool_order.cfg_digest;
        state.pool_order.cfg_writes_seen = state.config_writes;
    }
    if !look {
        return;
    }
    let due = strike_next_due(state, now);
    let os = &mut state.pool_order;
    os.looked = true;
    os.touch_seen = os.touch;
    os.cfg_digest = cfg;
    os.full_at = now;
    os.pub_seen.clone_from(&state.public_ip);
    os.strike_due = due;
    if ord_refresh(state, now) {
        state.bot_config_pending = true;
    }
}

/// hub_pool_order_touch(): an input of the server orders may have moved.
pub fn order_touch(state: &mut HubState) {
    state.pool_order.touch = state.pool_order.touch.wrapping_add(1);
}

/// C `ord_cfg_digest`: the config the orders read (servers, network,
/// maxperhost, the bots and their h| masks).
fn ord_cfg_digest(state: &HubState) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for e in &state.global_entries {
        if e.key != "S" && e.key != "N" {
            continue;
        }
        h = fnv64(fnv64(fnv64(h, &e.key), &e.value), "\n");
    }
    h = fnv64(
        h,
        &format!("m{}|{}\n", state.maxperhost_setting, state.maxperhost_ts),
    );
    for b in &state.bots {
        h = fnv64(fnv64(h, &b.uuid), if b.is_active { "|1" } else { "|0" });
        for e in b.entries.iter().filter(|e| e.key == "h") {
            h = fnv64(fnv64(h, "|"), &e.value);
        }
        h = fnv64(h, "\n");
    }
    h
}

/// C `strike_next_due`: when the next live strike leaves POOL_STRIKE_WINDOW;
/// 0 = none.
fn strike_next_due(state: &HubState, now: i64) -> i64 {
    let mut due = 0;
    for p in state.pool_strikes.iter().filter(|p| !p.uuid.is_empty()) {
        for k in 0..POOL_STRIKE_BOTS {
            if p.bot[k].is_empty() {
                continue;
            }
            let t = p.at[k] + POOL_STRIKE_WINDOW + 1;
            if t > now && (due == 0 || t < due) {
                due = t;
            }
        }
    }
    due
}

/// hub_pool_default_pace(): the pace gap of a network with no N| stored.
pub fn default_pace() -> i32 {
    #[cfg(feature = "test-hooks")]
    {
        // A testnet has every bot on one host and one server: a 15 s gap per
        // slot would hold its tenth bot off IRC for two minutes.
        if let Ok(v) = std::env::var("IRCHUB_TEST_POOL_PACE")
            && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            let n = crate::cstr::atoi(&v);
            if n <= pool_rec::POOL_PACE_GAP_MAX {
                return n;
            }
        }
    }
    pool_rec::POOL_PACE_GAP_DEFAULT
}

fn order_out<'a>(state: &'a HubState, bot_uuid: &str) -> Option<&'a OrderOut> {
    state.pool_order.orders.iter().find(|o| o.uuid == bot_uuid)
}

/// hub_pool_order_line(): the R| value of a bot (the order it keeps to,
/// empty when unplaced), None when it has none.
pub fn order_line<'a>(state: &'a HubState, bot_uuid: &str) -> Option<&'a str> {
    order_out(state, bot_uuid).map(|o| o.line.as_str())
}

/// hub_pool_order_unplaced() (2.5.7 HP-1): whether a bot's computed order
/// left it unplaced (no server under maxperhost) -- its U| line.  An empty
/// R| is that, or a placed bot whose every server is full of its host for
/// now.  None = no order.
pub fn order_u(state: &HubState, bot_uuid: &str) -> Option<bool> {
    order_out(state, bot_uuid).map(|o| o.first.is_empty())
}

/// hub_pool_addr_value() (2.5.7 PL-2): the I| value for a bot linked to this
/// hub (pool_rec::addr_format): the ip its link comes from (bot_addr), its
/// IRC source, the hub's public ip when that link comes from a private or
/// link-local address (a bot on our LAN behind our NAT shows on IRC at the
/// public ip, the loopback rule; the private ip stays too, for an ircd on the
/// same LAN), and their FCrDNS names as cached so far (a lookup still out
/// is '-'; its answer owes the bot a push, main.rs resolve_poll).  None when
/// the bot is not linked here: no I|, the bot keeps the last one it was
/// given.
pub fn addr_value(state: &HubState, bot_uuid: &str) -> Option<String> {
    let c = state.clients.iter().find(|k| {
        k.typ == ClientType::Bot
            && k.authenticated
            && !k.retiring
            && !k.superseded
            && k.id == bot_uuid
    })?;
    let now = crate::cstr::now();
    let mut a = pool_rec::PoolAddr {
        ip: crate::addr::ip_canon(state.bot_addr(c))?.1,
        ..Default::default()
    };
    a.ip_name = crate::resolve::fcrdns_name(&a.ip, now).unwrap_or_default();
    if !c.bot_irc_src.is_empty()
        && let Some((_, src)) = crate::addr::ip_canon(&c.bot_irc_src)
    {
        a.src_name = crate::resolve::fcrdns_name(&src, now).unwrap_or_default();
        a.src = src;
    }
    if !state.public_ip.is_empty()
        && pool_rec::ip_private(&c.ip)
        && let Some((_, p)) = crate::addr::ip_canon(&state.public_ip)
    {
        a.pub_name = crate::resolve::fcrdns_name(&p, now).unwrap_or_default();
        a.pub_ip = p;
    }
    pool_rec::addr_format(&a)
}

/// hub_pool_order_first(): a bot's first server ("" = unplaced) and its slot
/// of slots.
pub fn order_first(state: &HubState, bot_uuid: &str) -> Option<(String, i32, i32)> {
    let out = order_out(state, bot_uuid)?;
    let o = pool_rec::order_parse(&out.whole)?;
    Some((out.first.clone(), o.slot, o.slots))
}

/// hub_pool_order_list(): a bot's whole order as computed (its rank order
/// when unplaced) and, per entry, whether the order the bot is sent now
/// keeps it (left out = its host at maxperhost there).  For
/// `server order <bot>`: nothing beyond what every hub already holds.
pub fn order_list(state: &HubState, bot_uuid: &str) -> Option<Vec<(String, bool)>> {
    let out = order_out(state, bot_uuid)?;
    let whole = pool_rec::order_parse(&out.whole)?;
    let line = pool_rec::order_parse(&out.line)?;
    Some(
        whole
            .ids
            .iter()
            .map(|id| (id.clone(), line.ids.contains(id)))
            .collect(),
    )
}

/// hub_pool_caps(): the caps as the last order recompute saw them.
pub fn caps(state: &HubState) -> &Caps {
    &state.pool_order.caps
}

/// hub_pool_maxperhost(): maxperhost in force and whether it is stamped.
pub fn maxperhost(state: &HubState) -> (i32, bool) {
    let need = if state.pool_order.caps.need > 0 {
        state.pool_order.caps.need
    } else {
        1
    };
    ord_mph(state, need)
}

/// hub_pool_order_place(): where a pool entry sits in a bot's computed order:
/// (1-based place, the order's length); None when the bot has no order or
/// the entry is not in it (bot show: "1st of 3 in its order").
pub fn order_place(state: &HubState, bot_uuid: &str, entry: &str) -> Option<(i64, i64)> {
    if entry.is_empty() {
        return None;
    }
    let o = pool_rec::order_parse(order_line(state, bot_uuid)?)?;
    let k = o.ids.iter().position(|x| x == entry)?;
    Some((k as i64 + 1, o.ids.len() as i64))
}

/// hub_pool_order_first_count(): how many bots have this server first (their
/// order, not where they are).
pub fn order_first_count(state: &HubState, srv_uuid: &str) -> i64 {
    state
        .pool_order
        .orders
        .iter()
        .filter(|o| !o.first.is_empty() && o.first == srv_uuid)
        .count() as i64
}

/// hub_pool_order_bots(): the bots with an order, in uuid order.
pub fn order_bots(state: &HubState) -> Vec<String> {
    state
        .pool_order
        .orders
        .iter()
        .take(MAX_BOTS)
        .map(|o| o.uuid.clone())
        .collect()
}

/// hub_pool_bot_link(): a bot's IRC link as this hub knows it (its own bot,
/// else the roster): (link word, "" = unknown; the entry it is on).
/// hub_pool_bot_link_why(): why a bot's up link is off its order's first,
/// as the bot said (2.5.5 CMD_BOT_IRC_LINK field 5): its own link here,
/// else the newest roster row -- the same one bot_link reads.  "" = none.
pub fn bot_link_why(state: &HubState, bot_uuid: &str) -> String {
    if let Some(c) = state
        .clients
        .iter()
        .find(|c| c.typ == ClientType::Bot && c.authenticated && !c.retiring && c.id == bot_uuid)
    {
        return c.bot_irc_why.clone();
    }
    let mut why = String::new();
    let mut at = 0;
    for r in &state.roster {
        if r.bot_uuid != bot_uuid || r.reported_at < at {
            continue;
        }
        at = r.reported_at;
        why = r.irc_why.clone();
    }
    why
}

pub fn bot_link(state: &HubState, bot_uuid: &str) -> (String, String) {
    if let Some(c) = state
        .clients
        .iter()
        .find(|c| c.typ == ClientType::Bot && c.authenticated && !c.retiring && c.id == bot_uuid)
    {
        return (c.bot_irc_link.clone(), c.bot_irc_entry.clone());
    }
    let mut word = String::new();
    let mut entry = String::new();
    let mut at = 0;
    for r in &state.roster {
        if r.bot_uuid != bot_uuid || r.reported_at < at {
            continue;
        }
        at = r.reported_at;
        entry = r.irc_entry.clone();
        word = r.irc_link.clone();
    }
    (word, entry)
}

/// hub_pool_bot_origin(): the bot's origin as the order uses it.
pub fn bot_origin(state: &HubState, bot_uuid: &str) -> String {
    state
        .bots
        .iter()
        .find(|b| b.uuid == bot_uuid)
        .and_then(|b| b.entries.iter().rfind(|e| e.key == "h"))
        .map(|e| ord_origin(&e.value))
        .unwrap_or_default()
}

// ---- server rebalance (server order plan §7) -------------------------------

/// The waves this hub drives (C `rebalance_t`).
#[derive(Clone, Debug, Default)]
pub struct Rebalance {
    pub active: bool,
    pub waves: i64,
    pub moved: i64,
    pub wave: Vec<String>,
    pub wave_at: i64,
    pub by: String,
    /// moved once already: never again this run
    pub done: Vec<String>,
    /// the wave took unplaced bots off IRC (plan §12)
    pub leave_wave: bool,
}

/// CMD_BOT_MOVE to our bot `uuid` (a pool bot): true when it was ours.
fn bot_move_local(state: &mut HubState, uuid: &str) -> bool {
    for ci in state.bot_clients() {
        let c = &state.clients[ci];
        if c.superseded || c.retiring || c.id != uuid {
            continue;
        }
        // the bot's own uuid: a frame with an empty payload never reaches its
        // dispatch
        let id = c.id.clone();
        if let Some(m) = QueuedMsg::new(CMD_BOT_MOVE, Lane::Urgent, id.as_bytes()) {
            queue::enqueue(&mut state.clients[ci], m);
        }
        return true;
    }
    false
}

fn bot_move_flood(state: &mut HubState, skip: Option<usize>, payload: &str) {
    for pi in state.peer_clients() {
        if Some(pi) != skip && crate::mesh::peer_version_level(state, pi) == 2 {
            queue::send_urgent(&mut state.clients[pi], CMD_BOT_MOVE, payload);
        }
    }
}

/// Move one bot, wherever it is linked.
fn bot_move(state: &mut HubState, uuid: &str) {
    if bot_move_local(state, uuid) {
        return;
    }
    let Some(id) = crate::crypto::gen_uuid_v4() else {
        return;
    };
    let payload = format!("{id}|{}|{uuid}", crate::cstr::now());
    crate::opflow::forward_seen_check_and_add(state, &id);
    bot_move_flood(state, None, &payload);
}

/// CMD_BOT_MOVE from a peer: our bot moves, else it is passed on.
pub fn peer_bot_move(state: &mut HubState, ci: usize, payload: &str) {
    let f: Vec<&str> = payload.split('|').collect();
    let ok = f.len() >= 3
        && !f[0].is_empty()
        && f[0].len() < 64
        && f[1].len() < 24
        && f[2].len() < 64
        && crate::upgrade::plan_field_ok(f[0])
        && crate::cstr::is_uuid(f[2]);
    if !ok {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] Malformed BOT_MOVE from peer {ip}\n");
        return;
    }
    let ts = crate::cstr::atoll(f[1]);
    let age = if ts > 0 { crate::cstr::now() - ts } else { 0 };
    if ts <= 0 || !(-CFG_RESYNC_TTL..=CFG_RESYNC_TTL).contains(&age) {
        return;
    }
    if crate::opflow::forward_seen_check_and_add(state, f[0]) {
        return;
    }
    if !bot_move_local(state, f[2]) {
        bot_move_flood(state, Some(ci), payload);
    }
}

/// A bot up on IRC on an entry that is not its first.  An unplaced bot (no
/// server under maxperhost, plan §12) up on IRC is off too, with first "":
/// force takes it off IRC.
pub fn rebalance_off_first(state: &HubState, uuid: &str) -> bool {
    let Some((first, _, _)) = order_first(state, uuid) else {
        return false;
    };
    let (w, cur) = bot_link(state, uuid);
    if first.is_empty() {
        return w == "up";
    }
    w == "up" && !cur.is_empty() && cur != first
}

fn order_unplaced(state: &HubState, uuid: &str) -> bool {
    order_first(state, uuid).is_some_and(|f| f.0.is_empty())
}

fn rebalance_up_count(state: &HubState) -> usize {
    order_bots(state)
        .iter()
        .filter(|u| bot_link(state, u).0 == "up")
        .count()
}

/// The driver: the bots off their first server, moved in waves of at most
/// REBALANCE_WAVE_MAX (and a quarter of the bots up), one per origin; the
/// next wave when every bot of the last is up on its first again (or
/// REBALANCE_WAVE_WAIT) and a pace gap has passed.  Only the hub where it
/// was typed drives it; it ends there with that hub.
pub fn rebalance_tick(state: &mut HubState, now: i64) {
    if !state.rebalance.active {
        return;
    }
    let gap = net_get(state, POOL_DEFAULT_NET).0.pace_gap;
    if !state.rebalance.wave.is_empty() {
        // back = up on its first server again (an unplaced bot: off IRC)
        let back = state.rebalance.wave.iter().all(|u| {
            !rebalance_off_first(state, u)
                && (bot_link(state, u).0 == "up" || order_unplaced(state, u))
        });
        let since = now - state.rebalance.wave_at;
        // after bots left, the orders that open up need a recompute and a push
        let settle = if state.rebalance.leave_wave {
            ORDER_SETTLE_AFTER_LEAVE
        } else {
            2
        };
        if since < i64::from(gap) || since < settle || (!back && since < REBALANCE_WAVE_WAIT) {
            return;
        }
        state.rebalance.wave.clear();
    }
    let ids = order_bots(state);
    let size = (rebalance_up_count(state) / 4).clamp(1, REBALANCE_WAVE_MAX);
    let mut origins: Vec<String> = Vec::new();
    let mut wave: Vec<String> = Vec::new();
    // unplaced bots leave first (they free the room the others move into;
    // leaving is no connect burst, so any number per host); then the moves
    state.rebalance.leave_wave = false;
    for pass in 0..2 {
        if !wave.is_empty() {
            break;
        }
        for u in &ids {
            if wave.len() >= size {
                break;
            }
            if !rebalance_off_first(state, u) || (pass == 0) != order_unplaced(state, u) {
                continue;
            }
            // moved once and still off: its first is not taking it
            if state.rebalance.done.contains(u) {
                continue;
            }
            let org = bot_origin(state, u);
            if pass == 1 && !org.is_empty() && origins.contains(&org) {
                continue;
            }
            origins.push(org);
            wave.push(u.clone());
            state.rebalance.leave_wave = pass == 0;
        }
    }
    if wave.is_empty() {
        let rb = &state.rebalance;
        crate::hlog_info!(
            "[POOL] Rebalance by {} done: {} bot{} moved in {} wave{}\n",
            rb.by,
            rb.moved,
            if rb.moved == 1 { "" } else { "s" },
            rb.waves,
            if rb.waves == 1 { "" } else { "s" }
        );
        state.rebalance.active = false;
        return;
    }
    for u in &wave {
        let who = state.who('b', u);
        if state.rebalance.leave_wave {
            crate::hlog_info!(
                "[POOL] Rebalance wave {}: taking {who} off IRC (unplaced under maxperhost)\n",
                state.rebalance.waves + 1
            );
        } else {
            crate::hlog_info!(
                "[POOL] Rebalance wave {}: moving {who} to its first server\n",
                state.rebalance.waves + 1
            );
        }
        bot_move(state, u);
        if state.rebalance.done.len() < MAX_BOTS {
            state.rebalance.done.push(u.clone());
        }
    }
    state.rebalance.moved += wave.len() as i64;
    state.rebalance.waves += 1;
    state.rebalance.wave = wave;
    state.rebalance.wave_at = now;
}

/// hub_pool_view_text(): the view text (E| lines) for the console.
pub fn view_text(state: &HubState) -> Option<String> {
    view_build(state)
}

/// hub_pool_link_counts(): bots up on IRC (local, then roster rows not
/// already counted), and of those the ones whose link maps to a pool entry
/// (network show: why no name was learned yet).  Returns (up, on_pool).
pub fn link_counts(state: &HubState) -> (usize, usize) {
    let cap = MAX_BOT_ROSTER + MAX_BOTS;
    let mut seen: Vec<&str> = Vec::new();
    let (mut up, mut on_pool) = (0, 0);
    for c in &state.clients {
        if c.typ != ClientType::Bot || !c.authenticated || c.retiring {
            continue;
        }
        if seen.len() < cap {
            seen.push(&c.id);
        }
        if c.bot_irc_link != "up" {
            continue;
        }
        up += 1;
        on_pool += usize::from(!c.bot_irc_entry.is_empty());
    }
    for r in &state.roster {
        if seen.contains(&r.bot_uuid.as_str()) {
            continue;
        }
        if seen.len() < cap {
            seen.push(&r.bot_uuid);
        }
        if r.irc_link != "up" {
            continue;
        }
        up += 1;
        on_pool += usize::from(!r.irc_entry.is_empty());
    }
    (up, on_pool)
}

/// hub_pool_idle_bots(): bots idle for want of a server (local bots, then
/// roster rows of bots not already counted).
pub fn idle_bots(state: &HubState) -> usize {
    let cap = MAX_BOT_ROSTER + MAX_BOTS;
    let mut seen: Vec<&str> = Vec::new();
    let mut n = 0;
    for c in &state.clients {
        if c.typ != ClientType::Bot || !c.authenticated || c.retiring {
            continue;
        }
        if seen.len() < cap {
            seen.push(&c.id);
        }
        n += usize::from(c.bot_irc_link == "idle");
    }
    for r in &state.roster {
        if seen.contains(&r.bot_uuid.as_str()) {
            continue;
        }
        if seen.len() < cap {
            seen.push(&r.bot_uuid);
        }
        n += usize::from(r.irc_link == "idle");
    }
    n
}

/// hub_pool_find(): the stored entry an admin names: a uuid, or host[:port]
/// in POOL_DEFAULT_NET (with no port, host:POOL_DEFAULT_PORT first, else the
/// only entry of that host).
pub fn find(state: &HubState, what: &str) -> Option<PoolSrv> {
    if what.len() == POOL_UUID_LEN
        && let Some(s) = srv_get(state, what)
    {
        return Some(s);
    }
    let (host, port) = pool_rec::hostport_parse(what)?;
    if let Some(uuid) = pool_rec::srv_uuid(POOL_DEFAULT_NET, &host, port)
        && let Some(s) = srv_get(state, &uuid)
    {
        return Some(s);
    }
    let typed_port = if what.starts_with('[') {
        what.contains("]:")
    } else {
        what.contains(':')
    };
    if typed_port {
        return None;
    }
    let mut hits = state
        .global_entries
        .iter()
        .filter(|e| e.key == "S")
        .filter_map(|e| pool_rec::srv_parse(&e.value))
        .filter(|s| !s.deleted && s.host.eq_ignore_ascii_case(&host));
    let one = hits.next()?;
    hits.next().is_none().then_some(one)
}

/// The stats `pool` record's state counts (hub_logic.c's stats block).
pub fn counts(state: &HubState) -> crate::stats::PoolCounts {
    let mut c = crate::stats::PoolCounts::default();
    for s in state
        .global_entries
        .iter()
        .filter(|e| e.key == "S")
        .filter_map(|e| pool_rec::srv_parse(&e.value))
        .filter(|s| !s.deleted)
    {
        c.servers += 1;
        c.wrongnet += usize::from(s.state == PoolState::WrongNet);
    }
    c.usable = storage::pool_eligible_count(state, POOL_DEFAULT_NET);
    c.idle = idle_bots(state);
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strikes_evict_by_newest_strike() {
        // HP-4: slot 0 of a busy record is cleared while its other slots are fresh
        let mut st: Vec<PoolStrikes> = (0..4).map(|_| PoolStrikes::default()).collect();
        for (i, p) in st.iter_mut().enumerate() {
            p.uuid = format!("u{i}");
            p.bot[1] = "b".to_string();
            p.at[1] = 100 + i as i64 * 10;
        }
        st[0].at[1] = 500; // record 0 is the freshest, though its slot 0 is empty
        let n = strikes_for(&mut st, "new");
        assert_eq!(n.uuid, "new");
        assert!(st.iter().any(|p| p.uuid == "u0"), "freshest record kept");
        assert!(!st.iter().any(|p| p.uuid == "u1"), "oldest record evicted");
    }

    #[test]
    fn consts_mirror_pool_rec() {
        assert_eq!(POOL_N_LINE_MAX_CFG, pool_rec::POOL_N_LINE_MAX);
        assert_eq!(POOL_S_LINE_MAX_CFG, pool_rec::POOL_S_LINE_MAX);
        assert_eq!(POOL_R_LINE_MAX_CFG, pool_rec::POOL_R_LINE_MAX);
        assert_eq!(POOL_IU_LINES_MAX_CFG, pool_rec::POOL_IU_LINES_MAX);
        assert_eq!(POOL_VIEW_LINE_MAX, POOL_UUID_LEN + 32);
    }

    const VEC_SRV: [(&str, i32, i32); 3] = [
        ("11111111-0000-8000-8000-000000000001", 1, 0),
        ("22222222-0000-8000-8000-000000000002", 2, 0),
        ("33333333-0000-8000-8000-000000000003", 1, 1),
    ];
    const VEC_BOTS: [(&str, &str); 9] = [
        ("a0000000-0000-4000-8000-000000000001", "host-a"),
        ("a0000000-0000-4000-8000-000000000002", "host-a"),
        ("a0000000-0000-4000-8000-000000000003", "host-a"),
        ("a0000000-0000-4000-8000-000000000008", "host-a"),
        ("a0000000-0000-4000-8000-000000000009", "host-a"),
        ("b0000000-0000-4000-8000-000000000004", "host-b"),
        ("b0000000-0000-4000-8000-000000000005", "host-b"),
        ("c0000000-0000-4000-8000-000000000006", ""),
        ("c0000000-0000-4000-8000-000000000007", ""),
    ];

    /// (slot, order) per VEC_BOTS bot from hub_pool.c's ord_compute (a C
    /// harness built from the file, 2026-11-30), at maxperhost `mph`.
    fn order_vs_c(mph: i32, want: &[(usize, &[usize])]) {
        let srv: Vec<OrdSrv> = VEC_SRV
            .iter()
            .map(|(u, w, m)| OrdSrv {
                uuid: (*u).into(),
                weight: *w,
                max: *m,
            })
            .collect();
        let mut bots: Vec<OrdBot> = VEC_BOTS
            .iter()
            .map(|(u, o)| OrdBot {
                uuid: (*u).into(),
                origin: (*o).into(),
                src: String::new(),
                seat: None,
                first: None,
                rk: Vec::new(),
                pos: Vec::new(),
                struck: vec![false; srv.len()],
            })
            .collect();
        ord_compute(&srv, &mut bots, mph);
        for (b, (slot, order)) in want.iter().enumerate() {
            let got = (0..b)
                .filter(|&x| {
                    bots[b].first.is_some()
                        && ord_siblings(&bots[x], &bots[b])
                        && bots[x].first == bots[b].first
                })
                .count();
            assert_eq!(
                (got, bots[b].pos.as_slice()),
                (*slot, *order),
                "bot {b} at maxperhost {mph}"
            );
        }
    }

    #[test]
    fn order_compute_matches_c() {
        order_vs_c(
            0,
            &[
                (0, &[1, 0, 2]),
                (0, &[2, 1, 0]),
                (0, &[0, 2, 1]),
                (1, &[1, 2, 0]),
                (2, &[1, 0, 2]),
                (0, &[1, 0, 2]),
                (0, &[0, 1, 2]),
                (0, &[1, 0, 2]),
                (0, &[0, 1, 2]),
            ],
        );
        // maxperhost 1: host-a's five bots on three servers, two unplaced;
        // a placed bot's order holds no server another of its host has first
        order_vs_c(
            1,
            &[
                (0, &[1]),
                (0, &[2]),
                (0, &[0]),
                (0, &[]),
                (0, &[]),
                (0, &[1, 2]),
                (0, &[0, 2]),
                (0, &[1, 0, 2]),
                (0, &[1, 0, 2]),
            ],
        );
    }

    #[test]
    fn order_refresh_debounces_and_writes_r_lines() {
        let mut s = HubState::default();
        let su: Vec<String> = ["irc1.x.net", "irc2.x.net", "irc3.x.net"]
            .iter()
            .map(|h| {
                let u = pool_rec::srv_uuid("main", h, 6667).unwrap();
                let v = format!("{u}|main|{h}|6667|1|0|ok||add");
                assert!(storage::put_record(&mut s, "S", &v, 100));
                u
            })
            .collect();
        for (i, (u, _)) in VEC_BOTS.iter().enumerate().take(5) {
            s.bots.push(crate::state::BotConfig {
                uuid: (*u).into(),
                entries: vec![crate::state::ConfigEntry {
                    key: "h".into(),
                    value: format!("tnbot{i}!~tnbot{i}@Host.Example"),
                    ..Default::default()
                }],
                is_active: true,
                last_sync_time: 0,
            });
        }
        order_tick(&mut s, 1000); // input seen
        assert!(s.pool_order.orders.is_empty());
        order_tick(&mut s, 1001); // still inside the debounce
        assert!(s.pool_order.orders.is_empty());
        order_tick(&mut s, 1002);
        assert_eq!(s.pool_order.orders.len(), 5);
        assert!(s.bot_config_pending);
        // five bots of one host, three servers: bots that share a first
        // server are slot k of m, m = how many share it
        let got: Vec<(String, i32, i32)> = VEC_BOTS[..5]
            .iter()
            .map(|(u, _)| order_first(&s, u).unwrap())
            .collect();
        for (f, slot, slots) in &got {
            let m = got.iter().filter(|g| g.0 == *f).count() as i32;
            assert_eq!(*slots, m);
            assert!(*slot < *slots);
        }
        assert_eq!(got.iter().filter(|g| g.2 == 1).count(), 1);
        let firsts: i64 = su.iter().map(|u| order_first_count(&s, u)).sum();
        assert_eq!(firsts, 5);
        let p = storage::generate_bot_payload(&s, VEC_BOTS[0].0);
        let r = format!("R|{}|0\n", order_line(&s, VEC_BOTS[0].0).unwrap());
        // U| (2.5.7 HP-1) right after its R|: placed; no I| while not linked
        assert!(p.contains(&format!("{r}U|0|0\n")), "{p}");
        assert!(!p.contains("\nI|"));
        // I| (2.5.7 PL-2): linked here, from a TEST-NET address (no FCrDNS
        // name) with an IRC source, IPv4-mapped source canonical
        let mut c = crate::state::HubClient::new_detached(9, "203.0.113.7", MAX_BUFFER);
        c.typ = ClientType::Bot;
        c.authenticated = true;
        c.id = VEC_BOTS[0].0.into();
        c.bot_irc_src = "::ffff:198.51.100.4".into();
        s.clients.push(c);
        let p = storage::generate_bot_payload(&s, VEC_BOTS[0].0);
        assert!(
            p.contains("\nI|203.0.113.7|-|198.51.100.4|-|-|-|0\n"),
            "{p}"
        );
        // loopback link: the hub's public address
        s.clients[0].ip = "127.0.0.1".into();
        s.public_ip = "192.0.2.1".into();
        s.clients[0].bot_irc_src.clear();
        let p = storage::generate_bot_payload(&s, VEC_BOTS[0].0);
        assert!(p.contains("\nI|192.0.2.1|-|-|-|-|-|0\n"), "{p}");
        // PL-2 private / link-local link: the hub's public ip too, the
        // private ip kept (an ircd on the same LAN sees that one)
        s.clients[0].ip = "192.168.7.9".into();
        let p = storage::generate_bot_payload(&s, VEC_BOTS[0].0);
        assert!(p.contains("\nI|192.168.7.9|-|-|-|192.0.2.1|-|0\n"), "{p}");
        s.clients[0].ip = "::ffff:100.64.0.9".into();
        let p = storage::generate_bot_payload(&s, VEC_BOTS[0].0);
        assert!(p.contains("\nI|100.64.0.9|-|-|-|192.0.2.1|-|0\n"), "{p}");
        // ... and without a public ip known: as loopback, the link ip alone
        s.public_ip.clear();
        let p = storage::generate_bot_payload(&s, VEC_BOTS[0].0);
        assert!(p.contains("\nI|100.64.0.9|-|-|-|-|-|0\n"), "{p}");
        s.public_ip = "192.0.2.1".into();
        s.clients[0].retiring = true;
        assert!(addr_value(&s, VEC_BOTS[0].0).is_none());
        s.clients.clear();
        // same input: no recompute counts as a change
        s.bot_config_pending = false;
        order_tick(&mut s, 1010);
        assert!(!s.bot_config_pending);
    }

    #[test]
    fn origin_v4_v6_name() {
        assert_eq!(ord_origin("a!b@1.2.3.4"), "1.2.3.4");
        assert_eq!(ord_origin("a!b@2001:DB8:1:2:3::9"), "2001:db8:1:2::/64");
        assert_eq!(ord_origin("a!b@Host.Example"), "host.example");
        assert_eq!(ord_origin("a!b"), "");
        // the IRC source: IPv4 as is, IPv6 as its /64, else nothing
        assert_eq!(ord_addr_key("10.0.0.7"), "10.0.0.7");
        assert_eq!(ord_addr_key("2001:db8:1:2::77"), "2001:db8:1:2::/64");
        assert_eq!(ord_addr_key("host.example"), "");
        // siblings by the address they dial IRC from, before any h| mask
        let mk = |o: &str, s: &str| OrdBot {
            uuid: String::new(),
            origin: o.into(),
            src: s.into(),
            seat: None,
            first: None,
            rk: Vec::new(),
            pos: Vec::new(),
            struck: Vec::new(),
        };
        assert!(ord_siblings(
            &mk("", "10.0.0.7"),
            &mk("h.example", "10.0.0.7")
        ));
        assert!(ord_siblings(
            &mk("h.example", "10.0.0.7"),
            &mk("h.example", "10.0.0.8")
        ));
        assert!(!ord_siblings(
            &mk("a.example", "10.0.0.7"),
            &mk("b.example", "10.0.0.8")
        ));
        assert!(!ord_siblings(&mk("", ""), &mk("", "")));
    }

    #[test]
    fn struck_server_leaves_the_reporters_order() {
        let srv: Vec<OrdSrv> = VEC_SRV
            .iter()
            .map(|(u, _, _)| OrdSrv {
                uuid: (*u).into(),
                weight: 1,
                max: 0,
            })
            .collect();
        let mk = |struck: Vec<bool>| OrdBot {
            uuid: VEC_BOTS[0].0.into(),
            origin: "1.2.3.4".into(),
            src: String::new(),
            seat: None,
            first: None,
            rk: Vec::new(),
            pos: Vec::new(),
            struck,
        };
        let mut free = vec![mk(vec![false; srv.len()])];
        ord_compute(&srv, &mut free, 0);
        let first = free[0].first.expect("placed");
        assert_eq!(free[0].pos.len(), srv.len());
        // the bot reported its first wrong: the next server leads, that one is gone
        let mut st = vec![false; srv.len()];
        st[first] = true;
        let mut hit = vec![mk(st)];
        ord_compute(&srv, &mut hit, 0);
        assert_ne!(hit[0].first, Some(first));
        assert!(!hit[0].pos.contains(&first));
        assert_eq!(hit[0].pos.len(), srv.len() - 1);
        assert_eq!(hit[0].first, Some(free[0].pos[1]));
    }

    #[test]
    fn maxperhost_caps_firsts_and_orders() {
        let srv: Vec<OrdSrv> = VEC_SRV
            .iter()
            .map(|(u, _, _)| OrdSrv {
                uuid: (*u).into(),
                weight: 1,
                max: 0,
            })
            .collect();
        let mk = |n: usize| -> Vec<OrdBot> {
            VEC_BOTS[..n]
                .iter()
                .map(|(u, _)| OrdBot {
                    uuid: (*u).into(),
                    origin: "1.2.3.4".into(),
                    src: String::new(),
                    seat: None,
                    first: None,
                    rk: Vec::new(),
                    pos: Vec::new(),
                    struck: vec![false; srv.len()],
                })
                .collect()
        };
        // five bots of one host on three servers, maxperhost 1: three placed
        // on three different servers, two unplaced with empty orders
        let mut bots = mk(5);
        ord_compute(&srv, &mut bots, 1);
        let firsts: Vec<usize> = bots.iter().filter_map(|b| b.first).collect();
        assert_eq!(firsts.len(), 3);
        let mut d = firsts.clone();
        d.sort_unstable();
        d.dedup();
        assert_eq!(d.len(), 3);
        assert!(
            bots.iter()
                .filter(|b| b.first.is_none())
                .all(|b| b.pos.is_empty())
        );
        // each placed bot's order holds its first only: the others are full
        for b in bots.iter().filter(|b| b.first.is_some()) {
            assert_eq!(b.pos.len(), 1);
        }
        assert_eq!(ord_need(&bots, 3), 2);
        // maxperhost 2: everyone placed, no server first of more than two
        let mut bots = mk(5);
        ord_compute(&srv, &mut bots, 2);
        assert!(bots.iter().all(|b| b.first.is_some()));
        for s in 0..3 {
            assert!(bots.iter().filter(|b| b.first == Some(s)).count() <= 2);
        }
        // a sibling seated on a bot's first keeps it out of what it may dial
        let mut bots = mk(2);
        ord_compute(&srv, &mut bots, 1);
        let f0 = bots[0].first.unwrap();
        bots[1].seat = Some(f0);
        assert!(!ord_seat_ok(&bots, 0, f0, 1));
        assert!(ord_seat_ok(&bots, 0, f0, 0));
    }

    #[test]
    fn report_fields_shape() {
        assert_eq!(
            report_fields("a|b|c|d", 100, 4),
            Some(vec!["a", "b", "c", "d"])
        );
        assert!(report_fields("a|b|c", 100, 4).is_none());
        assert!(report_fields("a|b|c|d|e", 100, 4).is_none());
        assert!(report_fields("a|b|c|d", 7, 4).is_none());
    }

    #[test]
    fn strikes_count_distinct_bots() {
        let mut s = HubState::default();
        assert_eq!(strike(&mut s, "u1", "bot1", 100), (1, true));
        assert_eq!(strike(&mut s, "u1", "bot1", 101), (1, false));
        assert_eq!(strike(&mut s, "u1", "bot2", 102), (2, true));
        // past the window the old strike is gone
        assert_eq!(
            strike(&mut s, "u1", "bot3", 102 + POOL_STRIKE_WINDOW + 1),
            (1, true)
        );
        strikes_clear(&mut s, "u1");
        assert_eq!(strike(&mut s, "u1", "bot1", 5000), (1, true));
    }
}
