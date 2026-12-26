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
    self, POOL_AUTO_TS, POOL_DEFAULT_NET, POOL_NET_ID_MAX, POOL_NET_NAME_MAX,
    POOL_TLS_DEFAULT_PORT, POOL_UUID_LEN, PoolNet, PoolSrv, PoolState, PoolTls, PoolTlsMode,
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

/// True when there was a strike entry to clear.
pub fn strikes_clear(state: &mut HubState, uuid: &str) -> bool {
    let mut any = false;
    for p in state.pool_strikes.iter_mut().filter(|p| p.uuid == uuid) {
        *p = PoolStrikes::default();
        any = true;
    }
    if any {
        order_touch(state);
    }
    any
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
    if pool_rec::tls_kind_ok(kind) {
        // 2.5.7 certificate-check report: its own path
        // a bot's own frame has network empty and no id: this hub makes one; a
        // peer's forward carries the id in the network field
        let peer_id = if local { None } else { Some(network) };
        tls_report_apply(state, from_fd, local, bot, who, &s, kind, server, peer_id);
        return;
    }
    let (mut net, _) = net_get(state, &s.net_id);

    if kind == "ok" {
        if network.is_empty() {
            return;
        }
        if local && net.name.is_empty() {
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
        // the strikes were flooded to every hub, so the clear is too (a hub with
        // none left has nothing to pass on: that ends it)
        if pool_rec::net_matches(&net, network) && strikes_clear(state, uuid) {
            strike_forward(state, from_fd, bot, uuid, kind, network, server);
        }
        return;
    }
    if kind == "linked" {
        // NETWORK= is not ours, but a trusted bot on a verified server proved
        // the link (ircbot pool::netproof_*): usable, and the admin is told
        // how to make it plain.  Noted once per name, never a strike.
        if network.is_empty() || pool_rec::net_matches(&net, network) {
            return;
        }
        if strikes_clear(state, uuid) {
            strike_forward(state, from_fd, bot, uuid, kind, network, server);
        }
        if local && !linked_noted(state, uuid, network) {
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
    if !srv_put(state, &s) {
        // keep the strikes so the next report retries; say so once per new
        // strike, not on every repeat of a permanent failure
        if added {
            crate::hlog_warning!(
                "[POOL] Could not store the wrong-network flag for server {} ({uuid}); will retry on the next report\n",
                s.host
            );
        }
        return;
    }
    crate::stats::pool_flagged();
    crate::hlog_warning!(
        "[POOL] Server {} ({uuid}) flagged wrong network: NETWORK={}, expected {} ({n} bot{}); 'server clear' or a network alias undoes it\n",
        s.host,
        if network.is_empty() { "none" } else { network },
        net.name,
        if n == 1 { "" } else { "s" }
    );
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
    let Some(f) =
        report_fields(payload, 64 + POOL_UUID_LEN + POOL_NET_NAME_MAX + 320, 5).filter(|f| {
            crate::access::uuid_shape(f[0])
                && report_shape_ok(f[1], f[3], f[4])
                && (!pool_rec::tls_kind_ok(f[2]) || tls_rpt_id_ok(f[3]))
        })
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

/// hub_pool_irc_link(): CMD_BOT_IRC_LINK, `net|entry|link|network|why`:
/// store the bot's link state; true when it changed.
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
    // every up report, not only a changed one: the entry or the network name may
    // have been missing the first time
    if !ent.is_empty() && !net.is_empty() && f[2] == "up" {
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

/// A payload is read lossily here (bad bytes become U+FFFD); the C hub drops a
/// name that is ill-formed UTF-8 or holds U+FFFD, so both leave that entry out
/// (`chan_state_clean`) and never hold different text.
fn name_utf8_ok(s: &[u8]) -> bool {
    !s.windows(3).any(|w| w == [0xef, 0xbf, 0xbd])
}

/// CMD_BOT_CHAN_STATE / j|: every token well formed or the list is refused whole.
/// A name that is not UTF-8 is well formed here; `chan_state_clean` drops it.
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

/// hub_chan_state_clean(): a `chan_state_ok` list without the entries whose
/// channel name is not UTF-8 (CL-12), so C and Rust hubs hold the same text.
/// "~N" (channels not listed) stays as it is.
pub fn chan_state_clean(s: &str) -> String {
    let mut out = String::new();
    for t in s.split(',') {
        let tb = t.as_bytes();
        let name: &[u8] = match tb.first() {
            Some(b'-') => &tb[1..tb.iter().position(|&c| c == b':').unwrap_or(1).max(1)],
            Some(b'@' | b'%') => &tb[1..],
            Some(b'+') if tb.len() > 2 && b"#&+!".contains(&tb[1]) => &tb[1..],
            _ => tb,
        };
        if tb.first() == Some(&b'~') || name_utf8_ok(name) {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(t);
        }
    }
    out
}

/// hub_bot_chan_state(): keep a bot's channel list; true when it changed.
pub fn bot_chan_state(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let c = &state.clients[ci];
    if c.typ != ClientType::Bot || !c.authenticated || !chan_state_ok(payload) {
        return false;
    }
    let clean = chan_state_clean(payload);
    if c.bot_chan_state == clean {
        return false;
    }
    state.clients[ci].bot_chan_state = clean;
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

/// One authoritative IRC-link row per bot uuid: this hub's own bot, else the
/// newest roster row (a later row wins a tie).  Every view of the load (the
/// console list, the up/idle counts) reads this selection, filtered after.
struct LinkRow<'a> {
    uuid: &'a str,
    link: &'a str,
    entry: &'a str,
    server: &'a str,
    at: i64,
    local: bool,
}

fn link_rows(state: &HubState) -> Vec<LinkRow<'_>> {
    let cap = MAX_BOT_ROSTER + MAX_BOTS;
    let now = crate::cstr::now();
    let mut rows: Vec<LinkRow> = Vec::new();
    for c in &state.clients {
        if c.typ != ClientType::Bot || !c.authenticated || c.retiring || c.superseded {
            continue;
        }
        if rows.len() < cap && !rows.iter().any(|r| r.uuid == c.id) {
            rows.push(LinkRow {
                uuid: &c.id,
                link: &c.bot_irc_link,
                entry: &c.bot_irc_entry,
                server: &c.bot_server,
                at: now,
                local: true,
            });
        }
    }
    for r in &state.roster {
        let row = LinkRow {
            uuid: &r.bot_uuid,
            link: &r.irc_link,
            entry: &r.irc_entry,
            server: &r.server,
            at: r.reported_at,
            local: false,
        };
        if let Some(i) = rows.iter().position(|x| x.uuid == r.bot_uuid) {
            if !rows[i].local && r.reported_at >= rows[i].at {
                rows[i] = row;
            }
        } else if rows.len() < cap {
            rows.push(row);
        }
    }
    rows
}

/// The view text; None when it would not fit.
fn view_build(state: &HubState) -> Option<String> {
    let vcap = MAX_BOT_ROSTER + MAX_BOTS;
    let mut v: Vec<ViewBot> = Vec::new();
    for r in link_rows(state).iter().filter(|r| !r.link.is_empty()) {
        view_add(&mut v, vcap, r.uuid, r.entry, r.link, r.server, r.at);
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
/// s the first unapplied change may wait at most (CL-10).
const ORDER_MAXWAIT: i64 = 15;
/// s between full looks with no event at all (HP-3).
const ORDER_BACKSTOP: i64 = 1800;
/// s the server and bot set holds still before an unset maxperhost is written.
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
    /// monotonic ms of the last input change: a wall-clock step must not
    /// hold a recompute (C `g_order_input_ms`)
    input_ms: i64,
    /// false = never: the monotonic clock can be small after boot
    input_set: bool,
    /// M-24: when the server set and the bot set last changed, monotonic s
    /// (0 = not yet seen), and the set's signature
    set_at: i64,
    set_sig: u64,
    /// a unit test sets it: milliseconds standing in for the monotonic clock
    mono_force_ms: i64,
    /// C `g_order_dirty` inverted (a fresh state is dirty).
    clean: bool,
    /// monotonic ms of the first change not yet applied (C `g_order_dirty_ms`)
    dirty_ms: i64,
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

#[derive(Clone)]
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
/// anything else.  A loopback address (a hub that does not know its public
/// address) names no host across hubs: it is told apart per hub (`hub` is the
/// uuid of the hub that sees the bot).
fn ord_addr_key(ip: &str, hub: &str) -> String {
    if crate::addr::ip_is_loopback(ip) {
        return format!("loopback@{}", hub.chars().take(8).collect::<String>());
    }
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
        return ord_addr_key(
            if c.bot_irc_src.is_empty() {
                state.bot_addr(c)
            } else {
                &c.bot_irc_src
            },
            &state.hub_uuid,
        );
    }
    let mut out = String::new();
    let mut at = 0;
    for r in &state.roster {
        if r.bot_uuid != bot_uuid || r.reported_at < at {
            continue;
        }
        at = r.reported_at;
        out = ord_addr_key(if r.src.is_empty() { &r.ip } else { &r.src }, &r.hub_uuid);
    }
    out
}

fn ord_group_key(bot: &OrdBot, group: usize) -> &str {
    if group == 0 { &bot.origin } else { &bot.src }
}

/// The maxperhost an unset network gets: the least that places every bot,
/// the most bots of one origin over the usable servers rounded up, 1 at
/// least.
fn ord_need(bots: &[OrdBot], ns: usize) -> i32 {
    let mut need = 1usize;
    if ns == 0 {
        return 1;
    }
    for group in 0..2 {
        for bot in bots {
            let key = ord_group_key(bot, group);
            if key.is_empty() {
                continue;
            }
            let count = bots
                .iter()
                .filter(|other| ord_group_key(other, group) == key)
                .count();
            need = need.max(count.div_ceil(ns));
        }
    }
    need.min(pool_rec::POOL_MAX_MAX as usize) as i32
}

fn ord_auto(state: &HubState) -> bool {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("IRCHUB_TEST_POOL_MPH").is_some() {
        return false;
    }
    state.maxperhost_ts == 0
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
    for bot in bots.iter().filter(|b| b.first.is_none()) {
        c.unplaced += 1;
        if bot.origin.is_empty() && bot.src.is_empty() {
            c.unplaced_nohost += 1;
        }
    }
    // Host and source groups overlap but are not equivalence classes.
    for group in 0..2 {
        for (b, bot) in bots.iter().enumerate() {
            let label = ord_group_key(bot, group);
            if label.is_empty()
                || bots[..b]
                    .iter()
                    .any(|other| ord_group_key(other, group) == label)
            {
                continue;
            }
            let count = bots
                .iter()
                .filter(|other| ord_group_key(other, group) == label)
                .count() as i64;
            let unpl = bots
                .iter()
                .filter(|other| ord_group_key(other, group) == label && other.first.is_none())
                .count() as i64;
            if (count > ns as i64 || unpl > 0)
                && c.hosts.len() < MPH_HOSTS_MAX
                && !c
                    .hosts
                    .iter()
                    .any(|h| h.origin == label && h.bots == count && h.unplaced == unpl)
            {
                c.hosts.push(CapHost {
                    origin: label.into(),
                    bots: count,
                    unplaced: unpl,
                    servers: ns as i64,
                });
            }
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

/// The monotonic clock in ms (a test may force it).
fn ord_mono_ms(state: &HubState) -> i64 {
    if state.pool_order.mono_force_ms != 0 {
        state.pool_order.mono_force_ms
    } else {
        crate::cstr::mono_ms()
    }
}

/// C `ord_mono_s`: the monotonic clock in seconds.
fn ord_mono_s(state: &HubState) -> i64 {
    ord_mono_ms(state) / 1000
}

/// C `ord_set_sig`: servers and bots by uuid only (not seats, strikes,
/// weights), order independent.
fn ord_set_sig(srv: &[OrdSrv], bots: &[OrdBot]) -> u64 {
    let mut x = 0u64;
    for s in srv {
        x ^= fnv64(fnv64(14695981039346656037, "s"), &s.uuid);
    }
    for b in bots {
        x ^= fnv64(fnv64(14695981039346656037, "b"), &b.uuid);
    }
    x ^ ((srv.len() as u64) << 32) ^ (bots.len() as u64)
}

/// C `ord_set_note`.
fn ord_set_note(os: &mut OrderState, sig: u64, mono_s: i64) {
    if os.set_at == 0 || sig != os.set_sig {
        os.set_sig = sig;
        os.set_at = if mono_s != 0 { mono_s } else { 1 };
    }
}

/// An unset maxperhost, once the server set and the bot set have held still
/// for MPH_SETTLE (monotonic): stamped at the value that places every bot,
/// worked out without the servers a bot has only struck (a reported-wrong
/// server is a passing state), so later bots do not raise it.  Stamped
/// POOL_AUTO_TS like the automatic TLS value: an admin's value, set at any
/// time, is newer and always wins.  Once stored it stays.
fn ord_mph_settle(state: &mut HubState, mono_s: i64, srv: &[OrdSrv], bots: &[OrdBot]) {
    let (ns, nb) = (srv.len(), bots.len());
    if !ord_auto(state)
        || ns == 0
        || nb == 0
        || state.pool_order.caps.unplaced != 0
        || state.pool_order.set_at == 0
        || mono_s - state.pool_order.set_at < MPH_SETTLE
    {
        return;
    }
    let mut clean: Vec<OrdBot> = bots.to_vec();
    for b in &mut clean {
        b.struck.iter_mut().for_each(|x| *x = false);
    }
    let mut need = ord_need(&clean, ns);
    loop {
        ord_compute(srv, &mut clean, need);
        if clean.iter().all(|b| b.first.is_some()) {
            break;
        }
        if need >= pool_rec::POOL_MAX_MAX {
            return;
        }
        need += 1;
    }
    if !crate::revoke::gsetting_set_auto(state, "maxperhost", need) {
        return;
    }
    state.pool_order.caps.mph_set = true;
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
    let mono_ms = ord_mono_ms(state);
    let mono_s = mono_ms / 1000;
    let os = &mut state.pool_order;
    ord_set_note(os, ord_set_sig(&inp.srv, &inp.bots), mono_s);
    // CL-10: a change that never holds still for ORDER_DEBOUNCE must not keep
    // the orders stale for ever: ORDER_MAXWAIT s after the first unapplied
    // change the recompute runs anyway.
    let force = os.input_set && !os.clean && mono_ms - os.dirty_ms >= ORDER_MAXWAIT * 1000;
    if inp.digest != os.input {
        if os.clean || !os.input_set {
            os.dirty_ms = mono_ms;
        }
        os.input = inp.digest;
        os.input_ms = mono_ms;
        os.input_set = true;
        os.clean = false;
        if !force {
            return false;
        }
    } else if os.input_set && !force && mono_ms - os.input_ms < ORDER_DEBOUNCE * 1000 {
        return false;
    }
    if os.clean {
        os.caps.mph_set = inp.mph_set;
        ord_mph_settle(state, mono_s, &inp.srv, &inp.bots);
        return false;
    }
    os.clean = true;
    let ns = inp.srv.len();
    let mut next: Vec<OrderOut> = Vec::new();
    if ns > 0 {
        ord_compute(&inp.srv, &mut inp.bots, inp.mph);
        // The independent groups give a lower bound. Verify actual placement
        // before settling an automatic cap.
        if ord_auto(state) {
            while inp.mph < pool_rec::POOL_MAX_MAX && inp.bots.iter().any(|b| b.first.is_none()) {
                inp.mph += 1;
                ord_compute(&inp.srv, &mut inp.bots, inp.mph);
            }
            inp.need = inp.mph;
        }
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
        ord_mph_settle(state, mono_s, &inp.srv, &inp.bots);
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
    tls_tick(state, now); // 2.5.7: the automatic verify, once a run of passes is old enough
    let os = &state.pool_order;
    let settle_due = ord_auto(state)
        && os.caps.servers > 0
        && os.caps.bots > 0
        && os.caps.unplaced == 0
        && os.set_at != 0
        && ord_mono_s(state) - os.set_at >= MPH_SETTLE;
    let mut look = settle_due
        || !os.clean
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
/// empty list when there are no current candidates), None when it has none.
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
    pub queued: i64,
    pub moved: i64,
    pub wave: Vec<String>,
    pub wave_at: i64,
    pub retry_at: i64,
    pub by: String,
    /// requested once: never again this run
    pub done: Vec<String>,
    /// the wave took unplaced bots off IRC (plan §12)
    pub leave_wave: bool,
}

#[derive(PartialEq, Eq)]
enum LocalMove {
    Missing,
    Queued,
    Failed,
}

/// A local queue failure must not be mistaken for an absent bot or a queued move.
fn bot_move_local(state: &mut HubState, uuid: &str) -> LocalMove {
    for ci in state.bot_clients() {
        let c = &state.clients[ci];
        if c.superseded || c.retiring || c.id != uuid {
            continue;
        }
        let id = c.id.clone();
        if let Some(m) = QueuedMsg::new(CMD_BOT_MOVE, Lane::Urgent, id.as_bytes())
            && queue::enqueue(&mut state.clients[ci], m)
        {
            return LocalMove::Queued;
        }
        return LocalMove::Failed;
    }
    LocalMove::Missing
}

fn bot_move_flood(state: &mut HubState, skip: Option<usize>, payload: &str) -> bool {
    let mut sent = false;
    for pi in state.peer_clients() {
        if Some(pi) != skip
            && crate::mesh::peer_version_level(state, pi) == 2
            && queue::send_urgent(&mut state.clients[pi], CMD_BOT_MOVE, payload)
        {
            sent = true;
        }
    }
    sent
}

/// A queued remote request is not a confirmation that its bot moved.
fn bot_move(state: &mut HubState, uuid: &str) -> bool {
    let local = bot_move_local(state, uuid);
    if local != LocalMove::Missing {
        return local == LocalMove::Queued;
    }
    let Some(id) = crate::crypto::gen_uuid_v4() else {
        return false;
    };
    let payload = format!("{id}|{}|{uuid}", crate::cstr::now());
    crate::opflow::forward_seen_check_and_add(state, &id);
    bot_move_flood(state, None, &payload)
}

/// CMD_BOT_MOVE from a peer: our bot moves, else it is passed on.
pub fn peer_bot_move(state: &mut HubState, ci: usize, payload: &str) {
    let f: Vec<&str> = payload.split('|').collect();
    let ok = f.len() == 3
        && !f[0].is_empty()
        && f[0].len() < 64
        && f[1].len() < 24
        && f[2].len() < 64
        && crate::upgrade::plan_field_ok(f[0])
        && crate::cstr::is_uuid(f[2])
        && !f[1].is_empty()
        && f[1].bytes().all(|b| b.is_ascii_digit());
    let ts = if ok { f[1].parse::<i64>().ok() } else { None };
    let Some(ts) = ts else {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] Malformed BOT_MOVE from peer {ip}\n");
        return;
    };
    let age = if ts > 0 { crate::cstr::now() - ts } else { 0 };
    if ts <= 0 || !(-CFG_RESYNC_TTL..=CFG_RESYNC_TTL).contains(&age) {
        return;
    }
    if crate::opflow::forward_seen_check_and_add(state, f[0]) {
        return;
    }
    match bot_move_local(state, f[2]) {
        LocalMove::Missing => {
            bot_move_flood(state, Some(ci), payload);
        }
        LocalMove::Failed => crate::hlog_warning!("[POOL] Could not queue move for {}\n", f[2]),
        LocalMove::Queued => {}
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

fn rebalance_confirmed(state: &HubState, uuid: &str) -> bool {
    let Some((first, _, _)) = order_first(state, uuid) else {
        return false;
    };
    let (link, entry) = bot_link(state, uuid);
    if first.is_empty() {
        return !link.is_empty() && link != "up";
    }
    link == "up" && entry == first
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
    if !state.rebalance.active || now < state.rebalance.retry_at {
        return;
    }
    let gap = net_get(state, POOL_DEFAULT_NET).0.pace_gap;
    if !state.rebalance.wave.is_empty() {
        // back = up on its first server again (an unplaced bot: off IRC)
        let back = state
            .rebalance
            .wave
            .iter()
            .all(|u| rebalance_confirmed(state, u));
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
        state.rebalance.moved += state
            .rebalance
            .wave
            .iter()
            .filter(|u| rebalance_confirmed(state, u))
            .count() as i64;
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
            "[POOL] Rebalance by {} done: {} of {} queued moves confirmed in {} wave{}\n",
            rb.by,
            rb.moved,
            rb.queued,
            rb.waves,
            if rb.waves == 1 { "" } else { "s" }
        );
        state.rebalance.active = false;
        return;
    }
    wave.retain(|u| {
        if !bot_move(state, u) {
            crate::hlog_warning!("[POOL] Could not queue move for {u}\n");
            state.rebalance.retry_at = now + 2;
            return false;
        }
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
        if state.rebalance.done.len() < MAX_BOTS {
            state.rebalance.done.push(u.clone());
        }
        true
    });
    if !wave.is_empty() {
        state.rebalance.queued += wave.len() as i64;
        state.rebalance.waves += 1;
        state.rebalance.wave_at = now;
    }
    state.rebalance.wave = wave;
}

/// hub_pool_view_text(): the view text (E| lines) for the console.
pub fn view_text(state: &HubState) -> Option<String> {
    view_build(state)
}

/// hub_pool_link_counts(): bots up on IRC (one row per bot, `link_rows`), and
/// of those the ones whose link maps to a pool entry (network show: why no
/// name was learned yet).  Returns (up, on_pool).
pub fn link_counts(state: &HubState) -> (usize, usize) {
    let (mut up, mut on_pool) = (0, 0);
    for r in link_rows(state).iter().filter(|r| r.link == "up") {
        up += 1;
        on_pool += usize::from(!r.entry.is_empty());
    }
    (up, on_pool)
}

/// hub_pool_idle_bots(): bots idle for want of a server (one row per bot).
pub fn idle_bots(state: &HubState) -> usize {
    link_rows(state).iter().filter(|r| r.link == "idle").count()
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
    let typed_port = if what.starts_with('[') {
        what.contains("]:")
    } else {
        what.contains(':')
    };
    let mut dead = None;
    if let Some(uuid) = pool_rec::srv_uuid(POOL_DEFAULT_NET, &host, port)
        && let Some(s) = srv_get(state, &uuid)
    {
        // CL-09: a tombstone at the default port (a server moved off it) must
        // not hide the one live entry of that host when no port was typed.
        if !s.deleted || typed_port {
            return Some(s);
        }
        dead = Some(s);
    }
    if typed_port {
        return None;
    }
    let mut hits = state
        .global_entries
        .iter()
        .filter(|e| e.key == "S")
        .filter_map(|e| pool_rec::srv_parse(&e.value))
        .filter(|s| !s.deleted && s.host.eq_ignore_ascii_case(&host));
    match (hits.next(), hits.next()) {
        (Some(one), None) => Some(one),
        _ => dead,
    }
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

// ---- 2.5.7: a server's TLS setting (J|) and the bots' certificate-check reports ----
//
// J| is its own replicated record keyed by the server's uuid (pool_rec); S| is
// untouched.  What a bot saw on its last dial of an entry (the certificate
// verified or not, a plain connect met by a TLS alert) is volatile state here,
// never stored: it feeds the automatic decision, `server list` and the y/N the
// console asks before `tls=verify` on a server whose last check failed.
// C hub_pool.c, rule for rule.

pub const TLS_LAST_NONE: u8 = 0;
pub const TLS_LAST_OK: u8 = 1;
pub const TLS_LAST_BAD: u8 = 2;
pub const TLS_LAST_NOCA: u8 = 3;
pub const TLS_LAST_ERR: u8 = 4;
/// s of passes with no failure before verify is written
const TLS_AUTO_WAIT: i64 = 86400;
/// s a "this port expects TLS" report is shown
const TLS_NEEDS_TTL: i64 = 86400;
const TLS_REPORTS_PER_MIN: i32 = 300;
/// one bot's share of them per minute (DL-24)
const TLS_REPORTS_PER_BOT: i32 = 30;
const TLS_RPT_BOTS: usize = 32;

/// C `tlschk_t`; `HubState::tls_chk` holds MAX_POOL_SERVERS.
#[derive(Clone, Debug, Default)]
pub struct TlsChk {
    uuid: String,
    last: u8,
    reason: String,
    names: String,
    last_at: i64,
    /// start of an unbroken run of passes
    first_ok: i64,
    bad_seen: bool,
    /// the newest "no CA list" report: holds back the automatic verify
    noca_at: i64,
    /// the newest "expects TLS" report
    needs_at: i64,
    /// any report: the eviction order
    touched: i64,
    /// id of the last result report applied
    rpt_id: String,
}

/// The rate window of tls_report_apply (C function statics).
#[derive(Clone, Debug, Default)]
pub struct TlsRate {
    win: i64,
    n: i32,
    /// per local bot (uuid, window start, count): C `per[TLS_RPT_BOTS]`
    per: Vec<(String, i64, i32)>,
    tick_last: i64,
    /// ids of the reports passed on lately (C `g_rpt_ring`, TLS_RPT_RING slots)
    ring: Vec<String>,
    head: usize,
    /// orders this hub's own reports within one second
    counter: u32,
}

// ---- ids of certificate-check reports (2.5.7), the same as the C hub ----
// A hub that takes a report from its own bot gives it an id, "<10 digit
// seconds><4 hex counter><12 hex random>", and sends it on in the network
// field (empty in the bot's frame).  Every hub passes a report on once: an id
// already in the ring is dropped, one outside TLS_RPT_AGE seconds of now is
// dropped.  The id also orders conflicting reports for one server: the larger
// id is the later one.
const TLS_RPT_ID_LEN: usize = 26;
const TLS_RPT_AGE: i64 = 180;
const TLS_RPT_RING: usize = 1800; // >= TLS_REPORTS_PER_MIN * 2 * TLS_RPT_AGE / 60: ids are valid -AGE..+AGE

/// tls_rpt_id_ok().
fn tls_rpt_id_ok(id: &str) -> bool {
    id.len() == TLS_RPT_ID_LEN
        && id
            .bytes()
            .enumerate()
            .all(|(i, c)| c.is_ascii_digit() || (i >= 10 && (b'a'..=b'f').contains(&c)))
}

/// tls_rpt_id_new(): the counter is the caller's.
fn tls_rpt_id_new(now: i64, counter: &mut u32) -> Option<String> {
    let mut r = [0u8; 6];
    if !crate::crypto::random_bytes(&mut r) {
        return None;
    }
    *counter = counter.wrapping_add(1);
    let mut id = format!("{:010}{:04x}", now, *counter & 0xffff);
    for b in r {
        id.push_str(&format!("{b:02x}"));
    }
    Some(id)
}

/// tls_rpt_id_after(): an id this hub makes comes after the one it applied last
/// for that server (its own clock may be some seconds behind the hub that one
/// came from): what its bot says now is the later word.  Seconds and counter go
/// one past `prev`.
fn tls_rpt_id_after(id: &mut String, prev: &str) {
    if !tls_rpt_id_ok(prev) || id.as_bytes() > prev.as_bytes() {
        return;
    }
    let mut secs = prev[..10].parse::<i64>().unwrap_or(0);
    let mut n = u32::from_str_radix(&prev[10..14], 16).unwrap_or(0) + 1;
    if n > 0xffff {
        n = 0;
        secs += 1;
    }
    *id = format!("{secs:010}{n:04x}{}", &id[14..]);
}

/// tls_rpt_id_stale(): an applied id further ahead of the clock than any report
/// may be: this hub's own clock was set back since.  It must not outrank what
/// comes now.
fn tls_rpt_id_stale(id: &str, now: i64) -> bool {
    id.get(..10)
        .and_then(|s| s.parse::<i64>().ok())
        .is_some_and(|s| s - now > TLS_RPT_AGE)
}

/// tls_bad_decide(): the automatic decision after a failed check: no record yet
/// and the TLS default port, so the server is set to noverify.
fn tls_bad_decide(state: &mut HubState, s: &PoolSrv, reason: &str) {
    if s.port != POOL_TLS_DEFAULT_PORT || tls_find_any(state, &s.uuid).is_some() {
        return;
    }
    if tls_auto_write(state, s, PoolTlsMode::Noverify) {
        crate::hlog_warning!(
            "[POOL] {}:{}: certificate NOT verified ({}), tls set to noverify\n",
            s.host,
            s.port,
            if reason.is_empty() {
                "no reason given"
            } else {
                reason
            }
        );
    }
}

impl TlsRate {
    fn seen(&self, id: &str) -> bool {
        self.ring.iter().any(|r| r == id)
    }

    fn remember(&mut self, id: &str) {
        if self.ring.len() < TLS_RPT_RING {
            self.ring.push(id.to_string());
        } else {
            self.ring[self.head] = id.to_string();
        }
        self.head = (self.head + 1) % TLS_RPT_RING;
    }
}

/// What `server list` and the console need of one server's TLS state.
#[derive(Clone, Debug, Default)]
pub struct TlsView {
    /// a live J record
    pub have: bool,
    /// the record's (off when none)
    pub mode: PoolTlsMode,
    pub by_auto: bool,
    /// no record, on the TLS default port
    pub checking: bool,
    /// "", ok, bad, noca, err: the last check
    pub last: &'static str,
    pub reason: String,
    pub names: String,
    pub last_at: i64,
    /// a bot's plain connect got a TLS alert
    pub needs: bool,
    /// start of an unbroken run of passes (0 none)
    pub first_ok: i64,
    /// a real failure was reported
    pub bad_seen: bool,
}

/// hub_pool_tls_reset().
pub fn tls_reset(state: &mut HubState) {
    state.tls_chk = vec![TlsChk::default(); MAX_POOL_SERVERS];
    state.tls_rate.ring.clear();
    state.tls_rate.head = 0;
}

fn tlschk_find<'a>(state: &'a HubState, uuid: &str) -> Option<&'a TlsChk> {
    state
        .tls_chk
        .iter()
        .find(|e| !e.uuid.is_empty() && e.uuid == uuid)
}

fn tlschk_slot<'a>(state: &'a mut HubState, uuid: &str) -> &'a mut TlsChk {
    if let Some(i) = state
        .tls_chk
        .iter()
        .position(|e| !e.uuid.is_empty() && e.uuid == uuid)
    {
        return &mut state.tls_chk[i];
    }
    let mut oldest = 0;
    for i in 0..state.tls_chk.len() {
        if state.tls_chk[i].uuid.is_empty() {
            oldest = i;
            break;
        }
        if state.tls_chk[i].touched < state.tls_chk[oldest].touched {
            oldest = i;
        }
    }
    state.tls_chk[oldest] = TlsChk {
        uuid: uuid.to_string(),
        ..Default::default()
    };
    &mut state.tls_chk[oldest]
}

/// The J| of `uuid` as stored, deleted or not; None when none.
fn tls_find_any(state: &HubState, uuid: &str) -> Option<(PoolTls, i64)> {
    let i = storage::global_find(state, "J", uuid)?;
    let t = pool_rec::tls_parse(&state.global_entries[i].value)?;
    Some((t, state.global_entries[i].timestamp))
}

/// hub_pool_tls_get(): the live record of `uuid` and its stamp.
pub fn tls_get(state: &HubState, uuid: &str) -> Option<(PoolTls, i64)> {
    tls_find_any(state, uuid).filter(|(t, _)| !t.deleted)
}

/// hub_pool_tls_put(): store + announce one J| (stamp: lww_next_ts for an
/// admin record, POOL_AUTO_TS for an automatic one).
pub fn tls_put(state: &mut HubState, t: &PoolTls, ts: i64) -> bool {
    let Some(v) = pool_rec::tls_format(t) else {
        return false;
    };
    if !storage::put_record(state, "J", &v, ts) {
        return false;
    }
    announce(state, "J", &v, ts);
    true
}

/// hub_pool_tls_admin(): an admin write.
pub fn tls_admin(state: &mut HubState, uuid: &str, mode: PoolTlsMode) -> bool {
    let cur_ts = tls_find_any(state, uuid).map_or(0, |(_, ts)| ts);
    let t = PoolTls {
        uuid: uuid.to_string(),
        mode,
        by_auto: false,
        deleted: false,
    };
    tls_put(state, &t, lww_next_ts(cur_ts))
}

/// hub_pool_tls_move(): a port move.  The TLS setting of `old_uuid` follows
/// the entry to `new_uuid`.  The target may already hold a record (a deletion
/// mark of an earlier entry on that port), which a stamp of POOL_AUTO_TS would
/// lose to, so the new record is stamped past it; an admin setting is stamped
/// now (or past it).  `given` is a tls= of the same command and replaces the
/// moved setting.  False when the store refused (a stamp too far ahead of the
/// clock): nothing was written.
pub fn tls_move(
    state: &mut HubState,
    old_uuid: &str,
    new_uuid: &str,
    given: bool,
    mode: PoolTlsMode,
) -> bool {
    let at_new = tls_find_any(state, new_uuid);
    if given {
        return tls_admin(state, new_uuid, mode);
    }
    let Some((mut jt, _)) = tls_get(state, old_uuid) else {
        return true; // nothing to carry
    };
    jt.uuid = new_uuid.to_string();
    let ts = if jt.by_auto {
        match at_new {
            Some((_, nts)) => nts.saturating_add(1),
            None => POOL_AUTO_TS,
        }
    } else {
        lww_next_ts(at_new.map_or(0, |(_, nts)| nts))
    };
    tls_put(state, &jt, ts)
}

/// hub_pool_tls_forget(): delete the record of `uuid`.
pub fn tls_forget(state: &mut HubState, uuid: &str) -> bool {
    let Some((mut t, ts)) = tls_find_any(state, uuid).filter(|(t, _)| !t.deleted) else {
        return false;
    };
    t.deleted = true;
    tls_put(state, &t, lww_next_ts(ts))
}

/// The automatic write: only while no record exists, always the oldest stamp
/// (an admin record, stamped now or later, wins everywhere after a split).
fn tls_auto_write(state: &mut HubState, s: &PoolSrv, mode: PoolTlsMode) -> bool {
    if tls_find_any(state, &s.uuid).is_some() {
        return false; // never replaces a record
    }
    let t = PoolTls {
        uuid: s.uuid.clone(),
        mode,
        by_auto: true,
        deleted: false,
    };
    tls_put(state, &t, POOL_AUTO_TS)
}

fn tls_auto_secs() -> i64 {
    #[cfg(feature = "test-hooks")]
    if let Ok(h) = std::env::var("IRCHUB_TEST_TLS_AUTO_SECS")
        && h.as_bytes().first().is_some_and(u8::is_ascii_digit)
    {
        let (v, _) = crate::cstr::strtoll(&h);
        if v <= TLS_AUTO_WAIT {
            return v;
        }
    }
    TLS_AUTO_WAIT
}

/// hub_pool_tls_tick().
pub fn tls_tick(state: &mut HubState, now: i64) {
    if now - state.tls_rate.tick_last < 5 {
        return;
    }
    state.tls_rate.tick_last = now;
    for i in 0..state.tls_chk.len() {
        let e = &state.tls_chk[i];
        if e.uuid.is_empty() || e.first_ok == 0 || e.bad_seen || now - e.first_ok < tls_auto_secs()
        {
            continue;
        }
        if e.noca_at != 0 && now - e.noca_at < tls_auto_secs() {
            continue; // a recent "no CA list"
        }
        let uuid = e.uuid.clone();
        let Some(s) =
            srv_get(state, &uuid).filter(|s| !s.deleted && s.port == POOL_TLS_DEFAULT_PORT)
        else {
            continue;
        };
        if tls_auto_write(state, &s, PoolTlsMode::Verify) {
            crate::hlog_info!(
                "[POOL] {}:{}: certificate verified, tls set to verify\n",
                s.host,
                s.port
            );
        }
    }
}

/// hub_pool_tls_view().
pub fn tls_view(state: &HubState, s: &PoolSrv) -> TlsView {
    let mut v = TlsView::default();
    let mut jts = 0;
    if let Some((t, ts)) = tls_get(state, &s.uuid) {
        v.have = true;
        v.mode = t.mode;
        v.by_auto = t.by_auto;
        jts = ts;
    } else {
        v.checking = s.port == POOL_TLS_DEFAULT_PORT;
        // what bots do: checking = TLS, any certificate
        v.mode = if v.checking {
            PoolTlsMode::Noverify
        } else {
            PoolTlsMode::Off
        };
    }
    let Some(e) = tlschk_find(state, &s.uuid) else {
        return v;
    };
    v.last = ["", "ok", "bad", "noca", "err"][usize::from(e.last.min(4))];
    v.reason.clone_from(&e.reason);
    v.names.clone_from(&e.names);
    v.last_at = e.last_at;
    v.first_ok = e.first_ok;
    v.bad_seen = e.bad_seen;
    v.needs = e.needs_at != 0
        && crate::cstr::now() - e.needs_at < TLS_NEEDS_TTL
        && e.needs_at > jts
        && (!v.have || v.mode == PoolTlsMode::Off)
        && !v.checking;
    v
}

/// May bot `bot` report on `entry`?  Only one it was told to dial: in its
/// server order (sent, not held back by maxperhost), or its current link's
/// entry; a bot with no order was told the whole pool.
fn tls_report_may_cover(state: &HubState, bot: &str, entry: &str) -> bool {
    let Some(list) = order_list(state, bot) else {
        return true;
    };
    if list.iter().any(|(id, sent)| *sent && id == entry) {
        return true;
    }
    let (_, cur) = bot_link(state, bot);
    !cur.is_empty() && cur == entry
}

/// A bot's certificate-check report (kind tls*) for entry `s`.  Untrusted: the
/// detail is cut and cleaned, the entry must be one the bot was told to dial,
/// nothing here writes more than an automatic J| for that entry, and only on
/// the TLS default port while no record exists.
#[allow(clippy::too_many_arguments)]
fn tls_report_apply(
    state: &mut HubState,
    from_fd: i32,
    local: bool,
    bot: &str,
    who: &str,
    s: &PoolSrv,
    kind: &str,
    detail: &str,
    peer_id: Option<&str>,
) {
    let now = crate::cstr::now();
    let from_peer = peer_id.is_some();
    let mut id = String::new();
    if let Some(pid) = peer_id {
        // a forward: well formed, recent, never seen (the ring ends a loop)
        if !tls_rpt_id_ok(pid) {
            return;
        }
        let secs = pid[..10].parse::<i64>().unwrap_or(0);
        let age = now - secs;
        if !(-TLS_RPT_AGE..=TLS_RPT_AGE).contains(&age) {
            return;
        }
        if state.tls_rate.seen(pid) {
            return;
        }
        id = pid.to_string();
    }
    // DL-24: a report for an entry the bot was not told to dial spends no budget, one
    // bot's reports are limited on their own, and the hub total still holds
    if local && !tls_report_may_cover(state, bot, &s.uuid) {
        crate::hlog_debug!(
            "[POOL] Ignored a TLS report from {who} on {}:{}: not an entry it was told to dial\n",
            s.host,
            s.port
        );
        return;
    }
    if now - state.tls_rate.win >= 60 || now < state.tls_rate.win {
        state.tls_rate.win = now;
        state.tls_rate.n = 0;
    }
    if local {
        let per = &mut state.tls_rate.per;
        let k = match per.iter().position(|p| p.0 == bot) {
            Some(k) => k,
            None => {
                if per.len() < TLS_RPT_BOTS {
                    per.push((String::new(), 0, 0));
                    per.len() - 1
                } else {
                    let mut old = 0;
                    for (i, p) in per.iter().enumerate() {
                        if p.1 < per[old].1 {
                            old = i;
                        }
                    }
                    old
                }
            }
        };
        if per[k].0 != bot {
            per[k] = (bot.chars().take(POOL_UUID_LEN).collect(), 0, 0);
        }
        if now - per[k].1 >= 60 || now < per[k].1 {
            per[k].1 = now;
            per[k].2 = 0;
        }
        per[k].2 += 1;
        if per[k].2 > TLS_REPORTS_PER_BOT {
            return;
        }
    }
    state.tls_rate.n += 1;
    if state.tls_rate.n > TLS_REPORTS_PER_MIN {
        return;
    }
    if from_peer {
        state.tls_rate.remember(&id);
    }
    let (reason, names) = pool_rec::tls_detail_parse(detail);
    let last = match kind {
        "tlsok" => TLS_LAST_OK,
        "tlsbad" => TLS_LAST_BAD,
        "tlsnoca" => TLS_LAST_NOCA,
        "tlserr" => TLS_LAST_ERR,
        _ => TLS_LAST_NONE,
    };
    let needs = kind == "tlsneeds";
    let changed;
    if !from_peer {
        let mut counter = state.tls_rate.counter;
        let made = tls_rpt_id_new(now, &mut counter);
        state.tls_rate.counter = counter;
        match made {
            Some(v) => id = v,
            None => return,
        }
    }
    {
        let e = tlschk_slot(state, &s.uuid);
        if tls_rpt_id_stale(&e.rpt_id, now) {
            e.rpt_id.clear();
        }
        if !from_peer {
            tls_rpt_id_after(&mut id, &e.rpt_id);
        }
        // a forward older (by id) than the one already applied does not change
        // what is shown as the last result, but it still goes on (the other hubs
        // order it by the same rule), and a failure counts in whatever order it
        // comes: it must hold back the automatic verify
        if !needs && !e.rpt_id.is_empty() && id.as_bytes() < e.rpt_id.as_bytes() {
            e.touched = now;
            if last == TLS_LAST_NOCA {
                e.noca_at = now;
            }
            if last == TLS_LAST_BAD {
                e.bad_seen = true;
                e.first_ok = 0;
            }
            strike_forward(state, from_fd, bot, &s.uuid, kind, &id, detail);
            if last == TLS_LAST_BAD {
                tls_bad_decide(state, s, &reason);
            }
            return;
        }
        if needs {
            changed = e.needs_at == 0 || now - e.needs_at >= TLS_NEEDS_TTL;
            e.needs_at = now;
        } else {
            changed = e.last != last || e.reason != reason || e.names != names;
            if !changed && now - e.last_at < 30 {
                // the same word again at once: nothing new
                e.touched = now;
                if from_peer {
                    e.rpt_id.clone_from(&id);
                    strike_forward(state, from_fd, bot, &s.uuid, kind, &id, detail);
                }
                return;
            }
            // an id that is not sent on orders nothing on the other hubs, so not here
            if from_peer || changed {
                e.rpt_id.clone_from(&id);
            }
            e.last = last;
            e.reason.clone_from(&reason);
            e.names.clone_from(&names);
            e.last_at = now;
            if last == TLS_LAST_OK {
                if e.first_ok == 0 {
                    e.first_ok = now;
                }
            } else if last == TLS_LAST_BAD {
                e.bad_seen = true;
                e.first_ok = 0;
            } else if last == TLS_LAST_NOCA {
                e.noca_at = now; // a host without a CA list cannot verify: no automatic verify
            } // err counts as neither
        }
        e.touched = now;
    }
    // tell the other hubs: they take the same view of it (a failure seen by a
    // bot of another hub must hold back our own verify).  A report of our own
    // bot goes out once per change, with a new id; a peer's goes on once, the
    // ring having kept its id.
    if from_peer || changed {
        if !from_peer {
            state.tls_rate.remember(&id);
        }
        strike_forward(state, from_fd, bot, &s.uuid, kind, &id, detail);
    }
    if needs {
        if changed {
            crate::hlog_warning!(
                "[POOL] {h}:{p} expects TLS but tls is off: bots cannot connect (reported by \
                 {who}); to fix: server set {h}:{p} tls=verify\n",
                h = s.host,
                p = s.port
            );
        }
        return;
    }
    let why = if reason.is_empty() {
        "no reason given"
    } else {
        &reason
    };
    if last == TLS_LAST_BAD && changed {
        crate::hlog_info!(
            "[POOL] {who} reports the certificate of {}:{} not verified ({why})\n",
            s.host,
            s.port
        );
    }
    if last == TLS_LAST_BAD {
        tls_bad_decide(state, s, &reason);
    }
}

/// Test seam: a certificate-check report applied as if a local bot sent it.
#[cfg(test)]
pub fn report_apply_for_test(state: &mut HubState, s: &PoolSrv, kind: &str, detail: &str) {
    tls_report_apply(state, -1, false, "bot1", "bot x", s, kind, detail, None);
}

/// hub_pool_tls_bot_write(): a bot's `J|<value>|<ts>` push (bot console
/// `+server <host> verify`).  Same rules as pool_bot_write: opt h refuses,
/// never over an existing live record, the server must be live.  On success
/// the stored value and its stamp.
pub fn tls_bot_write(
    state: &mut HubState,
    who: &str,
    data: &str,
    hub_only: bool,
) -> Option<(String, i64)> {
    let bar = data.rfind('|')?;
    if bar >= pool_rec::POOL_J_LINE_MAX {
        return None;
    }
    let value = &data[..bar];
    let ts_text = &data[bar + 1..];
    let (mut ts, used) = crate::cstr::strtoll(ts_text);
    let inp = match pool_rec::tls_parse(value) {
        Some(p) if used == ts_text.len() && ts >= 0 => p,
        _ => {
            crate::hlog_warning!("[POOL] Ignored malformed J| record from {who}\n");
            return None;
        }
    };
    if hub_only {
        if ts != 0 {
            crate::hlog_warning!(
                "[POOL] opt 'h' active: REJECTED bot-pushed J| record from {who} (the pool is managed on the hub console)\n"
            );
        }
        return None; // the offer's S| line already said how to take the server
    }
    // a bot types a setting, never an automatic one, never a delete (S| del
    // takes the record with it)
    if inp.by_auto || inp.deleted {
        return None;
    }
    let s = srv_get(state, &inp.uuid).filter(|s| !s.deleted)?;
    let have = tls_find_any(state, &inp.uuid);
    if have.as_ref().is_some_and(|(c, _)| !c.deleted) {
        return None; // the record held stays: the hub console's
    }
    if ts == 0 {
        if have.is_some() {
            return None; // an offer is never over anything held, a tombstone above all
        }
        ts = crate::cstr::now();
    }
    let out = pool_rec::tls_format(&inp)?;
    if !storage::put_record(state, "J", &out, ts) {
        return None;
    }
    crate::hlog_info!(
        "[POOL] {who} set tls={} on {}:{}\n",
        pool_rec::tls_mode_name(inp.mode),
        s.host,
        s.port
    );
    Some((out, ts))
}

#[cfg(test)]
mod tests {
    use crate::pool_rec::{PoolTls, PoolTlsMode};

    fn tls_state() -> HubState {
        let mut s = HubState::new();
        tls_reset(&mut s);
        let net = PoolNet {
            net_id: POOL_DEFAULT_NET.into(),
            label: POOL_DEFAULT_NET.into(),
            name: "Net".into(),
            ..Default::default()
        };
        assert!(net_put(&mut s, &net));
        s
    }

    fn addsrv(s: &mut HubState, host: &str, port: i32) -> PoolSrv {
        let mut srv = PoolSrv {
            net_id: POOL_DEFAULT_NET.into(),
            host: host.into(),
            port,
            weight: 1,
            ..Default::default()
        };
        srv.uuid = pool_rec::srv_uuid(POOL_DEFAULT_NET, host, port).unwrap();
        assert!(srv_put(s, &srv));
        srv
    }

    fn jget(s: &HubState, srv: &PoolSrv) -> Option<(PoolTls, i64)> {
        tls_get(s, &srv.uuid)
    }

    fn jraw(s: &HubState, uuid: &str) -> Option<i64> {
        storage::global_find(s, "J", uuid).map(|i| s.global_entries[i].timestamp)
    }

    fn report(s: &mut HubState, srv: &PoolSrv, kind: &str, reason: &str, names: &str) {
        let d =
            pool_rec::tls_detail_format(reason, names, pool_rec::POOL_TLS_DETAIL_MAX + 8).unwrap();
        tls_report_apply(s, -1, false, "bot1", "bot x (u)", srv, kind, &d, None);
    }

    fn put_j(s: &mut HubState, line: &str, ts: i64) -> bool {
        storage::put_record(s, "J", line, ts)
    }

    /// tls1222_hub_probe lww_rules(): last writer wins; admin beats automatic, also after a split
    #[test]
    fn tls_lww_admin_beats_automatic_ties_and_deletes() {
        let mut s = tls_state();
        let a = addsrv(&mut s, "irc1.example.net", 6697);
        assert!(jget(&s, &a).is_none());
        assert!(tls_admin(&mut s, &a.uuid, PoolTlsMode::Off));
        let (t, ts) = jget(&s, &a).unwrap();
        assert!(t.mode == PoolTlsMode::Off && !t.by_auto && ts > POOL_AUTO_TS);
        // an automatic record (stamp 1) arriving from a peer never replaces it
        put_j(&mut s, &format!("{}|verify|auto|add", a.uuid), POOL_AUTO_TS);
        let (t, _) = jget(&s, &a).unwrap();
        assert!(t.mode == PoolTlsMode::Off && !t.by_auto);
        // the reverse: we hold an automatic one, an admin one (newer) replaces it
        let b = addsrv(&mut s, "irc2.example.net", 6697);
        assert!(put_j(
            &mut s,
            &format!("{}|noverify|auto|add", b.uuid),
            POOL_AUTO_TS
        ));
        let (t, ts) = jget(&s, &b).unwrap();
        assert!(t.mode == PoolTlsMode::Noverify && t.by_auto && ts == POOL_AUTO_TS);
        assert!(tls_admin(&mut s, &b.uuid, PoolTlsMode::Verify));
        let (t, _) = jget(&s, &b).unwrap();
        assert!(t.mode == PoolTlsMode::Verify && !t.by_auto);
        // an admin record of one hub against an automatic one of another, both orders
        let c = addsrv(&mut s, "irc3.example.net", 6697);
        put_j(&mut s, &format!("{}|verify|auto|add", c.uuid), POOL_AUTO_TS);
        put_j(&mut s, &format!("{}|noverify|admin|add", c.uuid), 1000);
        let (t, _) = jget(&s, &c).unwrap();
        assert!(t.mode == PoolTlsMode::Noverify && !t.by_auto);
        put_j(&mut s, &format!("{}|verify|auto|add", c.uuid), POOL_AUTO_TS);
        let (t, _) = jget(&s, &c).unwrap();
        assert!(t.mode == PoolTlsMode::Noverify && !t.by_auto);
        // two automatic records on the tie stamp: verify wins whichever came first
        for order in 0..2 {
            let d = addsrv(
                &mut s,
                if order == 1 {
                    "irc5.example.net"
                } else {
                    "irc4.example.net"
                },
                6697,
            );
            let (first, second) = if order == 1 {
                ("verify", "noverify")
            } else {
                ("noverify", "verify")
            };
            put_j(
                &mut s,
                &format!("{}|{first}|auto|add", d.uuid),
                POOL_AUTO_TS,
            );
            put_j(
                &mut s,
                &format!("{}|{second}|auto|add", d.uuid),
                POOL_AUTO_TS,
            );
            assert_eq!(jget(&s, &d).unwrap().0.mode, PoolTlsMode::Verify);
        }
        // a delete beats an add of the same stamp, and an older add never revives it
        assert!(tls_forget(&mut s, &a.uuid));
        assert!(jget(&s, &a).is_none());
        put_j(&mut s, &format!("{}|verify|admin|add", a.uuid), 5);
        assert!(jget(&s, &a).is_none());
    }

    /// tls1222_hub_probe auto_decision()
    #[test]
    fn tls_automatic_decision_from_bot_reports() {
        let mut s = tls_state();
        let now = crate::cstr::now();
        // a real failure on the TLS default port writes noverify at once
        let a = addsrv(&mut s, "irc1.example.net", 6697);
        report(
            &mut s,
            &a,
            "tlsbad",
            "self-signed certificate",
            "irc1.example.net",
        );
        let (t, ts) = jget(&s, &a).unwrap();
        assert!(t.mode == PoolTlsMode::Noverify && t.by_auto && ts == POOL_AUTO_TS);
        // later passes never replace a record, and a tick writes nothing over it
        report(&mut s, &a, "tlsok", "", "irc1.example.net");
        tls_tick(&mut s, now + 10);
        let (t, _) = jget(&s, &a).unwrap();
        assert!(t.mode == PoolTlsMode::Noverify && t.by_auto);
        // a pass writes verify only after the wait, with no failure seen
        let b = addsrv(&mut s, "irc2.example.net", 6697);
        report(&mut s, &b, "tlsok", "", "irc2.example.net");
        assert!(jget(&s, &b).is_none());
        tls_tick(&mut s, now + 1000);
        assert!(jget(&s, &b).is_none()); // 24 h not over
        tls_tick(&mut s, now + TLS_AUTO_WAIT + 100);
        let (t, ts) = jget(&s, &b).unwrap();
        assert!(t.mode == PoolTlsMode::Verify && t.by_auto && ts == POOL_AUTO_TS);
        // a failure inside the wait cancels verify (and writes noverify)
        let c = addsrv(&mut s, "irc3.example.net", 6697);
        report(&mut s, &c, "tlsok", "", "irc3.example.net");
        report(
            &mut s,
            &c,
            "tlsbad",
            "certificate has expired",
            "irc3.example.net",
        );
        assert_eq!(jget(&s, &c).unwrap().0.mode, PoolTlsMode::Noverify);
        // no CA on the bot's host counts as neither: no record, no verify later
        let d = addsrv(&mut s, "irc4.example.net", 6697);
        report(
            &mut s,
            &d,
            "tlsnoca",
            "no CA certificates on this host",
            "irc4.example.net",
        );
        assert!(jget(&s, &d).is_none());
        tls_tick(&mut s, now + 3 * TLS_AUTO_WAIT);
        assert!(jget(&s, &d).is_none());
        let v = tls_view(&s, &srv_get(&s, &d.uuid).unwrap());
        assert!(!v.have && v.checking && v.last == "noca");
        // a handshake error is neither either
        let e = addsrv(&mut s, "irc5.example.net", 6697);
        report(&mut s, &e, "tlserr", "TLS handshake failed", "");
        tls_tick(&mut s, now + 5 * TLS_AUTO_WAIT);
        assert!(jget(&s, &e).is_none());
        // any other port: reports are kept for the console, no automatic record
        let f = addsrv(&mut s, "irc6.example.net", 9999);
        report(&mut s, &f, "tlsbad", "self-signed certificate", "");
        report(&mut s, &f, "tlsok", "", "");
        tls_tick(&mut s, now + 9 * TLS_AUTO_WAIT);
        assert!(jget(&s, &f).is_none());
        let v = tls_view(&s, &srv_get(&s, &f.uuid).unwrap());
        assert!(!v.have && !v.checking && v.mode == PoolTlsMode::Off);
        // an admin record already there: a failure writes nothing
        let g = addsrv(&mut s, "irc7.example.net", 6697);
        assert!(tls_admin(&mut s, &g.uuid, PoolTlsMode::Verify));
        report(&mut s, &g, "tlsbad", "self-signed certificate", "");
        let (t, _) = jget(&s, &g).unwrap();
        assert!(t.mode == PoolTlsMode::Verify && !t.by_auto);
        // a deleted record (tombstone) is a record: no automatic write over it
        let h = addsrv(&mut s, "irc8.example.net", 6697);
        assert!(tls_admin(&mut s, &h.uuid, PoolTlsMode::Off));
        assert!(tls_forget(&mut s, &h.uuid));
        report(&mut s, &h, "tlsbad", "self-signed certificate", "");
        assert!(jget(&s, &h).is_none());
        // a report for a server that is not in the pool does nothing at all
        let ghost = pool_rec::srv_uuid(POOL_DEFAULT_NET, "ghost.example.net", 6697).unwrap();
        let d2 = pool_rec::tls_detail_format("self-signed certificate", "", 256).unwrap();
        report_apply(
            &mut s, -1, false, "bot1", "bot x", &ghost, "tlsbad", "", &d2,
        );
        assert!(jraw(&s, &ghost).is_none());
    }

    /// a recent "no CA list" report holds back the automatic verify (C fix1224b_store_probe tls_noca)
    #[test]
    fn tls_noca_holds_back_the_automatic_verify() {
        let mut s = tls_state();
        let now = crate::cstr::now();
        let a = addsrv(&mut s, "irc1.example.net", 6697);
        report(&mut s, &a, "tlsok", "", "irc1.example.net");
        tlschk_slot(&mut s, &a.uuid).first_ok -= 3600;
        report(&mut s, &a, "tlsnoca", "", "irc1.example.net");
        let b = addsrv(&mut s, "irc2.example.net", 6697);
        report(&mut s, &b, "tlsnoca", "", "");
        report(&mut s, &b, "tlsok", "", "");
        tlschk_slot(&mut s, &b.uuid).first_ok -= 3600;
        tls_tick(&mut s, now + TLS_AUTO_WAIT - 100);
        assert!(jget(&s, &a).is_none() && jget(&s, &b).is_none());
        tls_tick(&mut s, now + TLS_AUTO_WAIT + 100);
        for x in [&a, &b] {
            let (t, _) = jget(&s, x).unwrap();
            assert!(t.mode == PoolTlsMode::Verify && t.by_auto);
        }
        // an admin's verify is not touched by a noca report
        let c = addsrv(&mut s, "irc3.example.net", 6697);
        assert!(tls_admin(&mut s, &c.uuid, PoolTlsMode::Verify));
        report(&mut s, &c, "tlsnoca", "", "");
        let (t, _) = jget(&s, &c).unwrap();
        assert!(t.mode == PoolTlsMode::Verify && !t.by_auto);
    }

    /// tls1222_hub_probe hostile_reports()
    #[test]
    fn tls_hostile_reports_are_bounded_and_clean() {
        let mut s = tls_state();
        let a = addsrv(&mut s, "irc1.example.net", 6697);
        let big = "A".repeat(2047);
        let hostile = format!("bad\x1b[31m|\r\n\x01reason {big};names: {big}|x \x7f\u{ff}");
        tls_report_apply(
            &mut s, -1, false, "bot1", "bot x", &a, "tlsbad", &hostile, None,
        );
        let v = tls_view(&s, &a);
        assert!(v.reason.len() <= pool_rec::POOL_TLS_REASON_MAX);
        assert!(v.names.len() <= pool_rec::POOL_TLS_NAMES_MAX);
        for t in [&v.reason, &v.names] {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'|'));
        }
        // a hostile "bad" still only writes the one automatic record
        assert_eq!(jget(&s, &a).unwrap().0.mode, PoolTlsMode::Noverify);
        // a flood: the per-minute cap keeps the table and the state bounded
        for i in 0..2000 {
            report(
                &mut s,
                &a,
                if i % 2 == 1 { "tlsok" } else { "tlsbad" },
                "x",
                "y",
            );
        }
        assert!(s.tls_rate.n <= TLS_REPORTS_PER_MIN + 2000);
        assert_eq!(s.tls_chk.len(), MAX_POOL_SERVERS);
    }

    /// The report flood cap: over TLS_REPORTS_PER_MIN in a minute changes nothing more.
    #[test]
    fn tls_report_rate_cap() {
        let mut s = tls_state();
        let a = addsrv(&mut s, "irc1.example.net", 9999);
        for i in 0..TLS_REPORTS_PER_MIN {
            report(&mut s, &a, "tlsok", &format!("r{i}"), "");
        }
        report(&mut s, &a, "tlsbad", "over the cap", "");
        let v = tls_view(&s, &a);
        assert_eq!(v.last, "ok"); // the 301st report was not applied
        assert!(!v.bad_seen);
    }

    /// DL-24: one bot cannot use up the report budget of the others; the total still holds.
    #[test]
    fn tls_report_rate_is_per_bot() {
        let mut s = tls_state();
        let a = addsrv(&mut s, "irc1.example.net", 9999);
        let d = pool_rec::tls_detail_format("x", "", pool_rec::POOL_TLS_DETAIL_MAX + 8).unwrap();
        for _ in 0..TLS_REPORTS_PER_BOT * 3 {
            tls_report_apply(&mut s, -1, true, "bot1", "bot 1", &a, "tlsok", &d, None);
        }
        assert_eq!(s.tls_rate.n, TLS_REPORTS_PER_BOT); // the rest were the one bot's own excess
        tls_report_apply(&mut s, -1, true, "bot2", "bot 2", &a, "tlsbad", &d, None);
        assert_eq!(s.tls_rate.n, TLS_REPORTS_PER_BOT + 1); // another bot still gets through
        // the total still bounds many bots
        for i in 0..400 {
            let b = format!("bot-{i}");
            tls_report_apply(&mut s, -1, true, &b, "b", &a, "tlsok", &d, None);
        }
        assert!(s.tls_rate.n > TLS_REPORTS_PER_MIN); // counted past the cap, applied no more
        assert!(s.tls_rate.per.len() <= TLS_RPT_BOTS);
    }

    /// The oldest check result goes out when the table is full.
    #[test]
    fn tls_check_table_is_bounded_oldest_out() {
        let mut s = tls_state();
        let first = addsrv(&mut s, "first.example.net", 9999);
        report(&mut s, &first, "tlsok", "", "");
        // fill every slot with newer entries (the pool itself cannot hold more servers
        // than the table, so the extra entries are slots of servers since deleted)
        for i in 0..MAX_POOL_SERVERS {
            let e = tlschk_slot(&mut s, &format!("{i:08x}-0000-4000-8000-000000000000"));
            e.touched = crate::cstr::now() + 100 + i as i64;
        }
        assert_eq!(tls_view(&s, &first).last, ""); // evicted
    }

    /// tls1222_hub_probe bot_writes(): the bot's offer and push, only where no record is held
    #[test]
    fn tls_bot_writes_only_where_no_record_is_held() {
        let mut s = tls_state();
        let a = addsrv(&mut s, "irc1.example.net", 6697);
        // an offer (stamp 0) with no record held is taken, stamped now
        let (out, ts) = tls_bot_write(
            &mut s,
            "bot x",
            &format!("{}|verify|admin|add|0", a.uuid),
            false,
        )
        .expect("taken");
        assert!(ts > POOL_AUTO_TS && out.contains("|verify|admin|add"));
        assert_eq!(jget(&s, &a).unwrap().0.mode, PoolTlsMode::Verify);
        // never over a live record
        assert!(
            tls_bot_write(
                &mut s,
                "bot x",
                &format!("{}|off|admin|add|0", a.uuid),
                false
            )
            .is_none()
        );
        let later = crate::cstr::now() + 10;
        assert!(
            tls_bot_write(
                &mut s,
                "bot x",
                &format!("{}|off|admin|add|{later}", a.uuid),
                false
            )
            .is_none()
        );
        // never automatic, never a delete, never for a server the pool lacks
        let b = addsrv(&mut s, "irc2.example.net", 6697);
        for data in [
            format!("{}|verify|auto|add|0", b.uuid),
            format!("{}|verify|admin|del|0", b.uuid),
            format!(
                "{}|verify|admin|add|0",
                pool_rec::srv_uuid(POOL_DEFAULT_NET, "nope.example.net", 6697).unwrap()
            ),
        ] {
            assert!(
                tls_bot_write(&mut s, "bot x", &data, false).is_none(),
                "{data}"
            );
        }
        // opt h: refused
        assert!(
            tls_bot_write(
                &mut s,
                "bot x",
                &format!("{}|verify|admin|add|0", b.uuid),
                true
            )
            .is_none()
        );
        // malformed
        assert!(tls_bot_write(&mut s, "bot x", "garbage", false).is_none());
        assert!(tls_bot_write(&mut s, "bot x", "a|b|c|d|-5", false).is_none());
        // a bot deleting the server takes the record with it
        assert!(jget(&s, &a).is_some());
        tls_forget(&mut s, &a.uuid);
        assert!(jget(&s, &a).is_none());
        // after a tombstone an offer is never over it
        assert!(
            tls_bot_write(
                &mut s,
                "bot x",
                &format!("{}|verify|admin|add|0", a.uuid),
                false
            )
            .is_none()
        );
    }

    #[test]
    fn peer_move_requires_three_fields_and_decimal_time() {
        let mut state = HubState::new();
        let mut peer = crate::state::HubClient::new_detached(1, "local", 16);
        peer.typ = ClientType::Hub;
        state.clients.push(peer);
        let mut bot = crate::state::HubClient::new_detached(2, "local", 16);
        bot.authenticated = true;
        bot.id = VEC_BOTS[0].0.into();
        state.clients.push(bot);
        let t = crate::cstr::now();
        for payload in [
            format!("move|{t}|{}|extra", VEC_BOTS[0].0),
            format!("move|{t}x|{}", VEC_BOTS[0].0),
            format!("move|+{t}|{}", VEC_BOTS[0].0),
            format!("move|99999999999999999999999|{}", VEC_BOTS[0].0),
        ] {
            peer_bot_move(&mut state, 0, &payload);
            assert!(
                state.clients[1].out_lanes[Lane::Urgent.index()]
                    .msgs
                    .is_empty()
            );
        }
        peer_bot_move(&mut state, 0, &format!("move|{t}|{}", VEC_BOTS[0].0));
        let msg = &state.clients[1].out_lanes[Lane::Urgent.index()].msgs[0];
        assert_eq!(msg.cmd, CMD_BOT_MOVE);
        assert_eq!(msg.payload.as_slice(), VEC_BOTS[0].0.as_bytes());
    }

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
    fn empty_order_payload_distinguishes_placement() {
        let mut state = HubState::default();
        let uuid = VEC_BOTS[0].0;
        let mut order = pool_rec::PoolOrder {
            slots: 1,
            ..Default::default()
        };
        let line = pool_rec::order_format(&mut order).unwrap();
        state.pool_order.orders.push(OrderOut {
            uuid: uuid.into(),
            line: line.clone(),
            first: VEC_SRV[0].0.into(),
            ..Default::default()
        });
        let placed = storage::generate_bot_payload(&state, uuid);
        assert!(placed.contains(&format!("R|{line}|0\nU|0|0\n")));
        state.pool_order.orders[0].first.clear();
        let unplaced = storage::generate_bot_payload(&state, uuid);
        assert!(unplaced.contains(&format!("R|{line}|0\nU|1|0\n")));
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
        s.pool_order.mono_force_ms = 1_000_000; // the debounce runs on the monotonic clock
        order_tick(&mut s, 1000); // input seen
        assert!(s.pool_order.orders.is_empty());
        s.pool_order.mono_force_ms = 1_001_000;
        order_tick(&mut s, 1001); // still inside the debounce
        assert!(s.pool_order.orders.is_empty());
        s.pool_order.mono_force_ms = 1_002_000;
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
        assert_eq!(ord_addr_key("10.0.0.7", "h"), "10.0.0.7");
        assert_eq!(ord_addr_key("2001:db8:1:2::77", "h"), "2001:db8:1:2::/64");
        assert_eq!(ord_addr_key("host.example", "h"), "");
        // loopback is per hub (CL-11)
        let (a, b) = (
            ord_addr_key("127.0.0.1", "aaaaaaaa-1111"),
            ord_addr_key("127.0.0.1", "bbbbbbbb-2222"),
        );
        assert!(!a.is_empty() && a != b && a == ord_addr_key("::1", "aaaaaaaa-1111"));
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
    fn overlapping_host_and_source_groups_count_independently() {
        let srv: Vec<OrdSrv> = VEC_SRV[..2]
            .iter()
            .map(|(u, _, _)| OrdSrv {
                uuid: (*u).into(),
                weight: 1,
                max: 0,
            })
            .collect();
        let bots: Vec<OrdBot> = [
            ("host-a", "src-a", Some(0)),
            ("host-a", "src-b", Some(1)),
            ("host-c", "src-b", Some(0)),
            ("host-d", "src-b", None),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (origin, src, first))| OrdBot {
            uuid: VEC_BOTS[i].0.into(),
            origin: origin.into(),
            src: src.into(),
            first,
            seat: None,
            rk: vec![],
            pos: vec![],
            struck: vec![false; 2],
        })
        .collect();
        assert_eq!(ord_need(&bots, 2), 2);
        let mut state = HubState::new();
        ord_caps(
            &mut state,
            &OrdIn {
                srv,
                bots,
                gap: 0,
                mph: 1,
                mph_set: true,
                need: 2,
                digest: 0,
            },
        );
        assert_eq!(state.pool_order.caps.unplaced, 1);
        let src = state
            .pool_order
            .caps
            .hosts
            .iter()
            .find(|h| h.origin == "src-b")
            .unwrap();
        assert_eq!((src.bots, src.unplaced), (3, 1));
    }

    #[test]
    fn clean_orders_settle_at_deadline_and_refresh_caps() {
        let mut s = HubState::new();
        s.hub_started = 1000;
        let u = pool_rec::srv_uuid("main", "irc1.x.net", 6667).unwrap();
        assert!(storage::put_record(
            &mut s,
            "S",
            &format!("{u}|main|irc1.x.net|6667|1|0|ok||add"),
            100
        ));
        s.bots.push(crate::state::BotConfig {
            uuid: VEC_BOTS[0].0.into(),
            is_active: true,
            ..Default::default()
        });
        s.pool_order.mono_force_ms = 1_000_000;
        order_tick(&mut s, 1000);
        s.pool_order.mono_force_ms = 1_002_000;
        order_tick(&mut s, 1002);
        assert!(s.pool_order.clean);
        assert_eq!(s.maxperhost_ts, 0);
        assert!(!s.pool_order.caps.mph_set);
        // the server set and the bot set have held still MPH_SETTLE s (monotonic)
        s.pool_order.mono_force_ms = 1_000_000 + MPH_SETTLE * 1000;
        order_tick(&mut s, 1300);
        assert!(s.maxperhost_ts > 0);
        assert_eq!(s.maxperhost_setting, 1);
        assert!(s.pool_order.caps.mph_set);
    }

    #[test]
    fn rebalance_retries_queue_failures_and_counts_only_confirmed_moves() {
        let mut s = HubState::new();
        let uuid = VEC_BOTS[0].0;
        let srv = [OrdSrv {
            uuid: VEC_SRV[0].0.into(),
            weight: 1,
            max: 0,
        }];
        let line = ord_line(&srv, &[0], 0, 1, 0).unwrap();
        s.pool_order.orders.push(OrderOut {
            uuid: uuid.into(),
            line: line.clone(),
            whole: line,
            first: srv[0].uuid.clone(),
        });
        let mut c = crate::state::HubClient::new_detached(10, "127.0.0.1", MAX_BUFFER);
        c.typ = ClientType::Bot;
        c.authenticated = true;
        c.id = uuid.into();
        c.bot_irc_link = "up".into();
        c.bot_irc_entry = VEC_SRV[1].0.into();
        for _ in 0..MAX_QUEUE_PER_LANE {
            assert!(queue::send_urgent(&mut c, CMD_PING, ""));
        }
        s.clients.push(c);
        s.rebalance.active = true;
        rebalance_tick(&mut s, 100);
        assert!(s.rebalance.done.is_empty());
        assert_eq!(
            (s.rebalance.queued, s.rebalance.moved, s.rebalance.retry_at),
            (0, 0, 102)
        );
        s.clients[0].out_lanes[Lane::Urgent.index()]
            .msgs
            .pop_front();
        rebalance_tick(&mut s, 101);
        assert_eq!(s.rebalance.queued, 0);
        rebalance_tick(&mut s, 102);
        assert_eq!((s.rebalance.queued, s.rebalance.moved), (1, 0));
        assert_eq!(s.rebalance.wave, [uuid]);
        s.clients[0].bot_irc_entry.clear();
        assert!(!rebalance_confirmed(&s, uuid));
        s.clients[0].bot_irc_entry = srv[0].uuid.clone();
        rebalance_tick(&mut s, 102 + REBALANCE_WAVE_WAIT);
        assert_eq!((s.rebalance.queued, s.rebalance.moved), (1, 1));
        assert!(!s.rebalance.active);
        assert!(!bot_move(&mut s, "absent"));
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
            assert_eq!(b.pos.as_slice(), &[b.first.unwrap()]);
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
        for (age, count) in [(POOL_STRIKE_WINDOW, 2), (POOL_STRIKE_WINDOW + 1, 1)] {
            let mut boundary = HubState::default();
            assert_eq!(strike(&mut boundary, "u1", "bot1", 100), (1, true));
            assert_eq!(
                strike(&mut boundary, "u1", "bot2", 100 + age),
                (count, true)
            );
        }
        // past the window the old strike is gone
        assert_eq!(
            strike(&mut s, "u1", "bot3", 102 + POOL_STRIKE_WINDOW + 1),
            (1, true)
        );
        strikes_clear(&mut s, "u1");
        assert_eq!(strike(&mut s, "u1", "bot1", 5000), (1, true));
    }

    #[test]
    fn failed_wrongnet_write_keeps_the_strikes() {
        let mut s = HubState::default();
        let bot = VEC_BOTS[0].0;
        let u = &pool_rec::srv_uuid("n1", "irc.example", 6667).unwrap();
        let net = PoolNet {
            net_id: "n1".into(),
            label: "n1".into(),
            name: "RealNet".into(),
            ..Default::default()
        };
        assert!(net_put(&mut s, &net));
        let srv = PoolSrv {
            uuid: u.clone(),
            net_id: "n1".into(),
            host: "irc.example".into(),
            port: 6667,
            weight: 1,
            ..Default::default()
        };
        assert!(srv_put(&mut s, &srv));
        // a name the stored line cannot carry: the S| write fails
        report_apply(&mut s, -1, true, bot, "b", u, "wrongnet", "bad|name", "");
        assert_eq!(srv_get(&s, u).unwrap().state, PoolState::Ok);
        assert_eq!(strike(&mut s, u, bot, crate::cstr::now()), (1, false));
        // a good name flags it and clears the strikes
        report_apply(&mut s, -1, true, bot, "b", u, "wrongnet", "OtherNet", "");
        assert_eq!(srv_get(&s, u).unwrap().state, PoolState::WrongNet);
        assert_eq!(strike(&mut s, u, bot, crate::cstr::now()), (1, true));
    }

    #[test]
    fn one_authoritative_link_row_per_bot() {
        let mut s = HubState::default();
        let u = VEC_BOTS[0].0;
        let row = |link: &str, entry: &str, at: i64| crate::state::BotRoster {
            bot_uuid: u.into(),
            irc_link: link.into(),
            irc_entry: entry.into(),
            reported_at: at,
            ..Default::default()
        };
        // an older "up" row must not beat the newer "idle" one
        s.roster.push(row("up", VEC_SRV[0].0, 100));
        s.roster.push(row("idle", "", 200));
        assert_eq!(link_counts(&s), (0, 0));
        assert_eq!(idle_bots(&s), 1);
        // storage order does not matter
        s.roster.reverse();
        assert_eq!(link_counts(&s), (0, 0));
        assert_eq!(idle_bots(&s), 1);
        // a newer "up" row is the one counted, once
        s.roster.push(row("up", VEC_SRV[1].0, 300));
        assert_eq!(link_counts(&s), (1, 1));
        assert_eq!(idle_bots(&s), 0);
    }
}

/// Fixed vectors of the C hub (merged 2026-12-23 tree, probe `vec_probe.c`):
/// report ids and their order, the TLS setting on a port move, M-24.  The
/// expected values are what the C code printed.
#[cfg(test)]
mod fix1223_vectors {
    use super::*;
    use crate::pool_rec::PoolSrv;

    fn st() -> HubState {
        HubState::new()
    }

    #[test]
    fn report_id_shapes_match_c() {
        // the C probe's list, in its order
        let v = [
            ("00000000000001aaaaaaaaaaaa", true),
            ("170000000000ff0123456789ab", true),
            ("170000000000FF0123456789ab", false),
            ("170000000000ff0123456789a", false),
            ("170000000000ff0123456789abc", false),
            ("17000000a000ff0123456789ab", false),
            ("170000000000fg0123456789ab", false),
            ("", false),
            ("1700000000-00ff-0123456789ab", false),
        ];
        for (id, want) in v {
            assert_eq!(tls_rpt_id_ok(id), want, "{id}");
        }
        // a fresh id has the C shape
        let mut c = 0u32;
        let id = tls_rpt_id_new(1_700_000_000, &mut c).unwrap();
        assert!(tls_rpt_id_ok(&id));
        assert!(id.starts_with("17000000000001"));
        assert_eq!(id.len(), TLS_RPT_ID_LEN);
    }

    fn mkid(secs: i64, ctr: u32, rnd: &str) -> String {
        format!("{secs:010}{ctr:04x}{rnd}")
    }

    /// C tlsseq(): peer reports for one server, the state after each.
    #[test]
    fn report_order_and_ring_match_c() {
        let mut s = st();
        tls_reset(&mut s);
        let srv = PoolSrv {
            net_id: POOL_DEFAULT_NET.into(),
            host: "t.example.net".into(),
            port: 6668,
            weight: 1,
            uuid: pool_rec::srv_uuid(POOL_DEFAULT_NET, "t.example.net", 6668).unwrap(),
            ..Default::default()
        };
        let base = crate::cstr::now() - 10;
        let bot = "11111111-1111-4111-8111-111111111111";
        // (name, id, kind, expected last, expected rpt id without its seconds)
        let seq: Vec<(&str, String, &str, u8, &str)> = vec![
            (
                "bad_a",
                mkid(base + 1, 1, "aaaaaaaaaaaa"),
                "tlsbad",
                2,
                "0001aaaaaaaaaaaa",
            ),
            (
                "ok_older_second",
                mkid(base, 2, "bbbbbbbbbbbb"),
                "tlsok",
                2,
                "0001aaaaaaaaaaaa",
            ),
            (
                "ok_newer",
                mkid(base + 1, 3, "cccccccccccc"),
                "tlsok",
                1,
                "0003cccccccccccc",
            ),
            (
                "ok_replay",
                mkid(base + 1, 3, "cccccccccccc"),
                "tlsok",
                1,
                "0003cccccccccccc",
            ),
            (
                "bad_smaller_ctr",
                mkid(base + 1, 2, "dddddddddddd"),
                "tlsbad",
                1,
                "0003cccccccccccc",
            ),
            (
                "bad_malformed",
                "zzzz".into(),
                "tlsbad",
                1,
                "0003cccccccccccc",
            ),
            (
                "bad_too_old",
                mkid(base - 400, 9, "eeeeeeeeeeee"),
                "tlsbad",
                1,
                "0003cccccccccccc",
            ),
            (
                "bad_future",
                mkid(base + 500, 9, "ffffffffffff"),
                "tlsbad",
                1,
                "0003cccccccccccc",
            ),
            (
                "noca_larger_rnd",
                mkid(base + 1, 3, "cccccccccccd"),
                "tlsnoca",
                3,
                "0003cccccccccccd",
            ),
        ];
        for (name, id, kind, last, rpt) in seq {
            tls_report_apply(&mut s, -1, false, bot, "bot x", &srv, kind, "", Some(&id));
            let e = tlschk_find(&s, &srv.uuid).unwrap();
            assert_eq!(e.last, last, "{name}");
            assert_eq!(&e.rpt_id[10..], rpt, "{name}");
        }
    }

    /// A forward carries the id in the network field, and tls* frames
    /// without a valid id are dropped; a local report gets one id and goes on
    /// with it (the peer frame is `bot|entry|kind|id|detail`).
    /// Final check RS-1 / CH-2: a failure counts in whatever order it comes, an own
    /// report orders after the applied one, and an id left from a clock that was
    /// set back outranks nothing.
    #[test]
    fn a_failed_check_is_never_thrown_away() {
        let bot = "11111111-1111-4111-8111-111111111111";
        for case in 0..3 {
            let mut s = st();
            tls_reset(&mut s);
            let srv = PoolSrv {
                net_id: POOL_DEFAULT_NET.into(),
                host: "t.example.net".into(),
                port: 6697,
                weight: 1,
                uuid: pool_rec::srv_uuid(POOL_DEFAULT_NET, "t.example.net", 6697).unwrap(),
                ..Default::default()
            };
            assert!(srv_put(&mut s, &srv));
            let t = crate::cstr::now();
            let ahead = if case == 2 { 100 } else { 5 };
            let ok = mkid(t + ahead, 9, "aaaaaaaaaaaa");
            tls_report_apply(&mut s, 7, false, bot, "x", &srv, "tlsok", "", Some(&ok));
            let bad = mkid(t, 1, "bbbbbbbbbbbb");
            let id = match case {
                0 => Some(bad.as_str()), // a forward with an older id
                _ => None,               // this hub's own bot
            };
            if case == 2 {
                tlschk_slot(&mut s, &srv.uuid).rpt_id = mkid(t + 3600, 1, "cccccccccccc");
            }
            tls_report_apply(
                &mut s,
                7,
                false,
                bot,
                "x",
                &srv,
                "tlsbad",
                "self-signed",
                id,
            );
            let e = tlschk_slot(&mut s, &srv.uuid).clone();
            assert!(e.bad_seen && e.first_ok == 0, "case {case}");
            assert!(
                tls_get(&s, &srv.uuid)
                    .is_some_and(|(r, _)| r.by_auto && r.mode == PoolTlsMode::Noverify),
                "case {case}"
            );
            if case > 0 {
                assert_eq!(e.last, TLS_LAST_BAD, "case {case}");
                assert!(!tls_rpt_id_stale(&e.rpt_id, t), "case {case}");
            }
            if case == 1 {
                assert!(e.rpt_id > ok);
            }
        }
    }

    #[test]
    fn peer_frame_carries_the_id() {
        let mut s = st();
        tls_reset(&mut s);
        let srv = PoolSrv {
            net_id: POOL_DEFAULT_NET.into(),
            host: "t2.example.net".into(),
            port: 6668,
            weight: 1,
            uuid: pool_rec::srv_uuid(POOL_DEFAULT_NET, "t2.example.net", 6668).unwrap(),
            ..Default::default()
        };
        // a report of our own bot: the hub makes the id and keeps it
        tls_report_apply(&mut s, -1, false, "b", "bot x", &srv, "tlsok", "", None);
        let id = tlschk_find(&s, &srv.uuid).unwrap().rpt_id.clone();
        assert!(tls_rpt_id_ok(&id));
        assert!(
            s.tls_rate.seen(&id),
            "the id of our own report is in the ring"
        );
        // the same id from a peer is a loop: dropped, nothing changes
        let before = s.tls_rate.n;
        tls_report_apply(
            &mut s,
            -1,
            false,
            "b",
            "bot x",
            &srv,
            "tlsok",
            "",
            Some(&id),
        );
        assert_eq!(
            s.tls_rate.n, before,
            "a replay is dropped before the rate count"
        );
        assert_eq!(tlschk_find(&s, &srv.uuid).unwrap().rpt_id, id);
        // the ring keeps 1024 and forgets the oldest
        for i in 0..TLS_RPT_RING {
            let x = mkid(crate::cstr::now(), i as u32, "000000000000");
            s.tls_rate.remember(&x);
        }
        assert!(!s.tls_rate.seen(&id));
        assert_eq!(s.tls_rate.ring.len(), TLS_RPT_RING);
    }

    /// C mv(): the TLS setting on a port move.
    #[test]
    fn port_move_tls_matches_c() {
        let m = |kind: u8, old_ts: i64, tomb_ts: i64, given: bool| {
            let mut s = st();
            tls_reset(&mut s);
            let ou = pool_rec::srv_uuid(POOL_DEFAULT_NET, "mv.example.net", 6697).unwrap();
            let nu = pool_rec::srv_uuid(POOL_DEFAULT_NET, "mv.example.net", 7000).unwrap();
            let t = PoolTls {
                uuid: ou.clone(),
                mode: PoolTlsMode::Noverify,
                by_auto: kind == 1,
                deleted: false,
            };
            if kind != 0 {
                assert!(tls_put(&mut s, &t, old_ts));
            }
            if tomb_ts != 0 {
                let d = PoolTls {
                    uuid: nu.clone(),
                    deleted: true,
                    ..t.clone()
                };
                assert!(tls_put(&mut s, &d, tomb_ts));
            }
            let t0 = crate::cstr::now();
            let ok = tls_move(&mut s, &ou, &nu, given, PoolTlsMode::Verify);
            let g = tls_get(&s, &nu);
            let ts = g.as_ref().map_or("-", |(_, ts)| match *ts {
                1 => "1",
                1001 => "1001",
                x if x >= t0 => "now",
                _ => "old",
            });
            (ok, g.as_ref().map(|(t, _)| (t.mode, t.by_auto)), ts)
        };
        use PoolTlsMode::{Noverify, Verify};
        assert_eq!(m(1, 1, 0, false), (true, Some((Noverify, true)), "1"));
        assert_eq!(m(1, 1, 1000, false), (true, Some((Noverify, true)), "1001"));
        assert_eq!(
            m(2, 500, 1000, false),
            (true, Some((Noverify, false)), "now")
        );
        assert_eq!(m(1, 1, 1000, true), (true, Some((Verify, false)), "now"));
        assert_eq!(m(0, 0, 1000, false), (true, None, "-"));
    }

    fn mph_fixture(
        ns: usize,
        nb: usize,
        origin: &dyn Fn(usize) -> String,
    ) -> (Vec<OrdSrv>, Vec<OrdBot>) {
        let srv = (0..ns)
            .map(|i| OrdSrv {
                uuid: format!("00000000-0000-4000-8000-00000000000{}", i % 10),
                weight: 1,
                max: 0,
            })
            .collect();
        let bots = (0..nb)
            .map(|b| OrdBot {
                uuid: format!("10000000-0000-4000-8000-00000000000{}", b % 10),
                origin: origin(b),
                src: String::new(),
                seat: None,
                first: None,
                rk: Vec::new(),
                pos: Vec::new(),
                struck: vec![false; ns],
            })
            .collect();
        (srv, bots)
    }

    /// C m24_one(): (ts, value) after one settle look `t` s into the quiet time.
    fn m24(
        ns: usize,
        nb: usize,
        origin: &dyn Fn(usize) -> String,
        struck0: bool,
        t: i64,
    ) -> (i64, i32) {
        let mut s = st();
        let (srv, mut bots) = mph_fixture(ns, nb, origin);
        if struck0 {
            bots.iter_mut().for_each(|b| b.struck[0] = true);
        }
        s.pool_order.set_at = 0;
        ord_set_note(&mut s.pool_order, ord_set_sig(&srv, &bots), 1000);
        ord_mph_settle(&mut s, 1000 + t, &srv, &bots);
        (s.maxperhost_ts, s.maxperhost_setting)
    }

    #[test]
    fn maxperhost_settle_matches_c() {
        let same = |_: usize| "samehost.example.net".to_string();
        let hosts = |b: usize| format!("host{}.example.net", b / 2);
        assert_eq!(m24(2, 2, &same, false, MPH_SETTLE), (1, 1));
        assert_eq!(m24(2, 2, &same, false, MPH_SETTLE - 1), (0, 0));
        assert_eq!(m24(2, 2, &same, true, MPH_SETTLE), (1, 1));
        assert_eq!(m24(2, 5, &same, false, MPH_SETTLE), (1, 3));
        assert_eq!(m24(3, 6, &hosts, false, MPH_SETTLE), (1, 1));
        assert_eq!(m24(4, 4, &hosts, false, MPH_SETTLE + 50), (1, 1));
        assert_eq!(m24(2, 6, &same, true, MPH_SETTLE), (1, 3));
    }

    #[test]
    fn maxperhost_settle_restarts_and_auto_never_overwrites() {
        let same = |_: usize| "samehost.example.net".to_string();
        let mut s = st();
        let (srv, bots) = mph_fixture(2, 2, &same);
        ord_set_note(&mut s.pool_order, ord_set_sig(&srv, &bots), 1000);
        let (more, bots2) = mph_fixture(3, 2, &same);
        ord_set_note(
            &mut s.pool_order,
            ord_set_sig(&more, &bots2),
            1000 + MPH_SETTLE - 1,
        );
        ord_mph_settle(&mut s, 1000 + MPH_SETTLE + 5, &more, &bots2);
        assert_eq!(s.maxperhost_ts, 0);
        ord_mph_settle(&mut s, 1000 + 2 * MPH_SETTLE - 1, &more, &bots2);
        assert_eq!((s.maxperhost_ts, s.maxperhost_setting), (1, 1));
        // set_auto: first one stamps, a stamped value is never overwritten, range checked
        let mut s = st();
        assert!(crate::revoke::gsetting_set_auto(&mut s, "maxperhost", 3));
        assert!(!crate::revoke::gsetting_set_auto(&mut s, "maxperhost", 4));
        assert_eq!((s.maxperhost_ts, s.maxperhost_setting), (1, 3));
        assert!(!crate::revoke::gsetting_set_auto(
            &mut st(),
            "maxperhost",
            9999
        ));
        // an admin's value (any stamp past POOL_AUTO_TS) wins over the automatic one
        let mut s = st();
        assert!(crate::revoke::gsetting_set_auto(&mut s, "maxperhost", 3));
        assert_eq!(
            crate::revoke::gsetting_ingest(&mut s, &format!("maxperhost|1|{}", crate::cstr::now())),
            Some(true)
        );
        assert_eq!(s.maxperhost_setting, 1);
        assert!(s.maxperhost_ts > POOL_AUTO_TS);
    }

    /// CL-09: a server moved off port 6667 is found by its name alone.
    #[test]
    fn a_moved_server_is_found_by_name() {
        fn addsrv(s: &mut HubState, host: &str, port: i32) -> PoolSrv {
            let mut srv = PoolSrv {
                net_id: POOL_DEFAULT_NET.into(),
                host: host.into(),
                port,
                weight: 1,
                ..Default::default()
            };
            srv.uuid = pool_rec::srv_uuid(POOL_DEFAULT_NET, host, port).unwrap();
            assert!(srv_put(s, &srv));
            srv
        }
        let mut s = st();
        let mut old = addsrv(&mut s, "irc.example.net", 6667);
        old.deleted = true;
        assert!(srv_put(&mut s, &old));
        let new = addsrv(&mut s, "irc.example.net", 6697);
        assert_eq!(
            find(&s, "irc.example.net").map(|x| x.uuid),
            Some(new.uuid.clone())
        );
        assert_eq!(
            find(&s, "irc.example.net:6697").map(|x| x.uuid),
            Some(new.uuid)
        );
        // the tombstone is still what the typed old port finds
        assert!(find(&s, "irc.example.net:6667").unwrap().deleted);
        // nothing live left: the tombstone answers as before
        let mut gone = find(&s, "irc.example.net:6697").unwrap();
        gone.deleted = true;
        assert!(srv_put(&mut s, &gone));
        assert!(find(&s, "irc.example.net").unwrap().deleted);
    }

    /// CL-10: an input that changes every second cannot keep the orders stale
    /// past ORDER_MAXWAIT.
    #[test]
    fn order_wait_has_an_upper_limit() {
        let mut s = st();
        s.pool_order.mono_force_ms = 5_000_000;
        let mut applied_at = None;
        for i in 0..40i64 {
            s.pool_order.mono_force_ms = 5_000_000 + i * 1000;
            s.bots.push(crate::state::BotConfig {
                uuid: format!("10000000-0000-4000-8000-{i:012}"),
                entries: Vec::new(),
                is_active: true,
                last_sync_time: 0,
            });
            let _ = ord_refresh(&mut s, 1_000_000 + i);
            if s.pool_order.clean && applied_at.is_none() {
                applied_at = Some(i);
            }
        }
        let at = applied_at.expect("recomputed despite the constant change");
        assert!((i64::from(15)..=17).contains(&at), "after {at} s");
    }

    /// The order debounce runs on the monotonic clock: the set the wall clock
    /// stands on does not matter.
    #[test]
    fn order_debounce_ignores_the_wall_clock() {
        let mut s = st();
        // a first look notes the input; with `input_set` the recompute waits
        // ORDER_DEBOUNCE monotonic seconds whatever `now` says
        s.pool_order.mono_force_ms = 5_000_000;
        let _ = ord_refresh(&mut s, 1_000_000);
        assert!(s.pool_order.input_set);
        let at = s.pool_order.input_ms;
        let _ = ord_refresh(&mut s, 5); // the wall clock stepped back a year
        assert_eq!(s.pool_order.input_ms, at);
        assert!(!s.pool_order.clean, "still waiting, not recomputed");
        s.pool_order.mono_force_ms = s.pool_order.input_ms + 3000;
        let _ = ord_refresh(&mut s, 5);
        assert!(s.pool_order.clean, "3 s of monotonic quiet is enough");
    }
}

#[cfg(test)]
mod fix1224b_store_tests {
    use super::*;

    /// CL-12: a name that is not UTF-8 (U+FFFD after the lossy read) is left out,
    /// the rest of the list stays; same table as the C probe.
    #[test]
    fn channel_names_must_be_utf8() {
        let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let t: [(&[u8], &str); 7] = [
            (b"#abc,#caf\xe9,#def", "#abc,#def"),
            (b"#abc,#caf\xe9", "#abc"),
            ("@#caf\u{e9},~5".as_bytes(), "@#caf\u{e9},~5"),
            (b"-#caf\xe9:kicked,#b", "#b"),
            (b"#a\xef\xbf\xbd,#b", "#b"),
            (b"#a\xc0\xaf,#a\xed\xa0\x80", ""),
            (b"#x,%#y,+#z", "#x,%#y,+#z"),
        ];
        for (inp, want) in t {
            let s = lossy(inp);
            assert!(chan_state_ok(&s));
            assert_eq!(chan_state_clean(&s), want);
        }
        assert!(!chan_state_ok("#abc,,#d"));
        assert!(!chan_state_ok("#abc,"));
    }
}
