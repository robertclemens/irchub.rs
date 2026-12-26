//! The admin command surface, reached only from the SSH console (hub_logic.c
//! `handle_admin_command`).
//!
//! Every reply is a record list (`reply`, docs/console.md §3.1): a result line
//! with a stable code, then data records.  The console lays them out; nothing
//! here formats for a screen.  Returning false means the connection is gone (a
//! failed write already dropped it).  Mutations set `config_dirty` and let the
//! write debounce in `maintenance` flush them, rather than paying
//! PBKDF2 per command.

use crate::connlimits::{self, Group, SetResult};
use crate::consts::*;
use crate::cstr::{now, split_fields, trunc_string};
use crate::reply::Reply;
use crate::state::{
    BotConfig, BotMoveWait, BotRoster, ClientType, HubState, IpAclAdd, Lane, MaskRecord,
    ModesStatus, PeerConfig, QueuedMsg, UserRecord, lww_next_ts, name_valid, parse_uint,
    user_name_valid,
};
use crate::{
    access, auth, client, console, crypto, mesh, modes, opflow, presence, queue, storage, upgrade,
};

fn resp(state: &mut HubState, ci: usize, msg: &str) -> bool {
    client::send_response(state, ci, msg)
}

pub(crate) fn send_reply(state: &mut HubState, ci: usize, r: &mut Reply) -> bool {
    let t = r.text().to_string();
    resp(state, ci, &t)
}

pub(crate) fn admin_err(
    state: &mut HubState,
    ci: usize,
    code: &str,
    msg: &str,
    hint: Option<&str>,
) -> bool {
    let mut r = Reply::new();
    r.err(code, Some(msg), hint);
    send_reply(state, ci, &mut r)
}

/// CMD_ADMIN_FLOOD (2.5.7, BF-3): "list|[bot]" and "clear|<bot>|<source|all>".
fn admin_flood(state: &mut HubState, ci: usize, payload: &str) -> bool {
    const USAGE: &str = "say list [bot] or clear <bot> <source|all>";
    let Some(verb) = wire_field(payload, 0, 8) else {
        return admin_err(state, ci, "flood.usage", USAGE, Some("flood list [bot]"));
    };
    let clear = verb == "clear";
    let nf = payload.split('|').count();
    if (!clear && verb != "list") || (!clear && nf > 2) || (clear && nf != 3) {
        return admin_err(state, ci, "flood.usage", USAGE, Some("flood list [bot]"));
    }
    let who = if nf >= 2 {
        match wire_field(payload, 1, 64) {
            Some(w) => w,
            None => {
                return admin_err(
                    state,
                    ci,
                    "flood.usage",
                    "that bot name is too long",
                    Some("bot list"),
                );
            }
        }
    } else {
        String::new()
    };
    let mut hit: Option<usize> = None;
    if !who.is_empty() {
        hit = bot_by_uuid(state, &who).filter(|&i| state.bots[i].is_active);
        let mut matches = usize::from(hit.is_some());
        if hit.is_none() {
            for (i, b) in state.bots.iter().enumerate() {
                if b.is_active
                    && b.entry("n")
                        .is_some_and(|n| n.value.eq_ignore_ascii_case(&who))
                {
                    if hit.is_none() {
                        hit = Some(i);
                    }
                    matches += 1;
                }
            }
        }
        if hit.is_none() {
            return admin_err(
                state,
                ci,
                "bot.not_found",
                "no registered bot has that nick or uuid",
                Some("bot list"),
            );
        }
        if matches > 1 {
            return admin_err(
                state,
                ci,
                "bot.ambiguous",
                "more than one bot has that nick",
                Some(if clear {
                    "flood clear <uuid> <source|all>"
                } else {
                    "flood list <uuid>"
                }),
            );
        }
    }
    let hit_uuid = hit.map(|i| state.bots[i].uuid.clone());
    if !clear {
        client::flood_sweep(state, crate::cstr::now());
        let mut r = Reply::new();
        r.ok("flood.list");
        if let Some(u) = &hit_uuid {
            r.kv("bot", u);
        }
        let rows: Vec<_> = state
            .floods
            .iter()
            .filter(|f| hit_uuid.as_ref().is_none_or(|u| &f.bot == u))
            .cloned()
            .collect();
        for f in rows {
            let nick = presence::bot_nick_from_config(state, &f.bot);
            r.rec("flood");
            r.kv("uuid", &f.bot);
            opt(&mut r, "nick", &nick);
            r.kv("kind", &f.kind);
            r.kv("source", &f.source);
            r.kvi("n", i64::from(f.n));
            r.kvi("s", i64::from(f.s));
            r.kvi("since", f.since);
            r.kvi("until", f.until);
        }
        return send_reply(state, ci, &mut r);
    }
    let Some(uuid) = hit_uuid else {
        return admin_err(
            state,
            ci,
            "flood.usage",
            "say which bot",
            Some("flood clear <bot> <source|all>"),
        );
    };
    let src = wire_field(payload, 2, FLOOD_SRC_MAX + 1).unwrap_or_default();
    if src.is_empty() || (!src.eq_ignore_ascii_case("all") && !client::flood_src_ok(&src)) {
        return admin_err(
            state,
            ci,
            "flood.usage",
            "say a host, a user name or all",
            Some("flood clear <bot> <source|all>"),
        );
    }
    let what = if src.eq_ignore_ascii_case("all") {
        "*".to_string()
    } else {
        src
    };
    let nick = presence::bot_nick_from_config(state, &uuid);
    let admin_fd = state.clients[ci].fd;
    let by = state.who_client(ci);
    let here = match client::flood_clear_local(state, &uuid, &what) {
        Ok(here) => here,
        Err(e) => return admin_err(state, ci, "flood.busy", e, None),
    };
    let mut told = 0;
    if !here {
        let id = opflow::generate_request_id();
        opflow::forward_seen_check_and_add(state, &id);
        let fwd = format!("{id}|{}|{uuid}|{what}", crate::cstr::now());
        told = client::flood_relay(state, None, CMD_FLOOD_CLEAR, &fwd);
    }
    let shown = if what == "*" { "all" } else { what.as_str() };
    crate::hlog_info!(
        "[ADMIN] {by}: flood clear {shown} for {} ({})\n",
        state.who('b', &uuid),
        if here {
            "linked here"
        } else {
            "asked the other hubs"
        }
    );
    let Some(ci) = refind(state, admin_fd) else {
        return false;
    };
    let mut r = Reply::new();
    r.ok("flood.clear");
    r.kv("uuid", &uuid);
    opt(&mut r, "nick", &nick);
    r.kv("source", shown);
    r.kvb("here", here);
    r.kvi("hubs", told);
    send_reply(state, ci, &mut r)
}

/// The admin connection again after something that may have swap-removed
/// the client list (a disconnect).
fn refind(state: &HubState, fd: i32) -> Option<usize> {
    state.client_by_fd(fd)
}

/// Field `idx` of a '|' payload, None when missing or `cap` bytes or more
/// (hub_logic.c wire_field).
pub(crate) fn wire_field(s: &str, idx: usize, cap: usize) -> Option<String> {
    let mut rest = s;
    for _ in 0..idx {
        rest = &rest[rest.find('|')? + 1..];
    }
    let end = rest
        .find('|')
        .unwrap_or_else(|| rest.find(['\r', '\n']).unwrap_or(rest.len()));
    let f = &rest[..end];
    (f.len() < cap).then(|| f.to_string())
}

/// Field `idx` and everything after it, clamped (hub_logic.c wire_tail).
pub(crate) fn wire_tail(s: &str, idx: usize, cap: usize) -> Option<String> {
    let mut rest = s;
    for _ in 0..idx {
        rest = &rest[rest.find('|')? + 1..];
    }
    let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
    Some(trunc_string(&rest[..end], cap))
}

/// What a C `sscanf("%<w>[^|]")` field accepts: 1..=w bytes (a longer one
/// makes the scan stop short, and the command reads as malformed).
fn scan_ok(f: &str, w: usize) -> bool {
    !f.is_empty() && f.len() <= w
}

/// What `wire_fields_exact` found (C wire_fields_exact(): 1 / 0 / -1).
enum Exact {
    /// Fewer than `min` fields, an empty one before `min`, or one too many.
    Usage,
    /// Field `.0` is longer than its buffer allows.
    TooLong(usize),
}

/// Split the first `caps.len()` '|' fields of a console payload without
/// cutting any: field i may hold at most `caps[i] - 1` bytes (the C buffer
/// with its NUL).  Fields missing past `min` come back empty.
fn wire_fields_exact(payload: &str, caps: &[usize], min: usize) -> Result<Vec<String>, Exact> {
    let n = caps.len();
    let s = crate::cstr::until_nul(payload);
    let mut out: Vec<String> = Vec::with_capacity(n);
    let mut rest = Some(s);
    while let Some(r) = rest {
        if out.len() == n {
            return Err(Exact::Usage); // a field too many
        }
        let (field, next) = match r.find('|') {
            Some(i) => (&r[..i], Some(&r[i + 1..])),
            None => (r, None),
        };
        // the last field of a frame stops at a line end (C: strcspn "\r\n")
        let field = if next.is_none() {
            field.split(['\r', '\n']).next().unwrap_or("")
        } else {
            field
        };
        let i = out.len();
        if field.len() >= caps[i] {
            return Err(Exact::TooLong(i));
        }
        if i < min && field.is_empty() {
            return Err(Exact::Usage);
        }
        out.push(field.to_string());
        rest = next;
    }
    if out.len() < min {
        return Err(Exact::Usage);
    }
    out.resize(n, String::new());
    Ok(out)
}

/// The "too long" answer for a field of user add / user set key.
fn too_long_err(state: &mut HubState, ci: usize, what: &str, cap: usize, usage: &str) -> bool {
    let m = format!("the {what} is too long (at most {} characters)", cap - 1);
    admin_err(state, ci, "user.too_long", &m, Some(usage))
}

/// The token a C `%<w>s` reads: leading blanks skipped, up to the next blank,
/// at most w bytes; None when there is none (the scan fails).
fn scan_word(f: &str, w: usize) -> Option<String> {
    f.split_whitespace().next().map(|t| trunc_string(t, w + 1))
}

/// Peer hubs a sync sent now reaches, and bots a config push reaches.
pub(crate) fn linked_peer_count(state: &HubState) -> i64 {
    state
        .clients
        .iter()
        .filter(|c| c.typ == ClientType::Hub && c.authenticated)
        .count() as i64
}

pub(crate) fn local_bot_count(state: &HubState) -> i64 {
    state
        .clients
        .iter()
        .filter(|c| c.typ == ClientType::Bot && c.authenticated && !c.superseded)
        .count() as i64
}

fn local_bot_client(state: &HubState, uuid: &str) -> Option<usize> {
    state
        .clients
        .iter()
        .position(|c| c.typ == ClientType::Bot && c.authenticated && !c.superseded && c.id == uuid)
}

pub(crate) fn hub_display_name(state: &HubState) -> &str {
    if state.hub_friendly_name.is_empty() {
        "hub"
    } else {
        &state.hub_friendly_name
    }
}

/// The freshest roster report of a bot some other hub holds.
fn roster_best<'a>(state: &'a HubState, uuid: &str) -> Option<&'a BotRoster> {
    let mut best: Option<&BotRoster> = None;
    for e in state.roster.iter().filter(|e| e.bot_uuid == uuid) {
        if best.is_none_or(|b| e.reported_at >= b.reported_at) {
            best = Some(e);
        }
    }
    best
}

/// Does the bot's hl| hub list hold this hub key (addr/fp,addr/fp...)?
fn bot_hl_has(b: &BotConfig, ed_pub: &[u8]) -> bool {
    let Some(hl) = b.entry("hl") else {
        return false;
    };
    if !storage::hublist_valid(&hl.value) {
        return false;
    }
    let fp = crypto::hl_fp(ed_pub);
    hl.value
        .split(',')
        .any(|e| e.split_once('/').is_some_and(|(_, f)| f == fp))
}

/// bot move's target among every hub heard of, any hops: by uuid, or by name
/// (case-insensitive).  The number of matches, (uuid, name) of the first.
/// C `move_hub_find`.
fn move_hub_find(state: &HubState, to: &str) -> (usize, Option<(String, String)>) {
    let mut n = 0;
    let mut first = None;
    for m in &state.mesh_hubs {
        let by_uuid = m.uuid == to;
        if !by_uuid && !(!m.name.is_empty() && m.name.eq_ignore_ascii_case(to)) {
            continue;
        }
        let shown = if m.name.is_empty() {
            m.uuid.clone()
        } else {
            m.name.clone()
        };
        if by_uuid {
            return (1, Some((m.uuid.clone(), shown)));
        }
        if n == 0 {
            first = Some((m.uuid.clone(), shown));
        }
        n += 1;
    }
    (n, first)
}

/// bot move <bot> hub [<hub>] | server <server>: payload bot|kind|to.  The
/// action runs on the bot's home hub; a console elsewhere asks it over the
/// mesh (CMD_BOT_MOVE_REQ, plan H2).  hub <hub>: the target must be in the
/// bot's own hl| list (a pinned key) and reachable from the home hub over any
/// hops (`move_hub_find` / `presence::p2_hub_key` / `presence2::hub_reachable`);
/// the bot is sent that hub's Ed25519 key (CMD_BOT_HUB_MOVE) and dials it next, its IRC
/// link kept.  hub with no target: its hub link is dropped and it dials a hub
/// of its list (the old bot kick).  server: a usable pool entry; CMD_BOT_MOVE
/// <bot>|<entry> moves its IRC link there now.  `by` names who asked (log).
/// `bc` is the bot's client; a drop shifts the client list, so callers
/// re-find any index they hold.  C `bot_move_act`.
#[allow(clippy::too_many_arguments)]
fn bot_move_act(
    state: &mut HubState,
    by: &str,
    bi: usize,
    who: &str,
    bc: usize,
    kind: &str,
    to: &str,
    r: &mut Reply,
) {
    let w64 = trunc_string(who, 65);
    if kind == "hub" && to.is_empty() {
        let uuid = state.bots[bi].uuid.clone();
        let since = state.clients[bc].connected_at;
        let ip = trunc_string(state.bot_addr(&state.clients[bc]), 64);
        crate::hlog_warning!("[HUB] {by}: dropping bot {who}'s link (bot move hub)\n");
        auth::disconnect_client(state, bc);
        r.ok("bot.kicked");
        r.kv("uuid", &uuid);
        if who != uuid {
            r.kv("nick", who);
        }
        r.kvi("since", since);
        r.kv("ip", &ip);
        r.kv("hub_name", hub_display_name(state));
        return;
    }
    if kind == "hub" {
        let me = hub_display_name(state).to_string();
        if to.eq_ignore_ascii_case(&me) || to == state.hub_uuid {
            let msg = format!("{w64} is already on {}", trunc_string(&me, 65));
            r.err("bot.move_refused", Some(&msg), None);
            return;
        }
        // Any hub of the mesh: a configured peer, else one heard of over any
        // hops.  It must be reachable now, not linked here: the bot dials it
        // itself, with the key it pinned.
        let pi = peer_find(state, to);
        let (tu, tn) = if let Some(pi) = pi {
            let p = &state.peers[pi];
            let tn = if p.friendly_name.is_empty() {
                to.to_string()
            } else {
                p.friendly_name.clone()
            };
            (p.uuid.clone(), tn)
        } else {
            match move_hub_find(state, to) {
                (0, _) => {
                    let msg = format!(
                        "no hub {} anywhere in the mesh: none with that uuid or name",
                        trunc_string(to, 65)
                    );
                    r.err("peer.not_found", Some(&msg), Some("hub list"));
                    return;
                }
                (1, Some(f)) => f,
                _ => {
                    let msg = format!("more than one hub is called {}", trunc_string(to, 65));
                    r.err(
                        "bot.move_refused",
                        Some(&msg),
                        Some("bot move <bot> hub <uuid>"),
                    );
                    return;
                }
            }
        };
        let linked = pi.is_some_and(|pi| peer_client(state, &state.peers[pi]).is_some());
        let reach = linked || crate::presence2::hub_reachable(state, &tu);
        let key = match pi {
            Some(pi) if state.peers[pi].has_pubkey => Some(state.peers[pi].ed_pub),
            _ => crate::presence::p2_hub_key(state, &tu),
        };
        let why = if !reach {
            Some("it is not reachable from the bot's hub")
        } else if key.is_none() {
            Some("the bot's hub holds no key for it")
        } else if !key.is_some_and(|k| bot_hl_has(&state.bots[bi], &k)) {
            Some("it is not in the bot's hub list")
        } else {
            None
        };
        let (Some(key), None) = (key, why) else {
            let msg = format!(
                "{w64} cannot move to {}: {}",
                trunc_string(&tn, 65),
                why.unwrap_or_default()
            );
            r.err("bot.move_refused", Some(&msg), Some("hub list"));
            return;
        };
        let k = crypto::b64_encode(&key);
        let sent = QueuedMsg::new(CMD_BOT_HUB_MOVE, Lane::Urgent, k.as_bytes())
            .is_some_and(|m| crate::queue::enqueue(&mut state.clients[bc], m));
        if !sent {
            r.err("bot.move_refused", Some("the bot's link is full"), None);
            return;
        }
        let name = tn;
        crate::hlog_info!("[HUB] {by}: moving bot {who} to {}\n", state.who('h', &tu));
        r.ok("bot.moved");
        r.kv("bot", who);
        r.kv("kind", "hub");
        r.kv("from", &me);
        r.kv("to", &name);
        return;
    }
    let Some(s) = crate::pool::find(state, to).filter(|s| !s.deleted) else {
        let msg = format!("no server {} in the pool", trunc_string(to, 65));
        r.err("server.not_found", Some(&msg), Some("server list"));
        return;
    };
    if s.state != crate::pool_rec::PoolState::Ok {
        let msg = format!(
            "{w64} cannot move to {}: that server is not usable",
            trunc_string(&s.host, 65)
        );
        r.err("bot.move_refused", Some(&msg), Some("server list"));
        return;
    }
    let c = &state.clients[bc];
    if c.bot_irc_entry == s.uuid && c.bot_irc_link == "up" {
        let msg = format!("{w64} is already on {}", trunc_string(&s.host, 65));
        r.err("bot.move_refused", Some(&msg), None);
        return;
    }
    // maxperhost (plan §12): only a server its order names
    if crate::pool::order_line(state, &c.id).is_some()
        && crate::pool::order_place(state, &c.id, &s.uuid).is_none()
    {
        let msg = format!(
            "{w64} cannot move to {}: that server has maxperhost ({}) bots from its host",
            trunc_string(&s.host, 65),
            crate::pool::maxperhost(state).0
        );
        r.err("bot.move_refused", Some(&msg), Some("server order"));
        return;
    }
    let c = &state.clients[bc];
    let pl = format!("{}|{}", c.id, s.uuid);
    let sent = QueuedMsg::new(CMD_BOT_MOVE, Lane::Urgent, pl.as_bytes())
        .is_some_and(|m| crate::queue::enqueue(&mut state.clients[bc], m));
    if !sent {
        r.err("bot.move_refused", Some("the bot's link is full"), None);
        return;
    }
    crate::hlog_info!(
        "[HUB] {by}: moving bot {who} to server {}:{}\n",
        s.host,
        s.port
    );
    r.ok("bot.moved");
    r.kv("bot", who);
    r.kv("kind", "server");
    r.kv("to", &format!("{}:{}", s.host, s.port));
    r.kv(
        "note",
        "moved now; the server order may move it back at a rebalance",
    );
}

/// CMD_BOT_MOVE_REQ / _ANS to every hub linked here but `skip`.  C
/// `bot_move_mesh_flood`.
/// Returns (hubs eligible, sends accepted).
fn bot_move_mesh_flood(
    state: &mut HubState,
    skip: Option<usize>,
    cmd: u8,
    payload: &str,
) -> (i64, i64) {
    let (mut eligible, mut told) = (0, 0);
    for pi in state.peer_clients() {
        if Some(pi) != skip {
            eligible += 1;
            if queue::send_urgent(&mut state.clients[pi], cmd, payload) {
                told += 1;
            }
        }
    }
    (eligible, told)
}

/// True while a bot with this uuid is authenticated on this hub.
fn bot_session_here(state: &HubState, uuid: &str) -> bool {
    state
        .clients
        .iter()
        .any(|c| c.typ == ClientType::Bot && c.authenticated && c.id == uuid)
}

/// C `bot_move_kind_ok`.
fn bot_move_kind_ok(kind: &str, to: &str) -> bool {
    if kind != "hub" && kind != "server" {
        return false;
    }
    if kind == "server" && to.is_empty() {
        return false;
    }
    !to.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// C `admin_bot_move`.
fn admin_bot_move(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let nf = mf_field_count(payload);
    let sel = wire_field(payload, 0, 64);
    let kind = wire_field(payload, 1, 16);
    let to = if nf > 2 {
        wire_field(payload, 2, 272)
    } else {
        Some(String::new())
    };
    let (Some(sel), Some(kind), Some(to)) = (sel, kind, to) else {
        return bot_move_usage(state, ci);
    };
    if sel.is_empty() || nf > 3 || !bot_move_kind_ok(&kind, &to) {
        return bot_move_usage(state, ci);
    }
    let mut bi = bot_by_uuid(state, &sel).filter(|&i| state.bots[i].is_active);
    let nick_is = |b: &BotConfig| {
        b.is_active
            && b.entry("n")
                .is_some_and(|n| n.value.eq_ignore_ascii_case(&sel))
    };
    let mut matches = usize::from(bi.is_some());
    if bi.is_none() {
        let all: Vec<usize> = (0..state.bots.len())
            .filter(|&i| nick_is(&state.bots[i]))
            .collect();
        bi = all.first().copied();
        matches = all.len();
    }
    let Some(bi) = bi else {
        let msg = format!(
            "no registered bot is called or has the uuid \"{}\"",
            trunc_string(&sel, 65)
        );
        return admin_err(state, ci, "bot.not_found", &msg, Some("bot list"));
    };
    if matches > 1 {
        return admin_err(
            state,
            ci,
            "bot.ambiguous",
            "more than one bot has that nick",
            Some("bot move <uuid> ..."),
        );
    }
    let uuid = state.bots[bi].uuid.clone();
    let nick = presence::bot_nick_from_config(state, &uuid);
    let who = if nick.is_empty() { uuid.clone() } else { nick };
    let w64 = trunc_string(&who, 65);
    let mut r = Reply::new();
    if let Some(bc) = local_bot_client(state, &uuid) {
        let by = state.who_client(ci);
        let admin_fd = state.clients[ci].fd;
        bot_move_act(state, &by, bi, &who, bc, &kind, &to, &mut r);
        // a dropped bot shifts the client list
        let Some(ci) = refind(state, admin_fd) else {
            return false;
        };
        return send_reply(state, ci, &mut r);
    }
    let Some(e) = roster_best(state, &uuid) else {
        let msg = format!("{w64} is not connected to any hub");
        r.err("bot.offline", Some(&msg), Some("bot show"));
        return send_reply(state, ci, &mut r);
    };
    let hub_name = e.hub_name.clone();
    // On another hub: ask it over the mesh, answer when it answers.
    let me = admin_of_client(state, ci);
    let slot = state.bot_move_wait.iter().position(|w| !w.active);
    // HL2-7: say why -- a console whose admin record is gone is not "busy"
    let Some(me) = me else {
        return admin_err(
            state,
            ci,
            "bot.not_admin",
            "this console's admin record is gone",
            Some("log in again as a current admin"),
        );
    };
    let Some(slot) = slot else {
        return admin_err(
            state,
            ci,
            "bot.busy",
            "too many bot moves in flight",
            Some("try again in a few seconds"),
        );
    };
    let id = opflow::generate_request_id();
    opflow::forward_seen_check_and_add(state, &id);
    let fwd = format!(
        "{id}|{}|{}|{}|{uuid}|{kind}|{to}",
        now(),
        state.hub_uuid,
        state.user_records[me].uuid
    );
    let (eligible, told) = bot_move_mesh_flood(state, None, CMD_BOT_MOVE_REQ, &fwd);
    if told == 0 && eligible > 0 {
        r.err(
            "bot.forward_failed",
            Some("could not pass the request to a linked hub"),
            Some("try again in a few seconds"),
        );
        r.kv("hub_name", &hub_name);
        return send_reply(state, ci, &mut r);
    }
    if told == 0 {
        let h64 = trunc_string(&hub_name, 65);
        let msg = format!("{w64} is on {h64} and no hub is linked here");
        let hint = format!("run it on {h64}");
        r.err("bot.not_local", Some(&msg), Some(&hint));
        r.kv("hub_name", &hub_name);
        return send_reply(state, ci, &mut r);
    }
    let (fd, serial) = (state.clients[ci].fd, state.clients[ci].conn_serial);
    state.bot_move_wait[slot] = BotMoveWait {
        active: true,
        id: trunc_string(&id, 64),
        who: trunc_string(&who, MAX_NICK + 40),
        admin_fd: fd,
        admin_serial: serial,
        deadline: now() + BOT_MOVE_WAIT,
    };
    crate::hlog_info!(
        "[HUB] {}: bot move {who} {kind}{}{to} asked of {hub_name} (id:{id})\n",
        state.who_client(ci),
        if to.is_empty() { "" } else { " " }
    );
    true
}

fn bot_move_usage(state: &mut HubState, ci: usize) -> bool {
    admin_err(
        state,
        ci,
        "bot.usage",
        "say which bot, hub or server, and where",
        Some("bot move <bot> hub [<hub>]  |  bot move <bot> server <host[:port]>"),
    )
}

/// CMD_BOT_MOVE_REQ from a peer: act if the bot is ours, else pass it on.  C
/// `process_peer_bot_move_req`.
pub(crate) fn peer_bot_move_req(state: &mut HubState, pi: usize, payload: &str) {
    let caps = [64, 24, 40, 40, 40, 16, 272];
    let f: Option<Vec<String>> = (mf_field_count(payload) == 7)
        .then(|| {
            caps.iter()
                .enumerate()
                .map(|(i, &cap)| wire_field(payload, i, cap))
                .collect()
        })
        .flatten();
    let ok = f.as_ref().is_some_and(|f| {
        !f[0].is_empty()
            && upgrade::plan_field_ok(&f[0])
            && crate::cstr::is_uuid(&f[2])
            && crate::cstr::is_uuid(&f[3])
            && crate::cstr::is_uuid(&f[4])
            && bot_move_kind_ok(&f[5], &f[6])
    });
    let (Some(f), true) = (f, ok) else {
        let ip = state.clients[pi].ip.clone();
        crate::hlog_warning!("[HUB] Malformed BOT_MOVE_REQ from peer {ip}\n");
        return;
    };
    let (id, origin, admin, bu, kind, to) = (&f[0], &f[2], &f[3], &f[4], &f[5], &f[6]);
    let t = crate::cstr::atoll(&f[1]);
    let age = if t > 0 { now() - t } else { 0 };
    if t <= 0 || !(-CFG_RESYNC_TTL..=CFG_RESYNC_TTL).contains(&age) {
        return;
    }
    if opflow::forward_seen_check_and_add(state, id) {
        return;
    }
    let bi = bot_by_uuid(state, bu).filter(|&i| state.bots[i].is_active);
    let bc = bi.and_then(|_| local_bot_client(state, bu));
    let (Some(bi), Some(bc)) = (bi, bc) else {
        bot_move_mesh_flood(state, Some(pi), CMD_BOT_MOVE_REQ, payload);
        return;
    };
    // Ours.  Never trust the forwarder: the admin's +b from our own record.
    let u = state
        .user_records
        .iter()
        .find(|u| u.uuid == *admin && u.is_active)
        .map(|u| (u.uuid.clone(), u.name.clone(), u.typ));
    let nick = presence::bot_nick_from_config(state, bu);
    let who = if nick.is_empty() { bu.clone() } else { nick };
    let by = format!(
        "admin {} via {}",
        trunc_string(u.as_ref().map_or(admin.as_str(), |u| u.1.as_str()), 64),
        trunc_string(&state.who('h', origin), 64)
    );
    let mut r = Reply::new();
    let flagged = u
        .as_ref()
        .is_some_and(|u| u.2 == 'a' && access::user_has_flag(state, &u.0, 'b'));
    if !flagged {
        crate::hlog_warning!("[HUB] {by}: bot move {who} refused: needs +b\n");
        let msg = format!("this needs +b ({})", admin_flag_word('b'));
        r.err(
            "user.no_flag",
            Some(&msg),
            Some("ask a full admin (+a) for the flag"),
        );
    } else {
        bot_move_act(state, &by, bi, &who, bc, kind, to, &mut r);
    }
    let text = r.text().to_string();
    if !text.is_empty() && text.len() <= BOT_MOVE_ANS_MAX {
        let ans = format!("{id}|{origin}|{text}");
        opflow::forward_seen_check_and_add(state, &format!("{id}:a"));
        bot_move_mesh_flood(state, None, CMD_BOT_MOVE_ANS, &ans);
    }
}

/// A reply carried back: ok|bot.moved / ok|bot.kicked, or an err| the home
/// hub's move can give.  Anything else is not shown to a console.  C
/// `bot_move_ans_text_ok`.
fn bot_move_ans_text_ok(t: &str) -> bool {
    const OK: [&str; 6] = [
        "ok|bot.moved",
        "ok|bot.kicked",
        "err|bot.move_refused",
        "err|peer.not_found",
        "err|server.not_found",
        "err|user.no_flag",
    ];
    OK.iter().any(|k| {
        t.strip_prefix(k)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['|', '\n']))
    })
}

/// The console a wait slot answers, if it is still there.  C `bot_move_admin`.
fn bot_move_admin(state: &HubState, fd: i32, serial: u64) -> Option<usize> {
    if fd < 0 {
        return None;
    }
    state
        .clients
        .iter()
        .position(|c| c.internal && c.fd == fd && c.conn_serial == serial)
}

/// CMD_BOT_MOVE_ANS from a peer: ours to answer, or pass it on.  C
/// `process_peer_bot_move_ans`.
pub(crate) fn peer_bot_move_ans(state: &mut HubState, pi: usize, payload: &str) {
    let text = payload.find('|').and_then(|a| {
        payload[a + 1..]
            .find('|')
            .map(|b| &payload[a + 1 + b + 1..])
    });
    let id = wire_field(payload, 0, 64);
    let origin = wire_field(payload, 1, 40);
    let ok = matches!((text, &id, &origin), (Some(t), Some(id), Some(o))
        if !id.is_empty()
            && upgrade::plan_field_ok(id)
            && crate::cstr::is_uuid(o)
            && t.len() <= BOT_MOVE_ANS_MAX
            && bot_move_ans_text_ok(t));
    let (Some(text), Some(id), Some(origin), true) = (text, id, origin, ok) else {
        let ip = state.clients[pi].ip.clone();
        crate::hlog_warning!("[HUB] Malformed BOT_MOVE_ANS from peer {ip}\n");
        return;
    };
    if opflow::forward_seen_check_and_add(state, &format!("{id}:a")) {
        return;
    }
    if origin != state.hub_uuid {
        bot_move_mesh_flood(state, Some(pi), CMD_BOT_MOVE_ANS, payload);
        return;
    }
    let Some(i) = state
        .bot_move_wait
        .iter()
        .position(|w| w.active && w.id == id)
    else {
        return;
    };
    let (fd, serial) = (
        state.bot_move_wait[i].admin_fd,
        state.bot_move_wait[i].admin_serial,
    );
    state.bot_move_wait[i].active = false;
    if let Some(a) = bot_move_admin(state, fd, serial) {
        let text = text.to_string();
        client::send_response(state, a, &text);
    }
}

/// The lookup thread's job id.  A unit test gets a made-up id and no thread:
/// the resolver's result queue is shared by every test in the process.
fn start_lookup(name: &str) -> u64 {
    #[cfg(test)]
    {
        let _ = name;
        4242
    }
    #[cfg(not(test))]
    crate::resolve::start(name)
}

/// addr_lookup_gate() (2.5.6): a hub add / network join naming a host name
/// looks it up first.  None = the caller goes on (an IP literal, or this is
/// the re-run with the answer in `state.addr_ok`); Some = what to return
/// (queued: the console is answered when the lookup lands, or refused now).
fn addr_lookup_gate(
    state: &mut HubState,
    ci: usize,
    cmd: u8,
    payload: &str,
    addr: &str,
    pin: Option<crate::state::AddrPin>,
) -> Option<bool> {
    let (crate::addr::AddrKind::Name, canon) = crate::addr::addr_canon(addr)? else {
        return None;
    };
    if state.addr_ok.as_ref().is_some_and(|ok| ok.name == canon) {
        return None;
    }
    let slot = state.addr_wait.iter().position(|w| !w.active);
    let job = match slot {
        Some(_) if payload.len() < ADDR_WAIT_PAYLOAD => start_lookup(&canon),
        _ => 0,
    };
    let (Some(slot), true) = (slot, job != 0) else {
        return Some(admin_err(
            state,
            ci,
            "peer.lookup_busy",
            "too many host-name lookups at once",
            Some("try again in a moment"),
        ));
    };
    let (fd, serial) = (state.clients[ci].fd, state.clients[ci].conn_serial);
    state.addr_wait[slot] = crate::state::AddrWait {
        active: true,
        job,
        admin_fd: fd,
        admin_serial: serial,
        cmd,
        payload: payload.to_string(),
        deadline: now() + ADDR_WAIT_SECS,
        pin,
    };
    Some(true)
}

/// addr_wait_refuse(): answer slot's console that the lookup failed.
fn addr_wait_refuse(state: &mut HubState, slot: usize, res: &crate::resolve::Resolved) {
    let (fd, serial) = (
        state.addr_wait[slot].admin_fd,
        state.addr_wait[slot].admin_serial,
    );
    state.addr_wait[slot].active = false;
    let Some(a) = bot_move_admin(state, fd, serial) else {
        return;
    };
    let m = format!(
        "{}: {}",
        trunc_string(&res.name, HUB_ADDR_MAX),
        crate::resolve::err_text(res.err)
    );
    admin_err(
        state,
        a,
        "peer.lookup",
        &m,
        Some(if res.err == crate::resolve::NOHOST {
            "check the name, or give the hub's IP address"
        } else {
            "try again, or give the hub's IP address"
        }),
    );
}

/// hub_addr_wait_answer(): `res` answers a waiting console command (true;
/// it runs again with the answer, or is refused), else false.
pub fn addr_wait_answer(state: &mut HubState, res: &crate::resolve::Resolved) -> bool {
    let Some(slot) = state
        .addr_wait
        .iter()
        .position(|w| w.active && w.job == res.id)
    else {
        return false;
    };
    if res.err != crate::resolve::OK {
        crate::hlog_info!(
            "[PEER] {}: {}: {}\n",
            if state.addr_wait[slot].cmd == CMD_ADMIN_SET_PEER_ADDR {
                "hub set address"
            } else if state.addr_wait[slot].cmd == CMD_ADMIN_NETWORK {
                "network join"
            } else {
                "hub add"
            },
            res.name,
            crate::resolve::err_text(res.err)
        );
        addr_wait_refuse(state, slot, res);
        return true;
    }
    let (fd, serial) = (
        state.addr_wait[slot].admin_fd,
        state.addr_wait[slot].admin_serial,
    );
    state.addr_wait[slot].active = false;
    let Some(a) = bot_move_admin(state, fd, serial) else {
        return true;
    };
    // the command runs again, from the top (flags, freeze, every check)
    let payload = std::mem::take(&mut state.addr_wait[slot].payload);
    let cmd = state.addr_wait[slot].cmd;
    state.addr_ok = Some(res.clone());
    // the slot is free again, but its pin is still ours until the re-run ends
    state.addr_pin = state.addr_wait[slot].pin.take();
    handle_admin_command(state, a, cmd, &payload, payload.as_bytes(), payload.len());
    state.addr_pin = None;
    state.addr_ok = None;
    true
}

/// hub_addr_wait_tick(): refuse the waits past ADDR_WAIT_SECS (the thread
/// may still answer: that answer then matches no slot).
pub fn addr_wait_tick(state: &mut HubState, t: i64) {
    for i in 0..state.addr_wait.len() {
        if !state.addr_wait[i].active || t < state.addr_wait[i].deadline {
            continue;
        }
        let mut res = crate::resolve::Resolved {
            err: crate::resolve::TIMEOUT,
            ..Default::default()
        };
        let pl = state.addr_wait[i].payload.clone();
        if state.addr_wait[i].cmd == CMD_ADMIN_SET_PEER_ADDR {
            // <sel>|<addr>|<port>: the name is the second field
            let f: Vec<&str> = pl.splitn(3, '|').collect();
            if f.len() == 3
                && let Some((_, c)) = crate::addr::addr_canon(f[1])
            {
                res.name = c;
            }
            addr_wait_refuse(state, i, &res);
            continue;
        }
        let pl = if state.addr_wait[i].cmd != CMD_ADMIN_ADD_PEER {
            pl.splitn(3, '|').nth(2).unwrap_or("").to_string()
        } else {
            pl
        };
        if let Some((addr, ..)) = peer_payload_parse(&pl)
            && let Some((_, c)) = crate::addr::addr_canon(&addr)
        {
            res.name = c;
        }
        addr_wait_refuse(state, i, &res);
    }
}

/// hub_addr_wait_forget(): a console went away: its lookups answer nobody.
pub fn addr_wait_forget(state: &mut HubState, fd: i32, serial: u64) {
    for w in state
        .addr_wait
        .iter_mut()
        .filter(|w| w.active && w.admin_fd == fd && w.admin_serial == serial)
    {
        w.active = false;
    }
}

/// A console went away: its remote moves answer nobody.  C
/// `hub_bot_move_forget_admin`.
pub fn bot_move_forget_admin(state: &mut HubState, fd: i32, serial: u64) {
    for w in state
        .bot_move_wait
        .iter_mut()
        .filter(|w| w.active && w.admin_fd == fd && w.admin_serial == serial)
    {
        w.active = false;
    }
}

/// End the remote moves no hub answered in BOT_MOVE_WAIT s.  C
/// `hub_bot_move_tick`.
pub fn bot_move_tick(state: &mut HubState, t: i64) {
    for i in 0..state.bot_move_wait.len() {
        let w = &state.bot_move_wait[i];
        if !w.active || t < w.deadline {
            continue;
        }
        let (who, id, fd, serial) = (w.who.clone(), w.id.clone(), w.admin_fd, w.admin_serial);
        state.bot_move_wait[i].active = false;
        let a = bot_move_admin(state, fd, serial);
        crate::hlog_info!("[HUB] bot move {who} (id:{id}): no hub answered in {BOT_MOVE_WAIT} s\n");
        let Some(a) = a else {
            continue;
        };
        let msg = format!(
            "no hub answered for {} in {BOT_MOVE_WAIT} s",
            trunc_string(&who, 65)
        );
        admin_err(
            state,
            a,
            "bot.no_answer",
            &msg,
            Some("bot show (it may have just moved)"),
        );
    }
}

fn bot_by_uuid(state: &HubState, uuid: &str) -> Option<usize> {
    state.bots.iter().position(|b| b.uuid == uuid)
}

/// Online anywhere on the mesh: connected here, or in a peer's roster.
fn bot_online(state: &HubState, uuid: &str) -> bool {
    local_bot_client(state, uuid).is_some() || roster_best(state, uuid).is_some()
}

/// Distinct bots online on the whole network (here + every roster).
fn network_bots_online(state: &HubState) -> i64 {
    state
        .bots
        .iter()
        .filter(|b| b.is_active && bot_online(state, &b.uuid))
        .count() as i64
}

/// Every hub in the mesh tree (its H rows: this hub, its peers and the hubs
/// beyond them), as (online, total).
fn network_hubs(state: &HubState) -> (i64, i64) {
    let (mut up, mut total) = (0, 0);
    for row in presence::build_tree(state).split('\n') {
        // H|depth|name|uuid|online|...
        let f: Vec<&str> = row.splitn(6, '|').collect();
        if f[0] == "H" && f.len() >= 5 {
            total += 1;
            if f[4].starts_with('1') {
                up += 1;
            }
        }
    }
    (up, total)
}

/// bot|uuid|nick|online|ver|base|started|server|hub|hub_uuid|hub_name|ip|
///     since|fp|seen|mask|network|link|place|of|chans — every
///     field the hub has for one bot.  started is the bot's own start
///     (uptime), since its link to its hub; mask the stored h (also offline).
fn reply_bot(state: &HubState, r: &mut Reply, b: &BotConfig) {
    let c = local_bot_client(state, &b.uuid).map(|i| &state.clients[i]);
    let e = if c.is_some() {
        None
    } else {
        roster_best(state, &b.uuid)
    };
    // "seen" is synced between hubs: the last time it authenticated anywhere
    let mut seen = b.last_sync_time;
    if let Some(s) = b.entry("seen")
        && s.timestamp > seen
    {
        seen = s.timestamp;
    }
    if let Some(c) = c
        && c.last_seen > seen
    {
        seen = c.last_seen;
    }
    r.rec("bot");
    r.kv("uuid", &b.uuid);
    if let Some(n) = b.entry("n")
        && !n.value.is_empty()
    {
        r.kv("nick", &n.value);
    }
    r.kvb("online", c.is_some() || e.is_some());
    if let Some(h) = b.entry("h")
        && !h.value.is_empty()
    {
        r.kv("mask", &h.value);
    }
    let (net, link, ent, chans) = match (c, e) {
        (Some(c), _) => (
            c.bot_irc_network.as_str(),
            c.bot_irc_link.as_str(),
            c.bot_irc_entry.as_str(),
            c.bot_chan_state.as_str(),
        ),
        (None, Some(e)) => (
            e.irc_network.as_str(),
            e.irc_link.as_str(),
            e.irc_entry.as_str(),
            e.chan_state.as_str(),
        ),
        _ => ("", "", "", ""),
    };
    opt(r, "network", net);
    opt(r, "link", link);
    if let Some((place, of)) = crate::pool::order_place(state, &b.uuid, ent) {
        r.kvi("place", place);
        r.kvi("of", of);
    }
    opt(r, "chans", chans);
    if let Some(c) = c {
        opt(r, "ver", &c.bot_version);
        opt(r, "base", &c.bot_variant);
        opt(r, "cron", &c.bot_cron);
        if c.bot_started > 0 {
            r.kvi("started", c.bot_started);
        }
        opt(r, "server", &c.bot_server);
        r.kv("hub", "local");
        opt(r, "hub_uuid", &state.hub_uuid);
        r.kv("hub_name", hub_display_name(state));
        r.kv("ip", state.bot_addr(c));
        r.kvi("since", c.connected_at);
    } else if let Some(e) = e {
        opt(r, "ver", &e.version);
        opt(r, "base", &e.variant);
        opt(r, "cron", &e.cron);
        if e.connected_at > 0 {
            r.kvi("started", e.connected_at);
        }
        opt(r, "server", &e.server);
        r.kv("hub", "peer");
        r.kv("hub_uuid", &e.hub_uuid);
        r.kv("hub_name", &e.hub_name);
        if e.link_since > 0 {
            r.kvi("since", e.link_since);
        }
        opt(r, "ip", &e.ip);
    }
    if let Some(p) = b.entry("pub")
        && !p.value.is_empty()
    {
        r.kv("fp", &crypto::key_fingerprint_b64(&p.value));
    }
    r.kvi("seen", seen);
}

/// key=value only when the value is not empty.
fn opt(r: &mut Reply, k: &str, v: &str) {
    if !v.is_empty() {
        r.kv(k, v);
    }
}

/// Index of the configured peer `sel` names: its number in peer list
/// (1..n), its uuid, or its name (any case).
fn peer_find(state: &HubState, sel: &str) -> Option<usize> {
    if let Some(v) = parse_uint(sel, MAX_PEERS as u64)
        && v >= 1
        && v as usize <= state.peers.len()
    {
        return Some(v as usize - 1);
    }
    if let Some(i) = state
        .peers
        .iter()
        .position(|p| !p.uuid.is_empty() && p.uuid == sel)
    {
        return Some(i);
    }
    state
        .peers
        .iter()
        .position(|p| !p.friendly_name.is_empty() && p.friendly_name.eq_ignore_ascii_case(sel))
}

fn peer_client(state: &HubState, p: &PeerConfig) -> Option<usize> {
    if p.fd < 0 {
        return None;
    }
    state
        .clients
        .iter()
        .position(|c| c.typ == ClientType::Hub && c.authenticated && c.fd == p.fd)
}

fn peer_key_fp(p: &PeerConfig) -> String {
    let mut k = [0u8; COMBINED_KEY_LEN];
    k[..ED25519_KEY_LEN].copy_from_slice(&p.ed_pub);
    k[ED25519_KEY_LEN..].copy_from_slice(&p.x25519_pub);
    crypto::key_fingerprint(&k)
}

/// peer|n|uuid|name|ip|port|remote_ip|up|since|base|ver|started|bots|fp
/// [|bots_list|gossip]: since = the link's connect time while up, the time
/// it went down while down (absent: never up since this hub started).
fn reply_peer(state: &HubState, r: &mut Reply, i: usize, detail: bool) {
    let p = &state.peers[i];
    let c = peer_client(state, p).map(|ci| &state.clients[ci]);
    let mh = if p.uuid.is_empty() {
        None
    } else {
        presence::mesh_hub_find(state, &p.uuid).map(|m| &state.mesh_hubs[m])
    };
    r.rec("peer");
    r.kvi("n", i as i64 + 1);
    opt(r, "uuid", &p.uuid);
    opt(r, "name", &p.friendly_name);
    r.kv("ip", &p.ip);
    r.kvi("port", i64::from(p.port));
    // 2.5.6, a host name: where it was seen from shows in the list only when
    // that is not one of the addresses the name resolved to
    let seen_resolved = !detail && p.resolved.contains(&p.remote_ip);
    if !seen_resolved {
        opt(r, "remote_ip", &p.remote_ip);
    }
    if detail && crate::addr::addr_is_name(&p.ip) {
        r.kvb("named", true);
        if !p.resolved.is_empty() {
            r.kv("resolved", &p.resolved.join(","));
            r.kvi("resolved_at", p.resolved_at);
        }
        if p.resolve_err != crate::resolve::OK && p.resolve_err_at >= p.resolved_at {
            r.kv("resolve_err", crate::resolve::err_text(p.resolve_err));
            r.kvi("resolve_err_at", p.resolve_err_at);
        }
    }
    r.kvb("up", c.is_some());
    if let Some(c) = c {
        r.kvi("since", c.connected_at);
    } else if p.link_down_at > 0 {
        r.kvi("since", p.link_down_at);
    }
    let var = if !p.remote_variant.is_empty() {
        p.remote_variant.as_str()
    } else {
        mh.map_or("", |m| m.variant.as_str())
    };
    let ver = if !p.remote_version.is_empty() {
        p.remote_version.as_str()
    } else {
        mh.map_or("", |m| m.version.as_str())
    };
    let started = if p.remote_started != 0 {
        p.remote_started
    } else {
        mh.map_or(0, |m| m.started)
    };
    opt(r, "base", var);
    opt(r, "ver", ver);
    if let Some(m) = mh {
        opt(r, "cron", &m.cron);
    }
    if c.is_some() && started > 0 {
        r.kvi("started", started);
    }
    let mut bots = 0;
    let mut list = String::new();
    let mut lo = 0usize;
    if !p.uuid.is_empty() {
        for e in state.roster.iter().filter(|e| e.hub_uuid == p.uuid) {
            bots += 1;
            let nm = if e.nick.is_empty() {
                &e.bot_uuid
            } else {
                &e.nick
            };
            // list[1024]: what snprintf keeps, and nothing after a cut; HL2-8:
            // measure the string that is written (the uuid when unnamed)
            if detail && lo + nm.len() + 2 < 1024 {
                let add = format!("{}{nm}", if lo > 0 { "," } else { "" });
                lo += add.len();
                list.push_str(&trunc_string(&add, 1024 - list.len()));
            }
        }
    }
    if c.is_some() {
        r.kvi("bots", bots);
    }
    // 2.5.7: this peer's clock against ours (not measured for a 2.5.6 hub)
    if let Some(c) = c
        && c.skew.known
    {
        r.kvi("skew_ms", c.skew.med_ms);
        if c.skew.warned {
            r.kvb("skew_warn", true);
        }
    }
    if p.has_pubkey {
        r.kv("fp", &peer_key_fp(p));
    }
    if detail {
        opt(r, "bots_list", &list);
        if p.last_mesh_report > 0 {
            r.kvi("gossip", p.last_mesh_report);
        }
        // what a new hub's -setup asks for: the whole key, and the network id
        // this peer reported on its link (volatile: absent until it does)
        if p.has_pubkey {
            let mut k = [0u8; COMBINED_KEY_LEN];
            k[..ED25519_KEY_LEN].copy_from_slice(&p.ed_pub);
            k[ED25519_KEY_LEN..].copy_from_slice(&p.x25519_pub);
            r.kv("key", &crypto::b64_encode(&k));
        }
        if !p.net_id.is_empty() {
            r.kv("net_id", &p.net_id);
            r.kv(
                "net_state",
                if p.net_flag == 'S' {
                    "sealed"
                } else {
                    "provisional"
                },
            );
        }
    }
}

fn configured_peer_uuid(state: &HubState, uuid: &str) -> bool {
    state
        .peers
        .iter()
        .any(|p| !p.uuid.is_empty() && p.uuid == uuid)
}

/// a and b are configured with each other, by either one's reported links.
fn mesh_pair_linked(state: &HubState, a: &str, b: &str) -> bool {
    [(a, b), (b, a)].iter().any(|(x, y)| {
        presence::mesh_hub_find(state, x).is_some_and(|mi| {
            let mh = &state.mesh_hubs[mi];
            mh.have_links && mh.links.iter().any(|l| l.uuid == *y)
        })
    })
}

/// This hub and its configured peers are a full mesh of 3 or more: only then
/// is a hub one of them links to, but this hub has not configured, a stray
/// (Robert 2026-11-24).  On a ring, chain, star or tree it is the layout.
fn configured_full_mesh(state: &HubState) -> bool {
    let peers = &state.peers;
    if peers.len() < 2 {
        return false;
    }
    for (i, p) in peers.iter().enumerate() {
        if p.uuid.is_empty() {
            return false;
        }
        for q in &peers[i + 1..] {
            if !q.uuid.is_empty() && !mesh_pair_linked(state, &p.uuid, &q.uuid) {
                return false;
            }
        }
    }
    true
}

/// link|a|b|b_name|state: every link a hub reported (its presence l items), and
/// this hub's own; a pair nobody reported is "unknown" by its absence.
fn reply_links_of(state: &HubState, r: &mut Reply, uuid: &str) {
    let Some(mi) = presence::mesh_hub_find(state, uuid) else {
        return;
    };
    let mh = &state.mesh_hubs[mi];
    if !mh.have_links {
        return;
    }
    for l in &mh.links {
        r.rec("link");
        r.kv("a", &mh.uuid);
        r.kv("b", &l.uuid);
        opt(r, "b_name", &l.name);
        r.kv("state", if l.online { "up" } else { "down" });
    }
}

/// A hub's name as the hub del preview shows it: its friendly name, else the
/// first 8 characters of its uuid.
fn refs_hub_name(name: &str, uuid: &str) -> String {
    if name.is_empty() {
        trunc_string(uuid, 9)
    } else {
        name.to_string()
    }
}

/// admin_peer_refs(): hub del's preview (CMD_ADMIN_PEER_REFS): who still
/// knows hub `sel` once this hub unlinks it.  ok|peer.refs|hubs|bots, the
/// target's peer record, then hubref|uuid|name|state|self for every hub whose
/// links name it (this hub first), hubunrep|uuid|name for hubs whose links
/// never reached us, botref|uuid|nick|on|on_uuid|on_name|seen|addr|others for
/// every bot whose hl| list holds its key (others: the bot's other hubs, by
/// name, or ?<addr> for one this hub has no key for) and botunrep|uuid|nick
/// for bots that sent no list.  Read only.
fn peer_refs(state: &mut HubState, ci: usize, sel: &str) -> bool {
    let Some(ti) = (if sel.is_empty() {
        None
    } else {
        peer_find(state, sel)
    }) else {
        let m = format!(
            "no hub {}: none with that uuid or name",
            trunc_string(sel, 61)
        );
        return admin_err(state, ci, "peer.not_found", &m, Some("hub list"));
    };
    let t = &state.peers[ti];
    let tuuid = t.uuid.clone();
    let tfp = if t.has_pubkey {
        crypto::hl_fp(&t.ed_pub)
    } else {
        String::new()
    };

    // The hubs other than the target this hub knows: itself, its peers, and
    // the ones only gossip names.
    let mut hubs = 1i64;
    for (i, p) in state.peers.iter().enumerate() {
        if i != ti && (p.uuid.is_empty() || p.uuid != tuuid) {
            hubs += 1;
        }
    }
    for m in &state.mesh_hubs {
        if m.uuid.is_empty()
            || m.uuid == state.hub_uuid
            || (!tuuid.is_empty() && m.uuid == tuuid)
            || configured_peer_uuid(state, &m.uuid)
        {
            continue;
        }
        hubs += 1;
    }
    let bots = state.bots.iter().filter(|b| b.is_active).count() as i64;

    let mut r = Reply::new();
    r.ok("peer.refs");
    r.kvi("hubs", hubs);
    r.kvi("bots", bots);
    reply_peer(state, &mut r, ti, false);

    r.rec("hubref");
    opt(&mut r, "uuid", &state.hub_uuid);
    r.kv("name", hub_display_name(state));
    r.kv(
        "state",
        if peer_client(state, &state.peers[ti]).is_some() {
            "up"
        } else {
            "down"
        },
    );
    r.kvb("self", true);
    // every other hub whose gossiped links name the target
    let mut cand: Vec<(String, String)> = Vec::new();
    for (i, p) in state.peers.iter().enumerate() {
        if i != ti {
            cand.push((p.uuid.clone(), p.friendly_name.clone()));
        }
    }
    for m in &state.mesh_hubs {
        if !configured_peer_uuid(state, &m.uuid) {
            cand.push((m.uuid.clone(), m.name.clone()));
        }
    }
    for (uuid, name) in cand {
        if uuid.is_empty() || uuid == state.hub_uuid || (!tuuid.is_empty() && uuid == tuuid) {
            continue;
        }
        let m = presence::mesh_hub_find(state, &uuid).map(|mi| &state.mesh_hubs[mi]);
        let name = match m {
            Some(m) if !m.name.is_empty() => m.name.clone(),
            _ => name,
        };
        let nm = refs_hub_name(&name, &uuid);
        let Some(m) = m.filter(|m| m.have_links) else {
            r.rec("hubunrep");
            r.kv("uuid", &uuid);
            r.kv("name", &nm);
            continue;
        };
        if tuuid.is_empty() {
            continue;
        }
        if let Some(l) = m.links.iter().find(|l| l.uuid == tuuid) {
            r.rec("hubref");
            r.kv("uuid", &uuid);
            r.kv("name", &nm);
            r.kv("state", if l.online { "up" } else { "down" });
        }
    }

    // Hubs a bot's fingerprints can name: this one and its keyed peers.
    let self_fp = crypto::hl_fp(&state.hub_ed25519_pub);
    let peer_fp: Vec<String> = state
        .peers
        .iter()
        .map(|p| {
            if p.has_pubkey {
                crypto::hl_fp(&p.ed_pub)
            } else {
                String::new()
            }
        })
        .collect();

    for b in state.bots.iter().filter(|b| b.is_active) {
        let nick = presence::bot_nick_from_config(state, &b.uuid);
        let Some(hl) = b.entry("hl") else {
            r.rec("botunrep");
            r.kv("uuid", &b.uuid);
            opt(&mut r, "nick", &nick);
            continue;
        };
        if tfp.is_empty() || !storage::hublist_valid(&hl.value) || hl.value.is_empty() {
            continue;
        }
        // the entry for the target, and the bot's other hubs
        let mut addr: Option<String> = None;
        let mut others: Vec<String> = Vec::new();
        for ent in hl.value.split(',') {
            let (ea, ef) = ent.split_once('/').unwrap_or((ent, ""));
            if ef == tfp {
                if addr.is_none() {
                    addr = Some(ea.to_string());
                }
            } else if ef == self_fp {
                others.push(hub_display_name(state).to_string());
            } else if let Some(pk) = peer_fp.iter().position(|f| !f.is_empty() && f == ef) {
                let p = &state.peers[pk];
                let m = if p.uuid.is_empty() {
                    None
                } else {
                    presence::mesh_hub_find(state, &p.uuid).map(|mi| &state.mesh_hubs[mi])
                };
                let name = if !p.friendly_name.is_empty() {
                    p.friendly_name.as_str()
                } else {
                    m.map_or("", |m| m.name.as_str())
                };
                let id = if p.uuid.is_empty() { &p.ip } else { &p.uuid };
                others.push(refs_hub_name(name, id));
            } else {
                others.push(format!("?{ea}"));
            }
        }
        let Some(addr) = addr else { continue };
        let c = local_bot_client(state, &b.uuid).map(|i| &state.clients[i]);
        let e = if c.is_some() {
            None
        } else {
            roster_best(state, &b.uuid)
        };
        let mut seen = b.last_sync_time;
        if let Some(s) = b.entry("seen")
            && s.timestamp > seen
        {
            seen = s.timestamp;
        }
        if let Some(c) = c
            && c.last_seen > seen
        {
            seen = c.last_seen;
        }
        r.rec("botref");
        r.kv("uuid", &b.uuid);
        opt(&mut r, "nick", &nick);
        if c.is_some() {
            r.kv("on", "local");
            opt(&mut r, "on_uuid", &state.hub_uuid);
            r.kv("on_name", hub_display_name(state));
        } else if let Some(e) = e {
            r.kv("on", "peer");
            r.kv("on_uuid", &e.hub_uuid);
            r.kv("on_name", &refs_hub_name(&e.hub_name, &e.hub_uuid));
        }
        if seen > 0 {
            r.kvi("seen", seen);
        }
        opt(&mut r, "addr", &addr);
        opt(&mut r, "others", &others.join(","));
    }
    send_reply(state, ci, &mut r)
}

/// This hub named by its own uuid or name: `hub show <it>` is `hub show`
/// (C sel_is_self).
fn sel_is_self(state: &HubState, sel: &str) -> bool {
    (!state.hub_uuid.is_empty() && state.hub_uuid == sel)
        || (!state.hub_friendly_name.is_empty()
            && state.hub_friendly_name.eq_ignore_ascii_case(sel))
}

fn list_peers(state: &mut HubState, ci: usize, sel: &str) -> bool {
    let mut r = Reply::new();
    if !sel.is_empty() {
        if peer_find(state, sel).is_none() && sel_is_self(state, sel) {
            return hub_show(state, ci);
        }
        let Some(i) = peer_find(state, sel) else {
            let m = format!(
                "no hub #{}, and none with that uuid or name",
                trunc_string(sel, 41)
            );
            return admin_err(state, ci, "peer.not_found", &m, Some("hub list"));
        };
        r.ok("peer.show");
        reply_peer(state, &mut r, i, true);
        if !state.peers[i].uuid.is_empty() {
            let u = state.peers[i].uuid.clone();
            reply_links_of(state, &mut r, &u);
        }
        return send_reply(state, ci, &mut r);
    }
    let up = state
        .peers
        .iter()
        .filter(|p| peer_client(state, p).is_some())
        .count() as i64;
    r.ok("peer.list");
    r.kvi("configured", state.peers.len() as i64);
    r.kvi("up", up);
    r.rec("self");
    opt(&mut r, "uuid", &state.hub_uuid);
    r.kv("name", hub_display_name(state));
    r.kv("base", HUB_UPDATE_VARIANT);
    r.kv("ver", HUB_VERSION);
    if state.hub_started > 0 {
        r.kvi("started", state.hub_started);
    }
    r.kvi("bots", local_bot_count(state));
    r.kv(
        "bind_ip",
        if state.bind_ip.is_empty() {
            "0.0.0.0"
        } else {
            &state.bind_ip
        },
    );
    r.kvi("port", i64::from(state.port));
    if !state.public_ip.is_empty() {
        r.kv("public", &state.public_ip);
    }
    let cron = crate::update::cron_status();
    if !cron.is_empty() {
        r.kv("cron", &cron);
    }
    r.kv("fp", &crypto::key_fingerprint(&state.hub_pub_combined()));
    for i in 0..state.peers.len() {
        reply_peer(state, &mut r, i, false);
    }
    // hubs only gossip tells about
    for m in &state.mesh_hubs {
        if m.uuid.is_empty() || m.uuid == state.hub_uuid || configured_peer_uuid(state, &m.uuid) {
            continue;
        }
        r.rec("hub");
        r.kv("uuid", &m.uuid);
        opt(&mut r, "name", &m.name);
        opt(&mut r, "ver", &m.version);
        opt(&mut r, "base", &m.variant);
        r.kv("known", "gossip");
    }
    // links: ours first, then what every hub reports
    for p in &state.peers {
        if p.uuid.is_empty() {
            continue;
        }
        r.rec("link");
        r.kv("a", &state.hub_uuid);
        r.kv("b", &p.uuid);
        opt(&mut r, "b_name", &p.friendly_name);
        r.kv(
            "state",
            if peer_client(state, p).is_some() {
                "up"
            } else {
                "down"
            },
        );
    }
    for m in &state.mesh_hubs {
        if !m.uuid.is_empty() && m.uuid != state.hub_uuid {
            reply_links_of(state, &mut r, &m.uuid);
        }
    }
    // issues: a configured peer that is down; a hub a linked peer links to
    // that this hub has no entry for
    for (i, p) in state.peers.iter().enumerate() {
        if peer_client(state, p).is_some() {
            continue;
        }
        r.rec("issue");
        r.kv("kind", "peer_down");
        r.kvi("n", i as i64 + 1);
        opt(&mut r, "uuid", &p.uuid);
        opt(&mut r, "name", &p.friendly_name);
        r.kv("ip", &p.ip);
        r.kvi("port", i64::from(p.port));
        if p.link_down_at > 0 {
            r.kvi("since", p.link_down_at);
        }
    }
    for (i, p) in state.peers.iter().enumerate() {
        let Some(pc) = peer_client(state, p).map(|x| &state.clients[x]) else {
            continue;
        };
        if !pc.skew.warned {
            continue;
        }
        r.rec("issue");
        r.kv("kind", "clock_skew");
        r.kvi("n", i as i64 + 1);
        opt(&mut r, "uuid", &p.uuid);
        opt(&mut r, "name", &p.friendly_name);
        r.kvi("skew_ms", pc.skew.med_ms);
    }
    let full = configured_full_mesh(state);
    for p in state.peers.iter().filter(|_| full) {
        if p.uuid.is_empty() || peer_client(state, p).is_none() {
            continue;
        }
        let Some(mi) = presence::mesh_hub_find(state, &p.uuid) else {
            continue;
        };
        let mh = &state.mesh_hubs[mi];
        if !mh.have_links {
            continue;
        }
        for l in &mh.links {
            if l.uuid == state.hub_uuid || configured_peer_uuid(state, &l.uuid) {
                continue;
            }
            r.rec("issue");
            r.kv("kind", "unknown_hub");
            r.kv("via", &p.uuid);
            opt(&mut r, "via_name", &p.friendly_name);
            r.kv("uuid", &l.uuid);
            opt(&mut r, "name", &l.name);
        }
    }
    send_reply(state, ci, &mut r)
}

fn chan_modes_letters(modes: i32) -> String {
    let mut s = String::new();
    if modes & 128 != 0 {
        s.push('i');
    }
    if modes & 64 != 0 {
        s.push('k');
    }
    s
}

/// A managed channel's stored entry (active or a tombstone).
fn chan_entry(state: &HubState, chan: &str) -> Option<usize> {
    state.global_entries.iter().position(|e| {
        e.key == "c"
            && mesh::parse_global_channel_value(&e.value)
                .is_some_and(|(name, _, _, _)| storage::ascii_ieq(&trunc_string(&name, 128), chan))
    })
}

/// chan|name|key|modes|ts — the generic channel record; a later setting
/// adds a set.<name>= key (docs/console.md §3.1).
fn reply_chan(state: &HubState, r: &mut Reply, value: &str, ts: i64) -> bool {
    let Some((name, key, mut modes, op)) = mesh::parse_global_channel_value(value) else {
        return false;
    };
    let name = trunc_string(&name, 128);
    let mut key = trunc_string(&key, 64);
    if name.is_empty() || op == "del" {
        return false;
    }
    // the key the bots join with and the +k/+i they saw (K|, when newer)
    if let Some(l) = storage::learned_find(state, &name) {
        modes = l.modes;
        if l.ts > ts {
            key = trunc_string(&l.key, 64);
        }
    }
    r.rec("chan");
    r.kv("name", &name);
    opt(r, "key", &key);
    opt(r, "modes", &chan_modes_letters(modes));
    r.kvi("ts", ts);
    true
}

/// A channel name the bots can JOIN: # or & first, no blank, comma, BEL or
/// control character, at most MAX_CHAN - 1 bytes.
/// "nick|#chan" of channel op / invite (C `admin_nick_chan`), as channel
/// kick reads its first two fields: each one wire field (a '|' never lands
/// inside the channel, which goes out again in CMD_CHAN_PROBE), a valid
/// channel name, a nick with no space or control byte.  Fields after the
/// channel are ignored.
fn admin_nick_chan(payload: &str) -> Option<(String, String)> {
    let nick = wire_field(payload, 0, MAX_NICK)?;
    let chan = wire_field(payload, 1, MAX_CHAN)?;
    if nick.is_empty() || !chan_name_valid(&chan) || nick.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    Some((nick, chan))
}

pub(crate) fn chan_name_valid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || b.len() >= MAX_CHAN || (b[0] != b'#' && b[0] != b'&') {
        return false;
    }
    // ':' refused since AC-4 (RFC 2812), as C chan_name_valid
    b.iter()
        .all(|&c| c > 0x20 && c != b',' && c != 0x7f && c != b':')
}

/// Write a channel's key (add, re-add or channel set key): the same stored
/// line and sync both ways.  False = the table refused it (full): nothing
/// stored and nothing sent (HL2-2).
fn chan_store(state: &mut HubState, chan: &str, key: &str) -> bool {
    // Past the stored stamp: a remove in this same second would tie, and the
    // newest command must be the one that sticks.
    let mut t = lww_next_ts(storage::global_ts(state, "c", chan));
    // A key the bots learned with a later stamp would still win over this one
    // (chan_effective_key): stamp past it too, but never past what the other
    // hubs accept.  A learned stamp already at that limit ties and the
    // admin's wins; one beyond it (an old config) wins until the clock catches
    // up.
    if let Some(l) = storage::learned_find(state, chan)
        && l.ts >= t
    {
        let cap = now() + LWW_MAX_FUTURE;
        let want = l.ts.saturating_add(1);
        t = if want < cap { want } else { cap.max(t) };
    }
    // Carry forward any modes a bot previously reported for this channel: the
    // storage layer replaces the whole value once the timestamp wins, so a
    // re-add to change the key would otherwise wipe the recorded +i/+k.
    let modes = mesh::global_channel_modes(state, chan);
    let extra = format!("{key}|{modes}");
    if !storage::update_global_entry(state, "c", chan, &extra, "add", t) {
        return false;
    }
    state.config_dirty = true;
    let sync_msg = format!("c|{chan}|{key}|{modes}|add|{t}\n");
    client::broadcast_config_to_bots(state, &sync_msg);
    mesh::broadcast_sync_to_peers(state, &sync_msg, -1);
    true
}

/// The active key of a channel ("" = none); None when it is not managed.
fn chan_active_key(state: &HubState, chan: &str) -> Option<String> {
    let i = chan_entry(state, chan)?;
    let (_, key, _, op) = mesh::parse_global_channel_value(&state.global_entries[i].value)?;
    if op == "del" {
        return None;
    }
    Some(trunc_string(&key, 64))
}

/// The key the bots join with: the newer of the admin's (c|) and the one they
/// learned on IRC (K|); a tie keeps the admin's.  None when not managed.
fn chan_effective_key(state: &HubState, chan: &str) -> Option<String> {
    let key = chan_active_key(state, chan)?;
    Some(match storage::learned_find(state, chan) {
        Some(l) if l.ts > storage::global_ts(state, "c", chan) => l.key.to_string(),
        _ => key,
    })
}

fn user_by_name(state: &HubState, name: &str) -> Option<usize> {
    state
        .user_records
        .iter()
        .position(|u| u.is_active && u.name.eq_ignore_ascii_case(name))
}

fn user_mask_count(state: &HubState, uuid: &str) -> i64 {
    state
        .mask_records
        .iter()
        .filter(|m| m.is_active && m.uuid == uuid)
        .count() as i64
}

/// Open consoles of an admin: they close when the record or its key goes.
fn admin_console_sessions(state: &HubState, name: &str) -> i64 {
    state
        .clients
        .iter()
        .filter(|c| {
            c.internal
                && c.typ == ClientType::Admin
                && c.id
                    .strip_prefix("ADMIN:")
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
        .count() as i64
}

fn role_name(typ: char) -> &'static str {
    if typ == 'a' { "admin" } else { "oper" }
}

/// user|name|role|fp|seen|masks|sessions, then mask|user|mask|used per mask.
fn reply_user(state: &HubState, r: &mut Reply, u: &UserRecord) {
    r.rec("user");
    r.kv("name", &u.name);
    r.kv("role", role_name(u.typ));
    if u.has_pubkey {
        r.kv("fp", &crypto::key_fingerprint_b64(&u.pubkey_b64));
    }
    r.kvi("seen", u.last_seen);
    r.kvi("masks", user_mask_count(state, &u.uuid));
    if u.typ == 'a' {
        r.kvi("sessions", admin_console_sessions(state, &u.name));
    }
    // user_flags plan U9: an admin's flags, an oper's channels ("*" = all)
    if u.typ == 'a' {
        r.kv("flags", access::user_flags(state, &u.uuid));
    } else {
        r.kv("chans", &access::user_chans(state, &u.uuid));
    }
    for m in state
        .mask_records
        .iter()
        .filter(|m| m.is_active && m.uuid == u.uuid)
    {
        r.rec("mask");
        r.kv("user", &u.name);
        r.kv("mask", &m.mask);
        r.kvi("used", m.last_used);
    }
}

/// typ None = every role; name None = every user.
fn list_users(
    state: &mut HubState,
    ci: usize,
    code: &str,
    typ: Option<char>,
    name: Option<&str>,
) -> bool {
    let hit = |u: &UserRecord| {
        u.is_active
            && typ.is_none_or(|t| u.typ == t)
            && name.is_none_or(|n| u.name.eq_ignore_ascii_case(n))
    };
    let (mut admins, mut opers, mut masks) = (0, 0, 0);
    for u in state.user_records.iter().filter(|u| hit(u)) {
        if u.typ == 'a' {
            admins += 1;
        } else {
            opers += 1;
        }
        masks += user_mask_count(state, &u.uuid);
    }
    if let Some(n) = name
        && admins + opers == 0
    {
        let m = format!("no user called \"{}\"", trunc_string(n, 65));
        return admin_err(state, ci, "user.not_found", &m, Some("user list"));
    }
    let mut r = Reply::new();
    r.ok(code);
    if let Some(t) = typ {
        r.kv("role", role_name(t));
    }
    r.kvi("admins", admins);
    r.kvi("opers", opers);
    r.kvi("masks", masks);
    // admins first, as the console sorts them too
    for pass in ['a', 'o'] {
        for u in state
            .user_records
            .iter()
            .filter(|u| u.typ == pass && hit(u))
        {
            reply_user(state, &mut r, u);
        }
    }
    send_reply(state, ci, &mut r)
}

// ---------------------------------------------------------------------------
// IP access lists
// ---------------------------------------------------------------------------

/// CMD_ADMIN_ADD/DEL_ALLOWLIST/DENYLIST (list 'w' or 'x').  The lists are
/// local to this hub: nothing is sent to peers or bots.  A change after which
/// the admin's own address could not connect is refused and rolled back; the
/// inbound connections a change refuses are closed by `maintenance`.
fn ip_acl_change(state: &mut HubState, ci: usize, list: char, add: bool, payload: &str) -> bool {
    let name = if list == 'w' { "allow" } else { "deny" };
    if payload.is_empty() {
        return admin_err(
            state,
            ci,
            "acl.usage",
            "say which address",
            Some("acl add|del allow|deny <ip[/n]> [console] [reason]"),
        );
    }
    // "<pattern>[|<console>[|<where>[|<reason>]]]": scope "" or console (D27:
    // the entry applies only once the first bytes say SSH); where "" (this
    // hub) or global (2.5.7); reason (2.5.7, add only) at most ACL_REASON_MAX
    // bytes, no control characters, no '|'.  Anything else is refused.
    const BAD_REASON: &str = "an acl reason is at most 120 bytes with no control characters or |";
    if payload.len() >= IP_ACL_INPUT_MAX + 32 + ACL_REASON_MAX {
        return admin_err(state, ci, "acl.bad_reason", BAD_REASON, None);
    }
    let fld: Vec<&str> = payload.splitn(4, '|').collect();
    let f = |i: usize| fld.get(i).copied().unwrap_or("");
    if fld.len() == 4 && f(3).contains('|') {
        return admin_err(state, ci, "acl.bad_reason", BAD_REASON, None);
    }
    if !f(1).is_empty() && f(1) != "console" {
        return admin_err(
            state,
            ci,
            "acl.bad_scope",
            "the only scope word is console",
            Some("acl add allow <ip[/n]> console"),
        );
    }
    if !f(2).is_empty() && f(2) != "global" {
        return admin_err(
            state,
            ci,
            "acl.bad_scope",
            "unknown acl place word",
            Some("acl add deny <ip[/n]> [console] [global] [reason]"),
        );
    }
    let global = !f(2).is_empty();
    if global && list != 'x' {
        return admin_err(
            state,
            ci,
            "acl.bad_scope",
            "global entries are deny only",
            Some("acl add deny <ip[/n]> [console] global [reason]"),
        );
    }
    let reason = f(3);
    if reason.len() > ACL_REASON_MAX || (!reason.is_empty() && !add) {
        let msg = if add {
            BAD_REASON
        } else {
            "acl del takes no reason"
        };
        return admin_err(state, ci, "acl.bad_reason", msg, None);
    }
    if reason.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return admin_err(state, ci, "acl.bad_reason", BAD_REASON, None);
    }
    let console_scope = !f(1).is_empty();
    let pat = f(0);
    let Some(mut e) = crate::addr::ip_acl_parse(pat) else {
        let msg = format!("{} is not an IP address or CIDR", trunc_string(pat, 51));
        return admin_err(
            state,
            ci,
            "acl.bad_pattern",
            &msg,
            Some("1.2.3.4, 1.2.3.0/24, 2001:db8::1 or 2001:db8::/32"),
        );
    };
    e.console = console_scope;
    // 2.5.7: who (from this session, never the payload) and why
    let me = admin_of_client(state, ci);
    if let Some(u) = me {
        e.by_uuid = state.user_records[u].uuid.clone();
        e.by_name = trunc_string(&state.user_records[u].name, ACL_BY_NAME_MAX + 1);
    }
    e.reason = reason.to_string();
    if global {
        return gacl_change(state, ci, add, e, me);
    }

    let saved_allow = state.ip_allow.clone();
    let saved_deny = state.ip_deny.clone();

    if add {
        e.added = now();
        match crate::addr::ip_acl_add(state, list, &e) {
            IpAclAdd::Added => {}
            IpAclAdd::Duplicate => {
                let msg = format!(
                    "{} is already on the {name} list{}",
                    e.pattern(),
                    if console_scope {
                        " (console scope)"
                    } else {
                        ""
                    }
                );
                return admin_err(state, ci, "acl.exists", &msg, Some("acl list"));
            }
            _ => {
                let msg = format!("the {name} list is full ({MAX_IP_ACL_ENTRIES} entries)");
                return admin_err(state, ci, "acl.full", &msg, Some("acl del to make room"));
            }
        }
    } else if !crate::addr::ip_acl_remove(state, list, &e) {
        let msg = format!(
            "{} is not on the {name} list{}",
            e.pattern(),
            if console_scope {
                " with the console scope"
            } else {
                ""
            }
        );
        return admin_err(state, ci, "acl.not_found", &msg, Some("acl list"));
    }

    let admin_ip = state.clients[ci].ip.clone();
    // The admin is on an SSH console: both scopes must let this address in.
    if !crate::addr::ip_acl_permits(state, &admin_ip)
        || !crate::addr::ip_acl_permits_console(state, &admin_ip)
    {
        state.ip_allow = saved_allow;
        state.ip_deny = saved_deny;
        let msg = format!("refused: this would lock out your own address {admin_ip}");
        return admin_err(
            state,
            ci,
            "acl.self_lockout",
            &msg,
            (list == 'w').then_some("acl add allow <your address> first"),
        );
    }

    let admin_fd = state.clients[ci].fd;
    let closing = state
        .clients
        .iter()
        .filter(|c| c.fd != admin_fd && c.inbound && !crate::addr::ip_acl_permits(state, &c.ip))
        .count();
    state.ip_acl_changed = true;
    state.config_dirty = true;
    let by = match me {
        Some(u) => state.who('u', &state.user_records[u].uuid),
        None => state.who_client(ci),
    };
    let why = if e.reason.is_empty() {
        String::new()
    } else {
        format!(" reason \"{}\"", e.reason)
    };
    crate::hlog_info!(
        "[ACCESS_CONTROL] {} {} {name}list{} by {by}{why}\n",
        e.pattern(),
        if add { "added to" } else { "removed from" },
        if console_scope { " (console)" } else { "" }
    );
    let in_scope = crate::addr::ip_acl_scope_count(
        if list == 'w' {
            &state.ip_allow
        } else {
            &state.ip_deny
        },
        console_scope,
    );
    let mut r = Reply::new();
    r.ok(if add { "acl.added" } else { "acl.removed" });
    r.kv("list", name);
    r.kv("pattern", e.pattern());
    r.kv("size", &crate::addr::acl_size_text(&e));
    if console_scope {
        r.kv("scope", "console");
    }
    if add && !e.reason.is_empty() {
        r.kv("reason", &e.reason);
    }
    if list == 'w' && add && in_scope == 1 {
        r.kvb("first", true);
    }
    if list == 'w' && !add && in_scope == 0 {
        r.kvb("empty", true);
    }
    r.kvi("closing", closing as i64);
    send_reply(state, ci, &mut r)
}

/// What a new global entry e (all scope) would cut off, "" when nothing: a
/// peer of this hub (configured, looked up or linked from), this hub's own
/// public address, a linked hub or bot, or a bot in the roster (plan §4).
/// C `gacl_lockout_what`.
fn gacl_lockout_what(state: &HubState, e: &crate::state::IpAcl) -> String {
    use crate::addr::ip_acl_covers;
    for p in &state.peers {
        let hit = ip_acl_covers(e, &p.ip)
            || (!p.remote_ip.is_empty() && ip_acl_covers(e, &p.remote_ip))
            || p.resolved
                .iter()
                .take(HUB_RESOLVE_MAX)
                .any(|r| ip_acl_covers(e, r));
        if hit {
            return state.who('h', &p.uuid);
        }
    }
    if !state.public_ip.is_empty() && ip_acl_covers(e, &state.public_ip) {
        return format!("this hub's public address {}", state.public_ip);
    }
    for (i, c) in state.clients.iter().enumerate() {
        if matches!(c.typ, ClientType::Hub | ClientType::Bot)
            && c.authenticated
            && ip_acl_covers(e, &c.ip)
            && !crate::gacl::trusted_lo(&c.ip)
        {
            return format!("{} at {}", state.who_client(i), c.ip);
        }
    }
    for b in &state.roster {
        if !b.ip.is_empty() && ip_acl_covers(e, &b.ip) {
            return format!("{} at {}", state.who('b', &b.bot_uuid), b.ip);
        }
    }
    String::new()
}

/// acl add|del deny <ip[/n]> [console] global [reason] (2.5.7): the
/// mesh-wide deny list.  e is parsed and carries scope, who and why.  C
/// `admin_gacl_change`.
fn gacl_change(
    state: &mut HubState,
    ci: usize,
    add: bool,
    e: crate::state::IpAcl,
    me: Option<usize>,
) -> bool {
    use crate::gacl;
    let cur = gacl::find(state, &e);
    let now = now();
    let cscope = |w: &str| {
        if e.console {
            w.to_string()
        } else {
            String::new()
        }
    };
    let mut rec = crate::state::HubGacl {
        e: e.clone(),
        ..Default::default()
    };
    if add {
        if cur.is_some_and(|i| gacl::live(&state.gacl[i])) {
            let msg = format!(
                "{} is already on the global deny list{}",
                e.pattern,
                cscope(" (console scope)")
            );
            return admin_err(state, ci, "acl.exists", &msg, Some("acl list"));
        }
        if gacl::live_count(state) >= MAX_GLOBAL_ACL_LIVE {
            let msg = format!("the global deny list is full ({MAX_GLOBAL_ACL_LIVE} entries)");
            return admin_err(
                state,
                ci,
                "acl.full",
                &msg,
                Some("acl del deny <ip[/n]> global to make room"),
            );
        }
        if cur.is_none() && !gacl::has_room(state) {
            // GA-3: deleted entries hold the rest of the table until they are
            // past the purge age; none is dropped younger
            let live = gacl::live_count(state);
            let msg = format!(
                "the global deny list table is full ({} live, {} deleted entries younger than \
                 the purge age)",
                live,
                state.gacl.len() - live
            );
            return admin_err(state, ci, "acl.full", &msg, Some("hub purge now"));
        }
        // never your own address, in either scope (loopback is never matched)
        let my_ip = state.clients[ci].ip.clone();
        if crate::addr::ip_acl_covers(&e, &my_ip) && !gacl::trusted_lo(&my_ip) {
            let msg = format!("refused: this would lock out your own address {my_ip}");
            return admin_err(state, ci, "acl.self_lockout", &msg, None);
        }
        if !e.console {
            let what = gacl_lockout_what(state, &e);
            if !what.is_empty() {
                let msg = trunc_string(&format!("refused: {} covers {what}", e.pattern), 300);
                return admin_err(state, ci, "acl.lockout", &msg, Some("ban a narrower range"));
            }
        }
        let (c_del, c_by) = cur.map_or((0, String::new()), |i| {
            (state.gacl[i].del_ts, state.gacl[i].del_by.clone())
        });
        // after a delete in this same second the tie would keep it deleted
        rec.add_ts = if cur.is_some() && c_del >= now {
            c_del + 1
        } else {
            now
        };
        rec.del_ts = c_del;
        rec.del_by = c_by;
        rec.by_hub = state.hub_uuid.clone();
        rec.e.added = rec.add_ts;
    } else {
        let Some(i) = cur.filter(|&i| gacl::live(&state.gacl[i])) else {
            let msg = format!(
                "{} is not on the global deny list{}",
                e.pattern,
                cscope(" with the console scope")
            );
            return admin_err(state, ci, "acl.not_found", &msg, Some("acl list"));
        };
        rec = state.gacl[i].clone();
        rec.del_ts = rec.add_ts.max(now);
        rec.del_by = me
            .map(|u| state.user_records[u].uuid.clone())
            .unwrap_or_default();
    }
    let Some((gi, _)) = gacl::merge(state, &rec) else {
        return admin_err(state, ci, "acl.full", "the global deny list is full", None);
    };
    let line = gacl::format(&state.gacl[gi]);
    crate::mesh::broadcast_sync_to_peers(state, &line, -1);
    state.ip_acl_changed = true;
    state.config_dirty = true;
    let here = state.who('h', &state.hub_uuid);
    crate::mesh::gacl_log_change(
        state,
        gi,
        if add {
            gacl::Change::Added
        } else {
            gacl::Change::Removed
        },
        Some(&here),
    );

    let admin_fd = state.clients[ci].fd;
    let closing = state
        .clients
        .iter()
        .filter(|c| c.fd != admin_fd && c.inbound && !crate::addr::ip_acl_permits(state, &c.ip))
        .count();
    let g = state.gacl[gi].clone();
    let mut r = Reply::new();
    r.ok(if add { "acl.added" } else { "acl.removed" });
    r.kv("list", "deny");
    r.kv("pattern", &g.e.pattern);
    r.kv("size", &crate::addr::acl_size_text(&g.e));
    if g.e.console {
        r.kv("scope", "console");
    }
    r.kv("where", "global");
    if add && !g.e.reason.is_empty() {
        r.kv("reason", &g.e.reason);
    }
    r.kvi("hubs", linked_peer_count(state));
    let (nw, without) = crate::presence2::hubs_without(state, "g", 256);
    if nw > 0 {
        r.kv("not_on", &without);
    }
    r.kvi("closing", closing as i64);
    send_reply(state, ci, &mut r)
}

/// acl unblock <ip>: lift the temporary blocks on an address now (both the
/// hub-wide one and the console's), and forget its repeats, so a next block
/// starts from the base length again.  IPv6: any address of the /64, or the
/// /64 as acl list shows it.  C admin_acl_unblock.
fn acl_unblock(state: &mut HubState, ci: usize, payload: &str) -> bool {
    if payload.is_empty() || payload.len() >= IP_ACL_INPUT_MAX {
        return admin_err(
            state,
            ci,
            "acl.usage",
            "say which address",
            Some("acl unblock <ip>"),
        );
    }
    let input = crate::cstr::until_nul(payload);
    let (text, slash) = match input.find('/') {
        None => (input, None),
        Some(i) => (&input[..i], Some(&input[i..])),
    };
    let parsed = match slash {
        None => crate::addr::ip_parse(text),
        Some("/64") => crate::addr::ip_parse(text).filter(|(f, _)| *f == crate::addr::IpFam::V6),
        Some(_) => None,
    };
    let Some((fam, a)) = parsed else {
        let shown = if slash == Some("/64") { text } else { input };
        let msg = format!("{shown} is not an address");
        return admin_err(
            state,
            ci,
            "acl.bad_ip",
            &msg,
            Some("acl unblock <ip> (acl list shows the blocks)"),
        );
    };
    let canon = crate::addr::ip_format(fam, &a);
    let key = crate::addr::limit_key(&canon).into_owned();
    let now = crate::cstr::now();
    let (mut on_hub, mut on_ssh) = (false, false);
    let mut refused: i64 = 0;
    let mut reason = String::new();
    for e in state
        .ip_limits
        .iter_mut()
        .filter(|e| e.ip == key && e.blocked_until > now)
    {
        on_hub = true;
        refused += i64::from(e.dropped);
        reason = e.reason.clone();
        e.blocked_until = 0;
        e.failed_auth_count = 0;
        e.churn_count = 0;
        e.dropped = 0;
        e.level = 0;
        e.last_block = 0;
    }
    for e in state
        .ssh_ips
        .iter_mut()
        .filter(|e| e.ip == key && e.blocked_until > now)
    {
        on_ssh = true;
        refused += i64::from(e.dropped);
        if reason.is_empty() {
            reason = e.reason.clone();
        }
        e.blocked_until = 0;
        e.conn_n = 0;
        e.fail_n = 0;
        e.dropped = 0;
        e.level = 0;
        e.last_block = 0;
    }
    if !on_hub && !on_ssh {
        let msg = format!("{key} is not blocked");
        return admin_err(state, ci, "acl.not_blocked", &msg, Some("acl list"));
    }
    let scope = match (on_hub, on_ssh) {
        (true, true) => "all+console",
        (true, false) => "all",
        _ => "console",
    };
    crate::hlog_info!(
        "[ACCESS_CONTROL] block on {key} ({reason}) lifted by {}: {refused} connect{} refused during it\n",
        state.who_client(ci),
        if refused == 1 { "" } else { "s" }
    );
    let mut r = Reply::new();
    r.ok("acl.unblocked");
    r.kv("ip", &key);
    r.kv("scope", scope);
    r.kv("reason", if reason.is_empty() { "-" } else { &reason });
    r.kvi("dropped", refused);
    send_reply(state, ci, &mut r)
}

/// by / by_uuid / reason of a local entry, each only when set (2.5.7).
fn acl_meta_kv(r: &mut Reply, e: &crate::state::IpAcl) {
    if !e.by_name.is_empty() {
        r.kv("by", &e.by_name);
    }
    if !e.by_uuid.is_empty() {
        r.kv("by_uuid", &e.by_uuid);
    }
    if !e.reason.is_empty() {
        r.kv("reason", &e.reason);
    }
}

fn list_acl(state: &mut HubState, ci: usize) -> bool {
    let ip = state.clients[ci].ip.clone();
    let mut r = Reply::new();
    r.ok("acl.list");
    r.kvi("allow", state.ip_allow.len() as i64);
    r.kvi("deny", state.ip_deny.len() as i64);
    r.kvi("global", crate::gacl::live_count(state) as i64);
    let (nw, without) = crate::presence2::hubs_without(state, "g", 256);
    if nw > 0 {
        r.kv("not_on", &without);
    }
    let now = crate::cstr::now();
    let nb = state
        .ip_limits
        .iter()
        .filter(|e| e.blocked_until > now)
        .count()
        + state
            .ssh_ips
            .iter()
            .filter(|e| e.blocked_until > now)
            .count();
    r.kvi("blocked", nb as i64);
    r.kv("self_ip", &ip);
    r.kv(
        "self",
        if state.ip_allow.is_empty()
            && state.ip_deny.is_empty()
            && crate::gacl::live_count(state) == 0
        {
            "open"
        } else if crate::addr::ip_acl_permits(state, &ip)
            && crate::addr::ip_acl_permits_console(state, &ip)
        {
            "allowed"
        } else {
            "denied"
        },
    );
    for (lname, l) in [("allow", &state.ip_allow), ("deny", &state.ip_deny)] {
        for (i, e) in l.iter().enumerate() {
            r.rec("acl");
            r.kv("list", lname);
            r.kvi("n", i as i64 + 1);
            r.kv("pattern", e.pattern());
            r.kv("size", &crate::addr::acl_size_text(e));
            if e.console {
                r.kv("scope", "console");
            }
            if e.added > 0 {
                r.kvi("ts", e.added);
            }
            r.kvi("hits", i64::try_from(e.hits).unwrap_or(i64::MAX));
            if e.hits > 0 {
                r.kvi("last", e.last_hit);
            }
            // 2.5.7: who added it and why (none on an entry from an older config)
            acl_meta_kv(&mut r, e);
        }
    }
    // 2.5.7: the global deny list (live entries), this hub's own hits
    for (n, g) in state
        .gacl
        .iter()
        .filter(|g| crate::gacl::live(g))
        .enumerate()
    {
        r.rec("acl");
        r.kv("list", "deny");
        r.kv("where", "global");
        r.kvi("n", n as i64 + 1);
        r.kv("pattern", g.e.pattern());
        r.kv("size", &crate::addr::acl_size_text(&g.e));
        if g.e.console {
            r.kv("scope", "console");
        }
        r.kvi("ts", g.add_ts);
        r.kvi("hits", i64::try_from(g.e.hits).unwrap_or(i64::MAX));
        if g.e.hits > 0 {
            r.kvi("last", g.e.last_hit);
        }
        if !g.e.by_name.is_empty() {
            r.kv("by", &g.e.by_name);
        }
        if !g.e.by_uuid.is_empty() {
            r.kv("by_uuid", &g.e.by_uuid);
        }
        if !g.by_hub.is_empty() {
            r.kv("by_hub", &g.by_hub);
        }
        if !g.e.reason.is_empty() {
            r.kv("reason", &g.e.reason);
        }
    }
    // 2.5.5: the temporary blocks in force (rate limits and strikes; never
    // written to the lists above, lifted when they expire)
    let reason = |s: &str| {
        if s.is_empty() {
            "-".to_string()
        } else {
            s.to_string()
        }
    };
    for e in state.ip_limits.iter().filter(|e| e.blocked_until > now) {
        r.rec("blk");
        r.kv("ip", &e.ip);
        r.kv("on", "hub");
        r.kv("reason", &reason(&e.reason));
        r.kvi("strikes", i64::from(e.strikes));
        r.kvi("start", e.block_start);
        r.kvi("until", e.blocked_until);
        r.kvi("dropped", i64::from(e.dropped));
        if e.level > 0 {
            r.kvi("repeat", i64::from(e.level) + 1);
        }
    }
    for e in state.ssh_ips.iter().filter(|e| e.blocked_until > now) {
        r.rec("blk");
        r.kv("ip", &e.ip);
        r.kv("on", "ssh");
        r.kv("reason", &reason(&e.reason));
        r.kvi("strikes", i64::from(e.strikes));
        r.kvi("start", e.last_block);
        r.kvi("until", e.blocked_until);
        r.kvi("dropped", i64::from(e.dropped));
        if e.level > 0 {
            r.kvi("repeat", i64::from(e.level) + 1);
        }
    }
    send_reply(state, ci, &mut r)
}

// ---------------------------------------------------------------------------
// This hub
// ---------------------------------------------------------------------------

fn listen_port(state: &HubState) -> i32 {
    if state.listen_port != 0 {
        state.listen_port
    } else {
        state.port
    }
}

/// ok|hub.show: everything about this hub in one record.
fn hub_show(state: &mut HubState, ci: usize) -> bool {
    if !state.hub_keys_loaded {
        return admin_err(state, ci, "hub.no_key", "this hub has no key loaded", None);
    }
    let pub64 = state.hub_pub_combined();
    let pub_b64 = crypto::b64_encode(&pub64);
    let fp = crypto::key_fingerprint(&pub64);
    let ssh_fp = crate::console::ssh_fingerprint(&state.hub_ed25519_pub);
    let peers_up = state
        .peers
        .iter()
        .filter(|p| peer_client(state, p).is_some())
        .count() as i64;
    let bots = state.bots.iter().filter(|b| b.is_active).count() as i64;
    let (hubs_up, hubs) = network_hubs(state);
    let mut r = Reply::new();
    r.ok("hub.show");
    r.kv("name", hub_display_name(state));
    opt(&mut r, "uuid", &state.hub_uuid);
    r.kv("ver", HUB_VERSION);
    r.kv("base", HUB_UPDATE_VARIANT);
    if state.hub_started > 0 {
        r.kvi("started", state.hub_started);
    }
    let bind = if state.bind_ip.is_empty() {
        "0.0.0.0"
    } else {
        &state.bind_ip
    };
    r.kv(
        "bind_ip",
        if state.listen_ip.is_empty() {
            bind
        } else {
            &state.listen_ip
        },
    );
    r.kvi("port", i64::from(listen_port(state)));
    if !state.listen_ip.is_empty() && state.listen_ip != bind {
        r.kv("pending_bind_ip", bind);
    }
    if state.listen_port != 0 && state.listen_port != state.port {
        r.kvi("pending_port", i64::from(state.port));
    }
    if !state.listen_ip6.is_empty() {
        r.kv("bind_ip6", &state.listen_ip6);
    }
    if state.listen_ip6 != state.bind_ip6 {
        r.kv(
            "pending_bind_ip6",
            if state.bind_ip6.is_empty() {
                "off"
            } else {
                &state.bind_ip6
            },
        );
    }
    if !state.public_ip.is_empty() {
        r.kv("public", &state.public_ip);
        if state.public_ip_at > 0 {
            r.kvi("public_at", state.public_ip_at);
        }
    }
    r.kv("key", &pub_b64);
    r.kv("fp", &fp);
    r.kv("ssh_fp", &ssh_fp);
    // 2.5.7: option h off is a standing warning on this card
    r.kvb("opt_h", state.opt(OPT_HUB_ONLY_MUTATIONS));
    {
        let rf = crate::clock::refused(state);
        if rf.refused {
            r.kvi("clock_off_ms", rf.mid_ms.saturating_neg());
        }
    }
    if !state.net_id.is_empty() {
        // 2.5.5 network id
        r.kv("net_id", &state.net_id);
        r.kv(
            "net_state",
            if state.net_sealed {
                "sealed"
            } else {
                "provisional"
            },
        );
    }
    let held = state
        .clients
        .iter()
        .filter(|c| c.typ == ClientType::Bot && (c.foreign_hold || c.net_mismatch))
        .count();
    if held > 0 {
        r.kvi("bots_held", held as i64);
    }
    r.kvi("peers_up", peers_up);
    r.kvi("peers", state.peers.len() as i64);
    if hubs > 0 {
        r.kvi("hubs_up", hubs_up);
        r.kvi("hubs", hubs);
    }
    r.kvi("bots_here", local_bot_count(state));
    r.kvi("bots_online", network_bots_online(state));
    r.kvi("bots", bots);
    r.kvi("autopurge", i64::from(state.purge_days_setting));
    r.kvi("log_file", i64::from(state.log_level));
    r.kvi("log_console", i64::from(state.console_log_level));
    r.kvi(
        "log_size",
        if state.log_max_size > 0 {
            state.log_max_size
        } else {
            HUB_LOG_FILE_SIZE
        },
    );
    send_reply(state, ci, &mut r)
}

/// ok|hub.set|setting|old|value[|restart][|peers]
fn hub_set_reply(
    state: &mut HubState,
    ci: usize,
    setting: &str,
    old: Option<&str>,
    value: &str,
    restart: bool,
    peers: i64,
) -> bool {
    let mut r = Reply::new();
    r.ok("hub.set");
    r.kv("setting", setting);
    r.kv_opt("old", old);
    r.kv("value", value);
    r.kvb("restart", restart);
    if peers >= 0 {
        r.kvi("peers", peers);
    }
    if restart {
        r.kv(
            "listen_ip",
            if state.listen_ip.is_empty() {
                "0.0.0.0"
            } else {
                &state.listen_ip
            },
        );
        r.kv("listen_port", &listen_port(state).to_string());
    }
    send_reply(state, ci, &mut r)
}

/// Local-only hub rekey: generate a new Curve25519 keypair, save it encrypted
/// in the config, and dump the new public key for re-distribution.  With
/// independent per-hub keys the new pubkey is NOT pushed to peers; each peer
/// hub must re-register it with 'peer set <uuid> key', and bots must re-learn
/// it (+hub).
fn regen_keys(state: &mut HubState, ci: usize) -> bool {
    regen_keys_with(state, ci, crate::config::write)
}

/// `regen_keys` with the config save as a parameter (a test makes it fail).
fn regen_keys_with(state: &mut HubState, ci: usize, save: fn(&mut HubState) -> bool) -> bool {
    let (old_fp, old_ssh) = if state.hub_keys_loaded {
        (
            crypto::key_fingerprint(&state.hub_pub_combined()),
            crate::console::ssh_fingerprint(&state.hub_ed25519_pub),
        )
    } else {
        (String::new(), String::new())
    };
    let Some((priv64, pub64)) = crypto::generate_combined_keypair() else {
        crate::hlog_error!(
            "[AUDIT] Hub keypair regeneration by {} failed; the old key stays\n",
            state.who_client(ci)
        );
        return admin_err(
            state,
            ci,
            "hub.keygen_failed",
            "key generation failed; the old key stays",
            None,
        );
    };
    // The new identity is committed (encrypted config written) BEFORE anyone
    // hears of it: the console's host key, the dropped links and the answer all
    // follow the save.  A failed save puts the old identity back, wipes the new
    // private half and leaves every link up.
    let keep_priv = state.hub_priv_combined();
    let keep_pub = state.hub_pub_combined();
    let keep_loaded = state.hub_keys_loaded;
    let keep_dirty = state.config_dirty;
    state.set_hub_priv(&priv64);
    state.set_hub_pub(&pub64);
    state.hub_keys_loaded = true;
    state.config_dirty = true;
    if !save(state) {
        state.set_hub_priv(&keep_priv); // the new private half is overwritten
        state.set_hub_pub(&keep_pub);
        state.hub_keys_loaded = keep_loaded;
        state.config_dirty = keep_dirty;
        crate::hlog_error!(
            "[AUDIT] Hub keypair regeneration by {}: the new key could not be saved; the old key stays and no link was dropped\n",
            state.who_client(ci)
        );
        return admin_err(
            state,
            ci,
            "hub.save_failed",
            "the new key could not be saved, so the old key stays and no link was dropped",
            Some("check the disk and the config file, then hub rekey again"),
        );
    }
    let pub_b64 = crypto::b64_encode(&pub64);
    let fp = crypto::key_fingerprint(&pub64);
    let ssh_fp = crate::console::ssh_fingerprint(&state.hub_ed25519_pub);
    crate::hlog_warning!(
        "[AUDIT] Hub keypair regenerated by {}: new key {fp}; peers and bots are disconnected and must re-learn it\n",
        state.who_client(ci)
    );
    crate::console::hostkey_changed(state); // SSH host key follows, now

    // Disconnect peers and bots so they must reauthenticate (and rediscover
    // that this hub's pubkey changed).
    let admin_fd = state.clients[ci].fd;
    let (mut dropped_peers, mut dropped_bots) = (0, 0);
    let mut i = 0;
    while i < state.clients.len() {
        match state.clients[i].typ {
            ClientType::Hub => dropped_peers += 1,
            ClientType::Bot => dropped_bots += 1,
            ClientType::Admin => {
                i += 1;
                continue;
            }
        }
        auth::disconnect_client(state, i);
    }
    let Some(ci) = refind(state, admin_fd) else {
        return false;
    };

    let fname = match jiff::Timestamp::from_second(crate::cstr::now()) {
        Ok(t) => t.to_zoned_datetime(jiff::tz::TimeZone::system()),
        Err(_) => jiff::ZonedDateTime::now(),
    }
    .strftime("%Y%m%d%H%M_pub.b64")
    .to_string();
    // HL3-3: a stale file or planted symlink of that name is unlinked (the
    // link itself, never its target), then a fresh 0600 file is created with
    // O_EXCL | O_NOFOLLOW; the write and the close are both checked.
    let written = {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&fname);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&fname)
            .and_then(|mut f| {
                let written = f.write_all(pub_b64.as_bytes()).and_then(|()| f.sync_all());
                let closed = nix::unistd::close(f).map_err(std::io::Error::from);
                written.and(closed)
            })
            .is_ok()
    };
    let mut r = Reply::new();
    r.ok("hub.rekeyed");
    r.kv("name", hub_display_name(state));
    opt(&mut r, "uuid", &state.hub_uuid);
    r.kvi("port", i64::from(listen_port(state)));
    r.kv("key", &pub_b64);
    opt(&mut r, "old_fp", &old_fp);
    r.kv("fp", &fp);
    opt(&mut r, "old_ssh_fp", &old_ssh);
    r.kv("ssh_fp", &ssh_fp);
    if written {
        r.kv("file", &fname);
    }
    r.kvi("peers", dropped_peers);
    r.kvi("bots", dropped_bots);
    send_reply(state, ci, &mut r)
}

fn set_pubkey(state: &mut HubState, ci: usize, payload: &str) -> bool {
    if payload.is_empty() {
        return admin_err(
            state,
            ci,
            "hub.usage",
            "say which key",
            Some("hub set pubkey <key>"),
        );
    }
    let want = if payload.len() == COMBINED_KEY_B64 {
        crypto::pubkey_b64_decode(payload)
    } else {
        None
    };
    let Some(want) = want else {
        return admin_err(
            state,
            ci,
            "hub.bad_key",
            "the key must be 88 base64 characters of a 64-byte public key",
            None,
        );
    };
    // The public key is not a setting of its own: it is fixed by the private
    // key.  Storing any other key made every signature this hub produces
    // (admin logins, bot and peer handshakes) fail against what it announces
    // — an admin lockout.  Accept only the key the private key derives; a new
    // identity goes through hub rekey.
    if !state.hub_keys_loaded {
        return admin_err(
            state,
            ci,
            "hub.no_key",
            "no private key loaded; cannot verify the public key",
            None,
        );
    }
    let derived = crypto::combined_pub_from_priv(&state.hub_priv_combined());
    if !crypto::ct_eq(&derived, &want) {
        return admin_err(
            state,
            ci,
            "hub.key_mismatch",
            "that key does not belong to this hub's private key",
            Some("to change the hub identity use hub rekey"),
        );
    }
    state.set_hub_pub(&derived);
    state.config_dirty = true;
    let fp = crypto::key_fingerprint(&derived);
    hub_set_reply(state, ci, "pubkey", None, &fp, false, -1)
}

// ---------------------------------------------------------------------------
// Bots
// ---------------------------------------------------------------------------

fn list_full(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // "" = every bot; a uuid or a nick = that one bot (bot show).
    let mut r = Reply::new();
    if payload.is_empty() {
        let total = state.bots.iter().filter(|b| b.is_active).count() as i64;
        let online = state
            .bots
            .iter()
            .filter(|b| b.is_active && bot_online(state, &b.uuid))
            .count() as i64;
        r.ok("bot.list");
        r.kvi("total", total);
        r.kvi("online", online);
        for b in state.bots.iter().filter(|b| b.is_active) {
            reply_bot(state, &mut r, b);
        }
        return send_reply(state, ci, &mut r);
    }
    let by_nick = |b: &BotConfig| {
        b.is_active
            && b.entry("n")
                .is_some_and(|n| n.value.eq_ignore_ascii_case(payload))
    };
    let mut hit = bot_by_uuid(state, payload).filter(|&i| state.bots[i].is_active);
    let mut matches = usize::from(hit.is_some());
    if hit.is_none() {
        for (i, b) in state.bots.iter().enumerate() {
            if by_nick(b) {
                if hit.is_none() {
                    hit = Some(i);
                }
                matches += 1;
            }
        }
    }
    let Some(hit) = hit else {
        let m = format!(
            "no registered bot is called or has the uuid \"{}\"",
            trunc_string(payload, 65)
        );
        return admin_err(state, ci, "bot.not_found", &m, Some("bot list"));
    };
    if matches > 1 {
        let m = format!(
            "{matches} bots are called \"{}\"",
            trunc_string(payload, 65)
        );
        r.err("bot.ambiguous", Some(&m), Some("bot show <uuid>"));
        for b in state.bots.iter().filter(|b| by_nick(b)) {
            r.rec("bot");
            r.kv("uuid", &b.uuid);
            r.kv("nick", b.entry("n").map_or("", |n| n.value.as_str()));
            r.kvb("online", bot_online(state, &b.uuid));
        }
        return send_reply(state, ci, &mut r);
    }
    r.ok("bot.show");
    reply_bot(state, &mut r, &state.bots[hit]);
    // the last upgrade run this hub drove, when it moved this bot
    let u = &state.upgrade;
    if !u.id.is_empty()
        && let Some(n) = u.nodes.iter().find(|n| {
            n.kind == crate::state::UpgradeNodeKind::Bot
                && n.uuid == state.bots[hit].uuid
                && !n.not_selected
        })
    {
        r.rec("upg");
        r.kv("id", &u.id);
        r.kv("state", n.state.name());
        opt(&mut r, "from", &n.cur_version);
        r.kv("to", &u.target_ver);
        r.kvi("started", u.started);
    }
    send_reply(state, ci, &mut r)
}

/// HL3-6: an IRC nick (RFC 2812 characters, '|' left out: it is the wire
/// separator), 1..MAX_NICK-1 bytes, not starting with a digit or '-'.
fn bot_nick_valid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() >= MAX_NICK {
        return false;
    }
    b.iter().enumerate().all(|(i, &c)| {
        let alpha = c.is_ascii_alphabetic();
        let special = matches!(c, b'[' | b']' | b'\\' | b'`' | b'_' | b'^' | b'{' | b'}');
        let dd = c.is_ascii_digit() || c == b'-';
        alpha || special || (i > 0 && dd)
    })
}

fn create_bot(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // v3: bot-provided identity.  Payload: "NICK|UUID|PUBKEY_B64".  The hub no
    // longer generates the bot keypair — the bot did, locally during
    // 'ircbot -setup'.  Only the public key reaches the hub.
    // sscanf("%63[^|]|%63[^|]|%255s")
    let f = split_fields(payload, 3);
    let key = f.get(2).and_then(|k| scan_word(k, 255));
    if f.len() < 3 || !scan_ok(f[0], 63) || !scan_ok(f[1], 63) || key.is_none() {
        return admin_err(
            state,
            ci,
            "bot.usage",
            "bot add needs a nick, a uuid and a key",
            Some("bot add <nick> <uuid> <key>"),
        );
    }
    let nick = f[0].to_string();
    let uuid_in = f[1].to_string();
    let pubkey_in = key.unwrap_or_default();
    if !bot_nick_valid(&nick) {
        return admin_err(
            state,
            ci,
            "bot.bad_nick",
            "a nick is 1 to 31 letters, digits or []\\`_^{}-, and does not start with a digit or -",
            Some("bot add <nick> <uuid> <key>"),
        );
    }
    if !crate::cstr::is_uuid(&uuid_in) {
        return admin_err(
            state,
            ci,
            "bot.bad_uuid",
            "that is not a valid uuid",
            Some("8-4-4-4-12 hex digits"),
        );
    }
    if pubkey_in.len() != COMBINED_KEY_B64 {
        let m = format!(
            "the key must be {COMBINED_KEY_B64} base64 characters (got {})",
            pubkey_in.len()
        );
        return admin_err(
            state,
            ci,
            "bot.bad_key",
            &m,
            Some("the public key the bot's -setup printed"),
        );
    }
    if crypto::pubkey_b64_decode(&pubkey_in).is_none() {
        return admin_err(
            state,
            ci,
            "bot.bad_key",
            "the key is not a valid 64-byte public key",
            Some("the public key the bot's -setup printed"),
        );
    }
    if crate::revoke::is_revoked(state, &uuid_in) {
        return admin_err(
            state,
            ci,
            "bot.revoked",
            "that uuid was deleted; run -setup on the bot's host for a new one",
            Some("bot revoked"),
        );
    }
    if let Some(i) = bot_by_uuid(state, &uuid_in) {
        if !state.bots[i].is_active {
            return admin_err(
                state,
                ci,
                "bot.exists",
                "that uuid belongs to a deleted bot",
                Some("hub purge now removes its tombstone"),
            );
        }
        let n = state.bots[i]
            .entry("n")
            .filter(|n| !n.value.is_empty())
            .map_or("no nick".to_string(), |n| trunc_string(&n.value, 64));
        let m = format!("uuid already registered ({n})");
        return admin_err(state, ci, "bot.exists", &m, Some("bot list"));
    }
    // the table holds deleted bots' tombstones too: a full one used to answer
    // bot.added and store nothing (100-bot run, 2026-11-24)
    if state.bots.len() >= MAX_BOTS {
        let m = format!("this network already holds {MAX_BOTS} bots, the most it can");
        return admin_err(
            state,
            ci,
            "bot.full",
            &m,
            Some("bot del a bot first (hub purge now removes deleted bots' tombstones)"),
        );
    }
    auth::add_bot_memory(state, &uuid_in, &nick, &pubkey_in);
    state.config_dirty = true;
    let mut r = Reply::new();
    r.ok("bot.added");
    r.kv("uuid", &uuid_in);
    r.kv("nick", &nick);
    r.kv("fp", &crypto::key_fingerprint_b64(&pubkey_in));
    send_reply(state, ci, &mut r)
}

// ---------------------------------------------------------------------------
// Peers
// ---------------------------------------------------------------------------

/// Why `peer_add` refused a hub: the console's error code, message and hint.
pub struct PeerAddErr {
    pub code: &'static str,
    pub msg: String,
    pub hint: Option<&'static str>,
}

/// A 64-byte combined public key from its 88 base64 characters.
pub fn peer_key_decode(b64: &str) -> Option<[u8; COMBINED_KEY_LEN]> {
    if b64.is_empty() {
        return None;
    }
    match crypto::b64_decode(b64) {
        Some(mut dec) if dec.len() == COMBINED_KEY_LEN => {
            let mut k = [0u8; COMBINED_KEY_LEN];
            k.copy_from_slice(&dec);
            dec.fill(0);
            Some(k)
        }
        Some(mut dec) => {
            dec.fill(0);
            None
        }
        None => None,
    }
}

/// Check one hub's fields and append it to the peer table: what the
/// console's hub add and -setup's "a hub of that network" both write.  uuid
/// and name may be empty.  Err = refused, nothing added (C hub_peer_add).
pub fn peer_add(
    state: &mut HubState,
    ip: &str,
    port: i32,
    uuid: &str,
    name: &str,
    key_b64: &str,
) -> Result<(), PeerAddErr> {
    peer_add_do(state, ip, port, uuid, name, key_b64, true)
}

/// hub_peer_add_check(): [`peer_add`]'s checks alone (nothing added): what a
/// hub add naming a host name passes before its lookup is queued.
pub fn peer_add_check(
    state: &mut HubState,
    ip: &str,
    port: i32,
    uuid: &str,
    name: &str,
    key_b64: &str,
) -> Result<(), PeerAddErr> {
    peer_add_do(state, ip, port, uuid, name, key_b64, false)
}

fn peer_add_do(
    state: &mut HubState,
    ip: &str,
    port: i32,
    uuid: &str,
    name: &str,
    key_b64: &str,
    commit: bool,
) -> Result<(), PeerAddErr> {
    const USAGE: &str = "hub add <ip|host> <port> <uuid> <name|-> <key>";
    // An IP literal, v4 or v6, kept in canonical text, or (2.5.6) a host
    // name, kept in lowercase and looked up per dial off the event loop.
    let Some((_, canon)) = crate::addr::addr_canon(ip) else {
        return Err(PeerAddErr {
            code: "peer.bad_address",
            msg: format!(
                "{} is not an IPv4 or IPv6 address or a host name",
                trunc_string(ip, 65)
            ),
            hint: Some(USAGE),
        });
    };
    if !(1..=65535).contains(&port) {
        return Err(PeerAddErr {
            code: "peer.bad_port",
            msg: "port must be 1-65535".into(),
            hint: None,
        });
    }
    // A duplicate is named as such even on a full table: "max peers" would
    // send the admin looking for a slot the add never needed.
    if !uuid.is_empty()
        && let Some(i) = state
            .peers
            .iter()
            .position(|p| !p.uuid.is_empty() && p.uuid == uuid)
    {
        let p = &state.peers[i];
        return Err(PeerAddErr {
            code: "peer.exists",
            msg: format!(
                "a hub with that uuid is already linked (#{} {})",
                i + 1,
                trunc_string(
                    if p.friendly_name.is_empty() {
                        &p.ip
                    } else {
                        &p.friendly_name
                    },
                    64
                )
            ),
            hint: Some("hub list"),
        });
    }
    if state.peers.len() >= MAX_PEERS {
        return Err(PeerAddErr {
            code: "peer.full",
            msg: format!("hub table full (MAX_PEERS = {MAX_PEERS})"),
            hint: Some("hub del to make room"),
        });
    }
    if key_b64.is_empty() {
        return Err(PeerAddErr {
            code: "peer.no_key",
            msg: "a hub needs its public key".into(),
            hint: Some("the 88-character key from that hub's hub show"),
        });
    }
    let Some(key) = peer_key_decode(key_b64) else {
        return Err(PeerAddErr {
            code: "peer.bad_key",
            msg: "the key must be 88 base64 characters of a 64-byte public key".into(),
            hint: Some("the key from that hub's hub show"),
        });
    };
    if !commit {
        return Ok(());
    }
    let mut np = PeerConfig {
        ip: trunc_string(&canon, HUB_ADDR_MAX),
        port,
        fd: -1,
        ..Default::default()
    };
    // the lookup that let a host name in: its answer is the first dial's
    if let Some(ok) = &state.addr_ok
        && ok.err == crate::resolve::OK
        && ok.name == canon
    {
        np.resolved = ok.addr.clone();
        np.resolved_at = now();
    }
    np.uuid = uuid.to_string();
    np.friendly_name = name.to_string();
    np.ed_pub.copy_from_slice(&key[..ED25519_KEY_LEN]);
    np.x25519_pub.copy_from_slice(&key[ED25519_KEY_LEN..]);
    np.has_pubkey = true;
    state.peers.push(np);
    state.config_dirty = true;
    crate::netid::peers_changed(state);
    Ok(())
}

/// A hub add payload, IP:PORT:UUID:NAME:PUBKEY_B64 ("[v6]:PORT:..." for an
/// IPv6 address); UUID and NAME may be empty.  None = no address or port.
fn peer_payload_parse(payload: &str) -> Option<(String, i32, String, String, String)> {
    let mut ip = String::new();
    let mut rest: Option<&str> = None; // PORT:UUID:NAME:KEY
    if let Some(inner) = payload.strip_prefix('[') {
        if let Some(rb) = inner.find(']')
            && inner[rb + 1..].starts_with(':')
            && rb > 0
            && rb < 256
        {
            ip = inner[..rb].to_string();
            rest = Some(&inner[rb + 2..]);
        }
    } else if let Some(c) = payload.find(':')
        && c > 0
        && c < 256
    {
        ip = payload[..c].to_string();
        rest = Some(&payload[c + 1..]);
    }
    let (mut port, mut uuid, mut name, mut pubkey_b64) =
        (0i32, String::new(), String::new(), String::new());
    let mut args = 0;
    if let Some(rest) = rest {
        use crate::cstr::{Fmt, sscanf};
        let port_field = rest.split(':').next()?;
        let parsed = crate::state::parse_uint(port_field, 65535)?;
        // sscanf(rest, "%d:%63[^:]:%63[^:]:%127s")
        let cv = sscanf(
            rest,
            &[
                Fmt::Int,
                Fmt::Lit(":"),
                Fmt::Set(63, b":"),
                Fmt::Lit(":"),
                Fmt::Set(63, b":"),
                Fmt::Lit(":"),
                Fmt::Word(127),
            ],
        );
        args = 1 + cv.len();
        port = parsed as i32;
        if cv.len() == 4 {
            uuid = cv[1].s().to_string();
            name = cv[2].s().to_string();
            pubkey_b64 = cv[3].s().to_string();
        }
    }
    if args < 2 {
        return None;
    }
    // sscanf stops at an empty field: "ip:port::name:key" leaves the uuid
    // unread, so a missing one is read again field by field
    if args < 5 {
        let f: Vec<&str> = rest.unwrap_or("").splitn(4, ':').collect();
        let fld = |k: usize, cap: usize| {
            f.get(k).map_or(String::new(), |s| {
                trunc_string(crate::cstr::trunc(s, 256), cap)
            })
        };
        uuid = fld(1, 64);
        name = fld(2, 64);
        pubkey_b64 = fld(3, 128);
    }
    Some((ip, port, uuid, name, pubkey_b64))
}

fn add_peer(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // Parse IP:PORT:UUID:NAME:PUBKEY_B64.  UUID and NAME may be empty;
    // PUBKEY_B64 is required — the peer is authenticated by its HUBv3
    // signature (there is no shared secret).  2.5.5 H4: an IPv6 address
    // comes bracketed, "[v6]:PORT:UUID:NAME:KEY" (the console wraps it).
    let Some((ip, port, uuid, name, pubkey_b64)) = peer_payload_parse(payload) else {
        return admin_err(
            state,
            ci,
            "peer.usage",
            "hub add needs an address and a port",
            Some("hub add <ip|host> <port> <uuid> <name|-> <key>"),
        );
    };
    // 2.5.6: a host name is checked, then looked up (answered later)
    if let Err(e) = peer_add_check(state, &ip, port, &uuid, &name, &pubkey_b64) {
        return admin_err(state, ci, e.code, &e.msg, e.hint);
    }
    if let Some(done) = addr_lookup_gate(state, ci, CMD_ADMIN_ADD_PEER, payload, &ip, None) {
        return done;
    }
    if let Err(e) = peer_add(state, &ip, port, &uuid, &name, &pubkey_b64) {
        return admin_err(state, ci, e.code, &e.msg, e.hint);
    }
    let np = &state.peers[state.peers.len() - 1];
    let nip = np.ip.clone();
    let mut key = [0u8; COMBINED_KEY_LEN];
    key[..ED25519_KEY_LEN].copy_from_slice(&np.ed_pub);
    key[ED25519_KEY_LEN..].copy_from_slice(&np.x25519_pub);
    let mut r = Reply::new();
    r.ok("peer.added");
    r.kvi("n", state.peers.len() as i64);
    opt(&mut r, "uuid", &uuid);
    opt(&mut r, "name", &name);
    r.kv("ip", &nip);
    r.kvi("port", i64::from(port));
    r.kv("fp", &crypto::key_fingerprint(&key));
    send_reply(state, ci, &mut r)
}

fn del_peer(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // The payload names the peer: its uuid or its name (the console sends
    // the uuid hub del's preview resolved), or its number in hub list.
    if payload.is_empty() {
        return admin_err(
            state,
            ci,
            "peer.usage",
            "say which hub",
            Some("hub del <uuid|name>"),
        );
    }
    let Some(target) = peer_find(state, payload) else {
        let m = format!(
            "no hub {}: none with that uuid or name",
            trunc_string(payload, 61)
        );
        return admin_err(state, ci, "peer.not_found", &m, Some("hub list"));
    };
    let gone = state.peers[target].clone();
    let was_up = peer_client(state, &gone).is_some();
    let admin_fd = state.clients[ci].fd;
    if gone.fd != -1
        && let Some(cj) = state.client_by_fd(gone.fd)
    {
        auth::disconnect_client(state, cj);
    }
    state.peers.remove(target);
    state.config_dirty = true;
    crate::netid::peers_changed(state);
    // its key leaves the known-hub set (unless a hub still peers with it)
    if gone.has_pubkey {
        crate::netid::key_gone(state, &gone.ed_pub, &gone.uuid);
    }
    let Some(ci) = refind(state, admin_fd) else {
        return false;
    };
    let mut r = Reply::new();
    r.ok("peer.removed");
    r.kvi("n", target as i64 + 1);
    opt(&mut r, "uuid", &gone.uuid);
    opt(&mut r, "name", &gone.friendly_name);
    r.kv("ip", &gone.ip);
    r.kvi("port", i64::from(gone.port));
    r.kvb("was_up", was_up);
    send_reply(state, ci, &mut r)
}

fn set_peer_pubkey(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // "<#|uuid|name>:<pubkey>" — peer set <peer> key <key>.  The link is
    // dropped at once so it comes back authenticated with the new key.
    // sscanf("%63[^:]:%127s") != 2
    let f: Vec<&str> = payload.splitn(2, ':').collect();
    let sel = f.first().copied().unwrap_or("").to_string();
    let pubkey_b64 = f.get(1).and_then(|s| scan_word(s, 127)).unwrap_or_default();
    if !scan_ok(&sel, 63) || pubkey_b64.is_empty() {
        return admin_err(
            state,
            ci,
            "peer.usage",
            "say which hub and the key",
            Some("hub set <#|uuid|name> key <key>"),
        );
    }
    let Some(pi) = peer_find(state, &sel) else {
        let m = format!(
            "no hub #{}, and none with that uuid or name",
            trunc_string(&sel, 41)
        );
        return admin_err(state, ci, "peer.not_found", &m, Some("hub list"));
    };
    let dec = match crypto::b64_decode(&pubkey_b64) {
        Some(d) if d.len() == COMBINED_KEY_LEN => d,
        _ => {
            return admin_err(
                state,
                ci,
                "peer.bad_key",
                "the key must be 88 base64 characters of a 64-byte public key",
                Some("the key from that hub's hub show"),
            );
        }
    };
    let had_key = state.peers[pi].has_pubkey;
    let old_ed = state.peers[pi].ed_pub;
    let old_fp = if had_key {
        peer_key_fp(&state.peers[pi])
    } else {
        String::new()
    };
    {
        let p = &mut state.peers[pi];
        p.ed_pub.copy_from_slice(&dec[..ED25519_KEY_LEN]);
        p.x25519_pub.copy_from_slice(&dec[ED25519_KEY_LEN..]);
        p.has_pubkey = true;
    }
    let fp = peer_key_fp(&state.peers[pi]);
    state.config_dirty = true;
    crate::netid::peers_changed(state);
    // the old key leaves the known-hub set (unless a hub still uses it)
    if had_key && old_ed != state.peers[pi].ed_pub {
        let u = state.peers[pi].uuid.clone();
        crate::netid::key_gone(state, &old_ed, &u);
    }
    let p = state.peers[pi].clone();
    crate::hlog_info!(
        "[HUB] {} pubkey set by {}\n",
        if p.uuid.is_empty() {
            p.ip.clone()
        } else {
            state.who('h', &p.uuid)
        },
        state.who_client(ci)
    );
    let admin_fd = state.clients[ci].fd;
    let pc = peer_client(state, &p);
    let relinked = pc.is_some();
    if let Some(cj) = pc {
        auth::disconnect_client(state, cj); // D9: relink with the new key now
    }
    let Some(ci) = refind(state, admin_fd) else {
        return false;
    };
    let mut r = Reply::new();
    r.ok("peer.set");
    r.kvi("n", pi as i64 + 1);
    opt(&mut r, "uuid", &p.uuid);
    opt(&mut r, "name", &p.friendly_name);
    r.kv("setting", "key");
    opt(&mut r, "old", &old_fp);
    r.kv("value", &fp);
    r.kvb("relinked", relinked);
    send_reply(state, ci, &mut r)
}

/// CMD_ADMIN_SET_PEER_ADDR: "<#|uuid|name>|<ip|host>|<port|>" -- hub set
/// <hub> address <ip|host> [<port>]: a linked hub that moved.  uuid, name and
/// key stay; a host name must resolve first (the same gate as hub add); a
/// link this hub dialled is dropped and the new address dialled at once.
fn set_peer_addr(state: &mut HubState, ci: usize, payload: &str) -> bool {
    const USAGE: &str = "hub set <#|uuid|name> address <ip|host> [<port>]";
    let f: Vec<&str> = payload.split('|').collect();
    if f.len() != 3
        || f[0].is_empty()
        || f[0].len() >= 64
        || f[1].is_empty()
        || f[1].len() >= HUB_ADDR_MAX + 3
        || f[2].len() >= 8
    {
        return admin_err(
            state,
            ci,
            "peer.usage",
            "say which hub and its new address",
            Some(USAGE),
        );
    }
    let (sel, port_s) = (f[0].to_string(), f[2].to_string());
    let mut found = peer_find(state, &sel);
    if let Some(pin) = state.addr_pin.clone() {
        // the re-run after a host-name lookup: the hub the lookup was for, not
        // whatever the typed number names now
        found = state.peers.iter().position(|q| {
            if pin.uuid.is_empty() {
                q.ip == pin.ip && q.port == pin.port
            } else {
                q.uuid == pin.uuid
            }
        });
        if found.is_none() {
            return admin_err(
                state,
                ci,
                "peer.gone",
                "that hub was removed or changed while its new name was looked up; nothing was changed",
                Some("hub list"),
            );
        }
    }
    let Some(pi) = found else {
        let m = format!(
            "no hub #{}, and none with that uuid or name",
            trunc_string(&sel, 41)
        );
        return admin_err(state, ci, "peer.not_found", &m, Some("hub list"));
    };
    let mut addr_in = f[1];
    if addr_in.len() > 2 && addr_in.starts_with('[') && addr_in.ends_with(']') {
        addr_in = &addr_in[1..addr_in.len() - 1]; // [v6] as typed
    }
    let Some((kind, addr)) = crate::addr::addr_canon(addr_in) else {
        let m = format!(
            "{} is not an IPv4 or IPv6 address or a host name",
            trunc_string(addr_in, 65)
        );
        return admin_err(state, ci, "peer.bad_address", &m, Some(USAGE));
    };
    let mut port = i64::from(state.peers[pi].port);
    if !port_s.is_empty() {
        match crate::state::parse_uint(&port_s, 65535) {
            Some(v) if v >= 1 => port = v as i64,
            _ => {
                return admin_err(
                    state,
                    ci,
                    "peer.bad_port",
                    "port must be 1-65535",
                    Some(USAGE),
                );
            }
        }
    }
    let old_hp = crate::addr::hostport(&state.peers[pi].ip, i64::from(state.peers[pi].port));
    let new_hp = crate::addr::hostport(&addr, port);
    let unchanged = state.peers[pi].ip == addr && i64::from(state.peers[pi].port) == port;
    if !unchanged {
        if matches!(kind, crate::addr::AddrKind::Name)
            && let Some(done) = addr_lookup_gate(
                state,
                ci,
                CMD_ADMIN_SET_PEER_ADDR,
                payload,
                &addr,
                Some(crate::state::AddrPin {
                    uuid: state.peers[pi].uuid.clone(),
                    ip: state.peers[pi].ip.clone(),
                    port: state.peers[pi].port,
                }),
            )
        {
            return done;
        }
        let seed = state
            .addr_ok
            .as_ref()
            .filter(|ok| ok.err == crate::resolve::OK && ok.name == addr)
            .map(|ok| ok.addr.clone());
        {
            let p = &mut state.peers[pi];
            p.ip = addr.clone();
            p.port = port as _;
            p.resolved.clear();
            p.resolved_at = 0;
            p.resolve_job = 0; // a lookup in flight for the old name is ignored
            p.resolve_err = 0;
            p.resolve_err_at = 0;
            p.dial_next = 0;
            if let Some(a) = seed {
                p.resolved = a;
                p.resolved_at = now();
            }
        }
        state.config_dirty = true;
        let uuid = state.peers[pi].uuid.clone();
        crate::hlog_info!(
            "[HUB] {} address set to {} (was {}) by {}\n",
            if uuid.is_empty() {
                new_hp.clone()
            } else {
                state.who('h', &uuid)
            },
            new_hp,
            old_hp,
            state.who_client(ci)
        );
    }
    let p = state.peers[pi].clone();
    let admin_fd = state.clients[ci].fd;
    // A link (or a dial in flight) this hub made went to the old address:
    // drop it.  A link the other hub dialled in does not use the address.
    let mut relinked = false;
    if !unchanged && !p.uuid.is_empty() {
        while let Some(cj) = state
            .clients
            .iter()
            .position(|c| c.typ == ClientType::Hub && c.dial_uuid == p.uuid)
        {
            relinked |= state.clients[cj].authenticated && !state.clients[cj].dialing;
            auth::disconnect_client(state, cj);
        }
    } else if !unchanged && let Some(cj) = peer_client(state, &p) {
        auth::disconnect_client(state, cj);
        relinked = true;
    }
    if !unchanged {
        state.peers[pi].dial_now = true;
    }
    let Some(ci) = refind(state, admin_fd) else {
        return false;
    };
    let mut r = Reply::new();
    r.ok("peer.set");
    r.kvi("n", pi as i64 + 1);
    opt(&mut r, "uuid", &p.uuid);
    opt(&mut r, "name", &p.friendly_name);
    r.kv("setting", "address");
    r.kv("old", &old_hp);
    r.kv("value", &new_hp);
    r.kvb("relinked", relinked);
    if unchanged {
        r.kvb("unchanged", true);
    }
    send_reply(state, ci, &mut r)
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

fn add_user_record(state: &mut HubState, ci: usize, payload: &str, typ: char) -> bool {
    // Payload: name|pubkey_b64|mask|access.  The user generated their own
    // keypair (keygen) and only the public half arrives: the hub never mints
    // or delivers a user's private key.  access (user_flags plan U4/U5): an
    // admin's flags (+a, or letters from bchosu), an oper's channels (* or
    // #a,#b) -- required, there is no default.
    let is_admin = typ == 'a';
    let usage = if is_admin {
        "user add admin <name> <key> <mask> <+a|flags>"
    } else {
        "user add oper <name> <key> <mask> <*|#chan,#chan>"
    };
    // No field is cut to fit: a channel list cut at 511 bytes could end on
    // another managed channel's name (a longer one's prefix).
    const NAMES: [&str; 4] = ["name", "key", "mask", "channel list / flags"];
    const CAPS: [usize; 4] = [64, COMBINED_KEY_B64 + 2, MAX_MASK_LEN, 512];
    let f = match wire_fields_exact(payload, &CAPS, 3) {
        Ok(f) => f,
        Err(Exact::TooLong(i)) => return too_long_err(state, ci, NAMES[i], CAPS[i], usage),
        Err(Exact::Usage) => {
            return admin_err(
                state,
                ci,
                "user.usage",
                "user add needs a name, a key and a mask",
                Some(usage),
            );
        }
    };
    let pname = f[0].clone();
    let ppub = f[1].clone();
    let pmask = f[2].clone();
    let pacc = f[3].clone();
    if pacc.is_empty() {
        return admin_err(
            state,
            ci,
            "user.usage",
            if is_admin {
                "say the admin's flags: +a for a full admin, or letters from bchosu (b bots, c channels, h hub, o opers, s servers, u upgrades)"
            } else {
                "say the oper's channels: * for every channel, or #a,#b"
            },
            Some(usage),
        );
    }
    let mut flags = String::new();
    let mut chans: Vec<String> = Vec::new();
    if is_admin {
        match access::uflags_edit("", &pacc) {
            Some(fl) if !fl.is_empty() => flags = fl,
            _ => {
                return admin_err(
                    state,
                    ci,
                    "user.bad_flags",
                    "flags are +a (full admin) or letters from bchosu",
                    Some("+a, +chu, +b · help user add lists the flags"),
                );
            }
        }
    } else {
        let bad = |state: &mut HubState| {
            admin_err(
                state,
                ci,
                "user.bad_chans",
                "channels are * (every channel) or up to 16 of #a,#b",
                Some(usage),
            )
        };
        for t in pacc.split(',').filter(|t| !t.is_empty()) {
            if chans.iter().any(|c| c.eq_ignore_ascii_case(t)) {
                continue;
            }
            if !access::uchan_name_ok(t) || chans.len() >= 16 {
                return bad(state);
            }
            chans.push(t.to_string());
        }
        let star = chans.iter().any(|c| c == "*");
        if chans.is_empty() || (star && chans.len() > 1) {
            return bad(state);
        }
        // a binding to a channel nobody manages would be an orphan from the
        // start (user chan add refuses it too)
        if let Some(c) = chans
            .iter()
            .find(|c| *c != "*" && storage::chan_live(state, c).is_none())
        {
            let c = c.clone();
            return mf_status_err(state, ci, ModesStatus::NotManaged, Some(&c));
        }
    }
    if !user_name_valid(&pname) {
        return admin_err(
            state,
            ci,
            "user.bad_name",
            "that is not a usable name",
            Some(usage),
        );
    }
    let Some(praw) = crypto::pubkey_b64_decode(&ppub) else {
        return admin_err(
            state,
            ci,
            "user.bad_key",
            "the key must be the user's 88-character public key",
            Some("the contents of their .public.b64"),
        );
    };
    if !pmask.contains('!') || !pmask.contains('@') {
        return admin_err(
            state,
            ci,
            "user.bad_mask",
            "a mask needs ! and @ (nick!user@host)",
            None,
        );
    }
    // Name and key are unique across all records: console logins identify
    // the admin by key.
    for o in state.user_records.iter().filter(|u| u.is_active) {
        if o.name.eq_ignore_ascii_case(&pname) {
            let m = format!("the name {} is taken", trunc_string(&pname, 64));
            return admin_err(state, ci, "user.name_taken", &m, Some("user list"));
        }
        if o.has_pubkey && o.pubkey_b64 == ppub {
            let m = format!("that key already belongs to {}", trunc_string(&o.name, 64));
            return admin_err(state, ci, "user.key_taken", &m, None);
        }
    }
    if state.user_records.len() >= MAX_HUB_USER_RECORDS {
        return admin_err(
            state,
            ci,
            "user.full",
            "the user table is full",
            Some("hub purge removes old tombstones"),
        );
    }
    if state.mask_records.len() >= MAX_HUB_USER_MASKS {
        return admin_err(
            state,
            ci,
            "user.mask_full",
            "the usermask table is full",
            Some("hub purge removes old tombstones"),
        );
    }
    if (is_admin && state.uflag_records.len() >= MAX_HUB_USER_FLAGS)
        || (!is_admin
            && state.uchan_records.len() + chans.len() + usize::from(chans[0] != "*")
                > MAX_HUB_CHAN_BINDS)
    {
        return admin_err(
            state,
            ci,
            "user.full",
            "the flag / channel table is full",
            Some("hub purge removes old tombstones"),
        );
    }
    let t = now();
    let Some(new_uuid) = crypto::gen_uuid_v4() else {
        return admin_err(state, ci, "internal.entropy", "out of entropy", None);
    };
    state.user_records.push(UserRecord {
        uuid: new_uuid.clone(),
        name: pname.clone(),
        pubkey_b64: ppub,
        has_pubkey: true,
        typ,
        is_active: true,
        last_seen: 0,
        timestamp: t,
    });
    state.mask_records.push(MaskRecord {
        uuid: new_uuid.clone(),
        mask: pmask.clone(),
        is_active: true,
        last_used: 0,
        timestamp: t,
    });
    // Flags / bindings at the user's own stamp; a channel-bound oper also
    // gets its "*" del (access::migrate must never make it global).
    if is_admin {
        access::uflag_put(state, &new_uuid, &flags, t);
    } else {
        for c in &chans {
            access::uchan_put(state, &new_uuid, c, true, t);
        }
        if chans[0] != "*" {
            access::uchan_put(state, &new_uuid, "*", false, t);
        }
    }
    state.config_dirty = true;
    // Bots get fresh per-connection payloads (the right shape per bot
    // version); peers get ONE sync: the record, its mask, its flags /
    // bindings, in the order a peer needs them.
    let u = state.user_records.last().unwrap().clone();
    let m = state.mask_records.last().unwrap().clone();
    let mut sync = crate::config::format_user_record(&u);
    sync.push_str(&format!("m|{}|{}|add|0|{t}\n", m.uuid, m.mask));
    access::append(state, &mut sync, Some(&|uu: &str| uu == new_uuid));
    client::broadcast_config_to_bots(state, &sync);
    mesh::broadcast_sync_to_peers(state, &sync, -1);
    let mut r = Reply::new();
    r.ok("user.added");
    r.kv("name", &pname);
    r.kv("role", role_name(typ));
    r.kv("fp", &crypto::key_fingerprint(&praw));
    r.kv("mask", &pmask);
    if is_admin {
        r.kv("flags", &flags);
    } else {
        r.kv("chans", &access::user_chans(state, &new_uuid));
    }
    r.kvi("peers", linked_peer_count(state));
    r.kvi("bots", local_bot_count(state));
    r.kvi("port", i64::from(listen_port(state)));
    send_reply(state, ci, &mut r)
}

fn del_user_record(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // Either opcode removes the named user, whatever its role.
    if payload.is_empty() {
        return admin_err(
            state,
            ci,
            "user.usage",
            "say which user",
            Some("user del <name>"),
        );
    }
    let Some(ui) = user_by_name(state, payload) else {
        let m = format!("no user called \"{}\"", trunc_string(payload, 65));
        return admin_err(state, ci, "user.not_found", &m, Some("user list"));
    };
    if state.user_records[ui].typ == 'a' && last_full_admin(state, &state.user_records[ui].uuid) {
        return admin_err(
            state,
            ci,
            "user.last_admin",
            "that is the last full admin (+a); the network needs one",
            Some("make another admin +a first"),
        );
    }
    // Peers get ONE sync payload: the user tombstone, then a tombstone for
    // every mask the user owned.  No peer or bot cascades a user delete to
    // its masks, so a mask tombstone that is not sent leaves the mask live
    // there: an orphan holding a slot of the shared 200-mask table on every
    // other hub and on their bots.  One payload keeps the lines in order and
    // off the per-lane message cap (a user may own every mask slot).
    let typ = state.user_records[ui].typ;
    let sessions = if typ == 'a' {
        admin_console_sessions(state, &state.user_records[ui].name)
    } else {
        0
    };
    state.user_records[ui].is_active = false;
    state.user_records[ui].timestamp = lww_next_ts(state.user_records[ui].timestamp);
    state.config_dirty = true;

    let target_uuid = state.user_records[ui].uuid.clone();
    let target_name = state.user_records[ui].name.clone();
    let uline = crate::config::format_user_record(&state.user_records[ui]);
    let mut sync = if uline.len() < USER_LINE_MAX {
        uline.clone()
    } else {
        String::new()
    };
    let mut masks_dropped = 0;
    for m in state.mask_records.iter_mut() {
        if m.uuid != target_uuid || !m.is_active {
            continue;
        }
        m.is_active = false;
        m.timestamp = lww_next_ts(m.timestamp);
        masks_dropped += 1;
        sync.push_str(&format!(
            "m|{}|{}|del|{}|{}\n",
            m.uuid, m.mask, m.last_used, m.timestamp
        ));
    }
    client::broadcast_config_to_bots(state, &uline); // logs the user line only
    mesh::broadcast_sync_to_peers(state, &sync, -1);
    crate::hlog_info!(
        "[ADMIN] {} {target_name} removed with {masks_dropped} usermask(s)\n",
        if typ == 'a' { "Admin" } else { "Oper" }
    );
    let mut r = Reply::new();
    r.ok("user.removed");
    r.kv("name", &target_name);
    r.kv("role", role_name(typ));
    r.kvi("masks", masks_dropped);
    r.kvi("peers", linked_peer_count(state));
    r.kvi("bots", local_bot_count(state));
    r.kvi("sessions", sessions);
    send_reply(state, ci, &mut r)
}

/// Validate every byte of the two-field payload before lookup or mutation.
fn mask_fields(payload: &str) -> Option<(&str, &str)> {
    let (name, mask) = payload.split_once('|')?;
    (scan_ok(name, 63)
        && scan_ok(mask, MAX_MASK_LEN - 1)
        && mask.bytes().all(|b| b > 0x20 && b != 0x7f && b != b'|'))
    .then_some((name, mask))
}

fn add_usermask(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let Some((pname, pmask)) = mask_fields(payload) else {
        return admin_err(
            state,
            ci,
            "user.usage",
            "say which user and mask",
            Some("user mask add <name> <mask>"),
        );
    };
    if !pmask.contains('!') || !pmask.contains('@') {
        return admin_err(
            state,
            ci,
            "user.bad_mask",
            "a mask needs ! and @ (nick!user@host)",
            None,
        );
    }
    let Some(ui) = user_by_name(state, pname) else {
        let m = format!("no user called \"{}\"", trunc_string(pname, 64));
        return admin_err(state, ci, "user.not_found", &m, Some("user list"));
    };
    let target_uuid = state.user_records[ui].uuid.clone();
    let target_name = state.user_records[ui].name.clone();
    // A duplicate active mask is an error; a tombstone for the same mask is
    // revived past its stamp (a second record could tie with the remove).
    let mut mi = None;
    for i in 0..state.mask_records.len() {
        let m = &state.mask_records[i];
        if m.uuid != target_uuid || !m.mask.eq_ignore_ascii_case(pmask) {
            continue;
        }
        if m.is_active {
            let msg = format!("{} already has that mask", trunc_string(&target_name, 64));
            return admin_err(
                state,
                ci,
                "user.mask_exists",
                &msg,
                Some("user show <name>"),
            );
        }
        mi = Some(i);
    }
    let mi = match mi {
        Some(i) => {
            state.mask_records[i].timestamp = lww_next_ts(state.mask_records[i].timestamp);
            i
        }
        None => {
            if state.mask_records.len() >= MAX_HUB_USER_MASKS {
                return admin_err(
                    state,
                    ci,
                    "user.mask_full",
                    "the usermask table is full",
                    Some("hub purge removes old tombstones"),
                );
            }
            state.mask_records.push(MaskRecord {
                uuid: target_uuid.clone(),
                mask: pmask.to_string(),
                is_active: false,
                last_used: 0,
                timestamp: now(),
            });
            state.mask_records.len() - 1
        }
    };
    state.mask_records[mi].is_active = true;
    state.config_dirty = true;
    let m = state.mask_records[mi].clone();
    let sync = format!(
        "m|{}|{}|add|{}|{}\n",
        m.uuid, m.mask, m.last_used, m.timestamp
    );
    client::broadcast_config_to_bots(state, &sync);
    mesh::broadcast_sync_to_peers(state, &sync, -1);
    let mut r = Reply::new();
    r.ok("user.mask_added");
    r.kv("name", &target_name);
    r.kv("mask", pmask);
    r.kvi("masks", user_mask_count(state, &target_uuid));
    r.kvi("peers", linked_peer_count(state));
    r.kvi("bots", local_bot_count(state));
    send_reply(state, ci, &mut r)
}

fn del_usermask(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let Some((pname, pmask)) = mask_fields(payload) else {
        return admin_err(
            state,
            ci,
            "user.usage",
            "say which user and mask",
            Some("user mask del <name> <mask>"),
        );
    };
    let Some(ui) = user_by_name(state, pname) else {
        let m = format!("no user called \"{}\"", trunc_string(pname, 64));
        return admin_err(state, ci, "user.not_found", &m, Some("user list"));
    };
    let target_uuid = state.user_records[ui].uuid.clone();
    let target_name = state.user_records[ui].name.clone();
    let Some(mi) = state
        .mask_records
        .iter()
        .position(|m| m.is_active && m.uuid == target_uuid && m.mask.eq_ignore_ascii_case(pmask))
    else {
        let m = format!("{} has no such mask", trunc_string(&target_name, 64));
        return admin_err(
            state,
            ci,
            "user.mask_not_found",
            &m,
            Some("user show <name>"),
        );
    };
    state.mask_records[mi].is_active = false;
    state.mask_records[mi].timestamp = lww_next_ts(state.mask_records[mi].timestamp);
    state.config_dirty = true;
    let m = state.mask_records[mi].clone();
    let sync = format!(
        "m|{}|{}|del|{}|{}\n",
        m.uuid, m.mask, m.last_used, m.timestamp
    );
    client::broadcast_config_to_bots(state, &sync);
    mesh::broadcast_sync_to_peers(state, &sync, -1);
    let mut r = Reply::new();
    r.ok("user.mask_removed");
    r.kv("name", &target_name);
    r.kv("mask", &m.mask);
    r.kvi("masks", user_mask_count(state, &target_uuid));
    r.kvi("peers", linked_peer_count(state));
    r.kvi("bots", local_bot_count(state));
    send_reply(state, ci, &mut r)
}

fn set_userkey(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // Payload: name|pubkey_b64 — replace a user's key (rotation, a lost key,
    // or giving a legacy keyless user one).  UUID, masks and history stay;
    // the old key stops working for the console and every bot at sync speed.
    const CAPS: [usize; 2] = [64, COMBINED_KEY_B64 + 2];
    let f = match wire_fields_exact(payload, &CAPS, 2) {
        Ok(f) => f,
        Err(Exact::TooLong(i)) => {
            return too_long_err(
                state,
                ci,
                if i == 0 { "name" } else { "key" },
                CAPS[i],
                "user set <name> key <key>",
            );
        }
        Err(Exact::Usage) => {
            return admin_err(
                state,
                ci,
                "user.usage",
                "say which user and the key",
                Some("user set <name> key <key>"),
            );
        }
    };
    let pname = f[0].clone();
    let ppub = f[1].clone();
    let Some(praw) = crypto::pubkey_b64_decode(&ppub) else {
        return admin_err(
            state,
            ci,
            "user.bad_key",
            "the key must be the user's 88-character public key",
            Some("the contents of their .public.b64"),
        );
    };
    let Some(ti) = user_by_name(state, &pname) else {
        let m = format!("no user called \"{}\"", trunc_string(&pname, 64));
        return admin_err(state, ci, "user.not_found", &m, Some("user list"));
    };
    if let Some(o) = state
        .user_records
        .iter()
        .enumerate()
        .find(|(i, o)| *i != ti && o.is_active && o.has_pubkey && o.pubkey_b64 == ppub)
        .map(|(_, o)| o.name.clone())
    {
        let m = format!("that key already belongs to {}", trunc_string(&o, 64));
        return admin_err(state, ci, "user.key_taken", &m, None);
    }
    let old_fp = if state.user_records[ti].has_pubkey {
        crypto::key_fingerprint_b64(&state.user_records[ti].pubkey_b64)
    } else {
        String::new()
    };
    let typ = state.user_records[ti].typ;
    let sessions = if typ == 'a' {
        admin_console_sessions(state, &state.user_records[ti].name)
    } else {
        0
    };
    {
        let u = &mut state.user_records[ti];
        u.pubkey_b64 = ppub;
        u.has_pubkey = true;
        // Bump the timestamp so peers and bots see this update as newer than
        // the old record (otherwise replication compares ts and drops it).
        u.timestamp = lww_next_ts(u.timestamp);
    }
    state.config_dirty = true;
    let sync = crate::config::format_user_record(&state.user_records[ti]);
    client::broadcast_config_to_bots(state, &sync);
    mesh::broadcast_sync_to_peers(state, &sync, -1);
    let name = state.user_records[ti].name.clone();
    let mut r = Reply::new();
    r.ok("user.set");
    r.kv("name", &name);
    r.kv("role", role_name(typ));
    r.kv("setting", "key");
    opt(&mut r, "old", &old_fp);
    r.kv("value", &crypto::key_fingerprint(&praw));
    r.kvi("peers", linked_peer_count(state));
    r.kvi("bots", local_bot_count(state));
    r.kvi("sessions", sessions);
    send_reply(state, ci, &mut r)
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

fn list_channels(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let mut r = Reply::new();
    if !payload.is_empty() {
        let e = chan_entry(state, payload).filter(|&i| {
            mesh::parse_global_channel_value(&state.global_entries[i].value)
                .is_some_and(|(_, _, _, op)| op != "del")
        });
        let Some(i) = e else {
            let m = format!("{} is not a managed channel", trunc_string(payload, 65));
            return admin_err(state, ci, "channel.not_found", &m, Some("channel list"));
        };
        r.ok("channel.show");
        r.kvi("bots_online", network_bots_online(state));
        // modes.md §5.1: the stored modes and where they come from, the
        // settings the channel overrides, and its ban count
        let cn = storage::chan_live(state, payload).unwrap_or_default();
        {
            let cs = if cn.is_empty() {
                None
            } else {
                modes::chanset_get(state, &cn)
            };
            let ns = modes::netset_get(state);
            let (mut eff, mut src) = ("+nt".to_string(), "built-in");
            match (&cs, &ns) {
                (Some(c), _) if !c.modes.is_empty() => {
                    eff = c.modes.clone();
                    src = "chan";
                }
                (_, Some(n)) if !n.modes.is_empty() => {
                    eff = n.modes.clone();
                    src = "net";
                }
                _ => {}
            }
            r.kv("want", &eff);
            r.kv("want_src", src);
            r.kv("overrides", cs.as_ref().map_or("", |c| c.settings.as_str()));
            let nb = if cn.is_empty() {
                0
            } else {
                modes::ban_list(state, Some(&cn), MF_BANS_CHAN_MAX).len()
            };
            r.kvi("bans", nb as i64);
        }
        let (v, ts) = (
            state.global_entries[i].value.clone(),
            state.global_entries[i].timestamp,
        );
        reply_chan(state, &mut r, &v, ts);
        // every setting's effective value, so the view need not say only
        // "all default"
        mf_setting_rows(
            state,
            &mut r,
            (!cn.is_empty()).then_some(cn.as_str()),
            false,
        );
        return send_reply(state, ci, &mut r);
    }
    let count = state
        .global_entries
        .iter()
        .filter(|e| {
            e.key == "c"
                && mesh::parse_global_channel_value(&e.value)
                    .is_some_and(|(n, _, _, op)| !n.is_empty() && op != "del")
        })
        .count() as i64;
    r.ok("channel.list");
    r.kvi("count", count);
    r.kvi("bots_online", network_bots_online(state));
    for e in state.global_entries.iter().filter(|e| e.key == "c") {
        reply_chan(state, &mut r, &e.value, e.timestamp);
    }
    send_reply(state, ci, &mut r)
}

fn add_channel(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // "<#chan>|<key>" adds (or re-adds) a channel.  (The key as a setting
    // moved to channel mode +k; channel set is CMD_ADMIN_CHAN_SET.)
    if payload.is_empty() {
        return admin_err(
            state,
            ci,
            "channel.usage",
            "say which channel",
            Some("channel add <#chan> [key]"),
        );
    }
    let chan = wire_field(payload, 0, 128).unwrap_or_default();
    let key = zeroize::Zeroizing::new(wire_tail(payload, 1, 64).unwrap_or_default());
    if !chan_name_valid(&chan) {
        return admin_err(
            state,
            ci,
            "channel.bad_name",
            "a channel name starts with # or & and has no spaces, commas or control characters",
            Some("channel add #name [key]"),
        );
    }
    // HL3-4: refuse a key wire_tail would have cut, and the characters the
    // stored c| line cannot carry.
    if let Some(bar) = payload.find('|') {
        let tail = &payload[bar + 1..];
        if tail.find(['\r', '\n']).unwrap_or(tail.len()) >= 64 {
            return admin_err(
                state,
                ci,
                "channel.bad_key",
                "a channel key is at most 63 characters",
                None,
            );
        }
    }
    if key
        .bytes()
        .any(|c| c <= 0x20 || c == b',' || c == b'|' || c == b'%' || c == 0x7f)
    {
        return admin_err(
            state,
            ci,
            "channel.bad_key",
            "a channel key has no spaces, commas or control characters",
            None,
        );
    }
    if key.starts_with(':') {
        // a leading colon is read as the trailing parameter on IRC
        return admin_err(
            state,
            ci,
            "channel.bad_key",
            "a channel key does not start with a colon",
            None,
        );
    }
    let old = chan_active_key(state, &chan);
    let existed = old.is_some();
    let old_key = zeroize::Zeroizing::new(old.unwrap_or_default());
    if !chan_store(state, &chan, &key) {
        return admin_err(
            state,
            ci,
            "channel.full",
            "the channel table is full, so the channel was not added",
            Some("channel del / purge"),
        );
    }
    let mut r = Reply::new();
    r.ok("channel.added");
    r.kv("name", &chan);
    opt(&mut r, "key", &key);
    opt(&mut r, "old_key", &old_key);
    r.kvb("existed", existed);
    opt(
        &mut r,
        "modes",
        &chan_modes_letters(mesh::global_channel_modes(state, &chan)),
    );
    r.kvi("bots", local_bot_count(state));
    r.kvi("peers", linked_peer_count(state));
    send_reply(state, ci, &mut r)
}

fn del_channel(state: &mut HubState, ci: usize, payload: &str) -> bool {
    if payload.is_empty() {
        return admin_err(
            state,
            ci,
            "channel.usage",
            "say which channel",
            Some("channel del <#chan>"),
        );
    }
    // HL3-5: no junk tombstone; but a stored channel 2.5.6 accepted (one with
    // ':') can still be deleted: only adding stays refused
    let existed = chan_active_key(state, payload).is_some();
    if !existed && !chan_name_valid(payload) {
        return admin_err(
            state,
            ci,
            "channel.bad_name",
            "a channel name starts with # or & and has no spaces, commas or control characters",
            Some("channel del #name"),
        );
    }
    // One stamp past the channel's c|, C| and every B| line, so the delete
    // beats all of them: the settings and bans go with the channel.
    let t = storage::chan_del_stamp(state, payload);
    storage::chan_cascade_del(state, payload, t, true);
    storage::update_global_entry(state, "c", payload, "", "del", t);
    state.config_dirty = true;
    let sync_msg = format!("c|{payload}||del|{t}\n");
    client::broadcast_config_to_bots(state, &sync_msg);
    mesh::broadcast_sync_to_peers(state, &sync_msg, -1);
    let mut r = Reply::new();
    r.ok("channel.removed");
    r.kv("name", payload);
    r.kvb("existed", existed);
    r.kvi("bots", local_bot_count(state));
    r.kvi("peers", linked_peer_count(state));
    r.kvi("purge_days", i64::from(state.purge_days_setting));
    send_reply(state, ci, &mut r)
}

// ---------------------------------------------------------------------------
// Modes, channel settings, network defaults, bans (docs/modes.md §5.1)
//
// channel mode / channel set / ban / network set.  The store functions are
// modes.rs's; this is the console's side: parse the (hostile) payload, call
// them, answer in records.  Mirrors the mf_* block of hub_logic.c.
// ---------------------------------------------------------------------------
const MF_MAX_TOKENS: usize = 16;
const MF_BANS_LIST_MAX: usize = 600;
/// >= MAX_BANS_PER_CHAN and MAX_GLOBAL_BANS.
const MF_BANS_CHAN_MAX: usize = 128;
/// 10 years, the store's own ceiling.
const MF_BAN_MINUTES_MAX: u64 = 5_256_000;

pub(crate) fn mf_field_count(s: &str) -> usize {
    1 + s.bytes().filter(|&c| c == b'|').count()
}

/// The name a console session logs in as ("ADMIN:admin" -> "admin").
fn mf_admin_name(state: &HubState, ci: usize) -> String {
    let id = &state.clients[ci].id;
    id.strip_prefix("ADMIN:").unwrap_or(id).to_string()
}

fn mf_status_err(state: &mut HubState, ci: usize, st: ModesStatus, what: Option<&str>) -> bool {
    let (code, msg, hint): (&str, String, Option<&str>) = match st {
        ModesStatus::Frozen => (
            "config.frozen",
            "the config is frozen while an upgrade runs".into(),
            Some("upgrade status; a stale freeze is lifted with option set"),
        ),
        ModesStatus::BadChan => (
            "channel.bad_name",
            "a channel name starts with # or & and has no spaces, commas or control characters"
                .into(),
            None,
        ),
        ModesStatus::NotManaged => (
            "channel.not_found",
            format!(
                "{} is not a managed channel",
                crate::cstr::trunc(what.unwrap_or("?"), 65)
            ),
            Some("channel add <#chan>"),
        ),
        ModesStatus::BadModes => (
            "channel.bad_mode",
            "that is not a valid mode string".into(),
            Some("channel mode <#chan> <+modes> [args]"),
        ),
        ModesStatus::TooLong => (
            "channel.too_long",
            "the settings would not fit the record (512 bytes)".into(),
            Some("reset some with <name> default"),
        ),
        ModesStatus::BadSetting => (
            "channel.bad_value",
            "that setting value is not valid".into(),
            None,
        ),
        ModesStatus::BadMask => (
            "ban.bad_mask",
            "a ban mask is 1-120 printable characters with no spaces, commas or |".into(),
            Some("ban add <#chan|*> nick!user@host"),
        ),
        ModesStatus::BadReason => (
            "ban.bad_reason",
            "a ban reason is at most 120 bytes with no control characters".into(),
            None,
        ),
        ModesStatus::BadExpiry => (
            "ban.bad_time",
            "a ban lasts 1 minute to 10 years, or perm".into(),
            Some("ban add <#chan|*> <mask> [<min>|perm]"),
        ),
        ModesStatus::NotFound => (
            "ban.not_found",
            "no such ban".into(),
            Some("ban list [#chan|*]"),
        ),
        ModesStatus::Full => (
            "ban.full",
            "the record or ban table is full (100 bans per channel, 100 global)".into(),
            Some("ban del <#chan|*> <mask>"),
        ),
        ModesStatus::Protected | ModesStatus::Ok => {
            ("modes.failed", "the change was refused".into(), None)
        }
    };
    admin_err(state, ci, code, &msg, hint)
}

/// Whether a stored mode string ("+stnkl 20", "-i+t") sets `letter` on.
fn mf_modes_plus(modes: &str, letter: u8) -> bool {
    let mut sign = 0u8;
    for c in modes.bytes() {
        if c == b' ' {
            break;
        }
        if c == b'+' || c == b'-' {
            sign = c;
        } else if c == letter && sign == b'+' {
            return true;
        }
    }
    false
}

/// The channel's mode card: stored string (""= network default), the string
/// in force and where it comes from, the modes a bot last reported live,
/// whether a key is set, and whether +l fights +dynamiclimit.  `cname` must
/// be a live channel.
pub(crate) fn mf_mode_card_extra(state: &HubState, r: &mut Reply, cname: &str) {
    let cs = modes::chanset_get(state, cname);
    let ns = modes::netset_get(state);
    let (mut eff, mut src) = ("+nt".to_string(), "built-in");
    match (&cs, &ns) {
        (Some(c), _) if !c.modes.is_empty() => {
            eff = c.modes.clone();
            src = "chan";
        }
        (_, Some(n)) if !n.modes.is_empty() => {
            eff = n.modes.clone();
            src = "net";
        }
        _ => {}
    }
    r.kv("modes", cs.as_ref().map_or("", |c| c.modes.as_str()));
    r.kv("effective", &eff);
    r.kv("source", src);
    let key = zeroize::Zeroizing::new(chan_effective_key(state, cname).unwrap_or_default());
    r.kvb("key_set", !key.is_empty());
    r.kv(
        "live",
        &chan_modes_letters(mesh::global_channel_modes(state, cname)),
    );
    let (_, dyn_v) = modes::setting_effective(state, Some(cname), "dynamiclimit");
    r.kvb("dynlimit", mf_modes_plus(&eff, b'l') && dyn_v == "1");
}

fn mf_mode_card(state: &HubState, r: &mut Reply, cname: &str) {
    r.kv("chan", cname);
    mf_mode_card_extra(state, r, cname);
}

/// Parsed channel modes: the stored form, the +k key op and the key.
struct MfModes {
    stored: String,
    key_op: i32,
    key: zeroize::Zeroizing<String>,
}

/// Channel mode strings the console sends: "<+modes>|<arg>|<arg>".  Fills the
/// stored form (letters, then the limit) and the key to set / clear.
fn mf_parse_modes(modes: &str, args: &[String]) -> Result<MfModes, &'static str> {
    let mut sign = 0u8;
    let mut limit = String::new();
    let mut seen = [false; 256];
    let mut ai = 0usize;
    let (mut plus_s, mut plus_p) = (false, false);
    let mut key_op = 0;
    let mut key = zeroize::Zeroizing::new(String::new());
    if modes.is_empty() {
        return Err("say the modes, e.g. +nt");
    }
    for c in modes.bytes() {
        if c == b'+' || c == b'-' {
            sign = c;
            continue;
        }
        if !b"imnpstkl".contains(&c) {
            return Err("modes are i m n p s t k l");
        }
        if sign == 0 {
            return Err("start the modes with + or -");
        }
        if seen[usize::from(c)] {
            return Err("a mode letter may appear only once");
        }
        seen[usize::from(c)] = true;
        if sign == b'+' && c == b's' {
            plus_s = true;
        }
        if sign == b'+' && c == b'p' {
            plus_p = true;
        }
        if c == b'k' {
            if sign == b'+' {
                if ai >= args.len() {
                    return Err("+k needs a key");
                }
                let k = &args[ai];
                ai += 1;
                if k.is_empty() || k.len() > 30 {
                    return Err("a key is 1-30 bytes");
                }
                if k.starts_with(':') {
                    return Err("a key does not start with a colon");
                }
                if k.bytes().any(|b| b <= 0x20 || b == b',' || b == 0x7f) {
                    return Err("a key has no spaces, commas or control characters");
                }
                *key = k.clone();
                key_op = 1;
            } else {
                key_op = -1;
            }
        } else if c == b'l' && sign == b'+' {
            if ai >= args.len() {
                return Err("+l needs a limit");
            }
            let l = &args[ai];
            ai += 1;
            if l.is_empty() || l.len() > 5 || !l.bytes().all(|b| b.is_ascii_digit()) {
                return Err("the limit is 1-99999");
            }
            let v: i64 = l.parse().map_err(|_| "the limit is 1-99999")?;
            if !(1..=99999).contains(&v) {
                return Err("the limit is 1-99999");
            }
            limit = v.to_string();
        }
    }
    if ai != args.len() {
        return Err("more arguments than +k and +l take");
    }
    if plus_s && plus_p {
        return Err("+s and +p cannot both be set");
    }
    let stored = format!("{modes}{}{limit}", if limit.is_empty() { "" } else { " " });
    if stored.len() > C_MODES_MAX {
        return Err("the mode string is too long");
    }
    if modes::modes_check(&stored) != ModesStatus::Ok {
        return Err("that is not a valid mode string");
    }
    Ok(MfModes {
        stored,
        key_op,
        key,
    })
}

/// channel mode: #chan | #chan|<modes>|<arg>... | #chan|-
fn admin_chan_mode(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let chan = if payload.is_empty() {
        None
    } else {
        wire_field(payload, 0, MAX_CHAN)
    };
    let Some(chan) = chan else {
        return admin_err(
            state,
            ci,
            "channel.usage",
            "say which channel",
            Some("channel mode <#chan> [<+modes> [args]]"),
        );
    };
    if !chan_name_valid(&chan) {
        return mf_status_err(state, ci, ModesStatus::BadChan, Some(&chan));
    }
    let Some(cname) = storage::chan_live(state, &chan) else {
        return mf_status_err(state, ci, ModesStatus::NotManaged, Some(&chan));
    };
    let nf = mf_field_count(payload);
    if nf == 1 {
        let mut r = Reply::new();
        r.ok("channel.mode");
        r.kvb("view", true);
        mf_mode_card(state, &mut r, &cname);
        return send_reply(state, ci, &mut r);
    }
    if nf > 5 {
        return admin_err(
            state,
            ci,
            "channel.bad_mode",
            "too many arguments",
            Some("channel mode <#chan> <+modes> [key] [limit]"),
        );
    }
    let Some(modes_f) = wire_field(payload, 1, C_MODES_MAX + 2) else {
        return admin_err(
            state,
            ci,
            "channel.bad_mode",
            "the mode string is too long",
            None,
        );
    };
    let nargs = nf - 2;
    let mut args: Vec<String> = Vec::new();
    for i in 0..nargs {
        match wire_field(payload, 2 + i, 64) {
            Some(a) => args.push(a),
            None => {
                args.iter_mut().for_each(zeroize::Zeroize::zeroize);
                return admin_err(
                    state,
                    ci,
                    "channel.bad_mode",
                    "an argument is too long",
                    None,
                );
            }
        }
    }
    let parsed = if modes_f == "-" && nargs == 0 {
        Ok(MfModes {
            stored: String::new(),
            key_op: 0,
            key: zeroize::Zeroizing::new(String::new()),
        })
    } else {
        mf_parse_modes(&modes_f, &args)
    };
    args.iter_mut().for_each(zeroize::Zeroize::zeroize);
    let m = match parsed {
        Ok(m) => m,
        Err(why) => {
            return admin_err(
                state,
                ci,
                "channel.bad_mode",
                why,
                Some("channel mode <#chan> <+modes> [key] [limit]  (- = network default)"),
            );
        }
    };
    let settings = modes::chanset_get(state, &cname)
        .map(|c| c.settings)
        .unwrap_or_default();
    let st = modes::chanset_put(state, &cname, &m.stored, &settings);
    let mut key_full = false;
    if st == ModesStatus::Ok && m.key_op != 0 {
        let cur = zeroize::Zeroizing::new(chan_effective_key(state, &cname).unwrap_or_default());
        let want: &str = if m.key_op > 0 { &m.key } else { "" };
        if *cur != want && !chan_store(state, &cname, want) {
            key_full = true;
        }
    }
    if st != ModesStatus::Ok {
        return mf_status_err(state, ci, st, Some(&cname));
    }
    if key_full {
        return admin_err(
            state,
            ci,
            "channel.full",
            "the channel table is full, so the key was not stored",
            Some("channel del / purge"),
        );
    }
    // Apply once: the answer (channel.mode with who did it, or channel.nobody)
    // comes when the election ends.
    let admin = Some((state.clients[ci].fd, state.clients[ci].conn_serial));
    if !crate::elect::chan_mode_apply(state, &cname, admin) {
        return admin_err(
            state,
            ci,
            "channel.busy",
            "the modes are stored, but too many channel requests are in flight to apply them now",
            Some("channel mode <#chan> again in a few seconds"),
        );
    }
    true
}

/// Effective value of `name` as seen from `work` (a settings string being
/// edited) with the network level below it; src 'c' / 'n' / 'b'.
fn mf_eff(state: &HubState, work: &str, net_target: bool, name: &str) -> (char, String) {
    if let Some(v) = modes::settings_get(work, name) {
        return (if net_target { 'n' } else { 'c' }, v);
    }
    if net_target {
        return modes::setting_builtin(name);
    }
    modes::setting_effective(state, None, name)
}

fn mf_src_word(s: char) -> &'static str {
    match s {
        'c' => "chan",
        'n' => "net",
        _ => "built-in",
    }
}

/// Canonical text of a validated value: numbers without leading zeros, floods
/// as N:S or off.
fn mf_canon(kind: &str, value: &mut String) {
    let num = |s: &str| s.parse::<i64>().ok();
    if kind == "num" {
        if let Some(a) = num(value) {
            *value = a.to_string();
        }
    } else if (kind == "flood" && value != "off" || kind == "sendq")
        && let Some((a, b)) = value.split_once(':')
        && let (Some(a), Some(b)) = (num(a), num(b))
    {
        *value = format!("{a}:{b}");
    }
}

fn mf_value_hint(name: &str, kind: &str) -> String {
    match modes::setting_range(name) {
        Some((lo, hi)) if kind == "num" => {
            format!("{name} is a whole number from {lo} to {hi}")
        }
        _ if kind == "sendq" => format!("{name} takes B:I (B 1-100 lines, I 0-10000 ms)"),
        _ if kind == "flood" => {
            format!("{name} takes N:S (N 1-1000 events in S 1-3600 seconds), off or default")
        }
        _ => format!("{name} is an on/off option: use +{name} or -{name}"),
    }
}

/// One setting change: the pieces of a `chg` record.
struct MfChg {
    name: String,
    kind: String,
    old: String,
    val: String,
    old_src: char,
    src: char,
    reset: bool,
}

/// One edit of a settings string.  tok: "+name", "-name" or "name=value"
/// (value may be "default").  net: the target is D| (channel set default).
/// The change goes to `work`.  Err is (code, message).
fn mf_edit(
    state: &HubState,
    work: &mut String,
    cap: usize,
    net: bool,
    tok: &str,
) -> Result<MfChg, (&'static str, String)> {
    let eq = tok.find('=');
    let signed_form = tok.starts_with('+') || tok.starts_with('-');
    let (name, mut value): (String, String);
    if signed_form {
        name = crate::cstr::trunc(&tok[1..], 48).to_string();
        value = if tok.starts_with('+') { "1" } else { "0" }.to_string();
        if tok.len() > 48 || eq.is_some() {
            return Err((
                "channel.unknown_setting",
                "that is not a setting name".into(),
            ));
        }
    } else {
        let nl = eq.unwrap_or(0);
        if eq.is_none() || nl == 0 || nl >= 48 || tok.len() - nl > 48 {
            return Err(("channel.usage", "say a value after the setting name".into()));
        }
        name = tok[..nl].to_string();
        value = tok[nl + 1..].to_string();
    }
    let unknown = || {
        (
            "channel.unknown_setting",
            format!("unknown setting \"{}\"", crate::cstr::trunc(&name, 41)),
        )
    };
    if !name.bytes().all(|c| c.is_ascii_lowercase() || c == b' ') {
        return Err(unknown());
    }
    if name == "key" {
        return Err((
            "channel.moved",
            "the channel key is a mode now: use channel mode <#chan> +k <key>".into(),
        ));
    }
    let Some(kind) = modes::setting_kind(&name) else {
        return Err(unknown());
    };
    if modes::setting_net_only(&name) {
        return Err(unknown());
    }
    let reset = value == "default";
    if !reset {
        let flag = kind == "flag";
        if flag != signed_form || modes::setting_check(&name, &value, net) != ModesStatus::Ok {
            return Err(("channel.bad_value", mf_value_hint(&name, kind)));
        }
        mf_canon(kind, &mut value);
    }
    let (old_src, old) = mf_eff(state, work, net, &name);
    if modes::settings_set(work, cap, &name, if reset { None } else { Some(&value) })
        != ModesStatus::Ok
    {
        return Err((
            "channel.too_long",
            "the settings would not fit the record (512 bytes)".into(),
        ));
    }
    let (src, val) = mf_eff(state, work, net, &name);
    Ok(MfChg {
        name,
        kind: kind.to_string(),
        old: crate::cstr::trunc(&old, 24).to_string(),
        val: crate::cstr::trunc(&val, 24).to_string(),
        old_src,
        src,
        reset,
    })
}

fn mf_chg_rec(r: &mut Reply, c: &MfChg, shown: &str) {
    r.rec("chg");
    r.kv("setting", shown);
    r.kv("kind", &c.kind);
    r.kv("old", &c.old);
    r.kv("old_src", mf_src_word(c.old_src));
    r.kv("value", &c.val);
    r.kv("src", mf_src_word(c.src));
    r.kvb("reset", c.reset);
}

/// One `setting` row per table entry of the wanted class, with the value in
/// force and where it comes from.
fn mf_setting_rows(state: &HubState, r: &mut Reply, cname: Option<&str>, net_rows: bool) {
    for i in 0..modes::setting_count() {
        let Some(n) = modes::setting_name(i) else {
            break;
        };
        if modes::setting_net_only(n) != net_rows {
            continue;
        }
        let (s, v) = modes::setting_effective(state, cname, n);
        let v = crate::cstr::trunc(&v, 24);
        let shown = match n.strip_prefix("bflood ") {
            Some(t) => format!("flood {t}"),
            None => n.to_string(),
        };
        r.rec("setting");
        r.kv("name", &shown);
        r.kv("kind", modes::setting_kind(n).unwrap_or(""));
        r.kv("value", v);
        r.kv("src", mf_src_word(s));
    }
}

/// channel set <#chan|default> [tokens...]
fn admin_chan_set(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let target = if payload.is_empty() {
        None
    } else {
        wire_field(payload, 0, MAX_CHAN)
    };
    let Some(target) = target else {
        return admin_err(
            state,
            ci,
            "channel.usage",
            "say which channel, or default",
            Some("channel set <#chan|default> [+opt|-opt|<name> <value>]"),
        );
    };
    let net = target == "default";
    let mut cname = String::new();
    let cur = if net {
        modes::netset_get(state).unwrap_or_default()
    } else {
        if !chan_name_valid(&target) {
            return mf_status_err(state, ci, ModesStatus::BadChan, Some(&target));
        }
        let Some(cn) = storage::chan_live(state, &target) else {
            return mf_status_err(state, ci, ModesStatus::NotManaged, Some(&target));
        };
        cname = cn;
        modes::chanset_get(state, &cname).unwrap_or_default()
    };
    let nf = mf_field_count(payload);
    let mut r = Reply::new();
    if nf == 1 {
        // the view
        r.ok("channel.settings");
        r.kv("name", if net { "default" } else { &cname });
        let (mut eff, mut src) = ("+nt".to_string(), "built-in");
        if !cur.modes.is_empty() {
            eff = cur.modes.clone();
            src = if net { "net" } else { "chan" };
        } else if !net
            && let Some(ns) = modes::netset_get(state)
            && !ns.modes.is_empty()
        {
            eff = ns.modes;
            src = "net";
        }
        r.kv("modes", &cur.modes);
        r.kv("effective", &eff);
        r.kv("source", src);
        r.kvi("ts", cur.ts);
        mf_setting_rows(state, &mut r, if net { None } else { Some(&cname) }, false);
        return send_reply(state, ci, &mut r);
    }
    if nf - 1 > MF_MAX_TOKENS {
        return admin_err(
            state,
            ci,
            "channel.usage",
            "too many settings in one line",
            None,
        );
    }
    let mut work = cur.settings.clone();
    let mut chg: Vec<MfChg> = Vec::new();
    for i in 1..nf {
        let tok = match wire_field(payload, i, 96) {
            Some(t) if !t.is_empty() => t,
            _ => {
                return admin_err(
                    state,
                    ci,
                    "channel.bad_value",
                    "a setting is too long or empty",
                    None,
                );
            }
        };
        match mf_edit(state, &mut work, C_SETTINGS_MAX + 1, net, &tok) {
            Ok(c) => chg.push(c),
            Err((code, why)) => {
                let hint = if code == "channel.moved" {
                    "channel mode <#chan> +k <key>"
                } else {
                    "channel set <#chan|default> shows the settings"
                };
                return admin_err(state, ci, code, &why, Some(hint));
            }
        }
    }
    let written = work != cur.settings;
    if written {
        let st = if net {
            modes::netset_put(state, &cur.modes, &work)
        } else {
            modes::chanset_put(state, &cname, &cur.modes, &work)
        };
        if st != ModesStatus::Ok {
            return mf_status_err(state, ci, st, Some(&cname));
        }
    }
    r.ok("channel.set");
    r.kv("name", if net { "default" } else { &cname });
    r.kvi("changes", chg.len() as i64);
    r.kvb("written", written);
    r.kvi("bots", local_bot_count(state));
    r.kvi("peers", linked_peer_count(state));
    for c in &chg {
        mf_chg_rec(&mut r, c, &c.name);
    }
    send_reply(state, ci, &mut r)
}

/// bot set (CMD_ADMIN_NET_SET): "" | flood|<cmd|msg|ctcp>|<N:S|off|default> | ignoretime|<min|default> | sendq|<B:I|default>
/// bot set cron / hub set cron: "<botcron|hubcron>|<global|node>|<on|off>".
fn admin_cron_set(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let (prod, target, val) = (
        wire_field(payload, 0, 8),
        wire_field(payload, 1, 80),
        wire_field(payload, 2, 8),
    );
    let is_hub = prod.as_deref() == Some("hubcron");
    let word = if is_hub {
        "hub set cron <global|#|uuid|name> <on|off>"
    } else {
        "bot set cron <global|nick|uuid> <on|off>"
    };
    let (Some(_), Some(target), Some(val)) = (prod, target, val) else {
        return admin_err(
            state,
            ci,
            "cron.usage",
            "cron takes a node, or global, and on or off",
            Some(word),
        );
    };
    if val != "on" && val != "off" {
        return admin_err(
            state,
            ci,
            "cron.usage",
            "cron takes a node, or global, and on or off",
            Some(word),
        );
    }
    let kind = if is_hub { 'h' } else { 'b' };
    let on = val == "on";
    let mut r = Reply::new();
    if target.eq_ignore_ascii_case("global") {
        let name = if is_hub { "hubcron" } else { "botcron" };
        crate::revoke::gsetting_set(state, name, i32::from(on));
        crate::revoke::cron_prune(state, kind);
        if let Some(line) = crate::revoke::gsetting_format(state, name) {
            crate::mesh::broadcast_sync_to_peers(state, &line, -1);
        }
        r.ok("cron.set");
        r.kv("scope", if is_hub { "every hub" } else { "every bot" });
        r.kv("value", &val);
        r.kvi("peers", linked_peer_count(state));
        return send_reply(state, ci, &mut r);
    }
    let mut uuid = String::new();
    let mut name = String::new();
    // A hub's list number, as hub set <#> key takes.
    if is_hub && !target.is_empty() && target.bytes().all(|b| b.is_ascii_digit()) {
        let n: usize = target.parse().unwrap_or(0);
        if n >= 1 && n <= state.peers.len() && !state.peers[n - 1].uuid.is_empty() {
            uuid = state.peers[n - 1].uuid.clone();
            name = state.peers[n - 1].friendly_name.clone();
        }
    }
    if uuid.is_empty() {
        let cands = crate::upgrade::candidates(state);
        match crate::upgrade::resolve(&cands, &target) {
            Ok(c) if (c.kind == crate::state::UpgradeNodeKind::Bot) != is_hub => {
                uuid = c.uuid.clone();
                name = c.name.clone();
            }
            _ => {
                return admin_err(
                    state,
                    ci,
                    "cron.unknown_node",
                    if is_hub { "no such hub" } else { "no such bot" },
                    Some(word),
                );
            }
        }
    }
    // RV-4: a deleted bot keeps no setting, so there is nothing to set
    if !is_hub && crate::revoke::find(state, &uuid).is_some() {
        return admin_err(
            state,
            ci,
            "cron.unknown_node",
            "that bot was deleted",
            Some(word),
        );
    }
    let Some(line) = crate::revoke::cron_set_one(state, kind, &uuid, on) else {
        return admin_err(
            state,
            ci,
            "cron.full",
            "too many single-node cron settings",
            Some(if is_hub {
                "hub set cron global <on|off>"
            } else {
                "bot set cron global <on|off>"
            }),
        );
    };
    crate::mesh::broadcast_sync_to_peers(state, &line, -1);
    r.ok("cron.set");
    r.kv("scope", if name.is_empty() { &uuid } else { &name });
    r.kv("uuid", &uuid);
    r.kv("value", &val);
    r.kvi("peers", linked_peer_count(state));
    send_reply(state, ci, &mut r)
}

fn admin_net_set(state: &mut HubState, ci: usize, payload: &str) -> bool {
    if payload.starts_with("botcron|") || payload.starts_with("hubcron|") {
        return admin_cron_set(state, ci, payload);
    }
    let cur = modes::netset_get(state).unwrap_or_default();
    let mut r = Reply::new();
    if payload.is_empty() {
        r.ok("network.settings");
        r.kvi("ts", cur.ts);
        mf_setting_rows(state, &mut r, None, true);
        return send_reply(state, ci, &mut r);
    }
    let nf = mf_field_count(payload);
    let Some(sub) = wire_field(payload, 0, 16) else {
        return admin_err(state, ci, "network.usage", "unknown bot setting", None);
    };
    let (name, shown, mut value);
    if sub == "flood" && nf == 3 {
        let (t, v) = (wire_field(payload, 1, 8), wire_field(payload, 2, 48));
        let (Some(t), Some(v)) = (t, v) else {
            return admin_err(
                state,
                ci,
                "network.unknown_setting",
                "flood types are cmd, msg and ctcp",
                Some("bot set flood <cmd|msg|ctcp> <N:S|off|default>"),
            );
        };
        if t != "cmd" && t != "msg" && t != "ctcp" {
            return admin_err(
                state,
                ci,
                "network.unknown_setting",
                "flood types are cmd, msg and ctcp",
                Some("bot set flood <cmd|msg|ctcp> <N:S|off|default>"),
            );
        }
        name = format!("bflood {t}");
        shown = format!("flood {t}");
        value = v;
    } else if sub == "ignoretime" && nf == 2 {
        let Some(v) = wire_field(payload, 1, 48) else {
            return admin_err(
                state,
                ci,
                "network.bad_value",
                "that value is too long",
                None,
            );
        };
        name = "ignoretime".to_string();
        shown = "ignoretime".to_string();
        value = v;
    } else if sub == "sendq" && nf == 2 {
        let Some(v) = wire_field(payload, 1, 48) else {
            return admin_err(
                state,
                ci,
                "network.bad_value",
                "that value is too long",
                None,
            );
        };
        name = "sendq".to_string();
        shown = "sendq".to_string();
        value = v;
    } else {
        return admin_err(
            state,
            ci,
            "network.unknown_setting",
            "bot settings are flood <cmd|msg|ctcp>, ignoretime and sendq",
            Some("bot set shows them"),
        );
    }
    let kind = modes::setting_kind(&name).unwrap_or("");
    let reset = value == "default";
    if !reset {
        if modes::setting_check(&name, &value, true) != ModesStatus::Ok {
            return admin_err(
                state,
                ci,
                "network.bad_value",
                &mf_value_hint(&shown, kind),
                Some(if sub == "flood" {
                    "bot set flood cmd 10:30"
                } else if sub == "sendq" {
                    "bot set sendq 10:100"
                } else {
                    "bot set ignoretime 10"
                }),
            );
        }
        mf_canon(kind, &mut value);
    }
    let mut work = cur.settings.clone();
    let (old_src, old) = mf_eff(state, &work, true, &name);
    if modes::settings_set(
        &mut work,
        D_SETTINGS_MAX + 1,
        &name,
        if reset { None } else { Some(&value) },
    ) != ModesStatus::Ok
    {
        return mf_status_err(state, ci, ModesStatus::TooLong, None);
    }
    let (src, val) = mf_eff(state, &work, true, &name);
    let written = work != cur.settings;
    if written {
        let st = modes::netset_put(state, &cur.modes, &work);
        if st != ModesStatus::Ok {
            return mf_status_err(state, ci, st, None);
        }
    }
    r.ok("network.set");
    r.kv("setting", &shown);
    r.kv("kind", kind);
    r.kv("old", crate::cstr::trunc(&old, 24));
    r.kv("old_src", mf_src_word(old_src));
    r.kv("value", crate::cstr::trunc(&val, 24));
    r.kv("src", mf_src_word(src));
    r.kvb("reset", reset);
    r.kvb("written", written);
    r.kvi("bots", local_bot_count(state));
    r.kvi("peers", linked_peer_count(state));
    send_reply(state, ci, &mut r)
}

/// hub set ssh | hub set conn (CMD_ADMIN_SET_SSH, docs/modes.md §9.3, D35):
///   "" | conn                       view of the ssh / conn group (ok|hub.show)
///   <name>|<value|default>          ssh setting
///   conn|<name>|<value|default>     shared connection limit
/// Local to this hub (.irchub.cnf, never synced).  A change reaches the console
/// thread as a fresh snapshot and applies to the next connection.
fn admin_set_ssh(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let nf = if payload.is_empty() {
        0
    } else {
        mf_field_count(payload)
    };
    let f0 = if nf > 0 {
        wire_field(payload, 0, 40)
    } else {
        None
    };
    let f1 = if nf > 1 {
        wire_field(payload, 1, 40)
    } else {
        None
    };
    let f2 = if nf > 2 {
        wire_field(payload, 2, 64)
    } else {
        None
    };
    if nf > 3 || (nf > 0 && f0.is_none()) || (nf > 1 && f1.is_none()) || (nf > 2 && f2.is_none()) {
        return admin_err(
            state,
            ci,
            "hub.bad_value",
            "that setting line is malformed",
            Some("hub set ssh <name> <value|default>"),
        );
    }
    let (f0, f1, f2) = (
        f0.unwrap_or_default(),
        f1.unwrap_or_default(),
        f2.unwrap_or_default(),
    );
    let conn = nf >= 1 && f0 == "conn";
    let group = if conn { Group::Conn } else { Group::Ssh };
    let gname = group.name();
    let mut r = Reply::new();

    if nf == 0 || (conn && nf == 1) {
        r.ok("hub.show");
        r.kv("group", gname);
        for i in 0..connlimits::count(group) {
            let Some(nm) = connlimits::name(group, i) else {
                continue;
            };
            let v = state.conn_cfg.get(group, nm).unwrap_or_default();
            let d = connlimits::default_text(group, nm).unwrap_or_default();
            r.kv(nm, &v);
            r.kv(&format!("{nm}_def"), &d);
        }
        return send_reply(state, ci, &mut r);
    }

    let (name, value) = if conn { (&f1, &f2) } else { (&f0, &f1) };
    if (conn && nf != 3) || (!conn && nf != 2) {
        return admin_err(
            state,
            ci,
            "hub.bad_value",
            "say a setting and its value",
            Some(if conn {
                "hub set conn <perip|churn|authfail|startups> <value|default>"
            } else {
                "hub set ssh <name> <value|default>"
            }),
        );
    }
    let Some(old) = state.conn_cfg.get(group, name) else {
        let why = format!("unknown {gname} setting \"{}\"", trunc_string(name, 31));
        return admin_err(
            state,
            ci,
            "hub.unknown_setting",
            &why,
            Some(if conn {
                "perip, churn, authfail, startups"
            } else {
                "preauth, preauthip, sessions, grace, authtries, idle, authfail, connect, block, cmdrate"
            }),
        );
    };
    let reset = value == "default";
    let mut next = state.conn_cfg;
    match next.set(group, name, if reset { None } else { Some(value) }) {
        SetResult::Ok => {}
        SetResult::Bad(why) => {
            return admin_err(
                state,
                ci,
                "hub.bad_value",
                &why,
                Some("hub set ssh shows the settings"),
            );
        }
        // find above already matched the name
        SetResult::Unknown => return admin_err(state, ci, "hub.unknown_setting", "?", None),
    }
    // A new connect / churn limit the issuing admin's own address is already
    // over would lock the console out: refuse it.
    {
        let t = crate::cstr::now();
        let ip = state.clients[ci].ip.clone();
        let lo = crate::ratelimit::trusted_loopback(state, &ip);
        let (mut seen, mut win) = (0, 0);
        if !lo && !conn && name == "connect" {
            win = next.connect_s;
            if let Some(e) = connlimits::ssh_table_peek(&state.ssh_ips, &ip)
                && t - e.win_start < i64::from(win)
                && e.conn_n > next.connect_n
            {
                seen = e.conn_n;
            }
        } else if !lo && conn && name == "churn" {
            win = next.churn_s;
            let k = crate::addr::limit_key(&ip);
            for e in &state.ip_limits {
                if e.ip == *k
                    && t - e.churn_window_start < i64::from(win)
                    && e.churn_count > next.churn_n
                {
                    seen = e.churn_count;
                }
            }
        }
        if seen > 0 {
            let why = format!(
                "your own address made {seen} connections in the last {win} s, over that limit"
            );
            return admin_err(
                state,
                ci,
                "hub.bad_value",
                &why,
                Some("raise it, or wait for the window to pass"),
            );
        }
    }
    let now_v = next.get(group, name).unwrap_or_default();
    let written = old != now_v;
    if written {
        state.conn_cfg = next;
        state.config_dirty = true;
        console::limits_changed(state);
        crate::hlog_info!(
            "[CONFIG] {gname} {name} {old} -> {now_v} by {}\n",
            state.who_client(ci)
        );
    }
    r.ok("hub.set");
    r.kv("setting", &format!("{gname} {name}"));
    r.kv("old", &old);
    r.kv("value", &now_v);
    r.kv("group", gname);
    r.kvb("reset", reset);
    r.kvb("written", written);
    r.kvb("restart", false);
    send_reply(state, ci, &mut r)
}

// ---- server pool console (CMD_ADMIN_POOL, 2.5.4) ---------------------------

/// The ','-separated items of a k=v list as the C loop walks them: an empty
/// item counts, but the walk stops once nothing is left (so a trailing ','
/// adds none).
fn pool_kv_items(list: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(list);
    std::iter::from_fn(move || {
        let p = rest.filter(|p| !p.is_empty())?;
        match p.find(',') {
            Some(e) => {
                rest = Some(&p[e + 1..]);
                Some(&p[..e])
            }
            None => {
                rest = None;
                Some(p)
            }
        }
    })
}

/// "k=v,k=v": the value of `key`, cut to cap-1 bytes; None if absent.
fn pool_kv(list: &str, key: &str, cap: usize) -> Option<String> {
    pool_kv_items(list).find_map(|p| {
        p.strip_prefix(key)
            .and_then(|r| r.strip_prefix('='))
            .map(|v| trunc_string(v, cap))
    })
}

/// Every k of "k=v,..." is one of `allowed` (space separated).
fn pool_kv_known(list: &str, allowed: &str) -> bool {
    pool_kv_items(list).all(|p| match p.find('=') {
        Some(eq) if eq > 0 && eq < 16 => allowed.split(' ').any(|a| a == &p[..eq]),
        _ => false,
    })
}

fn pool_num(v: &str, lo: i32, hi: i32) -> Option<i32> {
    let n = parse_uint(v, hi as u64)? as i32;
    (n >= lo).then_some(n)
}

fn pool_rec_kv(r: &mut Reply, s: &crate::pool_rec::PoolSrv) {
    r.kv("uuid", &s.uuid);
    r.kv("host", &s.host);
    r.kvi("port", i64::from(s.port));
    r.kvi("weight", i64::from(s.weight));
    r.kvi("max", i64::from(s.max));
    r.kv("state", crate::pool_rec::state_name(s.state));
    if !s.seen.is_empty() {
        r.kv("seen", &s.seen);
    }
}

/// A server's TLS setting and what the bots last saw of its certificate
/// (2.5.7).  tls is verify | noverify | off | checking (no J| record on the
/// TLS port: TLS, any certificate, the result reported).  C `pool_tls_kv`.
fn pool_tls_kv(r: &mut Reply, state: &HubState, s: &crate::pool_rec::PoolSrv) {
    let v = crate::pool::tls_view(state, s);
    r.kv(
        "tls",
        if v.checking {
            "checking"
        } else {
            crate::pool_rec::tls_mode_name(v.mode)
        },
    );
    r.kv(
        "tls_by",
        if v.have {
            if v.by_auto { "auto" } else { "admin" }
        } else {
            ""
        },
    );
    r.kv("tls_last", v.last);
    if !v.reason.is_empty() {
        r.kv("tls_reason", &v.reason);
    }
    if !v.names.is_empty() {
        r.kv("tls_names", &v.names);
    }
    if v.last_at != 0 {
        r.kvi("tls_at", v.last_at);
    }
    if v.first_ok != 0 {
        r.kvi("tls_ok_since", v.first_ok);
    }
    r.kvb("tls_bad_seen", v.bad_seen);
    r.kvb("needs_tls", v.needs);
}

fn pool_effects(state: &mut HubState, ci: usize, r: &mut Reply) -> bool {
    r.kvi("bots", local_bot_count(state));
    r.kvi("peers", linked_peer_count(state));
    send_reply(state, ci, r)
}

/// server list/add/set/del/clear, network show/set (C `admin_pool`).
/// console `network show` / `network join` (CMD_ADMIN_NETWORK, 2.5.5 plan
/// §6): hub_logic.c admin_network.
fn admin_network(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let mut r = Reply::new();
    if payload.is_empty() || payload == "show" {
        r.ok("network.show");
        r.kv("id", &state.net_id.clone());
        let st = if !state.net_id.is_empty() {
            if state.net_sealed {
                "sealed"
            } else {
                "provisional"
            }
        } else if !state.net_join.is_empty() {
            "joining"
        } else {
            "none"
        };
        r.kv("state", st);
        r.kvi("id_ts", state.net_id_ts);
        if !state.net_join.is_empty() {
            r.kv("join", &state.net_join.clone());
            r.kvi("join_ts", state.net_join_ts);
        }
        r.kvi("peers", state.peers.len() as i64);
        r.kvi("bots", state.bots.len() as i64);
        r.kvi("revoked", state.revoked.len() as i64);
        r.kvi("users", state.user_records.len() as i64);
        let held: Vec<usize> = (0..state.clients.len())
            .filter(|&i| {
                let c = &state.clients[i];
                c.typ == ClientType::Bot && c.authenticated && (c.foreign_hold || c.net_mismatch)
            })
            .collect();
        r.kvi("held", held.len() as i64);
        let live = state.known_hubs.iter().filter(|k| !k.gone).count();
        r.kvi("known", live as i64); // before the records
        let t = now();
        for k in state.known_hubs.iter().filter(|k| !k.gone) {
            // a removed key (hub del or a key change) is left out
            r.rec("hub");
            r.kv("fp", &k.fp);
            r.kv("uuid", &k.uuid);
            if !k.uuid.is_empty()
                && let (_, Some(nm)) = state.who_name('h', &k.uuid)
            {
                r.kv("name", nm);
            }
            r.kvb("self", k.uuid == state.hub_uuid);
            r.kvi("ts", k.ts);
            r.kvi("expires", k.ts + KNOWN_HUB_TTL - t);
        }
        for i in held {
            let who = state.who_client(i);
            let why = if state.clients[i].net_mismatch {
                "other network"
            } else {
                "unknown hub"
            };
            r.rec("held");
            r.kv("who", &who);
            r.kv("why", why);
        }
        return send_reply(state, ci, &mut r);
    }
    let Some(rest) = payload.strip_prefix("join|") else {
        return admin_err(
            state,
            ci,
            "network.usage",
            "network show or network join",
            Some("help network"),
        );
    };
    let bad_id = |state: &mut HubState| {
        admin_err(
            state,
            ci,
            "network.bad_id",
            "a network id is 32 hex digits",
            Some("network show on a hub of that network"),
        )
    };
    let Some((hex, peer)) = rest.split_once('|') else {
        return bad_id(state);
    };
    let hex = hex.to_ascii_lowercase();
    if hex.len() != NETID_HEX_LEN || !crate::netid::valid(&hex) {
        return bad_id(state);
    }
    if hex == state.net_id {
        return admin_err(
            state,
            ci,
            "network.same",
            "this hub is already in that network",
            None,
        );
    }
    let (np, nb, nr) = (state.peers.len(), state.bots.len(), state.revoked.len());
    if np > 0 || nb > 0 || nr > 0 {
        let m = format!(
            "this hub has {np} hub{} and {nb} bot{} ({nr} revoked): only an empty hub \
             joins; re-create it (-setup) to join another network",
            if np == 1 { "" } else { "s" },
            if nb == 1 { "" } else { "s" }
        );
        return admin_err(state, ci, "network.not_empty", &m, Some("network show"));
    }
    let Some((ip, port, uuid, name, key)) = peer_payload_parse(peer) else {
        return admin_err(
            state,
            ci,
            "peer.usage",
            "network join needs a hub's address and port",
            Some("network join <netid> <ip|host> <port> <uuid> <name|-> <key>"),
        );
    };
    if let Err(e) = peer_add_check(state, &ip, port, &uuid, &name, &key) {
        return admin_err(state, ci, e.code, &e.msg, e.hint);
    }
    // 2.5.6: a host name is looked up first (the join runs again then)
    if let Some(done) = addr_lookup_gate(state, ci, CMD_ADMIN_NETWORK, payload, &ip, None) {
        return done;
    }
    if let Err(e) = peer_add(state, &ip, port, &uuid, &name, &key) {
        return admin_err(state, ci, e.code, &e.msg, e.hint);
    }
    network_join_forget(state, &hex);
    if !crate::config::write(state) {
        state.config_dirty = true; // retried by the main loop
    }
    r.ok("network.join");
    r.kv("id", &hex);
    r.kv("via", if name.is_empty() { &ip } else { &name });
    r.kvi("port", i64::from(port));
    send_reply(state, ci, &mut r)
}

/// The synced store goes on a network join: what the network holds replaces
/// it on the first full sync, and nothing made here leaks into it.
fn network_join_forget(state: &mut HubState, hex: &str) {
    state.global_entries.clear();
    crate::storage::global_reindex(state);
    // what the bots said of a server's certificate belonged to the old pool
    crate::pool::tls_reset(state);
    state.chan_learned.clear();
    state.user_records.clear();
    state.mask_records.clear();
    state.uflag_records.clear();
    state.uchan_records.clear();
    state.cron_recs.clear();
    // hs| values and stamps (the old network's must not win in the new one),
    // gx| entries with their tombstones, and the old network's upgrade runs
    crate::revoke::gsettings_reset(state);
    state.gacl.clear();
    state.uhist.clear();
    state.opt_flags.clear();
    state.opt_flags_ts = 0;
    state.bot_cron_ts = 0;
    state.hub_cron_ts = 0;
    crate::netid::join_reset(state, hex);
}

fn admin_pool(state: &mut HubState, ci: usize, payload: &str) -> bool {
    use crate::pool_rec::{
        POOL_DEFAULT_NET, POOL_HOST_MAX, POOL_MAX_MAX, POOL_NET_ALIASES_MAX, POOL_NET_NAME_MAX,
        POOL_WEIGHT_MAX, PoolSrv, PoolState,
    };
    let Some(sub) = wire_field(payload, 0, 16) else {
        return admin_err(
            state,
            ci,
            "pool.usage",
            "server list, add, set, del or clear",
            Some("help server"),
        );
    };
    let what = wire_field(payload, 1, POOL_HOST_MAX + 16).unwrap_or_default();
    let kv = wire_field(payload, 2, 256).unwrap_or_default();
    let (mut net, net_ts) = crate::pool::net_get(state, POOL_DEFAULT_NET);
    let mut r = Reply::new();

    if sub == "list" {
        let view = crate::pool::view_text(state).unwrap_or_default();
        r.ok("pool.list");
        r.kv("net", &net.net_id);
        r.kv("name", &net.name);
        r.kvi(
            "usable",
            storage::pool_eligible_count(state, POOL_DEFAULT_NET) as i64,
        );
        r.kvi("idle", crate::pool::idle_bots(state) as i64);
        // the caps (plan §12): before the records
        let (mph, mph_set) = crate::pool::maxperhost(state);
        let cp = crate::pool::caps(state).clone();
        r.kvi("maxperhost", i64::from(mph));
        r.kvb("mph_set", mph_set);
        r.kvi("orderbots", cp.bots);
        r.kvi("room", cp.room);
        r.kvi("over", cp.over);
        r.kvi("unplaced", cp.unplaced);
        let rows: Vec<(PoolSrv, i64)> = state
            .global_entries
            .iter()
            .filter(|e| e.key == "S")
            .filter_map(|e| crate::pool_rec::srv_parse(&e.value).map(|s| (s, e.timestamp)))
            .filter(|(s, _)| !s.deleted)
            .collect();
        r.kvi("count", rows.len() as i64); // before the records: a kv after one lands in it
        for h in &cp.hosts {
            r.rec("host");
            r.kv("origin", &h.origin);
            r.kvi("bots", h.bots);
            r.kvi("unplaced", h.unplaced);
            r.kvi("servers", h.servers);
        }
        for (s, ts) in &rows {
            let needle = format!("E|{}|", s.uuid);
            let (mut up, mut conn) = (0i64, 0i64);
            if let Some(at) = view.find(&needle) {
                let rest = &view[at + needle.len()..];
                let (u, n) = crate::cstr::strtoll(rest);
                if n > 0 {
                    up = i64::from(u as i32);
                    if let Some(after) = rest[n..].strip_prefix('|') {
                        let (c, m) = crate::cstr::strtoll(after);
                        if m > 0 {
                            conn = i64::from(c as i32);
                        }
                    }
                }
            }
            r.rec("server");
            pool_rec_kv(&mut r, s);
            pool_tls_kv(&mut r, state, s);
            r.kvi("up", up);
            r.kvi("connecting", conn);
            r.kvi("assigned", crate::pool::order_first_count(state, &s.uuid));
            // NETWORK column: the name of the network this server is in
            let (sn, _) = crate::pool::net_get(state, &s.net_id);
            if !sn.name.is_empty() {
                r.kv("network", &sn.name);
            }
            r.kvi("ts", *ts);
        }
        return send_reply(state, ci, &mut r);
    }

    if sub == "net" {
        r.ok("pool.net");
        r.kv("net", &net.net_id);
        r.kv("name", &net.name);
        r.kv("aliases", &net.aliases);
        r.kvi("pace", i64::from(net.pace_gap));
        let (mph, mph_set) = crate::pool::maxperhost(state);
        r.kvi("maxperhost", i64::from(mph));
        r.kvb("mph_set", mph_set);
        r.kvi(
            "usable",
            storage::pool_eligible_count(state, POOL_DEFAULT_NET) as i64,
        );
        r.kvi("idle", crate::pool::idle_bots(state) as i64);
        let (up, on_pool) = crate::pool::link_counts(state);
        r.kvi("ircup", up as i64);
        r.kvi("onpool", on_pool as i64);
        r.kvi("ts", net_ts);
        return send_reply(state, ci, &mut r);
    }

    if sub == "netset" {
        let k = what.as_str(); // netset|<k=v,...>
        if k.is_empty() || !pool_kv_known(k, "name alias pace maxperhost") {
            return admin_err(
                state,
                ci,
                "pool.usage",
                "server network set name=<NETWORK>, alias=<a,b,...>, pace=<0-600> or \
                 maxperhost=<0-100>",
                Some("help server network set"),
            );
        }
        // maxperhost= rides hs| (a mesh-wide setting), not N|: 2.5.4 reads N|
        // by its exact field count.
        let mut mph = None;
        if let Some(mv) = pool_kv(k, "maxperhost", 16) {
            match pool_num(&mv, 0, crate::pool_rec::POOL_MAX_MAX) {
                Some(n) => mph = Some(n),
                None => {
                    return admin_err(
                        state,
                        ci,
                        "pool.bad_value",
                        "maxperhost is 0 to 100 bots of one host on one server (0 = no cap)",
                        None,
                    );
                }
            }
        }
        let net_change = pool_kv(k, "name", 16).is_some()
            || pool_kv(k, "alias", 16).is_some()
            || pool_kv(k, "pace", 16).is_some();
        if let Some(nv) = pool_kv(k, "name", POOL_NET_NAME_MAX + 2) {
            if !crate::pool_rec::net_name_ok(&nv) {
                return admin_err(
                    state,
                    ci,
                    "pool.bad_value",
                    "a network name is 1-64 printable characters, no '|' or ','",
                    None,
                );
            }
            net.name = nv;
        }
        if let Some(v) = pool_kv(k, "alias", POOL_NET_ALIASES_MAX + 1) {
            // the aliases ride the k=v list's own ','; the UI sends them with ';'
            let mut v = v.replace(';', ",");
            if v == "-" {
                v.clear();
            }
            net.aliases = v;
            if crate::pool_rec::net_format(&net).is_none() {
                return admin_err(
                    state,
                    ci,
                    "pool.bad_value",
                    "aliases: up to 8 network names, comma separated (- for none)",
                    None,
                );
            }
        }
        if let Some(pv) = pool_kv(k, "pace", 16) {
            match pool_num(&pv, 0, crate::pool_rec::POOL_PACE_GAP_MAX) {
                Some(n) => net.pace_gap = n,
                None => {
                    return admin_err(
                        state,
                        ci,
                        "pool.bad_value",
                        "pace is 0 to 600 seconds (0 = no pacing)",
                        None,
                    );
                }
            }
        }
        net.deleted = false;
        if net_change && !crate::pool::net_put(state, &net) {
            return admin_err(
                state,
                ci,
                "pool.bad_value",
                "not a valid network record",
                None,
            );
        }
        if let Some(n) = mph {
            crate::revoke::gsetting_set(state, "maxperhost", n);
            if let Some(line) = crate::revoke::gsetting_format(state, "maxperhost") {
                mesh::broadcast_sync_to_peers(state, &line, -1);
            }
            let who = state.who_client(ci);
            crate::hlog_info!("[POOL] maxperhost set to {n} by {who}\n");
        }
        r.ok("pool.netset");
        r.kv("net", &net.net_id);
        r.kv("name", &net.name);
        r.kv("aliases", &net.aliases);
        r.kvi("pace", i64::from(net.pace_gap));
        r.kvi("maxperhost", i64::from(crate::pool::maxperhost(state).0));
        return pool_effects(state, ci, &mut r);
    }

    if sub == "order" {
        // order|[nick|uuid]: every bot's order (assigned server, slot), or one's: then its whole order too
        let ids = crate::pool::order_bots(state);
        r.ok("pool.order");
        r.kvi("pace", i64::from(net.pace_gap));
        let mut shown = 0;
        for u in &ids {
            let nick = bot_by_uuid(state, u)
                .and_then(|bi| state.bots[bi].entry("n"))
                .map(|e| e.value.clone())
                .unwrap_or_default();
            if !what.is_empty() && what != *u && !nick.eq_ignore_ascii_case(&what) {
                continue;
            }
            let Some((first, slot, slots)) = crate::pool::order_first(state, u) else {
                continue;
            };
            let (w, cur) = crate::pool::bot_link(state, u);
            let fs = if first.is_empty() {
                None
            } else {
                crate::pool::srv_get(state, &first)
            };
            let cs = if cur.is_empty() {
                None
            } else {
                crate::pool::srv_get(state, &cur)
            };
            r.rec("order");
            r.kv("uuid", u);
            r.kv("nick", &nick);
            if let Some(fs) = &fs {
                r.kv("first", &fs.host);
                r.kvi("first_port", i64::from(fs.port));
            }
            r.kvb("unplaced", first.is_empty());
            r.kvi("slot", i64::from(slot));
            r.kvi("slots", i64::from(slots));
            r.kv("link", &w);
            if let Some(cs) = &cs {
                r.kv("on", &cs.host);
                r.kvi("on_port", i64::from(cs.port));
            }
            let off = w == "up" && !cur.is_empty() && !first.is_empty() && cur != first;
            r.kvi("off", i64::from(off));
            // the whole order, and which of it the bot is sent now
            let list = crate::pool::order_list(state, u);
            if off {
                // why it is off its assigned server: its host fills that one
                // under maxperhost (this hub sees it), else what the bot said
                let mut why = crate::pool::bot_link_why(state, u);
                if list
                    .as_ref()
                    .is_some_and(|l| l.iter().any(|(id, sent)| *id == first && !*sent))
                {
                    why = "maxperhost".to_string();
                }
                if !why.is_empty() {
                    r.kv("why", &why);
                }
            }
            shown += 1;
            if what.is_empty() {
                continue;
            }
            // one bot named: records "oent" after its row
            let Some(list) = list else {
                continue;
            };
            for (k, (id, sent)) in list.iter().enumerate() {
                let Some(os) = crate::pool::srv_get(state, id) else {
                    continue;
                };
                r.rec("oent");
                r.kvi("rank", k as i64 + 1);
                r.kv("host", &os.host);
                r.kvi("port", i64::from(os.port));
                r.kvb("sent", *sent);
                r.kvb("held", !*sent);
                r.kvb("assigned", !first.is_empty() && *id == first);
                r.kvb("now", w == "up" && !cur.is_empty() && *id == cur);
            }
        }
        if !what.is_empty() && shown == 0 {
            return admin_err(
                state,
                ci,
                "pool.no_order",
                "no server order for that bot",
                Some("server order"),
            );
        }
        return send_reply(state, ci, &mut r);
    }

    if sub == "rebalance" {
        // rebalance|[force|stop]: preview, start the waves, or stop them
        let ids = crate::pool::order_bots(state);
        let n = ids.len() as i64;
        let off = ids
            .iter()
            .filter(|u| crate::pool::rebalance_off_first(state, u))
            .count() as i64;
        let leave = ids
            .iter()
            .filter(|u| {
                crate::pool::rebalance_off_first(state, u)
                    && crate::pool::order_first(state, u).is_some_and(|f| f.0.is_empty())
            })
            .count() as i64;
        if what == "stop" {
            let was = state.rebalance.active;
            state.rebalance.active = false;
            state.rebalance.wave.clear();
            r.ok("pool.rebalance");
            r.kv("state", if was { "stopped" } else { "idle" });
        } else if what == "force" {
            if state.rebalance.active {
                return admin_err(
                    state,
                    ci,
                    "pool.rebalancing",
                    "a rebalance is already running here",
                    Some("server rebalance stop"),
                );
            }
            state.rebalance = Default::default();
            if off > 0 {
                state.rebalance.active = true;
                state.rebalance.by = mf_admin_name(state, ci);
                crate::hlog_info!(
                    "[POOL] Rebalance started by {}: {off} bot{} off their assigned server\n",
                    state.rebalance.by,
                    if off == 1 { "" } else { "s" }
                );
            }
            r.ok("pool.rebalance");
            r.kv("state", if off > 0 { "started" } else { "balanced" });
        } else if what.is_empty() {
            r.ok("pool.rebalance");
            r.kv(
                "state",
                if state.rebalance.active {
                    "running"
                } else {
                    "preview"
                },
            );
        } else {
            return admin_err(
                state,
                ci,
                "pool.usage",
                "server rebalance [force|stop]",
                Some("help server rebalance"),
            );
        }
        r.kvi("off", off);
        r.kvi("leave", leave);
        r.kvi("bots", n);
        r.kvi("pace", i64::from(net.pace_gap));
        if state.rebalance.active {
            r.kvi("moved", state.rebalance.moved);
            r.kvi("queued", state.rebalance.queued);
            r.kvi("waves", state.rebalance.waves);
        }
        return send_reply(state, ci, &mut r);
    }

    if what.is_empty() {
        return admin_err(
            state,
            ci,
            "pool.usage",
            "name a server: host[:port] or its uuid",
            Some("help server"),
        );
    }

    if sub == "add" {
        let Some((host, port)) = crate::pool_rec::hostport_parse(&what)
            .filter(|(h, _)| crate::pool_rec::host_dialable(h))
        else {
            return admin_err(
                state,
                ci,
                "pool.bad_host",
                "not a host[:port]",
                Some("server add irc.example.net:6697"),
            );
        };
        if !kv.is_empty() && !pool_kv_known(&kv, "weight max tls") {
            return admin_err(
                state,
                ci,
                "pool.usage",
                "server add <host[:port]> [tls=verify|noverify|off] [weight=<1-100>] [max=<0-100>]",
                Some("help server add"),
            );
        }
        let uuid = crate::pool_rec::srv_uuid(POOL_DEFAULT_NET, &host, port).unwrap_or_default();
        let cur = crate::pool::srv_get(state, &uuid);
        if cur.as_ref().is_some_and(|c| !c.deleted) {
            return admin_err(
                state,
                ci,
                "pool.exists",
                "that server is already in the pool",
                Some("server set to change it"),
            );
        }
        let have = cur.is_some();
        let mut s = PoolSrv {
            uuid,
            net_id: POOL_DEFAULT_NET.to_string(),
            host,
            port,
            weight: cur.as_ref().map_or(1, |c| c.weight),
            max: cur.as_ref().map_or(0, |c| c.max),
            ..Default::default()
        };
        if let Some(v) = pool_kv(&kv, "weight", 16) {
            match pool_num(&v, 1, POOL_WEIGHT_MAX) {
                Some(n) => s.weight = n,
                None => return admin_err(state, ci, "pool.bad_value", "weight is 1 to 100", None),
            }
        }
        if let Some(v) = pool_kv(&kv, "max", 16) {
            match pool_num(&v, 0, POOL_MAX_MAX) {
                Some(n) => s.max = n,
                None => {
                    return admin_err(state, ci, "pool.bad_value", "max is 0 (none) to 100", None);
                }
            }
        }
        // 2.5.7: no tls= means off, on every port, 6697 too; the answer says so
        let tls_val = pool_kv(&kv, "tls", 16);
        let tmode = match &tls_val {
            Some(v) => match crate::pool_rec::tls_mode_parse(v) {
                Some(m) => m,
                None => {
                    return admin_err(
                        state,
                        ci,
                        "pool.bad_value",
                        "tls is verify, noverify or off",
                        Some("help server add"),
                    );
                }
            },
            None => crate::pool_rec::PoolTlsMode::Off,
        };
        s.state = PoolState::Ok;
        if !crate::pool::srv_put(state, &s) {
            return admin_err(
                state,
                ci,
                "pool.full",
                "the pool is full (64 servers)",
                Some("server del one first"),
            );
        }
        crate::pool::strikes_clear(state, &s.uuid);
        if !crate::pool::tls_admin(state, &s.uuid, tmode) {
            crate::hlog_warning!(
                "[POOL] Could not store the TLS setting of server {}:{}\n",
                s.host,
                s.port
            );
        }
        r.ok("pool.added");
        pool_rec_kv(&mut r, &s);
        pool_tls_kv(&mut r, state, &s);
        r.kvb("tls_default", tls_val.is_none());
        r.kvb("revived", have);
        return pool_effects(state, ci, &mut r);
    }

    let Some(mut s) = crate::pool::find(state, &what).filter(|s| !s.deleted) else {
        return admin_err(
            state,
            ci,
            "pool.not_found",
            "no such server in the pool",
            Some("server list"),
        );
    };

    if sub == "set" {
        if kv.is_empty() || !pool_kv_known(&kv, "weight max enabled port force tls tlsyes") {
            return admin_err(
                state,
                ci,
                "pool.usage",
                "server set <host[:port]|uuid> [tls=verify|noverify|off] [weight=<1-100>] [max=<0-100>] [enabled=on|off] [port=<1-65535>]",
                Some("help server set"),
            );
        }
        let tls_val = pool_kv(&kv, "tls", 16);
        let tmode = match &tls_val {
            Some(v) => match crate::pool_rec::tls_mode_parse(v) {
                Some(m) => m,
                None => {
                    return admin_err(
                        state,
                        ci,
                        "pool.bad_value",
                        "tls is verify, noverify or off",
                        Some("help server set"),
                    );
                }
            },
            None => crate::pool_rec::PoolTlsMode::Off,
        };
        let tls_given = tls_val.is_some();
        if tls_given
            && tmode == crate::pool_rec::PoolTlsMode::Verify
            && !kv.contains("force=1")
            && !kv.contains("tlsyes=1")
        {
            // the last check of this server's certificate failed: verify would
            // refuse every bot (the console asks y/N first and then says tlsyes=1:
            // its own word, so the answer never also forces enabled=off)
            let tv = crate::pool::tls_view(state, &s);
            if tv.last == "bad" || tv.last == "err" {
                let msg = trunc_string(
                    &format!(
                        "the last certificate check of {}:{} failed ({}): with verify no bot can connect to it",
                        crate::cstr::trunc(&s.host, 120),
                        s.port,
                        if tv.reason.is_empty() {
                            "no reason given"
                        } else {
                            &tv.reason
                        }
                    ),
                    320,
                );
                return admin_err(
                    state,
                    ci,
                    "pool.tls_failed",
                    &msg,
                    Some("fix the certificate, or repeat with force"),
                );
            }
        }
        let s_changed = ["weight", "max", "enabled"]
            .iter()
            .any(|k| pool_kv(&kv, k, 16).is_some());
        let mut port = s.port;
        if let Some(v) = pool_kv(&kv, "port", 16) {
            match pool_num(&v, 1, 65535) {
                Some(n) => port = n,
                None => return admin_err(state, ci, "pool.bad_value", "port is 1 to 65535", None),
            }
        }
        if let Some(v) = pool_kv(&kv, "weight", 16) {
            match pool_num(&v, 1, POOL_WEIGHT_MAX) {
                Some(n) => s.weight = n,
                None => return admin_err(state, ci, "pool.bad_value", "weight is 1 to 100", None),
            }
        }
        if let Some(v) = pool_kv(&kv, "max", 16) {
            match pool_num(&v, 0, POOL_MAX_MAX) {
                Some(n) => s.max = n,
                None => {
                    return admin_err(state, ci, "pool.bad_value", "max is 0 (none) to 100", None);
                }
            }
        }
        if let Some(v) = pool_kv(&kv, "enabled", 16) {
            if v != "on" && v != "off" {
                return admin_err(state, ci, "pool.bad_value", "enabled is on or off", None);
            }
            let off = v == "off";
            if off
                && s.state == PoolState::Ok
                && storage::pool_eligible_count(state, &s.net_id) <= 1
                && !kv.contains("force=1")
            {
                let msg = trunc_string(
                    &format!(
                        "{} is the last usable server of network {}: disabling it could take all bots off IRC",
                        crate::cstr::trunc(&s.host, 181),
                        s.net_id
                    ),
                    320,
                );
                return admin_err(
                    state,
                    ci,
                    "pool.last",
                    &msg,
                    Some("add another server first, or repeat with force"),
                );
            }
            if off {
                s.state = PoolState::Disabled;
            } else if s.state == PoolState::Disabled {
                s.state = PoolState::Ok;
            }
        }
        if port != s.port {
            // The uuid is derived from host:port, so a new port is a new
            // entry: add it with this one's settings, then remove this one.
            // A wrong-network flag does not carry; disabled does.
            let mut n = s.clone();
            n.port = port;
            n.seen.clear();
            if n.state == PoolState::WrongNet {
                n.state = PoolState::Ok;
            }
            let Some(nu) = crate::pool_rec::srv_uuid(&n.net_id, &n.host, n.port) else {
                return admin_err(
                    state,
                    ci,
                    "pool.bad_value",
                    "not a valid server record",
                    None,
                );
            };
            n.uuid = nu;
            if crate::pool::srv_get(state, &n.uuid).is_some_and(|c| !c.deleted) {
                let msg = trunc_string(
                    &format!(
                        "{}:{} is already in the pool",
                        crate::cstr::trunc(&n.host, 181),
                        n.port
                    ),
                    320,
                );
                return admin_err(
                    state,
                    ci,
                    "pool.exists",
                    &msg,
                    Some("server del one of them first"),
                );
            }
            if !crate::pool::srv_put(state, &n) {
                return admin_err(
                    state,
                    ci,
                    "pool.full",
                    "the pool is full (64 servers)",
                    Some("server del one first"),
                );
            }
            // the TLS setting moves with the entry, stored before the old entry
            // goes: an automatic one is stamped past any record already held for
            // the new port (a deletion mark there beats the oldest stamp), an
            // admin one now; tls= in the same line wins.  If the store refuses,
            // undo the add.
            if !crate::pool::tls_move(state, &s.uuid, &n.uuid, tls_given, tmode) {
                let mut undo = n.clone();
                undo.deleted = true;
                crate::pool::srv_put(state, &undo);
                return admin_err(
                    state,
                    ci,
                    "pool.bad_value",
                    "the TLS setting could not be moved to the new port; nothing changed",
                    Some("try again, or set tls= in the same command"),
                );
            }
            let mut old = s.clone();
            old.deleted = true;
            if !crate::pool::srv_put(state, &old) {
                return admin_err(
                    state,
                    ci,
                    "pool.bad_value",
                    "not a valid server record",
                    None,
                );
            }
            crate::pool::strikes_clear(state, &old.uuid);
            crate::pool::strikes_clear(state, &n.uuid);
            crate::pool::tls_forget(state, &old.uuid);
            crate::hlog_info!(
                "[POOL] Server {}:{} moved to port {} by {}\n",
                s.host,
                s.port,
                n.port,
                state.who_client(ci)
            );
            r.ok("pool.set");
            pool_rec_kv(&mut r, &n);
            pool_tls_kv(&mut r, state, &n);
            r.kvi("was_port", i64::from(s.port));
            return pool_effects(state, ci, &mut r);
        }
        if s_changed && !crate::pool::srv_put(state, &s) {
            return admin_err(
                state,
                ci,
                "pool.bad_value",
                "not a valid server record",
                None,
            );
        }
        if tls_given && !crate::pool::tls_admin(state, &s.uuid, tmode) {
            return admin_err(
                state,
                ci,
                "pool.bad_value",
                "the TLS setting could not be stored",
                None,
            );
        }
        r.ok("pool.set");
        pool_rec_kv(&mut r, &s);
        pool_tls_kv(&mut r, state, &s);
        return pool_effects(state, ci, &mut r);
    }

    if sub == "tlscheck" {
        // the console's read before `server set ... tls=verify`: what the last
        // certificate check said
        r.ok("pool.tlscheck");
        pool_rec_kv(&mut r, &s);
        pool_tls_kv(&mut r, state, &s);
        return send_reply(state, ci, &mut r);
    }

    if sub == "clear" {
        if s.state != PoolState::WrongNet {
            return admin_err(
                state,
                ci,
                "pool.not_flagged",
                "that server is not flagged wrong network",
                Some("server list"),
            );
        }
        s.state = PoolState::Ok;
        s.seen.clear();
        if !crate::pool::srv_put(state, &s) {
            return admin_err(
                state,
                ci,
                "pool.bad_value",
                "not a valid server record",
                None,
            );
        }
        crate::pool::strikes_clear(state, &s.uuid);
        r.ok("pool.cleared");
        pool_rec_kv(&mut r, &s);
        return pool_effects(state, ci, &mut r);
    }

    if sub == "del" {
        let force = kv == "1";
        let last = s.state == PoolState::Ok && storage::pool_eligible_count(state, &s.net_id) <= 1;
        if last && !force {
            let msg = trunc_string(
                &format!(
                    "{} is the last usable server of network {}: removing it could take all bots off IRC",
                    crate::cstr::trunc(&s.host, 181),
                    s.net_id
                ),
                320,
            );
            return admin_err(
                state,
                ci,
                "pool.last",
                &msg,
                Some("add another server first, or repeat with force"),
            );
        }
        s.deleted = true;
        if !crate::pool::srv_put(state, &s) {
            return admin_err(
                state,
                ci,
                "pool.bad_value",
                "not a valid server record",
                None,
            );
        }
        crate::pool::strikes_clear(state, &s.uuid);
        crate::pool::tls_forget(state, &s.uuid); // its TLS setting goes with it (a tombstone)
        r.ok("pool.removed");
        pool_rec_kv(&mut r, &s);
        r.kvb("last", last);
        return pool_effects(state, ci, &mut r);
    }
    admin_err(
        state,
        ci,
        "pool.usage",
        "server list, add, set, del or clear",
        Some("help server"),
    )
}

/// ban: list|<#c|*|""> | add|<#c|*>|<mask>|<min|perm>|<sticky 0/1>|<reason> | del|<#c|*>|<mask>
fn admin_ban(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let Some(sub) = wire_field(payload, 0, 8) else {
        return admin_err(
            state,
            ci,
            "ban.usage",
            "ban list, add or del",
            Some("help ban"),
        );
    };
    let nf = mf_field_count(payload);
    let (list, add, del) = (sub == "list", sub == "add", sub == "del");
    if !(list && nf <= 2) && !(add && nf >= 6) && !(del && nf == 3) {
        return admin_err(
            state,
            ci,
            "ban.usage",
            "ban list, add or del",
            Some("help ban"),
        );
    }
    let mut chan = String::new();
    let mut cname = "*".to_string();
    if nf > 1 {
        match wire_field(payload, 1, MAX_CHAN) {
            Some(c) => chan = c,
            None => return mf_status_err(state, ci, ModesStatus::BadChan, Some("")),
        }
    }
    let global = chan == "*";
    if !(list && chan.is_empty()) && !global {
        if !chan_name_valid(&chan) {
            return mf_status_err(state, ci, ModesStatus::BadChan, Some(&chan));
        }
        if !list {
            match storage::chan_live(state, &chan) {
                Some(c) => cname = c,
                None => return mf_status_err(state, ci, ModesStatus::NotManaged, Some(&chan)),
            }
        }
        if list {
            cname = chan.clone();
        }
    }
    let mut r = Reply::new();
    if list {
        let mut b = modes::ban_list(
            state,
            if chan.is_empty() { None } else { Some(&cname) },
            MF_BANS_LIST_MAX + 1,
        );
        let truncated = b.len() > MF_BANS_LIST_MAX;
        b.truncate(MF_BANS_LIST_MAX);
        r.ok("ban.list");
        r.kv("chan", if chan.is_empty() { "" } else { &cname });
        r.kvi("count", b.len() as i64);
        r.kvb("truncated", truncated);
        for x in &b {
            r.rec("ban");
            r.kv("chan", &x.chan);
            r.kv("mask", &x.mask);
            r.kvi("expires", x.expires);
            r.kvb("sticky", x.flags.contains('s'));
            r.kv("setter", &x.setter);
            r.kv("reason", &x.reason);
            r.kvi("ts", x.ts);
            r.kvi("used", x.last_used);
        }
        return send_reply(state, ci, &mut r);
    }
    let Some(mask) = wire_field(payload, 2, BAN_MASK_MAX + 8) else {
        return mf_status_err(state, ci, ModesStatus::BadMask, None);
    };
    let bchan = if global { "*" } else { cname.as_str() };
    if del {
        let st = modes::ban_del(state, bchan, &mask);
        if st != ModesStatus::Ok {
            return mf_status_err(state, ci, st, Some(&chan));
        }
        r.ok("ban.removed");
        r.kv("chan", bchan);
        r.kv("mask", &mask);
        r.kvi("bots", local_bot_count(state));
        r.kvi("peers", linked_peer_count(state));
        return send_reply(state, ci, &mut r);
    }
    // add
    let (dur, sticky) = (wire_field(payload, 3, 16), wire_field(payload, 4, 4));
    let (Some(dur), Some(sticky)) = (dur, sticky) else {
        return mf_status_err(state, ci, ModesStatus::BadExpiry, None);
    };
    let reason = wire_tail(payload, 5, BAN_REASON_MAX + 8).unwrap_or_default();
    if reason.contains('|') {
        return mf_status_err(state, ci, ModesStatus::BadReason, None);
    }
    let mut expires = 0i64;
    if dur != "perm" {
        match parse_uint(&dur, MF_BAN_MINUTES_MAX) {
            Some(m) if m >= 1 => expires = now() + (m as i64) * 60,
            _ => return mf_status_err(state, ci, ModesStatus::BadExpiry, None),
        }
    }
    // Whether this mask is already banned there (an update, not a new ban).
    let existed = modes::ban_list(state, Some(bchan), MF_BANS_CHAN_MAX)
        .iter()
        .any(|b| storage::ascii_ieq(&b.mask, &mask));
    let admin = mf_admin_name(state, ci);
    let (st, who) = modes::ban_add(state, bchan, &mask, expires, sticky == "1", &admin, &reason);
    if st == ModesStatus::Protected {
        let msg = format!(
            "{} would also ban {}, who must never be banned",
            crate::cstr::trunc(&mask, 121),
            crate::cstr::trunc(&who, 81)
        );
        r.err("ban.protected", Some(&msg), Some("use a narrower mask"));
        r.kv("mask", &mask);
        r.kv("who", &who);
        return send_reply(state, ci, &mut r);
    }
    if st != ModesStatus::Ok {
        return mf_status_err(state, ci, st, Some(&chan));
    }
    // One channel: one opped bot sets it now (election kind "ban"), and the
    // answer goes out when it has.  `*` is left to every bot's sweep.
    if !global {
        let admin = Some((state.clients[ci].fd, state.clients[ci].conn_serial));
        if let Some(ei) = crate::elect::start(state, "ban", &cname, "ADMIN", "", &mask, admin) {
            let e = &mut state.chan_elections[ei];
            e.ban_expires = expires;
            e.ban_sticky = sticky == "1";
            e.ban_existed = existed;
            e.ban_reason = trunc_string(&reason, BAN_REASON_MAX + 1);
            return true;
        }
    }
    r.ok("ban.added");
    r.kv("chan", bchan);
    r.kv("mask", &mask);
    r.kvi("expires", expires);
    r.kvb("sticky", sticky == "1");
    r.kv("reason", &reason);
    r.kvb("existed", existed);
    r.kvi("bots", local_bot_count(state));
    r.kvi("peers", linked_peer_count(state));
    if !global {
        // the election table was full: the sweep sets it
        r.kvb("placed", false);
        r.kv("why", "too many channel requests in flight");
    }
    send_reply(state, ci, &mut r)
}

/// 2.5.7: with this hub's clock off from most of its linked hubs, the console
/// changes nothing that replicates with a stamp: every such record would carry
/// a time the other hubs refuse (300 s past theirs) or lose to (behind theirs).
/// The set is `admin_cmd_mutates_config` (what writes the replicated store)
/// less what repairs the hub, plus the stamped changes that list leaves out:
///   allowed, though they write: network join (wipes the store, takes the
///   network's), hub add/del/set key/set address, hub key set/regen: local
///   peer config and the hub's own key, no stamped record -- how a hub's links
///   are put right.
///   refused, though not in that list: option set (opt| is stamped), bot move,
///   upgrade start/continue/keep (a run's stamps, uhist `started`).
///   always allowed: every read, upgrade abort/forget, hub name/bind/log/ssh
///   settings, allow/deny lists (local forms), flood clear, op/invite/kick
///   (runtime channel actions, no record), bot resync, hub sync.
pub(crate) fn clock_gated_cmd(cmd: u8, payload: &str) -> bool {
    match cmd {
        CMD_ADMIN_NETWORK
        | CMD_ADMIN_ADD_PEER
        | CMD_ADMIN_DEL_PEER
        | CMD_ADMIN_SET_PEER_PUBKEY
        | CMD_ADMIN_SET_PEER_ADDR
        | CMD_ADMIN_SET_PUBKEY
        | CMD_ADMIN_REGEN_KEYS => false,
        CMD_ADMIN_SET_OPT_FLAGS | CMD_ADMIN_BOT_MOVE | CMD_ADMIN_UPGRADE_NET => true,
        // continue and keep change what a run or its history holds; abort and
        // forget end or drop it and stay open
        CMD_ADMIN_UPGRADE_STATUS => {
            crate::cstr::eq_ic(payload, "continue") || payload.starts_with("keep|")
        }
        _ => upgrade::admin_cmd_mutates_config(cmd) && mf_payload_mutates(cmd, payload),
    }
}

/// While an upgrade holds the config still, only the changing forms of the
/// four modes opcodes are refused; their views stay readable.
fn mf_payload_mutates(cmd: u8, payload: &str) -> bool {
    match cmd {
        CMD_ADMIN_CHAN_MODE | CMD_ADMIN_CHAN_SET => payload.contains('|'),
        CMD_ADMIN_BAN => !payload.starts_with("list"),
        // read-only: list, net, order|<who>, the rebalance preview
        CMD_ADMIN_POOL => {
            payload != "list"
                && payload != "net"
                && !payload.starts_with("order|")
                && payload != "rebalance|"
        }
        CMD_ADMIN_NET_SET => !payload.is_empty(),
        CMD_ADMIN_NETWORK => payload.starts_with("join|"),
        // HL4-1: only the global form ("<pattern>|<scope>|global|...") is
        // replicated; local acl entries are host-local.
        CMD_ADMIN_ADD_DENYLIST | CMD_ADMIN_DEL_DENYLIST => payload
            .split_once('|')
            .and_then(|(_, r)| r.split_once('|'))
            .is_some_and(|(_, r2)| !r2.is_empty() && !r2.starts_with('|')),
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Admin flags (irchub docs/plans/2026-10-16_user_flags_plan.md §2, R4)
// ---------------------------------------------------------------------------

/// The admin a console connection belongs to (its id is "ADMIN:<name>"), or
/// None when that record is gone or is not a live admin.
fn admin_of_client(state: &HubState, ci: usize) -> Option<usize> {
    let name = state.clients[ci].id.strip_prefix("ADMIN:")?;
    user_by_name(state, name).filter(|&i| state.user_records[i].typ == 'a')
}

/// C `sscanf(payload, "%63[^|]", name)`: the first field, at most 63 bytes;
/// None when it is empty.
fn first_field63(payload: &str) -> Option<&str> {
    let f = payload.split('|').next().unwrap_or("");
    if f.is_empty() {
        return None;
    }
    let mut end = f.len().min(63);
    while !f.is_char_boundary(end) {
        end -= 1;
    }
    Some(&f[..end])
}

/// The flag a user-record command needs for the user it names: 'a' for an
/// admin, 'o' for an oper (plan R1, U13); None when it names nobody.
fn user_target_flag(state: &HubState, payload: &str) -> Option<char> {
    let i = user_by_name(state, first_field63(payload)?)?;
    Some(if state.user_records[i].typ == 'a' {
        'a'
    } else {
        'o'
    })
}

/// The admin flag an admin opcode needs (plan §2), or None for a view any
/// admin may run.  C `admin_flag_needed`.
fn admin_flag_needed(state: &HubState, me: Option<usize>, cmd: u8, payload: &str) -> Option<char> {
    match cmd {
        CMD_ADMIN_CREATE_BOT | CMD_ADMIN_DEL | CMD_ADMIN_REKEY_BOT | CMD_ADMIN_BOT_RESYNC
        | CMD_ADMIN_BOT_MOVE => Some('b'),
        CMD_ADMIN_NET_SET if payload.starts_with("hubcron|") => Some('h'),
        CMD_ADMIN_NET_SET => mf_payload_mutates(cmd, payload).then_some('b'),
        CMD_ADMIN_ADD_PEER
        | CMD_ADMIN_DEL_PEER
        | CMD_ADMIN_SET_PEER_PUBKEY
        | CMD_ADMIN_SET_PEER_ADDR
        | CMD_ADMIN_SYNC_MESH
        | CMD_ADMIN_SET_PUBKEY
        | CMD_ADMIN_REGEN_KEYS
        | CMD_ADMIN_SET_HUB_NAME
        | CMD_ADMIN_SET_BIND_IP
        | CMD_ADMIN_SET_BIND_PORT
        | CMD_ADMIN_SET_LOG_SIZE
        | CMD_ADMIN_SET_LOG_LEVEL
        | CMD_ADMIN_PURGE_TOMBSTONES
        | CMD_ADMIN_SET_PURGE_DAYS
        | CMD_ADMIN_ADD_ALLOWLIST
        | CMD_ADMIN_DEL_ALLOWLIST
        | CMD_ADMIN_ADD_DENYLIST
        | CMD_ADMIN_DEL_DENYLIST
        | CMD_ADMIN_ACL_UNBLOCK => Some('h'),
        // "" and "conn" show the tables; a name and a value change one
        CMD_ADMIN_SET_SSH => (!payload.is_empty() && mf_field_count(payload) > 1).then_some('h'),
        // list is a view; clear needs a full admin (BF-3)
        CMD_ADMIN_FLOOD => payload.starts_with("clear|").then_some('a'),
        // R5: opt h / F decide the security model
        CMD_ADMIN_SET_OPT_FLAGS => Some('a'),
        CMD_ADMIN_ADD_CHANNEL
        | CMD_ADMIN_DEL_CHANNEL
        | CMD_ADMIN_OP_USER
        | CMD_ADMIN_INVITE_USER
        | CMD_ADMIN_KICK_USER => Some('c'),
        CMD_ADMIN_CHAN_MODE | CMD_ADMIN_CHAN_SET | CMD_ADMIN_BAN => {
            mf_payload_mutates(cmd, payload).then_some('c')
        }
        CMD_ADMIN_POOL => mf_payload_mutates(cmd, payload).then_some('s'),
        CMD_ADMIN_NETWORK => payload.starts_with("join|").then_some('a'),
        CMD_ADMIN_UPGRADE_NET => Some('u'),
        CMD_ADMIN_UPGRADE_STATUS => (payload.eq_ignore_ascii_case("abort")
            || payload.eq_ignore_ascii_case("forget")
            || payload.eq_ignore_ascii_case("continue")
            || payload.starts_with("keep|"))
        .then_some('u'),
        CMD_ADMIN_ADD_ADMIN => Some('a'),
        CMD_ADMIN_ADD_OPER_RECORD => Some('o'),
        // flags|… changes an admin, chan|… an oper
        CMD_ADMIN_USER_ACCESS => Some(if payload.starts_with("flags|") {
            'a'
        } else {
            'o'
        }),
        // either role
        CMD_ADMIN_DEL_ADMIN
        | CMD_ADMIN_DEL_OPER_RECORD
        | CMD_ADMIN_ADD_USERMASK
        | CMD_ADMIN_DEL_USERMASK => user_target_flag(state, payload),
        CMD_ADMIN_SET_USERKEY => {
            // your own key: any admin
            if let (Some(m), Some(name)) = (me, first_field63(payload))
                && name.eq_ignore_ascii_case(&state.user_records[m].name)
            {
                return None;
            }
            user_target_flag(state, payload)
        }
        _ => None,
    }
}

/// Plan R2: whether `uuid` is the last live admin holding +a.
fn last_full_admin(state: &HubState, uuid: &str) -> bool {
    if !access::user_flags(state, uuid).contains('a') {
        return false;
    }
    !state.user_records.iter().any(|u| {
        u.is_active
            && u.typ == 'a'
            && u.uuid != uuid
            && access::user_flags(state, &u.uuid).contains('a')
    })
}

/// CMD_ADMIN_USER_ACCESS (user_flags plan §4.1): `flags|<name>|<spec>`,
/// `chan|add|<name>|<#chan|*>`, `chan|del|<name>|<#chan|*>`.  C
/// `admin_user_access`.
fn user_access(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let usage_hint = "user set <name> flags <+x-y> | user chan add|del <name> <#chan|*>";
    let nf = if payload.is_empty() {
        0
    } else {
        mf_field_count(payload)
    };
    let kind = wire_field(payload, 0, 8);
    let f1 = wire_field(payload, 1, 64);
    let f2 = wire_field(payload, 2, 64);
    let f3 = if nf > 3 {
        wire_field(payload, 3, MAX_CHAN)
    } else {
        Some(String::new())
    };
    let (Some(kind), Some(f1), Some(f2), Some(f3)) = (kind, f1, f2, f3) else {
        return admin_err(
            state,
            ci,
            "user.usage",
            "say which user and what to change",
            Some(usage_hint),
        );
    };
    if nf < 3 {
        return admin_err(
            state,
            ci,
            "user.usage",
            "say which user and what to change",
            Some(usage_hint),
        );
    }
    let flags_cmd = kind == "flags" && nf == 3;
    let chan_cmd = kind == "chan" && nf == 4 && (f1 == "add" || f1 == "del");
    if !flags_cmd && !chan_cmd {
        return admin_err(
            state,
            ci,
            "user.usage",
            "say which user and what to change",
            Some(usage_hint),
        );
    }
    let name = if flags_cmd { &f1 } else { &f2 };
    let Some(ti) = user_by_name(state, name) else {
        let m = format!("no user called \"{}\"", trunc_string(name, 64));
        return admin_err(state, ci, "user.not_found", &m, Some("user list"));
    };
    let t = state.user_records[ti].clone();
    let mut sync = String::new();
    let mut r = Reply::new();
    if flags_cmd {
        if t.typ != 'a' {
            return admin_err(
                state,
                ci,
                "user.not_admin",
                "flags are for admins; an oper has channels",
                Some("user chan add|del"),
            );
        }
        let old = access::user_flags(state, &t.uuid).to_string();
        let nw = match access::uflags_edit(&old, &f2) {
            Some(n) if !n.is_empty() => n,
            _ => {
                return admin_err(
                    state,
                    ci,
                    "user.bad_flags",
                    "flags are +a (full admin) or letters from bchosu; +x-y changes some",
                    Some("+a, +chu, +b-u · help user set lists the flags"),
                );
            }
        };
        if !nw.contains('a') && last_full_admin(state, &t.uuid) {
            return admin_err(
                state,
                ci,
                "user.last_admin",
                "that is the last full admin (+a); the network needs one",
                Some("make another admin +a first"),
            );
        }
        let written = old != nw;
        if written {
            let ts = access::next_ts(state, &t.uuid);
            if !access::uflag_put(state, &t.uuid, &nw, ts) {
                return admin_err(
                    state,
                    ci,
                    "user.full",
                    "the flag table is full",
                    Some("hub purge removes old tombstones"),
                );
            }
            access::append(state, &mut sync, Some(&|u: &str| u == t.uuid));
        }
        r.ok("user.flags");
        r.kv("name", &t.name);
        r.kv("old", &old);
        r.kv("flags", &nw);
        r.kvb("written", written);
    } else {
        if t.typ != 'o' {
            return admin_err(
                state,
                ci,
                "user.not_oper",
                "channels are for opers; an admin has flags",
                Some("user set <name> flags"),
            );
        }
        let add = f1 == "add";
        if !access::uchan_name_ok(&f3) {
            return admin_err(
                state,
                ci,
                "user.bad_chans",
                "a channel is #name, or * for every channel",
                None,
            );
        }
        let live = access::uchan_find(state, &t.uuid, &f3)
            .is_some_and(|i| state.uchan_records[i].is_active);
        let any_live = access::user_chan_count(state, &t.uuid).0 > 0;
        let missing = if f3 == "*" { !any_live } else { !live };
        // A binding to a channel nobody manages would be an orphan from the
        // start: the purge removes those (as channel mode / set / ban refuse).
        if add && f3 != "*" && storage::chan_live(state, &f3).is_none() {
            return mf_status_err(state, ci, ModesStatus::NotManaged, Some(&f3));
        }
        if !add && missing {
            let m = format!(
                "{} has no {}",
                trunc_string(&t.name, 64),
                if f3 == "*" { "channels" } else { f3.as_str() }
            );
            return admin_err(
                state,
                ci,
                "user.chan_not_found",
                &m,
                Some("user show <name>"),
            );
        }
        let written = !(add && live && (f3 == "*" || !access::user_chan_ok(state, &t.uuid, None)));
        if written && access::chan_change(state, &t.uuid, add, &f3, &mut sync).is_none() {
            return admin_err(
                state,
                ci,
                "user.full",
                "the channel binding table is full",
                Some("hub purge removes old tombstones"),
            );
        }
        r.ok("user.chan");
        r.kv("name", &t.name);
        r.kv("action", &f1);
        r.kv("chan", &f3);
        r.kv("chans", &access::user_chans(state, &t.uuid));
        r.kvb("written", written);
    }
    if !sync.is_empty() {
        state.config_dirty = true;
        client::broadcast_config_to_bots(state, &sync);
        mesh::broadcast_sync_to_peers(state, &sync, -1);
    }
    r.kvi("peers", linked_peer_count(state));
    r.kvi("bots", local_bot_count(state));
    send_reply(state, ci, &mut r)
}

fn admin_flag_word(f: char) -> &'static str {
    match f {
        'a' => "full admin",
        'b' => "bots",
        'c' => "channels",
        'h' => "hub",
        's' => "servers",
        'o' => "opers",
        'u' => "upgrades",
        _ => "?",
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// The admin opcodes an SSH console may send (docs/console.md §2) -- every
/// command the console offers and nothing else.  The hub's private key never
/// leaves it and is never set from outside (GET/SET_PRIVKEY are retired: back
/// up .irchub.cnf instead), and the retired password and legacy global
/// mask opcodes have no console command.  Mirrors console_admin_op in C.
pub fn console_admin_op(cmd: u8) -> bool {
    matches!(
        cmd,
        CMD_ADMIN_LIST_FULL
            | CMD_ADMIN_LIST_SUMMARY
            | CMD_ADMIN_LIST_REVOKED
            | CMD_ADMIN_CREATE_BOT
            | CMD_ADMIN_DEL
            | CMD_ADMIN_BOT_MOVE
            | CMD_ADMIN_REKEY_BOT
            | CMD_ADMIN_BOT_RESYNC
            | CMD_ADMIN_FLOOD
            | CMD_CHAN_WHO
            | CMD_ADMIN_LIST_PEERS
            | CMD_ADMIN_ADD_PEER
            | CMD_ADMIN_DEL_PEER
            | CMD_ADMIN_PEER_REFS
            | CMD_ADMIN_SET_PEER_PUBKEY
            | CMD_ADMIN_SET_PEER_ADDR
            | CMD_ADMIN_SYNC_MESH
            | CMD_ADMIN_GET_PUBKEY
            | CMD_ADMIN_SET_PUBKEY
            | CMD_ADMIN_REGEN_KEYS
            | CMD_ADMIN_SET_HUB_NAME
            | CMD_ADMIN_SET_BIND_IP
            | CMD_ADMIN_SET_BIND_PORT
            | CMD_ADMIN_SET_LOG_SIZE
            | CMD_ADMIN_PURGE_TOMBSTONES
            | CMD_ADMIN_SET_PURGE_DAYS
            | CMD_ADMIN_SET_LOG_LEVEL
            | CMD_ADMIN_STATS
            | CMD_ADMIN_LIST_ALLOWLIST
            | CMD_ADMIN_ADD_ALLOWLIST
            | CMD_ADMIN_DEL_ALLOWLIST
            | CMD_ADMIN_LIST_DENYLIST
            | CMD_ADMIN_ADD_DENYLIST
            | CMD_ADMIN_DEL_DENYLIST
            | CMD_ADMIN_ACL_UNBLOCK
            | CMD_ADMIN_GET_OPT_FLAGS
            | CMD_ADMIN_SET_OPT_FLAGS
            | CMD_ADMIN_LIST_ADMINS
            | CMD_ADMIN_ADD_ADMIN
            | CMD_ADMIN_DEL_ADMIN
            | CMD_ADMIN_LIST_OPERS_V2
            | CMD_ADMIN_ADD_OPER_RECORD
            | CMD_ADMIN_DEL_OPER_RECORD
            | CMD_ADMIN_ADD_USERMASK
            | CMD_ADMIN_DEL_USERMASK
            | CMD_ADMIN_SET_USERKEY
            | CMD_ADMIN_MATCH
            | CMD_ADMIN_USER_ACCESS
            | CMD_ADMIN_LIST_CHANNELS
            | CMD_ADMIN_ADD_CHANNEL
            | CMD_ADMIN_DEL_CHANNEL
            | CMD_ADMIN_OP_USER
            | CMD_ADMIN_INVITE_USER
            | CMD_ADMIN_KICK_USER
            | CMD_ADMIN_CHAN_MODE
            | CMD_ADMIN_CHAN_SET
            | CMD_ADMIN_BAN
            | CMD_ADMIN_NET_SET
            | CMD_ADMIN_POOL
            | CMD_ADMIN_NETWORK
            | CMD_ADMIN_SET_SSH
            | CMD_ADMIN_UPGRADE_NET
            | CMD_ADMIN_UPGRADE_STATUS
    )
}

fn upgrade_status_cmd(state: &mut HubState, ci: usize, payload: &str) -> bool {
    // "releases[|bot_ver|hub_ver|sel]": what the console's `upgrade releases`
    // offers to pick from — the verified release manifests of both products
    // and the nodes a selective run could name — plus, when targets are
    // given, the path an `upgrade start` would take to them.  Read-only;
    // allowed during a run.
    let lower = payload.get(..8).map(str::to_ascii_lowercase);
    if lower.as_deref() == Some("releases") && (payload.len() == 8 || payload.as_bytes()[8] == b'|')
    {
        crate::update::manifest_cache_clear();
        let mut r = Reply::new();
        upgrade::releases(state, payload, &mut r);
        return send_reply(state, ci, &mut r);
    }
    // "history": the runs kept; "history|<id or prefix>": one with its nodes.
    if payload == "history" {
        let mut r = Reply::new();
        r.ok("upg.history");
        r.kvi("keep", crate::uhist::keep(state) as i64);
        crate::uhist::reply_runs(state, &mut r);
        return send_reply(state, ci, &mut r);
    }
    if let Some(pfx) = payload.strip_prefix("history|") {
        let mut r = Reply::new();
        return match crate::uhist::reply_one(state, pfx, &mut r) {
            Ok(()) => send_reply(state, ci, &mut r),
            Err(crate::uhist::RunMiss::Unreadable) => {
                crate::hlog_warning!("[UPGRADE] kept history run {pfx} does not read back\n");
                admin_err(
                    state,
                    ci,
                    "upg.run.unreadable",
                    "that run is kept, but its record does not read back",
                    Some("upgrade history"),
                )
            }
            Err(crate::uhist::RunMiss::Ambiguous) => admin_err(
                state,
                ci,
                "upg.run.ambiguous",
                "more than one run starts with that",
                Some("upgrade history"),
            ),
            Err(crate::uhist::RunMiss::Unknown) => admin_err(
                state,
                ci,
                "upg.run.unknown",
                "no such run kept",
                Some("upgrade history"),
            ),
        };
    }
    // "keep|<n>": how many runs every hub keeps (hs|upgradehistory).
    if let Some(n) = payload.strip_prefix("keep|") {
        let Some(n) = parse_uint(n, MAX_UPGRADE_HISTORY as u64).filter(|&v| v >= 1) else {
            return admin_err(
                state,
                ci,
                "upg.bad_keep",
                "keep takes a number from 1 to 20",
                Some("upgrade keep <n>"),
            );
        };
        let old = crate::uhist::keep(state) as i64;
        crate::revoke::gsetting_set(state, "upgradehistory", n as i32);
        if let Some(line) = crate::revoke::gsetting_format(state, "upgradehistory") {
            mesh::broadcast_sync_to_peers(state, &line, -1);
        }
        let mut r = Reply::new();
        r.ok("upg.keep");
        r.kvi("old", old);
        r.kvi("new", n as i64);
        r.kvi("peers", linked_peer_count(state));
        return send_reply(state, ci, &mut r);
    }
    // A payload of "abort" stops a run in flight and rolls the mesh back, and
    // stops a multi-step upgrade for good — here, and (flooded) on the hub
    // driving it if that is another one.
    // A plan on hold, wherever its driver is.
    if payload.eq_ignore_ascii_case("continue") {
        if !upgrade::plan_continue_cmd(state) {
            return admin_err(
                state,
                ci,
                "upg.not_held",
                "no upgrade is on hold",
                Some("upgrade status"),
            );
        }
        let mut r = Reply::new();
        r.ok("upg.continued");
        return send_reply(state, ci, &mut r);
    }
    if payload.eq_ignore_ascii_case("abort") {
        let run = state.upgrade.active;
        let plan = state.plan.active;
        let (step, steps) = (state.plan.step as i64 + 1, state.plan.steps() as i64);
        let moved = state
            .upgrade
            .nodes
            .iter()
            .filter(|n| {
                matches!(
                    n.state,
                    crate::state::UpgradeNodeState::Done
                        | crate::state::UpgradeNodeState::Committed
                )
            })
            .count() as i64;
        let mut moved = if run { moved } else { 0 };
        let id = if run {
            state.upgrade.id.clone()
        } else {
            String::new()
        };
        let admin_fd = state.clients[ci].fd;
        // Only the nodes that had moved and were sent an ABORT are "rolling
        // back": a node behind a lost link got none, a node still staging has
        // nothing to undo, and no node has reported yet.
        if run {
            moved = upgrade::abort(state, "aborted by admin") as i64;
        } else {
            upgrade::cancel_own_wait(state, crate::cstr::now(), "aborted by admin");
        }
        if state.plan.active {
            upgrade::plan_stop(
                state,
                &format!("aborted by admin before step {step}/{steps}"),
            );
        }
        let told = upgrade::cancel_flood(state);
        upgrade::plan_cancelled(state, crate::cstr::now());
        upgrade::start_wait_cancel(state, 0);
        let Some(ci) = refind(state, admin_fd) else {
            return false;
        };
        let mut r = Reply::new();
        if !run && !plan {
            // Nothing here; whatever runs elsewhere has been told to stop.
            r.ok("upg.abort_sent");
            r.kvi("peers", told);
            return send_reply(state, ci, &mut r);
        }
        r.ok("upg.aborted");
        opt(&mut r, "id", &id);
        r.kvi("rolled_back", moved);
        if plan {
            r.kvi("step", step);
            r.kvi("steps", steps);
        }
        r.kvi("peers", told);
        return send_reply(state, ci, &mut r);
    }
    // "forget" drops the roll-up plan a finished run left behind, here and
    // (flooded) on every other hub.
    if payload.eq_ignore_ascii_case("forget") {
        if state.upgrade.active || upgrade::config_frozen(state) {
            return admin_err(
                state,
                ci,
                "upg.running",
                "an upgrade is running: the plan is kept until it ends",
                Some("upgrade abort"),
            );
        }
        let had = state.rollup.have_plan;
        let (had_bot, had_hub) = if had {
            (state.rollup.target.clone(), state.rollup.hub_target.clone())
        } else {
            (String::new(), String::new())
        };
        upgrade::rollup_forget(state, "forgotten by admin");
        let id = opflow::generate_request_id();
        opflow::forward_seen_check_and_add(state, &id);
        let fwd = format!("{id}|{}", now());
        let mut told = 0;
        for cj in state.peer_clients() {
            if queue::send_urgent(&mut state.clients[cj], CMD_UPGRADE_FORGET, &fwd) {
                told += 1;
            }
        }
        let mut r = Reply::new();
        r.ok("upg.forgotten");
        r.kvb("had", had);
        opt(&mut r, "bot_ver", &had_bot);
        opt(&mut r, "hub_ver", &had_hub);
        r.kvi("peers", told);
        return send_reply(state, ci, &mut r);
    }
    if !payload.is_empty() {
        return admin_err(
            state,
            ci,
            "upg.usage",
            "unknown upgrade request",
            Some("upgrade status · releases · history · keep · continue · abort · forget"),
        );
    }
    let mut r = Reply::new();
    upgrade::status(state, &mut r);
    send_reply(state, ci, &mut r)
}

/// Client load and the maintenance countdowns of CMD_ADMIN_STATS
/// (hub_maintenance), between the sync counters and the opcode rows.
fn stats_load(state: &HubState, r: &mut Reply) {
    // Presence v2 (presence2.rs), before the load record as in C.
    if let Some(p) = state.p2.as_ref() {
        r.rec("p2");
        r.kvi("ready", i64::from(p.ready));
        r.kvu("rx", p.c_rx);
        r.kvu("bad", p.c_rx_bad);
        r.kvu("tx", p.c_tx);
        r.kvu("deltas", p.c_deltas);
        r.kvu("snaps", p.c_snaps);
        r.kvu("held", p.c_held);
        r.kvu("pulls", p.c_pulls);
        r.kvu("relays", p.c_relays);
        r.kvu("miss", p.c_digest_miss);
        r.kvu("heals", p.c_heals);
        r.kvu("jumps", p.c_jumps);
        r.kvu("drops", p.c_purges);
        r.rec("p2d"); // G1 detail
        r.kvu("items", p.c_items);
        r.kvu("applied", p.c_dapplied);
        r.kvu("relays", p.c_drelays);
        r.kvu("snaps", p.c_dsnaps);
        r.kvu("complete", p.c_dsnap_ok);
        r.kvu("pulls", p.c_dpulls);
        r.kvu("digests", p.c_ddigests);
        r.kvu("keys", p.c_keys);
        r.kvu("heals", p.c_dheals);
        r.kvu("dups", p.c_ddups);
        r.kvu("stale", p.c_dstale);
        r.kvu("bad", p.c_dbad);
        r.kvu("storms", p.c_dstorms);
        r.kvu("views", p.c_dviews);
    }
    // 2.5.7 clock check: each linked hub's clock against ours (clock.rs).
    {
        let rf = crate::clock::refused(state);
        if rf.linked > 0 {
            r.rec("clock");
            r.kvb("refused", rf.refused);
            r.kvi("known", rf.known as i64);
            r.kvi("linked", rf.linked as i64);
            if rf.known > 0 {
                r.kvi("mid_ms", rf.mid_ms);
            }
            for (ci, c) in state.clients.iter().enumerate() {
                if c.typ != ClientType::Hub || !crate::presence2::digest_keepalive(state, c) {
                    continue;
                }
                r.rec("skew");
                r.kv("who", &state.who_client(ci));
                r.kvb("known", c.skew.known);
                r.kvi("samples", c.skew.n as i64);
                if c.skew.known {
                    r.kvi("ms", c.skew.med_ms);
                }
                r.kvb("warn", c.skew.warned);
            }
        }
    }
    let t = now();
    let (mut bots, mut peers, mut consoles, mut authing) = (0i64, 0i64, 0i64, 0i64);
    for c in &state.clients {
        match (c.typ, c.authenticated) {
            (ClientType::Bot, true) => bots += 1,
            (ClientType::Hub, true) => peers += 1,
            (ClientType::Admin, true) => consoles += 1,
            _ => authing += 1,
        }
    }
    r.rec("load");
    r.kvi("clients", state.clients.len() as i64);
    r.kvi("bots", bots);
    r.kvi("peers", peers);
    r.kvi("consoles", consoles);
    r.kvi("authing", authing);
    r.kvi("dirty", i64::from(state.config_dirty));
    let tm = &state.timers;
    stats_timer(r, "gossip", 300, tm.last_mesh_gossip, t);
    stats_timer(
        r,
        "entropy",
        MESH_ANTI_ENTROPY_INTERVAL,
        tm.last_anti_entropy,
        t,
    );
    stats_timer(r, "scan", 5, tm.last_client_scan, t);
    stats_timer(r, "ipclean", 300, tm.last_ip_cleanup, t);
    stats_timer(r, "peers", PEER_RECONNECT_INTERVAL, tm.last_peer_check, t);
    let purge = if state.purge_days_setting > 0 && tm.last_purge > 0 {
        tm.last_purge
    } else {
        -1
    };
    stats_timer(r, "purge", 86400, purge, t);
    if let Some(p) = state.p2.as_ref() {
        // Presence v2 keeps its own monotonic milliseconds.
        let mono = crate::presence2::now_ms();
        let due = |next: i64| t + (next - mono + 999).div_euclid(1000);
        stats_timer_due(
            r,
            "p2digest",
            crate::presence2::P2_DIGEST_MS / 1000,
            due(p.next_digest_ms),
            t,
        );
        stats_timer_due(
            r,
            "p2record",
            crate::presence2::P2_FULL_EVERY_MS / 1000,
            due(p.next_full_ms),
            t,
        );
    }
    stats_timer(r, "bansweep", BAN_SWEEP_INTERVAL, state.bans_swept_at, t);
    stats_timer_due(
        r,
        "cron",
        CRON_CHECK_SECS as i64,
        crate::update::cron_next() as i64,
        t,
    );
    let tidy = crate::update::tidy_due(&state.executable_path);
    if tidy > 0 {
        stats_timer_due(r, "tidy", HUB_UPGRADE_TIDY_SECS, tidy, t);
    }
}

/// The same for a job that keeps the time of its next run (`due`, 0 = now).
fn stats_timer_due(r: &mut Reply, name: &str, every: i64, due: i64, t: i64) {
    r.rec("timer");
    r.kv("name", name);
    r.kvi("every", every);
    r.kvi("in", (due - t).clamp(0, every));
}

/// One "timer" record: seconds until the next run of a job that runs every
/// `every` s and last ran at `last` (-1 = off).
fn stats_timer(r: &mut Reply, name: &str, every: i64, last: i64, t: i64) {
    r.rec("timer");
    r.kv("name", name);
    r.kvi("every", every);
    if last < 0 {
        r.kv("in", "off");
        return;
    }
    let left = if last > 0 { every - (t - last) } else { every };
    r.kvi("in", left.max(0));
}

/// upgrade start (CMD_ADMIN_UPGRADE_NET).  `roll_called`: the hubs have just
/// answered a roll call, so the gate is passed.
pub(crate) fn upgrade_start(
    state: &mut HubState,
    ci: usize,
    payload: &str,
    roll_called: bool,
) -> bool {
    // Payload: target_ver|variant|kind|min_from|base|hub_ver|hub_base
    // |sel — everything past the version is optional ("" = let each
    // node decide).  target_ver is the bots' (ircbot-releases);
    // hub_ver is the hubs' own (irchub-releases), and an empty hub_ver
    // leaves every hub where it is.  The two base slots are no longer
    // read: every node fetches from its own compiled-in root, the only
    // tree its pinned key verifies.  Only the last field — the
    // selection ("" = whole network), comma-separated
    // name-or-uuid[=c|rs] tokens — is a tail.
    // wire_field: a field that does not fit its buffer reads as ""
    let caps = [64, 8, 8, 64, 512, 64, 512];
    let fld: Vec<String> = (0..7)
        .map(|i| wire_field(payload, i, caps[i]).unwrap_or_default())
        .collect();
    let sel = wire_tail(payload, 7, MAX_UPGRADE_SELECT * 80).unwrap_or_default();
    let at = |i: usize| {
        if i == 7 {
            sel.as_str()
        } else {
            fld[i].as_str()
        }
    };
    // One upgrade at a time, mesh-wide: every hub holds the copy of the one in
    // flight, between its steps and on hold too, when no freeze says so.
    if state.splan.active && state.splan.driver != state.hub_uuid {
        let why = format!(
            "an upgrade to {} driven by {} is in progress",
            state.splan.bot_target,
            state.who('h', &state.splan.driver)
        );
        return admin_err(
            state,
            ci,
            "upg.busy",
            &why,
            Some("upgrade status; upgrade abort stops it"),
        );
    }
    // An upgrade starts with every hub present.  One that drops later is the
    // plan's business: every hub already holds it.  The hubs are asked (a roll
    // call); the console is answered once they have, or ROLLCALL_WAIT ran out.
    if !state.upgrade.active && !state.plan.active && !roll_called {
        if state.upg_start_wait.active {
            return admin_err(
                state,
                ci,
                "upg.busy",
                "another upgrade start is asking the hubs",
                Some("start again in a few seconds"),
            );
        }
        if payload.len() < MAX_UPGRADE_SELECT * 80 + 512
            && let Some(rc) = crate::rollcall::begin(state, crate::state::RollcallPurpose::Start)
        {
            state.upg_start_wait = crate::state::UpgStartWait {
                active: true,
                rc,
                admin_fd: state.clients[ci].fd,
                admin_serial: state.clients[ci].conn_serial,
                asked: crate::cstr::now(),
                payload: payload.to_string(),
            };
            return true;
        }
        // No roll call possible (a peer that never linked, a full table): the
        // gossip decides.
        let gone = upgrade::hubs_missing(state);
        if !gone.is_empty() {
            let why = format!(
                "{} hub{} not linked: {}",
                gone.len(),
                if gone.len() == 1 { "" } else { "s" },
                gone.join(", ")
            );
            return admin_err(
                state,
                ci,
                "upg.hubs_missing",
                &why,
                Some("bring it back, or remove it with hub del; then start again"),
            );
        }
    }
    let fd = state.clients[ci].fd;
    let msg = upgrade::plan_begin(
        state,
        fd,
        &upgrade::StartArgs {
            target_ver: at(0),
            variant: at(1),
            kind: at(2),
            min_from: at(3),
            hub_ver: at(5),
            sel: at(7),
        },
    );
    let Some(ci) = refind(state, fd) else {
        return false;
    };
    if !msg.starts_with("OK") {
        return admin_err(
            state,
            ci,
            "upg.refused",
            msg.strip_prefix("ERROR: ").unwrap_or(&msg),
            Some("upgrade status · upgrade releases"),
        );
    }
    let u = &state.upgrade;
    let bots = u
        .nodes
        .iter()
        .filter(|n| n.kind == crate::state::UpgradeNodeKind::Bot)
        .count() as i64;
    let hubs = u
        .nodes
        .iter()
        .filter(|n| n.kind == crate::state::UpgradeNodeKind::PeerHub)
        .count() as i64;
    let mut r = Reply::new();
    r.ok("upg.started");
    r.kv("id", &u.id);
    r.kv("bot_ver", &u.target_ver);
    opt(&mut r, "hub_ver", &u.hub_ver);
    r.kvi("selected", u.select.len() as i64);
    r.kvi("bots", bots);
    r.kvi("peers", hubs);
    let pl = &state.plan;
    if pl.active && pl.run_id == u.id {
        r.kvi("step", pl.step as i64 + 1);
        r.kvi("steps", pl.steps() as i64);
        r.kv("bot_final", &pl.bot_target);
        opt(&mut r, "hub_final", &pl.hub_target);
    }
    send_reply(state, ci, &mut r)
}

/// handle_admin_command().
///
/// `payload` is the NUL-terminated text for the text opcodes; `raw` and
/// `raw_len` are the bytes the frame actually carried, for the binary ones (a
/// log level of 0 is the byte 0x00, and a log size with a zero byte has
/// strlen < its real length).
pub fn handle_admin_command(
    state: &mut HubState,
    ci: usize,
    cmd: u8,
    payload: &str,
    raw: &[u8],
    raw_len: usize,
) -> bool {
    // Admin flags (plan R4): checked here for every opcode, whatever the
    // console already checked, and first (as the C hub: an admin without the
    // flag is told so whatever the config's state).  An admin whose record is
    // gone runs views only.
    let me = admin_of_client(state, ci);
    if let Some(need) = admin_flag_needed(state, me, cmd, payload)
        && !me.is_some_and(|m| access::user_has_flag(state, &state.user_records[m].uuid, need))
    {
        crate::hlog_warning!(
            "[ADMIN] {} refused 0x{:02x}: needs +{}\n",
            state.who_client(ci),
            cmd,
            need
        );
        let msg = format!("this needs +{need} ({})", admin_flag_word(need));
        return admin_err(
            state,
            ci,
            "user.no_flag",
            &msg,
            Some(if need == 'a' {
                "ask a full admin (+a)"
            } else {
                "ask a full admin (+a) for the flag"
            }),
        );
    }

    // Task 6: an upgrade run holds the config still.  One gate here covers
    // every mutator rather than a check inside each; queries and the opt-flag
    // command itself stay available (the latter is how a stuck freeze is
    // lifted by hand).
    if upgrade::config_frozen(state)
        && upgrade::admin_cmd_mutates_config(cmd)
        && mf_payload_mutates(cmd, payload)
    {
        crate::hlog_warning!(
            "[UPGRADE] Refused admin command 0x{:02x}: config frozen\n",
            cmd
        );
        return admin_err(
            state,
            ci,
            "config.frozen",
            "the config is frozen while an upgrade runs",
            Some("upgrade status; a stale freeze is lifted with option set"),
        );
    }

    // 2.5.7: a clock off from most linked hubs refuses the changes that carry
    // a replicated stamp (clock_gated_cmd), with the reason and the fix.
    if clock_gated_cmd(cmd, payload) {
        let rf = crate::clock::refused(state);
        if rf.refused {
            // the peers' view of us: its negative
            let sp = crate::clock::span_text(rf.mid_ms);
            crate::hlog_warning!(
                "[CLOCK] Refused admin command 0x{:02x}: this hub's clock is off\n",
                cmd
            );
            let msg = format!(
                "this hub's clock is about {sp} {} the hubs it is linked to ({} of {} measured, \
                 most off by more than {} s): a change made now would carry a time they refuse \
                 or ignore",
                if rf.mid_ms > 0 { "behind" } else { "ahead of" },
                rf.known,
                rf.linked,
                SKEW_REFUSE_MS / 1000
            );
            return admin_err(
                state,
                ci,
                "clock.skew",
                &msg,
                Some(
                    "set this host's clock (ntp/chrony), then retry; views, hub settings, hub \
                     and network commands and upgrade abort still work",
                ),
            );
        }
    }

    match cmd {
        CMD_ADMIN_UPGRADE_NET => {
            // an admin's start/preview reads the releases as they are now
            crate::update::manifest_cache_clear();
            upgrade_start(state, ci, payload, false)
        }

        CMD_ADMIN_UPGRADE_STATUS => upgrade_status_cmd(state, ci, payload),

        CMD_ADMIN_LIST_SUMMARY => {
            let mut r = Reply::new();
            r.ok("bot.summary");
            r.kvi(
                "total",
                state.bots.iter().filter(|b| b.is_active).count() as i64,
            );
            for b in state.bots.iter().filter(|b| b.is_active) {
                r.rec("bot");
                r.kv("uuid", &b.uuid);
                if let Some(n) = b.entry("n") {
                    opt(&mut r, "nick", &n.value);
                }
            }
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_LIST_REVOKED => {
            // bot revoked: every deleted bot that is wiped if it ever connects.
            let mut r = Reply::new();
            r.ok("bot.revoked");
            r.kvi("count", state.revoked.len() as i64);
            r.kvi("max", MAX_REVOKED as i64);
            for rv in &state.revoked {
                r.rec("revoked");
                r.kv("uuid", &rv.uuid);
                opt(&mut r, "nick", &rv.nick);
                r.kvi("deleted", rv.del_ts);
                r.kvi("wiped", rv.wiped_ts);
            }
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_LIST_FULL => list_full(state, ci, payload),

        CMD_ADMIN_REKEY_BOT => {
            // v3: per-bot independent keys.  Only the bot can rekey — it owns
            // its private key.  The bot's 'rekey' admin command regenerates
            // the keypair locally and pushes the new PUBLIC key to us over
            // its authenticated session (we store it as the bot's 'pub' entry
            // and fan it out to peers via auto-sync).  We deliberately do NOT
            // disconnect the bot here: it needs that active session to push
            // the new pub, and it reconnects itself with the new key as the
            // final step of 'rekey'.  The console prints the steps; the
            // record says only which bot and its state.
            if payload.is_empty() {
                return admin_err(
                    state,
                    ci,
                    "bot.usage",
                    "say which bot",
                    Some("bot rekey <uuid>"),
                );
            }
            let b = bot_by_uuid(state, payload).filter(|&i| state.bots[i].is_active);
            let online = bot_online(state, payload);
            if b.is_none() && !online {
                return admin_err(
                    state,
                    ci,
                    "bot.not_found",
                    "no registered bot has that uuid",
                    Some("bot list"),
                );
            }
            let mut r = Reply::new();
            r.ok("bot.rekey_howto");
            r.kv("uuid", payload);
            if let Some(b) = b
                && let Some(n) = state.bots[b].entry("n")
            {
                opt(&mut r, "nick", &n.value);
            }
            r.kvb("online", online);
            r.kvb("local", local_bot_client(state, payload).is_some());
            if let Some(b) = b
                && let Some(p) = state.bots[b].entry("pub")
                && !p.value.is_empty()
            {
                r.kv("fp", &crypto::key_fingerprint_b64(&p.value));
            }
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_FLOOD => admin_flood(state, ci, payload),

        CMD_ADMIN_BOT_RESYNC => {
            // bot resync <nick|uuid|all>: a full config push, here and on
            // every hub.
            if payload.is_empty() {
                return admin_err(
                    state,
                    ci,
                    "bot.usage",
                    "say which bot",
                    Some("bot resync <nick|uuid|all>"),
                );
            }
            let all = payload.eq_ignore_ascii_case("all");
            let mut target = "*".to_string();
            let mut nick = String::new();
            if !all {
                let mut hit = bot_by_uuid(state, payload).filter(|&i| state.bots[i].is_active);
                let mut matches = usize::from(hit.is_some());
                if hit.is_none() {
                    for (i, b) in state.bots.iter().enumerate() {
                        if b.is_active
                            && b.entry("n")
                                .is_some_and(|n| n.value.eq_ignore_ascii_case(payload))
                        {
                            if hit.is_none() {
                                hit = Some(i);
                            }
                            matches += 1;
                        }
                    }
                }
                let Some(h) = hit else {
                    return admin_err(
                        state,
                        ci,
                        "bot.not_found",
                        "no registered bot has that nick or uuid",
                        Some("bot list"),
                    );
                };
                if matches > 1 {
                    return admin_err(
                        state,
                        ci,
                        "bot.ambiguous",
                        "more than one bot has that nick",
                        Some("bot resync <uuid>"),
                    );
                }
                target = state.bots[h].uuid.clone();
                nick = presence::bot_nick_from_config(state, &target);
            }
            let admin_fd = state.clients[ci].fd;
            let (matched, here) = client::cfg_resync_local(state, &target);
            let id = opflow::generate_request_id();
            opflow::forward_seen_check_and_add(state, &id);
            let fwd = format!("{id}|{}|{target}", crate::cstr::now());
            // A bot connected here needs no other hub; all, or one elsewhere, floods.
            let told = if all || matched == 0 {
                client::cfg_resync_flood(state, None, &fwd)
            } else {
                0
            };
            crate::hlog_info!(
                "[ADMIN] Resync {}: full config queued to {here} bot(s) here, {told} hub(s) asked\n",
                if all { "all bots" } else { target.as_str() }
            );
            let Some(ci) = refind(state, admin_fd) else {
                return false;
            };
            if !all && matched > 0 && here == 0 {
                return admin_err(
                    state,
                    ci,
                    "bot.resync_not_queued",
                    "the bot is on this hub, but no config could be queued to it now",
                    Some("try again in a few seconds"),
                );
            }
            let mut r = Reply::new();
            r.ok("bot.resync");
            r.kv("uuid", if all { "all" } else { &target });
            opt(&mut r, "nick", &nick);
            r.kvi("here", here);
            r.kvi("hubs", told);
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_BOT_MOVE => admin_bot_move(state, ci, payload),

        CMD_ADMIN_DEL => {
            if payload.is_empty() {
                return admin_err(
                    state,
                    ci,
                    "bot.usage",
                    "say which bot",
                    Some("bot del <uuid>"),
                );
            }
            let nick = presence::bot_nick_from_config(state, payload);
            let admin_fd = state.clients[ci].fd;
            // Taken from the target's own session, before the delete retires it.
            let was_online = bot_session_here(state, payload);
            let Some(del_ts) = storage::delete(state, payload) else {
                return admin_err(
                    state,
                    ci,
                    "bot.not_found",
                    "no registered bot has that uuid",
                    Some("bot list"),
                );
            };
            // The tombstone put it on the revoke list (storage::update_entry).
            // Connected here: told to wipe its config and exit; a hub that
            // holds it does the same when this delete reaches it.
            auth::retire_revoked_bots(state);
            // Peers store the same tombstone (same stamp); every bot gets a
            // config that no longer lists the deleted bot and ends in the T|
            // marker, so it drops the bot from its trusted list (no more ~B2
            // or op grants).
            let mut sync = format!("b|{payload}|d|1|{del_ts}\n");
            if let Some(rv) = crate::revoke::find(state, payload) {
                sync.push_str(&crate::revoke::format(rv));
            }
            mesh::broadcast_sync_to_peers(state, &sync, -1);
            client::broadcast_config_to_bots(state, &sync);
            let Some(ci) = refind(state, admin_fd) else {
                return false;
            };
            let mut r = Reply::new();
            r.ok("bot.deleted");
            r.kv("uuid", payload);
            opt(&mut r, "nick", &nick);
            r.kvb("was_online", was_online);
            r.kvi("peers", linked_peer_count(state));
            r.kvi("bots", local_bot_count(state));
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_SYNC_MESH => {
            let full_sync = mesh::generate_sync_packet(state);
            let ok_fds = mesh::broadcast_sync_report(state, &full_sync, -1);
            let records = full_sync.bytes().filter(|&b| b == b'\n').count() as i64;
            let mut r = Reply::new();
            r.ok("mesh.synced");
            r.kvi("peers", linked_peer_count(state));
            r.kvi("records", records);
            r.kvi("bytes", full_sync.len() as i64);
            for (i, p) in state.peers.iter().enumerate() {
                r.rec("peer");
                r.kvi("n", i as i64 + 1);
                opt(&mut r, "uuid", &p.uuid);
                opt(&mut r, "name", &p.friendly_name);
                let sent =
                    peer_client(state, p).is_some_and(|c| ok_fds.contains(&state.clients[c].fd));
                r.kvb("sent", sent);
            }
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_CREATE_BOT => create_bot(state, ci, payload),
        CMD_ADMIN_REGEN_KEYS => regen_keys(state, ci),
        CMD_ADMIN_GET_PUBKEY => hub_show(state, ci),
        CMD_ADMIN_SET_PUBKEY => set_pubkey(state, ci, payload),

        CMD_ADMIN_ADD_PEER => add_peer(state, ci, payload),
        CMD_ADMIN_DEL_PEER => del_peer(state, ci, payload),
        CMD_ADMIN_SET_PEER_PUBKEY => set_peer_pubkey(state, ci, payload),
        CMD_ADMIN_SET_PEER_ADDR => set_peer_addr(state, ci, payload),
        CMD_ADMIN_LIST_PEERS => list_peers(state, ci, payload),
        CMD_ADMIN_PEER_REFS => peer_refs(state, ci, payload),

        CMD_ADMIN_LIST_CHANNELS => list_channels(state, ci, payload),
        CMD_ADMIN_ADD_CHANNEL => add_channel(state, ci, payload),
        CMD_ADMIN_DEL_CHANNEL => del_channel(state, ci, payload),
        CMD_ADMIN_CHAN_MODE => admin_chan_mode(state, ci, payload),
        CMD_ADMIN_CHAN_SET => admin_chan_set(state, ci, payload),
        CMD_ADMIN_BAN => admin_ban(state, ci, payload),
        CMD_ADMIN_POOL => admin_pool(state, ci, payload),
        CMD_ADMIN_NETWORK => admin_network(state, ci, payload),
        CMD_ADMIN_NET_SET => admin_net_set(state, ci, payload),
        CMD_ADMIN_SET_SSH => admin_set_ssh(state, ci, payload),

        CMD_ADMIN_OP_USER => {
            let Some((nick, channel)) = admin_nick_chan(payload) else {
                return admin_err(
                    state,
                    ci,
                    "channel.usage",
                    "say which channel and nick",
                    Some("channel op <#chan> <nick>"),
                );
            };
            let admin_fd = state.clients[ci].fd;
            // One bot does it (CMD_CHAN_PROBE); the answer goes out when the
            // election ends.
            if crate::elect::start(
                state,
                "op",
                &channel,
                "ADMIN",
                &nick,
                "",
                Some((admin_fd, state.clients[ci].conn_serial)),
            )
            .is_some()
            {
                return true;
            }
            admin_err(
                state,
                ci,
                "channel.busy",
                "too many channel requests in flight",
                Some("try again in a few seconds"),
            )
        }

        CMD_CHAN_WHO => {
            // #chan: one bot in the channel reports its topic, modes and
            // members (election kind "who"; no ops needed).  Read-only: no
            // flag.
            let channel = wire_field(payload, 0, MAX_CHAN).unwrap_or_default();
            if payload.is_empty() || !chan_name_valid(&channel) {
                return admin_err(
                    state,
                    ci,
                    "channel.usage",
                    "say which channel",
                    Some("channel who <#chan>"),
                );
            }
            let live = chan_entry(state, &channel).is_some_and(|i| {
                mesh::parse_global_channel_value(&state.global_entries[i].value)
                    .is_some_and(|(_, _, _, op)| op != "del")
            });
            if !live {
                let m = format!("{} is not a managed channel", trunc_string(&channel, 65));
                return admin_err(state, ci, "channel.not_found", &m, Some("channel list"));
            }
            let admin_fd = state.clients[ci].fd;
            if crate::elect::start(
                state,
                "who",
                &channel,
                "ADMIN",
                "",
                "",
                Some((admin_fd, state.clients[ci].conn_serial)),
            )
            .is_some()
            {
                return true;
            }
            admin_err(
                state,
                ci,
                "channel.busy",
                "too many channel requests in flight",
                Some("try again in a few seconds"),
            )
        }

        CMD_ADMIN_KICK_USER => {
            // nick|#chan|reason: one opped bot kicks (election kind "kick",
            // the reason in the hostmask slot).  The bot refuses a bot or an
            // authorised member (fail|protected) and a nick not in the channel
            // (fail|absent).
            let nick = wire_field(payload, 0, MAX_NICK).unwrap_or_default();
            let channel = wire_field(payload, 1, MAX_CHAN).unwrap_or_default();
            let bad = nick.is_empty()
                || !chan_name_valid(&channel)
                || nick.bytes().any(|b| b <= 0x20 || b == 0x7f);
            if bad {
                return admin_err(
                    state,
                    ci,
                    "channel.usage",
                    "say which channel and nick",
                    Some("channel kick <#chan> <nick> [reason]"),
                );
            }
            let mut reason = String::new();
            if mf_field_count(payload) > 2 {
                match wire_tail(payload, 2, BAN_REASON_MAX + 8) {
                    Some(t) if t.len() <= BAN_REASON_MAX && !t.contains('|') => reason = t,
                    _ => {
                        return admin_err(
                            state,
                            ci,
                            "channel.bad_reason",
                            "a kick reason is at most 120 bytes and has no '|'",
                            None,
                        );
                    }
                }
            }
            let reason: String = reason
                .chars()
                .map(|c| {
                    if (c as u32) < 0x20 || c as u32 == 0x7f {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            let admin_fd = state.clients[ci].fd;
            if crate::elect::start(
                state,
                "kick",
                &channel,
                "ADMIN",
                &nick,
                &reason,
                Some((admin_fd, state.clients[ci].conn_serial)),
            )
            .is_some()
            {
                return true;
            }
            admin_err(
                state,
                ci,
                "channel.busy",
                "too many channel requests in flight",
                Some("try again in a few seconds"),
            )
        }

        CMD_ADMIN_INVITE_USER => {
            let Some((nick, channel)) = admin_nick_chan(payload) else {
                return admin_err(
                    state,
                    ci,
                    "channel.usage",
                    "say which channel and nick",
                    Some("channel invite <#chan> <nick>"),
                );
            };
            let admin_fd = state.clients[ci].fd;
            if crate::elect::start(
                state,
                "invite",
                &channel,
                "ADMIN",
                &nick,
                "",
                Some((admin_fd, state.clients[ci].conn_serial)),
            )
            .is_some()
            {
                return true;
            }
            admin_err(
                state,
                ci,
                "channel.busy",
                "too many channel requests in flight",
                Some("try again in a few seconds"),
            )
        }

        CMD_ADMIN_PURGE_TOMBSTONES => {
            // Payload: "immediate" -> cutoff 0 (purge all); "<N>" days ->
            // cutoff = now - N*86400.  Fail closed: only "immediate" purges
            // everything; a payload that is not a whole number of days >= 1
            // is refused.
            let t = now();
            let mut cutoff = 0i64;
            let mut days = 0u64;
            if payload != "immediate" {
                let Some(udays) = parse_uint(payload, 36500).filter(|&d| d != 0) else {
                    return admin_err(
                        state,
                        ci,
                        "tomb.bad_arg",
                        "purge takes now or a number of days of at least 1",
                        Some("hub purge <now|days>"),
                    );
                };
                cutoff = (t - (udays as i64) * 86400).max(1); // 0 means everything, a negative one a malformed PURGE|
                days = udays;
            }
            let admin_fd = state.clients[ci].fd;
            let mut tombs = Reply::new();
            let purged_count = mesh::execute_purge(state, cutoff, Some(&mut tombs));
            let sent = mesh::broadcast_purge(state, cutoff);
            let Some(ci) = refind(state, admin_fd) else {
                return false;
            };
            let Some(sent) = sent else {
                let m = format!(
                    "purged {purged_count} tombstones here, but the purge could not be sent to peers"
                );
                return admin_err(state, ci, "tomb.not_sent", &m, None);
            };
            let mut r = Reply::new();
            r.ok("tomb.purged");
            r.kvi("count", i64::from(purged_count));
            r.kvi("days", days as i64);
            r.kvi("peers", i64::from(sent.linked));
            r.kvi("queued", i64::from(sent.queued));
            r.kvi("held", i64::from(sent.held));
            if sent.queued + sent.held < sent.linked {
                crate::hlog_warning!(
                    "[PURGE] Purge reached {} of {} linked hub(s); {} wait for their version, {} could not be queued\n",
                    sent.queued,
                    sent.linked,
                    sent.held,
                    sent.linked - sent.queued - sent.held
                );
            }
            // the tomb| records the purge collected, after the result line
            let mut all = r.text().to_string();
            let t = tombs.text();
            if !t.is_empty() {
                all.push('\n');
                all.push_str(t);
            }
            resp(state, ci, &all)
        }

        CMD_ADMIN_SET_PURGE_DAYS => {
            let Some(udays) = parse_uint(payload, 36500).filter(|_| !payload.is_empty()) else {
                return admin_err(
                    state,
                    ci,
                    "hub.bad_days",
                    "autopurge takes a whole number of days (0 = off)",
                    Some("hub set autopurge <days|0>"),
                );
            };
            let old = state.purge_days_setting.to_string();
            // Mesh-wide (hs|autopurge): every hub purges on the same
            // schedule, the elected leader runs it.
            crate::revoke::gsetting_set(state, "autopurge", udays as i32); // 0 = disabled
            if let Some(line) = crate::revoke::gsetting_format(state, "autopurge") {
                mesh::broadcast_sync_to_peers(state, &line, -1);
            }
            let val = state.purge_days_setting.to_string();
            let peers = linked_peer_count(state);
            hub_set_reply(state, ci, "autopurge", Some(&old), &val, false, peers)
        }

        CMD_ADMIN_SET_BIND_IP => {
            if let Some(v) = payload.strip_prefix("6|") {
                // hub set bindip6 <v6|off>: this hub's second, IPv6-only
                // listener, next restart; never synced (2.5.5 H4).
                let canon6 = if v.eq_ignore_ascii_case("off") {
                    String::new()
                } else {
                    match crate::addr::ip_parse(v) {
                        Some((crate::addr::IpFam::V6, a)) if !crate::addr::ip6_mapped(&a) => {
                            crate::addr::ip_format(crate::addr::IpFam::V6, &a)
                        }
                        _ => {
                            return admin_err(
                                state,
                                ci,
                                "hub.bad_ip",
                                "not an IPv6 address",
                                Some("hub set bindip6 <v6 address|off>"),
                            );
                        }
                    }
                };
                let old6 = if state.bind_ip6.is_empty() {
                    "off".to_string()
                } else {
                    state.bind_ip6.clone()
                };
                state.bind_ip6 = canon6;
                state.config_dirty = true;
                let new6 = if state.bind_ip6.is_empty() {
                    "off".to_string()
                } else {
                    state.bind_ip6.clone()
                };
                return hub_set_reply(state, ci, "bindip6", Some(&old6), &new6, true, -1);
            }
            // 2.5.5 H4: an IPv4 or IPv6 literal ("::" = dual-stack), stored
            // in canonical text (a mapped ::ffff:a.b.c.d as a.b.c.d) so it
            // compares equal to listen_ip once the hub listens on it.
            let Some((_, canon)) = crate::addr::ip_canon(payload).filter(|_| !payload.is_empty())
            else {
                return admin_err(
                    state,
                    ci,
                    "hub.bad_ip",
                    "not an IPv4 or IPv6 address",
                    Some("hub set bindip <a.b.c.d|v6 address|::>"),
                );
            };
            let old = if state.bind_ip.is_empty() {
                "0.0.0.0".to_string()
            } else {
                state.bind_ip.clone()
            };
            state.bind_ip = trunc_string(&canon, 64);
            state.config_dirty = true;
            // hub-local: no sync line (no peer reads one, and it told every
            // peer our bind address), so no "synced to" either (review HL3-7)
            let v = state.bind_ip.clone();
            hub_set_reply(state, ci, "bindip", Some(&old), &v, true, -1)
        }

        CMD_ADMIN_SET_HUB_NAME => {
            // The name is written into '|'-separated config lines and sent
            // inside handshakes and ':'/','-separated gossip: a newline or
            // separator in it forged config records ("x|203.0.113.77|0"
            // became a denylist entry).
            if payload.is_empty() || !name_valid(payload) {
                return admin_err(
                    state,
                    ci,
                    "hub.bad_name",
                    "a hub name is 1-63 characters of A-Z a-z 0-9 . _ -",
                    None,
                );
            }
            let old = hub_display_name(state).to_string();
            state.hub_friendly_name = trunc_string(payload, 64);
            state.config_dirty = true;
            // Peers learn names from mesh-state gossip, not from sync lines;
            // gossip now.
            state.mesh_state_dirty = true;
            let v = state.hub_friendly_name.clone();
            let peers = linked_peer_count(state);
            hub_set_reply(state, ci, "name", Some(&old), &v, false, peers)
        }

        CMD_ADMIN_SET_BIND_PORT => {
            let port = parse_uint(payload, 65535).unwrap_or(0) as i32;
            if payload.is_empty() || port < 1 {
                return admin_err(state, ci, "hub.bad_port", "port must be 1-65535", None);
            }
            let old = state.port.to_string();
            state.port = port;
            state.config_dirty = true;
            // hub-local: no sync line, no "synced to" (review HL3-7)
            hub_set_reply(state, ci, "port", Some(&old), &port.to_string(), true, -1)
        }

        CMD_ADMIN_LIST_ALLOWLIST | CMD_ADMIN_LIST_DENYLIST => list_acl(state, ci),
        CMD_ADMIN_ADD_ALLOWLIST => ip_acl_change(state, ci, 'w', true, payload),
        CMD_ADMIN_DEL_ALLOWLIST => ip_acl_change(state, ci, 'w', false, payload),
        CMD_ADMIN_ADD_DENYLIST => ip_acl_change(state, ci, 'x', true, payload),
        CMD_ADMIN_DEL_DENYLIST => ip_acl_change(state, ci, 'x', false, payload),
        CMD_ADMIN_ACL_UNBLOCK => acl_unblock(state, ci, payload),

        CMD_ADMIN_SET_LOG_LEVEL => {
            // 1 byte: the file level.  2 bytes: <target><level>, target 0 =
            // the log file, 1 = the console log ring.  Level 0 is the byte
            // 0x00, so the frame length decides, never strlen.
            if !(raw_len == 1 || raw_len == 2 && raw[0] <= 1) {
                return admin_err(
                    state,
                    ci,
                    "log.bad_payload",
                    "invalid log level request",
                    Some("log set file|console <level>"),
                );
            }
            let ring = raw_len == 2 && raw[0] == 1;
            let level = i32::from(raw[raw_len - 1]).clamp(LOG_NONE, LOG_DEBUG);
            let old = if ring {
                state.console_log_level
            } else {
                state.log_level
            };
            if ring {
                state.console_log_level = level;
            } else {
                state.log_level = level;
            }
            state.config_dirty = true; // the level survives a restart
            crate::logging::set_levels(state.log_level, state.console_log_level);
            let mut r = Reply::new();
            r.ok("log.set");
            r.kv("setting", if ring { "console" } else { "file" });
            r.kvi("old", i64::from(old));
            r.kvi("value", i64::from(level));
            r.kv("file", HUB_LOG_FILE);
            r.kvi(
                "limit",
                if state.log_max_size > 0 {
                    state.log_max_size
                } else {
                    HUB_LOG_FILE_SIZE
                },
            );
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_SET_LOG_SIZE => {
            // Four raw bytes, network order: 10 MB is 00 A0 00 00.
            if raw_len != 4 {
                return admin_err(
                    state,
                    ci,
                    "log.bad_payload",
                    "invalid log size request",
                    Some("log set size <MB|nk|nb>"),
                );
            }
            let asked = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let size = i64::from(asked).clamp(HUB_LOG_SIZE_MIN, HUB_LOG_SIZE_MAX);
            let old = if state.log_max_size > 0 {
                state.log_max_size
            } else {
                HUB_LOG_FILE_SIZE
            };
            state.log_max_size = size;
            state.config_dirty = true; // log_size| survives a restart
            crate::logging::set_max_size(state.log_max_size);
            let mut r = Reply::new();
            r.ok("log.set");
            r.kv("setting", "size");
            r.kvi("old", old);
            r.kvi("value", state.log_max_size);
            r.kvu("asked", u64::from(asked));
            r.kvi("file_level", i64::from(state.log_level));
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_STATS => {
            // Read-only snapshot of the traffic counters; see
            // consts::CMD_ADMIN_STATS.
            let up = if state.hub_started > 0 {
                now() - state.hub_started
            } else {
                0
            };
            let mut r = Reply::new();
            crate::stats::report(
                up,
                &mut r,
                crate::pool::counts(state),
                crate::elect::in_flight(state),
                |r| stats_load(state, r),
            );
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_GET_OPT_FLAGS => {
            let mut r = Reply::new();
            r.ok("option.list");
            r.kv("flags", &state.opt_flags);
            if state.opt_flags_ts > 0 {
                r.kvi("ts", state.opt_flags_ts);
            }
            send_reply(state, ci, &mut r)
        }

        CMD_ADMIN_SET_OPT_FLAGS => {
            // Only a zero-length frame clears the flags.
            let mut dedup = String::new();
            for &byte in &raw[..raw_len] {
                if !byte.is_ascii_alphanumeric() {
                    return admin_err(
                        state,
                        ci,
                        "option.bad_flags",
                        "flags must be ASCII letters or digits",
                        Some("option set <flags|->"),
                    );
                }
                let flag = char::from(byte);
                if dedup.contains(flag) {
                    continue;
                }
                if dedup.len() == MAX_OPT_FLAGS {
                    return admin_err(
                        state,
                        ci,
                        "option.bad_flags",
                        "at most 32 distinct flags",
                        Some("option set <flags|->"),
                    );
                }
                dedup.push(flag);
            }
            let old = std::mem::replace(&mut state.opt_flags, dedup);
            // Past the previous stamp: a set and a clear in the same second
            // must not tie, or peers keep whichever arrived and the mesh
            // splits.
            state.opt_flags_ts = lww_next_ts(state.opt_flags_ts);
            state.config_dirty = true;
            let sync_pkt = format!("opt|{}|{}\n", state.opt_flags, state.opt_flags_ts);
            mesh::broadcast_sync_to_peers(state, &sync_pkt, -1);
            client::broadcast_full_config_to_all_bots(state);
            let mut r = Reply::new();
            r.ok("option.set");
            r.kv("old", &old);
            r.kv("value", &state.opt_flags);
            r.kvi("peers", linked_peer_count(state));
            r.kvi("bots", local_bot_count(state));
            send_reply(state, ci, &mut r)
        }

        // "" = admins, "*" = every user (user list)
        CMD_ADMIN_LIST_ADMINS => {
            let typ = if payload == "*" { None } else { Some('a') };
            list_users(state, ci, "user.list", typ, None)
        }
        CMD_ADMIN_LIST_OPERS_V2 => list_users(state, ci, "user.list", Some('o'), None),
        CMD_ADMIN_MATCH => {
            if payload.is_empty() {
                return admin_err(
                    state,
                    ci,
                    "user.usage",
                    "say which user",
                    Some("user show <name|*>"),
                );
            }
            let name = (payload != "*").then_some(payload);
            list_users(state, ci, "user.show", None, name)
        }
        CMD_ADMIN_ADD_ADMIN | CMD_ADMIN_ADD_OPER_RECORD => {
            let payload = if raw.contains(&0) { "" } else { payload };
            add_user_record(
                state,
                ci,
                payload,
                if cmd == CMD_ADMIN_ADD_ADMIN { 'a' } else { 'o' },
            )
        }
        CMD_ADMIN_DEL_ADMIN | CMD_ADMIN_DEL_OPER_RECORD => del_user_record(state, ci, payload),
        CMD_ADMIN_ADD_USERMASK | CMD_ADMIN_DEL_USERMASK => {
            let payload = if raw.contains(&0) { "" } else { payload };
            if cmd == CMD_ADMIN_ADD_USERMASK {
                add_usermask(state, ci, payload)
            } else {
                del_usermask(state, ci, payload)
            }
        }
        CMD_ADMIN_SET_USERKEY => set_userkey(state, ci, payload),
        CMD_ADMIN_USER_ACCESS => user_access(state, ci, payload),

        _ => admin_err(state, ci, "admin.unknown", "unknown admin command", None),
    }
}

#[cfg(test)]
mod sendq_tests {
    use super::*;
    #[test]
    fn network_reset_then_edit() {
        let mut s = HubState::new();
        let mut work = "bantime=60".to_string();
        modes::netset_put(&mut s, "", &work);
        modes::settings_set(&mut work, 512, "bantime", None);
        assert_eq!(
            mf_eff(&s, &work, true, "bantime"),
            modes::setting_builtin("bantime")
        );
        assert_eq!(mf_eff(&s, &work, false, "bantime"), ('n', "60".into()));
        modes::settings_set(&mut work, 512, "bantime", Some("5"));
        assert_eq!(mf_eff(&s, &work, true, "bantime"), ('n', "5".into()));
    }

    #[test]
    fn sendq_canon_and_hint() {
        let mut v = String::from("05:0100");
        mf_canon("sendq", &mut v);
        assert_eq!(v, "5:100");
        let mut v = String::from("010:00");
        mf_canon("sendq", &mut v);
        assert_eq!(v, "10:0");
        let mut v = String::from("off");
        mf_canon("flood", &mut v);
        assert_eq!(v, "off");
        assert_eq!(
            mf_value_hint("sendq", "sendq"),
            "sendq takes B:I (B 1-100 lines, I 0-10000 ms)"
        );
    }
}

#[cfg(test)]
mod admin_input_tests {
    fn console_state() -> HubState {
        let mut state = HubState::new();
        let mut c = crate::state::HubClient::new_detached(1, "local", 16);
        c.typ = ClientType::Admin;
        c.internal = true;
        c.console = Some(Box::new(console::ConsoleLink::test_link()));
        state.clients.push(c);
        state
    }

    fn reply_text(state: &mut HubState) -> String {
        state.clients[0].console.as_mut().unwrap().test_reply()
    }

    /// 2026-12-22 MEDIUM (hub_logic.c:17067): `upgrade abort` typed on a console
    /// cancels a start still waiting for its roll call and tells that console.
    #[test]
    fn local_abort_cancels_a_waiting_start() {
        let _g = crate::config::NoSave::new();
        let mut state = console_state();
        let mut w = crate::state::HubClient::new_detached(2, "local", 16);
        w.typ = ClientType::Admin;
        w.internal = true;
        w.conn_serial = 7;
        w.console = Some(Box::new(console::ConsoleLink::test_link()));
        state.clients.push(w);
        state.upg_start_wait = crate::state::UpgStartWait {
            active: true,
            admin_fd: 2,
            admin_serial: 7,
            asked: crate::cstr::now(),
            ..Default::default()
        };
        assert!(upgrade_status_cmd(&mut state, 0, "abort"));
        assert!(!state.upg_start_wait.active);
        let said = state.clients[1].console.as_mut().unwrap().test_reply();
        assert!(said.contains("upg.start_cancelled"), "{said}");
        assert!(reply_text(&mut state).starts_with("ok|upg.abort_sent"));
    }

    /// DL-19: a stored channel with ':' (2.5.6 accepted it) can be deleted; adding one
    /// and a tombstone for an unknown junk name stay refused.
    #[test]
    fn channel_with_colon_can_be_deleted() {
        let _g = crate::config::NoSave::new();
        let mut state = console_state();
        assert!(chan_store(&mut state, "#a:b", ""));
        assert!(chan_active_key(&state, "#a:b").is_some());
        let n = state.global_entries.len();
        assert!(add_channel(&mut state, 0, "#c:d"));
        assert!(reply_text(&mut state).contains("channel.bad_name"));
        assert!(chan_active_key(&state, "#c:d").is_none());
        assert!(del_channel(&mut state, 0, "#nope:x"));
        assert!(reply_text(&mut state).contains("channel.bad_name"));
        assert_eq!(state.global_entries.len(), n);
        assert!(del_channel(&mut state, 0, "#a:b"));
        assert!(reply_text(&mut state).starts_with("ok|channel.removed"));
        assert!(chan_active_key(&state, "#a:b").is_none());
    }

    #[test]
    fn local_count_skips_replaced_session() {
        let mut state = HubState::new();
        for superseded in [true, false] {
            let mut c = crate::state::HubClient::new_detached(1, "local", 16);
            c.authenticated = true;
            c.superseded = superseded;
            c.id = "same".into();
            state.clients.push(c);
        }
        assert_eq!(local_bot_count(&state), 1);
        assert_eq!(local_bot_client(&state, "same"), Some(1));
    }

    #[test]
    fn global_oper_uses_one_binding_slot() {
        let mut state = console_state();
        state
            .uchan_records
            .resize(MAX_HUB_CHAN_BINDS - 1, Default::default());
        let (_, public) = crypto::generate_combined_keypair().unwrap();
        let key = crypto::b64_encode(&public);
        assert!(add_user_record(
            &mut state,
            0,
            &format!("oper|{key}|n!u@h|*"),
            'o'
        ));
        assert!(reply_text(&mut state).starts_with("ok|user.added"));
        assert_eq!(state.uchan_records.len(), MAX_HUB_CHAN_BINDS);
    }

    #[test]
    fn ban_list_reports_only_actual_truncation() {
        let mut state = console_state();
        for i in 0..601 {
            state.global_entries.push(crate::state::ConfigEntry {
                key: "B".into(),
                value: format!("*|*!u@h{i}|0||admin|reason|add"),
                timestamp: 1,
                ..Default::default()
            });
            if i >= 598 {
                assert!(admin_ban(&mut state, 0, "list"));
                let reply = reply_text(&mut state);
                assert!(reply.lines().next().unwrap().contains(&format!(
                    "count={}|truncated={}",
                    (i + 1).min(600),
                    u8::from(i == 600)
                )));
                assert_eq!(
                    reply.lines().filter(|l| l.starts_with("ban|")).count(),
                    (i + 1).min(600)
                );
            }
        }
    }

    #[test]
    fn flag_error_lists_all_partial_admin_flags() {
        let mut state = console_state();
        state.user_records.push(UserRecord {
            uuid: "u".into(),
            name: "admin".into(),
            typ: 'a',
            is_active: true,
            ..Default::default()
        });
        assert!(user_access(&mut state, 0, "flags|admin|+z"));
        let reply = reply_text(&mut state);
        assert!(reply.contains(&format!(
            "letters from {};",
            USER_FLAG_LETTERS.trim_start_matches('a')
        )));
        assert!(add_user_record(&mut state, 0, "new|testkey|n!u@h|+z", 'a'));
        assert!(reply_text(&mut state).contains(&format!(
            "letters from {}",
            USER_FLAG_LETTERS.trim_start_matches('a')
        )));
    }

    #[test]
    fn cron_usage_uses_product_hint() {
        let mut state = console_state();
        for payload in ["hubcron", "hubcron|global|bad"] {
            assert!(admin_cron_set(&mut state, 0, payload));
            let reply = reply_text(&mut state);
            assert!(
                reply.contains("hub set cron <global%7C#%7Cuuid%7Cname> <on%7Coff>"),
                "{reply}"
            );
        }
    }

    #[test]
    fn peer_port_must_be_an_entire_bounded_decimal() {
        for ip in ["127.0.0.1", "[::1]"] {
            for fields in ["uuid:name:key", ":name:key"] {
                for port in ["123x", "+123", "-1", "65536", "123 ", "00000000001"] {
                    assert!(peer_payload_parse(&format!("{ip}:{port}:{fields}")).is_none());
                }
                assert_eq!(
                    peer_payload_parse(&format!("{ip}:65535:{fields}"))
                        .unwrap()
                        .1,
                    65535
                );
            }
        }
    }

    use super::*;

    #[test]
    fn rejects_malformed_mutations_before_changing_records() {
        let mut state = HubState::new();
        let uuid = "12345678-1234-1234-1234-123456789abc";
        state.user_records.push(UserRecord {
            uuid: uuid.to_string(),
            name: "admin".to_string(),
            typ: 'a',
            is_active: true,
            ..UserRecord::default()
        });
        assert!(access::uflag_put(&mut state, uuid, "a", 1));
        let mut admin = crate::state::HubClient::new_detached(1, "local", 16);
        admin.id = "ADMIN:admin".to_string();
        state.clients.push(admin);
        state.opt_flags = "old".to_string();
        state.opt_flags_ts = 1;
        let mask = format!("nick!u@{}", "x".repeat(248));
        assert_eq!(mask.len(), MAX_MASK_LEN - 1);
        state.mask_records.push(crate::state::MaskRecord {
            uuid: uuid.to_string(),
            mask: mask.clone(),
            is_active: true,
            last_used: 0,
            timestamp: 1,
        });
        state.config_dirty = false;

        for value in [
            format!("admin|{mask}x"),
            format!("admin|{mask} suffix"),
            "admin|nick!u@host\textra".to_string(),
        ] {
            for cmd in [CMD_ADMIN_ADD_USERMASK, CMD_ADMIN_DEL_USERMASK] {
                assert!(handle_admin_command(
                    &mut state,
                    0,
                    cmd,
                    &value,
                    value.as_bytes(),
                    value.len()
                ));
                assert_eq!(state.mask_records.len(), 1);
                assert!(state.mask_records[0].is_active);
                assert_eq!(state.mask_records[0].timestamp, 1);
                assert!(!state.config_dirty);
            }
        }

        for value in [
            b"--".as_slice(),
            b"A!",
            b"\0",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456",
        ] {
            assert!(handle_admin_command(
                &mut state,
                0,
                CMD_ADMIN_SET_OPT_FLAGS,
                std::str::from_utf8(value).unwrap(),
                value,
                value.len()
            ));
            assert_eq!(state.opt_flags, "old");
            assert_eq!(state.opt_flags_ts, 1);
            assert!(!state.config_dirty);
        }

        let flags = format!("{}B", "A".repeat(MAX_OPT_FLAGS));
        assert!(handle_admin_command(
            &mut state,
            0,
            CMD_ADMIN_SET_OPT_FLAGS,
            &flags,
            flags.as_bytes(),
            flags.len()
        ));
        assert_eq!(state.opt_flags, "AB");
        assert!(state.opt_flags_ts > 1);
        assert!(state.config_dirty);
        let stamp = state.opt_flags_ts;
        assert!(handle_admin_command(
            &mut state,
            0,
            CMD_ADMIN_SET_OPT_FLAGS,
            "",
            b"",
            0
        ));
        assert!(state.opt_flags.is_empty());
        assert!(state.opt_flags_ts > stamp);
    }

    #[test]
    fn validates_new_user_names_without_server_prefixes() {
        for name in ["Admin", "legacy~name", "x#y", "x&y", &"x".repeat(63)] {
            assert!(user_name_valid(name), "{name}");
        }
        for name in [
            "",
            "#admin",
            "&oper",
            "bad?",
            "a b",
            "a,b",
            "é",
            &"x".repeat(64),
        ] {
            assert!(!user_name_valid(name), "{name}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::HubClient;

    fn client(fd: i32, typ: ClientType, id: &str) -> HubClient {
        let mut c = HubClient::new_detached(fd, "127.0.0.1", MAX_BUFFER);
        c.typ = typ;
        c.authenticated = true;
        c.id = id.into();
        c
    }

    #[test]
    fn bot_move_flood_tells_eligible_from_queued() {
        let mut state = HubState::new();
        assert_eq!(
            bot_move_mesh_flood(&mut state, None, CMD_BOT_MOVE_REQ, "x"),
            (0, 0)
        );
        state.clients.push(client(40, ClientType::Hub, "h1"));
        state.clients.push(client(41, ClientType::Hub, "h2"));
        assert_eq!(
            bot_move_mesh_flood(&mut state, None, CMD_BOT_MOVE_REQ, "x"),
            (2, 2)
        );
        // A full queue is a failed send, not an absent link.
        state.clients[0].out_total_bytes = MAX_QUEUED_BYTES_PER_PEER;
        state.clients[1].out_total_bytes = MAX_QUEUED_BYTES_PER_PEER;
        assert_eq!(
            bot_move_mesh_flood(&mut state, None, CMD_BOT_MOVE_REQ, "x"),
            (2, 0)
        );
        assert_eq!(
            bot_move_mesh_flood(&mut state, Some(0), CMD_BOT_MOVE_REQ, "x"),
            (1, 0)
        );
    }

    #[test]
    fn bot_session_here_is_the_targets_own_session() {
        let mut state = HubState::new();
        state.clients.push(client(40, ClientType::Bot, "other"));
        assert!(!bot_session_here(&state, "target"));
        state.clients.push(client(41, ClientType::Bot, "target"));
        assert!(bot_session_here(&state, "target"));
        state.clients[1].authenticated = false;
        assert!(!bot_session_here(&state, "target"));
    }
}

/// 2026-12-22 review, medium findings A (access, joining) and B (save, target).
#[cfg(test)]
mod med1222_tests {
    use super::*;
    use crate::state::{HubClient, HubGacl, PeerConfig};
    use crate::uhist::UhistRec;

    fn console_state() -> HubState {
        let mut state = HubState::new();
        let mut c = HubClient::new_detached(1, "local", 16);
        c.typ = ClientType::Admin;
        c.internal = true;
        c.console = Some(Box::new(console::ConsoleLink::test_link()));
        c.id = "ADMIN:root".into();
        state.clients.push(c);
        let uuid = "a0000000-0000-4000-8000-000000000001";
        state.user_records.push(UserRecord {
            uuid: uuid.into(),
            name: "root".into(),
            typ: 'a',
            is_active: true,
            timestamp: now() - 100,
            ..Default::default()
        });
        assert!(access::uflag_put(&mut state, uuid, "a", now() - 100));
        state
    }

    fn reply_text(state: &mut HubState) -> String {
        state.clients[0].console.as_mut().unwrap().test_reply()
    }

    /// A: `network join` forgets the old network's settings, global denies and
    /// upgrade runs, keeps what is this hub's own, and the first full sync
    /// carries none of it.
    #[test]
    fn network_join_forgets_the_old_networks_settings() {
        let mut s = HubState::new();
        let t = now();
        s.maxperhost_setting = 9;
        s.maxperhost_ts = t + 5;
        s.purge_days_setting = 30;
        s.purge_days_ts = t;
        s.uhist_keep_setting = 4;
        s.uhist_keep_ts = t;
        s.bot_cron_setting = 1;
        s.bot_cron_ts = t;
        s.hub_cron_setting = 1;
        s.hub_cron_ts = t;
        s.gacl.push(HubGacl {
            add_ts: t - 10,
            del_ts: t - 5, // a tombstone
            ..Default::default()
        });
        s.uhist.push(UhistRec {
            id: "run1".into(),
            ..Default::default()
        });
        s.trust_loopback = true;
        network_join_forget(&mut s, "0123456789abcdef0123456789abcdef");
        assert_eq!((s.maxperhost_setting, s.maxperhost_ts), (0, 0));
        assert_eq!((s.purge_days_setting, s.purge_days_ts), (0, 0));
        assert_eq!((s.uhist_keep_setting, s.uhist_keep_ts), (0, 0));
        assert_eq!((s.bot_cron_setting, s.hub_cron_setting), (0, 0));
        assert!(s.gacl.is_empty() && s.uhist.is_empty());
        assert!(s.trust_loopback, "a hub-local setting stays");
        let sync = mesh::generate_sync_packet(&s);
        assert!(!sync.contains("hs|") && !sync.contains("gx|"), "{}", *sync);
    }

    /// A: an admin's key change beats a learned key with a later stamp.
    #[test]
    fn key_change_is_stamped_past_a_learned_key() {
        let t = now();
        for ahead in [20, LWW_MAX_FUTURE] {
            let mut s = HubState::new();
            assert!(storage::update_global_entry(
                &mut s,
                "c",
                "#x",
                "adminkey|0",
                "add",
                t - 100
            ));
            assert!(storage::learned_put(&mut s, "#x", "learned", 0, t + ahead));
            assert_eq!(chan_effective_key(&s, "#x").as_deref(), Some("learned"));
            assert!(chan_store(&mut s, "#x", "newkey"));
            assert_eq!(
                chan_effective_key(&s, "#x").as_deref(),
                Some("newkey"),
                "learned {ahead} s ahead"
            );
            assert!(storage::global_ts(&s, "c", "#x") <= now() + LWW_MAX_FUTURE);
        }
    }

    /// A: no `user add` field is cut to fit; an over-long one is refused.
    #[test]
    fn user_add_refuses_a_field_that_does_not_fit() {
        let mut state = console_state();
        let t = now() - 50;
        // eight 62-byte names, each with a comma, then #abcdefg: 512 bytes, which
        // a 511-byte cut ends on #abcdef
        let mut names: Vec<String> = (0..8).map(|i| format!("#n{i}{}", "x".repeat(59))).collect();
        for n in names
            .iter()
            .chain(["#abcdef".to_string(), "#abcdefg".to_string()].iter())
        {
            assert!(storage::update_global_entry(
                &mut state, "c", n, "|0", "add", t
            ));
        }
        names.push("#abcdefg".into());
        let list = names.join(",");
        assert_eq!(list.len(), 512);
        let (_, public) = crypto::generate_combined_keypair().unwrap();
        let key = crypto::b64_encode(&public);
        let before = state.user_records.len();
        add_user_record(
            &mut state,
            0,
            &format!("bob|{key}|bob!*@*.example|{list}"),
            'o',
        );
        assert_eq!(
            state.user_records.len(),
            before,
            "the long list was accepted"
        );
        assert!(reply_text(&mut state).contains("user.too_long"));
        // a name, a mask: refused as well
        let long = "a".repeat(64);
        add_user_record(&mut state, 0, &format!("{long}|{key}|bob!*@*|*"), 'o');
        assert_eq!(state.user_records.len(), before);
        assert!(reply_text(&mut state).contains("user.too_long"));
        let mask = format!("b!*@{}", "h".repeat(260));
        add_user_record(&mut state, 0, &format!("bob|{key}|{mask}|*"), 'o');
        assert_eq!(state.user_records.len(), before);
        assert!(reply_text(&mut state).contains("user.too_long"));
        // a field too many is a usage error, not silently dropped
        add_user_record(&mut state, 0, &format!("bob|{key}|bob!*@*|*|extra"), 'o');
        assert_eq!(state.user_records.len(), before);
        assert!(reply_text(&mut state).contains("user.usage"));
        // user set key: a cut name is not looked up
        set_userkey(&mut state, 0, &format!("{long}|{key}"));
        assert!(reply_text(&mut state).contains("user.too_long"));
        // what fits is added
        add_user_record(
            &mut state,
            0,
            &format!("bob|{key}|bob!*@*.example|#abcdef,#abcdefg"),
            'o',
        );
        assert_eq!(state.user_records.len(), before + 1);
    }

    /// B: a failed save keeps the old identity and every link, and says so.
    #[test]
    fn failed_rekey_save_keeps_the_key_and_the_links() {
        let mut state = console_state();
        let (priv64, pub64) = crypto::generate_combined_keypair().unwrap();
        state.set_hub_priv(&priv64);
        state.set_hub_pub(&pub64);
        state.hub_keys_loaded = true;
        let mut peer = HubClient::new_detached(40, "192.0.2.7", MAX_BUFFER);
        peer.typ = ClientType::Hub;
        peer.authenticated = true;
        state.clients.push(peer);
        let old_priv = *state.hub_priv_combined();
        let old_pub = state.hub_pub_combined();
        assert!(regen_keys_with(&mut state, 0, |_| false));
        assert_eq!(*state.hub_priv_combined(), old_priv);
        assert_eq!(state.hub_pub_combined(), old_pub);
        assert_eq!(state.clients.len(), 2, "no link was dropped");
        assert!(reply_text(&mut state).contains("hub.save_failed"));
    }

    fn peer(uuid: &str, ip: &str) -> PeerConfig {
        PeerConfig {
            uuid: uuid.into(),
            ip: ip.into(),
            port: 7000,
            fd: -1,
            ..Default::default()
        }
    }

    /// B: a `hub set address` that waits for DNS keeps its hub when another
    /// console removes a hub meanwhile.
    #[test]
    fn delayed_address_change_keeps_its_hub() {
        for removed in [false, true] {
            let mut state = console_state();
            state
                .peers
                .push(peer("aaaaaaaa-0000-4000-8000-00000000000a", "192.0.2.1"));
            state
                .peers
                .push(peer("bbbbbbbb-0000-4000-8000-00000000000b", "192.0.2.2"));
            set_peer_addr(&mut state, 0, "1|new.example.org|");
            let slot = state.addr_wait.iter().position(|w| w.active).unwrap();
            if removed {
                state.peers.remove(0); // hub #1 goes while the name is looked up
            }
            let res = crate::resolve::Resolved {
                id: state.addr_wait[slot].job,
                name: "new.example.org".into(),
                err: crate::resolve::OK,
                addr: vec!["198.51.100.5".into()],
            };
            assert!(addr_wait_answer(&mut state, &res));
            if removed {
                assert_eq!(
                    state.peers[0].ip, "192.0.2.2",
                    "another hub got the address"
                );
                assert!(reply_text(&mut state).contains("peer.gone"));
            } else {
                assert_eq!(state.peers[0].ip, "new.example.org");
                assert_eq!(state.peers[1].ip, "192.0.2.2");
            }
        }
    }
}

/// 2026-12-22 TLS setting (tls1222_hub_probe console_ops): `server add/set/del`
/// and the tls= word on the admin pool path.
#[cfg(test)]
mod tls1222_tests {
    use super::*;
    use crate::pool_rec::{self, POOL_AUTO_TS, POOL_DEFAULT_NET, PoolTlsMode, srv_uuid};
    use crate::state::HubClient;

    fn console_state() -> HubState {
        let mut state = HubState::new();
        crate::pool::tls_reset(&mut state);
        let mut c = HubClient::new_detached(1, "local", 16);
        c.typ = ClientType::Admin;
        c.internal = true;
        c.console = Some(Box::new(console::ConsoleLink::test_link()));
        c.id = "ADMIN:root".into();
        state.clients.push(c);
        let uuid = "a0000000-0000-4000-8000-000000000001";
        state.user_records.push(UserRecord {
            uuid: uuid.into(),
            name: "root".into(),
            typ: 'a',
            is_active: true,
            timestamp: now() - 100,
            ..Default::default()
        });
        assert!(access::uflag_put(&mut state, uuid, "a", now() - 100));
        state
    }

    fn pool(s: &mut HubState, payload: &str) -> String {
        assert!(admin_pool(s, 0, payload), "{payload}");
        s.clients[0].console.as_mut().unwrap().test_reply()
    }

    fn uu(host: &str, port: i32) -> String {
        srv_uuid(POOL_DEFAULT_NET, host, port).unwrap()
    }

    fn jmode(s: &HubState, host: &str, port: i32) -> Option<(PoolTlsMode, bool, i64)> {
        crate::pool::tls_get(s, &uu(host, port)).map(|(t, ts)| (t.mode, t.by_auto, ts))
    }

    #[test]
    fn tls_console_add_set_move_del() {
        let mut s = console_state();
        // no tls= writes off, port 6697 included
        pool(&mut s, "add|irc1.example.net:6697|");
        assert_eq!(
            jmode(&s, "irc1.example.net", 6697).map(|j| (j.0, j.1)),
            Some((PoolTlsMode::Off, false))
        );
        // tls= on add
        pool(&mut s, "add|irc2.example.net:9999|tls=verify");
        assert_eq!(
            jmode(&s, "irc2.example.net", 9999).unwrap().0,
            PoolTlsMode::Verify
        );
        // set tls=, then move the server: the record moves with it
        pool(&mut s, "set|irc2.example.net|tls=noverify");
        assert_eq!(
            jmode(&s, "irc2.example.net", 9999).unwrap().0,
            PoolTlsMode::Noverify
        );
        pool(&mut s, "set|irc2.example.net|port=7000");
        let m = jmode(&s, "irc2.example.net", 7000).unwrap();
        assert!(m.0 == PoolTlsMode::Noverify && !m.1);
        assert!(jmode(&s, "irc2.example.net", 9999).is_none());
        assert!(crate::pool::tls_get(&s, &uu("irc2.example.net", 9999)).is_none());
        // the move and a tls= in one line: the typed tls wins
        pool(&mut s, "set|irc2.example.net:7000|port=7001,tls=verify");
        assert_eq!(
            jmode(&s, "irc2.example.net", 7001).unwrap().0,
            PoolTlsMode::Verify
        );
        // an automatic record moves with its server and stays automatic and oldest
        pool(&mut s, "add|irc3.example.net:6697|");
        let u = uu("irc3.example.net", 6697);
        assert!(crate::pool::tls_forget(&mut s, &u));
        let tomb = storage::global_find(&s, "J", &u)
            .map(|i| s.global_entries[i].timestamp)
            .unwrap();
        assert!(storage::put_record(
            &mut s,
            "J",
            &format!("{u}|noverify|auto|add"),
            tomb + 1
        ));
        pool(&mut s, "set|irc3.example.net|port=6698");
        let m = jmode(&s, "irc3.example.net", 6698).unwrap();
        assert!(m.0 == PoolTlsMode::Noverify && m.1 && m.2 == POOL_AUTO_TS);
        // tls=verify after a failed check is refused without tlsyes, allowed with it
        pool(&mut s, "add|irc4.example.net:6697|tls=noverify");
        let srv = crate::pool::srv_get(&s, &uu("irc4.example.net", 6697)).unwrap();
        let d = pool_rec::tls_detail_format("self-signed certificate", "irc4.example.net", 256)
            .unwrap();
        crate::pool::report_apply_for_test(&mut s, &srv, "tlsbad", &d);
        pool(&mut s, "set|irc4.example.net|tls=verify");
        assert_eq!(
            jmode(&s, "irc4.example.net", 6697).unwrap().0,
            PoolTlsMode::Noverify
        );
        pool(&mut s, "set|irc4.example.net|tls=verify,tlsyes=1");
        assert_eq!(
            jmode(&s, "irc4.example.net", 6697).unwrap().0,
            PoolTlsMode::Verify
        );
        // tlscheck reads the last result
        let r = pool(&mut s, "tlscheck|irc4.example.net");
        assert!(
            r.starts_with("ok|pool.tlscheck") && r.contains("tls_last=bad"),
            "{r}"
        );
        // an unusable tls word is refused and changes nothing
        assert!(admin_pool(&mut s, 0, "set|irc4.example.net|tls=maybe"));
        s.clients[0].console.as_mut().unwrap().test_reply();
        assert_eq!(
            jmode(&s, "irc4.example.net", 6697).unwrap().0,
            PoolTlsMode::Verify
        );
        // del takes the record (tombstone); a revive starts over at off
        pool(&mut s, "del|irc4.example.net|");
        let u4 = uu("irc4.example.net", 6697);
        assert!(crate::pool::tls_get(&s, &u4).is_none());
        assert!(storage::global_find(&s, "J", &u4).is_some());
        pool(&mut s, "add|irc4.example.net:6697|");
        assert_eq!(
            jmode(&s, "irc4.example.net", 6697).unwrap().0,
            PoolTlsMode::Off
        );
    }
}
