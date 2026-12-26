//! The frame pump and per-client dispatch (hub_logic.c).
//!
//! Wire format, every frame: `len(4, BE) || AES-256-GCM(iv(12) || ct || tag)`,
//! where the plaintext is `cmd(1) || inner_len(4) || payload`.  Before a
//! connection has authenticated the frame is plaintext instead — a bot's
//! UUID, its challenge signature, or a sealed box carrying a `HUBv3` login.
//! An SSH console's internal connection (docs/console.md) speaks plaintext
//! `op(1) || payload` frames instead, from the console thread.
//!
//! `handle_client_data` returns false when it disconnected the client, which
//! is the signal the main loop uses to re-examine the index that was just
//! swapped into place.

use zeroize::Zeroizing;

use crate::consts::*;
use crate::cstr::{Fmt, Tok, atoll, now, sscanf, trunc_string};
use crate::state::{BotAuthState, ClientType, HubClient, HubFlood, HubState, Lane, QueuedMsg};
use crate::{
    access, admin, auth, crypto, mesh, opflow, presence, queue, ratelimit, storage, upgrade,
};

const PEER_INFO: &[u8] = b"irchub-peer-session-v1";

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/// hub_client_send(): every frame to a linked bot or peer after the
/// handshake goes through its queue.  A direct write blocked the whole loop
/// on a client that stopped reading, and could land inside a part-sent
/// queued frame (the receiver's GCM check then failed and it dropped the
/// link).  The urgent lane keeps the old order -- ahead of queued deltas and
/// bulk frames, behind the frame already in flight -- and the drain right
/// after sends it at once when the socket has room.  False = not queued (no
/// socket, urgent lane full).
pub fn client_send(client: &mut HubClient, cmd: u8, payload: &str) -> bool {
    if client.sock.is_none() || client.internal {
        return false;
    }
    if !queue::send_urgent(client, cmd, payload) {
        return false;
    }
    queue::drain_writable(client);
    true
}

/// send_cmd_to_bot(): one frame to one authenticated bot, through
/// [`client_send`].  The queued copy is wiped when it is freed: a CHAN_REPLY
/// carries a channel key.
pub fn send_cmd_to_bot(client: &mut HubClient, cmd: u8, payload: &str) -> bool {
    if payload.len() + 5 > MAX_BUFFER {
        return false;
    }
    client_send(client, cmd, payload)
}

/// send_cmd_to_bot_after_config(): for a frame that acts on config the bot
/// may not have yet (a `mode` job reads the C| modes and c| key the console
/// has just stored): send the owed config push now, past the coalescing
/// window, and queue the frame behind it in the bulk lane --
/// [`send_cmd_to_bot`] goes out on the urgent lane and would overtake a
/// config still waiting in the bot's queue.
pub fn send_cmd_to_bot_after_config(
    state: &mut HubState,
    ci: usize,
    cmd: u8,
    payload: &str,
) -> bool {
    if state.bot_config_pending {
        send_owed_bot_config(state, now());
    }
    let c = &mut state.clients[ci];
    if !c.has_pending_writes() {
        return send_cmd_to_bot(c, cmd, payload);
    }
    if payload.len() + 5 > MAX_BUFFER {
        return false; // as send_cmd_to_bot
    }
    QueuedMsg::new(cmd, Lane::Bulk, payload.as_bytes()).is_some_and(|m| queue::enqueue(c, m))
}

/// The largest reply the old hub_admin client accepted: its frame check refused anything
/// past a 65536-byte plaintext plus IV and tag.  The C hub built each reply in
/// a fixed buffer (8 KB for the user listings, 16 KB for most, 64 KB for the
/// bot list and the mesh matrix) and stopped adding rows at the end of it;
/// here the listings are built whole and cut once, at the one ceiling that
/// matters, so a full table is no longer truncated at 8 KB but also can never
/// grow past what the console can read.
const MAX_ADMIN_RESPONSE: usize = 65536;

/// send_response(): the reply to an admin command.  The connection is
/// dropped on any failure, and false says so.  An SSH console gets it queued
/// as plaintext, never as a partial write.
pub fn send_response(state: &mut HubState, ci: usize, msg: &str) -> bool {
    let msg = crate::cstr::trunc(msg, MAX_ADMIN_RESPONSE + 1);
    if state.clients[ci].internal {
        let ok = state.clients[ci]
            .console
            .as_mut()
            .is_some_and(|l| l.send(CONSOLE_REPLY, msg.as_bytes()));
        if ok {
            return true;
        }
        crate::hlog_warning!(
            "[CONSOLE] {}'s console is not reading — closing it\n",
            state.clients[ci].id
        );
        auth::disconnect_client(state, ci);
        return false;
    }
    // Admin replies go to SSH consoles only; a bot that sent an admin opcode
    // gets none (a frame sealed here, outside the queue, would also break the
    // link's sequence: review 6).
    crate::hlog_debug!(
        "[HUB] Admin reply to non-console {} dropped\n",
        state.clients[ci].ip
    );
    true
}

/// Review 6: start the sequenced framing on a link that just authenticated
/// (a bot, or a peer whose uuid is `peer_uuid`): fix the direction bytes and
/// send "offer".  A 2.5.1 node ignores it and the link stays as it is.
pub fn link_offer(state: &mut HubState, ci: usize, peer_uuid: Option<&str>) {
    let lower = peer_uuid.is_some_and(|pu| state.hub_uuid.as_str() < pu);
    let c = &mut state.clients[ci];
    if c.typ == ClientType::Hub {
        c.link_dir_tx = if lower { b'L' } else { b'G' };
        c.link_dir_rx = if lower { b'G' } else { b'L' };
    } else {
        c.link_dir_tx = b'H';
        c.link_dir_rx = b'B';
    }
    c.auth_at = now(); // 2.5.7 (HC-5): LINK_SEQ_DEADLINE runs from here
    if !queue::send_urgent(c, CMD_LINK_SEQ, "offer") {
        c.send_dead = true;
    }
}

/// 2.5.7 (HC-5): the C hub_link_seq_overdue test, pure: a bot or peer link
/// (`kind_ok`) authenticated at `auth_at` that has not both seen the other
/// side's "offer" and its "go" for ours by LINK_SEQ_DEADLINE.
pub fn link_seq_late(
    authenticated: bool,
    internal: bool,
    kind_ok: bool,
    auth_at: i64,
    offered: bool,
    rx_seq: bool,
    now: i64,
) -> bool {
    authenticated
        && !internal
        && auth_at > 0
        && kind_ok
        && !(offered && rx_seq)
        && now - auth_at >= LINK_SEQ_DEADLINE
}

/// 2.5.7 (HC-5): the link missed LINK_SEQ_DEADLINE: logged here, dropped by
/// the caller (a stripped offer or go would leave it unsequenced).  Frames
/// before that stay legal.
pub fn link_seq_overdue(state: &HubState, ci: usize, now: i64) -> bool {
    let c = &state.clients[ci];
    if !link_seq_late(
        c.authenticated,
        c.internal,
        matches!(c.typ, ClientType::Bot | ClientType::Hub),
        c.auth_at,
        c.link_offered,
        c.link_rx_seq,
        now,
    ) {
        return false;
    }
    crate::hlog_warning!(
        "[HUB] {} did not finish the sequenced link framing in {} s (its offer {}, its go {}): dropping the link\n",
        state.who_client(ci),
        LINK_SEQ_DEADLINE,
        if c.link_offered { "seen" } else { "missing" },
        if c.link_rx_seq { "seen" } else { "missing" }
    );
    true
}

/// 2.5.7 (HM-1): the v4 hello transcript, `"irchub-peer-auth-v4|uuid|ts|
/// port|name|bind_ip|<recipient uuid>|<base64 std padded eph_pub>"`; the
/// sender signs it with its own uuid and the peer's, the acceptor rebuilds it
/// with the sender's fields, its own uuid and the box's first 32 bytes.
pub fn peer_hello_v4_transcript(
    uuid: &str,
    ts: &str,
    port: i32,
    name: &str,
    bind_ip: &str,
    to_uuid: &str,
    eph_pub: &[u8; 32],
) -> String {
    format!(
        "irchub-peer-auth-v4|{uuid}|{ts}|{port}|{name}|{bind_ip}|{to_uuid}|{}",
        crypto::b64_encode(eph_pub)
    )
}

/// Review 6: CMD_LINK_SEQ from the other end.  Its "offer" is answered with
/// our "go" (our frames after it are sequenced, see queue::encrypt_into_writing);
/// its "go" says every frame it sends after it is.
fn link_seq_recv(state: &mut HubState, ci: usize, what: &str) {
    let c = &mut state.clients[ci];
    if what == "offer" && !c.link_offered {
        c.link_offered = true;
        if !c.link_go_queued {
            if queue::send_urgent(c, CMD_LINK_SEQ, "go") {
                c.link_go_queued = true;
            } else {
                c.send_dead = true; // HL1-2: URGENT full: drop the link
            }
        }
    } else if what == "go" && c.link_offered && !c.link_rx_seq {
        c.link_rx_seq = true;
        c.link_rx_ctr = 0;
        crate::hlog_debug!(
            "[HUB] {}: sequenced link framing on\n",
            state.who_client(ci)
        );
    }
}

/// send_pong(): the keepalive answer, through [`client_send`].  Drops the
/// client when it cannot be queued.
fn send_pong(state: &mut HubState, ci: usize) -> bool {
    let tp = crate::presence::bot_ping_payload(state, ci);
    let ok = client_send(&mut state.clients[ci], CMD_PING, &tp);
    if !ok {
        auth::disconnect_client(state, ci);
        return false;
    }
    true
}

/// send_ping(): the maintenance keepalive, queued like every frame after the
/// handshake (a ping sent straight to the socket landed inside a part-sent
/// sync frame and broke the link).  False = it could not be queued: the
/// caller drops the connection.
/// A bot's ping carries its tree and config hashes (`presence::bot_ping_payload`).
pub fn send_ping(state: &mut HubState, ci: usize) -> bool {
    let tp = crate::presence::bot_ping_payload(state, ci);
    client_send(&mut state.clients[ci], CMD_PING, &tp)
}

/// SHA-256 of a bot config, leaving out the pd| line: it is stamped with the
/// time it was built, and bots do not read it, so it alone never makes a push
/// worth sending.
fn bot_config_hash(payload: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let pd = if payload.starts_with("pd|") {
        Some(0)
    } else {
        payload.find("\npd|").map(|i| i + 1)
    };
    let mut h = Sha256::new();
    match pd {
        None => h.update(payload.as_bytes()),
        Some(start) => {
            let after = payload[start..]
                .find('\n')
                .map_or(payload.len(), |nl| start + nl + 1);
            h.update(&payload.as_bytes()[..start]);
            h.update(&payload.as_bytes()[after..]);
        }
    }
    h.finalize().into()
}

fn hex32(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// send_config_to_bot(): queue this bot its config on its BULK lane — a
/// delta of the text it holds (S, `cfg_base`) when there is one, else the
/// full text.
///
/// Coalesced on a per-bot key so a burst of
/// `broadcast_full_config_to_all_bots` calls collapses to one frame per bot
/// per drain cycle; full or delta, the newer replaces the queued one whole.
/// `MAX_CONFIG_PAYLOAD` is a hard upper bound (see `consts`), so the
/// generator never truncates.  `force` false (a broadcast) skips the push
/// when the bot was already sent this exact config and that push was not
/// lost; true always sends, and sends it full (the bot's first config, a
/// PULL, `bot resync`).  Plan §4.3a: the one queued frame always has base S;
/// S moves only when a frame is written (`queue::cfg_frame_written`).
/// Returns true when a frame was queued.
pub fn send_config_to_bot(state: &mut HubState, ci: usize, force: bool) -> bool {
    // 2.5.5: nothing to a bot held for a hub this network never knew, or
    // sealed into another network.
    if state.clients[ci].foreign_hold || state.clients[ci].net_mismatch {
        return false;
    }
    // The first config of a link waits for the bot's version and for its hl|
    // to be looked at (stored, or its first push; 2.5.5), CFG_FIRST_HOLD at
    // most: released by its presence / push or by flush_bot_config.
    if !state.clients[ci].cfg_hold_done {
        let c = &mut state.clients[ci];
        if c.bot_version.is_empty() || !c.hl_checked {
            if c.cfg_hold_at == 0 {
                c.cfg_hold_at = crate::cstr::now();
                state.cfg_holds += 1;
            }
            return false;
        }
        c.cfg_hold_done = true;
        c.cfg_hold_at = 0;
    }
    let id = state.clients[ci].id.clone();
    let payload = Zeroizing::new(storage::generate_bot_payload(state, &id));
    if payload.is_empty() {
        crate::hlog_warning!(
            "[HUB] No config to send to {id}\n",
            id = state.who_client(ci)
        );
        return false;
    }
    let hash = bot_config_hash(&payload);
    if !force && state.clients[ci].cfg_sent_hash == Some(hash) {
        crate::stats::cfg_same();
        // What it holds (or has queued) is this text: nothing is owed, and the
        // keepalive may vouch for it again (a source that went A to B and back
        // to A in one coalescing window owed a push that turned out unchanged).
        state.clients[ci].cfg_owed = false;
        return false;
    }

    // A delta against S when S is known (every bot takes them: floor 2.5.4).
    let delta = {
        let c = &state.clients[ci];
        match &c.cfg_base {
            Some(base) if !force && c.cfg_writing.is_none() => {
                use sha2::{Digest, Sha256};
                let nh: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
                let cap = payload.len() * crate::cfg_delta::CFG_DELTA_MAX_PCT / 100
                    + crate::cfg_delta::CFGD_HEADER_LEN;
                crate::cfg_delta::diff(
                    base,
                    payload.as_bytes(),
                    &hex32(&c.cfg_base_hash),
                    &hex32(&nh),
                    cap,
                )
            }
            _ => None,
        }
    };

    crate::hlog_debug!(
        "[HUB-SYNC] Queueing config to {id} ({} bytes{})\n",
        payload.len(),
        if delta.is_some() { ", as a delta" } else { "" },
        id = state.who_client(ci)
    );

    let coalesce = format!("{}|cfg_data|{id}", state.hub_uuid);
    let m = match &delta {
        Some(d) => QueuedMsg::new(CMD_CONFIG_DELTA, Lane::Bulk, d),
        None => QueuedMsg::new(CMD_CONFIG_DATA, Lane::Bulk, payload.as_bytes()),
    };
    let Some(mut m) = m else {
        // Nothing queued: owe it rather than leave it.
        state.clients[ci].cfg_sent_hash = None;
        state.clients[ci].cfg_owed = true;
        queue::cfg_owed_set();
        return false;
    };
    m.cfg_frame = true;
    let seq = state.next_lamport_seq();
    let hub_uuid = state.hub_uuid.clone();
    m.set_coalesce(&hub_uuid, seq, &coalesce);
    let c = &mut state.clients[ci];
    c.cfg_sent_hash = None;
    if !queue::enqueue(c, m) {
        c.cfg_owed = true;
        queue::cfg_owed_set();
        crate::stats::cfg_lost();
        return false;
    }
    c.cfg_next = Some(Zeroizing::new(payload.as_bytes().to_vec()));
    c.cfg_queued = true;
    c.cfg_owed = false;
    match &delta {
        Some(d) => crate::stats::cfg_delta(d.len(), payload.len()),
        None => crate::stats::cfg_full(payload.len()),
    }
    c.cfg_sent_hash = Some(hash);
    true
}

/// hub_bot_config_owe() (2.5.7): owe one bot a config push on the next
/// flush (its text changed for a reason only it sees: its I| -- a new IRC
/// source, an FCrDNS answer).  Unchanged text is still skipped by the hash
/// check.
pub fn bot_config_owe(c: &mut HubClient) {
    if c.typ != ClientType::Bot || !c.authenticated {
        return;
    }
    c.cfg_owed = true;
    queue::cfg_owed_set();
}

/// `bot resync`: a forced full config push to this hub's bot `target` (a
/// uuid), or to every one of its bots for "*".  Returns (matched, queued):
/// the bots that matched, and those a config was really queued to.  C
/// `cfg_resync_local`.
pub fn cfg_resync_local(state: &mut HubState, target: &str) -> (i64, i64) {
    let (mut matched, mut n) = (0, 0);
    for ci in state.bot_clients() {
        let c = &state.clients[ci];
        if c.superseded || c.retiring || (target != "*" && c.id != target) {
            continue;
        }
        matched += 1;
        if send_config_to_bot(state, ci, true) {
            n += 1;
        }
    }
    (matched, n)
}

/// CMD_CFG_RESYNC `"<id>|<ts>|<uuid or *>"` to every linked hub but `skip`.
/// C `cfg_resync_flood`.
pub fn cfg_resync_flood(state: &mut HubState, skip: Option<usize>, payload: &str) -> i64 {
    let mut told = 0;
    for pi in state.peer_clients() {
        if Some(pi) != skip && queue::send_urgent(&mut state.clients[pi], CMD_CFG_RESYNC, payload) {
            told += 1;
        }
    }
    told
}

/// CMD_CFG_RESYNC from a peer: resync our matching bots, pass it on.  C
/// `process_peer_cfg_resync`.
fn peer_cfg_resync(state: &mut HubState, ci: usize, payload: &str) {
    let f: Vec<&str> = payload.split('|').collect();
    let ok = f.len() >= 3
        && !f[0].is_empty()
        && f[0].len() < 64
        && f[1].len() < 24
        && f[2].len() < 64
        && upgrade::plan_field_ok(f[0])
        && (f[2] == "*" || crate::cstr::is_uuid(f[2]));
    if !ok {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] Malformed CFG_RESYNC from peer {ip}\n");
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
    let (_, n) = cfg_resync_local(state, f[2]);
    if n > 0 {
        crate::hlog_info!("[HUB] Resync from another hub: full config queued to {n} bot(s)\n");
    }
    cfg_resync_flood(state, Some(ci), payload);
}

// ---- bot-wide floods (CMD_BOT_FLOOD / CMD_FLOOD_CLEAR, 2.5.7 review BF-3) --

fn flood_kind_ok(k: &str) -> bool {
    matches!(k, "cmd" | "msg" | "ctcp" | "quiet" | "reset")
}

/// A host, a user name or "*": printable, no space, no '|', 1..FLOOD_SRC_MAX.
pub fn flood_src_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= FLOOD_SRC_MAX
        && s.bytes().all(|c| c > 0x20 && c < 0x7f && c != b'|')
}

/// Digits only, at most 12 of them (no sign, no overflow).
fn flood_num(s: &str) -> Option<i64> {
    (!s.is_empty() && s.len() <= 12 && s.bytes().all(|c| c.is_ascii_digit()))
        .then(|| crate::cstr::atoll(s))
}

/// The fields of a frame as C `wire_field` reads them: split on '|', the
/// last one cut at CR/LF.
fn flood_split(p: &str) -> Vec<&str> {
    let mut f: Vec<&str> = p.split('|').collect();
    if let Some(last) = f.last_mut() {
        *last = &last[..last.find(['\r', '\n']).unwrap_or(last.len())];
    }
    f
}

/// One parsed CMD_BOT_FLOOD line.
pub struct FloodLine {
    pub kind: String,
    pub src: String,
    pub n: i32,
    pub s: i32,
    pub since: i64,
    pub until: i64,
}

/// "<kind>|<source>|<n>:<s>|<since>|<until>" -> fields; None when any is bad.
/// C `flood_parse`.
pub fn flood_parse(p: &str) -> Option<FloodLine> {
    let f = flood_split(p);
    if f.len() != 5
        || f[0].len() >= FLOOD_KIND_MAX
        || f[2].len() >= 32
        || f[3].len() >= 16
        || f[4].len() >= 16
    {
        return None;
    }
    let (a, b) = f[2].split_once(':')?;
    let (ln, ls) = (flood_num(a)?, flood_num(b)?);
    if !flood_kind_ok(f[0]) || !flood_src_ok(f[1]) || ln > 100_000 || ls > 100_000 {
        return None;
    }
    let (since, until) = (flood_num(f[3])?, flood_num(f[4])?);
    if matches!(f[0], "reset" | "quiet") && f[1] != "*" {
        return None;
    }
    Some(FloodLine {
        kind: f[0].to_string(),
        src: f[1].to_string(),
        n: ln as i32,
        s: ls as i32,
        since,
        until,
    })
}

/// Drop entries past `until` (C `flood_sweep`: from the end, swap-remove).
pub fn flood_sweep(state: &mut HubState, now: i64) {
    for i in (0..state.floods.len()).rev() {
        if state.floods[i].until <= now {
            state.floods.swap_remove(i);
        }
    }
}

/// One reported line into the table: reset drops the bot's entries, until in
/// the past (0 = lifted) drops the entry, else it is added or updated.  A full
/// table gives up the entry that ends first.  C `flood_apply`.
pub fn flood_apply(state: &mut HubState, bot: &str, l: &FloodLine) {
    let now = crate::cstr::now();
    flood_sweep(state, now);
    if l.kind == "reset" {
        for i in (0..state.floods.len()).rev() {
            if state.floods[i].bot == bot {
                state.floods.swap_remove(i);
            }
        }
        return;
    }
    let at = state
        .floods
        .iter()
        .position(|f| f.bot == bot && f.kind == l.kind && f.source == l.src);
    if l.until <= now {
        if let Some(i) = at {
            state.floods.swap_remove(i);
        }
        return;
    }
    let i = match at {
        Some(i) => i,
        None => {
            let i = if state.floods.len() < MAX_FLOOD_ENTS {
                state.floods.push(HubFlood::default());
                state.floods.len() - 1
            } else {
                let mut m = 0;
                for j in 1..state.floods.len() {
                    if state.floods[j].until < state.floods[m].until {
                        m = j;
                    }
                }
                m
            };
            state.floods[i] = HubFlood {
                bot: bot.to_string(),
                kind: l.kind.clone(),
                source: l.src.clone(),
                ..HubFlood::default()
            };
            i
        }
    };
    let f = &mut state.floods[i];
    f.n = l.n;
    f.s = l.s;
    f.since = if l.since > 0 && l.since <= now {
        l.since
    } else {
        now
    };
    f.until = l.until;
}

/// A flood frame to every linked hub but `skip`.  C `flood_relay`.
pub fn flood_relay(state: &mut HubState, skip: Option<usize>, cmd: u8, payload: &str) -> i64 {
    let mut told = 0;
    for pi in state.peer_clients() {
        if Some(pi) != skip && queue::send_urgent(&mut state.clients[pi], cmd, payload) {
            told += 1;
        }
    }
    told
}

/// CMD_BOT_FLOOD from one of our bots: rate-limit, check, log, keep, relay.
/// C `process_bot_flood`.
fn bot_flood(state: &mut HubState, ci: usize, payload: &str) {
    let now = crate::cstr::now();
    let c = &mut state.clients[ci];
    if now - c.flood_ev_window >= CHAN_EVENT_WINDOW {
        c.flood_ev_window = now;
        c.flood_ev_count = 0;
    }
    // every frame counts, valid or not: junk must not be free
    if c.flood_ev_count >= FLOOD_REPORT_MAX {
        return;
    }
    c.flood_ev_count += 1;
    let who = state.who_client(ci);
    let Some(mut l) = flood_parse(payload) else {
        crate::hlog_debug!("[FLOOD] malformed CMD_BOT_FLOOD from {who} dropped\n");
        return;
    };
    // an ignore is minutes long; a stamp far ahead is clamped to a day
    l.until = l.until.min(now + 86400);
    if l.kind == "reset" {
        crate::hlog_debug!("[FLOOD] {who} reports an empty ignore table\n");
    } else if l.until <= now {
        crate::hlog_info!("[FLOOD] {who}: {} ignore of {} lifted\n", l.kind, l.src);
    } else if l.kind == "quiet" {
        crate::hlog_info!(
            "[FLOOD] {who}: ignore table full within {} s: quiet mode for {} min\n",
            l.s,
            (l.until - now + 59) / 60
        );
    } else {
        crate::hlog_info!(
            "[FLOOD] {who}: {} flood {}:{} from {}, ignored {} min\n",
            l.kind,
            l.n,
            l.s,
            l.src,
            (l.until - now + 59) / 60
        );
    }
    let bot = state.clients[ci].id.clone();
    flood_apply(state, &bot, &l);
    let id = crate::opflow::generate_request_id();
    crate::opflow::forward_seen_check_and_add(state, &id);
    let fwd = format!(
        "{id}|{now}|{bot}|{}|{}|{}:{}|{}|{}",
        l.kind, l.src, l.n, l.s, l.since, l.until
    );
    flood_relay(state, None, CMD_BOT_FLOOD, &fwd);
}

/// id|ts|uuid of a relayed flood frame: well formed, fresh, not seen before;
/// the uuid.  C `flood_fwd_fresh`.
fn flood_fwd_fresh(state: &mut HubState, ci: usize, payload: &str, what: &str) -> Option<String> {
    let f = flood_split(payload);
    let ok = f.len() >= 3
        && !f[0].is_empty()
        && f[0].len() < 64
        && f[1].len() < 24
        && f[2].len() < 64
        && upgrade::plan_field_ok(f[0])
        && crate::cstr::is_uuid(f[2]);
    let ts = if ok { flood_num(f[1]) } else { None };
    let Some(t) = ts else {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] Malformed {what} from peer {ip}\n");
        return None;
    };
    let age = if t > 0 { crate::cstr::now() - t } else { 0 };
    if t <= 0 || !(-FLOOD_FWD_TTL..=FLOOD_FWD_TTL).contains(&age) {
        return None;
    }
    if crate::opflow::forward_seen_check_and_add(state, f[0]) {
        return None;
    }
    Some(f[2].to_string())
}

/// CMD_BOT_FLOOD from a peer: keep it, pass it on.  C `process_peer_bot_flood`.
fn peer_bot_flood(state: &mut HubState, ci: usize, payload: &str) {
    let Some(uuid) = flood_fwd_fresh(state, ci, payload, "BOT_FLOOD") else {
        return;
    };
    let rest = payload.splitn(4, '|').nth(3);
    let Some(mut l) = rest.and_then(flood_parse) else {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] Malformed BOT_FLOOD from peer {ip}\n");
        return;
    };
    l.until = l.until.min(crate::cstr::now() + 86400);
    flood_apply(state, &uuid, &l);
    flood_relay(state, Some(ci), CMD_BOT_FLOOD, payload);
}

/// CMD_FLOOD_CLEAR to our bot `uuid`: true when queued here.  C
/// `flood_clear_local`.
pub fn flood_clear_local(
    state: &mut HubState,
    uuid: &str,
    src: &str,
) -> Result<bool, &'static str> {
    for ci in state.bot_clients() {
        let c = &state.clients[ci];
        if c.superseded || c.retiring || c.id != uuid {
            continue;
        }
        if let Some(m) = QueuedMsg::new(CMD_FLOOD_CLEAR, Lane::Urgent, src.as_bytes())
            && queue::enqueue(&mut state.clients[ci], m)
        {
            return Ok(true);
        }
        return Err("could not queue flood clear");
    }
    Ok(false)
}

/// CMD_FLOOD_CLEAR from a peer: to our bot, else on to the other hubs.  C
/// `process_peer_flood_clear`.
fn peer_flood_clear(state: &mut HubState, ci: usize, payload: &str) {
    let Some(uuid) = flood_fwd_fresh(state, ci, payload, "FLOOD_CLEAR") else {
        return;
    };
    let f = flood_split(payload);
    if f.len() != 4 || f[3].len() > FLOOD_SRC_MAX || !flood_src_ok(f[3]) {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] Malformed FLOOD_CLEAR from peer {ip}\n");
        return;
    }
    let src = f[3].to_string();
    match flood_clear_local(state, &uuid, &src) {
        Err(e) => {
            crate::hlog_warning!("[FLOOD] {e}\n");
        }
        Ok(true) => {
            let who = state.who('b', &uuid);
            crate::hlog_info!("[FLOOD] Clear of {src} for {who} from another hub passed on\n");
        }
        Ok(false) => {
            flood_relay(state, Some(ci), CMD_FLOOD_CLEAR, payload);
        }
    }
}

/// hub_broadcast_config_to_bots(): log the changed line, then re-send every
/// bot its full config.
/// The record kind and its subject only ("c #chan"): a c| / C| / K| line
/// carries the channel's join key, which no log line may print.
pub(crate) fn config_line_subject(line: &str) -> String {
    let first = line.split(['\r', '\n']).next().unwrap_or("");
    let mut f = first.splitn(3, '|');
    let kind = f.next().unwrap_or("");
    let subject = f.next().unwrap_or("");
    format!(
        "{} {}",
        crate::cstr::trunc_string(kind, 8),
        crate::cstr::trunc_string(subject, 64)
    )
}

/// A change the bots must see.  The line is for the log only: what reaches
/// the bots is the full config, owed through
/// `broadcast_full_config_to_all_bots` and coalesced by `flush_bot_config`.
pub fn broadcast_config_to_bots(state: &mut HubState, config_line: &str) {
    crate::hlog_debug!(
        "[HUB] Broadcasting config update to all bots: {}\n",
        config_line_subject(config_line)
    );
    broadcast_full_config_to_all_bots(state);
}

/// Owe every local bot a full config push.  It used to be sent right here,
/// once per accepted update: a burst of N updates (fifty bots reconnecting
/// send two each, and each one reaches every hub) became N full pushes to
/// every bot, while each push only ever carries the current state anyway.
/// `flush_bot_config` sends one, at most once per BOT_CONFIG_PUSH_COALESCE.
pub fn broadcast_full_config_to_all_bots(state: &mut HubState) {
    state.bot_config_pending = true;
}

/// hub_flush_bot_config(): send the owed full config push to every local
/// bot (maintenance loop).
/// End a bot's first-config hold: the config goes out now (full).
pub fn cfg_hold_release(state: &mut HubState, ci: usize) {
    if state.clients[ci].cfg_hold_done {
        return;
    }
    state.clients[ci].cfg_hold_done = true;
    state.clients[ci].cfg_hold_at = 0;
    send_config_to_bot(state, ci, true);
}

pub fn flush_bot_config(state: &mut HubState, now_ts: i64) {
    if state.cfg_holds > 0 {
        // recounted here: a held bot that dropped its link leaves no count
        let mut held = 0;
        for ci in 0..state.clients.len() {
            let c = &state.clients[ci];
            if c.typ != ClientType::Bot || c.cfg_hold_at == 0 || c.cfg_hold_done {
                continue;
            }
            if now_ts - c.cfg_hold_at < CFG_FIRST_HOLD {
                held += 1;
                continue;
            }
            let who = state.who_client(ci);
            crate::hlog_debug!(
                "[HUB] {who} sent no presence within {CFG_FIRST_HOLD} s: config sent without it\n"
            );
            cfg_hold_release(state, ci);
        }
        state.cfg_holds = held;
    }
    if now_ts - state.last_bot_config_push < BOT_CONFIG_PUSH_COALESCE {
        return;
    }
    if state.bot_config_pending {
        send_owed_bot_config(state, now_ts); // every bot, owed ones included
        return;
    }
    if !queue::cfg_owed_take() {
        return;
    }
    // Only bots whose last config frame was lost (queue::cfg_push_lost).
    state.last_bot_config_push = now_ts;
    for ci in state.bot_clients() {
        if state.clients[ci].cfg_owed {
            send_config_to_bot(state, ci, false);
        }
    }
}

/// send_owed_bot_config(): the push itself, past any coalescing window.
fn send_owed_bot_config(state: &mut HubState, now_ts: i64) {
    state.bot_config_pending = false;
    queue::cfg_owed_take();
    state.last_bot_config_push = now_ts;
    let bots = state.bot_clients();
    let mut n = 0;
    for ci in bots {
        if send_config_to_bot(state, ci, false) {
            n += 1;
        }
    }
    crate::hlog_debug!("[HUB] Broadcasted FULL config to {n} bots\n");
}

// ---------------------------------------------------------------------------
// Bot config push
// ---------------------------------------------------------------------------

/// Parse a `c|` push body: `chan|key|modes|op|ts`, or `chan||modes|op|ts`
/// with no key, the only forms a bot the mesh admits writes.  HL2-3 (C
/// process_bot_config_push): the old 4-field fallbacks are gone (one
/// matched 3 fields and stored the stamp as the op), and a line is taken
/// only with op add|del, a stamp, a channel name the bots can JOIN and a key
/// without blank, comma or control byte.  Trailing fields are ignored, as
/// sscanf ignores trailing input.
fn parse_push_channel(data: &str) -> Option<(String, String, i32, String, i64)> {
    const P: &[u8] = b"|";
    // "%64[^|]|%30[^|]|%d|%7[^|]|%lld"
    let c = sscanf(
        data,
        &[
            Fmt::Set(64, P),
            Fmt::Lit("|"),
            Fmt::Set(30, P),
            Fmt::Lit("|"),
            Fmt::Int,
            Fmt::Lit("|"),
            Fmt::Set(7, P),
            Fmt::Lit("|"),
            Fmt::Int,
        ],
    );
    let (chan, key, modes, op, ts) = if c.len() == 5 {
        (
            c[0].s().to_string(),
            c[1].s().to_string(),
            c[2].i() as i32,
            c[3].s().to_string(),
            c[4].i(),
        )
    } else {
        // "%64[^|]||%d|%7[^|]|%lld"
        let c = sscanf(
            data,
            &[
                Fmt::Set(64, P),
                Fmt::Lit("|"),
                Fmt::Lit("|"),
                Fmt::Int,
                Fmt::Lit("|"),
                Fmt::Set(7, P),
                Fmt::Lit("|"),
                Fmt::Int,
            ],
        );
        if c.len() != 4 {
            return None;
        }
        (
            c[0].s().to_string(),
            String::new(),
            c[1].i() as i32,
            c[2].s().to_string(),
            c[3].i(),
        )
    };
    let key_ok = key.bytes().all(|b| b > 0x20 && b != 0x7f && b != b',');
    ((op == "add" || op == "del") && ts > 0 && crate::admin::chan_name_valid(&chan) && key_ok)
        .then_some((chan, key, modes, op, ts))
}

/// process_bot_config_push().
/// One accepted record of a bot's config push, onto the batch forwarded to
/// peer hubs.  A line that would not fit sends the batch first, so nothing
/// accepted is dropped (C: `config_push_sync`).
fn push_sync(state: &mut HubState, s: &mut String, fd: i32, line: &str) {
    if !s.is_empty() && s.len() + line.len() >= MAX_BUFFER {
        mesh::broadcast_sync_to_peers(state, s, fd);
        s.clear();
    }
    s.push_str(line);
}

/// The v| protocol a config push carries (0 when unreadable), -1 when it has
/// no v| line.
fn push_proto(payload: &str) -> i64 {
    payload
        .split('\n')
        .find_map(|l| l.strip_prefix("v|"))
        .map(|v| {
            let v = crate::cstr::atoll(v);
            if v > 0 && v < 1000 { v } else { 0 }
        })
        .unwrap_or(-1)
}

/// The value of a push's hl| line; None when it has none (or one too long to
/// be valid).
fn push_hl(payload: &str) -> Option<&str> {
    payload
        .split('\n')
        .find_map(|l| l.strip_prefix("hl|"))
        .filter(|v| v.len() <= HL_VALUE_MAX)
}

/// Store a bot's hl| (when it changed) and pass it to the peers.
fn bot_hl_store(state: &mut HubState, ci: usize, v: &str) {
    // opt 'F': the store holds still for a held bot too (only n| / h| move)
    if upgrade::config_frozen(state) {
        return;
    }
    let id = state.clients[ci].id.clone();
    let fd = state.clients[ci].fd;
    let Some(b) = state.bots.iter().find(|b| b.uuid == id) else {
        return;
    };
    let cur = b
        .entries
        .iter()
        .find(|e| e.key == "hl")
        .map(|e| (e.value.clone(), e.timestamp));
    if !storage::hublist_valid(v) || cur.as_ref().is_some_and(|(cv, _)| cv == v) {
        return;
    }
    let ts = crate::state::lww_next_ts(cur.map_or(0, |(_, t)| t));
    if !storage::update_entry(state, &id, "hl", v, "", "", ts) {
        return;
    }
    let line = format!("b|{id}|hl|{v}|{ts}\n");
    if line.len() < HL_LINE_MAX + 8 {
        crate::mesh::broadcast_sync_to_peers(state, &line, fd);
    }
    state.config_dirty = true;
}

/// 2.5.5: hold a bot whose hl| names a hub key this network never knew
/// (`netid::hl_unknown`), lift the hold once it no longer does.  A held bot
/// gives nothing to the store and gets no config.
pub fn bot_foreign_check(state: &mut HubState, ci: usize, hl: &str) {
    let bad = crate::netid::hl_unknown(state, hl);
    state.clients[ci].hl_checked = true;
    match bad {
        Some(bad) if !state.clients[ci].foreign_hold => {
            state.clients[ci].foreign_hold = true;
            if !state.clients[ci].hold_logged {
                state.clients[ci].hold_logged = true;
                crate::hlog_warning!(
                    "[NET] {} dials hub {bad}, which this network does not know: \
                     its config is held (nothing taken from it, none sent)\n",
                    state.who_client(ci)
                );
            }
            // tell the bot which hubs, so its log says what to fix
            client_send(&mut state.clients[ci], CMD_NET_HELD, &bad);
        }
        None if state.clients[ci].foreign_hold => {
            state.clients[ci].foreign_hold = false;
            state.clients[ci].hold_logged = false;
            crate::hlog_info!(
                "[NET] {}: every hub it dials is known now, config hold lifted\n",
                state.who_client(ci)
            );
            client_send(&mut state.clients[ci], CMD_NET_HELD, "");
            send_config_to_bot(state, ci, true);
        }
        _ => {}
    }
}

pub fn bot_foreign_recheck(state: &mut HubState) {
    for ci in 0..state.clients.len() {
        let c = &state.clients[ci];
        if c.typ != ClientType::Bot || !c.authenticated || c.retiring {
            continue;
        }
        let id = c.id.clone();
        if let Some(hl) = state.bot_entry(&id, "hl").map(str::to_string) {
            bot_foreign_check(state, ci, &hl);
        }
    }
}

fn process_bot_config_push(state: &mut HubState, ci: usize, payload: &str) {
    if state.clients[ci].typ != ClientType::Bot || !state.clients[ci].authenticated {
        crate::hlog_warning!("[HUB] Rejected config push from non-bot client\n");
        return;
    }
    let id = state.clients[ci].id.clone();
    let fd = state.clients[ci].fd;
    crate::hlog_debug!(
        "[HUB] Processing config push from {id}\n",
        id = state.who_client(ci)
    );
    // The bot's tables may now differ from what it was last sent (a push the
    // hub does not accept stays in them), so its next broadcast goes out.
    state.clients[ci].cfg_sent_hash = None;

    // opt 'h' (OPT_HUB_ONLY_MUTATIONS) enforcement point.  When the network
    // is in hub-only-mutation mode the hub is the SOLE authority for
    // privileged record types, and this is what makes the flag *binding*
    // against a rogue or malicious bot.  The matching bot-side guard only
    // stops a well-behaved bot from issuing the command locally; a modified
    // or compromised bot can ignore it and push the record straight up this
    // path.  These map 1:1 to the bot-side HUB_ONLY_CMDS list: a=+/-admin and
    // chkey, o=+/-oper and chkey, m=+/-usermask, c=join/part.  The bot's own
    // runtime identity (nick 'n', hostmask 'h') and its protocol version 'v'
    // are intrinsic state only the bot can report, so they stay accepted.
    //
    // Bots cannot clear this flag: 'opt|' updates arrive only via
    // CMD_PEER_SYNC (CLIENT_HUB) or CMD_ADMIN_SET_OPT_FLAGS (CLIENT_ADMIN),
    // and the bot dispatch never reaches process_peer_sync.  With the
    // rejection below, once opt 'h' is set a bot can neither mutate
    // privileged records nor escalate to an admin record that would let it
    // clear the flag.
    let hub_only_mutations = state.opt(OPT_HUB_ONLY_MUTATIONS);

    // Task 6 — opt 'F' (OPT_CONFIG_FROZEN): an upgrade run is open, so the
    // store holds still: a bot that restarts mid-roll re-pushes its config on
    // reconnect, and nothing is lost that it will not offer again once the
    // freeze lifts.  Its own nick (n|) and hostmask (h|) are the exception —
    // runtime identity, not config.  A bot that comes back from its upgrade
    // under another nick is opped by its peers only once they learn the new
    // mask, and the run waits for exactly that op (UPGRADE_OPS_WAIT).
    let frozen = upgrade::config_frozen(state);
    if frozen {
        crate::hlog_warning!(
            "[UPGRADE] config frozen: only nick/hostmask taken from config push from {id}\n"
        );
    }

    // v|<proto>|<unused> (docs/passwordless.md §3.4) heads a bot's full
    // push; record-only pushes (user/mask/ban deltas, split frames) carry
    // none.  A bot below BOT_PROTO_USER_FLAGS is refused before a line of it
    // is taken in: it would over-trust restricted users (MESH_MIN_VERSION).
    let proto = push_proto(payload);
    if (0..i64::from(BOT_PROTO_USER_FLAGS)).contains(&proto) {
        crate::hlog_warning!(
            "[HUB] {id} pushes protocol v{proto} (below v{BOT_PROTO_USER_FLAGS}): refused; upgrade it by hand to {MESH_MIN_VERSION}\n",
            id = state.who_client(ci)
        );
        state.clients[ci].refused = true;
        return;
    }

    // 2.5.5 network id: a bot sealed into another network is refused, and one
    // whose hl| names a hub this network never knew is held -- only its hl|
    // is taken (bot_hl_store), so the console can say why.
    if state.clients[ci].net_mismatch {
        return;
    }
    // A bot sends one ni| and one hl|; the hold and network checks read only
    // the first, so a second (a clean one, then a foreign one) is refused.
    let count = |pfx: &str| payload.split('\n').filter(|l| l.starts_with(pfx)).count();
    if count("ni|") > 1 || count("hl|") > 1 {
        crate::hlog_warning!(
            "[NET] {} pushed more than one ni|/hl| line: push ignored\n",
            state.who_client(ci)
        );
        return;
    }
    if !crate::netid::bot_ok(state, ci, payload) {
        state.clients[ci].net_mismatch = true;
        crate::netid::send_bot(state, ci); // again: it drops the link on it
        return;
    }
    {
        let hl = push_hl(payload);
        if let Some(v) = hl {
            bot_foreign_check(state, ci, v);
        }
        state.clients[ci].hl_checked = true;
        if state.clients[ci].foreign_hold {
            if let Some(v) = hl {
                bot_hl_store(state, ci, v);
            }
            state.clients[ci].pushed = true;
            return;
        }
    }

    let work_buf = trunc_string(payload, MAX_BUFFER);
    let mut updates = 0u32;
    let mut sync_buffer = String::new();

    for line in work_buf.split('\n') {
        if line.len() < 2
            || line.starts_with('#')
            || (frozen && !(line.starts_with("n|") || line.starts_with("h|")))
        {
            continue;
        }
        // uf| / uc|: admin flags and oper channel bindings (access.rs).  A bot
        // pushes them for its own chattr / chanoper / +admin / +oper; they are
        // hub-authoritative records exactly like a| / o| / m|.
        if let Some(body) = line
            .strip_prefix("uf|")
            .or_else(|| line.strip_prefix("uc|"))
        {
            let kind = line.as_bytes()[1] as char;
            if hub_only_mutations {
                crate::hlog_warning!(
                    "[HUB] opt 'h' active: REJECTED bot-pushed '{}' record from {} (hub-authoritative)\n",
                    &line[..2],
                    state.who_client(ci)
                );
            } else {
                match access::ingest(state, kind, body, true) {
                    None => crate::hlog_warning!(
                        "[HUB] Ignored invalid '{}' record from {}\n",
                        &line[..2],
                        state.who_client(ci)
                    ),
                    Some(true) => {
                        updates += 1;
                        push_sync(state, &mut sync_buffer, fd, &format!("{line}\n"));
                    }
                    Some(false) => {}
                }
            }
            continue;
        }
        // hl|<addr>/<fp>,...: the hubs this bot dials (the console's hub del
        // preview).  Only the bot knows it, so it is taken under every opt
        // and stamped here when it changed.
        if let Some(v) = line.strip_prefix("hl|") {
            let cur = state.bots.iter().find(|b| b.uuid == id).map(|b| {
                b.entries
                    .iter()
                    .find(|e| e.key == "hl")
                    .map(|e| (e.value.clone(), e.timestamp))
            });
            if !storage::hublist_valid(v) {
                crate::hlog_warning!(
                    "[HUB] Ignored invalid hub list from {id}\n",
                    id = state.who_client(ci)
                );
            } else if let Some(cur) = cur
                && cur.as_ref().is_none_or(|(cv, _)| cv != v)
            {
                let ts = crate::state::lww_next_ts(cur.map_or(0, |(_, t)| t));
                if storage::update_entry(state, &id, "hl", v, "", "", ts) {
                    updates += 1;
                    push_sync(
                        state,
                        &mut sync_buffer,
                        fd,
                        &format!("b|{id}|hl|{v}|{ts}\n"),
                    );
                }
            }
            continue;
        }
        let typ = line.as_bytes()[0] as char;
        if line.as_bytes()[1] != b'|' {
            continue;
        }
        let data = &line[2..];

        if typ == 'v' {
            // read up front (push_proto)
            continue;
        }

        // Reject hub-authoritative record types from bots while opt 'h' is
        // active.  'c' is the exception for what a bot learns (key / modes of
        // a channel that is already managed): that is enforcement, not an
        // admin change, and stays accepted (D43) -- see the 'c' branch below.
        if hub_only_mutations && matches!(typ, 'a' | 'o' | 'm') {
            crate::hlog_warning!(
                "[HUB] opt 'h' active: REJECTED bot-pushed '{typ}' record from {id} (hub-authoritative — mutation must originate from the admin console)\n",
                id = state.who_client(ci)
            );
            continue;
        }

        match typ {
            'c' => {
                let Some((chan, key, modes_val, op, ts)) = parse_push_channel(data) else {
                    crate::hlog_warning!(
                        "[HUB] REJECTED a malformed bot-pushed 'c' line from {}\n",
                        state.who_client(ci)
                    );
                    continue;
                };
                // Opt 'h': a bot may only report the key / modes of a channel
                // the admins already manage; it may not add or remove one
                // (D43).
                if hub_only_mutations && (op != "add" || storage::chan_live(state, &chan).is_none())
                {
                    crate::hlog_warning!(
                        "[HUB] opt 'h' active: REJECTED bot-pushed 'c' {op} for {chan} from {id} (hub-authoritative)\n",
                        id = state.who_client(ci)
                    );
                    continue;
                }
                // Build extra as "key|modes" so the stored value becomes
                // "chan|key|modes|op".
                let extra = trunc_string(&format!("{key}|{modes_val}"), 80);
                let accepted = storage::update_global_entry(state, "c", &chan, &extra, &op, ts);
                crate::hlog_debug!(
                    "[HUB] Channel {chan}: ts={ts} op={op} modes={modes_val} -> {}\n",
                    if accepted { "ACCEPTED" } else { "REJECTED" }
                );
                if accepted {
                    updates += 1;
                    // Sync buffer: include modes for peer hubs.
                    push_sync(
                        state,
                        &mut sync_buffer,
                        fd,
                        &format!("b|{id}|c|{chan}|{key}|{modes_val}|{op}|{ts}\n"),
                    );
                }
            }
            'K' => {
                // K|chan|key|modes|ts: what this bot saw on IRC (learned key,
                // +k/+i).  Never existence: taken only while the channel is
                // managed, under every opt (enforcement, D43).
                if crate::storage::learned_ingest(state, data) {
                    updates += 1;
                    push_sync(state, &mut sync_buffer, fd, &format!("K|{data}\n"));
                } else {
                    crate::hlog_debug!(
                        "[HUB] K| from {id} not taken (channel not managed or not newer)\n",
                        id = state.who_client(ci)
                    );
                }
            }
            'B' => {
                // Enforcement ban: B|chan|mask|expires|flags|setter|reason|op|ts.
                // A bot writes only its own timed bans (modes::ban_bot_write
                // holds the rules); opt 'h' does not gate it (D43).
                let Some(p) = data.rfind('|') else { continue };
                if p == 0 || p >= 1024 {
                    continue;
                }
                let bval = &data[..p];
                let bts = atoll(&data[p + 1..]);
                if crate::modes::ban_bot_write(state, &id, bval, bts) {
                    updates += 1;
                    push_sync(state, &mut sync_buffer, fd, &format!("B|{bval}|{bts}\n"));
                }
            }
            'S' => {
                // Server pool entry (plan §4): storage::pool_bot_write holds
                // the rules.  A stamp-0 line is the bot's offer of its own s|
                // list; opt 'h' drops it (2.5.5 A1).
                let who = state.who_client(ci);
                if let Some((sval, sts)) =
                    crate::storage::pool_bot_write(state, &who, data, hub_only_mutations)
                {
                    updates += 1;
                    push_sync(state, &mut sync_buffer, fd, &format!("S|{sval}|{sts}\n"));
                }
            }
            'J' => {
                // 2.5.7: a server's TLS setting from a bot console (+server
                // <host> verify); pool::tls_bot_write holds the rules (opt h,
                // never over a live record).
                let who = state.who_client(ci);
                if let Some((jval, jts)) =
                    crate::pool::tls_bot_write(state, &who, data, hub_only_mutations)
                {
                    updates += 1;
                    push_sync(state, &mut sync_buffer, fd, &format!("J|{jval}|{jts}\n"));
                }
            }
            'N' => {
                crate::hlog_warning!(
                    "[HUB] Ignored bot-pushed 'N' record from {id} (console only)\n",
                    id = state.who_client(ci)
                );
            }
            'C' | 'D' => {
                // Channel settings and network defaults are written by the
                // console only.
                crate::hlog_warning!(
                    "[HUB] Ignored bot-pushed '{typ}' record from {id} (console only)\n",
                    id = state.who_client(ci)
                );
            }
            'm' => {
                // New format: uuid|mask|add/del|last_used|timestamp.  The old
                // `mask|add/del|timestamp` shape is ignored — the hub drives
                // the config.
                let f = crate::cstr::split_fields(data, 5);
                if f.len() < 5 || !crate::cstr::has_uuid_dashes(f[0]) {
                    continue;
                }
                if f[1].is_empty() || f[1].len() >= MAX_MASK_LEN {
                    continue;
                }
                let Some(ts) = crate::mesh::sync_stamp(f[4]) else {
                    continue;
                };
                let uuid = trunc_string(f[0], 37);
                let mask_s = trunc_string(f[1], MAX_MASK_LEN);
                let act = trunc_string(f[2], 8);
                let last_used = atoll(f[3]);
                let is_active = act == "add";
                // HL2-1: as on the peer path, no mask for an unknown user uuid;
                // HL2-4: and no record for an act that is neither add nor del
                if !state.user_records.iter().any(|u| u.uuid == uuid)
                    || (!is_active && act != "del")
                {
                    continue;
                }
                let found = state
                    .mask_records
                    .iter()
                    .position(|m| m.uuid == uuid && m.mask.eq_ignore_ascii_case(&mask_s));
                let mi = match found {
                    Some(i) => i,
                    None if state.mask_records.len() < MAX_HUB_USER_MASKS
                        && !crate::state::ts_ahead(ts)
                        && (is_active || !crate::storage::purge_floor_blocks(state, ts)) =>
                    {
                        state.mask_records.push(crate::state::MaskRecord {
                            uuid: uuid.clone(),
                            mask: mask_s.clone(),
                            ..Default::default()
                        });
                        state.mask_records.len() - 1
                    }
                    None => continue,
                };
                let cur = &state.mask_records[mi];
                if !crate::state::lww_accepts(ts, is_active, cur.timestamp, cur.is_active) {
                    // Activity repair, outside LWW: not an update.
                    crate::activity::raise(state, crate::activity::Slot::Mask(mi), last_used);
                    continue;
                }
                let m = &mut state.mask_records[mi];
                m.is_active = is_active;
                if last_used > m.last_used {
                    m.last_used = last_used;
                }
                m.timestamp = ts;
                state.config_dirty = true;
                updates += 1;
                push_sync(
                    state,
                    &mut sync_buffer,
                    fd,
                    &format!("m|{uuid}|{mask_s}|{act}|{last_used}|{ts}\n"),
                );
            }
            'o' | 'a' => {
                // hub_parse_user_record: uuid|name|pubkey|act|seen|ts|.  LWW
                // by timestamp.  Outside opt 'h' the network lets bots
                // create/re-key users (+admin/+oper/chkey); a keyless push
                // never erases a key the hub already holds.
                let Some(incoming) = crate::config::parse_user_record(data, typ) else {
                    continue;
                };
                if incoming.timestamp <= 0 {
                    continue;
                }
                let found = state
                    .user_records
                    .iter()
                    .position(|u| u.uuid == incoming.uuid);
                let ui = match found {
                    Some(i) => i,
                    None if state.user_records.len() < MAX_HUB_USER_RECORDS
                        && !crate::state::ts_ahead(incoming.timestamp)
                        && (incoming.is_active
                            || !crate::storage::purge_floor_blocks(state, incoming.timestamp)) =>
                    {
                        state.user_records.push(crate::state::UserRecord {
                            uuid: incoming.uuid.clone(),
                            ..Default::default()
                        });
                        state.user_records.len() - 1
                    }
                    None => continue,
                };
                let cur = &state.user_records[ui];
                if !crate::state::lww_accepts(
                    incoming.timestamp,
                    incoming.is_active,
                    cur.timestamp,
                    cur.is_active,
                ) && !crate::mesh::user_tie_wins(&incoming, cur)
                {
                    // Activity repair, outside LWW: not an update.
                    crate::activity::raise(
                        state,
                        crate::activity::Slot::User(ui),
                        incoming.last_seen,
                    );
                    continue;
                }
                {
                    let u = &mut state.user_records[ui];
                    u.name = incoming.name;
                    u.typ = typ;
                    u.is_active = incoming.is_active;
                    if incoming.last_seen > u.last_seen {
                        u.last_seen = incoming.last_seen;
                    }
                    u.timestamp = incoming.timestamp;
                    if incoming.has_pubkey {
                        u.pubkey_b64 = incoming.pubkey_b64;
                        u.has_pubkey = true;
                    }
                }
                state.config_dirty = true;
                updates += 1;
                let uline = crate::config::format_user_record(&state.user_records[ui]);
                if uline.len() < USER_LINE_MAX {
                    push_sync(state, &mut sync_buffer, fd, &uline);
                }
            }
            'h' => {
                // Hostmask: h|nick!user@host|timestamp
                let conv = sscanf(data, &[Fmt::Set(255, b"|"), Fmt::Lit("|"), Fmt::Int]);
                if conv.len() != 2 {
                    continue;
                }
                let hostmask = conv[0].s().to_string();
                let ts = conv[1].i();
                let accepted = storage::update_entry(state, &id, "h", &hostmask, "", "", ts);
                crate::hlog_debug!(
                    "[HUB] Hostmask {hostmask}: ts={ts} -> {}\n",
                    if accepted { "ACCEPTED" } else { "REJECTED" }
                );
                if accepted {
                    updates += 1;
                    push_sync(
                        state,
                        &mut sync_buffer,
                        fd,
                        &format!("b|{id}|h|{hostmask}|{ts}\n"),
                    );
                }
            }
            'n' => {
                // Nick: n|nickname|timestamp.  The field width is 31, not 32:
                // a 32-char field plus its NUL overflowed nick[32] by a byte,
                // reachable by any authenticated bot.
                let conv = sscanf(data, &[Fmt::Set(31, b"|"), Fmt::Lit("|"), Fmt::Int]);
                if conv.len() != 2 {
                    continue;
                }
                let nick = conv[0].s().to_string();
                let ts = conv[1].i();
                let accepted = storage::update_entry(state, &id, "n", &nick, "", "", ts);
                crate::hlog_debug!(
                    "[HUB] Nick {nick}: ts={ts} -> {}\n",
                    if accepted { "ACCEPTED" } else { "REJECTED" }
                );
                if accepted {
                    updates += 1;
                    crate::presence::roster_mark_dirty(state, true); // the tree shows the stored nick
                    push_sync(
                        state,
                        &mut sync_buffer,
                        fd,
                        &format!("b|{id}|n|{nick}|{ts}\n"),
                    );
                }
            }
            _ => {}
        }
    }

    // A user this push created without uf| / uc| gets what it could do
    // before flags (access::migrate).
    if access::migrate(state) > 0 {
        updates += 1;
    }
    // A hubless bot's removal may have left no +a admin: undo it everywhere.
    if updates > 0 {
        let from = state.who_client(ci);
        if let Some((floor, _)) = access::admin_floor_restore(state, &from)
            && !floor.is_empty()
        {
            mesh::broadcast_sync_to_peers(state, &floor, -1);
        }
    }

    let first_push = !state.clients[ci].pushed;
    state.clients[ci].pushed = true;

    if updates > 0 {
        crate::hlog_debug!(
            "[HUB] Applied {updates} updates from {id}\n",
            id = state.who_client(ci)
        );
        // Update "seen" to track the last successful sync.
        storage::update_entry(state, &id, "seen", "", "", "", now());
        state.config_dirty = true;
        if !sync_buffer.is_empty() {
            mesh::broadcast_sync_to_peers(state, &sync_buffer, fd);
        }
        // Send the FULL config to all connected bots: this keeps them
        // consistent even when one of them missed an earlier update.
        broadcast_full_config_to_all_bots(state);
    } else if first_push && let Some(i) = state.client_by_fd(fd) {
        send_config_to_bot(state, i, true);
    }
}

// ---------------------------------------------------------------------------
// Bot command dispatch
// ---------------------------------------------------------------------------

/// CMD_BOT_DELTA: one key change for this bot, forwarded to peers as a single
/// DELTA rather than a full config push (mesh.md Phase 4).
/// 2.5.7 (review 2026-12-13 CM-4), C bot_delta_rekey_answer: a "pub" delta
/// from a 2.5.7 bot (68-byte hello) is answered with CMD_REKEY_ACK: "ok|<pub>"
/// when the key this hub now stores for the bot is that one (taken now or
/// already held), else "no|<pub>".  The bot signs with the new key only after
/// "ok".
fn bot_delta_rekey_answer(state: &mut HubState, ci: usize, payload: &str) {
    if !state.clients[ci].bot_auth_v2 {
        return;
    }
    let Some(rest) = payload.strip_prefix("pub|") else {
        return;
    };
    let val = rest.split('|').next().unwrap_or("");
    if val.is_empty() || val.len() > COMBINED_KEY_B64 {
        return;
    }
    let uuid = state.clients[ci].id.clone();
    let ok = state.bot_entry(&uuid, "pub") == Some(val);
    let ans = format!("{}|{val}", if ok { "ok" } else { "no" });
    if !send_cmd_to_bot(&mut state.clients[ci], CMD_REKEY_ACK, &ans) {
        crate::hlog_warning!(
            "[HUB] Could not queue rekey acknowledgment to {}\n",
            state.who_client(ci)
        );
        state.clients[ci].refused = true;
        return;
    }
    let who = state.who_client(ci);
    crate::hlog_info!(
        "[HUB] Rekey from {}: {}\n",
        who,
        if ok {
            "new key stored, acceptance queued"
        } else {
            "new key not stored, refusal queued"
        }
    );
}

fn process_bot_delta(state: &mut HubState, ci: usize, payload: &str) {
    state.clients[ci].cfg_sent_hash = None; // as for CMD_CONFIG_PUSH
    let conv = sscanf(
        payload,
        &[
            Fmt::Set(31, b"|"),
            Fmt::Lit("|"),
            Fmt::Set(1023, b"|"),
            Fmt::Lit("|"),
            Fmt::Int,
        ],
    );
    let id = state.clients[ci].id.clone();
    if conv.len() < 2 {
        crate::hlog_warning!(
            "[HUB] Invalid CMD_BOT_DELTA from {id} — ignoring\n",
            id = state.who_client(ci)
        );
        return;
    }
    let key = conv[0].s().to_string();
    let val = conv[1].s().to_string();
    let mut ts = conv.get(2).map_or(0, |c| c.i());
    if ts == 0 {
        ts = now();
    }

    // 2.5.5 network id: an hl| delta is looked at first; a held bot's other
    // deltas are not taken.
    if key == "hl" {
        bot_foreign_check(state, ci, &val);
    }
    if state.clients[ci].net_mismatch {
        return;
    }
    if state.clients[ci].foreign_hold {
        if key == "hl" {
            bot_hl_store(state, ci, &val);
        }
        return;
    }

    // Change 3 — opt 'h' (OPT_HUB_ONLY_MUTATIONS): the delta path bypasses
    // the reject-list that process_bot_config_push enforces, letting a
    // compromised bot mutate hub-authoritative records (a/o/m/c/p) that the
    // storage layer routes to global storage.  The same guard applies here so
    // the flag is binding on every bot-write path.
    if state.opt(OPT_HUB_ONLY_MUTATIONS) && matches!(key.as_str(), "a" | "o" | "m" | "c" | "p") {
        crate::hlog_warning!(
            "[HUB] opt 'h' active: REJECTED bot delta '{key}' from {id} (hub-authoritative)\n",
            id = state.who_client(ci)
        );
        return;
    }
    // 2.5.5 A1 defence in depth: of the per-bot keys the store takes, a bot
    // writes only its own nick (n), hostmask (h), public key (pub) and hub
    // list (hl).  t / seen / d are the hub's own metadata; under opt 'h' a
    // bot may not set them either.
    if state.opt(OPT_HUB_ONLY_MUTATIONS) && matches!(key.as_str(), "t" | "seen" | "d") {
        crate::hlog_warning!(
            "[HUB] opt 'h' active: REJECTED bot delta '{key}' from {id} (hub metadata)\n",
            id = state.who_client(ci)
        );
        return;
    }

    // Task 6 — opt 'F' (OPT_CONFIG_FROZEN): while an upgrade run is open the
    // store does not move, or a node that restarts mid-roll comes back
    // against a config its neighbours have not seen.  The bot's nick and
    // hostmask still move (see process_bot_config_push).
    if upgrade::config_frozen(state) && key != "n" && key != "h" {
        crate::hlog_warning!(
            "[UPGRADE] config frozen: REJECTED bot delta '{key}' from {id}\n",
            id = state.who_client(ci)
        );
        return;
    }

    // Change 3b's per-bot key whitelist and value caps are enforced centrally
    // in storage::update_entry (the single choke point shared by this delta
    // path, the config push, the peer sync and config load), so a rejected
    // key/value simply returns "not accepted" below.
    crate::hlog_debug!(
        "[HUB] BOT_DELTA from {id}: key={key} ({} bytes) ts={ts}\n",
        val.len(),
        id = state.who_client(ci)
    );
    if !storage::update_entry(state, &id, &key, &val, "", "", ts) {
        return;
    }
    state.config_dirty = true;
    if key == "n" {
        crate::presence::roster_mark_dirty(state, true); // the tree shows the stored nick
    }

    // The delta line forwarded to peers uses the existing process_peer_sync
    // wire format, compatible with its strrchr-based timestamp parsing.  The
    // Lamport seq lives in the queued message's coalesce metadata ONLY: it
    // must NOT be embedded in the payload, because the receiver reads the
    // last pipe as the timestamp and extra trailing fields corrupt the value.
    let seq = state.next_lamport_seq();
    let delta_line = format!("b|{id}|{key}|{val}|{ts}\n");
    if delta_line.len() >= MAX_BUFFER {
        return;
    }
    let coalesce = format!("{}|{id}|{key}", state.hub_uuid);
    mesh::sync_send_to_peers(
        state,
        &delta_line,
        -1,
        false,
        Lane::Delta,
        Some((&coalesce, seq)),
    );

    // The local bots learn the new hostmask / nick from the next coalesced
    // push (within BOT_CONFIG_PUSH_COALESCE), not one full push per delta:
    // a reconnect burst made that O(deltas x bots) frames of the same state.
    broadcast_full_config_to_all_bots(state);
}

/// CMD_BOT_RELAY: `target_uuid|<sealed frame>` — forward to the target bot.
///
/// The hub KNOWS the sender's identity from the authenticated session
/// (`client.id`), so it prepends that UUID to the forwarded CMD_BOT_MSG
/// payload and the receiver can verify the sender's GCM AAD binding.
fn process_bot_relay(state: &mut HubState, ci: usize, payload: &str) {
    let id = state.clients[ci].id.clone();
    let Some(bar) = payload.find('|') else {
        crate::hlog_warning!(
            "[HUB] Invalid CMD_BOT_RELAY payload from {id}\n",
            id = state.who_client(ci)
        );
        return;
    };
    let target_uuid = &payload[..bar];
    if target_uuid.is_empty() || target_uuid.len() >= 64 {
        crate::hlog_warning!(
            "[HUB] CMD_BOT_RELAY bad UUID len from {id}\n",
            id = state.who_client(ci)
        );
        return;
    }
    let t = now();
    let c = &mut state.clients[ci];
    if c.relay_window != t {
        c.relay_window = t;
        c.relay_count = 0;
    }
    c.relay_count += 1;
    if c.relay_count > BOT_RELAY_PER_SEC {
        if c.relay_count == BOT_RELAY_PER_SEC + 1 {
            crate::hlog_warning!(
                "[HUB] CMD_BOT_RELAY: {id} sends over {BOT_RELAY_PER_SEC} a second — dropping the rest\n",
                id = state.who_client(ci)
            );
        }
        return;
    }
    let target_uuid = target_uuid.to_string();
    let relay_payload = trunc_string(&payload[bar + 1..], MAX_BUFFER);
    crate::hlog_debug!(
        "[HUB] CMD_BOT_RELAY from {id} to {target_uuid}\n",
        id = state.who_client(ci),
        target_uuid = state.who('b', &target_uuid)
    );

    if let Some(ti) = state.bot_client(&target_uuid) {
        bot_relay_deliver(state, ti, &id, &relay_payload);
        return;
    }
    // Not one of ours: the target may be homed on any hub in the mesh, as
    // many hops out as the peer links go.  Flood it under a fresh id — but
    // only for a bot the config knows, so a bot cannot make the whole mesh
    // carry frames for uuids nobody will ever deliver.
    if !state
        .bots
        .iter()
        .any(|b| b.is_active && b.uuid == target_uuid)
    {
        crate::hlog_warning!(
            "[HUB] CMD_BOT_RELAY: target {target_uuid} is not a known bot\n",
            target_uuid = state.who('b', &target_uuid)
        );
        return;
    }
    let request_id = opflow::generate_request_id();
    opflow::forward_seen_check_and_add(state, &request_id);
    let sent = bot_relay_forward(
        state,
        &request_id,
        now(),
        &id,
        &target_uuid,
        &relay_payload,
        -1,
    );
    if sent == 0 {
        crate::hlog_warning!(
            "[HUB] CMD_BOT_RELAY: target {target_uuid} not connected and no peer to forward to\n",
            target_uuid = state.who('b', &target_uuid)
        );
    } else {
        crate::hlog_debug!(
            "[HUB] CMD_BOT_RELAY: {target_uuid} not local — forwarded (id:{request_id}) to {sent} peer(s)\n",
            target_uuid = state.who('b', &target_uuid)
        );
    }
}

/// Hand a sealed payload to local bot `ti` as CMD_BOT_MSG
/// `<sender>|<sealed frame>`.  The sender is the uuid the originating hub
/// authenticated, which is what the bot binds the GCM AAD to.
fn bot_relay_deliver(state: &mut HubState, ti: usize, sender: &str, sealed: &str) -> bool {
    let target_uuid = state.who_client(ti);
    let forwarded = format!("{sender}|{sealed}");
    if forwarded.len() + 5 > MAX_BUFFER {
        crate::hlog_warning!("[HUB] CMD_BOT_RELAY: forwarded payload too long\n");
        return false;
    }
    if send_cmd_to_bot(&mut state.clients[ti], CMD_BOT_MSG, &forwarded) {
        crate::hlog_debug!(
            "[HUB] CMD_BOT_RELAY: forwarded to {target_uuid} ({} bytes)\n",
            forwarded.len()
        );
        true
    } else {
        crate::hlog_warning!("[HUB] CMD_BOT_RELAY: write to {target_uuid} failed\n");
        false
    }
}

/// Flood one relay to every authenticated peer except `exclude_fd`.  Returns
/// how many peers took it.
fn bot_relay_forward(
    state: &mut HubState,
    request_id: &str,
    origin_ts: i64,
    sender: &str,
    target: &str,
    sealed: &str,
    exclude_fd: i32,
) -> usize {
    let fwd = format!("{request_id}|{origin_ts}|{sender}|{target}|{sealed}");
    if fwd.len() + 5 > MAX_BUFFER {
        crate::hlog_warning!("[HUB] CMD_BOT_RELAY: too long to forward to peers\n");
        return 0;
    }
    let mut sent = 0;
    for c in state.clients.iter_mut() {
        if c.typ != ClientType::Hub || !c.authenticated || c.fd == exclude_fd {
            continue;
        }
        // DELTA, not URGENT: a full lane drops the oldest relay, while a full
        // URGENT lane would take the peer link down with it.
        if let Some(m) = QueuedMsg::new(CMD_BOT_RELAY_FWD, Lane::Delta, fwd.as_bytes())
            && queue::enqueue(c, m)
        {
            sent += 1;
        }
        queue::drain_writable(c);
    }
    sent
}

/// A uuid a peer names in a forwarded relay: plain id characters only, so it
/// cannot smuggle a separator or a control byte into a bot frame or a log.
fn bot_relay_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() < 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// CMD_BOT_RELAY_FWD from a peer: deliver it if the target is ours, else pass
/// it on.  Payload: `id|origin_ts|sender_uuid|target_uuid|<sealed frame>`.
pub fn process_peer_bot_relay(state: &mut HubState, ci: usize, payload: &str) {
    let peer_fd = state.clients[ci].fd;
    let f: Vec<&str> = payload.splitn(5, '|').collect();
    if f.len() < 5 || !bot_relay_id_ok(f[0]) || !bot_relay_id_ok(f[2]) || !bot_relay_id_ok(f[3]) {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] Invalid BOT_RELAY_FWD payload from peer {ip}\n");
        return;
    }
    let (id, sender, target) = (f[0], f[2], f[3]);
    let sealed = f[4].trim_end_matches(['\r', '\n']);
    // Opaque to the hub (bots send "~B2 <b64>"): only require a non-empty
    // blob with no control bytes, so it cannot break a bot frame or a log.
    if sealed.is_empty() || sealed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        let ip = state.clients[ci].ip.clone();
        crate::hlog_warning!("[HUB] BOT_RELAY_FWD without a sealed payload from peer {ip}\n");
        return;
    }
    let origin_ts = atoll(f[1]);
    // atoll saturates: age only for a positive stamp (now - i64::MIN overflows)
    let age = if origin_ts > 0 { now() - origin_ts } else { 0 };
    if origin_ts <= 0 || !(-BOT_RELAY_FWD_TTL..=BOT_RELAY_FWD_TTL).contains(&age) {
        crate::hlog_debug!("[HUB] Dropping stale BOT_RELAY_FWD (id:{id}, age={age}s)\n");
        return;
    }
    if opflow::forward_seen_check_and_add(state, id) {
        return; // around a cycle
    }
    if let Some(ti) = state.bot_client(target) {
        crate::hlog_debug!("[HUB] BOT_RELAY_FWD {id}: {sender} -> local bot {target}\n");
        bot_relay_deliver(state, ti, sender, sealed);
        return;
    }
    let sent = bot_relay_forward(state, id, origin_ts, sender, target, sealed, peer_fd);
    crate::hlog_debug!("[HUB] BOT_RELAY_FWD {id} for {target} passed on to {sent} peer(s)\n");
}

/// process_bot_command().
/// 2.5.7: the bot commands the hub answers to the sender (a pull or a
/// query).  Not served until the link is sequenced both ways (HC-5): a real
/// bot is within a round trip of that, so only a client that never finishes
/// the framing could have the hub queue replies for it in the meantime.
fn bot_cmd_is_query(cmd: u8) -> bool {
    matches!(
        cmd,
        CMD_ACTIVITY_QUERY
            | CMD_CONFIG_PULL
            | CMD_BOT_TREE_PULL
            | CMD_CHAN_REQUEST
            | CMD_USER_CHAN_REQUEST
    )
}

fn process_bot_command(state: &mut HubState, ci: usize, cmd: u8, payload: &str) {
    if bot_cmd_is_query(cmd) && !(state.clients[ci].link_offered && state.clients[ci].link_rx_seq) {
        if !state.clients[ci].query_held_logged {
            state.clients[ci].query_held_logged = true;
            crate::hlog_debug!(
                "[HUB] {} sent a query (cmd 0x{:02x}) before the sequenced link framing: \
                 not answered\n",
                state.who_client(ci),
                cmd
            );
        }
        return;
    }
    match cmd {
        CMD_PING => {
            if !HIDEPINGPONG {
                crate::hlog_debug!("[HUB] {} PING\n", state.who_client(ci));
            }
        }
        CMD_BOT_PRESENCE => presence::process_bot_presence(state, ci, payload),
        CMD_SERVER_REPORT => crate::pool::server_report(state, ci, payload),
        CMD_BOT_IRC_SRC => {
            if crate::pool::irc_src(state, ci, payload) {
                presence::roster_mark_dirty(state, true);
                bot_config_owe(&mut state.clients[ci]); // its I| (2.5.7 PL-2)
            }
        }
        CMD_BOT_IRC_LINK => {
            if crate::pool::irc_link(state, ci, payload) {
                presence::roster_mark_dirty(state, true);
            }
        }
        CMD_BOT_CHAN_STATE => {
            if crate::pool::bot_chan_state(state, ci, payload) {
                presence::roster_mark_dirty(state, true);
            } else if !crate::pool::chan_state_ok(payload) {
                crate::hlog_debug!(
                    "[HUB] Malformed channel state from {} dropped\n",
                    state.who_client(ci)
                );
            }
        }
        // Phase 5: the bot's tree diverged from a delta — send it the whole one.
        CMD_BOT_TREE_PULL => presence::tree_pull(state, ci),
        CMD_ACTIVITY => crate::activity::process(state, ci, payload),
        CMD_ACTIVITY_QUERY => crate::activity::process_query(state, ci, payload),
        CMD_UPGRADE_READY => upgrade::bot_report(state, ci, CMD_UPGRADE_READY, payload),
        CMD_UPGRADE_RESULT => upgrade::bot_report(state, ci, CMD_UPGRADE_RESULT, payload),
        CMD_UPGRADE_PROGRESS => upgrade::bot_report(state, ci, CMD_UPGRADE_PROGRESS, payload),
        CMD_CONFIG_PUSH => process_bot_config_push(state, ci, payload),
        CMD_CONFIG_PULL => {
            // A delta did not apply, or the keepalive's c| did not match what
            // the bot holds: a full push.  A burst collapses into the one
            // queued frame.
            crate::hlog_debug!("[HUB] Config PULL request from {}\n", state.who_client(ci));
            crate::stats::cfg_pull();
            send_config_to_bot(state, ci, true);
        }
        CMD_BOT_DELTA => {
            process_bot_delta(state, ci, payload);
            bot_delta_rekey_answer(state, ci, payload);
        }
        CMD_CHAN_REQUEST => opflow::process_chan_request(state, ci, payload),
        CMD_USER_CHAN_REQUEST => crate::elect::process_user_chan_request(state, ci, payload),
        CMD_CHAN_REPLY => opflow::process_chan_reply(state, ci, payload),
        CMD_CHAN_PROBE_ACK => crate::elect::process_probe_ack(state, ci, payload),
        CMD_CHAN_DONE => crate::elect::process_done(state, ci, payload),
        CMD_CHAN_WHO => crate::elect::process_who(state, ci, payload),
        CMD_CHAN_EVENT => crate::modes::chan_event_receive(state, ci, payload),
        CMD_BOT_FLOOD => bot_flood(state, ci, payload), // 2.5.7 (BF-3)
        CMD_BOT_RELAY => process_bot_relay(state, ci, payload),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Authentication frames
// ---------------------------------------------------------------------------

/// v3 hub peer authentication (Ed25519 signature, no password).
/// Format: `HUBv3|<uuid>|<port>|<name>|<bind_ip>|<ts>|<sig_b64>`.
/// Review 7b: true when a HUBv3 hello with this ephemeral key was accepted in
/// the last HELLO_SEEN_SECS -- a replay, which would otherwise take over the
/// live link -- else it is remembered.  Only verified, fresh hellos get here,
/// so the ring holds real peers' hellos only.
fn hello_replayed(state: &mut HubState, eph: &[u8; 32]) -> bool {
    let t = now();
    if state
        .hello_seen
        .iter()
        .any(|(k, at)| *at != 0 && t - at <= HELLO_SEEN_SECS && crypto::ct_eq(k, eph))
    {
        return true;
    }
    let at = state.hello_seen_next;
    if state.hello_seen.len() < HELLO_SEEN_MAX {
        state.hello_seen.push((*eph, t));
    } else {
        state.hello_seen[at] = (*eph, t);
    }
    state.hello_seen_next = (at + 1) % HELLO_SEEN_MAX;
    false
}

/// Review 7a: peer `pi` already has a live link when `ci`, a link it dialled,
/// authenticates.  Both dialled by it: the new one is a reconnect and replaces
/// the old.  One dialled each way (both hubs dialled at once): the link the
/// lower uuid dialled stays, so the two hubs keep the same one without
/// talking.  True when `ci` stays; the old link is then shut down and reaped
/// on its EOF, as in auth::supersede_bot_sessions.
fn peer_link_tie(state: &mut HubState, pi: usize, ci: usize) -> bool {
    let peer_fd = state.peers[pi].fd;
    let old = if state.peers[pi].connected {
        (0..state.clients.len()).find(|&i| {
            let c = &state.clients[i];
            i != ci && c.typ == ClientType::Hub && c.fd >= 0 && c.fd == peer_fd
        })
    } else {
        None
    };
    let Some(oi) = old else { return true };
    let peer_uuid = state.peers[pi].uuid.clone();
    let keep_new = state.clients[oi].inbound || peer_uuid.as_str() < state.hub_uuid.as_str();
    if keep_new {
        crate::hlog_info!(
            "[MESH] {}: a second link (old one from {}) — keeping the new one\n",
            state.who('h', &peer_uuid),
            state.clients[oi].ip
        );
        let o = &mut state.clients[oi];
        o.superseded = true;
        if let Some(s) = o.sock.as_ref() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    } else {
        crate::hlog_info!(
            "[MESH] {} dialled while our link to it is up — ours stays (the lower uuid's link wins)\n",
            state.who('h', &peer_uuid)
        );
    }
    keep_new
}

fn handle_hubv3(state: &mut HubState, ci: usize, payload: &str, eph: &[u8; 32]) -> bool {
    let ip = state.clients[ci].ip.clone();
    let fd = state.clients[ci].fd;

    let work = trunc_string(&payload[6..], MAX_BUFFER);
    let mut tok = Tok::new(&work);
    let fields: Vec<Option<&str>> = (0..6).map(|_| tok.next("|")).collect();
    if fields.iter().any(Option::is_none) {
        crate::hlog_warning!("[HUB] v3 peer auth: malformed payload from {ip}\n");
        auth::disconnect_client(state, ci);
        return false;
    }
    let peer_uuid = trunc_string(fields[0].unwrap(), 64);
    let claimed_port = crate::cstr::atoi(fields[1].unwrap());
    let peer_name = trunc_string(fields[2].unwrap(), 64);
    let peer_bind_ip = trunc_string(fields[3].unwrap(), 64);
    let ts_str = trunc_string(fields[4].unwrap(), 32);
    let sig_b64 = trunc_string(fields[5].unwrap(), 128);
    // 2.5.7 (HM-1): later tokens: v4=<b64> once; others are for later
    // versions.  With it sig_v3 is ignored.
    let mut sig4_b64 = String::new();
    let (mut has_v4, mut v4_bad) = (false, false);
    while let Some(t) = tok.next("|") {
        let Some(v) = t.strip_prefix("v4=") else {
            continue;
        };
        if has_v4 || v.len() >= 128 {
            v4_bad = true;
        } else {
            sig4_b64 = v.to_string();
        }
        has_v4 = true;
    }
    if v4_bad {
        crate::hlog_warning!("[HUB] v3 peer auth: malformed payload from {ip}\n");
        auth::disconnect_client(state, ci);
        return false;
    }

    // Locate the peer entry by UUID; a stored pubkey is required.
    let Some(pi) = state
        .peers
        .iter()
        .position(|p| !p.uuid.is_empty() && p.uuid == peer_uuid)
        .filter(|&i| state.peers[i].has_pubkey)
    else {
        crate::hlog_warning!(
            "[HUB] v3 peer auth: no pubkey on file for {peer_uuid} (from {ip}) — add the peer with its 88-char pubkey.\n",
            peer_uuid = state.who('h', &peer_uuid)
        );
        ratelimit::record_failed_auth(state, &ip, "unknown hub");
        auth::disconnect_client(state, ci);
        return false;
    };

    // 2.5.7 (HM-1): a v3-only hello (a 2.5.6 peer) is still taken; no pin
    // holds a peer to v4 (Robert 2026-12-15: the downgrade goes with the v3
    // hello itself in 2.5.8).

    // Reconstruct the transcript the sender committed to and verify it.  v4
    // binds the hello to us (our uuid) and to this sealed box (its eph key),
    // so it cannot be re-sealed to another hub.
    let transcript = if has_v4 {
        peer_hello_v4_transcript(
            &peer_uuid,
            &ts_str,
            claimed_port,
            &peer_name,
            &peer_bind_ip,
            &state.hub_uuid,
            eph,
        )
    } else {
        format!(
            "irchub-peer-auth-v3|{peer_uuid}|{ts_str}|{claimed_port}|{peer_name}|{peer_bind_ip}"
        )
    };
    if transcript.len() >= 512 {
        crate::hlog_error!("[HUB] v3 peer auth: transcript overflow\n");
        auth::disconnect_client(state, ci);
        return false;
    }

    let sig = crypto::b64_decode(if has_v4 { &sig4_b64 } else { &sig_b64 });
    let sig_len = sig.as_ref().map_or(0, |s| s.len());
    if sig_len != ED25519_SIG_LEN {
        crate::hlog_warning!("[HUB] v3 peer auth: bad signature length {sig_len}\n");
        ratelimit::record_failed_auth(state, &ip, "bad hub signature");
        auth::disconnect_client(state, ci);
        return false;
    }
    let sig_ok = crypto::ed25519_verify(
        &state.peers[pi].ed_pub,
        transcript.as_bytes(),
        sig.as_ref().unwrap(),
    );
    if !sig_ok {
        crate::hlog_warning!(
            "[HUB] {} peer auth: signature verify FAILED for {peer_uuid} (from {ip})\n",
            if has_v4 { "v4" } else { "v3" },
            peer_uuid = state.who('h', &peer_uuid)
        );
        ratelimit::record_failed_auth(state, &ip, "bad hub signature");
        auth::disconnect_client(state, ci);
        return false;
    }

    // Freshness window (±60 s).
    let client_ts = atoll(&ts_str);
    // a negative stamp is as stale as it gets; for one >= 0 the difference
    // cannot overflow
    let skew = if client_ts < 0 {
        i64::MAX
    } else {
        now() - client_ts
    };
    if skew.abs() > 60 {
        crate::hlog_warning!(
            "[HUB] v3 peer auth: timestamp skew {skew}s (max 60) for {peer_uuid}\n",
            peer_uuid = state.who('h', &peer_uuid)
        );
        ratelimit::record_failed_auth(state, &ip, "hub clock skew");
        auth::disconnect_client(state, ci);
        return false;
    }
    // Review 7b: the sealed box opens with the hello's ephemeral key (its
    // first 32 bytes); seen inside the window, it is replayed.
    if hello_replayed(state, eph) {
        crate::hlog_warning!(
            "[HUB] v3 peer auth: replayed hello for {} from {ip} — refused\n",
            state.who('h', &peer_uuid)
        );
        auth::disconnect_client(state, ci);
        return false;
    }
    if !peer_link_tie(state, pi, ci) {
        auth::disconnect_client(state, ci);
        return false;
    }

    // Accept.
    {
        let c = &mut state.clients[ci];
        c.typ = ClientType::Hub;
        c.authenticated = true;
        // D2: grow the buffers — peers exchange bulk anti-entropy sync.
        c.promote_buffers();
    }
    crate::ratelimit::known_ip_note(state, &ip);
    state.peers[pi].connected = true;
    state.peers[pi].fd = fd;
    state.peers[pi].remote_ip = ip.clone();
    if state.peers[pi].friendly_name.is_empty() && crate::state::name_valid(&peer_name) {
        state.peers[pi].friendly_name = peer_name.clone();
    }
    // If this process is the product of an upgrade this peer drove, close that
    // run out now that there is a peer to tell.
    upgrade::report_pending(state, ci);
    crate::uhist::send_digest(state, ci);
    crate::upgrade::plan_send_digest(state, ci);
    state.clients[ci].id = trunc_string(
        if !state.peers[pi].friendly_name.is_empty() {
            &state.peers[pi].friendly_name
        } else if crate::state::name_valid(&peer_name) {
            &peer_name
        } else {
            "HUB-PEER"
        },
        64,
    );

    crate::hlog_info!(
        "[HUB] {} Peer authenticated by Ed25519 signature: {} ({peer_uuid})\n",
        if has_v4 { "v4" } else { "v3" },
        if peer_name.is_empty() {
            &ip
        } else {
            &peer_name
        },
        peer_uuid = state.who('h', &peer_uuid)
    );

    state.clients[ci].peer_heard = true; // its signed hello was the first frame
    link_offer(state, ci, Some(&peer_uuid));
    crate::netid::link_up(state, ci); // 2.5.5: our id before any sync
    crate::presence2::link_up(state, ci);

    // Initial full-state sync to the newly authenticated peer.
    let init_sync = mesh::generate_sync_packet(state);
    mesh::peer_enqueue_sync(state, ci, CMD_PEER_SYNC, Lane::Bulk, &init_sync, None);
    crate::activity::send_bans(state, ci);
    true
}

/// The pre-authentication half of the pump.  False means the client was
/// disconnected.
fn handle_unauthenticated(state: &mut HubState, ci: usize, data: &[u8]) -> bool {
    let packet_len = data.len();

    // Detect the packet type: a bot UUID (plaintext, 36 chars, hex+hyphens)
    // or a mid-handshake bot packet (the 64-byte signature).  2.5.7 (HC-1):
    // also uuid(36) || nonce(32).  Tested before the HUBv3 sealed-box
    // attempt: 68 bytes is long enough to be tried as one.
    let looks_like_uuid = (packet_len == BOT_UUID_TEXT_LEN || packet_len == BOT_AUTH_V2_FRAME_LEN)
        && data[..BOT_UUID_TEXT_LEN]
            .iter()
            .all(|&c| c.is_ascii_hexdigit() || c == b'-');

    if looks_like_uuid || state.clients[ci].bot_auth_state != BotAuthState::Idle {
        if !auth::handle_bot_authentication(state, ci, data) {
            auth::disconnect_client(state, ci);
            return false;
        }
        return true;
    }

    // Sealed-box decrypt for HUB peer auth.  Frame layout:
    //   eph_pub(32) || IV(GCM_IV_LEN) || ct(N) || tag(GCM_TAG_LEN)
    if (32 + GCM_IV_LEN + GCM_TAG_LEN..=MAX_BUFFER).contains(&packet_len) {
        let mut x_priv = [0u8; 32];
        x_priv.copy_from_slice(state.hub_x25519_priv.get());

        let opened = crypto::seal_open(&x_priv, data, PEER_INFO);
        crypto::wipe(&mut x_priv);

        let Some((plain, session_key)) = opened else {
            // Sealed box failed — fall through to bot auth.
            if !auth::handle_bot_authentication(state, ci, data) {
                auth::disconnect_client(state, ci);
                return false;
            }
            return true;
        };
        state.clients[ci].session_key = session_key;
        let payload = String::from_utf8_lossy(crate::cstr::until_nul_bytes(&plain)).into_owned();

        // v3 hub peer authentication.  Any other handshake (HUBv2 and older
        // included) is refused below.
        if payload.starts_with("HUBv3|") {
            let mut eph = [0u8; 32];
            eph.copy_from_slice(&data[..32]);
            return handle_hubv3(state, ci, &payload, &eph);
        }
        auth::disconnect_client(state, ci);
        return false;
    }

    // Short packet — must be a bot UUID or mid-handshake.
    if !auth::handle_bot_authentication(state, ci, data) {
        auth::disconnect_client(state, ci);
        return false;
    }
    true
}

/// Dispatch one decrypted frame from an authenticated peer hub.
fn handle_peer_frame(state: &mut HubState, ci: usize, cmd: u8, payload: &str) {
    let fd = state.clients[ci].fd;
    match cmd {
        // Not read until this peer's version is known current:
        // mesh::peer_sync_release asks for it again then.
        CMD_PEER_SYNC | CMD_PEER_BCAST if mesh::peer_version_level(state, ci) != 2 => {
            state.clients[ci].sync_held = true;
        }
        CMD_PEER_SYNC => mesh::process_peer_sync(state, payload, fd, false),
        CMD_PEER_BCAST => mesh::process_peer_sync(state, payload, fd, true),
        CMD_PEER_NETID => {
            if !crate::netid::peer_rx(state, ci, payload) {
                state.clients[ci].refused = true; // the dispatch drops the link
            }
        }
        CMD_SERVER_REPORT => crate::pool::peer_report(state, ci, payload),
        CMD_MESH_STATE => mesh::process_mesh_state(state, ci, payload),
        // Retired 2.5.6 (presence v2 carries it, G1): a 2.5.5 hub still sends
        // it during the roll; read as a quiet no-op.
        CMD_BOT_ROSTER => {}
        CMD_BOT_RELAY_FWD => process_peer_bot_relay(state, ci, payload),
        CMD_ACTIVITY => crate::activity::process(state, ci, payload),
        CMD_UPGRADE_HISTORY => crate::uhist::process(state, ci, payload),
        CMD_UPGRADE_PLAN => upgrade::plan_process(state, ci, payload),
        CMD_UPGRADE_FORGET => upgrade::peer_forget(state, ci, payload),
        CMD_CFG_RESYNC => peer_cfg_resync(state, ci, payload),
        CMD_BOT_FLOOD => peer_bot_flood(state, ci, payload),
        CMD_FLOOD_CLEAR => peer_flood_clear(state, ci, payload),
        CMD_BOT_MOVE => crate::pool::peer_bot_move(state, ci, payload),
        CMD_BOT_MOVE_REQ => crate::admin::peer_bot_move_req(state, ci, payload),
        CMD_BOT_MOVE_ANS => crate::admin::peer_bot_move_ans(state, ci, payload),
        CMD_SYNC_DIGEST => mesh::process_sync_digest(state, ci, payload),
        CMD_PRESENCE2 => {
            crate::presence2::rx(state, ci, payload);
            // its own h item names a version below the floor: refused
            if !state.clients[ci].refused && !mesh::peer_sync_release(state, ci) {
                state.clients[ci].refused = true; // the dispatch drops the link
            }
        }
        CMD_HUB_ROLLCALL => crate::rollcall::peer_rollcall(state, ci, payload),
        CMD_HUB_ROLLCALL_ACK => crate::rollcall::peer_rollcall_ack(state, ci, payload),
        CMD_CHAN_FWD_REPLY => opflow::process_forward_chan_reply(state, ci, payload),
        CMD_CHAN_ELECT_FWD => crate::elect::process_elect_fwd(state, ci, payload),
        CMD_CHAN_ELECT_ACK => crate::elect::process_elect_ack(state, ci, payload),
        CMD_CHAN_ELECT_DO => crate::elect::process_elect_do(state, ci, payload),
        CMD_CHAN_ELECT_DONE => crate::elect::process_elect_done(state, ci, payload),
        CMD_CHAN_ELECT_END => crate::elect::process_elect_end(state, ci, payload),
        CMD_CHAN_WHO => crate::elect::process_who(state, ci, payload),
        // A peer driving a run we are a node of...
        CMD_UPGRADE_PREPARE => upgrade::peer_prepare(state, ci, payload),
        CMD_UPGRADE_COMMIT => upgrade::peer_commit(state, ci, payload),
        CMD_UPGRADE_ABORT => upgrade::peer_abort(state, ci, payload),
        // ...and a peer answering a run WE drive — for itself, or forwarded on
        // behalf of one of its own local bots (recorded as a remote node
        // reached through this peer).
        CMD_UPGRADE_READY => {
            // If we are only a hop on someone else's run, pass it further up;
            // otherwise it answers a run WE drive.  Routed by the peer's own
            // hub uuid, not its friendly name: that is the key the node table
            // and every upgrade frame use.
            if !upgrade::relay_upstream(state, ci, CMD_UPGRADE_READY, payload) {
                let via = upgrade::peer_uuid_of(state, ci);
                upgrade::note_ready(state, payload, Some(&via));
            }
        }
        CMD_UPGRADE_RESULT => {
            if !upgrade::relay_upstream(state, ci, CMD_UPGRADE_RESULT, payload) {
                upgrade::result_relay(state, Some(ci), payload);
                upgrade::note_result(state, payload);
            }
        }
        CMD_UPGRADE_PROGRESS => {
            if !upgrade::relay_upstream(state, ci, CMD_UPGRADE_PROGRESS, payload) {
                upgrade::note_progress(state, payload);
            }
        }
        CMD_UPGRADE_STAGE => upgrade::process_peer_stage(state, ci, payload),
        CMD_SYNC_REQUEST => {
            // The peer is asking for our full state immediately.
            crate::hlog_debug!(
                "[MESH] Sync request from peer {} — sending full state\n",
                state.clients[ci].ip
            );
            let reply_sync = mesh::generate_sync_packet(state);
            mesh::peer_enqueue_sync(state, ci, CMD_PEER_SYNC, Lane::Bulk, &reply_sync, None);
        }
        // v3: independent per-hub keypairs.  A peer must NEVER push its
        // private key to us.
        CMD_UPDATE_PUBKEY => crate::hlog_warning!(
            "[HUB] Rejected CMD_UPDATE_PUBKEY from peer {}: per-hub independent keys; private keys do not cross hub boundaries.\n",
            state.clients[ci].ip
        ),
        _ => {}
    }
}

/// One plaintext `op || payload` frame from an SSH console (docs/console.md),
/// which authenticated the admin before this connection existed.  False
/// means the client was disconnected.
fn handle_console_frame(state: &mut HubState, ci: usize, data: &[u8]) -> bool {
    let Some((&op, body)) = data.split_first() else {
        auth::disconnect_client(state, ci);
        return false;
    };
    let payload = String::from_utf8_lossy(crate::cstr::until_nul_bytes(body)).into_owned();
    if op == CMD_CONSOLE {
        if !crate::console::frame(state, ci, &payload) {
            auth::disconnect_client(state, ci);
            return false;
        }
        return true;
    }
    // Both return false only after they closed this client.
    if admin::console_admin_op(op) {
        admin::handle_admin_command(state, ci, op, &payload, body, body.len())
    } else {
        send_response(state, ci, "err|admin.not_allowed|msg=not an admin command")
    }
}

/// hub_handle_client_data(): drain whole frames out of a client's receive
/// buffer.  At most 8 per call so the event loop stays fair across
/// connections — one backlogged peer must not starve bot auth.  False means
/// the client was disconnected.
pub fn handle_client_data(state: &mut HubState, ci: usize) -> bool {
    // The C held a `hub_client_t *`, which stayed valid however the client
    // list was reshuffled around it.  An index does not: a handler below may
    // disconnect OTHER clients (a peer whose URGENT queue filled, the bots
    // dropped by a rekey), and each of those swap-removes the list.  So the
    // fd is the stable handle here, and the index is re-resolved from it
    // around every dispatch.  `fd` cannot be reused mid-call — nothing
    // accepts while we are in here — and a `None` means this client is the
    // one that went, which is exactly what `false` reports to the caller.
    let fd = state.clients[ci].fd;
    let mut packets_this_call = 0;
    loop {
        let Some(ci) = state.client_by_fd(fd) else {
            return false;
        };
        let off = state.clients[ci].recv_off;
        if state.clients[ci].recv_buf.len() - off < 4 || packets_this_call >= 8 {
            return true;
        }
        packets_this_call += 1;
        let c = &state.clients[ci];
        let packet_len = i64::from(u32::from_be_bytes([
            c.recv_buf[off],
            c.recv_buf[off + 1],
            c.recv_buf[off + 2],
            c.recv_buf[off + 3],
        ]));

        // D2: bound against the client's actual buffer capacity, which is the
        // small PREAUTH_BUF_SIZE until the handshake completes.  That turns
        // the pre-auth buffer into a clean hard limit — an oversized pre-auth
        // frame is rejected here rather than hanging until the recv loop
        // fills and trips the overflow path.
        if packet_len < 0 || packet_len > (c.recv_cap as i64 - 4) {
            let (ip, cap) = (c.ip.clone(), c.recv_cap);
            let strike = c.inbound && !c.authenticated;
            crate::hlog_warning!(
                "[HUB] Invalid packet length {packet_len} from {ip} (cap {cap})\n"
            );
            // 2.5.5: garbage before the handshake (a port scanner's probe) is
            // a strike, like a failed login.
            if strike {
                crate::ratelimit::record_failed_auth(state, &ip, "bad frame before login");
            }
            auth::disconnect_client(state, ci);
            return false;
        }
        let packet_len = packet_len as usize;
        if c.recv_buf.len() - off < 4 + packet_len {
            return true; // need more data
        }
        let frame = off + 4..off + 4 + packet_len;

        if state.clients[ci].internal {
            let data = state.clients[ci].recv_buf[frame].to_vec();
            if !handle_console_frame(state, ci, &data) {
                return false;
            }
        } else if !state.clients[ci].authenticated {
            let data = state.clients[ci].recv_buf[frame].to_vec();
            if !handle_unauthenticated(state, ci, &data) {
                return false;
            }
        } else if packet_len > GCM_TAG_LEN {
            // Change 5: an authenticated peer frame (a full CMD_PEER_SYNC)
            // can be far larger than MAX_BUFFER — recv_cap was promoted to
            // MAX_SYNC_PAYLOAD for it — so the plaintext is sized to the
            // frame, never to a fixed 16 KB buffer.
            // Decrypted straight from the receive buffer: no copy of the
            // ciphertext first (review 2026-10-25 #25).
            // Review 6: on a sequenced link the frame must be the next one.
            let seq = state.clients[ci].link_rx_seq;
            let plain = {
                let c = &state.clients[ci];
                let (body, tag) = c.recv_buf[frame].split_at(packet_len - GCM_TAG_LEN);
                let aad = if seq {
                    queue::link_aad(c.link_dir_rx, c.link_rx_ctr).to_vec()
                } else {
                    Vec::new()
                };
                crypto::aes_gcm_decrypt_aad(body, &aad, c.session_key.as_ref(), tag)
            };
            let Some(plain) = plain.filter(|p| !p.is_empty()) else {
                // 2.5.7 (HC-5): fail secure: not a frame of this session in
                // this place (a sequenced link: replayed, reordered or forged)
                let ip = state.clients[ci].ip.clone();
                crate::hlog_warning!(
                    "[HUB] GCM tag verification failed from {} at {ip}{}: dropping the link\n",
                    state.who_client(ci),
                    if seq {
                        " (replayed, reordered or forged frame)"
                    } else {
                        ""
                    }
                );
                auth::disconnect_client(state, ci);
                return false;
            };
            if seq {
                state.clients[ci].link_rx_ctr += 1;
            }
            if state.clients[ci].typ == ClientType::Hub && !state.clients[ci].peer_heard {
                // A dialled link: the far end answered, so it is alive and
                // holds our session key.  Only now does the link count as up.
                state.clients[ci].peer_heard = true;
                crate::presence2::link_up(state, ci);
            }

            let cmd = plain[0];
            crate::stats::rx(cmd, packet_len + 4);
            // 2.5.7 (HC-5): past LINK_SEQ_DEADLINE only CMD_LINK_SEQ itself is
            // still read on a link that is not sequenced both ways.
            if cmd != CMD_LINK_SEQ && link_seq_overdue(state, ci, now()) {
                auth::disconnect_client(state, ci);
                return false;
            }
            if cmd == CMD_PING {
                let t = now();
                // 2.5.7 clock check: a linked hub's "Q|n" / "T|n|ms" (clock.rs).
                // An empty PING from a configured peer is not answered: its link
                // is kept alive by the digest and nothing there pings, so it is
                // a 2.5.6 hub answering our query, and a reply would start a
                // PING/PONG loop with it.
                let mut quiet = false;
                if state.clients[ci].typ == ClientType::Hub && state.clients[ci].authenticated {
                    quiet = (plain.len() > 5 && crate::clock::rx(state, ci, &plain[5..]))
                        || crate::presence2::digest_keepalive(state, &state.clients[ci]);
                }
                if !quiet && t - state.clients[ci].last_pong_sent >= 5 {
                    if !send_pong(state, ci) {
                        return false;
                    }
                    state.clients[ci].last_pong_sent = t;
                }
            } else {
                // Every sender frames [cmd][len:4][payload]: a shorter frame
                // is malformed, and the C hub drops the client for it.
                if plain.len() < 5 {
                    let ip = state.clients[ci].ip.clone();
                    crate::hlog_warning!(
                        "[HUB] Short frame ({} bytes, cmd 0x{cmd:02x}) from {ip} — disconnecting\n",
                        plain.len()
                    );
                    auth::disconnect_client(state, ci);
                    return false;
                }
                let payload = Zeroizing::new(
                    String::from_utf8_lossy(crate::cstr::until_nul_bytes(&plain[5..])).into_owned(),
                );
                let typ = state.clients[ci].typ;
                match typ {
                    ClientType::Bot | ClientType::Hub if cmd == CMD_LINK_SEQ => {
                        link_seq_recv(state, ci, &payload);
                    }
                    ClientType::Admin => {
                        let body_len = plain.len().saturating_sub(5);
                        if !admin::handle_admin_command(
                            state,
                            ci,
                            cmd,
                            &payload,
                            &plain[5.min(plain.len())..],
                            body_len,
                        ) {
                            return false;
                        }
                    }
                    ClientType::Bot if state.clients[ci].retiring => {
                        // Deleted: only its CMD_BOT_RETIRE_ACK counts, then it goes.
                        if cmd == CMD_BOT_RETIRE_ACK {
                            auth::retire_ack_apply(state, ci, payload.as_bytes());
                            auth::disconnect_client(state, ci);
                            return false;
                        }
                    }
                    ClientType::Bot => process_bot_command(state, ci, cmd, &payload),
                    ClientType::Hub => handle_peer_frame(state, ci, cmd, &payload),
                }
                // A bot or peer below MESH_MIN_VERSION (or a push below
                // BOT_PROTO_USER_FLAGS): drop the link.
                if let Some(ci) = state.client_by_fd(fd)
                    && state.clients[ci].refused
                {
                    auth::disconnect_client(state, ci);
                    return false;
                }
            }
        } else {
            // Too short to hold a GCM tag: never a frame we sent, so the
            // stream is not ours (or is out of step) -- drop, as on a bad tag.
            let ip = state.clients[ci].ip.clone();
            crate::hlog_warning!(
                "[HUB] Frame too short from authenticated client {ip} (len={packet_len}) — dropping\n"
            );
            auth::disconnect_client(state, ci);
            return false;
        }

        // Step past the frame; the reader compacts the buffer only when it is
        // full (a drain per frame made a backlog quadratic).
        let Some(ci) = state.client_by_fd(fd) else {
            return false;
        };
        let c = &mut state.clients[ci];
        c.recv_off += 4 + packet_len;
        if c.recv_off >= c.recv_buf.len() {
            c.recv_buf.clear();
            c.recv_off = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    /// F2: a bot-pushed `c|` line whose key starts with a colon is taken (the bots deal with it).
    #[test]
    fn bot_pushed_channel_key_may_start_with_a_colon() {
        let r = parse_push_channel("#chan|:key|0|add|100").expect("taken");
        assert_eq!(r.1, ":key");
        assert!(parse_push_channel("#chan|a b|0|add|100").is_none());
        assert!(parse_push_channel("#chan|a,b|0|add|100").is_none());
    }

    use super::*;

    #[test]
    fn resync_counts_queued_apart_from_matched() {
        let mut state = HubState::new();
        let mut c = crate::state::HubClient::new_detached(42, "127.0.0.1", MAX_BUFFER);
        c.typ = ClientType::Bot;
        c.id = "bot".into();
        c.authenticated = true;
        // Its first config is held (version not known yet): matched, not queued.
        state.clients.push(c);
        assert_eq!(cfg_resync_local(&mut state, "bot"), (1, 0));
        assert_eq!(cfg_resync_local(&mut state, "other"), (0, 0));
    }

    #[test]
    fn local_flood_clear_distinguishes_queue_failure() {
        let mut state = HubState::new();
        assert_eq!(flood_clear_local(&mut state, "bot", "*"), Ok(false));
        let mut c = crate::state::HubClient::new_detached(42, "127.0.0.1", MAX_BUFFER);
        c.id = "bot".into();
        c.authenticated = true;
        state.clients.push(c);
        assert_eq!(flood_clear_local(&mut state, "bot", "*"), Ok(true));
        state.clients[0].out_total_bytes = MAX_QUEUED_BYTES_PER_PEER;
        assert!(flood_clear_local(&mut state, "bot", "*").is_err());
    }
    #[test]
    fn flood_parse_shapes() {
        // BF-3: the line C flood_parse takes, and what it refuses
        let l = flood_parse("msg|evil.example|5:60|1700000000|1700000600").unwrap();
        assert_eq!(
            (l.kind.as_str(), l.src.as_str(), l.n, l.s),
            ("msg", "evil.example", 5, 60)
        );
        assert_eq!((l.since, l.until), (1700000000, 1700000600));
        assert!(flood_parse("reset|*|0:0|0|0\r\n").is_some()); // the last field is cut at CR/LF
        for bad in [
            "msg|evil.example|5:60|1|2|x", // six fields
            "msg|evil.example|5:60|1",     // four
            "bogus|h|5:60|1|2",            // kind
            "quiet|h|64:60|1|2",           // quiet is always "*"
            "reset|h|0:0|0|0",             // so is reset
            "msg|a b|5:60|1|2",            // space in the source
            "msg||5:60|1|2",               // empty source
            "msg|h|560|1|2",               // no colon
            "msg|h|5:60:1|1|2",            // two colons
            "msg|h|-5:60|1|2",             // sign
            "msg|h|100001:60|1|2",         // over the cap
            "msg|h|5:60|1234567890123|2",  // 13 digits
            "msg|h|5:60|1|",               // empty until
        ] {
            assert!(flood_parse(bad).is_none(), "{bad}");
        }
        let long = format!("msg|{}|5:60|1|2", "a".repeat(FLOOD_SRC_MAX + 1));
        assert!(flood_parse(&long).is_none());
        let max = format!("msg|{}|5:60|1|2", "a".repeat(FLOOD_SRC_MAX));
        assert!(flood_parse(&max).is_some());
    }

    #[test]
    fn flood_table_rules() {
        let mut s = HubState::new();
        let now = crate::cstr::now();
        let line = |k: &str, src: &str, until: i64| FloodLine {
            kind: k.into(),
            src: src.into(),
            n: 5,
            s: 60,
            since: now - 10,
            until,
        };
        flood_apply(&mut s, "b1", &line("msg", "h1", now + 600));
        flood_apply(&mut s, "b1", &line("ctcp", "h1", now + 600));
        flood_apply(&mut s, "b2", &line("msg", "h1", now + 600));
        assert_eq!(s.floods.len(), 3);
        // the same key updates in place
        flood_apply(&mut s, "b1", &line("msg", "h1", now + 900));
        assert_eq!(s.floods.len(), 3);
        assert_eq!(s.floods[0].until, now + 900);
        // lifted (until 0) drops the one entry
        flood_apply(&mut s, "b1", &line("ctcp", "h1", 0));
        assert_eq!(s.floods.len(), 2);
        assert!(s.floods.iter().any(|f| f.bot == "b1" && f.kind == "msg"));
        assert!(!s.floods.iter().any(|f| f.bot == "b1" && f.kind == "ctcp"));
        // reset drops every entry of that bot only
        flood_apply(&mut s, "b1", &line("reset", "*", 0));
        assert_eq!(s.floods.len(), 1);
        assert_eq!(s.floods[0].bot, "b2");
        // a full table gives up the entry that ends first
        s.floods.clear();
        for i in 0..MAX_FLOOD_ENTS {
            flood_apply(
                &mut s,
                "b",
                &line("msg", &format!("h{i}"), now + 1000 + i as i64),
            );
        }
        flood_apply(&mut s, "b", &line("msg", "new", now + 5000));
        assert_eq!(s.floods.len(), MAX_FLOOD_ENTS);
        assert!(s.floods.iter().any(|f| f.source == "new"));
        assert!(!s.floods.iter().any(|f| f.source == "h0"));
        // past entries are swept
        s.floods[0].until = now - 1;
        flood_sweep(&mut s, now);
        assert_eq!(s.floods.len(), MAX_FLOOD_ENTS - 1);
    }

    /// 2.5.7 (HM-1): the v4 hello transcript and signature match the C
    /// hub's (review1213/proto-tests/vectors.c: hub_main.c's format, the C
    /// base64_encode of the eph key, hub_crypto.c's Ed25519).
    #[test]
    fn hello_v4_vector_matches_c() {
        let seed: [u8; 32] = std::array::from_fn(|i| 0xa1 + i as u8);
        let eph_seed: [u8; 32] = std::array::from_fn(|i| 0xc1 + i as u8);
        let mut k = [0u8; COMBINED_KEY_LEN];
        k[..32].copy_from_slice(&seed);
        k[32..].copy_from_slice(&eph_seed);
        let (_, eph_pub) = crypto::pub_halves(&crypto::combined_pub_from_priv(&k));
        assert_eq!(
            crypto::b64_encode(&eph_pub),
            "OlU9dHktcn76m5pM3j2hrZPxotDAnLY5saPA/aFMviQ="
        );
        let t = peer_hello_v4_transcript(
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "1765000000",
            7000,
            "hubA",
            "0.0.0.0",
            "11111111-2222-4333-8444-555555555555",
            &eph_pub,
        );
        assert_eq!(
            t,
            "irchub-peer-auth-v4|aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee|1765000000|7000|hubA|0.0.0.0|11111111-2222-4333-8444-555555555555|OlU9dHktcn76m5pM3j2hrZPxotDAnLY5saPA/aFMviQ="
        );
        assert_eq!(
            crypto::b64_encode(&crypto::ed25519_sign(&seed, t.as_bytes())),
            "UlgS8/tCqaNICHrywDB5KIlJGbfeowvWI41XoIizGLXz7DKh+HP1pGrurig6UdiIU+Qh6jWIwrs42tnzBOfTDw=="
        );
    }

    #[test]
    fn link_seq_deadline() {
        let d = LINK_SEQ_DEADLINE;
        // not authenticated, a console, not a bot/peer, or no stamp: never
        assert!(!link_seq_late(false, false, true, 100, false, false, 1000));
        assert!(!link_seq_late(true, true, true, 100, false, false, 1000));
        assert!(!link_seq_late(true, false, false, 100, false, false, 1000));
        assert!(!link_seq_late(true, false, true, 0, false, false, 1000));
        // sequenced both ways: never
        assert!(!link_seq_late(true, false, true, 100, true, true, 1000));
        // before the deadline: legal; at it, either half missing: late
        assert!(!link_seq_late(
            true,
            false,
            true,
            100,
            false,
            false,
            100 + d - 1
        ));
        assert!(link_seq_late(true, false, true, 100, false, false, 100 + d));
        assert!(link_seq_late(true, false, true, 100, true, false, 100 + d));
        assert!(link_seq_late(true, false, true, 100, false, true, 100 + d));
    }

    #[test]
    fn push_channel_strict() {
        // HL2-3: the two forms a bot writes
        assert_eq!(
            parse_push_channel("#c|key|5|add|100"),
            Some(("#c".into(), "key".into(), 5, "add".into(), 100))
        );
        assert_eq!(
            parse_push_channel("#c||5|del|100"),
            Some(("#c".into(), String::new(), 5, "del".into(), 100))
        );
        // trailing fields are ignored, as sscanf ignores trailing input
        assert_eq!(
            parse_push_channel("#c|key|5|add|100|extra"),
            Some(("#c".into(), "key".into(), 5, "add".into(), 100))
        );
        // everything else is refused
        for bad in [
            "#c|key|add|100",    // old 4-field
            "#c||add|100",       // old keyless 4-field
            "#c|add|100",        // read as op "100" before
            "#c|key|12|add",     // no stamp
            "#c|key|5|add|0",    // zero stamp
            "#c|key|5|nope|100", // op neither add nor del
            "#c|k|1|averylongop|9",
            "#c|key|notanumber|add|100",
            "c|key|5|add|100",    // not a channel
            "#a:b|key|5|add|100", // ':' (AC-4)
            "#c|k\x01y|5|add|100",
            "#c|k,y|5|add|100",
            "#c|verylongkeythatgoesonandonandonandon|1|add|9",
            "#c|add",
            "#c",
            "|key|0|add|1",
            "#c||||",
            "",
        ] {
            assert!(parse_push_channel(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn config_hash_ignores_only_the_pd_stamp() {
        let a = "c|#x|add|1\npd|30|1000\nO|h|5\n";
        let b = "c|#x|add|1\npd|30|2000\nO|h|5\n";
        let c = "c|#x|add|1\npd|30|2000\nO|h|6\n";
        assert_eq!(bot_config_hash(a), bot_config_hash(b));
        assert_ne!(bot_config_hash(b), bot_config_hash(c));
        // pd| first, last, and missing its newline
        assert_eq!(
            bot_config_hash("pd|30|1\nc|#x|add|1\n"),
            bot_config_hash("pd|30|2\nc|#x|add|1\n")
        );
        assert_eq!(
            bot_config_hash("c|#x|add|1\npd|30|1"),
            bot_config_hash("c|#x|add|1\npd|30|2")
        );
        assert_ne!(
            bot_config_hash("c|#x|add|1\n"),
            bot_config_hash("c|#y|add|1\n")
        );
    }

    /// 2026-12-22 channel-key low: the debug log names the record, never the key.
    #[test]
    fn config_line_subject_has_no_join_key() {
        let s = config_line_subject("c|#x|SECRETKEY|0|add|1797974729\n");
        assert_eq!(s, "c #x");
        assert_eq!(config_line_subject("K|#x|LEARNEDKEY|0|5\n"), "K #x");
        assert_eq!(config_line_subject("opt"), "opt ");
    }

    /// 2026-12-22 medium C2: an unchanged config clears what the bot is owed.
    #[test]
    fn unchanged_config_clears_cfg_owed() {
        let mut state = HubState::new();
        let uuid = "c0000000-0000-4000-8000-000000000001";
        let mut c = HubClient::new_detached(40, "192.0.2.7", MAX_BUFFER);
        c.typ = ClientType::Bot;
        c.authenticated = true;
        c.cfg_hold_done = true;
        c.id = uuid.into();
        state.clients.push(c);
        assert!(send_config_to_bot(&mut state, 0, false));
        assert!(!state.clients[0].cfg_owed);
        // its text went A to B and back to A inside one coalescing window
        bot_config_owe(&mut state.clients[0]);
        assert!(state.clients[0].cfg_owed);
        assert!(!send_config_to_bot(&mut state, 0, false)); // unchanged
        assert!(!state.clients[0].cfg_owed);
        // a frame that was really lost stays owed
        state.clients[0].cfg_sent_hash = None;
        bot_config_owe(&mut state.clients[0]);
        assert!(send_config_to_bot(&mut state, 0, false));
        assert!(!state.clients[0].cfg_owed && state.clients[0].cfg_queued);
    }
}
