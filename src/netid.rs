//! 2.5.5 network id and known-hub set (C hub_netid.c, 1:1).
//!
//! irchub docs/plans/2026-11-28_network_id_plan.md.  A network id is 16
//! random bytes (32 hex).  Provisional ('P') ids give way to a sealed ('S')
//! one, then to the lower hex; a sealed id never changes.  A hub seals once
//! every configured peer is linked and reports the same id and nothing moved
//! for NETID_SEAL_HOLD.  Two sealed ids that differ never link (hub <-> hub,
//! hub <-> bot).
//!
//! The known-hub set holds the hl| fingerprint of every hub key some hub of
//! this network runs or peers with: each hub announces itself and its
//! configured peers in CMD_PEER_NETID, every hub merges (newest stamp per fp)
//! and passes on what changed.  Entries nobody re-announced within
//! KNOWN_HUB_TTL drop out.  A bot whose hl| names a fingerprint outside the
//! set is held (`client::bot_foreign_check`) -- only once this hub's id is
//! sealed, so a bot is never held on a set the peers have not yet agreed.

use crate::consts::*;
use crate::crypto;
use crate::cstr::now;
use crate::state::{ClientType, HubState, KnownHub, ts_ahead};
use crate::storage;

pub fn valid(hex: &str) -> bool {
    hex.len() == NETID_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn fp_valid(fp: &str) -> bool {
    fp.len() == HL_FP_LEN
        && fp
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn uuid_ok(u: &str) -> bool {
    u.len() < 64 && u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// strtoll(s, &end, 10) with *end == 0, as the C parsers ask.
fn whole_i64(s: &str) -> Option<i64> {
    let (v, used) = crate::cstr::strtoll(s);
    (used > 0 && used == s.len()).then_some(v)
}

fn flag(state: &HubState) -> char {
    if state.net_sealed { 'S' } else { 'P' }
}

fn id_set(state: &mut HubState, hex: &str, sealed: bool, why: &str) {
    let same = state.net_id == hex;
    if same && state.net_sealed == sealed {
        return;
    }
    state.net_id = hex.to_string();
    state.net_sealed = sealed;
    state.net_id_ts = now();
    state.net_changed_at = state.net_id_ts;
    state.net_dirty = true;
    state.config_dirty = true;
    state.net_bot_dirty = true;
    state.net_agree_since = 0;
    let short = &hex[..8];
    if sealed && same {
        crate::hlog_info!("[NET] network id {short} sealed ({why})\n");
    } else {
        crate::hlog_info!(
            "[NET] network id {short} {} ({why})\n",
            if sealed { "sealed" } else { "provisional" }
        );
    }
}

fn mint_hex() -> Option<String> {
    let mut rnd = [0u8; NETID_HEX_LEN / 2];
    if !crypto::random_bytes(&mut rnd) {
        return None;
    }
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    rnd.fill(0);
    Some(hex)
}

/// A hub with no net_id| (it lost its store) mints a provisional id when
/// they first need one.  A hub waiting to join (net_join|) never mints.
pub fn ensure(state: &mut HubState) {
    if !state.net_id.is_empty() || !state.net_join.is_empty() {
        return;
    }
    let Some(hex) = mint_hex() else {
        crate::hlog_error!("[NET] no random bytes for a network id\n");
        return;
    };
    id_set(state, &hex, false, "minted");
}

/// -setup "the first hub of a new network": a sealed id at once (no log:
/// the setup screen says it).
pub fn setup_mint(state: &mut HubState) -> bool {
    let Some(hex) = mint_hex() else {
        return false;
    };
    state.net_id = hex;
    state.net_sealed = true;
    state.net_id_ts = now();
    state.net_join.clear();
    state.net_join_ts = 0;
    true
}

// ---- known-hub set -------------------------------------------------------

/// Newest stamp per fp; on a tie a removal wins (gone: `hub del` or a key
/// change dropped it).  true = the set changed.
fn known_merge(state: &mut HubState, fp: &str, uuid: &str, ts: i64, gone: bool) -> bool {
    if !fp_valid(fp) || !uuid_ok(uuid) || ts <= 0 || ts_ahead(ts) {
        return false;
    }
    if let Some(k) = state.known_hubs.iter_mut().find(|k| k.fp == fp) {
        // NI-1: an exact tie of the same state reconciles the uuid: the greater wins
        if ts == k.ts && k.gone == gone && !uuid.is_empty() && uuid.as_bytes() > k.uuid.as_bytes() {
            k.uuid = uuid.to_string();
            return true;
        }
        if ts < k.ts || (ts == k.ts && (k.gone || !gone)) {
            return false;
        }
        k.ts = ts;
        k.gone = gone;
        if !uuid.is_empty() {
            k.uuid = uuid.to_string();
        }
        return true;
    }
    let entry = KnownHub {
        fp: fp.to_string(),
        uuid: uuid.to_string(),
        ts,
        gone,
    };
    if state.known_hubs.len() >= MAX_KNOWN_HUBS {
        // Full: the victim and the admission test use one total order (stamp,
        // then fingerprint), so the kept set does not depend on arrival order.
        let mut old = 0;
        for j in 1..state.known_hubs.len() {
            let (a, b) = (&state.known_hubs[j], &state.known_hubs[old]);
            if (a.ts, a.fp.as_str()) < (b.ts, b.fp.as_str()) {
                old = j;
            }
        }
        let v = &state.known_hubs[old];
        if (v.ts, v.fp.as_str()) >= (ts, fp) {
            return false;
        }
        state.known_hubs[old] = entry;
    } else {
        state.known_hubs.push(entry);
    }
    true
}

/// A stamp for fp that beats the entry stored for it (now, or one past it: a
/// removal stamped by a clock ahead of ours).
fn known_next_ts(state: &HubState, fp: &str, t: i64) -> i64 {
    match state.known_hubs.iter().find(|k| k.fp == fp) {
        Some(k) if k.ts >= t => k.ts.saturating_add(1),
        _ => t,
    }
}

/// This hub and its configured peers, stamped now.
fn known_restamp(state: &mut HubState, t: i64) {
    let mut changed = false;
    let own = crypto::hl_fp(&state.hub_ed25519_pub);
    let uuid = state.hub_uuid.clone();
    let ts = known_next_ts(state, &own, t);
    changed |= known_merge(state, &own, &uuid, ts, false);
    let peers: Vec<(String, String)> = state
        .peers
        .iter()
        .filter(|p| p.has_pubkey && !p.net_bad)
        .map(|p| {
            (
                crypto::hl_fp(&p.ed_pub),
                if uuid_ok(&p.uuid) {
                    p.uuid.clone()
                } else {
                    String::new()
                },
            )
        })
        .collect();
    for (fp, u) in peers {
        let ts = known_next_ts(state, &fp, t);
        changed |= known_merge(state, &fp, &u, ts, false);
    }
    state.known_restamp_at = t;
    if changed {
        state.net_dirty = true;
        state.config_dirty = true;
        state.net_known_changed = true;
    }
}

fn known_has(state: &HubState, fp: &str, t: i64) -> bool {
    if crypto::hl_fp(&state.hub_ed25519_pub) == fp {
        return true;
    }
    if state
        .peers
        .iter()
        .any(|p| p.has_pubkey && !p.net_bad && crypto::hl_fp(&p.ed_pub) == fp)
    {
        return true;
    }
    // a removed key (gone) still counts until KNOWN_HUB_TTL: bots keep a
    // deleted hub in their hl| until an admin changes it, and holding every
    // one of them would cost far more than it guards
    state
        .known_hubs
        .iter()
        .any(|k| k.fp == fp && t - k.ts < KNOWN_HUB_TTL)
}

/// This hub runs fp, or has it configured for a peer.
fn known_ours(state: &HubState, fp: &str) -> bool {
    crypto::hl_fp(&state.hub_ed25519_pub) == fp
        || state
            .peers
            .iter()
            .any(|p| p.has_pubkey && crypto::hl_fp(&p.ed_pub) == fp)
}

/// hub_netid_key_gone(): `hub del` / `hub set key`: the old key is marked
/// removed mesh-wide (off network show) unless a hub still uses it.
pub fn key_gone(state: &mut HubState, ed_pub: &[u8], uuid: &str) {
    let fp = crypto::hl_fp(ed_pub);
    // still ours (the same key on another peer entry): nothing to drop
    if known_ours(state, &fp) || !state.known_hubs.iter().any(|k| k.fp == fp) {
        return;
    }
    let ts = known_next_ts(state, &fp, now());
    let u = if uuid_ok(uuid) { uuid } else { "" };
    if known_merge(state, &fp, u, ts, true) {
        state.net_dirty = true; // pass it on
        state.config_dirty = true;
        state.net_known_changed = true;
    }
}

/// hl| "<addr>/<fp>,..." -- Some(every unknown "<addr>/<fp>", ','-joined)
/// when a fingerprint in it is not known.  Never while the id is provisional.
pub fn hl_unknown(state: &HubState, hl: &str) -> Option<String> {
    if !state.net_sealed || !storage::hublist_valid(hl) {
        return None;
    }
    let t = now();
    let bad: Vec<&str> = hl
        .split(',')
        .filter(|e| {
            !e.is_empty()
                && e.split_once('/')
                    .is_some_and(|(_, fp)| fp.len() == HL_FP_LEN && !known_has(state, fp, t))
        })
        .collect();
    if bad.is_empty() {
        None
    } else {
        Some(bad.join(","))
    }
}

/// console `network join` on an empty hub (no peers, no bots; the caller
/// checked and wiped the synced store): forget the id and the known set, wait
/// for `hex` on the first peer link as -setup's "not the first hub" does.
pub fn join_reset(state: &mut HubState, hex: &str) {
    let t = now();
    let (cur, st) = if state.net_id.is_empty() {
        ("none".to_string(), "-")
    } else {
        (
            state.net_id.clone(),
            if state.net_sealed {
                "sealed"
            } else {
                "provisional"
            },
        )
    };
    crate::hlog_warning!(
        "[NET] leaving network {} ({st}) to join {}: synced config dropped, \
         taken from that network on the first link\n",
        &cur[..cur.len().min(8)],
        &hex[..8]
    );
    state.net_id.clear();
    state.net_sealed = false;
    state.net_id_ts = 0;
    state.net_join = hex.to_string();
    state.net_join_ts = t;
    state.known_hubs.clear();
    state.net_changed_at = t;
    state.config_dirty = true;
    state.net_agree_since = 0;
    state.net_known_changed = true;
    known_restamp(state, t);
}

// ---- config file ---------------------------------------------------------

pub fn load_line(state: &mut HubState, key: &str, value: &str) -> bool {
    match key {
        "net_id" => {
            let f: Vec<&str> = value.splitn(3, '|').collect();
            if f.len() == 3 && valid(f[0]) && (f[1] == "P" || f[1] == "S") {
                // %lld: a leading number, like the C sscanf
                let (ts, used) = crate::cstr::strtoll(f[2]);
                if used > 0 {
                    state.net_id = f[0].to_string();
                    state.net_sealed = f[1] == "S";
                    state.net_id_ts = ts.max(0);
                }
            }
            true
        }
        "net_join" => {
            let f: Vec<&str> = value.splitn(2, '|').collect();
            if f.len() == 2 && valid(f[0]) {
                // %lld: a leading number, like the C sscanf
                let (ts, used) = crate::cstr::strtoll(f[1]);
                if used > 0 {
                    state.net_join = f[0].to_string();
                    state.net_join_ts = ts.max(0);
                }
            }
            true
        }
        "hubkey" => {
            // <fp>|<uuid>|<ts>[|d]; the uuid may be empty; "|d" = removed
            let f: Vec<&str> = value.splitn(3, '|').collect();
            if f.len() == 3 && f[0].len() <= HL_FP_LEN && f[1].len() < 64 {
                let (t, gone) = match f[2].strip_suffix("|d") {
                    Some(t) => (t, true),
                    None => (f[2], false),
                };
                let (ts, used, range) = crate::cstr::strtoll_erange(t);
                if used > 0 && used == t.len() && !range {
                    known_merge(state, f[0], f[1], ts, gone);
                }
            }
            true
        }
        _ => false,
    }
}

/// The net_id| and hubkey| lines.
pub fn format(state: &HubState) -> String {
    let mut out = String::new();
    if !state.net_id.is_empty() {
        out.push_str(&format!(
            "net_id|{}|{}|{}\n",
            state.net_id,
            flag(state),
            state.net_id_ts
        ));
    } else if !state.net_join.is_empty() {
        out.push_str(&format!(
            "net_join|{}|{}\n",
            state.net_join, state.net_join_ts
        ));
    }
    for k in &state.known_hubs {
        out.push_str(&format!(
            "hubkey|{}|{}|{}{}\n",
            k.fp,
            k.uuid,
            k.ts,
            if k.gone { "|d" } else { "" }
        ));
    }
    out
}

pub fn start(state: &mut HubState) {
    if state.net_id.is_empty() && !state.bots.is_empty() {
        ensure(state);
    }
    state.net_changed_at = now();
    let t = state.net_changed_at;
    known_restamp(state, t);
    state.net_known_changed = true;
}

pub fn peers_changed(state: &mut HubState) {
    state.net_changed_at = now();
    state.net_agree_since = 0;
    let t = state.net_changed_at;
    known_restamp(state, t);
}

// ---- frames --------------------------------------------------------------

fn peer_of(state: &HubState, ci: usize) -> Option<usize> {
    let fd = state.clients.get(ci)?.fd;
    state.peers.iter().position(|p| p.connected && p.fd == fd)
}

/// A peer link just authenticated: what it said on its last link no longer
/// counts, and ours is the first frame it gets.
pub fn link_up(state: &mut HubState, ci: usize) {
    if let Some(pi) = peer_of(state, ci) {
        state.peers[pi].net_id.clear();
        state.peers[pi].net_flag = '\0';
    }
    state.net_changed_at = now();
    send_peer(state, ci);
}

const PEER_FRAME_MAX: usize = 64 + MAX_KNOWN_HUBS * (HL_FP_LEN + 64 + 24);

pub fn send_peer(state: &mut HubState, ci: usize) {
    let mut buf = format!(
        "{}|{}|",
        state.net_id,
        if state.net_id.is_empty() {
            '-'
        } else {
            flag(state)
        }
    );
    let t = now();
    let mut first = true;
    for k in &state.known_hubs {
        if t - k.ts >= KNOWN_HUB_TTL {
            continue;
        }
        let e = format!(
            "{}{}/{}/{}{}",
            if first { "" } else { "," },
            k.fp,
            k.uuid,
            k.ts,
            if k.gone { "/d" } else { "" }
        );
        if buf.len() + e.len() >= PEER_FRAME_MAX {
            break;
        }
        buf.push_str(&e);
        first = false;
    }
    if let Some(c) = state.clients.get_mut(ci) {
        crate::client::client_send(c, CMD_PEER_NETID, &buf);
    }
}

pub fn send_bot(state: &mut HubState, ci: usize) {
    ensure(state);
    if state.net_id.is_empty() {
        return;
    }
    let buf = format!("{}|{}", state.net_id, flag(state));
    if let Some(c) = state.clients.get_mut(ci) {
        crate::client::client_send(c, CMD_NET_ID, &buf);
    }
}

/// 2.5.7: this hub, holding a network of its own, takes a sealed id from a peer
/// (the network of a new first hub, whose option h sits at
/// `HUB_OPT_DEFAULT_TS`).  If its own admins never chose an option (stamp 0)
/// record "no flags" one stamp above the default and tell the peers: the
/// peer's default then loses on both sides instead of switching h on over a
/// network that never had it.  Safe to broadcast here: our own CMD_PEER_NETID
/// went out first on every authenticated link (`link_up`, before any sync),
/// and a peer whose version is not known yet gets the line with its full sync
/// (which carries opt|) instead.
fn opt_default_refuse(state: &mut HubState, from: &str) {
    if state.opt_flags_ts != 0 {
        return; // an option was chosen: untouched
    }
    state.opt_flags.clear();
    state.opt_flags_ts = HUB_OPT_DEFAULT_TS + 1;
    state.config_dirty = true;
    let pkt = format!("opt||{}\n", state.opt_flags_ts);
    crate::mesh::broadcast_sync_to_peers(state, &pkt, -1);
    crate::hlog_warning!(
        "[OPT] this hub holds a network of its own and takes network id from {from}; \
         option h (a new network's default) stays off here: recorded as an explicit \
         clear; turn it on with option set h\n"
    );
}

/// CMD_PEER_NETID from a peer.  false = the ids cannot meet: the caller drops
/// the link (and takes nothing else from it).
pub fn peer_rx(state: &mut HubState, ci: usize, payload: &str) -> bool {
    let ip = state
        .clients
        .get(ci)
        .map(|c| c.ip.clone())
        .unwrap_or_default();
    if payload.len() >= PEER_FRAME_MAX {
        crate::hlog_warning!("[NET] oversized network id frame from {ip}: ignored\n");
        return true;
    }
    let Some((tid, rest)) = payload.split_once('|') else {
        crate::hlog_warning!("[NET] malformed network id frame from {ip}: ignored\n");
        return true;
    };
    let rb = rest.as_bytes();
    if rb.len() < 2 || rb[1] != b'|' {
        crate::hlog_warning!("[NET] malformed network id frame from {ip}: ignored\n");
        return true;
    }
    let tf = rb[0] as char;
    let list = &rest[2..];
    if !tid.is_empty() && (!valid(tid) || (tf != 'P' && tf != 'S')) {
        crate::hlog_warning!("[NET] malformed network id from {ip}: ignored\n");
        return true;
    }
    let pi = peer_of(state, ci);
    let who = match pi {
        Some(i) if !state.peers[i].uuid.is_empty() => state.who('h', &state.peers[i].uuid.clone()),
        _ => format!("hub {ip}"),
    };

    // 2.5.7: whether this hub waits to join a network (read before net_join
    // is cleared)
    let was_joining = !state.net_join.is_empty() && state.net_id.is_empty();

    // Waiting to join (-setup "not the first hub"): only the network named
    // at setup is taken; any other id is refused, and a peer with none yet
    // gives nothing to take.
    if !state.net_join.is_empty() && state.net_id.is_empty() {
        if tid.is_empty() {
            return true;
        }
        if tid != state.net_join {
            if let Some(i) = pi
                && !state.peers[i].net_bad
            {
                crate::hlog_error!(
                    "[NET] {who} is in network {}, but this hub was set up to join {}: \
                     link refused; check the network id (hub show on that hub) and \
                     re-run -setup\n",
                    &tid[..8],
                    &state.net_join[..8]
                );
                state.peers[i].net_bad = true;
            }
            return false;
        }
        crate::hlog_info!(
            "[NET] joined network {} through {who} (set up to join it)\n",
            &tid[..8]
        );
        state.net_join.clear();
        state.net_join_ts = 0;
    }

    let mut gives_up_opt = false;
    if !tid.is_empty() {
        let ours = !state.net_id.is_empty();
        let differ = ours && tid != state.net_id;
        if differ && state.net_sealed && tf == 'S' {
            if let Some(i) = pi
                && !state.peers[i].net_bad
            {
                crate::hlog_error!(
                    "[NET] {who} is in network {}, this hub in {} (both sealed): \
                     link refused; a hub joins one network only\n",
                    &tid[..8],
                    &state.net_id[..8]
                );
                state.peers[i].net_bad = true;
                state.net_known_changed = true; // its key no longer counts as ours
            }
            return false;
        }
        if let Some(i) = pi {
            if state.peers[i].net_bad {
                crate::hlog_info!("[NET] {who} now agrees on network {}\n", &tid[..8]);
            }
            state.peers[i].net_bad = false;
            state.peers[i].net_id = tid.to_string();
            state.peers[i].net_flag = tf;
        }
        // 2.5.7 option h: a hub that gives up a network of its own for a sealed
        // id (a hub with no id yet that was not waiting to join one, or one
        // holding a provisional id of its own) and holds users or bots, with no
        // option ever chosen, must not take a new network's default opt|h|1
        // over its admins' silence: it records the explicit clear first
        // (opt_default_refuse).
        gives_up_opt = tf == 'S'
            && (if ours {
                differ && !state.net_sealed
            } else {
                !was_joining
            })
            && (!state.user_records.is_empty() || !state.bots.is_empty());
        if !ours {
            id_set(state, tid, tf == 'S', "taken from a peer");
        } else if !differ && tf == 'S' && !state.net_sealed {
            id_set(state, tid, true, "a peer sealed it");
        } else if differ && !state.net_sealed && (tf == 'S' || tid < state.net_id.as_str()) {
            id_set(
                state,
                tid,
                tf == 'S',
                if tf == 'S' {
                    "a peer's sealed id"
                } else {
                    "a peer's lower id"
                },
            );
        }
    }

    if !tid.is_empty() && gives_up_opt {
        opt_default_refuse(state, &who);
    }

    let (mut changed, mut revive) = (false, false);
    for e in list.split(',').filter(|e| !e.is_empty()) {
        let f: Vec<&str> = e.splitn(3, '/').collect();
        if f.len() != 3 {
            continue;
        }
        // "<fp>/<uuid>/<ts>[/d]": /d = removed (hub del, a key change)
        let (t, gone) = match f[2].strip_suffix("/d") {
            Some(t) => (t, true),
            None => (f[2], false),
        };
        let Some(ts) = whole_i64(t) else { continue };
        if known_merge(state, f[0], f[1], ts, gone) {
            changed = true;
            // removed elsewhere, still in use here: announce it again
            if gone && known_ours(state, f[0]) {
                revive = true;
            }
        }
    }
    if revive {
        known_restamp(state, now());
    }
    if changed {
        state.net_dirty = true; // pass it on
        state.config_dirty = true;
        state.net_known_changed = true;
    }
    true
}

/// A bot's full push: "ni|<hex>|<P|S>" names the id it holds.  false = it is
/// sealed into another network (the caller refuses it).
pub fn bot_ok(state: &mut HubState, ci: usize, payload: &str) -> bool {
    for l in payload.split('\n') {
        let Some(v) = l.strip_prefix("ni|") else {
            continue;
        };
        let n = v.find('|').unwrap_or(v.len());
        let hex = &v[..n];
        let sealed = n == NETID_HEX_LEN && v.as_bytes().get(n + 1) == Some(&b'S');
        if !valid(hex) || !sealed {
            return true; // none / provisional
        }
        ensure(state);
        if !state.net_id.is_empty() && hex != state.net_id {
            crate::hlog_error!(
                "[NET] {} is sealed into network {}, this hub is in {}: nothing taken from it, none sent\n",
                state.who_client(ci),
                &hex[..8],
                &state.net_id[..8]
            );
            return false;
        }
        return true;
    }
    true
}

// ---- tick ----------------------------------------------------------------

fn seal_hold() -> i64 {
    #[cfg(feature = "test-hooks")]
    {
        // the testnet cannot wait five minutes per seal
        if let Ok(h) = std::env::var("IRCHUB_TEST_SEAL_HOLD")
            && h.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
            && i64::from(crate::cstr::atoi(&h)) <= NETID_SEAL_HOLD
        {
            return i64::from(crate::cstr::atoi(&h));
        }
    }
    NETID_SEAL_HOLD
}

pub fn tick(state: &mut HubState, t: i64) {
    if t - state.known_restamp_at >= KNOWN_HUB_RESTAMP {
        known_restamp(state, t);
    }

    // drop what nobody re-announced
    let before = state.known_hubs.len();
    let mut i = 0;
    while i < state.known_hubs.len() {
        if t - state.known_hubs[i].ts >= KNOWN_HUB_TTL {
            state.known_hubs.swap_remove(i);
        } else {
            i += 1;
        }
    }
    if state.known_hubs.len() != before {
        state.config_dirty = true;
        state.net_known_changed = true;
    }

    // Seal: every configured peer linked and on our id, held still.
    if !state.net_id.is_empty() && !state.net_sealed {
        let agree = state
            .peers
            .iter()
            .all(|p| p.connected && p.net_id == state.net_id);
        if !agree {
            state.net_agree_since = 0;
        } else {
            if state.net_agree_since == 0 {
                state.net_agree_since = t;
            }
            if t - state.net_agree_since >= seal_hold() && t - state.net_changed_at >= seal_hold() {
                let id = state.net_id.clone();
                let why = if state.peers.is_empty() {
                    "no peers"
                } else {
                    "every peer agreed"
                };
                id_set(state, &id, true, why);
            }
        }
    }

    if state.net_dirty {
        state.net_dirty = false;
        for ci in 0..state.clients.len() {
            let c = &state.clients[ci];
            if c.typ == ClientType::Hub && c.authenticated {
                send_peer(state, ci);
            }
        }
    }
    if state.net_bot_dirty {
        state.net_bot_dirty = false;
        state.net_known_changed = true; // sealing turns the hl| check on
        for ci in 0..state.clients.len() {
            let c = &state.clients[ci];
            if c.typ == ClientType::Bot && c.authenticated && !c.retiring {
                send_bot(state, ci);
            }
        }
    }
    if state.net_known_changed {
        state.net_known_changed = false;
        crate::client::bot_foreign_recheck(state);
    }
}

#[cfg(test)]
mod nit_tests {
    use super::*;

    #[test]
    fn known_merge_tie_greater_uuid_wins() {
        // NI-1: an exact tie of the same state reconciles the uuid
        let mut st = HubState::new();
        let fp = "a".repeat(HL_FP_LEN);
        let ts = crate::cstr::now() - 10;
        assert!(known_merge(&mut st, &fp, "aaa", ts, false));
        assert!(known_merge(&mut st, &fp, "bbb", ts, false));
        assert_eq!(st.known_hubs[0].uuid, "bbb");
        assert!(!known_merge(&mut st, &fp, "aaa", ts, false), "lesser loses");
        assert!(
            !known_merge(&mut st, &fp, "bbb", ts, false),
            "same changes nothing"
        );
        assert_eq!(st.known_hubs[0].uuid, "bbb");
        // a different state at the same stamp keeps the old rule
        assert!(known_merge(&mut st, &fp, "aaa", ts, true));
        assert!(st.known_hubs[0].gone);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(i: usize) -> String {
        format!("{:0w$x}", i, w = HL_FP_LEN)
    }

    fn kept(order: &[usize], ts_of: impl Fn(usize) -> i64) -> Vec<String> {
        let mut s = HubState::new();
        for &i in order {
            known_merge(&mut s, &fp(i), "", ts_of(i), false);
        }
        let mut v: Vec<String> = s.known_hubs.iter().map(|k| k.fp.clone()).collect();
        v.sort();
        v
    }

    #[test]
    fn known_set_at_capacity_does_not_depend_on_arrival_order() {
        let n = MAX_KNOWN_HUBS + 6;
        let fwd: Vec<usize> = (0..n).collect();
        let rev: Vec<usize> = (0..n).rev().collect();
        let mix: Vec<usize> = (0..n).map(|i| (i * 37) % n).collect();
        // all stamps tied: the greatest fingerprints are kept
        let a = kept(&fwd, |_| 1000);
        assert_eq!(a.len(), MAX_KNOWN_HUBS);
        assert_eq!(a, kept(&rev, |_| 1000));
        assert_eq!(a, kept(&mix, |_| 1000));
        assert_eq!(a[0], fp(6));
        // mixed stamps: the order is (stamp, fingerprint)
        let ts = |i: usize| 1000 + (i % 3) as i64;
        let b = kept(&fwd, ts);
        assert_eq!(b, kept(&rev, ts));
        assert_eq!(b, kept(&mix, ts));
    }
}

#[cfg(test)]
mod opth_tests {
    //! clock1222_opth_probe.c: option h on for new networks.  `opt|` in a peer
    //! sync is plain LWW; the one refusal is in `peer_rx` (`opt_default_refuse`).
    use super::*;
    use crate::state::{BotConfig, HubClient, PeerConfig, UserRecord};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210";

    fn feed(s: &mut HubState, text: &str) {
        crate::mesh::process_peer_sync(s, text, -1, false);
    }

    fn add_admin(s: &mut HubState) {
        s.user_records.push(UserRecord {
            uuid: "a0000000-0000-4000-8000-000000000001".into(),
            name: "root".into(),
            typ: 'a',
            is_active: true,
            timestamp: now() - 100,
            ..Default::default()
        });
    }

    /// a hub with one linked peer (fd 10) and one more (fd 11) to be told
    fn linked() -> HubState {
        let mut s = HubState::new();
        for fd in [10, 11] {
            let mut c = HubClient::new_detached(fd, "127.0.0.1", MAX_BUFFER);
            c.typ = ClientType::Hub;
            c.authenticated = true;
            c.peer_heard = true;
            s.clients.push(c);
            s.peers.push(PeerConfig {
                uuid: format!("p{fd}"),
                connected: true,
                fd,
                remote_version: MESH_MIN_VERSION.into(),
                ..Default::default()
            });
        }
        s
    }

    fn told(s: &HubState, fd: i32) -> bool {
        s.clients
            .iter()
            .find(|c| c.fd == fd)
            .unwrap()
            .out_lanes
            .iter()
            .any(|l| !l.msgs.is_empty())
    }

    fn rx_id(s: &mut HubState, id: &str, flag: char) -> bool {
        peer_rx(s, 0, &format!("{id}|{flag}|"))
    }

    #[test]
    fn plain_lww_in_peer_sync() {
        // a hub that holds nothing takes the default, as any option
        let mut s = HubState::new();
        feed(&mut s, "opt|h|1\n");
        assert!(s.opt_flags == "h" && s.opt_flags_ts == 1);
        // also when the frame brings its admins first
        let mut s = HubState::new();
        feed(
            &mut s,
            "m|a0000000-0000-4000-8000-000000000001|root*!*@*|add|0|1000\nopt|h|1\n",
        );
        assert!(s.opt_flags == "h" && s.opt_flags_ts == 1);
        // a hub that holds a network but has no option stamp takes it too: the
        // refusal is the network id's, not the sync's
        let mut s = HubState::new();
        add_admin(&mut s);
        s.bots.push(BotConfig::default());
        feed(&mut s, "opt|h|1\n");
        assert!(s.opt_flags == "h" && s.opt_flags_ts == 1);
        // only exactly "h" at stamp 1 is the default: other options and stamps are ordinary
        let mut s = HubState::new();
        add_admin(&mut s);
        feed(&mut s, "opt|hF|1\n");
        assert!(s.opt_flags == "hF" && s.opt_flags_ts == 1);
        let mut s = HubState::new();
        feed(&mut s, "opt|h|2\n");
        assert!(s.opt_flags == "h" && s.opt_flags_ts == 2);
        assert!(opt_is_default("h", 1));
        for (f, t) in [("h", 2), ("", 1), ("hF", 1), ("F", 1), ("h", 0)] {
            assert!(!opt_is_default(f, t), "{f} {t}");
        }
    }

    /// a joiner whose first admin delta (or bot record) overtakes the bulk
    /// sync: the frame with opt|h|1 comes later.  h stays ON, and nothing is
    /// sent anywhere
    #[test]
    fn joiner_delta_first() {
        for bot in [false, true] {
            let mut s = linked();
            s.peers.truncate(1);
            s.clients.truncate(1);
            s.net_join = ID.into();
            if bot {
                s.bots.push(BotConfig::default());
            } else {
                add_admin(&mut s);
            }
            assert_eq!(s.opt_flags_ts, 0);
            // from that peer: not echoed back to it
            crate::mesh::process_peer_sync(&mut s, "opt|h|1\n", 10, false);
            assert!(s.opt_flags == "h" && s.opt_flags_ts == 1);
            assert!(!told(&s, 10), "and no clear sent to anyone");
        }
    }

    #[test]
    fn default_is_ordinary_lww() {
        let mut s = HubState::new();
        add_admin(&mut s);
        feed(&mut s, "opt|h|1\n"); // any hub, established or not: plain LWW
        assert!(s.opt_flags == "h" && s.opt_flags_ts == 1);
        feed(&mut s, "opt||2\n"); // the explicit clear beats it
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 2);
        feed(&mut s, "opt|h|1\n"); // and stays
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 2);
        feed(&mut s, "opt|F|50\n"); // a real choice wins over both
        assert!(s.opt_flags == "F" && s.opt_flags_ts == 50);
        feed(&mut s, "opt|h|1\n");
        feed(&mut s, "opt||2\n");
        assert!(s.opt_flags == "F" && s.opt_flags_ts == 50);
    }

    #[test]
    fn provisional_merge_and_idless_peer() {
        // two provisional ids merging (the lower wins): neither holds the default
        let mut s = linked();
        add_admin(&mut s);
        s.net_id = OTHER.into();
        s.net_sealed = false;
        let low = "00000000000000000000000000000001";
        assert!(rx_id(&mut s, low, 'P'));
        assert!(s.net_id == low && !s.net_sealed);
        assert!(s.opt_flags_ts == 0 && !told(&s, 10));
        // a peer with no id gives nothing to take
        assert!(peer_rx(&mut s, 0, "|-|"));
        assert_eq!(s.opt_flags_ts, 0);
        // an id-less hub held by bots alone, not waiting to join: gives up its network
        let mut s = linked();
        s.bots = vec![BotConfig::default(); 3];
        assert!(rx_id(&mut s, ID, 'S'));
        assert_eq!(s.opt_flags_ts, 2);
        assert!(told(&s, 10));
        // a joiner takes the id and then the default
        let mut s = linked();
        add_admin(&mut s);
        s.bots.push(BotConfig::default());
        s.net_join = ID.into();
        assert!(rx_id(&mut s, ID, 'S'));
        assert!(s.net_id == ID && s.net_join.is_empty() && s.opt_flags_ts == 0);
        assert!(!told(&s, 10));
        feed(&mut s, "opt|h|1\n");
        assert_eq!(s.opt_flags, "h");
    }

    #[test]
    fn default_gives_way() {
        // the sender's side: its default gives way to the refusal, and to any real choice
        let mut s = HubState::new();
        s.opt_flags = "h".into();
        s.opt_flags_ts = 1;
        feed(&mut s, "opt||2\n");
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 2);
        let mut s = HubState::new();
        s.opt_flags = "h".into();
        s.opt_flags_ts = 1;
        feed(&mut s, "opt|F|50\n");
        assert!(s.opt_flags == "F" && s.opt_flags_ts == 50);
    }

    #[test]
    fn real_choice_wins() {
        // a network whose admins did set an option (any stamp above 1) is never
        // touched by the default
        let mut s = HubState::new();
        add_admin(&mut s);
        s.opt_flags_ts = 100;
        feed(&mut s, "opt|h|1\n");
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 100);
        let mut s = HubState::new();
        s.opt_flags = "h".into();
        s.opt_flags_ts = 100;
        feed(&mut s, "opt||2\n");
        assert!(s.opt_flags == "h" && s.opt_flags_ts == 100);
    }

    #[test]
    fn established_hub_refuses_the_sealed_id_default() {
        // users, no id, not waiting to join: gives up a network of its own
        let mut s = linked();
        add_admin(&mut s);
        assert!(rx_id(&mut s, ID, 'S'));
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == HUB_OPT_DEFAULT_TS + 1);
        assert_eq!(s.net_id, ID);
        assert!(s.config_dirty);
        assert!(told(&s, 10) && told(&s, 11), "the peers are told");
        // bots alone make it established too
        let mut s = linked();
        s.bots.push(BotConfig::default());
        assert!(rx_id(&mut s, ID, 'S'));
        assert!(s.opt_flags_ts == 2);
        // a provisional id of its own, given up for a different sealed one
        let mut s = linked();
        add_admin(&mut s);
        s.net_id = OTHER.into();
        s.net_sealed = false;
        assert!(rx_id(&mut s, ID, 'S'));
        assert!(s.net_id == ID && s.opt_flags_ts == 2);
        // and the refusal is final: the sender's default again changes nothing
        feed(&mut s, "opt|h|1\n");
        feed(&mut s, "opt|h|1\n");
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 2);
    }

    #[test]
    fn nothing_to_refuse() {
        // a joiner (net_join set) never refuses
        let mut s = linked();
        add_admin(&mut s);
        s.net_join = ID.into();
        assert!(rx_id(&mut s, ID, 'S'));
        assert!(s.opt_flags_ts == 0 && s.net_join.is_empty());
        // an empty hub has nothing to give up
        let mut s = linked();
        assert!(rx_id(&mut s, ID, 'S'));
        assert_eq!(s.opt_flags_ts, 0);
        assert!(!told(&s, 10));
        // the same id, or sealing the same id, never refuses
        let mut s = linked();
        add_admin(&mut s);
        s.net_id = ID.into();
        s.net_sealed = true;
        assert!(rx_id(&mut s, ID, 'S'));
        assert_eq!(s.opt_flags_ts, 0);
        let mut s = linked();
        add_admin(&mut s);
        s.net_id = ID.into();
        s.net_sealed = false;
        assert!(rx_id(&mut s, ID, 'S')); // sealing the id it holds
        assert!(s.net_sealed && s.opt_flags_ts == 0);
        // a provisional id from the peer is no sealed network
        let mut s = linked();
        add_admin(&mut s);
        assert!(rx_id(&mut s, ID, 'P'));
        assert_eq!(s.opt_flags_ts, 0);
        // both sealed and different: the link is refused, nothing recorded
        let mut s = linked();
        add_admin(&mut s);
        s.net_id = OTHER.into();
        s.net_sealed = true;
        assert!(!rx_id(&mut s, ID, 'S'));
        assert_eq!(s.opt_flags_ts, 0);
        // a real option choice is never touched
        let mut s = linked();
        add_admin(&mut s);
        s.opt_flags = "F".into();
        s.opt_flags_ts = 77;
        assert!(rx_id(&mut s, ID, 'S'));
        assert!(s.opt_flags == "F" && s.opt_flags_ts == 77);
        assert!(!told(&s, 10));
        // a peer with no id yet
        let mut s = linked();
        add_admin(&mut s);
        assert!(peer_rx(&mut s, 0, "|P|"));
        assert_eq!(s.opt_flags_ts, 0);
    }

    #[test]
    fn offers() {
        // what a hub offers its peers: an upgraded hub whose admins never chose
        // an option has none to offer; a new network's hub offers exactly the
        // default; a hub that refused offers its explicit clear
        let mut s = HubState::new();
        add_admin(&mut s);
        assert!(!crate::mesh::generate_sync_packet(&s).contains("opt|"));
        s.opt_flags = "h".into();
        s.opt_flags_ts = HUB_OPT_DEFAULT_TS;
        assert!(crate::mesh::generate_sync_packet(&s).contains("opt|h|1\n"));
        s.opt_flags.clear();
        s.opt_flags_ts = 2;
        assert!(crate::mesh::generate_sync_packet(&s).contains("opt||2\n"));
    }

    #[test]
    fn restart_keeps() {
        let mut s = HubState::new();
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 0);
        assert_eq!(HUB_OPT_DEFAULT_TS, 1);
        // the admin's later clear (stamp > 1) is never undone by a default
        // arriving from a peer that restarted with the old one
        s.opt_flags_ts = 5000;
        add_admin(&mut s);
        feed(&mut s, "opt|h|1\n");
        feed(&mut s, "opt|h|1\n");
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 5000);
    }

    #[test]
    fn stamp_limit() {
        // the stamp limit: five minutes
        let t = now();
        assert!(ts_ahead(t + 1000));
        assert!(!ts_ahead(t + 290));
    }
}

#[cfg(test)]
mod fix1224b_store_tests {
    /// CH-036: the next stamp saturates instead of wrapping.
    #[test]
    fn stamp_overflow() {
        assert_eq!(i64::MAX.saturating_add(1), i64::MAX);
        let (_, _, range) = crate::cstr::strtoll_erange("99999999999999999999");
        assert!(range);
    }
}
