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
        let mut old = 0;
        for j in 1..state.known_hubs.len() {
            if state.known_hubs[j].ts < state.known_hubs[old].ts {
                old = j;
            }
        }
        if state.known_hubs[old].ts >= ts {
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
        Some(k) if k.ts >= t => k.ts + 1,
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
                if let Some(ts) = whole_i64(t) {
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
