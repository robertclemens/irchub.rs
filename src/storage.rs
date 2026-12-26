//! The config store (hub_storage.c): the global entry table, per-bot
//! records, and the payload generator that turns them into a bot's config.
//!
//! Every write path into per-bot state — the delta path, a config push, a
//! peer sync and config load — funnels through [`update_entry`], which is
//! where the zero-trust ingest bound lives: a bot's per-bot state is exactly
//! `{t, n, h, pub, seen, d}` with a per-key value cap, so it can never create
//! arbitrarily-named entries and unbound the sync payload.  That is what
//! makes `BOT_SYNC_FIELDS` a hard bound (see `consts`).

use crate::consts::*;
use crate::cstr::trunc_string;
use crate::state::{
    BotConfig, ChanLearned, ConfigEntry, HubState, global_value_active, lww_accepts_val,
};
use crate::{config, crypto, mesh};
use std::collections::HashMap;

/// hub_storage_init(): nothing to do; the tables live in [`HubState::new`].
pub fn init() {}

/// Find the bot, or register it when there is room.
fn get_or_create_bot(state: &mut HubState, uuid: &str) -> Option<usize> {
    if uuid.len() >= 64 {
        return None;
    }
    if let Some(i) = state.bots.iter().position(|b| b.uuid == uuid) {
        return Some(i);
    }
    if state.bots.len() < MAX_BOTS {
        state.bots.push(BotConfig {
            uuid: trunc_string(uuid, 64),
            entries: Vec::new(),
            is_active: true,
            last_sync_time: 0,
        });
        return Some(state.bots.len() - 1);
    }
    None
}

/// The part of a stored value before its first '|' — what list entries match
/// on.  A value with no '|' matches whole.
fn first_field(value: &str) -> &str {
    match value.find('|') {
        Some(i) => &value[..i],
        None => value,
    }
}

/// ASCII case-insensitive equality (channel names, ban masks; D39).
/// hub_ascii_ieq().
pub fn ascii_ieq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Record kinds that live in `global_entries` beside c|/m|/o|.
fn key_is_modes(key: &str) -> bool {
    matches!(key, "C" | "D" | "B")
}

/// The server pool's records (N| network, S| server entry, 2.5.4; J| a
/// server's TLS setting, 2.5.7).
pub fn key_is_pool(key: &str) -> bool {
    matches!(key, "N" | "S" | "J")
}

/// Every record kind written through [`put_record`].
fn key_is_record(key: &str) -> bool {
    key_is_modes(key) || key_is_pool(key)
}

/// Length of a value's identity prefix: the channel (c|, C|), channel|mask
/// (B|), else the first field.
fn ident_len(key: &str, v: &str) -> usize {
    let fields = if key == "B" { 2 } else { 1 };
    let mut from = 0;
    for f in 0..fields {
        match v[from..].find('|') {
            None => return v.len(),
            Some(bar) => {
                if f == fields - 1 {
                    return from + bar;
                }
                from += bar + 1;
            }
        }
    }
    v.len()
}

/// hub_global_identity_eq(): whether two stored values of global key `key`
/// are the same RECORD: c|/C| compare the channel field, B| the channel and
/// mask (all ASCII case-insensitive), the singletons a/p/D always match,
/// every other key its first field case-sensitively.  `a`/`b` may be a full
/// stored value or just its identity prefix.
pub fn global_identity_eq(key: &str, a: &str, b: &str) -> bool {
    // Singletons: a|, p|, D| -- one record per key.
    if matches!(key, "a" | "p" | "D") {
        return true;
    }
    let (la, lb) = (ident_len(key, a), ident_len(key, b));
    if la != lb {
        return false;
    }
    let (x, y) = (&a.as_bytes()[..la], &b.as_bytes()[..lb]);
    if matches!(key, "c" | "C" | "B") {
        x.eq_ignore_ascii_case(y)
    } else {
        x == y
    }
}

/// Derived from `global_entries` (hub_storage.c's global_idx / global_n_* /
/// global_ban_chan): a hash index of (class, folded identity) -> entry index,
/// entries per class, and live bans per channel.  [`global_reindex`] rebuilds
/// all of it.  A `HashMap` stands in for the C open-addressing table; the
/// lookups, counts and bounds are the same.
#[derive(Clone, Debug, Default)]
pub struct GlobalIdx {
    /// "class\0folded identity" -> entry index (a duplicate keeps the first).
    map: HashMap<String, usize>,
    /// Folded channel -> live B| bans naming it.
    ban_chan: HashMap<String, usize>,
    n_old: usize,
    n_c: usize,
    n_d: usize,
    n_b: usize,
    /// pool: networks, entries, live entries
    n_n: usize,
    n_s: usize,
    n_s_live: usize,
    /// 2.5.7: TLS settings of servers (live and deleted)
    n_j: usize,
}

/// The identity (in the sense of [`global_identity_eq`]) as a hash key.
fn gkey(key: &str, value: &str) -> String {
    let mut k = String::with_capacity(key.len() + 1 + value.len());
    k.push_str(key);
    k.push('\0');
    if matches!(key, "a" | "p" | "D") {
        return k;
    }
    let id = &value[..ident_len(key, value)];
    if matches!(key, "c" | "C" | "B") {
        k.push_str(&id.to_ascii_lowercase());
    } else {
        k.push_str(id);
    }
    k
}

/// hub_global_find(): index of the stored global entry that `value` under
/// `key` addresses (a|/p|/D| are singletons; the rest match on their identity
/// prefix, channel and ban mask ASCII case-insensitively).  None if none.
/// O(1) through the index.
pub fn global_find(state: &HubState, key: &str, value: &str) -> Option<usize> {
    state.global_idx.map.get(&gkey(key, value)).copied()
}

fn global_entry_find(state: &HubState, key: &str, value: &str) -> Option<usize> {
    global_find(state, key, value)
}

/// The ban in entry `i` went live (`up`) or was deleted.
fn gban_adjust(state: &mut HubState, i: usize, up: bool) {
    let v = &state.global_entries[i].value;
    let chan = &v[..v.find('|').unwrap_or(v.len())];
    if chan.len() >= MAX_CHAN {
        return;
    }
    let n = state
        .global_idx
        .ban_chan
        .entry(chan.to_ascii_lowercase())
        .or_insert(0);
    *n = if up { *n + 1 } else { n.saturating_sub(1) };
}

/// hub_global_note_new(): entry `i` was just appended to `global_entries`.
pub fn global_note_new(state: &mut HubState, i: usize) {
    let e = &state.global_entries[i];
    let k = gkey(&e.key, &e.value);
    let (ek, live_ban) = (e.key.clone(), e.key == "B" && global_value_active(&e.value));
    let live_s = e.key == "S" && global_value_active(&e.value);
    let idx = &mut state.global_idx;
    idx.map.entry(k).or_insert(i); // a duplicate keeps the first
    match ek.as_str() {
        "N" => idx.n_n += 1,
        "S" => {
            idx.n_s += 1;
            if live_s {
                idx.n_s_live += 1;
            }
        }
        "J" => idx.n_j += 1,
        "C" => idx.n_c += 1,
        "D" => idx.n_d += 1,
        "B" => idx.n_b += 1,
        _ => idx.n_old += 1,
    }
    if live_ban {
        gban_adjust(state, i, true);
    }
}

/// hub_global_reindex(): `global_entries` was changed behind the store's back
/// (evict, the purge compaction): rebuild the index and counts.
pub fn global_reindex(state: &mut HubState) {
    state.global_idx = GlobalIdx::default();
    for i in 0..state.global_entries.len() {
        global_note_new(state, i);
    }
}

/// hub_global_room(): room for one more entry of `key`'s class: the old
/// c/m/o rows share MAX_BOT_ENTRIES, C| has MAX_CHANNELS, D| one, B|
/// MAX_BANS_TOTAL, N| MAX_NETWORKS, S| MAX_POOL_SERVERS + MAX_POOL_TOMBS
/// (live ones are capped separately in [`put_record`]).
pub fn global_room(state: &HubState, key: &str) -> bool {
    let ix = &state.global_idx;
    let (n, cap) = if key_is_pool(key) {
        if key == "N" {
            (ix.n_n, MAX_NETWORKS)
        } else if key == "J" {
            (ix.n_j, MAX_POOL_SERVERS + MAX_POOL_TOMBS)
        } else {
            (ix.n_s, MAX_POOL_SERVERS + MAX_POOL_TOMBS)
        }
    } else if key_is_modes(key) {
        match key {
            "C" => (ix.n_c, MAX_CHANNELS),
            "D" => (ix.n_d, 1),
            _ => (ix.n_b, MAX_BANS_TOTAL),
        }
    } else {
        (ix.n_old, MAX_BOT_ENTRIES)
    };
    n < cap && state.global_entries.len() < MAX_GLOBAL_ENTRIES
}

/// hub_storage_global_ts(): stored timestamp of the global entry that
/// `value` under `key` addresses (same match as the update below), or 0.
pub fn global_ts(state: &HubState, key: &str, value: &str) -> i64 {
    global_entry_find(state, key, value).map_or(0, |i| state.global_entries[i].timestamp)
}

/// Sanitize the `op` argument: strip leading and trailing pipes from
/// malformed input, and default to "add".  The C code took a 16-byte copy
/// first, so an over-long op is cut before it is stripped.
fn safe_op(op: &str) -> String {
    let clean = trunc_string(op, 16);
    let s = clean.trim_start_matches('|').trim_end_matches('|');
    if s.is_empty() {
        "add".to_string()
    } else {
        s.to_string()
    }
}

/// Build the stored value for a key.  The shape depends on the type:
///   `c` → "chan|key|add" or "chan||del"
///   `m` → "mask|add" or "mask|del"
///   `o` → "mask||add" (the password slot is always empty)
///   everything else → just the value.
/// Only the global path composes: per-bot keys are singletons stored as is.
fn combined_value(key: &str, value: &str, extra: &str, op: &str) -> String {
    let out = match key {
        "c" => {
            if !extra.is_empty() {
                format!("{value}|{extra}|{op}")
            } else {
                format!("{value}||{op}")
            }
        }
        "m" => format!("{value}|{op}"),
        "o" => {
            // Legacy global oper mask: the password slot is always stored
            // empty.  Oper passwords are retired; one arriving from an old
            // config, an old peer or an old admin client must not be kept,
            // synced or listed.
            format!("{value}||{op}")
        }
        _ => value.to_string(),
    };
    trunc_string(&out, 1024)
}

/// hub_storage_update_global_entry().
pub fn update_global_entry(
    state: &mut HubState,
    key: &str,
    value: &str,
    extra: &str,
    op: &str,
    ts: i64,
) -> bool {
    // C|, D|, B|, N| and S| carry their own op and field set: they go
    // through put_record, never through this c/m/o composer.
    if key_is_record(key) {
        crate::hlog_warning!("[STORAGE] Global {key}: not a c/m/o record (use put_record)\n");
        return false;
    }

    // A channel name no bot can join (rec_chan_ok's bound) is never stored:
    // cut to stored_chan below it would leave an entry that misses its hash
    // slot.
    if key == "c" && value.len() >= MAX_CHAN {
        crate::hlog_warning!("[STORAGE] Global c: REJECTED (channel name too long)\n");
        return false;
    }

    // A channel already stored keeps its first writer's spelling (D39).
    let found_idx = global_entry_find(state, key, value);
    let stored_chan;
    let mut value = value;
    if let Some(fi) = found_idx
        && key == "c"
    {
        stored_chan = trunc_string(first_field(&state.global_entries[fi].value), MAX_CHAN + 8);
        value = &stored_chan;
    }

    let op = safe_op(op);
    let combined = combined_value(key, value, extra, &op);

    if let Some(i) = found_idx {
        let stored_ts = state.global_entries[i].timestamp;
        if lww_accepts_val(
            key,
            ts,
            global_value_active(&combined),
            &combined,
            stored_ts,
            global_value_active(&state.global_entries[i].value),
            &state.global_entries[i].value,
        ) {
            crate::hlog_debug!(
                "[STORAGE] Global {key}={value}: incoming_ts={ts} {} stored_ts={stored_ts} -> UPDATED\n",
                if ts > stored_ts {
                    ">"
                } else {
                    "== (del beats add)"
                }
            );
            let removed = key == "c" && !global_value_active(&combined);
            state.global_entries[i].value = combined;
            state.global_entries[i].timestamp = ts;
            // A channel removed takes its settings and bans with it, at the
            // same stamp, on every hub (an older hub's c| del carries no C|/B|
            // dels).
            if removed {
                chan_cascade_del(state, value, ts, false);
            }
            return true;
        }
        crate::hlog_debug!(
            "[STORAGE] Global {key}={value}: incoming_ts={ts} <= stored_ts={stored_ts} -> REJECTED\n"
        );
        return false;
    }

    if crate::state::ts_ahead(ts) {
        return false;
    }
    if !global_value_active(&combined) && purge_floor_blocks(state, ts) {
        crate::hlog_debug!(
            "[STORAGE] Global {key}={value}: tombstone ts={ts} older than the last purge: not re-created\n"
        );
        return false;
    }
    if global_room(state, key) {
        let removed = key == "c" && !global_value_active(&combined);
        crate::hlog_debug!("[STORAGE] Global {key}={value}: NEW entry ts={ts}\n");
        state.global_entries.push(ConfigEntry {
            key: trunc_string(key, 32),
            value: combined,
            timestamp: ts,
            last_used: 0,
        });
        global_note_new(state, state.global_entries.len() - 1);
        if removed {
            chan_cascade_del(state, value, ts, false);
        }
        return true;
    }
    crate::hlog_warning!("[STORAGE] Global {key}={value}: REJECTED (max entries reached)\n");
    false
}

/// nick!user@host, three non-empty parts, printable ASCII, no '*' or '?'.
pub(crate) fn hostmask_literal(h: &str) -> bool {
    let Some(bang) = h.find('!') else {
        return false;
    };
    let Some(at) = h[bang + 1..].find('@').map(|p| p + bang + 1) else {
        return false;
    };
    if bang == 0 || at == bang + 1 || at + 1 >= h.len() {
        return false;
    }
    if h[at + 1..].contains(['!', '@']) {
        return false;
    }
    h.bytes()
        .all(|c| c > 0x20 && c < 0x7f && c != b'*' && c != b'?' && c != b'|')
}

fn per_bot_key(key: &str) -> bool {
    matches!(key, "d" | "pub" | "n" | "h" | "t" | "seen" | "hl")
}

/// hub_storage_update_entry(): the single choke point for per-bot state.
/// A revoked uuid never comes back: no record is created for it but its
/// tombstone, and one that exists stays deleted.  A bot that becomes deleted
/// with a key on file joins the revoke list (`revoke`).
pub fn update_entry(
    state: &mut HubState,
    uuid: &str,
    key: &str,
    value: &str,
    extra: &str,
    op: &str,
    ts: i64,
) -> bool {
    let per_bot = per_bot_key(key);
    if per_bot && uuid.len() >= 64 {
        return false;
    }
    if per_bot
        && crate::revoke::is_revoked(state, uuid)
        && key != "d"
        // HC2-2: while the config loads, a revoked bot's t/n/h/pub/seen lines
        // (stored before its d) still create the record
        && !crate::config::LOADING.load(std::sync::atomic::Ordering::Relaxed)
        && !state.bots.iter().any(|b| b.uuid == uuid)
    {
        return false;
    }
    // Only the tombstone: a d|0 must not create or revive a record of a
    // revoked uuid (a stale peer's old state).
    if per_bot && key == "d" && value != "1" && crate::revoke::is_revoked(state, uuid) {
        return false;
    }
    // A deleted bot purged here is not re-created from a sync built before
    // the purge (a revoked one can only come back through its d entry).
    if key == "d"
        && value == "1"
        && purge_floor_blocks(state, ts)
        && !state.bots.iter().any(|b| b.uuid == uuid)
    {
        return false;
    }
    let ok = update_entry_inner(state, uuid, key, value, extra, op, ts);
    if !ok || !per_bot {
        return ok;
    }
    let Some(i) = state.bots.iter().position(|b| b.uuid == uuid) else {
        return ok;
    };
    if crate::revoke::is_revoked(state, uuid) {
        state.bots[i].is_active = false;
    }
    if !state.bots[i].is_active && matches!(key, "d" | "pub" | "n") {
        let b = state.bots[i].clone();
        crate::revoke::from_bot(state, &b);
    }
    ok
}

/// hub_hublist_valid(): a bot's hl| value: up to HL_ENTRIES_MAX
/// comma-separated "<addr>/<fp>", <addr> empty or 1..HL_ADDR_MAX bytes of
/// [A-Za-z0-9.:_[]-], <fp> exactly HL_FP_LEN lowercase hex.  "" (a bot with
/// no keyed hub) is valid.
pub fn hublist_valid(v: &str) -> bool {
    if v.is_empty() {
        return true;
    }
    let mut n = 0;
    for ent in v.split(',') {
        n += 1;
        if n > HL_ENTRIES_MAX {
            return false;
        }
        let Some((addr, fp)) = ent.split_once('/') else {
            return false;
        };
        if addr.len() > HL_ADDR_MAX
            || fp.len() != HL_FP_LEN
            || !addr
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".:_[]-".contains(&c))
            || !fp
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return false;
        }
    }
    true
}

/// storage_field_ok(): a stored field is one '|'-separated slot of a
/// newline-separated line: a control byte (a newline above all) or a '|'
/// would split it into lines or fields of the sender's choosing once it is
/// forwarded or saved.  A c/m/o global's value and extra are themselves
/// '|'-separated (#chan|key|modes|op) and parsed by their own reader, so `bar`
/// lets those through; never a control byte.
fn field_ok(s: &str, bar: bool) -> bool {
    s.bytes()
        .all(|c| c >= 0x20 && c != 0x7f && (bar || c != b'|'))
}

fn update_entry_inner(
    state: &mut HubState,
    uuid: &str,
    key: &str,
    value: &str,
    extra: &str,
    op: &str,
    ts: i64,
) -> bool {
    let global = matches!(key, "c" | "m" | "o");
    if !field_ok(uuid, false)
        || !field_ok(key, false)
        || !field_ok(value, global)
        || !field_ok(extra, global)
        || !field_ok(op, false)
    {
        let who = if field_ok(uuid, false) {
            state.who('b', uuid)
        } else {
            "?".to_string()
        };
        crate::hlog_warning!(
            "[STORAGE] REJECTED a record for {who}: control byte or '|' in a field\n"
        );
        return false;
    }
    if crate::state::ts_ahead(ts) {
        crate::hlog_warning!(
            "[STORAGE] REJECTED {key} for {}: stamp {ts} is ahead of this clock\n",
            state.who('b', uuid)
        );
        return false;
    }
    // Keys no writer may store as plain entries, whichever path (delta,
    // push, sync, load) offers them.
    if key == "p" || key == "a" {
        crate::hlog_warning!("[STORAGE] REJECTED unknown key '{key}'\n");
        return false;
    }

    // C|, D|, B|, N|, S| are global records with their own writers and
    // checks; a per-bot delta or sync line under those keys is never one of
    // them.
    if key_is_record(key) {
        crate::hlog_warning!("[STORAGE] REJECTED key '{key}' on the per-bot path\n");
        return false;
    }

    // Global keys intercept.
    if key == "c" || key == "m" || key == "o" {
        return update_global_entry(state, key, value, extra, op, ts);
    }

    // Reject bot-specific key names being used as a UUID.
    if matches!(uuid, "n" | "h" | "seen" | "pub" | "d" | "t") {
        crate::hlog_warning!(
            "[STORAGE] REJECTED: Invalid UUID '{uuid}' (bot-specific key used as UUID)\n",
            uuid = state.who('b', uuid)
        );
        return false;
    }

    // Change 3b — zero-trust per-bot ingest bound (the single enforcement
    // point for the delta path, config push, peer sync and config load).
    // Global keys were already intercepted above.  A bot's per-bot state is
    // exactly {t, n, h, pub, seen, d, hl}; reject any other key so a hostile bot
    // or peer cannot create arbitrarily-named entries and unbound the sync
    // payload.  This is what makes BOT_SYNC_FIELDS a hard bound (see
    // `consts`).  Value length is capped per key so a per-bot line can never
    // approach value[1024].  pm (2.5.4's migration-window mark) is gone in
    // 2.5.5: a 2.5.4 peer's b|<uuid>|pm| line and an old .cnf's pm| are
    // dropped quietly, so the next save forgets it.
    if key == "pm" {
        crate::hlog_debug!(
            "[STORAGE] Dropped retired per-bot key 'pm' for {uuid}\n",
            uuid = state.who('b', uuid)
        );
        return false;
    }
    if !per_bot_key(key) {
        crate::hlog_warning!(
            "[STORAGE] REJECTED per-bot key '{key}' for {uuid} (not in whitelist)\n",
            uuid = state.who('b', uuid)
        );
        return false;
    }
    {
        let cap = match key {
            "h" => MAX_MASK_LEN - 1,
            "n" => MAX_NICK - 1,
            "pub" => COMBINED_KEY_B64,
            "hl" => HL_VALUE_MAX,
            _ => 31, // seen/d/t: short numerics
        };
        let vlen = value.len();
        if vlen > cap {
            crate::hlog_warning!(
                "[STORAGE] REJECTED per-bot '{key}' for {uuid}: value too long ({vlen} > {cap})\n",
                uuid = state.who('b', uuid)
            );
            return false;
        }
        if key == "hl" && !hublist_valid(value) {
            crate::hlog_warning!(
                "[STORAGE] REJECTED per-bot 'hl' for {uuid}: not a hub list\n",
                uuid = state.who('b', uuid)
            );
            return false;
        }
    }

    // A reported hostmask is a literal nick!user@host, never a pattern: the ban
    // protection matches bans against it, so a '*' here would shield everyone.
    if key == "h" && !value.is_empty() && !hostmask_literal(value) {
        crate::hlog_warning!(
            "[STORAGE] REJECTED per-bot 'h' for {uuid}: not a literal nick!user@host\n",
            uuid = state.who('b', uuid)
        );
        return false;
    }

    // Only now, with the key and value known good, may the bot record exist:
    // creating it first let any unknown key (a newer hub's N|/S| sync line
    // read as "uuid|key|...") leave a phantom bot named after the tag.
    if key == "t" && ts <= 0 {
        return false;
    }
    let Some(bi) = get_or_create_bot(state, uuid) else {
        return false;
    };
    // Special metadata: the sync timestamp is not stored as an entry.
    if key == "t" {
        if ts > state.bots[bi].last_sync_time {
            state.bots[bi].last_sync_time = ts;
            return true;
        }
        return false;
    }

    // Every key that reaches here is a per-bot singleton (the whitelist above
    // is t, n, h, pub, seen, d, hl; t returned already): one entry per key,
    // the value stored as is (ST-3).
    //
    // is_active follows the 'd' entry alone.  An 'n' or 's' entry used to set
    // it back to true ("auto-undelete on check-in"): a peer still holding a
    // deleted bot's nick, or a config reload that read 'n' after 'd|1',
    // re-registered the bot.  A deleted bot cannot check in (auth needs
    // is_active), so nothing legitimate depended on it.
    let combined = trunc_string(value, 1024);
    let found = state.bots[bi].entries.iter().position(|e| e.key == key);

    if let Some(ei) = found {
        let stored_ts = state.bots[bi].entries[ei].timestamp;
        if ts < stored_ts {
            return false;
        }
        if ts > stored_ts {
            state.bots[bi].entries[ei].value = combined;
            state.bots[bi].entries[ei].timestamp = ts;
            if key == "d" {
                state.bots[bi].is_active = value != "1";
            }
            return true;
        }
        // Same stamp, different value: the byte-wise greater value wins on
        // every node.  "Last arrival wins" swapped two nodes' copies with
        // each other and kept them apart; for 'd' this makes "1" (deleted)
        // beat "0", the same delete-over-add rule as lww_accepts.
        if combined > state.bots[bi].entries[ei].value {
            state.bots[bi].entries[ei].value = combined;
            if key == "d" {
                state.bots[bi].is_active = value != "1";
            }
            return true;
        }
        return false;
    }

    if state.bots[bi].entries.len() < MAX_BOT_ENTRIES {
        state.bots[bi].entries.push(ConfigEntry {
            key: trunc_string(key, 32),
            value: combined,
            timestamp: ts,
            last_used: 0,
        });
        if key == "d" {
            state.bots[bi].is_active = value != "1";
        }
        return true;
    }

    crate::hlog_warning!(
        "[STORAGE] {uuid} has reached MAX_BOT_ENTRIES\n",
        uuid = state.who('b', uuid)
    );
    false
}

/// hub_storage_delete(): soft-delete a registered bot with a `d|1` tombstone
/// stamped past any earlier 'd'.
///
/// A delete is a tombstone — the same record every peer stores from the sync
/// line — and the purge removes it later.  It used to remove the bot
/// outright: this hub then held nothing that outranks a peer still carrying
/// the bot live (a peer that had not yet seen the delete), and that peer's
/// next full sync registered the bot again.
///
/// None when the uuid is unknown or already deleted; otherwise the stamp.
pub fn delete(state: &mut HubState, uuid: &str) -> Option<i64> {
    let bi = state.bots.iter().position(|b| b.uuid == uuid)?;
    if !state.bots[bi].is_active {
        return None;
    }
    let prev = state.bots[bi].entry("d").map_or(0, |e| e.timestamp);
    let ts = crate::state::lww_next_ts(prev);
    if !update_entry(state, uuid, "d", "1", "", "", ts) {
        return None;
    }
    let bi = state.bots.iter().position(|b| b.uuid == uuid)?;
    if state.bots[bi].is_active {
        return None;
    }
    state.config_dirty = true;
    config::write(state);
    Some(ts)
}

/// hub_generate_bot_payload(): global + bot-specific config for one bot.
/// Global items carry no "b|uuid|" prefix, preserving protocol
/// compatibility.
///
/// A bot's config always carries an N| line for POOL_DEFAULT_NET, the stored
/// one or the default, which is how the bot knows this hub keeps the pool
/// (every bot takes it: floor 2.5.4).
pub fn generate_bot_payload(state: &HubState, uuid: &str) -> String {
    let mut out = String::with_capacity(4096);

    // 1. Global entries (channels; skip h/n/a/m/o — now in typed arrays — and
    //    the retired bot password p).
    let mut have_default_net = false;
    for e in &state.global_entries {
        if matches!(e.key.as_str(), "h" | "n" | "a" | "m" | "o" | "p") {
            continue;
        }
        if key_is_pool(&e.key)
            && e.key == "N"
            && e.value.starts_with(crate::pool_rec::POOL_DEFAULT_NET)
            && e.value
                .as_bytes()
                .get(crate::pool_rec::POOL_DEFAULT_NET.len())
                == Some(&b'|')
        {
            have_default_net = true;
        }
        out.push_str(&format!("{}|{}|{}\n", e.key, e.value, e.timestamp));
    }
    // No N| stored yet: the default (name not learned, split_wait 0, the
    // default pace gap), stamp 0 so any real record beats it.
    if !have_default_net {
        let d = crate::pool_rec::POOL_DEFAULT_NET;
        let pace = crate::pool::default_pace();
        out.push_str(&format!("N|{d}|{d}|||0|{pace}|add|0\n"));
    }
    // R|: this bot's server order (pool.rs), stamp 0: computed, not stored.
    // the bot keeps to its order (an empty one = unplaced)
    if let Some(ord) = crate::pool::order_line(state, uuid) {
        out.push_str(&format!("R|{ord}|0\n"));
        // U| (2.5.7 HP-1): why an empty R| is empty -- 1 unplaced, 0 placed
        // and waiting for a seat.  2.5.6 bots skip the letter.
        if let Some(unplaced) = crate::pool::order_u(state, uuid) {
            out.push_str(&format!("U|{}|0\n", u8::from(unplaced)));
        }
    }
    // I| (2.5.7 PL-2): the addresses this hub knows for the bot outside IRC,
    // for its network proof; only while it is linked here, stamp 0.
    if let Some(iv) = crate::pool::addr_value(state, uuid) {
        out.push_str(&format!("I|{iv}|0\n"));
    }
    // K|: what the bots saw on IRC, after the c| lines it hangs off.
    learned_append(state, &mut out);

    // 1a. Named admin/oper records: uuid|name|pubkey|act|seen|ts|
    for u in &state.user_records {
        out.push_str(&config::format_user_record(u));
    }

    // 1b. Usermask records (m| lines).
    for m in &state.mask_records {
        out.push_str(&format!(
            "m|{}|{}|{}|{}|{}\n",
            m.uuid,
            m.mask,
            if m.is_active { "add" } else { "del" },
            m.last_used,
            m.timestamp
        ));
    }

    // 1b. Admin flags and oper channel bindings, after the users they name.
    crate::access::append(state, &mut out, None);

    // 1b. purge_days setting, so bots can validate purge policies.
    out.push_str(&format!(
        "pd|{}|{}\n",
        state.purge_days_setting,
        crate::cstr::now()
    ));

    // 1c. Push the network opt flag string, even when empty, so bots observe
    //     a clear.  Capital 'O' for the bot wire format.  Only with a real
    //     timestamp: a hub that has none (fresh, never synced) must not stamp
    //     "no flags" with `now` — bots would take that as newest, drop 'h'
    //     and then refuse the network's actual (older) value.
    if state.opt_flags_ts > 0 {
        out.push_str(&format!("O|{}|{}\n", state.opt_flags, state.opt_flags_ts));
    }

    // 2. This bot's own entries.  Skip h, n (hub-only metadata) and the
    //    global keys c, m, o, a, p.
    if let Some(b) = state.bots.iter().find(|b| b.uuid == uuid) {
        for e in &b.entries {
            if matches!(e.key.as_str(), "h" | "n" | "c" | "m" | "o" | "a" | "p") {
                continue;
            }
            out.push_str(&format!("{}|{}|{}\n", e.key, e.value, e.timestamp));
        }
    }

    // hm|<ts>|<mask>: the bot's own mask as this hub holds it ("-" = none).
    // Its join gate waits for this to carry the mask its 352 showed, so the
    // other bots know it before it joins.  ts first: a nick may hold '|'.
    let own = state
        .bots
        .iter()
        .find(|b| b.uuid == uuid)
        .and_then(|b| b.entry("h"));
    match own {
        Some(h) if !h.value.is_empty() => {
            out.push_str(&format!("hm|{}|{}\n", h.timestamp, h.value))
        }
        Some(h) => out.push_str(&format!("hm|{}|-\n", h.timestamp)),
        None => out.push_str("hm|0|-\n"),
    }

    // 3. Other bots as trusted-bot lines (for offline peer operation):
    //      b|<hostmask>|<uuid>|<pubkey>|<ts>   (pubkey seals ~B2)
    //    ts = max(hostmask ts, pubkey ts) so a rekey alone is seen as newer.
    //
    //    The list ends with T|<count>: the lines above are the whole trusted
    //    set, so the bot drops every trusted bot they do not name (a deleted
    //    or purged bot).  Without it a revoked bot kept ~B2 and op grants
    //    forever.
    let mut trusted_lines = 0;
    for b in &state.bots {
        if b.uuid == uuid || !b.is_active {
            continue;
        }
        let Some(h) = b.entry("h") else { continue };
        let pubk = b.entry("pub");
        let mut ts = h.timestamp;
        let key_ok = pubk.is_some_and(|p| crypto::pubkey_b64_decode(&p.value).is_some());
        if key_ok
            && let Some(p) = pubk
            && p.timestamp > ts
        {
            ts = p.timestamp;
        }
        let key = if key_ok {
            pubk.map_or("", |p| p.value.as_str())
        } else {
            ""
        };
        out.push_str(&format!("b|{}|{}|{}|{}\n", h.value, b.uuid, key, ts));
        trusted_lines += 1;
    }
    out.push_str(&format!("T|{trusted_lines}\n"));

    out
}

// ===========================================================================
// C| / D| / B| records (docs/modes.md §2) -- the single ingest point.
// Stored in `global_entries` as key + value + stamp; the value is the line
// between the tag and the stamp:
//   C   chan|modes|settings|op
//   D   modes|settings                      (no op, never deleted)
//   B   chan|mask|expires|flags|setter|reason|op
// Every writer -- console, bot push, peer sync, config load -- ends up in
// put_record, so the field caps and charsets are enforced once.
// ===========================================================================

const REC_MAX_FIELDS: usize = 8;

/// rec_split(): split `value` into exactly `want` '|' separated fields.
/// None when it is too long (>= cap) or has another field count.
fn rec_split(value: &str, want: usize, cap: usize) -> Option<Vec<&str>> {
    if value.len() >= cap || want > REC_MAX_FIELDS {
        return None;
    }
    let f: Vec<&str> = value.split('|').collect();
    (f.len() == want).then_some(f)
}

/// A channel name the bots can JOIN (# or &, no blank/comma/':'/control;
/// ':' since AC-4, RFC 2812), or "*".
fn rec_chan_ok(s: &str, star_ok: bool) -> bool {
    if star_ok && s == "*" {
        return true;
    }
    let b = s.as_bytes();
    if b.len() < 2 || b.len() >= MAX_CHAN || (b[0] != b'#' && b[0] != b'&') {
        return false;
    }
    b.iter()
        .all(|&c| c > 0x20 && c != b',' && c != 0x7f && c != b'|' && c != b':')
}

/// Free text: no control characters (UTF-8 bytes pass), <= max.  A ban
/// reason may hold '|': op and stamp are taken from the END of the line.
fn rec_text_ok(s: &str, max: usize) -> bool {
    s.len() <= max && s.bytes().all(|c| c >= 0x20 && c != 0x7f)
}

/// A hostmask pattern: printable ASCII, no blank, comma or '|'.
fn rec_mask_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= BAN_MASK_MAX
        && s.bytes()
            .all(|c| c > 0x20 && c < 0x7f && c != b',' && c != b'|')
}

fn rec_modes_ok(s: &str) -> bool {
    s.len() <= C_MODES_MAX
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b' ')
}

/// Split a settings string into its comma-separated tokens the way the C
/// walkers do: an empty token (leading or doubled comma) is yielded as "", a
/// single trailing comma yields nothing.
pub(crate) fn settings_tokens(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut p = s;
    while !p.is_empty() {
        let tl = p.find(',').unwrap_or(p.len());
        out.push(&p[..tl]);
        p = &p[tl..];
        if let Some(r) = p.strip_prefix(',') {
            p = r;
        }
    }
    out
}

/// "name=value,name=value": printable ASCII, no '|', every token has a name
/// and an '='.  Names and values themselves are checked by the console's
/// setting table; unknown ones are kept for forward compatibility.
fn rec_settings_ok(s: &str, max: usize) -> bool {
    if s.len() > max || !s.bytes().all(|c| (0x20..0x7f).contains(&c) && c != b'|') {
        return false;
    }
    settings_tokens(s)
        .iter()
        .all(|t| t.find('=').is_some_and(|eq| eq > 0))
}

fn rec_num_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 11 && s.bytes().all(|c| c.is_ascii_digit())
}

fn rec_op_ok(s: &str) -> bool {
    s == "add" || s == "del"
}

/// hub_record_valid(): syntax check of one stored C/D/B value (all fields,
/// caps, charsets, op).  The single validator behind every ingest path.
pub fn record_valid(key: &str, value: &str) -> bool {
    // Server pool records: shape, caps, charsets and (S|) the derived uuid
    // live in pool_rec, shared with the bot.
    if key == "N" {
        return crate::pool_rec::net_parse(value).is_some();
    }
    if key == "S" {
        return crate::pool_rec::srv_parse(value).is_some();
    }
    if key == "J" {
        return crate::pool_rec::tls_parse(value).is_some();
    }
    const BUF: usize = 1100;
    match key {
        "C" => rec_split(value, 4, BUF).is_some_and(|f| {
            rec_chan_ok(f[0], false)
                && rec_modes_ok(f[1])
                && rec_settings_ok(f[2], C_SETTINGS_MAX)
                && rec_op_ok(f[3])
        }),
        "D" => rec_split(value, 2, BUF)
            .is_some_and(|f| rec_modes_ok(f[0]) && rec_settings_ok(f[1], D_SETTINGS_MAX)),
        "B" => {
            // chan|mask|expires|flags|setter|reason|op: the reason is
            // everything between the 5th '|' and the LAST '|' and may contain
            // '|'.
            if value.len() >= BUF {
                return false;
            }
            let Some(last) = value.rfind('|') else {
                return false;
            };
            let mut bars = 0;
            let mut sixth = None;
            for (i, c) in value.bytes().enumerate() {
                if c == b'|' {
                    bars += 1;
                    if bars == 5 {
                        sixth = Some(i);
                        break;
                    }
                }
            }
            let Some(sixth) = sixth else { return false };
            if last <= sixth || !rec_op_ok(&value[last + 1..]) {
                return false;
            }
            let Some(f) = rec_split(&value[..sixth], 5, BUF) else {
                return false;
            };
            if !rec_chan_ok(f[0], true) || !rec_mask_ok(f[1]) || !rec_num_ok(f[2]) {
                return false;
            }
            // flags: "s" or nothing -- the only two forms modes.rs writes (ST-4)
            if !f[3].is_empty() && f[3] != "s" {
                return false;
            }
            if f[4].len() >= BAN_SETTER_MAX
                || !f[4]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b'-')
            {
                return false;
            }
            let reason = &value[sixth + 1..last];
            reason.len() <= BAN_REASON_MAX && rec_text_ok(reason, BAN_REASON_MAX)
        }
        _ => false,
    }
}

/// LWW for these records: newer stamp wins; on a tie a delete beats an add,
/// and between two of the same kind the byte-wise greater value wins, so
/// every hub picks the same side (docs/modes.md D2; same shape as the opt
/// rule).
fn rec_accepts(
    in_ts: i64,
    in_val: &str,
    in_active: bool,
    cur_ts: i64,
    cur_val: &str,
    cur_active: bool,
) -> bool {
    if crate::state::ts_ahead(in_ts) {
        return false;
    }
    if in_ts != cur_ts {
        return in_ts > cur_ts;
    }
    if cur_active != in_active {
        return cur_active && !in_active;
    }
    in_val > cur_val
}

/// First field of a stored value equals `chan`, ASCII case-insensitively.
fn entry_chan_eq(e: &ConfigEntry, chan: &str) -> bool {
    first_field(&e.value).eq_ignore_ascii_case(chan)
}

fn entry_active(e: &ConfigEntry) -> bool {
    e.key == "D" || global_value_active(&e.value)
}

/// Live (not deleted) bans stored for `chan` ("*" = the global ones).
fn bans_live_in(state: &HubState, chan: &str) -> usize {
    state
        .global_idx
        .ban_chan
        .get(&chan.to_ascii_lowercase())
        .copied()
        .unwrap_or(0)
}

/// Drop the oldest tombstone of class `key` to make room.  One younger than
/// the purge horizon (7 days when purge is off) is never dropped: it may still
/// be the only thing that stops an old add coming back.  False if none.
/// M-25: a full class keeps the newest tombstones in one total order (stamp,
/// then the value bytes), so every hub ends with the same set whatever the
/// arrival order.  An incoming tombstone (`incoming`: its stamp and value)
/// that is not newer than the one it would evict is refused: stored, it would
/// evict a tombstone another hub still holds, and the pair would pass between
/// hubs for ever.
fn evict_oldest_tombstone(state: &mut HubState, key: &str, incoming: Option<(i64, &str)>) -> bool {
    let keep = if state.purge_days_setting > 0 {
        i64::from(state.purge_days_setting) * 86400
    } else {
        TOMB_MIN_AGE_OFF
    };
    let mut newest_ok = crate::cstr::now() - keep;
    // S| tombstones have their own MAX_POOL_TOMBS share and are never purged
    // by age, so the oldest goes whatever its age.
    if key == "S" || key == "J" {
        newest_ok = i64::MAX;
    }
    let mut best: Option<usize> = None;
    for (i, e) in state.global_entries.iter().enumerate() {
        if e.key != key || entry_active(e) || e.timestamp > newest_ok {
            continue;
        }
        if best.is_none_or(|b| {
            let v = &state.global_entries[b];
            e.timestamp < v.timestamp
                || (e.timestamp == v.timestamp && e.value.as_bytes() < v.value.as_bytes())
        }) {
            best = Some(i);
        }
    }
    match best {
        Some(b) => {
            if let Some((in_ts, in_val)) = incoming {
                let v = &state.global_entries[b];
                if in_ts < v.timestamp
                    || (in_ts == v.timestamp && in_val.as_bytes() <= v.value.as_bytes())
                {
                    return false;
                }
            }
            state.global_entries.swap_remove(b);
            global_reindex(state);
            true
        }
        None => false,
    }
}

/// Live-ban ceiling of a channel ("*" = the global bans).
fn ban_ceiling(chan: &str) -> usize {
    if chan.starts_with('*') {
        MAX_GLOBAL_BANS
    } else {
        MAX_BANS_PER_CHAN
    }
}

/// hub_storage_put_record(): store one C|, D| or B| record (full stored value
/// incl. its op, no stamp) under LWW: newer stamp wins; on a tie a delete
/// beats an add, otherwise the byte-wise greater value wins.  Validates,
/// applies the per-class ceilings (MAX_CHANNELS, MAX_BANS_PER_CHAN,
/// MAX_GLOBAL_BANS, MAX_BANS_TOTAL), keeps the stored spelling of the
/// channel/mask.  False = rejected or not newer.
pub fn put_record(state: &mut HubState, key: &str, value: &str, ts: i64) -> bool {
    if !key_is_record(key) || ts <= 0 || crate::state::ts_ahead(ts) {
        return false;
    }
    if !record_valid(key, value) {
        crate::hlog_warning!("[STORAGE] REJECTED malformed {key}| record\n");
        return false;
    }
    let in_active = key == "D" || global_value_active(value);
    let found = global_find(state, key, value);

    if let Some(i) = found {
        let e = &state.global_entries[i];
        let mut norm = if key == "D" {
            value.to_string()
        } else {
            // The stored channel / mask spelling stays: the first writer's.
            let (il, vl) = (ident_len(key, &e.value), ident_len(key, value));
            if il + value[vl..].len() >= 1024 {
                return false;
            }
            format!("{}{}", &e.value[..il], &value[vl..])
        };
        if !rec_accepts(ts, &norm, in_active, e.timestamp, &e.value, entry_active(e)) {
            // The same record under another spelling of its channel / mask (made on
            // two hubs before they met): the greater spelling wins, so every hub
            // keeps the same text whatever came first (CL-14).
            if key == "D"
                || ts != e.timestamp
                || in_active != entry_active(e)
                || norm != e.value
                || value.as_bytes() <= e.value.as_bytes()
                || value.len() >= 1024
            {
                return false;
            }
            norm = value.to_string();
        }
        if key == "B" && in_active && !entry_active(e) {
            // A deleted ban coming back counts against the ceilings again.
            let chan = first_field(&norm);
            if chan.len() >= MAX_CHAN || bans_live_in(state, chan) >= ban_ceiling(chan) {
                return false;
            }
        }
        let is_s = key == "S";
        if is_s
            && in_active
            && !entry_active(&state.global_entries[i])
            && state.global_idx.n_s_live >= MAX_POOL_SERVERS
        {
            crate::hlog_warning!(
                "[STORAGE] S| {} REJECTED (pool full: {MAX_POOL_SERVERS} live servers)\n",
                state.global_entries[i].value
            );
            return false;
        }
        let was_active = entry_active(&state.global_entries[i]);
        let e = &mut state.global_entries[i];
        e.value = norm;
        e.timestamp = ts;
        if key == "B" && was_active != in_active {
            gban_adjust(state, i, in_active);
        }
        if is_s && was_active != in_active {
            let n = &mut state.global_idx.n_s_live;
            *n = if in_active {
                *n + 1
            } else {
                n.saturating_sub(1)
            };
        }
        return true;
    }

    if !in_active && purge_floor_blocks(state, ts) {
        crate::hlog_debug!(
            "[STORAGE] {key}| tombstone ts={ts} older than the last purge: not re-created\n"
        );
        return false;
    }
    if key == "B" && in_active {
        let chan = first_field(value);
        if chan.len() >= MAX_CHAN {
            return false;
        }
        if bans_live_in(state, chan) >= ban_ceiling(chan) {
            crate::hlog_warning!("[STORAGE] B| for {chan} REJECTED (ban ceiling)\n");
            return false;
        }
    }
    if key == "S" && in_active && state.global_idx.n_s_live >= MAX_POOL_SERVERS {
        crate::hlog_warning!(
            "[STORAGE] S| record REJECTED (pool full: {MAX_POOL_SERVERS} live servers)\n"
        );
        return false;
    }
    let incoming = (!in_active).then_some((ts, value));
    if !global_room(state, key)
        && !(evict_oldest_tombstone(state, key, incoming) && global_room(state, key))
    {
        if in_active {
            crate::hlog_warning!("[STORAGE] {key}| record REJECTED (max entries reached)\n");
        } else {
            // an old deletion mark a 2.5.6 hub may offer at every sync: no warning each time
            crate::hlog_debug!("[STORAGE] {key}| tombstone older than all kept: not stored\n");
        }
        return false;
    }
    state.global_entries.push(ConfigEntry {
        key: key.to_string(),
        value: value.to_string(),
        timestamp: ts,
        last_used: 0,
    });
    global_note_new(state, state.global_entries.len() - 1);
    true
}

/// hub_pool_eligible_count(): usable S| entries of network `net_id`: live,
/// state ok.
pub fn pool_eligible_count(state: &HubState, net_id: &str) -> usize {
    state
        .global_entries
        .iter()
        .filter(|e| e.key == "S")
        .filter_map(|e| crate::pool_rec::srv_parse(&e.value))
        .filter(|s| !s.deleted && s.state == crate::pool_rec::PoolState::Ok && s.net_id == net_id)
        .count()
}

/// hub_pool_bot_write(): a bot-pushed `S|<value>|<ts>` line's data (plan §4,
/// §5.2, §5.6): opt h refused; ts 0 (migration) only when no record exists,
/// stamped now; an existing entry keeps its admin fields (a bot sets add/del
/// only); the last usable entry is never deleted by a bot.  On success the
/// stored value and its stamp.
pub fn pool_bot_write(
    state: &mut HubState,
    who: &str,
    data: &str,
    hub_only: bool,
) -> Option<(String, i64)> {
    use crate::pool_rec::{PoolState, srv_format, srv_parse};
    let bar = data.rfind('|')?;
    if bar >= crate::pool_rec::POOL_S_LINE_MAX {
        return None;
    }
    let value = &data[..bar];
    let ts_text = &data[bar + 1..];
    // strtoll(..., &end, 10) with *end == '\0': the digits must be all of it
    // ("" reads as 0, as in C).
    let (ts0, used) = crate::cstr::strtoll(ts_text);
    let parsed = srv_parse(value);
    let (mut ts, inp) = match parsed {
        Some(p) if used == ts_text.len() && ts0 >= 0 => (ts0, p),
        _ => {
            crate::hlog_warning!("[POOL] Ignored malformed S| record from {who}\n");
            return None;
        }
    };
    // Opt 'h': the pool is the console's (plan 2.5.5 A1, D6).  A stamp-0 line
    // is a bot's offer of its own s| list (a standalone bot that joined a
    // hub); it adds nothing here: the hosts are logged with the command an
    // admin holding 's' runs to take them.
    if hub_only {
        if ts == 0 && !inp.deleted {
            crate::hlog_warning!(
                "[POOL] opt 'h' active: dropped server offer {host}:{port} from {who}; to take it: server add {host}:{port}\n",
                host = inp.host,
                port = inp.port
            );
        } else {
            crate::hlog_warning!(
                "[POOL] opt 'h' active: REJECTED bot-pushed S| record from {who} (the pool is managed on the hub console)\n"
            );
        }
        return None;
    }
    let i = global_find(state, "S", value);
    let cur = i.and_then(|i| srv_parse(&state.global_entries[i].value));
    let migrated = ts == 0;
    if ts == 0 {
        // A migrated local server: never over anything held, a tombstone
        // above all (plan D15).
        if i.is_some() || inp.deleted {
            return None;
        }
        ts = crate::cstr::now();
    }
    let next = match &cur {
        Some(c) => {
            // weight, max, state, seen stay the admin's
            let mut n = c.clone();
            n.deleted = inp.deleted;
            n
        }
        None => {
            if inp.deleted {
                return None;
            }
            let mut n = inp;
            n.state = PoolState::Ok; // a bot cannot flag or disable an entry
            n.seen.clear();
            n
        }
    };
    if let Some(c) = &cur
        && next.deleted
        && !c.deleted
        && c.state == PoolState::Ok
        && pool_eligible_count(state, &c.net_id) <= 1
    {
        crate::hlog_warning!(
            "[POOL] REJECTED {who} deleting {}: the last usable server of network {}\n",
            c.host,
            c.net_id
        );
        return None;
    }
    let out = srv_format(&next)?;
    if !put_record(state, "S", &out, ts) {
        return None;
    }
    if next.deleted {
        crate::pool::tls_forget(state, &next.uuid); // its TLS setting goes with it
    }
    crate::hlog_info!(
        "[POOL] {who} {} server {} ({}){}\n",
        if next.deleted { "removed" } else { "added" },
        next.host,
        next.uuid,
        if migrated {
            ", migrated from its s| list"
        } else {
            ""
        }
    );
    Some((out, ts))
}

/// hub_chan_live(): the stored spelling of `chan` when it has a live c|
/// record (ASCII case-insensitive), else None.
pub fn chan_live(state: &HubState, chan: &str) -> Option<String> {
    let i = global_find(state, "c", chan)?;
    let v = &state.global_entries[i].value;
    global_value_active(v).then(|| trunc_string(first_field(v), MAX_CHAN))
}

/// hub_chan_del_stamp(): channel stamp for a delete that must beat the
/// channel's c|, C| and every B| line: past the newest stored stamp of any of
/// them.
pub fn chan_del_stamp(state: &HubState, chan: &str) -> i64 {
    let newest = state
        .global_entries
        .iter()
        .filter(|e| matches!(e.key.as_str(), "c" | "C" | "B") && entry_chan_eq(e, chan))
        .map(|e| e.timestamp)
        .max()
        .unwrap_or(0);
    crate::state::lww_next_ts(newest)
}

/// hub_chan_cascade_del(): write `del` on the channel's C| and B| lines with
/// stamp `ts` (LWW decides each); `announce`: also send them to the peers and
/// owe the bots a push.  The c| line itself is the caller's.  Returns how
/// many records changed.
pub fn chan_cascade_del(state: &mut HubState, chan: &str, ts: i64, announce: bool) -> usize {
    // What the bots saw goes with the channel: K| has no tombstone, and every
    // hub drops it on the same c| del.
    learned_drop(state, chan);
    let mut changed = 0;
    let mut out = String::new();
    let mut i = 0;
    while i < state.global_entries.len() {
        let e = &state.global_entries[i];
        i += 1;
        let is_c = e.key == "C";
        if !(is_c || e.key == "B") || !entry_active(e) || !entry_chan_eq(e, chan) {
            continue;
        }
        // Canonical tombstones: every hub writes the same text for the same
        // stamp.
        let tag = e.key.clone();
        let ident = &e.value[..ident_len(&tag, &e.value)];
        let nv = if is_c {
            format!("{ident}|||del")
        } else {
            format!("{ident}|0||||del")
        };
        if nv.len() >= 1024 || !put_record(state, &tag, &nv, ts) {
            continue;
        }
        changed += 1;
        if !announce {
            continue;
        }
        let line = format!("{tag}|{nv}|{ts}\n");
        if out.len() + line.len() >= 8192 {
            // C sends the full buffer here, a truncated last line included;
            // only complete lines are sent (docs/ARCHITECTURE_RUST.md §7).
            mesh::broadcast_sync_to_peers(state, &out, -1);
            out.clear();
        }
        out.push_str(&line);
    }
    // Oper bindings to the channel go too (user_flags plan U6), same stamp:
    // every hub and bot applies the same cascade to the same c| del.  "*" is
    // not a channel and stays.
    let hits: Vec<(String, String)> = state
        .uchan_records
        .iter()
        .filter(|r| r.is_active && r.chan != "*" && r.chan.eq_ignore_ascii_case(chan))
        .map(|r| (r.uuid.clone(), r.chan.clone()))
        .collect();
    for (uuid, c) in hits {
        if !crate::access::uchan_put(state, &uuid, &c, false, ts) {
            continue;
        }
        changed += 1;
        if !announce {
            continue;
        }
        let Some(ri) = crate::access::uchan_find(state, &uuid, &c) else {
            continue;
        };
        let line = crate::access::format_uchan(&state.uchan_records[ri]);
        if out.len() + line.len() >= 8192 {
            mesh::broadcast_sync_to_peers(state, &out, -1);
            out.clear();
        }
        out.push_str(&line);
    }
    if !out.is_empty() {
        mesh::broadcast_sync_to_peers(state, &out, -1);
    }
    if changed > 0 {
        state.config_dirty = true;
        if announce {
            state.bot_config_pending = true;
        }
    }
    changed
}

// ---- K|: learned channel state (docs/plans/2026-10-20_learned_state_purge_plan.md)
// One slot per live channel.  Existence is c|'s alone: a slot is written only
// while the channel is live and dropped with it, so a bot report that lands
// after a delete cannot bring the channel back.

fn learned_index(state: &HubState, chan: &str) -> Option<usize> {
    state
        .chan_learned
        .iter()
        .position(|l| l.chan.eq_ignore_ascii_case(chan))
}

pub fn learned_find<'a>(state: &'a HubState, chan: &str) -> Option<&'a ChanLearned> {
    learned_index(state, chan).map(|i| &state.chan_learned[i])
}

fn learned_key_ok(k: &str) -> bool {
    k.len() < MAX_KEY
        && k.bytes()
            .all(|c| c > 0x20 && c != b',' && c != b'|' && c < 0x7f)
}

/// hub_learned_put(): only while `chan` is live; LWW on ts, a tie to the
/// byte-wise greater "key|modes".
pub fn learned_put(state: &mut HubState, chan: &str, key: &str, modes: i32, ts: i64) -> bool {
    if ts <= 0
        || crate::state::ts_ahead(ts)
        || !rec_chan_ok(chan, false)
        || !learned_key_ok(key)
        || modes < 0
        || modes & !K_MODES_MASK != 0
    {
        return false;
    }
    let Some(name) = chan_live(state, chan) else {
        return false;
    };
    if let Some(i) = learned_index(state, &name) {
        let l = &mut state.chan_learned[i];
        if ts < l.ts {
            return false;
        }
        if ts == l.ts {
            let incoming_modes = modes.to_string();
            let current_modes = l.modes.to_string();
            let incoming = key.bytes().chain(*b"|").chain(incoming_modes.bytes());
            let current = l.key.bytes().chain(*b"|").chain(current_modes.bytes());
            if !incoming.cmp(current).is_gt() {
                return false;
            }
        }
        l.key = zeroize::Zeroizing::new(key.to_string());
        l.modes = modes;
        l.ts = ts;
        return true;
    }
    if state.chan_learned.len() >= MAX_CHANNELS {
        return false;
    }
    state.chan_learned.push(ChanLearned {
        chan: name,
        key: zeroize::Zeroizing::new(key.to_string()),
        modes,
        ts,
    });
    true
}

/// hub_learned_ingest(): one "chan|key|modes|ts" body (after "K|"),
/// validated; true when stored.
pub fn learned_ingest(state: &mut HubState, body: &str) -> bool {
    if body.len() >= K_LINE_MAX {
        return false;
    }
    let f: Vec<&str> = body.split('|').collect();
    if f.len() != 4 || !rec_num_ok(f[2]) || f[2].len() > 3 || !rec_num_ok(f[3]) {
        return false;
    }
    let (Ok(modes), Ok(ts)) = (f[2].parse::<i32>(), f[3].parse::<i64>()) else {
        return false;
    };
    learned_put(state, f[0], f[1], modes, ts)
}

/// hub_learned_drop(): forget it (the channel went).
pub fn learned_drop(state: &mut HubState, chan: &str) {
    if let Some(i) = learned_index(state, chan) {
        state.chan_learned.swap_remove(i);
    }
}

pub fn learned_format(l: &ChanLearned) -> String {
    format!("K|{}|{}|{}|{}\n", l.chan, l.key.as_str(), l.modes, l.ts)
}

/// hub_learned_append(): every K| line.
pub fn learned_append(state: &HubState, out: &mut String) {
    for l in &state.chan_learned {
        out.push_str(&learned_format(l));
    }
}

// ---- Orphans and the purge floor --------------------------------------------

/// hub_purge_chan_orphans(): the purge's orphan sweep over global records:
/// live C|, B| (not "*") and K| of a channel with no live c|.  `note` gets
/// (kind, channel, ts) of each one removed.
pub fn purge_chan_orphans(state: &mut HubState, note: &mut dyn FnMut(&str, &str, i64)) -> usize {
    // Decide first (the index still matches the vector), then compact.
    let mut drop = vec![false; state.global_entries.len()];
    let mut gone = 0;
    for (i, e) in state.global_entries.iter().enumerate() {
        let is_c = e.key == "C";
        // Live ones only: a tombstone is the purge's own business (its
        // cutoff), and while it is young it is what stops an old add coming
        // back.
        if !(is_c || e.key == "B") || !entry_active(e) {
            continue;
        }
        let chan = first_field(&e.value);
        if chan.len() >= MAX_CHAN
            || (e.key == "B" && chan == "*")
            || chan_live(state, chan).is_some()
        {
            continue;
        }
        note(if is_c { "chanset" } else { "ban" }, chan, e.timestamp);
        drop[i] = true;
        gone += 1;
    }
    if gone > 0 {
        let mut i = 0;
        state.global_entries.retain(|_| {
            i += 1;
            !drop[i - 1]
        });
        global_reindex(state);
    }
    let mut i = 0;
    while i < state.chan_learned.len() {
        if chan_live(state, &state.chan_learned[i].chan).is_some() {
            i += 1;
            continue;
        }
        let (chan, ts) = (state.chan_learned[i].chan.clone(), state.chan_learned[i].ts);
        note("learned", &chan, ts);
        learned_drop(state, &chan);
        gone += 1;
    }
    if gone > 0 {
        state.config_dirty = true;
    }
    gone
}

/// hub_purge_floor_blocks(): a tombstone stamped `ts` that this hub does not
/// hold may not be created while a purge's floor holds (PURGE_FLOOR_HOLD).
pub fn purge_floor_blocks(state: &HubState, ts: i64) -> bool {
    state.purge_floor_until > crate::cstr::now() && ts < state.purge_floor
}

pub fn purge_floor_set(state: &mut HubState, cutoff: i64) {
    let now = crate::cstr::now();
    let floor = if cutoff > 0 { cutoff } else { now };
    if state.purge_floor_until <= now || floor > state.purge_floor {
        state.purge_floor = floor;
    }
    state.purge_floor_until = now + PURGE_FLOOR_HOLD;
}

#[cfg(test)]
mod tests {
    /// tls1222_hub_probe bot_payload(): J| next to S| in a bot's config, counted and capped
    #[test]
    fn tls_records_in_bot_payload_counted_and_capped() {
        let mut s = HubState::new();
        crate::pool::tls_reset(&mut s);
        let srv = crate::pool_rec::PoolSrv {
            net_id: crate::pool_rec::POOL_DEFAULT_NET.into(),
            host: "irc1.example.net".into(),
            port: 6697,
            weight: 1,
            uuid: crate::pool_rec::srv_uuid(
                crate::pool_rec::POOL_DEFAULT_NET,
                "irc1.example.net",
                6697,
            )
            .unwrap(),
            ..Default::default()
        };
        assert!(crate::pool::srv_put(&mut s, &srv));
        assert!(crate::pool::tls_admin(
            &mut s,
            &srv.uuid,
            crate::pool_rec::PoolTlsMode::Verify
        ));
        let pl = generate_bot_payload(&s, "a0000000-0000-4000-8000-000000000009");
        assert!(pl.contains(&format!("J|{}|verify|admin|add|", srv.uuid)));
        assert!(pl.contains(&format!("S|{}|", srv.uuid)));
        assert_eq!(s.global_idx.n_j, 1);
        s.global_entries.clear();
        global_reindex(&mut s);
        assert_eq!(s.global_idx.n_j, 0);
        let mut s2 = HubState::new();
        let cap = MAX_POOL_SERVERS + MAX_POOL_TOMBS;
        let mut took = 0;
        for i in 0..cap + 5 {
            let line = format!("{i:08x}-2222-4333-8444-555555555555|off|admin|add");
            took += usize::from(put_record(&mut s2, "J", &line, 100 + i as i64));
        }
        assert_eq!((took, s2.global_idx.n_j), (cap, cap));
        assert!(MAX_GLOBAL_ENTRIES >= cap);
        assert!(
            crate::consts::POOL_RECORDS_MAX
                >= cap * (crate::consts::POOL_S_LINE_MAX_CFG + crate::consts::POOL_J_LINE_MAX_CFG)
        );
    }

    #[test]
    fn rejected_initial_sync_does_not_create_bot() {
        let mut s = st();
        for ts in [0, -1] {
            assert!(!update_entry(&mut s, "new", "t", "", "", "", ts));
            assert!(s.bots.is_empty());
        }
        assert!(update_entry(&mut s, "new", "t", "", "", "", 1));
        assert!(!update_entry(&mut s, "new", "t", "", "", "", 0));
        assert_eq!(s.bots.len(), 1);
        assert_eq!(s.bots[0].last_sync_time, 1);
    }

    #[test]
    fn hublist_valid_bounds() {
        let fp = "0123456789abcdef";
        assert!(hublist_valid(""));
        assert!(hublist_valid(&format!("127.0.0.1:7000/{fp}")));
        assert!(hublist_valid(&format!("/{fp},[::1]:7000/{fp}")));
        assert!(!hublist_valid(&format!("a b:1/{fp}")));
        assert!(!hublist_valid(&format!("h:1/{}", &fp[..15])));
        assert!(!hublist_valid(&format!("h:1/{}", fp.to_uppercase())));
        assert!(!hublist_valid(&format!("h|x:1/{fp}")));
        assert!(!hublist_valid(&format!(
            "{}/{fp}",
            "a".repeat(HL_ADDR_MAX + 1)
        )));
        assert!(!hublist_valid(
            &vec![format!("h:1/{fp}"); HL_ENTRIES_MAX + 1].join(",")
        ));
        assert!(hublist_valid(
            &vec![format!("h:1/{fp}"); HL_ENTRIES_MAX].join(",")
        ));
        assert!(!hublist_valid(&format!("h:1/{fp},")));
    }

    use super::*;

    fn st() -> HubState {
        HubState::new()
    }

    #[test]
    fn per_bot_whitelist_and_caps() {
        let mut s = st();
        assert!(update_entry(&mut s, "bot-1", "n", "nick", "", "", 100));
        // Not in {t,n,h,pub,seen,d,hl}: the entry is refused, and (2.5.4,
        // as in the C hub) no bot record is created for it either.
        assert!(!update_entry(&mut s, "bot-2", "zz", "x", "", "", 100));
        assert!(!s.bots.iter().any(|b| b.uuid == "bot-2"));
        // Over the per-key value cap.
        assert!(!update_entry(
            &mut s,
            "bot-1",
            "n",
            &"x".repeat(32),
            "",
            "",
            200
        ));
        assert!(update_entry(
            &mut s,
            "bot-1",
            "h",
            &format!("n!u@{}", "x".repeat(251)),
            "",
            "",
            200
        ));
        assert!(!update_entry(
            &mut s,
            "bot-1",
            "h",
            &format!("n!u@{}", "x".repeat(252)),
            "",
            "",
            300
        ));
        // Retired keys never land anywhere.
        assert!(!update_entry(&mut s, "bot-1", "p", "secret", "", "", 400));
        // A bot-specific key name is not a UUID.
        assert!(!update_entry(&mut s, "seen", "n", "x", "", "", 400));
    }

    #[test]
    fn hublist_is_one_entry_per_bot() {
        // A 10-hub list runs past the 256-byte list-key match; as a list key
        // every push added an entry until the bot hit MAX_BOT_ENTRIES.
        let mut s = st();
        let hl = |n: usize| {
            (0..n)
                .map(|i| format!("127.0.0.1:{}/0123456789abcdef", 17100 + i))
                .collect::<Vec<_>>()
                .join(",")
        };
        for ts in 100..110 {
            assert!(update_entry(&mut s, "bot-1", "hl", &hl(10), "", "", ts));
        }
        assert!(update_entry(&mut s, "bot-1", "hl", &hl(3), "", "", 200));
        assert!(!update_entry(&mut s, "bot-1", "hl", &hl(10), "", "", 150));
        let b = s.bots.iter().find(|b| b.uuid == "bot-1").unwrap();
        let hls: Vec<_> = b.entries.iter().filter(|e| e.key == "hl").collect();
        assert_eq!(hls.len(), 1);
        assert_eq!(hls[0].value, hl(3));
    }

    #[test]
    fn tombstone_beats_add_on_a_tie() {
        let mut s = st();
        assert!(update_entry(&mut s, "bot-1", "n", "nick", "", "", 100));
        assert!(update_entry(&mut s, "bot-1", "d", "0", "", "", 500));
        assert!(s.bots[0].is_active);
        // Same stamp, greater value: "1" beats "0".
        assert!(update_entry(&mut s, "bot-1", "d", "1", "", "", 500));
        assert!(!s.bots[0].is_active);
        // And the reverse is refused.
        assert!(!update_entry(&mut s, "bot-1", "d", "0", "", "", 500));
        assert!(!s.bots[0].is_active);
    }

    #[test]
    fn global_channel_list_matches_on_first_field() {
        let mut s = st();
        assert!(update_global_entry(&mut s, "c", "#a", "key|0", "add", 100));
        assert!(update_global_entry(&mut s, "c", "#b", "|0", "add", 100));
        assert_eq!(s.global_entries.len(), 2);
        // Same channel, newer stamp: updates in place.
        assert!(update_global_entry(&mut s, "c", "#a", "new|0", "add", 200));
        assert_eq!(s.global_entries.len(), 2);
        assert_eq!(s.global_entries[0].value, "#a|new|0|add");
        assert_eq!(global_ts(&s, "c", "#a"), 200);
        // Older stamp: refused.
        assert!(!update_global_entry(&mut s, "c", "#a", "old|0", "add", 150));
        // A delete on an exact tie wins.
        assert!(update_global_entry(&mut s, "c", "#a", "", "del", 200));
        assert!(!global_value_active(&s.global_entries[0].value));
    }

    #[test]
    fn op_is_sanitized() {
        assert_eq!(safe_op("|add|"), "add");
        assert_eq!(safe_op(""), "add");
        assert_eq!(safe_op("||"), "add");
        assert_eq!(safe_op("del"), "del");
    }

    /// The current passwordless payload shape with the T| trusted-set marker.
    #[test]
    fn bot_payload_passwordless_shape() {
        let mut s = st();
        let (_, pubk) = crypto::generate_combined_keypair().unwrap();
        let k = crypto::b64_encode(&pubk);

        update_global_entry(&mut s, "c", "#chan", "key|0", "add", 100);
        s.user_records.push(crate::state::UserRecord {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            name: "rob".into(),
            pubkey_b64: k.clone(),
            has_pubkey: true,
            typ: 'a',
            is_active: true,
            last_seen: 10,
            timestamp: 20,
        });
        s.mask_records.push(crate::state::MaskRecord {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            mask: "rob!*@*".into(),
            is_active: true,
            last_used: 0,
            timestamp: 20,
        });
        s.opt_flags = "h".into();
        s.opt_flags_ts = 500;
        // The bot being served, plus one other bot it should learn to trust.
        update_entry(&mut s, "me", "n", "mybot", "", "", 100);
        update_entry(&mut s, "me", "h", "mybot!u@h", "", "", 100);
        update_entry(&mut s, "other", "h", "otherbot!u@h", "", "", 100);
        update_entry(&mut s, "other", "pub", &k, "", "", 300);

        // Before flags: the admin is a full admin (access::migrate).
        crate::access::migrate(&mut s);
        let v2 = generate_bot_payload(&s, "me");
        assert!(v2.contains("c|#chan|key|0|add|100\n"));
        assert!(v2.contains(&format!(
            "a|11111111-2222-3333-4444-555555555555|rob|{k}|add|10|20|\n"
        )));
        assert!(v2.contains("m|11111111-2222-3333-4444-555555555555|rob!*@*|add|0|20\n"));
        assert!(v2.contains("O|h|500\n"));
        // The trusted-bot line carries the key, stamped with the later of the
        // hostmask and pubkey timestamps so a rekey alone reads as newer.
        assert!(v2.contains(&format!("b|otherbot!u@h|other|{k}|300\n")));
        assert!(v2.ends_with("T|1\n"));
        // Hub-only metadata never reaches a bot.
        assert!(!v2.contains("\nh|"));
        assert!(!v2.contains("\nn|"));
    }

    /// A bot that is not registered gets the globals but no b| line for
    /// itself, and is never listed as its own trusted peer.
    #[test]
    fn bot_payload_never_trusts_the_bot_itself() {
        let mut s = st();
        update_entry(&mut s, "me", "h", "mybot!u@h", "", "", 100);
        let p = generate_bot_payload(&s, "me");
        assert!(!p.contains("b|mybot!u@h|me"));
        assert!(p.ends_with("T|0\n"));
    }

    /// Server pool (2.5.4): N|/S| for every bot, with the default N|
    /// when none is stored; pm| never; an unknown per-bot key makes no bot.
    #[test]
    fn pool_payload_and_per_bot_whitelist() {
        let mut s = st();
        let uuid = "11111111-2222-3333-4444-555555555555";
        // An unknown key (a newer hub's sync line read per bot) creates nothing.
        assert!(!update_entry(&mut s, "S", "zz", "1", "", "", 100));
        assert!(!update_entry(&mut s, uuid, "zz", "1", "", "", 100));
        assert!(s.bots.is_empty());
        // pm (2.5.4's migration mark) is retired: dropped, never stored.
        assert!(!update_entry(&mut s, uuid, "pm", "1000", "", "", 100));
        assert!(s.bots.is_empty());
        let p = generate_bot_payload(&s, uuid);
        assert!(
            p.starts_with("N|main|main|||0|15|add|0\n")
                || p.contains("\nN|main|main|||0|15|add|0\n")
        );
        assert!(!p.contains("pm|"));
        let su = crate::pool_rec::srv_uuid("main", "irc.x.net", 6667).unwrap();
        let v = format!("{su}|main|irc.x.net|6667|1|0|ok||add");
        assert!(put_record(&mut s, "S", &v, 200));
        assert!(generate_bot_payload(&s, uuid).contains(&format!("S|{v}|200\n")));
    }

    /// hub_pool_bot_write: stamp 0 never over a held record, opt h refuses
    /// every bot write, a bot keeps the admin fields, and the last
    /// usable server is never deleted by a bot.
    #[test]
    fn pool_bot_write_rules() {
        let mut s = st();
        let su = crate::pool_rec::srv_uuid("main", "irc.x.net", 6667).unwrap();
        let add = format!("{su}|main|irc.x.net|6667|5|3|ok||add");
        let del = format!("{su}|main|irc.x.net|6667|5|3|ok||del");
        // opt h: refused, an offer (stamp 0) included
        assert!(pool_bot_write(&mut s, "b", &format!("{add}|5"), true).is_none());
        assert!(pool_bot_write(&mut s, "b", &format!("{add}|0"), true).is_none());
        // without opt h a stamp-0 offer adds the server
        let (v, ts) = pool_bot_write(&mut s, "b", &format!("{add}|0"), false).unwrap();
        assert!(ts > 0 && v == add);
        // a second stamp-0 add loses to what is held
        assert!(pool_bot_write(&mut s, "b", &format!("{add}|0"), false).is_none());
        // the last usable entry: a bot cannot delete it
        assert!(pool_bot_write(&mut s, "b", &format!("{del}|{}", ts + 1), false).is_none());
        // with a second one it can, and the admin's weight/max stay
        let su2 = crate::pool_rec::srv_uuid("main", "irc.y.net", 6667).unwrap();
        let add2 = format!("{su2}|main|irc.y.net|6667|1|0|ok||add");
        assert!(pool_bot_write(&mut s, "b", &format!("{add2}|{}", ts), false).is_some());
        let mine = format!("{su}|main|irc.x.net|6667|1|0|ok||del");
        let (v, _) = pool_bot_write(&mut s, "b", &format!("{mine}|{}", ts + 1), false).unwrap();
        assert_eq!(v, del);
        // a bot cannot flag an entry it adds
        let su3 = crate::pool_rec::srv_uuid("main", "irc.z.net", 6667).unwrap();
        let flag = format!("{su3}|main|irc.z.net|6667|1|0|wrongnet|X|add");
        let (v, _) = pool_bot_write(&mut s, "b", &format!("{flag}|{}", ts), false).unwrap();
        assert!(v.contains("|ok||add"));
        assert_eq!(pool_eligible_count(&s, "main"), 2);
    }

    #[test]
    fn oper_password_slot_is_dropped_globally() {
        let mut s = st();
        assert!(update_global_entry(
            &mut s, "o", "n!*@*", "hunter2", "add", 100
        ));
        assert_eq!(s.global_entries[0].value, "n!*@*||add");
    }

    #[test]
    fn modes_records_lww_and_spelling() {
        let mut s = st();
        assert!(update_global_entry(&mut s, "c", "#Chan", "k|0", "add", 100));
        // A case variant addresses the same record and keeps the first spelling.
        assert!(update_global_entry(
            &mut s, "c", "#CHAN", "k2|0", "add", 200
        ));
        assert_eq!(s.global_entries.len(), 1);
        assert_eq!(s.global_entries[0].value, "#Chan|k2|0|add");

        assert!(put_record(&mut s, "C", "#Chan|+nt|bitch=1|add", 300));
        assert!(put_record(&mut s, "C", "#CHAN|+nt|bitch=0|add", 400));
        let c: Vec<_> = s.global_entries.iter().filter(|e| e.key == "C").collect();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].value, "#Chan|+nt|bitch=0|add");
        // Same stamp: a delete beats an add, then the greater value wins.
        assert!(put_record(&mut s, "C", "#chan|||del", 400));
        assert!(!put_record(&mut s, "C", "#chan|+nt|bitch=9|add", 400));
        // Malformed records never land.
        assert!(!put_record(&mut s, "C", "#chan|+nt|nonsense|add", 500));
        assert!(!put_record(&mut s, "B", "*|m!*@*|0|x|me|why|add", 500));
        assert!(!put_record(&mut s, "C", "#chan|+nt||add", 0));
    }

    #[test]
    fn revoked_hublist_does_not_create_a_bot() {
        let mut s = st();
        s.revoked.push(crate::state::Revoked {
            uuid: "gone".into(),
            ..Default::default()
        });
        assert!(!update_entry(&mut s, "gone", "hl", "", "", "", 101));
        assert!(s.bots.is_empty());
    }
    #[test]
    fn bot_uuid_limit_is_checked_before_creation() {
        let mut s = st();
        assert!(!update_entry(&mut s, &"a".repeat(64), "t", "", "", "", 100));
        assert!(s.bots.is_empty());
        assert!(update_entry(&mut s, &"a".repeat(63), "t", "", "", "", 100));
        assert_eq!(s.bots.len(), 1);
    }
    #[test]
    fn tombstone_before_channel_cascades() {
        let mut s = st();
        assert!(put_record(&mut s, "C", "#a|+i||add", 150));
        assert!(put_record(&mut s, "B", "#a|*!*@bad|0||adm|why|so|add", 250));
        assert!(update_global_entry(&mut s, "c", "#a", "|0", "del", 200));
        assert!(s.global_entries.iter().any(|e| e.value == "#a|||del"));
        assert!(
            s.global_entries
                .iter()
                .any(|e| e.value == "#a|*!*@bad|0||adm|why|so|add")
        );
    }
    #[test]
    fn ban_records_and_channel_cascade() {
        let mut s = st();
        update_global_entry(&mut s, "c", "#a", "|0", "add", 100);
        assert!(put_record(&mut s, "B", "#a|*!*@bad|0||adm|why|so|add", 150));
        assert!(put_record(&mut s, "B", "*|*!*@worse|0|s|adm||add", 150));
        assert!(put_record(&mut s, "C", "#a|+i||add", 150));
        assert_eq!(chan_live(&s, "#A").as_deref(), Some("#a"));
        let t = chan_del_stamp(&s, "#a");
        assert!(t > 150);
        assert_eq!(chan_cascade_del(&mut s, "#A", t, false), 2);
        assert!(
            s.global_entries
                .iter()
                .any(|e| e.value == "#a|*!*@bad|0||||del")
        );
        assert!(s.global_entries.iter().any(|e| e.value == "#a|||del"));
        // The global ban is not the channel's.
        assert!(
            s.global_entries
                .iter()
                .any(|e| e.value == "*|*!*@worse|0|s|adm||add")
        );
    }

    #[test]
    fn ban_ceiling_per_channel() {
        let mut s = st();
        for n in 0..MAX_BANS_PER_CHAN {
            assert!(put_record(
                &mut s,
                "B",
                &format!("#a|m{n}!*@*|0||x||add"),
                10
            ));
        }
        assert!(!put_record(&mut s, "B", "#a|extra!*@*|0||x||add", 10));
        // A deleted one frees its slot, and cannot come back over the limit.
        assert!(put_record(&mut s, "B", "#a|m0!*@*|0||||del", 20));
        assert!(put_record(&mut s, "B", "#a|extra!*@*|0||x||add", 21));
        assert!(!put_record(&mut s, "B", "#a|m0!*@*|0||x||add", 30));
    }

    #[test]
    fn bot_h_must_be_a_literal_hostmask() {
        let mut s = st();
        for (i, ok) in ["n!u@h", "", "N!~u@1.2.3.4", "n!u!x@h.example"]
            .iter()
            .enumerate()
        {
            let ts = 100 + i as i64;
            assert!(update_entry(&mut s, "bot-1", "h", ok, "", "", ts), "{ok}");
        }
        for bad in [
            "*!*@*", "n!u@*.x", "n?!u@h", "n!u@h|x", "nick", "n!u", "!u@h", "n!@h", "n!u@",
            "n!u@h@x", "n!u@h!x", "n !u@h",
        ] {
            assert!(
                !update_entry(&mut s, "bot-1", "h", bad, "", "", 200),
                "{bad}"
            );
        }
    }

    /// C `m25()` (fix1223 vec_probe): a full S| class, incoming tombstones.
    #[test]
    fn full_class_tombstone_order_matches_c() {
        use crate::pool_rec::{POOL_DEFAULT_NET, PoolSrv};
        const NLIVE: usize = 63;
        let ntomb = MAX_POOL_SERVERS + MAX_POOL_TOMBS - NLIVE;
        let val = |n: usize, del: bool| {
            let host = format!("h{n}.example.net");
            let srv = PoolSrv {
                net_id: POOL_DEFAULT_NET.into(),
                host: host.clone(),
                port: 6667,
                weight: 1,
                deleted: del,
                uuid: crate::pool_rec::srv_uuid(POOL_DEFAULT_NET, &host, 6667).unwrap(),
                ..Default::default()
            };
            crate::pool_rec::srv_format(&srv).unwrap()
        };
        let full = |first: usize| {
            let mut h = HubState::new();
            for i in 0..NLIVE {
                assert!(put_record(&mut h, "S", &val(i, false), 5000 + i as i64));
            }
            for i in 0..ntomb {
                let n = if i == 0 { first } else { 1000 + i };
                assert!(put_record(&mut h, "S", &val(n, true), 3000 + i as i64));
            }
            h
        };
        let min_tomb = |h: &HubState| {
            h.global_entries
                .iter()
                .filter(|e| e.key == "S" && !global_value_active(&e.value))
                .map(|e| e.timestamp)
                .min()
                .unwrap()
        };
        let has = |h: &HubState, n: usize| {
            let u = crate::pool_rec::srv_uuid(POOL_DEFAULT_NET, &format!("h{n}.example.net"), 6667)
                .unwrap();
            global_find(h, "S", &u).is_some()
        };
        let mut h = full(1000);
        // (host, stamp, put, min stamp after, held after): from the C run
        for (n, ts, put, min, held) in [
            (2000, 2999, false, 3000, false),
            (2001, 3000, true, 3000, true),
            (2002, 3000, false, 3000, false),
            (2003, 3001, true, 3001, true),
            (2004, 3500, true, 3001, true),
            (1000, 3000, false, 3001, false),
        ] {
            assert_eq!(put_record(&mut h, "S", &val(n, true), ts), put, "{n}");
            assert_eq!(h.global_idx.n_s_live, NLIVE);
            assert_eq!(min_tomb(&h), min, "{n}");
            assert_eq!(has(&h, n), held, "{n}");
        }
        // equal stamps: the greater value (bytes) survives, whichever came first
        for (ord, put) in [(0, true), (1, false)] {
            let mut a = full(if ord == 1 { 2001 } else { 2000 });
            let inc = if ord == 1 { 2000 } else { 2001 };
            assert_eq!(
                put_record(&mut a, "S", &val(inc, true), 3000),
                put,
                "tie {ord}"
            );
            assert!(!has(&a, 2000) && has(&a, 2001), "tie {ord}");
        }
        // a live record still evicts the oldest tombstone, never refused
        let mut a = full(1000);
        assert!(put_record(&mut a, "S", &val(900, false), 6000));
        assert_eq!(a.global_idx.n_s_live, NLIVE + 1);
    }

    #[test]
    fn evict_keeps_young_tombstones() {
        let mut s = st();
        let now = crate::cstr::now();
        assert!(put_record(&mut s, "B", "#a|m0!*@*|0||||del", now - 3600));
        assert!(!evict_oldest_tombstone(&mut s, "B", None)); // an hour old, purge off
        s.purge_days_setting = 1;
        assert!(!evict_oldest_tombstone(&mut s, "B", None));
        assert!(put_record(
            &mut s,
            "B",
            "#a|m1!*@*|0||||del",
            now - 40 * 86400
        ));
        assert!(put_record(
            &mut s,
            "B",
            "#a|m2!*@*|0||||del",
            now - 30 * 86400
        ));
        s.purge_days_setting = 0;
        assert!(evict_oldest_tombstone(&mut s, "B", None));
        assert!(global_find(&s, "B", "#a|m1!*@*").is_none());
        assert!(global_find(&s, "B", "#a|m2!*@*").is_some());
        assert_eq!(s.global_idx.n_b, 2);
        // The index survived the swap_remove.
        assert!(global_find(&s, "B", "#A|M0!*@*").is_some());
    }

    #[test]
    fn counters_follow_live_bans() {
        let mut s = st();
        assert!(put_record(&mut s, "B", "#A|x!*@*|0||||add", 10));
        assert!(put_record(&mut s, "B", "#a|y!*@*|0||||add", 10));
        assert_eq!(bans_live_in(&s, "#a"), 2);
        assert!(put_record(&mut s, "B", "#a|X!*@*|0||||del", 20));
        assert_eq!(bans_live_in(&s, "#A"), 1);
        assert!(put_record(&mut s, "B", "#a|x!*@*|0||||add", 30));
        assert_eq!(bans_live_in(&s, "#a"), 2);
        global_reindex(&mut s);
        assert_eq!((bans_live_in(&s, "#a"), s.global_idx.n_b), (2, 2));
    }

    /// Bench note (4): a 6500-ban sync.  The C hub does it in 7.6 ms; this
    /// prints the Rust time (`cargo test --release -- --nocapture bench_`).
    #[test]
    #[cfg_attr(miri, ignore = "a wall-clock benchmark: Miri runs far slower")]
    fn bench_6500_ban_sync() {
        let mut s = st();
        let t0 = std::time::Instant::now();
        let mut n = 0;
        'o: for c in 0..=MAX_CHANNELS {
            // The last "channel" is the global one: MAX_GLOBAL_BANS bans.
            let (ch, per) = if c == MAX_CHANNELS {
                ("*".to_string(), MAX_GLOBAL_BANS)
            } else {
                (format!("#c{c}"), MAX_BANS_PER_CHAN)
            };
            for m in 0..per {
                if n >= 6500 {
                    break 'o;
                }
                let v = format!("{ch}|m{m}!*@*|0||||add");
                assert!(put_record(&mut s, "B", &v, 100 + n as i64), "ban {n}");
                n += 1;
            }
        }
        let el = t0.elapsed();
        eprintln!("bench: {n} bans in {el:?} (C: 7.6 ms)");
        assert_eq!(n, 6500);
        assert_eq!(s.global_idx.n_b, 6500);
    }
}

#[cfg(test)]
mod fix1224_tests {
    use super::*;

    /// BC-6 (decided): the hub stores a learned key with a leading colon; the bots deal with it.
    #[test]
    fn a_learned_key_with_a_leading_colon_is_stored() {
        assert!(learned_key_ok(":abc"));
        assert!(learned_key_ok("abc:"));
    }

    /// CL-17: a channel name from a peer at or over MAX_CHAN is not stored.
    #[test]
    fn an_over_long_channel_name_is_refused() {
        let mut s = HubState::new();
        let long = format!("#{}", "x".repeat(MAX_CHAN + 20));
        assert!(!update_global_entry(&mut s, "c", &long, "", "add", 100));
        assert!(s.global_entries.iter().all(|e| e.key != "c"));
        assert!(update_global_entry(&mut s, "c", "#ok", "", "add", 100));
        let n = format!("#{}", "y".repeat(MAX_CHAN - 2));
        assert!(update_global_entry(&mut s, "c", &n, "", "add", 100));
    }
}

#[cfg(test)]
mod fix1224b_store_tests {
    use super::*;

    /// CL-14: the same record under two spellings settles on the greater one.
    #[test]
    fn spellings_settle_on_the_greater() {
        let mut a = HubState::new();
        let mut b = HubState::new();
        assert!(put_record(&mut a, "C", "#Chan|||add", 100));
        assert!(put_record(&mut a, "C", "#Chan|||add", 105)); // newer stamp: spelling kept
        assert!(put_record(&mut b, "C", "#chan|||add", 105));
        let get = |s: &HubState| {
            s.global_entries
                .iter()
                .find(|e| e.key == "C")
                .unwrap()
                .value
                .clone()
        };
        let (va, vb) = (get(&a), get(&b));
        assert_ne!(va, vb);
        put_record(&mut a, "C", &vb, 105);
        put_record(&mut b, "C", &va, 105);
        assert_eq!(get(&a), get(&b));
        assert_eq!(get(&a), "#chan|||add");
    }
}
