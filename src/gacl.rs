//! Mesh-wide ACL bans (2.5.7, irchub docs/plans/2026-12-13_global_acl_plan.md;
//! C hub_gacl.c).
//!
//!   gx|<pattern>|<a|c>|<add_ts>|<del_ts>|<by_uuid>|<by_name>|<by_hub>|<reason>|<del_by>
//!
//! Deny only.  One record per (pattern, scope), merged field-wise: the
//! newest add_ts carries by_uuid / by_name / by_hub / reason, the newest
//! del_ts carries del_by.  Live when add_ts > del_ts (same second: deleted,
//! the LWW tie rule).  by_name rides field_codec; a reason never holds '|'
//! (refused when typed, dropped when read).  Synced to peers whose presence S
//! says caps g; written to the config as the same line.

use crate::consts::*;
use crate::state::{HubGacl, HubState, IpAcl};

/// What a merge did (C GACL_SAME / STORED / ADDED / REMOVED).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Same,
    Stored,
    Added,
    Removed,
}

pub fn live(g: &HubGacl) -> bool {
    g.add_ts > g.del_ts
}

pub fn live_count(state: &HubState) -> usize {
    state.gacl.iter().filter(|g| live(g)).count()
}

/// hub_gacl_find(): family + net + prefix + scope.
pub fn find(state: &HubState, e: &IpAcl) -> Option<usize> {
    state.gacl.iter().position(|g| g.e.same_net(e))
}

/// "" or a 36-character uuid of hex digits and '-'.
fn uuid_field_ok(s: &str) -> bool {
    s.is_empty() || (s.len() == 36 && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
}

fn text_ok(s: &str) -> bool {
    s.bytes().all(|c| c >= 0x20 && c != 0x7f && c != b'|')
}

fn ts_field(s: &str) -> Option<i64> {
    if s.is_empty() || s.len() > 19 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// hub_gacl_parse(): rest = the line after "gx|".  None on any field out of
/// bounds.  A later version's extra fields are ignored.
pub fn parse(rest: &str) -> Option<HubGacl> {
    let rest = rest.split('\n').next().unwrap_or("");
    let f: Vec<&str> = rest.split('|').take(GACL_FIELDS).collect();
    if f.len() != GACL_FIELDS {
        return None;
    }
    if f[0].is_empty() || f[0].len() >= IP_ACL_INPUT_MAX {
        return None;
    }
    let mut e = crate::addr::ip_acl_parse(f[0])?;
    if e.pattern != f[0] {
        return None;
    }
    e.console = match f[1] {
        "a" => false,
        "c" => true,
        _ => return None,
    };
    let add_ts = ts_field(f[2])?;
    let del_ts = ts_field(f[3])?;
    if (add_ts == 0 && del_ts == 0)
        || crate::state::ts_ahead(add_ts)
        || crate::state::ts_ahead(del_ts)
    {
        return None;
    }
    if !uuid_field_ok(f[4]) || !uuid_field_ok(f[6]) || !uuid_field_ok(f[8]) {
        return None;
    }
    if f[5].len() > 3 * ACL_BY_NAME_MAX || f[7].len() > ACL_REASON_MAX || !text_ok(f[7]) {
        return None;
    }
    let name = crate::field_codec::unescape(f[5]);
    if name.len() > ACL_BY_NAME_MAX || name.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return None;
    }
    e.by_uuid = f[4].to_string();
    e.by_name = name.into_owned();
    e.reason = f[7].to_string();
    e.added = add_ts;
    Some(HubGacl {
        e,
        add_ts,
        del_ts,
        by_hub: f[6].to_string(),
        del_by: f[8].to_string(),
    })
}

/// hub_gacl_format(): the whole "gx|...\n" line.
pub fn format(g: &HubGacl) -> String {
    format!(
        "gx|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
        g.e.pattern,
        if g.e.console { 'c' } else { 'a' },
        g.add_ts,
        g.del_ts,
        g.e.by_uuid,
        crate::field_codec::escape(&g.e.by_name),
        g.by_hub,
        g.e.reason,
        g.del_by
    )
}

/// C droppable_before: the newest delete stamp a full table may drop, older
/// than the purge age (TOMB_MIN_AGE_OFF when autopurge is off), as
/// storage::evict_oldest_tombstone.  A younger tombstone may still be the
/// only thing that stops an old add of that entry coming back (review
/// 2026-12-13 GA-3).
fn droppable_before(state: &HubState, now: i64) -> i64 {
    let keep = if state.purge_days_setting > 0 {
        i64::from(state.purge_days_setting) * 86400
    } else {
        crate::consts::TOMB_MIN_AGE_OFF
    };
    now - keep
}

/// C droppable_tomb: the oldest tombstone a full table may drop.
fn droppable_tomb(state: &HubState, now: i64) -> Option<usize> {
    let before = droppable_before(state, now);
    let mut old: Option<usize> = None;
    for (i, g) in state.gacl.iter().enumerate() {
        if !live(g) && g.del_ts < before && old.is_none_or(|o| g.del_ts < state.gacl[o].del_ts) {
            old = Some(i);
        }
    }
    old
}

/// C hub_gacl_has_room: a free slot, or a tombstone past the purge age.
pub fn has_room(state: &HubState) -> bool {
    state.gacl.len() < MAX_GLOBAL_ACL || droppable_tomb(state, crate::cstr::now()).is_some()
}

/// Room for one more record: only a tombstone past the purge age goes, never
/// a live one or a younger tombstone (GA-3: the add is refused instead).
fn make_room(state: &mut HubState) -> bool {
    if state.gacl.len() < MAX_GLOBAL_ACL {
        return true;
    }
    match droppable_tomb(state, crate::cstr::now()) {
        Some(i) => {
            state.gacl.remove(i);
            true
        }
        None => false,
    }
}

/// hub_gacl_merge(): merge one record.  The stored record's index and what
/// changed; None when dropped.
pub fn merge(state: &mut HubState, inc: &HubGacl) -> Option<(usize, Change)> {
    let Some(i) = find(state, &inc.e) else {
        // a tombstone a purge just removed is not re-created (PURGE_FLOOR_HOLD)
        if !live(inc) && crate::storage::purge_floor_blocks(state, inc.del_ts) {
            return None;
        }
        if !make_room(state) {
            crate::hlog_warning!(
                "[ACCESS_CONTROL] Global deny list full ({} entries); dropping {}\n",
                MAX_GLOBAL_ACL,
                inc.e.pattern
            );
            return None;
        }
        let mut g = inc.clone();
        g.e.last_hit = 0;
        g.e.hits = 0;
        let ch = if live(&g) {
            Change::Added
        } else {
            Change::Stored
        };
        state.gacl.push(g);
        // GA-3: concurrent adds on several hubs can take the live count over
        // what the console allows
        if ch == Change::Added && live_count(state) > MAX_GLOBAL_ACL_LIVE {
            crate::hlog_warning!(
                "[ACCESS_CONTROL] The global deny list holds {} live entries, over the {} the \
                 console allows (concurrent adds on several hubs)\n",
                live_count(state),
                MAX_GLOBAL_ACL_LIVE
            );
        }
        return Some((state.gacl.len() - 1, ch));
    };
    let cur = &mut state.gacl[i];
    let was = live(cur);
    let mut touched = false;
    // GA-2: equal stamps settle by the mesh tie rule (greater string wins), so
    // hubs that saw the same second's writes keep the same by/reason: the
    // full formatted tail "by_uuid|by_name(escaped)|by_hub|reason" for an
    // add, the del_by text for a delete.
    let add_tie = inc.add_ts == cur.add_ts && {
        let tail = |g: &HubGacl| {
            format!(
                "{}|{}|{}|{}",
                g.e.by_uuid,
                crate::field_codec::escape(&g.e.by_name),
                g.by_hub,
                g.e.reason
            )
        };
        tail(inc) > tail(cur)
    };
    if inc.add_ts > cur.add_ts || add_tie {
        cur.add_ts = inc.add_ts;
        cur.e.added = inc.add_ts;
        cur.e.by_uuid = inc.e.by_uuid.clone();
        cur.e.by_name = inc.e.by_name.clone();
        cur.by_hub = inc.by_hub.clone();
        cur.e.reason = inc.e.reason.clone();
        touched = true;
    }
    if inc.del_ts > cur.del_ts
        || (inc.del_ts == cur.del_ts && inc.del_by.as_bytes() > cur.del_by.as_bytes())
    {
        cur.del_ts = inc.del_ts;
        cur.del_by = inc.del_by.clone();
        touched = true;
    }
    if !touched {
        return Some((i, Change::Same));
    }
    let now = live(cur);
    let ch = if was == now {
        Change::Stored
    } else if now {
        Change::Added
    } else {
        Change::Removed
    };
    Some((i, ch))
}

/// hub_gacl_append(): every record (sync packet, config).
pub fn append(state: &HubState, out: &mut String) {
    for g in &state.gacl {
        out.push_str(&format(g));
    }
}

/// hub_gacl_purge(): tombstones older than cutoff (0 = all).
pub fn purge(state: &mut HubState, cutoff: i64) -> usize {
    let before = state.gacl.len();
    state
        .gacl
        .retain(|g| live(g) || !(cutoff == 0 || g.del_ts < cutoff));
    let purged = before - state.gacl.len();
    if purged > 0 {
        state.config_dirty = true;
    }
    purged
}

/// The trusted loopback addresses: same host, as the console's loopback
/// trust (127.0.0.1, ::1).  Other 127/8 addresses are ordinary.
pub fn trusted_lo(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1"
}

/// hub_gacl_exempt(): one of this hub's configured peers -- its literal
/// address, its last lookup answers, or the address it last linked from --
/// or 127.0.0.1 / ::1.  A global entry never refuses it (plan D3).
pub fn exempt(state: &HubState, ip: &str) -> bool {
    trusted_lo(ip)
        || state.peers.iter().any(|p| {
            p.ip == ip
                || (!p.remote_ip.is_empty() && p.remote_ip == ip)
                || p.resolved.iter().take(HUB_RESOLVE_MAX).any(|r| r == ip)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const U: &str = "77f4ca7f-f8a7-493c-babf-be70e5bb8ca1";

    #[test]
    fn round_trip() {
        let line = format!("10.0.0.0/8|a|100|0|{U}|bob%7Cx|{U}|scanners|");
        let g = parse(&line).expect("parses");
        assert_eq!(g.e.by_name, "bob|x");
        assert_eq!(format(&g), format!("gx|{line}\n"));
        assert!(live(&g));
    }

    #[test]
    fn refuses() {
        assert!(parse("10.0.0.1/8|a|100|0||||x|").is_none()); // not canonical
        assert!(parse("10.0.0.0/8|z|100|0||||x|").is_none()); // scope
        assert!(parse("10.0.0.0/8|a|0|0||||x|").is_none()); // no ts
        assert!(parse("10.0.0.0/8|a|100|0|nope||||").is_none()); // uuid
        assert!(parse("10.0.0.0/8|a|100|0||||x\u{1}|").is_none()); // control
        assert!(parse("10.0.0.0/8|a|100|0||||").is_none()); // short
        // a later version's extra field
        assert!(parse("10.0.0.0/8|a|100|0||||x||more").is_some());
        let extended = format!("10.0.0.0/8|a|100|100||||x|{U}|more|fields");
        assert_eq!(parse(&extended).unwrap().del_by, U);
        assert!(parse("10.0.0.0/8|a|100|100||||x|nope|more").is_none());
    }

    #[test]
    fn equal_timestamp_orders_full_metadata_tail() {
        let name = "%7C".repeat(ACL_BY_NAME_MAX);
        let reason = "x".repeat(ACL_REASON_MAX - 1);
        let line = format!("10.0.0.0/8|a|100|0|{U}|{name}|{U}|{reason}");
        let lower = parse(&format!("{line}a|")).unwrap();
        let upper = parse(&format!("{line}z|")).unwrap();
        for (first, second) in [(&lower, &upper), (&upper, &lower)] {
            let mut s = HubState::new();
            merge(&mut s, first).unwrap();
            merge(&mut s, second).unwrap();
            assert_eq!(format(&s.gacl[0]), format(&upper));
        }
    }

    /// GA-3: a full table drops only a tombstone past the purge age; a
    /// younger one stays and the new record is refused.
    #[test]
    fn full_table_drops_only_old_tombstones() {
        let mut s = HubState::new();
        s.purge_days_setting = 0; // TOMB_MIN_AGE_OFF
        let now = crate::cstr::now();
        let young = now - 3600;
        for i in 0..MAX_GLOBAL_ACL {
            let mut g = parse(&format!("10.{}.{}.0/24|a|100|0||||x|", i / 256, i % 256)).unwrap();
            if i == 5 {
                g.del_ts = young; // a fresh delete
            }
            s.gacl.push(g);
        }
        assert!(!has_room(&s));
        assert!(!make_room(&mut s));
        assert_eq!(s.gacl.len(), MAX_GLOBAL_ACL);
        s.gacl[5].del_ts = now - crate::consts::TOMB_MIN_AGE_OFF - 1; // past the age
        assert!(has_room(&s));
        assert!(make_room(&mut s));
        assert_eq!(s.gacl.len(), MAX_GLOBAL_ACL - 1);
        assert!(s.gacl.iter().all(live));
    }

    #[test]
    fn tie_is_deleted() {
        let g = parse("10.0.0.0/8|a|100|100||||x|").unwrap();
        assert!(!live(&g));
    }
}
