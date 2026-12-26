//! Bot presence — the data behind the bot's `bots` tree (hub_logic.c).
//!
//! Three hops, none of which touch the config store:
//!   1. bot  -> hub   CMD_BOT_PRESENCE  its version, IRC server, start time
//!   2. hub <-> hub   CMD_PRESENCE2     the bots connected to THIS hub
//!   3. hub  -> bot   CMD_BOT_TREE      the assembled tree, DFS pre-order
//!
//! Everything here is volatile and TTL'd.  A bot that disconnects stops being
//! reported and ages out; a hub that dies takes its whole branch with it.
//! The only persisted data read is identity (nick) and `seen`, both already
//! in the config, used to list bots that are known but currently offline.

use crate::consts::*;
use crate::cstr::{atoll, now, trunc_string};
use crate::queue;
use crate::state::{
    BotRoster, ClientType, HubState, Lane, MeshHub, MeshLink, PeerConfig, QueuedMsg,
    UpgradeNodeKind,
};
use crate::{storage, upgrade};

/// Sanitize one field arriving from a bot or a peer before it is stored or
/// echoed into a tree row.  Presence text is attacker-controlled: it reaches
/// other operators' IRC clients, so '|' (our field separator), CR/LF and any
/// other control byte are dropped outright rather than escaped.
pub fn roster_clean(src: &str, cap: usize) -> String {
    let filtered: String = src
        .chars()
        .filter(|&c| c >= '\u{20}' && c != '\u{7f}' && c != '|')
        .collect();
    trunc_string(&filtered, cap)
}

/// hub_roster_mark_dirty(): ask for a tree push (`local`: one of our own bots
/// changed, pushed within BOT_TREE_COALESCE_LOCAL).
pub fn roster_mark_dirty(state: &mut HubState, local: bool) {
    state.tree_dirty = true;
    state.tree_dirty_local |= local;
}

/// hub_roster_expire(): drop entries nobody refreshed within the TTL.
pub fn roster_expire(state: &mut HubState, now_ts: i64) {
    let mut i = 0;
    while i < state.roster.len() {
        if now_ts - state.roster[i].reported_at > BOT_ROSTER_TTL {
            let e = &state.roster[i];
            crate::hlog_info!(
                "[PRESENCE] {} on {} aged out of the roster\n",
                state.who('b', &e.bot_uuid),
                state.who('h', &e.hub_uuid)
            );
            state.roster.swap_remove(i);
            crate::pool::order_touch(state); // HP-3
            state.tree_dirty = true;
            continue; // the swapped-in entry still needs checking
        }
        i += 1;
    }
    let before = state.mesh_hubs.len();
    for h in state
        .mesh_hubs
        .iter()
        .filter(|h| now_ts - h.reported_at > BOT_ROSTER_TTL)
    {
        crate::hlog_info!(
            "[PRESENCE] {} aged out of the mesh map\n",
            state.who('h', &h.uuid)
        );
    }
    state
        .mesh_hubs
        .retain(|h| now_ts - h.reported_at <= BOT_ROSTER_TTL);
    if state.mesh_hubs.len() != before {
        state.tree_dirty = true;
    }
}

/// The mesh-map record for hub `uuid`, or None.
pub fn mesh_hub_find(state: &HubState, uuid: &str) -> Option<usize> {
    state.mesh_hubs.iter().position(|h| h.uuid == uuid)
}

/// ...created on first sight.  None when the map is full: that hub's frames
/// are then applied as before but not relayed, so a map overflow degrades to
/// the one-hop tree instead of a relay loop.
fn mesh_hub_get(state: &mut HubState, uuid: &str) -> Option<usize> {
    if let Some(i) = mesh_hub_find(state, uuid) {
        return Some(i);
    }
    if state.mesh_hubs.len() >= MAX_MESH_HUBS {
        crate::hlog_warning!(
            "[PRESENCE] Mesh map full ({MAX_MESH_HUBS}) — {uuid} is not relayed\n",
            uuid = state.who('h', uuid)
        );
        return None;
    }
    state.mesh_hubs.push(MeshHub {
        uuid: uuid.to_string(),
        ..MeshHub::default()
    });
    Some(state.mesh_hubs.len() - 1)
}

/// True when our link to configured peer `p` is up right now.
pub fn peer_is_linked(state: &HubState, p: &PeerConfig) -> bool {
    p.fd >= 0
        && state
            .clients
            .iter()
            .any(|c| c.typ == ClientType::Hub && c.authenticated && c.fd == p.fd)
}

/// A link counter outranks the hub clock when both links carry one.
fn roster_link_older(since: i64, order: u64, other_since: i64, other_order: u64) -> bool {
    if order > 0 && other_order > 0 {
        order < other_order
    } else {
        since > 0 && other_since > 0 && since < other_since
    }
}

/// A bot has one hub link at a time: entries for it under any other hub than
/// `keep_hub` that are older than this sighting describe where it was.  `since`
/// 0 (with link_ord 0) drops them all — an authoritative local link.  Phase 4:
/// when both this sighting and the old entry carry a link-order counter the
/// counter decides; otherwise it falls back to the hubs' `link_since` clocks.
pub fn roster_evict_moved(
    state: &mut HubState,
    bot_uuid: &str,
    keep_hub: &str,
    since: i64,
    link_ord: u64,
) {
    let mut i = 0;
    while i < state.roster.len() {
        let e = &state.roster[i];
        let older = e.bot_uuid == bot_uuid
            && e.hub_uuid != keep_hub
            && ((since == 0 && link_ord == 0)
                || roster_link_older(e.link_since, e.link_ord, since, link_ord));
        if older {
            crate::hlog_debug!(
                "[PRESENCE] {} moved off {}\n",
                state.who('b', &e.bot_uuid),
                state.who('h', &e.hub_uuid)
            );
            state.roster.swap_remove(i);
            crate::pool::order_touch(state); // HP-3
            state.tree_dirty = true;
            continue;
        }
        i += 1;
    }
}

fn roster_upsert(state: &mut HubState, incoming: BotRoster) {
    // A deleted bot, reported by a hub that has not heard yet.
    if crate::revoke::is_revoked(state, &incoming.bot_uuid) {
        return;
    }
    // The bot is linked here now and this report is older: it is where it was.
    // Phase 4: the bot's link-order counter decides when both sightings carry
    // it, else the hub clocks (its link time vs our local connect time).
    if state.bot_clients().into_iter().any(|ci| {
        let c = &state.clients[ci];
        c.id == incoming.bot_uuid
            && if incoming.link_ord > 0 && c.bot_link_ord > 0 {
                incoming.link_ord <= c.bot_link_ord
            } else {
                incoming.link_since > 0 && incoming.link_since <= c.connected_at
            }
    }) {
        return;
    }
    if incoming.link_since > 0 || incoming.link_ord > 0 {
        // A late report from a previous hub must not reinsert the old link.
        if state.roster.iter().any(|e| {
            e.bot_uuid == incoming.bot_uuid
                && e.hub_uuid != incoming.hub_uuid
                && roster_link_older(
                    incoming.link_since,
                    incoming.link_ord,
                    e.link_since,
                    e.link_ord,
                )
        }) {
            return;
        }
        let (b, h) = (incoming.bot_uuid.clone(), incoming.hub_uuid.clone());
        roster_evict_moved(state, &b, &h, incoming.link_since, incoming.link_ord);
    }
    if let Some(i) = state
        .roster
        .iter()
        .position(|e| e.hub_uuid == incoming.hub_uuid && e.bot_uuid == incoming.bot_uuid)
    {
        let e = &state.roster[i];
        // An unchanged report just refreshes the TTL; only a real change is
        // worth re-rendering every bot's tree for.
        let changed = e.nick != incoming.nick
            || e.version != incoming.version
            || e.variant != incoming.variant
            || e.cron != incoming.cron
            || e.server != incoming.server
            || e.connected_at != incoming.connected_at;
        // what the server orders read of a row (ord_src, bot_link)
        let order_moved = e.ip != incoming.ip
            || e.src != incoming.src
            || e.irc_link != incoming.irc_link
            || e.irc_entry != incoming.irc_entry;
        let hub = incoming.hub_uuid.clone();
        if order_moved {
            crate::pool::order_touch(state);
        }
        state.roster[i] = incoming;
        state.roster[i].p2_stamp = p2_next_stamp(state);
        crate::presence2::roster_touched(state, &hub);
        if changed {
            state.tree_dirty = true;
        }
        return;
    }
    if state.roster.len() >= MAX_BOT_ROSTER {
        crate::hlog_warning!(
            "[PRESENCE] Roster full ({MAX_BOT_ROSTER}) — dropping report for {}\n",
            state.who('b', &incoming.bot_uuid)
        );
        return;
    }
    let mut incoming = incoming;
    incoming.p2_stamp = p2_next_stamp(state);
    let hub = incoming.hub_uuid.clone();
    state.roster.push(incoming);
    crate::pool::order_touch(state); // HP-3
    crate::presence2::roster_touched(state, &hub);
    state.tree_dirty = true;
}

/// `bot_roster_t.p2_stamp` for an entry upserted now (0 without presence v2).
fn p2_next_stamp(state: &mut HubState) -> u64 {
    match state.p2.as_mut() {
        Some(p) => {
            p.stamp_ctr += 1;
            p.stamp_ctr
        }
        None => 0,
    }
}

/// Presence v2 (C hub_roster_p2_drop_hub): hub `hub_uuid` has been
/// unreachable past the grace.  Its bots and its mesh-map entry go now instead
/// of on the BOT_ROSTER_TTL.  Called once per outage, and again if a late
/// frame brings entries of it back.
pub fn p2_drop_hub(state: &mut HubState, hub_uuid: &str) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < state.roster.len() {
        if state.roster[i].hub_uuid == hub_uuid {
            state.roster.swap_remove(i);
            crate::pool::order_touch(state); // HP-3
            n += 1;
            continue;
        }
        i += 1;
    }
    if let Some(i) = state.mesh_hubs.iter().position(|h| h.uuid == hub_uuid) {
        state.mesh_hubs.swap_remove(i);
        n += 1;
    }
    if n > 0 {
        state.tree_dirty = true;
    }
    n
}

/// Presence v2 (C hub_roster_p2_reconcile): a reachable hub's record says
/// which bots it has.  An entry of that hub for a bot it no longer lists goes,
/// unless it arrived after the record (`p2_stamp`); a listed bot nobody
/// reported yet gets a bare entry (nick from the config, details "-") until
/// the hub's detail items fill it in.
pub fn p2_reconcile(state: &mut HubState, rec: &crate::presence2::P2Rec) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < state.roster.len() {
        let e = &state.roster[i];
        if e.hub_uuid == rec.origin
            && e.p2_stamp < rec.stamp
            && !rec.bots.iter().any(|b| b.id == e.bot_uuid)
        {
            crate::hlog_debug!(
                "[PRESENCE] {} left {} (record)\n",
                state.who('b', &e.bot_uuid),
                state.who('h', &e.hub_uuid)
            );
            state.roster.swap_remove(i);
            crate::pool::order_touch(state); // HP-3
            state.tree_dirty = true;
            n += 1;
            continue;
        }
        i += 1;
    }
    let mh = mesh_hub_find(state, &rec.origin);
    for b in &rec.bots {
        // Skip it when it is there already, or linked to another hub more
        // recently (it moved and this hub has not noticed yet).
        if state
            .roster
            .iter()
            .any(|e| e.bot_uuid == b.id && (e.hub_uuid == rec.origin || e.link_since >= b.since))
        {
            continue;
        }
        let now_ts = now();
        let e = BotRoster {
            hub_uuid: rec.origin.clone(),
            hub_name: mh
                .map(|i| state.mesh_hubs[i].name.clone())
                .unwrap_or_default(),
            bot_uuid: b.id.clone(),
            nick: bot_nick_from_config(state, &b.id),
            link_since: if b.since > 0 && b.since <= now_ts {
                b.since
            } else {
                0
            },
            reported_at: now_ts,
            ..Default::default()
        };
        roster_upsert(state, e);
        // Added (it was absent): stamped with the record.
        if let Some(j) = state
            .roster
            .iter()
            .position(|e| e.hub_uuid == rec.origin && e.bot_uuid == b.id)
        {
            state.roster[j].p2_stamp = rec.stamp;
            n += 1;
        }
    }
    n
}

// ---------- presence v2 detail (G1): items <-> the view ----------
//
// Item bodies: fields joined by '|', each cleaned like a roster field,
// "-" for empty.  h name|started|version|variant|cron|key · l name|online|pos ·
// b nick|version|server|started|variant|link_since|ip|cron|link_ord ·
// i net|entry|link|network · j chans

fn p2_body_add(body: &mut String, field: &str) {
    let clean = roster_clean(field, crate::presence2::P2_BODY_MAX + 1);
    let add = if clean.is_empty() {
        "-"
    } else {
        clean.as_str()
    };
    let sep = usize::from(!body.is_empty());
    if body.len() + sep + add.len() <= crate::presence2::P2_BODY_MAX {
        if sep == 1 {
            body.push('|');
        }
        body.push_str(add);
    }
}

/// Our own items, from live state (C
/// hub_roster_p2_own).
/// P2-3 (C `p2_own_put`): one own item into `out` and/or the digest of
/// every item.
fn p2_own_put(
    out: &mut Option<&mut crate::presence2::P2Items>,
    dg: &mut Option<&mut u64>,
    op: u8,
    id: &str,
    body: &str,
) -> Option<bool> {
    if let Some(d) = dg.as_deref_mut() {
        let mut h = (*d ^ u64::from(op)).wrapping_mul(1099511628211);
        for b in id.bytes().chain(std::iter::once(b'|')).chain(body.bytes()) {
            h = (h ^ u64::from(b)).wrapping_mul(1099511628211);
        }
        *d = (h ^ u64::from(b'\n')).wrapping_mul(1099511628211);
    }
    match out {
        Some(o) => o.set(op, id, body),
        None => Some(true),
    }
}

pub fn p2_own(
    state: &HubState,
    mut out: Option<&mut crate::presence2::P2Items>,
    mut dg: Option<&mut u64>,
) -> bool {
    if let Some(d) = dg.as_deref_mut() {
        *d = 14695981039346656037;
    }
    let mut body = String::new();
    p2_body_add(&mut body, &state.hub_friendly_name);
    p2_body_add(&mut body, &state.hub_started.to_string());
    p2_body_add(&mut body, HUB_VERSION);
    p2_body_add(&mut body, HUB_UPDATE_VARIANT);
    p2_body_add(&mut body, &crate::update::cron_status());
    // our key: bot move to a hub no peer of the bot's hub
    let kh: String = state
        .hub_ed25519_pub
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    p2_body_add(&mut body, &kh);
    if p2_own_put(&mut out, &mut dg, b'h', &state.hub_uuid, &body).is_none() {
        return false;
    }
    for (p, peer) in state.peers.iter().enumerate() {
        if peer.uuid.is_empty() {
            continue;
        }
        body.clear();
        // a host name is cut to the 63 bytes an older hub's field holds
        p2_body_add(
            &mut body,
            &crate::cstr::trunc_string(
                if peer.friendly_name.is_empty() {
                    &peer.ip
                } else {
                    &peer.friendly_name
                },
                64,
            ),
        );
        p2_body_add(
            &mut body,
            if peer_is_linked(state, peer) {
                "1"
            } else {
                "0"
            },
        );
        p2_body_add(&mut body, &p.to_string());
        let _ = p2_own_put(&mut out, &mut dg, b'l', &peer.uuid, &body); // a uuid no id passes: not carried
    }
    for ci in state.bot_clients() {
        let c = &state.clients[ci];
        if c.retiring || c.superseded {
            continue;
        }
        let nick = bot_nick_from_config(state, &c.id);
        body.clear();
        p2_body_add(&mut body, &nick);
        p2_body_add(&mut body, &c.bot_version);
        p2_body_add(&mut body, &c.bot_server);
        p2_body_add(&mut body, &c.bot_started.to_string());
        p2_body_add(&mut body, &c.bot_variant);
        p2_body_add(&mut body, &c.connected_at.to_string());
        p2_body_add(&mut body, state.bot_addr(c));
        p2_body_add(&mut body, &c.bot_cron);
        p2_body_add(&mut body, &c.bot_link_ord.to_string());
        p2_body_add(&mut body, &c.bot_irc_src); // 2.5.5: maxperhost source
        if p2_own_put(&mut out, &mut dg, b'b', &c.id, &body).is_none() {
            continue;
        }
        if !c.bot_irc_link.is_empty() {
            body.clear();
            p2_body_add(&mut body, crate::pool_rec::POOL_DEFAULT_NET);
            p2_body_add(&mut body, &c.bot_irc_entry);
            p2_body_add(&mut body, &c.bot_irc_link);
            p2_body_add(&mut body, &c.bot_irc_network);
            p2_body_add(&mut body, &c.bot_irc_why); // 2.5.5: off its first, why
            let _ = p2_own_put(&mut out, &mut dg, b'i', &c.id, &body);
        }
        if !c.bot_chan_state.is_empty() {
            body.clear();
            p2_body_add(&mut body, &c.bot_chan_state);
            let _ = p2_own_put(&mut out, &mut dg, b'j', &c.id, &body);
        }
    }
    true
}

/// A body's fields, "-" read as empty (at most P2_BODY_FIELDS_MAX).
fn p2_body_fields(body: &str) -> Vec<&str> {
    body.split('|')
        .take(crate::presence2::P2_BODY_FIELDS_MAX)
        .map(|f| if f == "-" { "" } else { f })
        .collect()
}

/// bot move's target key from its own h item (G1, 64 hex) while its detail
/// is current.  Not trusted on its own: `bot_hl_has` matches it to the
/// fingerprint the bot pinned, and the bot dials only a full key it pinned
/// itself.  C `move_hub_key` (its p2 half).
pub fn p2_hub_key(state: &HubState, uuid: &str) -> Option<[u8; 32]> {
    if uuid.is_empty() {
        return None;
    }
    let it = crate::presence2::detail_items(state, uuid)?.get(b'h', uuid)?;
    let f = p2_body_fields(&it.body);
    let h = f.get(5)?;
    if h.len() != 64 || !h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, k) in key.iter_mut().enumerate() {
        *k = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

/// A decimal >= 0, or -1.
fn p2_body_ll(s: &str) -> i64 {
    if s.is_empty() || s.len() > 19 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return -1;
    }
    s.parse::<u64>()
        .ok()
        .filter(|v| *v <= i64::MAX as u64)
        .map_or(-1, |v| v as i64)
}

/// A decimal in the full u64 range, or None.
fn p2_body_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The h fields of a hub: what a legacy h| v| c| header set.
struct P2Hdr {
    name: String,
    version: String,
    variant: String,
    cron: String,
    started: i64,
}

fn p2_hdr_parse(body: &str) -> Option<P2Hdr> {
    let f = p2_body_fields(body);
    if f.len() < 5 {
        return None;
    }
    Some(P2Hdr {
        name: roster_clean(f[0], 64),
        started: p2_body_ll(f[1]),
        version: roster_clean(f[2], ROSTER_VERSION_MAX + 1),
        variant: roster_clean(f[3], ROSTER_VARIANT_MAX + 1),
        cron: roster_clean(f[4], CRON_STATUS_MAX + 1),
    })
}

/// A configured peer's remote_* from its header, as the legacy h| / v| did.
fn p2_peer_remote_note(state: &mut HubState, uuid: &str, h: &P2Hdr) {
    let sane_start = h.started > 0 && h.started <= now();
    let Some(pc) = state
        .peers
        .iter_mut()
        .find(|p| !p.uuid.is_empty() && p.uuid == uuid)
    else {
        return;
    };
    let mut dirty = false;
    if sane_start && pc.remote_started != h.started {
        pc.remote_started = h.started;
        dirty = true;
    }
    if pc.remote_version != h.version {
        pc.remote_version = h.version.clone();
        dirty = true;
    }
    if pc.remote_variant != h.variant {
        pc.remote_variant = h.variant.clone();
        dirty = true;
    }
    if dirty {
        state.tree_dirty = true;
    }
}

/// A direct peer's own h item, read when it arrives: its version gates the
/// held sync, and the same refusals as its legacy header apply (C
/// hub_roster_p2_peer_header; false: refused).
pub fn p2_peer_header(state: &mut HubState, from: usize, body: &str) -> bool {
    let Some(h) = p2_hdr_parse(body) else {
        return true;
    };
    let uuid = upgrade::peer_uuid_of(state, from);
    if uuid.is_empty() {
        return true;
    }
    p2_peer_remote_note(state, &uuid, &h);
    let ip = state.clients[from].ip.clone();
    let name = &h.name;
    let ver = &h.version;
    if !ver.is_empty()
        && crate::update::version_cmp(ver, MESH_MIN_VERSION) == std::cmp::Ordering::Less
    {
        crate::hlog_warning!(
            "[MESH] Peer {name} ({ip}) runs {ver}: link refused; upgrade it by hand to {MESH_MIN_VERSION}\n"
        );
        state.clients[from].refused = true;
        return false;
    }
    if !ver.is_empty() && !state.clients[from].link_offered {
        crate::hlog_warning!(
            "[MESH] Peer {name} ({ip}) runs {ver} but never offered the sequenced link framing (a frame stripped on the way?): link dropped\n"
        );
        state.clients[from].refused = true;
        return false;
    }
    true
}

/// Presence v2 detail (C hub_roster_p2_detail): origin `rec` is current, so
/// its items write the view (mesh map header and links, its bots' rows); the record still decides which bots it has
/// (`p2_reconcile`).
pub fn p2_detail(
    state: &mut HubState,
    rec: &crate::presence2::P2Rec,
    items: &crate::presence2::P2Items,
) {
    if !state.hub_uuid.is_empty() && rec.origin == state.hub_uuid {
        return;
    }
    let now_ts = now();
    let mh = mesh_hub_get(state, &rec.origin);
    if let Some(h) = items
        .get(b'h', &rec.origin)
        .and_then(|it| p2_hdr_parse(&it.body))
    {
        let sane_start = h.started > 0 && h.started <= now_ts;
        if let Some(mi) = mh {
            let m = &mut state.mesh_hubs[mi];
            if m.name != h.name
                || m.version != h.version
                || m.variant != h.variant
                || m.cron != h.cron
                || (sane_start && m.started != h.started)
            {
                state.tree_dirty = true;
            }
            m.name = h.name.clone();
            m.version = h.version.clone();
            m.variant = h.variant.clone();
            m.cron = h.cron.clone();
            if sane_start {
                m.started = h.started;
            }
            m.reported_at = now_ts;
        }
        p2_peer_remote_note(state, &rec.origin, &h);
        upgrade::note_presence(state, &rec.origin, &h.version, "");
    }
    // Its peer links, in its configuration order (the l position field).
    let mut order: Vec<(i64, usize)> = Vec::new();
    for (i, it) in items.v.iter().enumerate() {
        if it.op != b'l' || order.len() >= crate::presence2::P2_MAX_ITEMS {
            continue;
        }
        let f = p2_body_fields(&it.body);
        if f.len() < 3 {
            continue;
        }
        let pos = p2_body_ll(f[2]);
        if pos < 0 || pos > i64::from(i32::MAX) {
            continue;
        }
        order.push((pos, i));
    }
    if let Some(mi) = mh.filter(|_| !order.is_empty()) {
        order.sort();
        let mut links: Vec<MeshLink> = Vec::new();
        for &(_, i) in order.iter().take(MAX_PEERS) {
            let it = &items.v[i];
            let f = p2_body_fields(&it.body);
            links.push(MeshLink {
                uuid: roster_clean(&it.id, 64),
                name: roster_clean(f[0], 64),
                online: f[1] == "1",
            });
        }
        let m = &mut state.mesh_hubs[mi];
        if !m.have_links || m.links != links {
            state.tree_dirty = true;
        }
        m.links = links;
        m.have_links = true;
        m.links_at = now_ts;
    }
    // Its bots: fields only, for the bots its record lists.
    for b in &rec.bots {
        let Some(bi) = items.get(b'b', &b.id) else {
            continue;
        };
        let f = p2_body_fields(&bi.body);
        if f.len() < 9 {
            continue;
        }
        let started = p2_body_ll(f[3]);
        let since = p2_body_ll(f[5]);
        let mut e = BotRoster {
            hub_uuid: rec.origin.clone(),
            hub_name: match mh.map(|i| &state.mesh_hubs[i].name) {
                Some(n) if !n.is_empty() => n.clone(),
                _ => rec.origin.clone(),
            },
            bot_uuid: b.id.clone(),
            nick: roster_clean(f[0], MAX_NICK),
            version: roster_clean(f[1], ROSTER_VERSION_MAX + 1),
            server: roster_clean(f[2], ROSTER_SERVER_MAX + 1),
            connected_at: if started > 0 && started <= now_ts {
                started
            } else {
                0
            },
            variant: roster_clean(f[4], ROSTER_VARIANT_MAX + 1),
            link_since: if since > 0 && since <= now_ts {
                since
            } else {
                0
            },
            ip: if !f[6].is_empty()
                && f[6].len() <= ROSTER_IP_MAX
                && f[6]
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
            {
                f[6].to_string()
            } else {
                String::new()
            },
            cron: roster_clean(f[7], CRON_STATUS_MAX + 1),
            link_ord: p2_body_u64(f[8]).unwrap_or(0),
            // 10th field (2.5.5): the bot's IRC vhost, a literal or nothing
            src: match f.get(9) {
                Some(v) if !v.is_empty() => {
                    crate::addr::ip_canon(v).map(|x| x.1).unwrap_or_default()
                }
                _ => String::new(),
            },
            reported_at: now_ts,
            ..Default::default()
        };
        if let Some(ii) = items.get(b'i', &b.id) {
            let g = p2_body_fields(&ii.body);
            use crate::pool_rec::{POOL_NET_NAME_MAX, POOL_UUID_LEN};
            if g.len() >= 4
                && crate::pool::link_word_ok(g[2])
                && (g[1].is_empty() || g[1].len() == POOL_UUID_LEN)
            {
                e.irc_entry = roster_clean(g[1], POOL_UUID_LEN + 1);
                e.irc_link = trunc_string(g[2], 12);
                if !g[3].is_empty()
                    && g[3].len() <= POOL_NET_NAME_MAX
                    && crate::pool_rec::net_name_ok(g[3])
                {
                    e.irc_network = g[3].to_string();
                }
                // field 5 (2.5.5): why off its first; absent or unknown = none
                if g.len() >= 5 && crate::pool::link_why_ok(g[4]) {
                    e.irc_why = g[4].to_string();
                }
            }
        }
        if let Some(ji) = items.get(b'j', &b.id)
            && ji.body.len() < CHAN_STATE_MAX
            && crate::pool::chan_state_ok(&ji.body)
        {
            e.chan_state = crate::pool::chan_state_clean(&ji.body);
        }
        roster_upsert(state, e);
    }
}

/// process_bot_presence(): this bot just told us what it is running.  Per
/// connection and volatile.
pub fn process_bot_presence(state: &mut HubState, ci: usize, payload: &str) {
    // "<version>|<server>|<started>|<variant>[|<cron>[|<linkord>]]"
    // (BOT_PRESENCE_MAX) — a short, fixed shape.  The
    // variant (code base, c / rs) is the newest field; a bot that predates it
    // sends three and simply shows no code base.  Anything longer than the
    // field caps is truncated by roster_clean, never rejected, so a newer bot
    // advertising more never drops off the tree entirely.
    let work = trunc_string(payload, BOT_PRESENCE_MAX + 1);
    let cut = work.len() < payload.len(); // the counter rode past the cut
    let mut version_src = work.as_str();
    let mut server = String::new();
    let mut variant = String::new();
    let mut cron = String::new();
    let mut started = 0i64;
    let mut link_ord = 0u64; // phase 4: the bot's link-order counter
    if let Some(p1) = work.find('|') {
        version_src = &work[..p1];
        let rest = &work[p1 + 1..];
        let server_src = match rest.find('|') {
            Some(p2) => {
                let tail = &rest[p2 + 1..];
                started = atoll(tail);
                if let Some(p3) = tail.find('|') {
                    // Room for fields after it: stop at the next '|'.
                    let mut more = tail[p3 + 1..].split('|');
                    variant = roster_clean(more.next().unwrap_or(""), ROSTER_VARIANT_MAX + 1);
                    cron = roster_clean(more.next().unwrap_or(""), CRON_STATUS_MAX + 1);
                    // The link-order counter rides last; a bad/missing value is 0.
                    if !cut {
                        link_ord = p2_body_u64(more.next().unwrap_or("")).unwrap_or(0);
                    }
                }
                &rest[..p2]
            }
            None => rest,
        };
        server = roster_clean(server_src, ROSTER_SERVER_MAX + 1);
    }
    let version = roster_clean(version_src, ROSTER_VERSION_MAX + 1);

    // A bot cannot claim to have started in the future, nor before the epoch
    // of this mesh; an out-of-range value just means "unknown uptime".
    let now_ts = now();
    if started <= 0 || started > now_ts {
        started = 0;
    }

    // D1 of the 2.5.1 plan: a bot below MESH_MIN_VERSION is not served (it
    // still reads 100k files and old record shapes).  The hub cannot roll it
    // up either, so it says what to do and drops the link.
    if !version.is_empty()
        && crate::update::version_cmp(&version, MESH_MIN_VERSION) == std::cmp::Ordering::Less
    {
        let id = state.who_client(ci);
        crate::hlog_warning!(
            "[HUB] {id} runs {version}: refused; upgrade it by hand to {MESH_MIN_VERSION}\n"
        );
        state.clients[ci].refused = true;
        return;
    }
    // Review 6: every bot sends CMD_LINK_SEQ "offer" as its first frame,
    // before any presence; none means it was stripped on the way.
    if !version.is_empty() && !state.clients[ci].link_offered {
        let id = state.who_client(ci);
        crate::hlog_warning!(
            "[HUB] {id} runs {version} but never offered the sequenced link framing (a frame stripped on the way?): dropped\n"
        );
        state.clients[ci].refused = true;
        return;
    }

    let c = &mut state.clients[ci];
    // A held first config (CFG_FIRST_HOLD) has not gone out: it is sent below.
    let held = c.cfg_hold_at != 0 && !c.cfg_hold_done;
    let changed = c.bot_version != version
        || c.bot_server != server
        || c.bot_variant != variant
        || c.bot_started != started
        || c.bot_link_ord != link_ord;
    c.bot_version = version.clone();
    c.bot_server = server.clone();
    if held && state.clients[ci].hl_checked {
        crate::client::cfg_hold_release(state, ci);
    }
    let c = &mut state.clients[ci];
    c.bot_variant = variant.clone();
    c.bot_started = started;
    c.bot_link_ord = link_ord;
    let cron_changed = c.bot_cron != cron;
    c.bot_cron = cron;
    if cron_changed {
        state.tree_dirty = true;
    }

    if changed {
        let id = state.who_client(ci);
        crate::hlog_info!(
            "[PRESENCE] {id}: version {} ({}) on {}\n",
            if version.is_empty() { "?" } else { &version },
            if variant.is_empty() { "?" } else { &variant },
            if server.is_empty() {
                "(no server)"
            } else {
                &server
            }
        );
        roster_mark_dirty(state, true);
    }

    // A committed node coming back on the target version is the authoritative
    // success signal for a rolling upgrade — CMD_UPGRADE_RESULT can be lost,
    // but without this frame the bot is not on the mesh at all.
    let uuid = state.clients[ci].id.clone();
    upgrade::note_presence(state, &uuid, &version, &variant);
    upgrade::rollup_note_presence(state, &uuid, UpgradeNodeKind::Bot, &version);
    upgrade::prepare_late(state, ci, &version);

    // If this hub is following a run another hub drives, a local bot
    // reappearing on the followed target is that bot's authoritative success:
    // synthesize a RESULT up to the driver so a lost bot RESULT does not stall
    // the run.
    if let Some(p) = follower_presence_ok(state, &uuid, &version, &variant) {
        let origin = state.follow_origin.clone();
        if let Some(oi) = crate::upgrade::find_client_hub(state, &origin) {
            crate::queue::send_urgent(&mut state.clients[oi], CMD_UPGRADE_RESULT, &p);
        }
    }
}

/// The RESULT a follower synthesizes for a local bot seen on the followed
/// target, or `None`.  Only on the right build: for a C<->Rust switch at the
/// same version the old process announced this very version, so the variant
/// the bot was told to take (its own `=v` in the selection, else the run's)
/// must match too.  It is `back`, not `ok`, for a bot that holds its own
/// "ok" until it is back in its channels with ops — when the driver is new
/// enough to read `back` (an older one takes any unknown status as fail).
fn follower_presence_ok(
    state: &HubState,
    uuid: &str,
    version: &str,
    variant: &str,
) -> Option<String> {
    if state.follow_id.is_empty()
        || version.is_empty()
        || crate::update::version_cmp(version, &state.follow_target) != std::cmp::Ordering::Equal
    {
        return None;
    }
    let want = crate::upgrade::sel_lookup(&state.follow_sel, uuid)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| state.follow_bot_variant.clone());
    if !want.is_empty() && variant != want {
        return None;
    }
    // A bot that reports ready itself is only "back".
    Some(format!("{}|{}|back|{}|", state.follow_id, uuid, version))
}

/// The nick the config knows this bot by (the persisted 'n' key); empty if
/// none.
pub fn bot_nick_from_config(state: &HubState, uuid: &str) -> String {
    match state.bot_entry(uuid, "n") {
        Some(v) => roster_clean(v, MAX_NICK),
        None => String::new(),
    }
}

/// hub_build_tree(): the tree for the bots on THIS hub, in DFS pre-order.
///
/// Row shapes:
/// ```text
/// H|<depth>|<name>|<uuid>|<online>|<uptime>|<version>|<variant>
/// B|<depth>|<nick>|<uuid>|<version>|<server>|<uptime>|<variant>
/// D|<nick>|<uuid>|<last_seen>            (offline; always the tail)
/// ```
///
/// `<variant>` is the code base (c / rs), always the last field: a bot that
/// predates it splits a fixed field count and never looks past uptime or
/// version, so the extra field is invisible to it.
///
/// Depth plus pre-order is all a renderer needs to draw the connectors: a
/// node is the last child at its level when no later row shares its depth
/// before a shallower one appears.  The bot does the drawing so the glyphs
/// can change without a hub deploy.
///
/// Rooted at this hub because that is the vantage point the asking bot has:
/// its own hub first, its peer hubs beneath it, and every hub further out
/// beneath the hub that links to it (from the relayed gossip).  The same
/// network legitimately renders differently depending on which bot you ask.
pub fn build_tree(state: &HubState) -> String {
    let max_len = MAX_TREE_PAYLOAD;
    // <variant> is the code base (c / rs); after it comes <started>, the
    // node's absolute start time (0 = unknown), from which the bot works out
    // the uptime itself.  A bot that predates a field splits a fixed field
    // count and never looks past it.  The old uptime field is always 0: a
    // tree that says the same thing is then the same bytes, and an unchanged
    // tree is not pushed again (push_tree_to_bots).
    let mut out = format!(
        "H|0|{}|{}|1|0|{HUB_VERSION}|{HUB_UPDATE_VARIANT}|{}|{}\n",
        if state.hub_friendly_name.is_empty() {
            "hub"
        } else {
            &state.hub_friendly_name
        },
        if state.hub_uuid.is_empty() {
            "-"
        } else {
            &state.hub_uuid
        },
        state.hub_started,
        {
            let c = crate::update::cron_status();
            if c.is_empty() { "-".to_string() } else { c }
        }
    );
    if out.len() >= max_len {
        return String::new();
    }

    // Each bot once (uuid-keyed row deltas need unique rows): a superseded
    // session still open during a reconnect, or a moved bot a peer's roster
    // still reports, would list it twice.  Our own live session comes first.
    let mut listed: std::collections::HashSet<&str> = std::collections::HashSet::new();

    // Our own bots, from the live client list — never from a peer's report.
    for ci in state.bot_clients() {
        if max_len - out.len() <= TREE_ROW_MAX {
            break;
        }
        let c = &state.clients[ci];
        if c.superseded || !listed.insert(c.id.as_str()) {
            continue;
        }
        let nick = bot_nick_from_config(state, &c.id);
        out.push_str(&format!(
            "B|1|{}|{}|{}|{}|0|{}|{}|{}\n",
            if nick.is_empty() { "-" } else { &nick },
            c.id,
            if c.bot_version.is_empty() {
                "-"
            } else {
                &c.bot_version
            },
            if c.bot_server.is_empty() {
                "-"
            } else {
                &c.bot_server
            },
            if c.bot_variant.is_empty() {
                "-"
            } else {
                &c.bot_variant
            },
            c.bot_started,
            if c.bot_cron.is_empty() {
                "-"
            } else {
                &c.bot_cron
            }
        ));
    }

    // Walk the live mesh from linked direct peers before placing down peers.
    // A live alternate route takes priority over a down direct link.
    // Emitted depth-first below, as the renderer expects.
    struct TreeHub {
        uuid: String,
        name: String,
        online: bool,
        depth: i32,
        parent: Option<usize>,
    }
    let cap = MAX_MESH_HUBS + MAX_PEERS + 1;
    let mut th: Vec<TreeHub> = Vec::new();
    let placed = |th: &[TreeHub], u: &str| u == state.hub_uuid || th.iter().any(|t| t.uuid == u);
    for live in [true, false] {
        for peer in &state.peers {
            if th.len() >= cap {
                break;
            }
            if peer_is_linked(state, peer) != live
                || (!live && !peer.uuid.is_empty() && placed(&th, &peer.uuid))
            {
                continue;
            }
            th.push(TreeHub {
                uuid: if peer.uuid.is_empty() {
                    "-".to_string()
                } else {
                    peer.uuid.clone()
                },
                name: roster_clean(
                    if peer.friendly_name.is_empty() {
                        &peer.ip
                    } else {
                        &peer.friendly_name
                    },
                    64,
                ),
                online: live,
                depth: 1,
                parent: None,
            });
        }
        let mut i = 0;
        while i < th.len() && th.len() < cap {
            if th[i].online
                && th[i].depth < MAX_TREE_DEPTH
                && let Some(mi) = mesh_hub_find(state, &th[i].uuid)
            {
                for l in &state.mesh_hubs[mi].links {
                    if th.len() >= cap {
                        break;
                    }
                    if l.online != live || placed(&th, &l.uuid) {
                        continue;
                    }
                    let name = match mesh_hub_find(state, &l.uuid) {
                        Some(li) if !state.mesh_hubs[li].name.is_empty() => {
                            roster_clean(&state.mesh_hubs[li].name, 64)
                        }
                        _ => roster_clean(&l.name, 64),
                    };
                    let depth = th[i].depth + 1;
                    th.push(TreeHub {
                        uuid: l.uuid.clone(),
                        name,
                        online: l.online,
                        depth,
                        parent: Some(i),
                    });
                }
            }
            i += 1;
        }
    }

    // Depth-first emission: a hub, its bots, then its child hubs.
    let mut stack: Vec<usize> = (0..th.len())
        .rev()
        .filter(|&i| th[i].parent.is_none())
        .collect();
    while let Some(i) = stack.pop() {
        if max_len - out.len() <= TREE_ROW_MAX {
            break;
        }
        let t = &th[i];
        let puuid = if t.uuid == "-" { "" } else { t.uuid.as_str() };
        // Uptime / version / code base: from our own peer record for a direct
        // peer, else from the hub's own (relayed) gossip.
        let (mut started, mut ver, mut var) = (0i64, "", "");
        if let Some(p) = state
            .peers
            .iter()
            .find(|p| !puuid.is_empty() && p.uuid == puuid)
        {
            started = p.remote_started;
            ver = &p.remote_version;
            var = &p.remote_variant;
        }
        if let Some(mi) = if puuid.is_empty() {
            None
        } else {
            mesh_hub_find(state, puuid)
        } {
            let h = &state.mesh_hubs[mi];
            if started == 0 {
                started = h.started;
            }
            if ver.is_empty() {
                ver = &h.version;
            }
            if var.is_empty() {
                var = &h.variant;
            }
        }
        out.push_str(&format!(
            "H|{}|{}|{}|{}|0|{}|{}|{}|{}\n",
            t.depth,
            if t.name.is_empty() { "peer" } else { &t.name },
            if puuid.is_empty() { "-" } else { puuid },
            i32::from(t.online),
            if ver.is_empty() { "-" } else { ver },
            if var.is_empty() { "-" } else { var },
            started,
            state
                .mesh_hubs
                .iter()
                .find(|m| m.uuid == puuid && !m.cron.is_empty())
                .map_or("-", |m| m.cron.as_str())
        ));

        if !puuid.is_empty() {
            for e in state
                .roster
                .iter()
                .filter(|e| e.hub_uuid == puuid && !crate::presence2::hub_gone(state, puuid))
            {
                if max_len - out.len() <= TREE_ROW_MAX {
                    break;
                }
                if !listed.insert(e.bot_uuid.as_str()) {
                    continue;
                }
                out.push_str(&format!(
                    "B|{}|{}|{}|{}|{}|0|{}|{}|{}\n",
                    t.depth + 1,
                    if e.nick.is_empty() { "-" } else { &e.nick },
                    e.bot_uuid,
                    if e.version.is_empty() {
                        "-"
                    } else {
                        &e.version
                    },
                    if e.server.is_empty() { "-" } else { &e.server },
                    if e.variant.is_empty() {
                        "-"
                    } else {
                        &e.variant
                    },
                    e.connected_at,
                    if e.cron.is_empty() { "-" } else { &e.cron }
                ));
            }
        }
        for k in ((i + 1)..th.len()).rev() {
            if th[k].parent == Some(i) {
                stack.push(k);
            }
        }
    }

    // Bots the config knows but nobody currently reports.  'seen' is already
    // persisted and replicated, so this needs no new storage — it is the one
    // place the tree reads the config store, and it reads it read-only.
    for b in state.bots.iter().filter(|b| b.is_active) {
        if max_len - out.len() <= TREE_ROW_MAX {
            break;
        }
        let live = state
            .clients
            .iter()
            .any(|c| c.typ == ClientType::Bot && c.authenticated && c.id == b.uuid)
            || state
                .roster
                .iter()
                // HL1-5: B rows hide it too
                .any(|r| r.bot_uuid == b.uuid && !crate::presence2::hub_gone(state, &r.hub_uuid));
        if live {
            continue;
        }
        let mut last_seen = b.last_sync_time;
        let mut nick = String::new();
        for e in &b.entries {
            if e.key == "seen" {
                if e.timestamp > last_seen {
                    last_seen = e.timestamp;
                }
            } else if e.key == "n" {
                nick = roster_clean(&e.value, MAX_NICK);
            }
        }
        out.push_str(&format!(
            "D|{}|{}|{}\n",
            if nick.is_empty() { "-" } else { &nick },
            b.uuid,
            last_seen
        ));
    }
    out
}

/// Phase 5: FNV-1a 64 over the whole tree text — the hash in each row delta so
/// a bot that applied one can tell its tree matches ours and pull if not.
fn tree_fnv64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The uuid of a tree row, "" if malformed: field 3 of KIND|depth|name|uuid|...,
/// but field 2 of an offline row D|nick|uuid|last_seen (its field 3 is a time
/// offline bots share, which made deltas hit the wrong row).  The bots' row key
/// (ircbot bot_row_uuid, ircbot.rs tree_row_uuid) must match.
fn tree_row_uuid(line: &str) -> &str {
    let idx = if line.starts_with('D') { 2 } else { 3 };
    line.split('|').nth(idx).unwrap_or("")
}

/// Every row has a key and no key repeats: the rows a delta addresses by uuid
/// are then exactly one each (C `tree_rows_keyed`).
fn tree_rows_keyed<'a>(rows: &[&'a str]) -> Option<std::collections::HashSet<&'a str>> {
    let mut set = std::collections::HashSet::with_capacity(rows.len());
    for r in rows {
        let u = tree_row_uuid(r);
        if u.is_empty() || !set.insert(u) {
            return None;
        }
    }
    Some(set)
}

/// Build the row-delta from `oldt` to `newt`: `<fnvhex>\n`, a `-|uuid` for each
/// row gone and a `+|anchor|row` for each row added, moved or changed (anchor =
/// the uuid of the row it now follows, `^` at head: no uuid is `^`, while `-` is
/// the key of a hub whose uuid is not known yet).  None if it would not be
/// smaller than the whole tree, or either tree has a row without a key or two
/// rows with one key (then the caller sends the whole tree).
fn build_tree_delta(oldt: &str, newt: &str, fnv: u64) -> Option<String> {
    let oldr: Vec<&str> = oldt.lines().filter(|l| !l.is_empty()).collect();
    let newr: Vec<&str> = newt.lines().filter(|l| !l.is_empty()).collect();
    tree_rows_keyed(&oldr)?;
    let newk = tree_rows_keyed(&newr)?;
    let mut out = format!("{fnv:016x}\n");
    // The deletions, and `w` = the old rows that stay (in order).
    let mut w: Vec<&str> = Vec::with_capacity(newr.len());
    for ol in &oldr {
        let u = tree_row_uuid(ol);
        if newk.contains(u) {
            w.push(ol);
        } else {
            out.push_str(&format!("-|{u}\n"));
        }
    }
    // Replay the bot's apply on `w`: after step j, w[..=j] == newr[..=j].  A row
    // is skipped only when it already sits at position j, so a row left behind
    // by a moved neighbour is re-sent.
    for (j, nl) in newr.iter().enumerate() {
        if w.get(j) == Some(nl) {
            continue;
        }
        let anchor = if j == 0 {
            "^"
        } else {
            tree_row_uuid(newr[j - 1])
        };
        out.push_str(&format!("+|{anchor}|{nl}\n"));
        // rows before j are final, so the old copy of this row sits at j or later
        let u = tree_row_uuid(nl);
        if let Some(i) = w.iter().skip(j).position(|r| tree_row_uuid(r) == u) {
            w.remove(j + i);
        }
        w.insert(j.min(w.len()), nl);
    }
    if out.len() >= newt.len() {
        None
    } else {
        Some(out)
    }
}

/// The payload of a keepalive PING to client `ci`: "t|<fnv64hex>", the hash
/// of the tree the bot holds once all we sent has landed; and, to a 2.5.4+
/// bot, a second line "c|<sha256hex>", the hash of S, the config text it
/// holds once every config frame already written has applied (plan §4.3a
/// I5), so a bot holding anything else pulls a full config.  Each part is
/// left out when there is nothing to vouch for: not a bot, a frame of that
/// kind still queued (pings jump the queue), or the bot not current; "" when
/// both are.  As C `hub_bot_ping_payload`.
pub fn bot_ping_payload(state: &HubState, ci: usize) -> String {
    let c = &state.clients[ci];
    if c.typ != ClientType::Bot || !c.authenticated || c.superseded {
        return String::new();
    }
    let mut out = String::new();
    let queued = c.out_lanes.iter().any(|l| {
        l.msgs
            .iter()
            .any(|m| m.cmd == CMD_BOT_TREE || m.cmd == CMD_BOT_TREE_DELTA)
    });
    if !state.tree_last.is_empty()
        && c.tree_sent_valid
        && c.tree_sent_seq == state.tree_seq
        && !queued
    {
        out = format!("t|{:016x}", state.tree_last_fnv);
    }
    if c.cfg_base.is_some() && c.cfg_writing.is_none() && !c.cfg_queued && !c.cfg_owed {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("c|");
        for b in c.cfg_base_hash {
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

/// A bot owed a whole tree (a dropped tree frame, or it just connected): it
/// is pushed on the next tick, not left for the next change.
fn tree_owed(state: &HubState) -> bool {
    state
        .clients
        .iter()
        .any(|c| c.typ == ClientType::Bot && c.authenticated && !c.superseded && !c.tree_sent_valid)
}

/// Send bot `ci` the whole current tree (its own frame, coalesced).
fn send_whole_tree(state: &mut HubState, ci: usize, payload: &str, seq: u64) {
    let Some(mut m) = QueuedMsg::new(CMD_BOT_TREE, Lane::Bulk, payload.as_bytes()) else {
        return;
    };
    let coalesce = format!("{}|bot_tree|{}", state.hub_uuid, state.clients[ci].id);
    let lseq = state.next_lamport_seq();
    let hub_uuid = state.hub_uuid.clone();
    m.set_coalesce(&hub_uuid, lseq, &coalesce);
    let c = &mut state.clients[ci];
    c.tree_sent_valid = true;
    c.tree_sent_seq = seq;
    if !queue::enqueue(c, m) {
        c.tree_sent_valid = false;
        return;
    }
    crate::stats::tree_full(payload.len());
}

/// Push the assembled tree to every connected bot.  Phase 5: a bot already
/// holding the previous tree gets just the row delta to the new one; others
/// (new or lagging) get the whole tree.  On a quiet mesh the keepalive tree
/// hash (`bot_ping_payload`) keeps a bot's tree from looking stale.
fn push_tree_to_bots(state: &mut HubState) {
    // A superseded session is closing: no tree frames to it.
    let bots: Vec<usize> = state
        .bot_clients()
        .into_iter()
        .filter(|&ci| !state.clients[ci].superseded)
        .collect();
    if bots.is_empty() {
        return;
    }
    let payload = build_tree(state);
    if payload.is_empty() {
        return;
    }
    let fnv = tree_fnv64(&payload);
    let changed = state.tree_last.len() != payload.len()
        || fnv != state.tree_last_fnv
        || state.tree_last != payload;
    let old_seq = state.tree_seq;
    let new_seq = if changed { old_seq + 1 } else { old_seq };

    // One delta, shared by every bot holding the previous tree; the keepalive
    // hash checks that it landed.
    let delta = if changed && !state.tree_last.is_empty() {
        build_tree_delta(&state.tree_last, &payload, fnv)
    } else {
        None
    };

    for ci in bots {
        let current =
            state.clients[ci].tree_sent_valid && state.clients[ci].tree_sent_seq == old_seq;
        if !changed && current {
            continue; // already up to date
        }
        let m = if changed && current {
            delta
                .as_deref()
                .and_then(|d| QueuedMsg::new(CMD_BOT_TREE_DELTA, Lane::Bulk, d.as_bytes()))
        } else {
            None
        };
        match m {
            Some(m) => {
                let dlen = m.len();
                let c = &mut state.clients[ci];
                c.tree_sent_valid = true;
                c.tree_sent_seq = new_seq;
                if !queue::enqueue(c, m) {
                    c.tree_sent_valid = false;
                } else {
                    crate::stats::tree_delta(dlen, payload.len());
                }
            }
            None => send_whole_tree(state, ci, &payload, new_seq),
        }
    }

    if changed {
        state.tree_last = payload;
        state.tree_last_fnv = fnv;
        state.tree_seq = new_seq;
    }
}

/// A bot applied a delta whose hash did not match: send it the whole tree, at
/// most once per TREE_PULL_MIN_GAP; one inside the gap is held and served by
/// presence_tick when the gap ends (C `hub_tree_pull`).
pub fn tree_pull(state: &mut HubState, ci: usize) {
    let t = now();
    let c = &mut state.clients[ci];
    if c.tree_pull_at != 0 && t - c.tree_pull_at < TREE_PULL_MIN_GAP {
        c.tree_pull_due = true;
        return;
    }
    c.tree_pull_due = false;
    c.tree_pull_at = t;
    crate::stats::tree_pull();
    if state.tree_last.is_empty() {
        state.clients[ci].tree_sent_valid = false;
        state.tree_dirty = true;
        return;
    }
    let payload = state.tree_last.clone();
    let seq = state.tree_seq;
    send_whole_tree(state, ci, &payload, seq);
}

/// hub_presence_tick(): drives both halves on the maintenance clock.
/// Presence v2 (`presence2::tick`) carries this hub's own connected bots to
/// the peers, and this pushes a refreshed tree down to the bots when the
/// roster changed (a bot that missed a frame converges through the
/// keepalive tree hash, one that connected between changes through
/// `tree_owed`).
pub fn presence_tick(state: &mut HubState, now_ts: i64) {
    if state.hub_started == 0 {
        state.hub_started = now_ts;
    }

    roster_expire(state, now_ts);
    crate::presence2::tick(state); // presence v2 records, reachability (phase 1)

    // A peer link that came up or went down is news for everyone's tree (the
    // presence v2 items carry it within P2_DREFRESH_MS).
    let mut mask = 0u32;
    for (p, peer) in state.peers.iter().enumerate().take(MAX_PEERS) {
        if peer_is_linked(state, peer) {
            mask |= 1 << p;
        }
    }
    if mask != state.link_mask {
        // A link went down: see SYNC_RESYNC_AFTER_LINK_LOSS.
        if state.link_mask & !mask != 0 {
            state.resync_due_at = now_ts + SYNC_RESYNC_AFTER_LINK_LOSS;
        }
        state.link_mask = mask;
        state.tree_dirty = true;
    }
    if state.resync_due_at != 0 && now_ts >= state.resync_due_at {
        state.resync_due_at = 0;
        crate::mesh::request_sync_from_peers(state);
    }

    // Pulls held by the TREE_PULL_MIN_GAP throttle, once the gap is over.
    for ci in 0..state.clients.len() {
        let c = &state.clients[ci];
        if c.tree_pull_due && now_ts - c.tree_pull_at >= TREE_PULL_MIN_GAP {
            tree_pull(state, ci);
        }
    }

    // Push on change (only to bots whose tree it changes).  Changes are
    // coalesced (see BOT_TREE_COALESCE): under churn every peer's gossip round
    // re-rendered the tree for every bot, O(hubs x bots) 10 KB frames a minute.
    let gap = if state.tree_dirty_local {
        BOT_TREE_COALESCE_LOCAL
    } else {
        BOT_TREE_COALESCE
    };
    let due = state.tree_dirty && now_ts - state.last_tree_change_push >= gap;
    // A bot owed a whole tree gets it now (a dropped frame used to wait for
    // the next change).
    if !due && tree_owed(state) {
        push_tree_to_bots(state);
        return;
    }
    if due {
        state.tree_dirty = false;
        state.tree_dirty_local = false;
        state.last_tree_change_push = now_ts;
        push_tree_to_bots(state);
    }
}

/// The `seen`/nick lookup the offline tail of the tree uses, exported for the
/// admin listing that shows the same value.
pub fn bot_last_seen(state: &HubState, uuid: &str) -> i64 {
    let Some(b) = state.bots.iter().find(|b| b.uuid == uuid) else {
        return 0;
    };
    let mut last = b.last_sync_time;
    if let Some(e) = b.entry("seen")
        && e.timestamp > last
    {
        last = e.timestamp;
    }
    last
}

/// Re-exported so the admin path can register a bot without importing
/// `storage` itself.
pub fn note_seen(state: &mut HubState, uuid: &str, ts: i64) {
    storage::update_entry(state, uuid, "seen", "", "", "", ts);
}

#[cfg(test)]
mod tests {
    #[test]
    fn link_counter_reads_the_full_u64_range() {
        for v in [0, 1, i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX] {
            assert_eq!(p2_body_u64(&v.to_string()), Some(v));
        }
        for bad in [
            "",
            "+1",
            "-1",
            " 1",
            "1 ",
            "18446744073709551616",
            "0x10",
            "1e3",
        ] {
            assert_eq!(p2_body_u64(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cron_only_change_marks_tree_dirty() {
        let mut state = HubState::new();
        let mut row = BotRoster {
            hub_uuid: "remote".into(),
            bot_uuid: "bot".into(),
            cron: "off".into(),
            ..Default::default()
        };
        roster_upsert(&mut state, row.clone());
        state.tree_dirty = false;
        roster_upsert(&mut state, row.clone());
        assert!(!state.tree_dirty);
        row.cron = "on".into();
        roster_upsert(&mut state, row);
        assert!(state.tree_dirty);
    }

    #[test]
    fn follower_ok_needs_the_right_build() {
        let mut s = HubState::new();
        assert_eq!(follower_presence_ok(&s, "b", "2.4.5", "rs"), None);
        s.follow_id = "r1".to_string();
        s.follow_target = "2.4.5".to_string();
        assert!(follower_presence_ok(&s, "b", "2.4.5", "rs").is_some());
        assert_eq!(follower_presence_ok(&s, "b", "2.4.4", "rs"), None);
        // The run's bot variant.
        s.follow_bot_variant = "c".to_string();
        assert_eq!(follower_presence_ok(&s, "b", "2.4.5", "rs"), None);
        assert!(follower_presence_ok(&s, "b", "2.4.5", "c").is_some());
        // A per-bot "=v" in the selection wins over the run's.
        s.follow_sel = "b=rs,x=c".to_string();
        assert!(follower_presence_ok(&s, "b", "2.4.5", "rs").is_some());
        assert_eq!(follower_presence_ok(&s, "b", "2.4.5", "c"), None);
        // Listed without a variant: the run's applies.
        s.follow_sel = "b".to_string();
        assert!(follower_presence_ok(&s, "b", "2.4.5", "c").is_some());
        // Addendum A1: a bot's report is "back"; its own "ok" finishes it.
        let p = follower_presence_ok(&s, "b", "2.4.5", "c").unwrap();
        assert_eq!(p, "r1|b|back|2.4.5|");
    }

    use super::*;

    #[test]
    fn tree_change_pushes_are_coalesced() {
        let mut s = HubState::new();
        s.hub_uuid = "me".into();
        let now_ts = now();
        s.hub_started = now_ts;
        // Mesh news inside the gap waits; the flag is held, not dropped.
        s.last_tree_change_push = now_ts - 5;
        roster_mark_dirty(&mut s, false);
        presence_tick(&mut s, now_ts);
        assert!(s.tree_dirty, "mesh news inside BOT_TREE_COALESCE waits");
        // A change to one of our own bots goes out on the short gap, and
        // carries the held mesh news with it.
        roster_mark_dirty(&mut s, true);
        presence_tick(&mut s, now_ts);
        assert!(!s.tree_dirty && !s.tree_dirty_local);
        assert_eq!(s.last_tree_change_push, now_ts);
        // Past the gap, mesh news is pushed at once (leading edge).
        s.last_tree_change_push = now_ts - BOT_TREE_COALESCE;
        roster_mark_dirty(&mut s, false);
        presence_tick(&mut s, now_ts);
        assert!(!s.tree_dirty);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot model a real TCP socket")]
    fn tree_hangs_hubs_beyond_the_peers_at_their_hop_distance() {
        // me - mid (direct peer, linked) - far (mid's peer) - gone (far's
        // peer, link down).
        let mut s = HubState::new();
        s.hub_uuid = "me".into();
        s.hub_friendly_name = "Me".into();
        s.peers.push(crate::state::PeerConfig {
            uuid: "mid".into(),
            friendly_name: "Mid".into(),
            ..Default::default()
        });
        s.mesh_hubs.push(MeshHub {
            uuid: "mid".into(),
            name: "Mid".into(),
            links: vec![
                MeshLink {
                    uuid: "me".into(),
                    name: "Me".into(),
                    online: true,
                },
                MeshLink {
                    uuid: "far".into(),
                    name: "Far".into(),
                    online: true,
                },
            ],
            ..MeshHub::default()
        });
        s.mesh_hubs.push(MeshHub {
            uuid: "far".into(),
            name: "Far".into(),
            links: vec![MeshLink {
                uuid: "gone".into(),
                name: "Gone".into(),
                online: false,
            }],
            ..MeshHub::default()
        });
        s.roster.push(BotRoster {
            hub_uuid: "far".into(),
            bot_uuid: "b1".into(),
            nick: "farbot".into(),
            ..Default::default()
        });
        // Without a live link to mid nothing past it is walked...
        let tree = build_tree(&s);
        assert!(tree.contains("H|1|Mid|mid|0|"));
        assert!(!tree.contains("|far|"));
        // ...but a hub reached through a linked peer is placed under it, one
        // level deeper, with its bots one deeper still.  A hub reported only
        // through a down link is hung under its reporter, unlinked.
        s.peers[0].fd = 7;
        let mut c = crate::state::HubClient::new_detached(7, "127.0.0.1", MAX_BUFFER);
        c.typ = ClientType::Hub;
        c.authenticated = true;
        s.clients.push(c);
        let tree = build_tree(&s);
        let rows: Vec<&str> = tree.lines().collect();
        assert!(rows[1].starts_with("H|1|Mid|mid|1|"), "{tree}");
        assert!(rows[2].starts_with("H|2|Far|far|1|"), "{tree}");
        assert!(rows[3].starts_with("B|3|farbot|b1|"), "{tree}");
        assert!(rows[4].starts_with("H|3|Gone|gone|0|"), "{tree}");

        // A down direct link to Far must leave the live route through Mid
        // available. That alternate route also reaches Far's neighbor.
        s.peers.insert(
            0,
            crate::state::PeerConfig {
                uuid: "far".into(),
                friendly_name: "Far".into(),
                fd: -1,
                ..Default::default()
            },
        );
        s.mesh_hubs[1].links[0].online = true;
        for _ in 0..2 {
            let tree = build_tree(&s);
            let rows: Vec<_> = tree.lines().collect();
            assert!(rows[2].starts_with("H|2|Far|far|1|"), "{tree}");
            assert!(rows[3].starts_with("B|3|farbot|b1|"), "{tree}");
            assert!(rows[4].starts_with("H|3|Gone|gone|1|"), "{tree}");
            s.peers.reverse();
        }
    }

    #[test]
    fn roster_clean_drops_separators_and_controls() {
        assert_eq!(roster_clean("ok", 32), "ok");
        assert_eq!(roster_clean("a|b", 32), "ab");
        assert_eq!(roster_clean("a\r\nb", 32), "ab");
        assert_eq!(roster_clean("a\u{7f}b", 32), "ab");
        // cap is the C buffer size, so cap-1 bytes survive.
        assert_eq!(roster_clean("abcdef", 4), "abc");
    }

    fn row(hub: &str, bot: &str, since: i64) -> BotRoster {
        BotRoster {
            hub_uuid: hub.into(),
            bot_uuid: bot.into(),
            link_since: since,
            reported_at: now(),
            ..Default::default()
        }
    }

    #[test]
    fn a_bot_that_moved_hubs_is_shown_on_the_new_one_only() {
        let mut s = HubState::new();
        s.roster.push(row("old", "b", 100));
        roster_upsert(&mut s, row("new", "b", 200));
        assert_eq!(s.roster.len(), 1);
        assert_eq!(s.roster[0].hub_uuid, "new");
        // A late report from where it was does not reinsert the old link.
        roster_upsert(&mut s, row("old", "b", 100));
        assert_eq!(s.roster.len(), 1);
        assert_eq!(s.roster[0].hub_uuid, "new");
        // Unknown link times keep today's behaviour.
        roster_upsert(&mut s, row("third", "b", 0));
        assert!(s.roster.iter().any(|e| e.hub_uuid == "third"));
        roster_evict_moved(&mut s, "b", "me", 0, 0);
        assert!(
            s.roster.is_empty(),
            "linked here now: every other entry goes"
        );
    }

    #[test]
    fn late_report_with_higher_clock_loses_to_link_counter_in_either_tree_order() {
        let mut s = HubState::new();
        let mut old = row("old", "b", 300);
        old.link_ord = 1;
        let mut new = row("new", "b", 200);
        new.link_ord = 2;
        s.hub_uuid = "me".into();
        for (uuid, fd) in [("old", 7), ("new", 8)] {
            s.peers.push(crate::state::PeerConfig {
                uuid: uuid.into(),
                friendly_name: uuid.into(),
                fd,
                ..Default::default()
            });
            let mut c = crate::state::HubClient::new_detached(fd, "127.0.0.1", MAX_BUFFER);
            c.typ = ClientType::Hub;
            c.authenticated = true;
            s.clients.push(c);
        }
        roster_upsert(&mut s, old.clone());
        roster_upsert(&mut s, new);
        roster_upsert(&mut s, old);
        assert_eq!(s.roster.len(), 1);
        for _ in 0..2 {
            let tree = build_tree(&s);
            let lines: Vec<_> = tree.lines().collect();
            let bot = lines.iter().position(|row| row.starts_with("B|")).unwrap();
            assert!(lines[bot - 1].starts_with("H|1|new|new|1|"), "{tree}");
            s.peers.reverse();
        }
    }

    #[test]
    fn roster_expire_drops_stale_and_keeps_fresh() {
        let mut s = HubState::new();
        let t = now();
        s.roster.push(BotRoster {
            hub_uuid: "h1".into(),
            bot_uuid: "b1".into(),
            reported_at: t - BOT_ROSTER_TTL - 1,
            ..Default::default()
        });
        s.roster.push(BotRoster {
            hub_uuid: "h1".into(),
            bot_uuid: "b2".into(),
            reported_at: t,
            ..Default::default()
        });
        roster_expire(&mut s, t);
        assert_eq!(s.roster.len(), 1);
        assert_eq!(s.roster[0].bot_uuid, "b2");
        assert!(s.tree_dirty);
    }

    #[test]
    fn tree_lists_offline_bots_in_the_tail() {
        let mut s = HubState::new();
        s.hub_uuid = "me".into();
        s.hub_friendly_name = "Me".into();
        s.hub_started = 1_700_000_000;
        storage::update_entry(&mut s, "bot-1", "n", "offbot", "", "", 100);
        storage::update_entry(&mut s, "bot-1", "seen", "", "", "", 4242);
        let tree = build_tree(&s);
        let lines: Vec<&str> = tree.lines().collect();
        // The start time is absolute and the old uptime field 0: the same
        // tree built later is the same bytes.
        assert_eq!(
            lines[0],
            format!("H|0|Me|me|1|0|{HUB_VERSION}|{HUB_UPDATE_VARIANT}|1700000000|-")
        );
        assert_eq!(lines[1], "D|offbot|bot-1|4242");
    }

    /// The bots' apply (ircbot hub_client_process_tree_delta): `-|uuid` drops
    /// a row, `+|anchor|row` replaces one after its anchor, `^` = head.
    fn apply_delta(raw: &str, delta: &str) -> (String, u64) {
        let mut lines = delta.split('\n');
        let want = u64::from_str_radix(lines.next().unwrap(), 16).unwrap();
        let mut rows: Vec<String> = raw.lines().map(str::to_string).collect();
        for op in lines.filter(|l| !l.is_empty()) {
            if let Some(u) = op.strip_prefix("-|") {
                rows.retain(|r| super::tree_row_uuid(r) != u);
            } else if let Some((anchor, row)) =
                op.strip_prefix("+|").and_then(|r| r.split_once('|'))
            {
                rows.retain(|r| super::tree_row_uuid(r) != super::tree_row_uuid(row));
                let pos = if anchor == "^" {
                    0
                } else {
                    rows.iter()
                        .position(|r| super::tree_row_uuid(r) == anchor)
                        .map_or(rows.len(), |i| i + 1)
                };
                rows.insert(pos, row.to_string());
            }
        }
        (rows.iter().map(|r| format!("{r}\n")).collect(), want)
    }

    #[test]
    fn tree_delta_replays_to_the_new_tree() {
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rnd = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let (mut applied, mut whole) = (0, 0);
        // Miri runs each round ~1000x slower: fewer rounds, same paths
        let rounds = if cfg!(miri) { 150 } else { 2000 };
        for _ in 0..rounds {
            // old: up to 40 unique keys, one of them maybe the unknown-uuid `-`
            let mut rows: Vec<String> = Vec::new();
            for k in 0..(5 + rnd(35)) {
                let u = if k == 0 && rnd(3) == 0 {
                    "-".to_string()
                } else {
                    format!("u{k}")
                };
                rows.push(match rnd(3) {
                    0 => format!("D|n|{u}|{}", rnd(4)),
                    1 => format!("H|{}|nm|{u}|1", rnd(3)),
                    _ => format!("B|{}|nm|{u}|0", rnd(3)),
                });
            }
            let oldt: String = rows.iter().map(|r| format!("{r}\n")).collect();
            for _ in 0..(1 + rnd(4)) {
                match rnd(4) {
                    0 if !rows.is_empty() => {
                        let i = rnd(rows.len());
                        rows.remove(i);
                    }
                    1 if !rows.is_empty() => {
                        let r = rows.remove(rnd(rows.len()));
                        let i = rnd(rows.len() + 1);
                        rows.insert(i, r);
                    }
                    2 if !rows.is_empty() => {
                        let i = rnd(rows.len());
                        rows[i].push('x');
                    }
                    _ => {
                        let i = rnd(rows.len() + 1);
                        rows.insert(i, format!("B|1|nm|new{}|0|padding", rnd(1000)));
                    }
                }
            }
            let newt: String = rows.iter().map(|r| format!("{r}\n")).collect();
            let fnv = super::tree_fnv64(&newt);
            match super::build_tree_delta(&oldt, &newt, fnv) {
                Some(d) => {
                    assert_eq!(
                        apply_delta(&oldt, &d),
                        (newt.clone(), fnv),
                        "{oldt}->{newt}: {d}"
                    );
                    applied += 1;
                }
                None => whole += 1,
            }
        }
        assert!(applied > rounds / 2, "applied {applied}, whole {whole}");
        // Two rows with one key, or a row with none: the whole tree instead.
        assert!(super::build_tree_delta("H|1|a|-|1\n", "H|1|a|-|1\nH|1|b|-|1\n", 0).is_none());
        assert!(super::build_tree_delta("H|1|a|u|1\n", "H|1|a|u|1\nB|1|x\n", 0).is_none());
    }
}
