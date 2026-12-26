//! Cross-hub request routing (hub_logic.c): the channel-access requests
//! (op / unban / invite / key) a bot makes, answered by the election.
//!
//! A request carries an id; the second sighting of an id is dropped via the
//! shared `seen_forwards` LRU ring — which is what keeps a mesh of hubs from
//! turning one request into a broadcast storm.

use crate::consts::*;
use crate::cstr::{now, trunc_string};
use crate::state::{ClientType, HubState};
use crate::{auth, client, crypto, mesh, queue};

// ---------------------------------------------------------------------------
// Shared request-id plumbing
// ---------------------------------------------------------------------------

/// generate_request_id(): "xxxxxxxx-xxxx-xxxx" from 8 random bytes.
pub fn generate_request_id() -> String {
    // Fail-secure (hardening F2): "0000…" for every id made the seen-rings
    // drop real requests as repeats.  Stop, like C (and C's uuid): with no RNG
    // no frame can be sealed either; cron's keepalive restarts the hub.
    let Some(h) = crypto::random_hex(8) else {
        crate::hlog_error!("[HUB] RAND_bytes failed for a request id; stopping\n");
        std::process::abort();
    };
    format!("{}-{}-{}", &h[0..8], &h[8..12], &h[12..16])
}

/// op_forward_seen_check_and_add(): true when this id was already processed
/// (the caller drops the packet); false the first time, inserting it into the
/// LRU ring.
///
/// This is the primary defence against infinite re-broadcast storms: each hub
/// processes a given request at most once, regardless of how many peers flood
/// copies of it back.
pub fn forward_seen_check_and_add(state: &mut HubState, request_id: &str) -> bool {
    // HL3-9 (review 2026-12-13): a 64-bit hash of the id beside each entry,
    // so the scan compares integers and the strings only on a hash match.
    let h = request_id.bytes().fold(14695981039346656037u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(1099511628211)
    });
    if state
        .seen_forwards
        .iter()
        .any(|e| e.id_hash == h && !e.request_id.is_empty() && e.request_id == request_id)
    {
        return true;
    }
    let slot = state.seen_forward_head;
    state.seen_forwards[slot].request_id = trunc_string(request_id, SEEN_FORWARD_ID_MAX);
    state.seen_forwards[slot].seen_at = now();
    state.seen_forwards[slot].id_hash = h;
    state.seen_forward_head = (slot + 1) % MAX_SEEN_FORWARD_IDS;
    false
}

/// The requesting bot's stored hostmask ('h'), or empty.
fn requester_hostmask(state: &HubState, uuid: &str) -> String {
    state
        .bot_entry(uuid, "h")
        .map(|v| trunc_string(v, MAX_MASK_LEN))
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Channel-access requests (unban / invite / key)
// ---------------------------------------------------------------------------

/// A bot's own request: unban / invite / key / op.
pub(crate) fn chan_kind_valid(kind: &str) -> bool {
    matches!(kind, "unban" | "invite" | "key" | "op")
}

/// The answer to a bot's own request (rid set): CMD_USER_CHAN_RESULT
/// rid|ok|detail, rid|none|detail or rid|denied|detail.
fn chan_own_answer(state: &mut HubState, ci: usize, rid: &str, status: &str, detail: &str) {
    if rid.is_empty() {
        return;
    }
    let mut res = zeroize::Zeroizing::new(String::with_capacity(255));
    for field in [rid, "|", status, "|", detail] {
        let prefix = crate::cstr::trunc(field, 256 - res.len());
        res.push_str(prefix);
        if prefix.len() < field.len() {
            break;
        }
    }
    crate::client::send_cmd_to_bot(&mut state.clients[ci], CMD_USER_CHAN_RESULT, &res);
}

/// add_pending_chan_request(): reuse a slot whose reply never came rather
/// than filling the table.
pub(crate) fn add_pending_chan_request(
    state: &mut HubState,
    request_id: &str,
    requester_uuid: &str,
    kind: &str,
    channel: &str,
    origin_fd: i32,
) -> bool {
    let t = now();
    let origin_serial = state.fd_conn_serial(origin_fd);
    for p in state.pending_chan_requests.iter_mut() {
        if p.active && t - p.timestamp > CHAN_REQUEST_TIMEOUT {
            p.active = false;
        }
        if !p.active {
            p.request_id = trunc_string(request_id, 64);
            p.requester_uuid = trunc_string(requester_uuid, 64);
            p.kind = trunc_string(kind, 8);
            p.channel = trunc_string(channel, MAX_CHAN);
            p.origin_fd = origin_fd;
            p.origin_serial = origin_serial;
            p.timestamp = t;
            p.active = true;
            return true;
        }
    }
    false
}

fn find_pending_chan_request(state: &HubState, request_id: &str) -> Option<usize> {
    state.pending_chan_requests.iter().position(|p| {
        p.active
            && p.request_id == request_id
            && now().saturating_sub(p.timestamp) <= CHAN_REQUEST_TIMEOUT
    })
}

/// process_chan_request(): a local bot asking the mesh to let it back in.
///
/// The payload is only `kind|channel|rid`; everything that could be forged — the
/// requester's nick and hostmask — is resolved here from the authenticated
/// bot's own records, so a bot can neither request an unban for a mask that
/// is not its own nor have a third party invited.
pub fn process_chan_request(state: &mut HubState, ci: usize, payload: &str) {
    // Payload from a bot: `kind|channel|rid`, the rid naming the answer
    // (2.5.5: every request carries one; the 2-field form of older bots is
    // gone with the floor).  Everything that could be forged is resolved
    // here from the authenticated bot's own records.
    let id = state.clients[ci].id.clone();
    let nf = crate::admin::mf_field_count(payload);
    let f = |i: usize, cap: usize| crate::admin::wire_field(payload, i, cap);
    let parsed = match (nf, f(0, 8), f(1, MAX_CHAN), f(2, USER_CHAN_RID_MAX + 1)) {
        (3, Some(k), Some(c), Some(r)) if chan_kind_valid(&k) => Some((k, c, r)),
        _ => None,
    };
    let Some((kind, channel, rid)) = parsed else {
        crate::hlog_warning!(
            "[HUB] Invalid CHAN_REQUEST payload from {id}\n",
            id = state.who_client(ci)
        );
        return;
    };
    if rid.is_empty() {
        crate::hlog_warning!(
            "[HUB] CHAN_REQUEST {kind} from {id} without a request id\n",
            id = state.who_client(ci)
        );
        return;
    }
    if !rid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        crate::hlog_warning!(
            "[HUB] CHAN_REQUEST from {id}: bad request id\n",
            id = state.who_client(ci)
        );
        return;
    }
    if (!channel.starts_with('#') && !channel.starts_with('&'))
        || channel.contains(' ')
        || channel.contains(',')
    {
        crate::hlog_warning!(
            "[HUB] CHAN_REQUEST from {id} for non-channel '{channel}'\n",
            id = state.who_client(ci)
        );
        chan_own_answer(state, ci, &rid, "denied", "not a channel");
        return;
    }
    // As process_user_chan_request: a channel the network does not manage has
    // no bot to serve it, so no election is flooded for it (review HL4-7).
    if crate::storage::chan_live(state, &channel).is_none() {
        crate::hlog_warning!(
            "[HUB] CHAN_REQUEST {kind} from {id} for unmanaged channel {channel}\n",
            id = state.who_client(ci)
        );
        chan_own_answer(state, ci, &rid, "denied", "not a managed channel");
        return;
    }

    let nick = state
        .bot_entry(&id, "n")
        .map(|v| trunc_string(v, ESC_NICK_MAX))
        .unwrap_or_default();
    let hostmask = requester_hostmask(state, &id);

    // An unban can only be matched against a mask, an invite only sent to a
    // nick.  Without them the request is unserviceable, so say so rather than
    // flooding the mesh with something no bot can act on.
    if kind == "unban" && hostmask.is_empty() {
        crate::hlog_warning!(
            "[HUB] No hostmask for {id} — cannot service unban for {channel}\n",
            id = state.who_client(ci)
        );
        chan_own_answer(state, ci, &rid, "none", "no hostmask on file");
        return;
    }
    if (kind == "invite" || kind == "op") && nick.is_empty() {
        crate::hlog_warning!(
            "[HUB] No nick for {id} — cannot service {kind} for {channel}\n",
            id = state.who_client(ci)
        );
        chan_own_answer(state, ci, &rid, "none", "no nick on file");
        return;
    }

    crate::hlog_info!(
        "[HUB] CHAN_REQUEST {kind} from {id} for {channel}\n",
        id = state.who_client(ci)
    );
    // Own op, every hub new enough: one election serves every local bot that
    // asks within CHAN_ELECT_BATCH_WAIT s (a new channel: all of them).
    if kind == "op" && crate::elect::batch_wanted(state) {
        if !crate::elect::batch_join(state, ci, &channel, &nick, &hostmask, &rid) {
            chan_own_answer(
                state,
                ci,
                &rid,
                "none",
                "too many channel requests in flight",
            );
        }
        return;
    }

    // One bot answers it (CMD_CHAN_PROBE).
    let Some(ei) = crate::elect::start(state, &kind, &channel, &id, &nick, &hostmask, None) else {
        chan_own_answer(
            state,
            ci,
            &rid,
            "none",
            "too many channel requests in flight",
        );
        return;
    };
    let (fd, serial) = (state.clients[ci].fd, state.clients[ci].conn_serial);
    let e = &mut state.chan_elections[ei];
    e.reply_fd = fd;
    e.reply_serial = serial;
    e.reply_own = true;
    e.reply_rid = rid;
}

/// process_chan_reply(): a bot answering a request (today only `key`).  Route
/// it to the requester if it is ours, otherwise back down the peer fd the
/// request arrived on.
/// HL4-2: a `key` answer must come from the party the election handed the
/// action to.  An election that is gone (expired) binds nothing: the pending
/// request is then the only gate, as before.
fn chan_reply_bound(state: &HubState, ci: usize, id: &str) -> bool {
    use crate::state::ChanElectPhase;
    let Some(ei) = crate::elect::find(state, id) else {
        return true;
    };
    let e = &state.chan_elections[ei];
    let c = &state.clients[ci];
    match c.typ {
        ClientType::Bot => e.phase == ChanElectPhase::LocalDo && e.doing == c.id,
        ClientType::Hub => {
            if !e.origin {
                // a relay: never the link the question came down
                return !(c.fd == e.from_fd && c.conn_serial == e.from_serial);
            }
            e.phase == ChanElectPhase::MeshDo
                && e.hubs
                    .iter()
                    .any(|h| h.uuid == e.doing && h.fd == c.fd && h.serial == c.conn_serial)
        }
        _ => false,
    }
}

/// The key may itself contain pipes. Borrow the tail without copying it.
fn reply_fields(payload: &str) -> Option<(&str, &str, &str)> {
    if payload.len() >= MAX_BUFFER {
        return None;
    }
    let mut fields = payload.splitn(5, '|');
    let (rid, kind, channel, status, data) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    for (field, cap) in [(rid, 64), (kind, 8), (channel, MAX_CHAN), (status, 16)] {
        if field.is_empty() || field.len() >= cap {
            return None;
        }
    }
    if kind == "key" && status == "ok" && data.is_empty() {
        return None;
    }
    Some((rid, kind, channel))
}
pub fn process_chan_reply(state: &mut HubState, ci: usize, payload: &str) {
    let id = state.clients[ci].id.clone();
    let Some((request_id, kind, channel)) = reply_fields(payload) else {
        return;
    };
    let Some(pi) = find_pending_chan_request(state, request_id) else {
        // Late or duplicate answer — the first one already went home.
        crate::hlog_warning!(
            "[HUB] CHAN_REPLY (id:{request_id}) from {id} matches no pending request\n",
            id = state.who_client(ci)
        );
        return;
    };
    // Bind the answer to what was actually asked: holding a request id must
    // not let a bot hand the requester a key for some other channel.
    let (req_kind, req_chan, req_uuid, origin_fd, origin_serial) = {
        let p = &state.pending_chan_requests[pi];
        (
            p.kind.clone(),
            p.channel.clone(),
            p.requester_uuid.clone(),
            p.origin_fd,
            p.origin_serial,
        )
    };
    if req_kind != kind || !req_chan.eq_ignore_ascii_case(channel) {
        crate::hlog_warning!(
            "[HUB] CHAN_REPLY (id:{request_id}) from {id} answers {kind}/{channel} but the request was {req_kind}/{req_chan} — dropped\n",
            id = state.who_client(ci)
        );
        return;
    }
    // A bot answering its own request tells us nothing.
    if id == req_uuid {
        return;
    }
    if !chan_reply_bound(state, ci, request_id) {
        crate::hlog_warning!(
            "[HUB] CHAN_REPLY (id:{request_id}) from {id} is not the elected answerer — dropped\n",
            id = state.who_client(ci)
        );
        return;
    }

    if origin_fd == -1 {
        match state.bot_client(&req_uuid) {
            Some(ti)
                if client::send_cmd_to_bot(&mut state.clients[ti], CMD_CHAN_REPLY, payload) =>
            {
                crate::hlog_info!(
                    "[HUB] CHAN_REPLY {kind} for {channel} delivered to {req_uuid}\n",
                    req_uuid = state.who('b', &req_uuid)
                );
            }
            _ => crate::hlog_warning!(
                "[HUB] CHAN_REPLY {kind} for {channel} undeliverable to {req_uuid}\n",
                req_uuid = state.who('b', &req_uuid)
            ),
        }
    } else if let Some(i) = state.client_by_fd_serial(origin_fd, origin_serial)
        && state.clients[i].typ == ClientType::Hub
        && state.clients[i].authenticated
    {
        let fd = state.clients[i].fd;
        if queue::send_urgent(&mut state.clients[i], CMD_CHAN_FWD_REPLY, payload) {
            crate::hlog_debug!(
                "[HUB] CHAN_REPLY {kind} for {channel} sent back as CHAN_FWD_REPLY to peer fd={fd}\n"
            );
        } else {
            crate::hlog_warning!("[HUB] URGENT queue full routing CHAN_REPLY to peer fd={fd}\n");
            auth::disconnect_client(state, i);
        }
    }

    if let Some(pi) = find_pending_chan_request(state, request_id) {
        state.pending_chan_requests[pi].active = false;
    }
}

/// process_forward_chan_reply(): route a peer's reply on toward its origin.
pub fn process_forward_chan_reply(state: &mut HubState, ci: usize, payload: &str) {
    let fd = state.clients[ci].fd;
    let Some((request_id, kind, channel)) = reply_fields(payload) else {
        return;
    };
    let Some(pi) = find_pending_chan_request(state, request_id) else {
        return;
    };
    let p = &state.pending_chan_requests[pi];
    if kind != p.kind || !channel.eq_ignore_ascii_case(&p.channel) {
        return;
    }
    if !chan_reply_bound(state, ci, request_id) {
        return;
    }
    let (origin_fd, origin_serial, req_uuid) = {
        let p = &state.pending_chan_requests[pi];
        (p.origin_fd, p.origin_serial, p.requester_uuid.clone())
    };

    if origin_fd == -1 {
        if let Some(ti) = state.bot_client(&req_uuid) {
            client::send_cmd_to_bot(&mut state.clients[ti], CMD_CHAN_REPLY, payload);
            crate::hlog_debug!(
                "[HUB] CHAN_FWD_REPLY (id:{request_id}) from peer fd={fd} delivered to {req_uuid}\n",
                req_uuid = state.who('b', &req_uuid)
            );
        }
    } else if let Some(i) = state.client_by_fd_serial(origin_fd, origin_serial)
        && state.clients[i].typ == ClientType::Hub
        && state.clients[i].authenticated
    {
        let peer_fd = state.clients[i].fd;
        if !queue::send_urgent(&mut state.clients[i], CMD_CHAN_FWD_REPLY, payload) {
            auth::disconnect_client(state, i);
        } else {
            crate::hlog_debug!(
                "[HUB] CHAN_FWD_REPLY (id:{request_id}) relayed on toward its origin (peer fd={peer_fd})\n"
            );
        }
    }

    if let Some(pi) = find_pending_chan_request(state, request_id) {
        state.pending_chan_requests[pi].active = false;
    }
}

/// Re-export so the admin handler can stamp a purge without importing `mesh`.
pub fn broadcast_purge(state: &mut HubState, cutoff: i64) -> Option<mesh::PurgeSent> {
    mesh::broadcast_purge(state, cutoff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_are_shaped_and_unique() {
        let a = generate_request_id();
        let b = generate_request_id();
        assert_eq!(a.len(), 18);
        assert_eq!(a.as_bytes()[8], b'-');
        assert_eq!(a.as_bytes()[13], b'-');
        assert_ne!(a, b);
    }

    #[test]
    fn seen_ring_drops_the_second_sighting_and_wraps() {
        let mut s = HubState::new();
        assert!(!forward_seen_check_and_add(&mut s, "id-1"));
        assert!(forward_seen_check_and_add(&mut s, "id-1"));
        // Past the ring size the oldest entries are overwritten.
        for i in 0..MAX_SEEN_FORWARD_IDS {
            forward_seen_check_and_add(&mut s, &format!("fill-{i}"));
        }
        assert!(!forward_seen_check_and_add(&mut s, "id-1"));
    }

    #[test]
    fn chan_kinds_are_closed() {
        assert!(chan_kind_valid("unban"));
        assert!(chan_kind_valid("invite"));
        assert!(chan_kind_valid("key"));
        // 2.5.4: a bot's own op goes through the election (with a rid)
        assert!(chan_kind_valid("op"));
        assert!(!chan_kind_valid("kick"));
        assert!(!chan_kind_valid(""));
    }

    #[test]
    fn replies_require_four_separators_and_keep_the_tail() {
        assert!(reply_fields("id|key|#c|ok").is_none());
        assert!(reply_fields("id|key|#c|ok|").is_none());
        assert_eq!(reply_fields("id|key|#c|ok|a|b"), Some(("id", "key", "#c")));
    }
    #[test]
    fn stale_chan_slots_are_reused() {
        let mut s = HubState::new();
        for i in 0..MAX_PENDING_CHAN_REQUESTS {
            assert!(add_pending_chan_request(
                &mut s,
                &format!("r{i}"),
                "u",
                "key",
                "#c",
                -1
            ));
        }
        assert!(!add_pending_chan_request(
            &mut s, "over", "u", "key", "#c", -1
        ));
        // Age one out; its slot comes back.
        s.pending_chan_requests[3].timestamp = now() - CHAN_REQUEST_TIMEOUT - 1;
        assert!(find_pending_chan_request(&s, "r3").is_none());
        assert!(add_pending_chan_request(
            &mut s, "fresh", "u", "key", "#c", -1
        ));
        assert!(find_pending_chan_request(&s, "fresh").is_some());
        assert!(find_pending_chan_request(&s, "r3").is_none());
    }
}
