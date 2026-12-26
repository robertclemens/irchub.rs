//! Bot authentication and the bot registry (hub_logic.c).
//!
//! The v2 handshake, in three frames:
//!
//! 1. bot → hub  the bot's UUID, plaintext; 2.5.7 (HC-1) `uuid(36) ||
//!    nonce(32)` (the legacy frame is the bare UUID).
//! 2. hub → bot  `challenge(32) || hub_eph_x25519_pub(32) || hub_sig(64)`,
//!    the signature over `"irchub-hub-auth-v2|" uuid "|" challenge eph_pub`
//!    (to a bot that sent a nonce: `"irchub-hub-auth-v3|"` … `nonce`, so a
//!    recorded hub answer never replays to the bot).
//!    It commits to the UUID, the challenge and the ephemeral public key, so
//!    a MITM cannot substitute its own eph_pub: the bot would derive a usable
//!    session key against the MITM, but the signature would not verify under
//!    the legitimate hub's pinned key.
//! 3. bot → hub  an Ed25519 signature over
//!    `"irchub-bot-challenge-v1|" uuid "|" eph_pub challenge` (v2:
//!    `"irchub-bot-challenge-v2|"` … `nonce`).
//!
//! The session key is `HKDF-SHA256(X25519(hub_eph, bot_x), salt = challenge,
//! info = "irchub-bot-session-v1|" uuid)` (v2: salt = challenge || nonce,
//! info = "irchub-bot-session-v2|" uuid), and the hub closes with a
//! GCM-encrypted 1-byte ACK — without it a MITM that proxied the challenge
//! could flip the bot into "authenticated" with a plaintext 0x01.

use crate::consts::*;
use crate::cstr::{now, trunc_string};
use crate::state::{BotAuthState, BotConfig, ClientType, HubState, Lane};
use crate::{crypto, net, presence, ratelimit, storage};

/// Load a bot's combined 64-byte public key from the hub config.
fn load_bot_combined_pub(state: &HubState, uuid: &str) -> Option<[u8; COMBINED_KEY_LEN]> {
    let b = state.bots.iter().find(|b| b.uuid == uuid)?;
    let e = b.entry("pub")?;
    let dec = crypto::b64_decode(&e.value)?;
    if dec.len() != COMBINED_KEY_LEN {
        return None;
    }
    let mut out = [0u8; COMBINED_KEY_LEN];
    out.copy_from_slice(&dec);
    Some(out)
}

/// The key a revoked bot must prove (`revoke`).
fn load_revoked_pub(state: &HubState, uuid: &str) -> Option<[u8; COMBINED_KEY_LEN]> {
    let r = crate::revoke::find(state, uuid)?;
    let dec = crypto::b64_decode(&r.pub_key)?;
    if dec.len() != COMBINED_KEY_LEN {
        return None;
    }
    let mut out = [0u8; COMBINED_KEY_LEN];
    out.copy_from_slice(&dec);
    Some(out)
}

/// retire_ack_apply(): a revoked bot's CMD_BOT_RETIRE_ACK (quarantine or in
/// session): stamp it wiped and tell the mesh.  The caller closes the
/// connection.
pub fn retire_ack_apply(state: &mut HubState, ci: usize, payload: &[u8]) {
    if payload.first() == Some(&b'1') {
        let id = state.clients[ci].id.clone();
        if let Some(line) = crate::revoke::mark_wiped(state, &id, now()) {
            crate::mesh::broadcast_sync_to_peers(state, &line, -1);
        }
        crate::hlog_info!(
            "[REVOKE] Revoked {id} wiped its config and is exiting\n",
            id = state.who_client(ci)
        );
    } else {
        crate::hlog_warning!(
            "[REVOKE] Revoked {id} could not wipe its config; it exits, and is told again \
             if it ever connects\n",
            id = state.who_client(ci)
        );
    }
}

/// hub_retire_revoked_bots(): bot del, here or on another hub: every
/// connected bot this hub holds that is on the revoke list is told
/// CMD_BOT_RETIRE.  The maintenance scan closes the ones that never answer
/// after RETIRE_GRACE_SEC.  Returns how many were told.
pub fn retire_revoked_bots(state: &mut HubState) -> usize {
    let t = now();
    let mut n = 0;
    let mut marked = false;
    for i in 0..state.clients.len() {
        let c = &state.clients[i];
        if c.typ != ClientType::Bot
            || !c.authenticated
            || c.retiring
            || !crate::revoke::is_revoked(state, &c.id)
        {
            continue;
        }
        let who = state.who_client(i);
        let c = &mut state.clients[i];
        // Retiring first: dispatch and the pool ignore the bot from here on,
        // whether or not the message gets out.
        c.retiring = true;
        c.retire_sent = t;
        marked = true;
        let queued = crate::state::QueuedMsg::new(CMD_BOT_RETIRE, Lane::Urgent, &[])
            .is_some_and(|m| crate::queue::enqueue(c, m));
        if !queued {
            // Not told: it must not keep its access.  The maintenance scan
            // closes it at the next pass (the table is compacted on removal,
            // so not here); on reconnect it is quarantined and told again.
            c.retire_unsent = true;
            crate::hlog_warning!(
                "[REVOKE] Could not queue CMD_BOT_RETIRE for {who}; it will be closed\n"
            );
            continue;
        }
        crate::hlog_info!("[REVOKE] Deleted {who} is connected here: told to wipe its config\n");
        n += 1;
    }
    if marked {
        crate::pool::order_touch(state); // HP-3: a retiring bot leaves the orders' inputs
    }
    // Its row in the tree goes now, on every hub, rather than when the gossip
    // TTL runs out: roster_upsert refuses to bring it back.
    let mut i = 0;
    while i < state.roster.len() {
        if crate::revoke::is_revoked(state, &state.roster[i].bot_uuid) {
            state.roster.swap_remove(i);
            crate::pool::order_touch(state); // HP-3
            state.tree_dirty = true;
            continue;
        }
        i += 1;
    }
    n
}

/// The transcript the hub signs in phase 2: `"irchub-hub-auth-v2|" uuid "|"
/// challenge eph_pub`; 2.5.7 (HC-1) to a bot that sent a nonce
/// `"irchub-hub-auth-v3|"` and the nonce at the end.
fn hub_transcript(
    uuid: &str,
    challenge: &[u8; 32],
    eph_pub: &[u8; 32],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
) -> Vec<u8> {
    let mut t = Vec::with_capacity(19 + uuid.len() + 1 + 96);
    t.extend_from_slice(if nonce.is_some() {
        b"irchub-hub-auth-v3|"
    } else {
        b"irchub-hub-auth-v2|"
    });
    t.extend_from_slice(uuid.as_bytes());
    t.push(b'|');
    t.extend_from_slice(challenge);
    t.extend_from_slice(eph_pub);
    if let Some(n) = nonce {
        t.extend_from_slice(n);
    }
    t
}

/// The transcript the bot signs in phase 3: `"irchub-bot-challenge-v1|" uuid
/// "|" eph_pub challenge`; 2.5.7 (HC-1) `"irchub-bot-challenge-v2|"` and the
/// nonce at the end.  Mirrors ed25519_sign_challenge() in ircbot's
/// hub_client.
fn bot_transcript(
    uuid: &str,
    eph_pub: &[u8; 32],
    challenge: &[u8; 32],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
) -> zeroize::Zeroizing<Vec<u8>> {
    let mut t = zeroize::Zeroizing::new(Vec::with_capacity(24 + uuid.len() + 1 + 96));
    t.extend_from_slice(if nonce.is_some() {
        b"irchub-bot-challenge-v2|"
    } else {
        b"irchub-bot-challenge-v1|"
    });
    t.extend_from_slice(uuid.as_bytes());
    t.push(b'|');
    t.extend_from_slice(eph_pub);
    t.extend_from_slice(challenge);
    if let Some(n) = nonce {
        t.extend_from_slice(n);
    }
    t
}

/// The session key: HKDF-SHA256 of the X25519 secret, salt = challenge, info
/// `"irchub-bot-session-v1|" uuid`; 2.5.7 (HC-1) v2: salt = challenge ||
/// nonce, info `"irchub-bot-session-v2|" uuid`.  The salt copy is wiped.
fn bot_session_kdf(
    shared: &[u8],
    challenge: &[u8; 32],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
    uuid: &str,
) -> Option<crypto::Key32> {
    let info = format!(
        "irchub-bot-session-v{}|{}",
        if nonce.is_some() { 2 } else { 1 },
        uuid
    );
    if info.len() >= 96 {
        return None; // C bounds it in a 96-byte buffer
    }
    let mut salt = zeroize::Zeroizing::new(Vec::with_capacity(32 + BOT_AUTH_NONCE_LEN));
    salt.extend_from_slice(challenge);
    if let Some(n) = nonce {
        salt.extend_from_slice(n);
    }
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    crypto::hkdf_sha256(shared, &salt, info.as_bytes(), key.as_mut()).then_some(key)
}

/// A uuid-shaped byte: hex digit or '-'.
fn uuid_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'-'
}

/// handle_bot_authentication(): false means "drop this connection".
pub fn handle_bot_authentication(state: &mut HubState, ci: usize, data: &[u8]) -> bool {
    let packet_len = data.len();

    // QUARANTINE: a revoked bot was sent CMD_BOT_RETIRE as its ACK; the only
    // frame it may send is CMD_BOT_RETIRE_ACK.  Either way it is closed
    // (false) — never as a failed login.
    if state.clients[ci].bot_auth_state == BotAuthState::Quarantine {
        let mut plain = None;
        if packet_len > GCM_IV_LEN + GCM_TAG_LEN && packet_len <= 64 {
            let (body, tag) = data.split_at(packet_len - GCM_TAG_LEN);
            plain = crypto::aes_gcm_decrypt(body, state.clients[ci].session_key.as_ref(), tag);
        }
        match plain {
            Some(p) if p.len() >= 5 && p[0] == CMD_BOT_RETIRE_ACK => {
                let st = if p.len() > 5 { p[5] } else { b'0' };
                retire_ack_apply(state, ci, &[st]);
            }
            _ => crate::hlog_info!(
                "[REVOKE] Revoked {} did not answer the wipe (an older build?); closed\n",
                state.who_client(ci)
            ),
        }
        crypto::wipe(state.clients[ci].session_key.as_mut());
        return false;
    }

    // PHASE 1: receive the UUID (plaintext).
    // 2.5.7 (HC-1): the legacy uuid frame, or uuid(36) || nonce(32), whose
    // first 36 bytes must be uuid-shaped.
    if !state.clients[ci].authenticated && state.clients[ci].bot_auth_state == BotAuthState::Idle {
        crypto::wipe(state.clients[ci].bot_nonce.as_mut());
        state.clients[ci].bot_auth_v2 = false;
        let ip = state.clients[ci].ip.clone();
        let data = if packet_len == BOT_AUTH_V2_FRAME_LEN {
            if !data[..BOT_UUID_TEXT_LEN].iter().all(|&b| uuid_byte(b)) {
                crate::hlog_warning!("[HUB] Malformed v2 bot hello from {ip} — dropping\n");
                return false;
            }
            let c = &mut state.clients[ci];
            c.bot_nonce.copy_from_slice(&data[BOT_UUID_TEXT_LEN..]);
            c.bot_auth_v2 = true;
            &data[..BOT_UUID_TEXT_LEN]
        } else {
            if packet_len == 0 || packet_len > 63 {
                return false;
            }
            data
        };
        let uuid = String::from_utf8_lossy(data).into_owned();
        // The claimed UUID is raw pre-authentication input, so it reaches the
        // log as the bytes that arrived — `uuid` above has already lost any
        // invalid byte to U+FFFD, which is exactly what the sanitizer is
        // there to show.
        crate::logging::hub_log_with_raw(
            LOG_DEBUG,
            &format!("[HUB] Bot auth attempt from {ip} with UUID: "),
            data,
            "\n",
        );

        // A revoked bot goes through the whole handshake (it must prove its
        // key) and is then told to wipe itself: never a failed login, so a
        // host that brings an old bot back is not blocked for its other bots.
        let quarantine = crate::revoke::is_revoked(state, &uuid);
        state.clients[ci].quarantine = quarantine;
        let authorized = quarantine || state.bots.iter().any(|b| b.uuid == uuid && b.is_active);
        if !authorized {
            crate::logging::hub_log_with_raw(
                LOG_WARNING,
                "[HUB] Unauthorized bot UUID: ",
                data,
                &format!(" from {ip}\n"),
            );
            ratelimit::record_failed_auth(state, &ip, "unknown bot");
            return false;
        }
        if quarantine {
            crate::hlog_info!(
                "[REVOKE] Revoked {uuid} connecting from {ip}: checking its key\n",
                uuid = state.who('b', &uuid)
            );
        }

        let mut challenge = [0u8; 32];
        if !crypto::random_bytes(&mut challenge) {
            crate::hlog_error!("[HUB] Failed to generate challenge\n");
            return false;
        }
        let Some((eph_priv, eph_pub)) = crypto::gen_ephemeral_x25519() else {
            crate::hlog_error!("[HUB] Ephemeral X25519 keygen failed\n");
            return false;
        };

        let v2 = state.clients[ci].bot_auth_v2;
        let transcript = hub_transcript(
            &uuid,
            &challenge,
            &eph_pub,
            v2.then_some(&*state.clients[ci].bot_nonce),
        );
        let mut ed_seed = [0u8; 32];
        ed_seed.copy_from_slice(state.hub_ed25519_priv.get());
        let hub_sig = crypto::ed25519_sign(&ed_seed, &transcript);
        crypto::wipe(&mut ed_seed);

        let mut out_buf = Vec::with_capacity(128);
        out_buf.extend_from_slice(&challenge);
        out_buf.extend_from_slice(&eph_pub);
        out_buf.extend_from_slice(&hub_sig);

        let c = &mut state.clients[ci];
        let Some(sock) = &mut c.sock else {
            return false;
        };
        if !net::write_framed(sock, &out_buf) {
            crate::hlog_warning!(
                "[HUB] Failed to send v2 challenge to {uuid}\n",
                uuid = state.who('b', &uuid)
            );
            return false;
        }

        c.challenge = challenge;
        c.bot_eph_x25519_priv = eph_priv;
        c.bot_eph_x25519_pub = eph_pub;
        c.bot_eph_priv_set = true;
        c.id = trunc_string(&uuid, 64);
        c.bot_auth_state = BotAuthState::ChallengeSent;
        c.last_seen = now();

        crate::hlog_debug!(
            "[HUB] Sent v2 signed Curve25519 challenge to {uuid} ({how})\n",
            uuid = state.who('b', &uuid),
            how = if v2 { "bot nonce" } else { "legacy frame" }
        );
        return true;
    }

    // PHASE 2: receive the 64-byte Ed25519 signature.
    if !state.clients[ci].authenticated
        && state.clients[ci].bot_auth_state == BotAuthState::ChallengeSent
    {
        let id = state.clients[ci].id.clone();
        let ip = state.clients[ci].ip.clone();
        crate::hlog_debug!(
            "[HUB] Received signature from {id} ({packet_len} bytes)\n",
            id = state.who_client(ci)
        );

        if packet_len != ED25519_SIG_LEN || !state.clients[ci].bot_eph_priv_set {
            crate::hlog_warning!(
                "[HUB] Bad signature size or state from {id}\n",
                id = state.who_client(ci)
            );
            return false;
        }

        // Phase one's quarantine decision is only a snapshot: a delete or a
        // mesh tombstone may have landed since the challenge.  Look again
        // before a key is chosen; a changed answer closes this connection (no
        // failed login is counted) and the bot's next connect takes the
        // normal path.
        {
            let revoked_now = crate::revoke::is_revoked(state, &id);
            let active_now = state.bots.iter().any(|b| b.uuid == id && b.is_active);
            if revoked_now != state.clients[ci].quarantine || (!revoked_now && !active_now) {
                crate::hlog_info!(
                    "[HUB] {id} was deleted or revoked during its login — closing the \
                     connection; its next connect is handled as usual\n",
                    id = state.who_client(ci)
                );
                let c = &mut state.clients[ci];
                crypto::wipe(c.bot_eph_x25519_priv.as_mut());
                c.bot_eph_priv_set = false;
                crypto::wipe(&mut c.challenge);
                crypto::wipe(c.bot_nonce.as_mut());
                return false;
            }
        }

        let key = if state.clients[ci].quarantine {
            load_revoked_pub(state, &id)
        } else {
            load_bot_combined_pub(state, &id)
        };
        let Some(bot_combined) = key else {
            crate::hlog_warning!("[HUB] No public key for {id}\n", id = state.who_client(ci));
            return false;
        };
        let (bot_ed_pub, bot_x_pub) = crypto::pub_halves(&bot_combined);

        let v2 = state.clients[ci].bot_auth_v2;
        let msg = bot_transcript(
            &id,
            &state.clients[ci].bot_eph_x25519_pub,
            &state.clients[ci].challenge,
            v2.then_some(&*state.clients[ci].bot_nonce),
        );
        if !crypto::ed25519_verify(&bot_ed_pub, &msg, data) {
            crate::hlog_warning!(
                "[HUB] Invalid signature from {id}\n",
                id = state.who_client(ci)
            );
            ratelimit::record_failed_auth(state, &ip, "bad bot signature");
            return false;
        }

        let Some(shared) =
            crypto::x25519_derive(&state.clients[ci].bot_eph_x25519_priv, &bot_x_pub)
        else {
            crate::hlog_error!(
                "[HUB] X25519 derive failed for {id}\n",
                id = state.who_client(ci)
            );
            return false;
        };

        let derived = bot_session_kdf(
            shared.as_ref(),
            &state.clients[ci].challenge,
            v2.then_some(&*state.clients[ci].bot_nonce),
            &id,
        );
        drop(shared);
        {
            let c = &mut state.clients[ci];
            crypto::wipe(c.bot_nonce.as_mut()); // key derived
            crypto::wipe(c.bot_eph_x25519_priv.as_mut());
            c.bot_eph_priv_set = false;
        }
        let Some(session_key) = derived else {
            crate::hlog_error!("[HUB] HKDF failed for {id}\n", id = state.who_client(ci));
            return false;
        };
        state.clients[ci].session_key = session_key;

        // The ACK: iv(12) || ciphertext(1) || tag(16) = 29 bytes.  A revoked
        // bot gets CMD_BOT_RETIRE in the ACK's place: it wipes its config,
        // answers CMD_BOT_RETIRE_ACK, and is never a ClientType::Bot here.
        let quarantine = state.clients[ci].quarantine;
        let ack_plain = if quarantine { CMD_BOT_RETIRE } else { 0x01 };
        let Some((body, tag)) =
            crypto::aes_gcm_encrypt(&[ack_plain], state.clients[ci].session_key.as_ref())
        else {
            crate::hlog_error!(
                "[HUB] ACK encrypt failed for {id}\n",
                id = state.who_client(ci)
            );
            return false;
        };
        let mut ack = body;
        ack.extend_from_slice(&tag);

        {
            let c = &mut state.clients[ci];
            let Some(sock) = &mut c.sock else {
                return false;
            };
            if !net::write_framed(sock, &ack) {
                crate::hlog_warning!(
                    "[HUB] Failed to send v2 ACK to {id}\n",
                    id = state.who_client(ci)
                );
                return false;
            }
            if quarantine {
                c.bot_auth_state = BotAuthState::Quarantine;
                crate::hlog_info!(
                    "[REVOKE] Revoked {id} proved its key: told to wipe its config\n",
                    id = state.who_client(ci)
                );
                return true;
            }
            c.typ = ClientType::Bot;
            c.authenticated = true;
            c.bot_auth_state = BotAuthState::Complete;
            c.last_seen = now();
            // D2: grow the buffers now that the bot is authenticated.
            c.promote_buffers();
        }
        crate::pool::order_touch(state); // HP-3
        supersede_bot_sessions(state, ci);
        let ip = state.clients[ci].ip.clone();
        crate::ratelimit::known_ip_note(state, &ip);
        crate::client::link_offer(state, ci, None);
        // 2.5.5: the network id goes ahead of any config; a stored hl| naming
        // a hub this network never knew holds the bot from the start.
        crate::netid::send_bot(state, ci);
        if let Some(hl) = state.bot_entry(&id, "hl").map(str::to_string) {
            crate::client::bot_foreign_check(state, ci, &hl);
        }

        let seen = state.clients[ci].last_seen;
        storage::update_entry(state, &id, "seen", "", "", "", seen);

        // A new bot joins the tree: gossip and push on the next tick instead
        // of leaving it invisible to the mesh until the periodic refresh.
        presence::roster_mark_dirty(state, true);
        let hub = state.hub_uuid.clone();
        presence::roster_evict_moved(state, &id, &hub, 0, 0);

        crate::hlog_info!(
            "[HUB] {id} authenticated (Curve25519, {how})\n",
            id = state.who_client(ci),
            how = if v2 { "bot nonce" } else { "legacy handshake" }
        );
        return true;
    }

    false
}

/// L6: one live session per bot.  An older one for the same uuid (a reconnect
/// before its dead socket timed out, or a second process with the same key)
/// is shut down now and reaped by the main loop on its EOF; the bot lookups
/// skip it meanwhile.  Repeats are counted per hour across sessions.
fn supersede_bot_sessions(state: &mut HubState, ci: usize) {
    let t = now();
    let id = state.clients[ci].id.clone();
    for oi in 0..state.clients.len() {
        let o = &mut state.clients[oi];
        if oi == ci || o.typ != ClientType::Bot || !o.authenticated || o.superseded || o.id != id {
            continue;
        }
        o.superseded = true;
        if let Some(s) = o.sock.as_ref() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        let (window, count, ip) = (o.replace_window, o.replace_count, o.ip.clone());
        let same_hour = t - window < 3600;
        let c = &mut state.clients[ci];
        c.replace_window = if same_hour { window } else { t };
        c.replace_count = if same_hour { count } else { 0 } + 1;
        let n = c.replace_count;
        if n > BOT_REPLACE_WARN_PER_HOUR {
            crate::hlog_warning!(
                "[HUB] {} replaced its own live session again ({n} times in the last hour): \
                 two processes with one key, or a stolen key\n",
                state.who_client(ci)
            );
        } else {
            crate::hlog_info!(
                "[HUB] {} logged in while its old session ({ip}) was live: the old one is \
                 closed\n",
                state.who_client(ci)
            );
        }
    }
}

/// hub_state_add_bot_memory(): register a bot the admin just created.
///
/// (broadcast_new_key is gone: independent per-hub keypairs mean private keys
/// must never travel between hubs.  Rekey is local-only — each hub
/// regenerates its own keypair and exports the new pubkey for peers to
/// re-register.)
pub fn add_bot_memory(state: &mut HubState, uuid: &str, nick: &str, pub_key: &str) {
    if state.bots.iter().any(|b| b.uuid == uuid) {
        return;
    }
    if state.bots.len() >= MAX_BOTS {
        return;
    }
    state.bots.push(BotConfig {
        uuid: trunc_string(uuid, 64),
        entries: Vec::new(),
        // A new registration is live.  is_active follows the 'd' entry alone,
        // so it must be set here.
        is_active: true,
        last_sync_time: 0,
    });
    let t = now();
    storage::update_entry(state, uuid, "n", nick, "", "", t);
    storage::update_entry(state, uuid, "pub", pub_key, "", "", t);
    storage::update_entry(state, uuid, "seen", "", "", "", t);
}

/// hub_disconnect_client(): close one connection and free everything it held.
pub fn disconnect_client(state: &mut HubState, ci: usize) {
    if ci >= state.clients.len() {
        return;
    }
    let (ip, fd, typ, authed) = {
        let c = &state.clients[ci];
        (c.ip.clone(), c.fd, c.typ, c.authenticated)
    };
    // A console that goes away is owed nothing any more.
    if state.clients[ci].internal {
        let serial = state.clients[ci].conn_serial;
        crate::elect::forget_admin(state, serial);
        crate::admin::bot_move_forget_admin(state, fd, serial);
        crate::admin::addr_wait_forget(state, fd, serial);
    }
    // fd -1: a socket handed to the SSH console, not a disconnect.
    if fd >= 0 {
        // An authenticated bot or peer hub by name and uuid (a dropped peer read
        // "client 127.0.0.1"); consoles and unauthenticated sockets have only
        // their address.
        if authed && matches!(typ, ClientType::Bot | ClientType::Hub) {
            let who = state.who_client(ci);
            crate::hlog_info!("[HUB] Disconnecting {who} at {ip} (FD: {fd})\n");
        } else {
            crate::hlog_info!("[HUB] Disconnecting client {ip} (FD: {fd})\n");
        }
    }

    // HM-4: only a connection that was counted lowers its address's counter
    // (a dial never was).
    if state.clients[ci].conn_counted {
        ratelimit::decrement_active_connections(state, &ip);
    }
    if typ == ClientType::Bot && authed {
        crate::pool::order_touch(state); // HP-3
    }

    // 1. Update peer status FIRST.
    let mut peer_went_away = false;
    for p in &mut state.peers {
        if p.fd == fd && fd != -1 {
            p.connected = false;
            p.fd = -1;
            p.link_down_at = now();
            // Its uptime stops being a fact the moment the link drops; the
            // bots beneath it age out of the roster on the TTL.
            p.remote_started = 0;
            peer_went_away = true;
        }
    }
    if peer_went_away {
        state.mesh_state_dirty = true;
        presence::roster_mark_dirty(state, false); // a whole branch just went away
    }
    // A bot leaving changes the tree (presence v2 carries it to the peers).
    if typ == ClientType::Bot && authed {
        presence::roster_mark_dirty(state, true);
    }

    // 2-4. Close the socket, drop it out of the list, and wipe what it held.
    // The queues and the in-flight ciphertext go after the socket is closed
    // so no drain attempt can race, and `Zeroizing`/`Locked` wipe the rest on
    // drop.
    let mut c = state.clients.swap_remove(ci);
    c.sock = None;
    c.fd = -1;
    c.queue_destroy();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wipe_requires_success() {
        for quarantine in [false, true] {
            for status in ["", "0", "1"] {
                let mut s = HubState::new();
                let mut c = crate::state::HubClient::new_detached(7, "127.0.0.1", MAX_BUFFER);
                c.id = "bot".into();
                if quarantine {
                    c.bot_auth_state = BotAuthState::Quarantine;
                } else {
                    c.authenticated = true;
                    c.retiring = true;
                }
                s.revoked.push(crate::state::Revoked {
                    uuid: c.id.clone(),
                    ..Default::default()
                });
                c.typ = ClientType::Bot;
                c.auth_at = now();
                let mut plain = vec![CMD_BOT_RETIRE_ACK];
                plain.extend_from_slice(&(status.len() as u32).to_be_bytes());
                plain.extend_from_slice(status.as_bytes());
                let (mut frame, tag) =
                    crypto::aes_gcm_encrypt(&plain, c.session_key.as_ref()).unwrap();
                frame.extend_from_slice(&tag);
                c.recv_buf
                    .extend_from_slice(&(frame.len() as u32).to_be_bytes());
                c.recv_buf.extend_from_slice(&frame);
                s.clients.push(c);
                assert!(!crate::client::handle_client_data(&mut s, 0));
                assert_eq!(s.revoked[0].wiped_ts > 0, status == "1");
            }
        }
    }

    /// 2026-12-22: a delete or tombstone that lands between the challenge and
    /// the signed answer closes the connection (no failed login, transient
    /// state wiped); the next connect takes the normal path.
    #[test]
    fn login_straddling_a_delete_is_closed() {
        const BOT: &str = "c0000000-0000-4000-8000-000000000001";
        for revoke in [false, true] {
            let mut s = HubState::new();
            s.bots.push(crate::state::BotConfig {
                uuid: BOT.into(),
                is_active: false, // deleted after the challenge went out
                ..Default::default()
            });
            if revoke {
                s.revoked.push(crate::state::Revoked {
                    uuid: BOT.into(),
                    ..Default::default()
                });
            }
            let mut c = crate::state::HubClient::new_detached(7, "192.0.2.7", MAX_BUFFER);
            c.id = BOT.into();
            c.bot_auth_state = BotAuthState::ChallengeSent;
            c.bot_eph_priv_set = true;
            c.bot_eph_x25519_priv.as_mut().fill(9);
            c.quarantine = false; // phase one saw an active, unrevoked bot
            s.clients.push(c);
            assert!(!handle_bot_authentication(&mut s, 0, &[0u8; 64]));
            let c = &s.clients[0];
            assert!(!c.authenticated && !c.bot_eph_priv_set);
            assert!(c.bot_eph_x25519_priv.iter().all(|&b| b == 0));
            assert!(s.ip_limits.iter().all(|l| l.failed_auth_count == 0));
        }
    }

    /// 2026-12-22: CMD_BOT_RETIRE refused by the queue: the bot is still
    /// marked retiring (dispatch and the pool ignore it) and flagged to be
    /// closed at the next maintenance pass; it is not removed here.
    #[test]
    fn unsent_retire_still_marks_the_bot_retiring() {
        let mut s = HubState::new();
        let mut c = crate::state::HubClient::new_detached(-1, "192.0.2.7", MAX_BUFFER);
        c.id = "bot".into();
        c.typ = ClientType::Bot;
        c.authenticated = true;
        s.clients.push(c);
        s.revoked.push(crate::state::Revoked {
            uuid: "bot".into(),
            ..Default::default()
        });
        assert_eq!(retire_revoked_bots(&mut s), 0);
        assert_eq!(s.clients.len(), 1);
        assert!(s.clients[0].retiring && s.clients[0].retire_unsent);
        assert_eq!(retire_revoked_bots(&mut s), 0); // a second pass leaves it alone
    }

    #[test]
    fn transcripts_are_domain_separated() {
        let ch = [1u8; 32];
        let ep = [2u8; 32];
        let h = hub_transcript("u", &ch, &ep, None);
        let b = bot_transcript("u", &ep, &ch, None);
        assert!(h.starts_with(b"irchub-hub-auth-v2|u|"));
        assert!(b.starts_with(b"irchub-bot-challenge-v1|u|"));
        assert_ne!(h, *b);
        assert_eq!(h.len(), 19 + 1 + 1 + 64);
        assert_eq!(b.len(), 24 + 1 + 1 + 64);
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn seq(start: u8) -> [u8; 32] {
        std::array::from_fn(|i| start + i as u8)
    }

    /// 2.5.7 (HC-1) vectors printed by the C hub's own crypto
    /// (review1213/proto-tests/vectors.c over hub_crypto.c, the transcripts
    /// built as proto/irchub hub_logic.c builds them); the same vectors pin
    /// ircbot.rs's hub_client, so the two Rust ends and the C ends agree.
    #[test]
    fn handshake_v2_vectors_match_c() {
        const UUID: &str = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0";
        let mut bot_priv = [0u8; COMBINED_KEY_LEN];
        bot_priv[..32].copy_from_slice(&seq(0x01));
        bot_priv[32..].copy_from_slice(&seq(0x21));
        let bot_pub = crypto::combined_pub_from_priv(&bot_priv);
        assert_eq!(
            bot_pub.to_vec(),
            unhex(
                "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad0496645869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
            )
        );
        let (bot_ed, bot_x) = crypto::pub_halves(&bot_pub);
        let mut hub_priv = [0u8; COMBINED_KEY_LEN];
        hub_priv[..32].copy_from_slice(&seq(0xa1));
        hub_priv[32..].copy_from_slice(&seq(0x41));
        let hub_pub = crypto::combined_pub_from_priv(&hub_priv);
        let (_, eph) = crypto::pub_halves(&hub_pub);
        assert_eq!(
            eph.to_vec(),
            unhex("64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466")
        );
        let (challenge, nonce) = (seq(0x61), seq(0x81));
        // the hub's side of the ECDH: its eph private key, the bot's x key
        let shared = crypto::x25519_derive(&seq(0x41), &bot_x).unwrap();
        assert_eq!(
            shared.to_vec(),
            unhex("b6ddcb217f2edb78fe01f0d967925f1e3fda132789e4566ddc2abcd3e2fd9526")
        );
        for (n, ht, hs, bt, bs, key) in [
            (
                None,
                "6972636875622d6875622d617574682d76327c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8064b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466",
                "c8d3fdabad8b136b8fef07ce2a305bc3cbf18ada63af19c2be32b176e9e3dc16d30a626ee7d6a61ca9ce5eff953a7dc817bb3d0fc61def9b0bd4130b30ed6403",
                "6972636875622d626f742d6368616c6c656e67652d76317c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484666162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
                "55a6a141be99146a28e55d19b9c208a563450ddde95a8d6a15186c59388ac7f2c09d0605f55cc59421beb1773db6b965bb8e83a5fc6322cb2f766224fd1d9c09",
                "941543afa706f80b99969551fe2b18e48c8d567e923a7f1fdd7677eaa6a35ae1",
            ),
            (
                Some(&nonce),
                "6972636875622d6875622d617574682d76337c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8064b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484668182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0",
                "a0840fe3cd7e9c9ea7c59e5b73c65be649ce1dfde752b26e0ba6f41d5480206288962165f05d727bda1b1b3848070f8b075d402e3534cb1d13d27765b7ad9708",
                "6972636875622d626f742d6368616c6c656e67652d76327c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484666162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0",
                "9af832970fab8dfc036354ef6250775a3c309970ef350ed789832a2bcf95a3784bad86c29ef5bb37344849bd255984fae48ec7f81e90bb5ad195dcfab7fb170f",
                "af5d16f52cb1242dac3c71aa853fcc771e7df5d74309e69b10a0664149dffcbd",
            ),
        ] {
            let t = hub_transcript(UUID, &challenge, &eph, n);
            assert_eq!(t, unhex(ht));
            assert_eq!(crypto::ed25519_sign(&seq(0xa1), &t).to_vec(), unhex(hs));
            let b = bot_transcript(UUID, &eph, &challenge, n);
            assert_eq!(*b, unhex(bt));
            assert!(crypto::ed25519_verify(&bot_ed, &b, &unhex(bs)));
            let k = bot_session_kdf(shared.as_ref(), &challenge, n, UUID).unwrap();
            assert_eq!(k.to_vec(), unhex(key));
        }
        // a v1 answer never verifies as a v2 one
        let b2 = bot_transcript(UUID, &eph, &challenge, Some(&nonce));
        assert!(!crypto::ed25519_verify(
            &bot_ed,
            &b2,
            &unhex(
                "55a6a141be99146a28e55d19b9c208a563450ddde95a8d6a15186c59388ac7f2c09d0605f55cc59421beb1773db6b965bb8e83a5fc6322cb2f766224fd1d9c09"
            )
        ));
        assert!(uuid_byte(b'a') && uuid_byte(b'F') && uuid_byte(b'-') && !uuid_byte(b'g'));
    }

    #[test]
    fn add_bot_memory_is_idempotent_and_live() {
        let mut s = HubState::new();
        add_bot_memory(&mut s, "bot-1", "nick", "key");
        add_bot_memory(&mut s, "bot-1", "other", "key2");
        assert_eq!(s.bots.len(), 1);
        assert!(s.bots[0].is_active);
        assert_eq!(s.bots[0].entry("n").unwrap().value, "nick");
    }
}
