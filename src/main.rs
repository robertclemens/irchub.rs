//! irchub: the encrypted hub mesh ircbot connects to (safe-Rust port of
//! hub_main.c).  Entry point: process hardening, the setup wizard, the
//! machine-bound password file, daemonizing, and the poll loop.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use irchub::cli_fmt as cli;
use irchub::consts::*;
use irchub::cstr::{now, trunc_string};
use irchub::state::Lane;
use irchub::state::{ClientType, HubClient, HubState, MaskRecord, UserRecord, name_valid};
use irchub::{
    activity, auth, client, config, crypto, hlog_debug, hlog_error, hlog_info, hlog_warning,
    logging, mesh, net, presence, presence2, queue, ratelimit, storage, tool, upgrade,
};

const PEER_INFO: &[u8] = b"irchub-peer-session-v1";

// ---------------------------------------------------------------------------
// Daemon
// ---------------------------------------------------------------------------

/// Detach: new session, stdio to /dev/null, umask 0077.  The working
/// directory stays, so the relative .pid / .log / .cnf paths resolve.
fn daemonize() {
    if let Err(e) = nix::unistd::daemon(true, false) {
        eprintln!("daemon: {e}");
        std::process::exit(1);
    }
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
}

/// The pid file, flock'd: the lock is what says this hub is running.
fn lock_pid_file() -> Option<fs::File> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(HUB_PID_FILE)
        .ok()?;
    if f.try_lock().is_err() {
        // Started by the production cron line: stamp the running node's pid
        // file, its proof that cron fires (cron_tick).
        if std::env::var_os("IRC_CRON").is_some_and(|v| v == "1") {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
        let mut existing = String::new();
        let _ = f.read_to_string(&mut existing);
        let existing = existing.lines().next().unwrap_or("");
        if existing.is_empty() {
            eprintln!("Hub already running — {HUB_PID_FILE} locked");
        } else {
            eprintln!("Hub already running (pid {existing}) — {HUB_PID_FILE}");
        }
        return None;
    }
    // Truncate first so no stale bytes remain when the new pid is shorter.
    f.set_len(0).ok()?;
    writeln!(f, "{}", std::process::id()).ok()?;
    Some(f)
}

/// Instance directory: .irchub.cnf/.pass/.pid/.log/.upgrade and hub_upgrade.sh all live beside the binary, so the hub behaves the same
/// whatever the caller's cwd -- cron starts jobs in $HOME.  One binary per hub.  Our own
/// path comes from /proc/self/exe (`current_exe`; argv[0] has no directory when launched
/// through PATH); returns it after chdir()ing to its directory.  That directory holds the
/// binary an upgrade replaces, its .prev and the upgrade script, so refuse one another user
/// owns and chmod go-w one group/other can write -- they could swap any of them.  Mirrors
/// `instance_dir_enter()` in irchub/hub_main.c.
fn instance_dir_enter() -> Option<String> {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("Cannot resolve my own path (/proc/self/exe)");
        return None;
    };
    let Some(dir) = exe.parent() else {
        eprintln!("Cannot resolve my own directory from {}", exe.display());
        return None;
    };
    let md = match fs::metadata(dir) {
        Ok(md) if md.is_dir() => md,
        _ => {
            eprintln!("Cannot stat my own directory {}", dir.display());
            return None;
        }
    };
    if md.uid() != nix::unistd::geteuid().as_raw() {
        eprintln!(
            "Refusing to run from {}: it must be owned by this user",
            dir.display()
        );
        return None;
    }
    // Group/other write (a 002 umask makes 0775 directories): we own it, so close the hole
    // rather than refuse -- refusing turned every upgrade on such a host into a watchdog
    // rollback and a fresh install into a dead start.  Nothing is weakened: the directory
    // was open before we ran.
    if md.mode() & 0o022 != 0 {
        let m = md.mode() & 0o7777 & !0o022;
        if let Err(e) = fs::set_permissions(dir, fs::Permissions::from_mode(m)) {
            eprintln!(
                "Refusing to run from {}: group/other can write it and chmod go-w failed ({e})",
                dir.display()
            );
            return None;
        }
        eprintln!(
            "Removed group/other write from {} (now {m:04o})",
            dir.display()
        );
    }
    if std::env::set_current_dir(dir).is_err() {
        eprintln!("Cannot change to my own directory {}", dir.display());
        return None;
    }
    Some(exe.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// Machine-bound password file
// ---------------------------------------------------------------------------

/// The context a .irchub.pass is bound to: the home directory's inode and
/// device, the uid and gid, and the machine type.  Moving the file to another
/// account or host makes it undecryptable.
fn passfile_context() -> String {
    let uid = nix::unistd::getuid();
    let gid = nix::unistd::getgid();
    let (ino, dev) = nix::unistd::User::from_uid(uid)
        .ok()
        .flatten()
        .and_then(|u| fs::metadata(u.dir).ok())
        .map_or((0, 0), |md| (md.ino(), md.dev()));
    let machine = nix::sys::utsname::uname()
        .map(|u| u.machine().to_string_lossy().into_owned())
        .unwrap_or_default();
    format!(
        "{ino}:{dev}:{}:{}:{}",
        uid.as_raw(),
        gid.as_raw(),
        trunc_string(&machine, 65)
    )
}

/// File layout: `[SALT_SIZE][IV+ciphertext][GCM_TAG_LEN]`.
fn passfile_load(path: &str) -> Option<Zeroizing<String>> {
    // HM-7: one open (no symlink), then the owner and mode of that very file
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
        .ok()?;
    let md = file.metadata().ok()?;
    if !md.is_file() {
        return None;
    }
    if md.uid() != nix::unistd::getuid().as_raw() {
        eprintln!("[WARN] {path}: wrong owner, ignoring.");
        return None;
    }
    if md.permissions().mode() & 0o777 != 0o600 {
        eprintln!("[WARN] {path}: must be 0600, ignoring.");
        return None;
    }
    let min_size = SALT_SIZE + GCM_IV_LEN + 1 + GCM_TAG_LEN;
    if (md.len() as usize) < min_size {
        return None;
    }
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).ok()?;
    let buf = Zeroizing::new(raw);
    if buf.len() < min_size {
        return None;
    }
    let enc_len = buf.len() - SALT_SIZE - GCM_TAG_LEN;
    let salt = &buf[..SALT_SIZE];
    let enc_blk = &buf[SALT_SIZE..SALT_SIZE + enc_len];
    let tag = &buf[SALT_SIZE + enc_len..];

    let ctx = passfile_context();
    let key = crypto::derive_config_key(ctx.as_bytes(), salt, PBKDF2_ITERATIONS);
    match crypto::aes_gcm_decrypt(enc_blk, key.as_ref(), tag) {
        Some(plain) => Some(Zeroizing::new(String::from_utf8_lossy(&plain).into_owned())),
        None => {
            eprintln!(
                "[WARN] {path}: decryption failed (wrong machine, tampered, or written before 2.5.0), falling through."
            );
            None
        }
    }
}

fn passfile_create(path: &str, password: &str) -> bool {
    let mut salt = [0u8; SALT_SIZE];
    if !crypto::random_bytes(&mut salt) {
        eprintln!("RNG failure.");
        return false;
    }
    let key = crypto::derive_config_key(passfile_context().as_bytes(), &salt, PBKDF2_ITERATIONS);
    let Some((enc_buf, tag)) = crypto::aes_gcm_encrypt(password.as_bytes(), key.as_ref()) else {
        eprintln!("Encryption failed.");
        return false;
    };
    // Written beside it and renamed over it, so a rewrite (-p, or the PBKDF2
    // migration at start) never leaves a half-written pass file.
    let tmp = format!("{path}.tmp");
    // HM-7: a stale or planted .tmp is replaced, never followed
    let _ = fs::remove_file(&tmp);
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .mode(0o600)
        .open(&tmp);
    let Ok(mut f) = f else {
        eprintln!("open {path} failed.");
        return false;
    };
    if f.set_permissions(fs::Permissions::from_mode(0o600))
        .is_err()
    {
        eprintln!("chmod {path} failed.");
        let _ = fs::remove_file(&tmp);
        return false;
    }
    let mut ok =
        f.write_all(&salt).is_ok() && f.write_all(&enc_buf).is_ok() && f.write_all(&tag).is_ok();
    if !ok {
        eprintln!("write {path} failed.");
    }
    if ok && f.sync_all().is_err() {
        eprintln!("fsync {path} failed.");
        ok = false;
    }
    drop(f);
    if ok && fs::rename(&tmp, path).is_err() {
        eprintln!("rename {path} failed.");
        ok = false;
    }
    if ok {
        crypto::fsync_parent(path);
    }
    if !ok {
        let _ = fs::remove_file(&tmp);
    }
    ok
}

// ---------------------------------------------------------------------------
// Peer handshake
// ---------------------------------------------------------------------------

/// hub_peer_handshake(): the outbound half of HUBv3.
///
/// A sealed box to the peer's X25519 key carries
/// `HUBv3|<uuid>|<port>|<name>|<bind_ip>|<ts>|<sig_b64>`, where the signature
/// commits to the same transcript the receiver reconstructs from the parsed
/// fields and the stored peer record.  The box's HKDF output is the session
/// key for every frame afterwards.
fn peer_handshake(state: &mut HubState, ci: usize, pi: usize) {
    if !state.hub_keys_loaded {
        hlog_error!("[PEER] No Curve25519 keys loaded; cannot handshake\n");
        auth::disconnect_client(state, ci);
        return;
    }
    if !state.peers[pi].has_pubkey {
        hlog_warning!(
            "[PEER] Peer has no registered pubkey — refusing to connect. Re-add this peer with its Curve25519 pubkey (HUBv3 auth needs it).\n"
        );
        auth::disconnect_client(state, ci);
        return;
    }

    // 2.5.7 (HM-1): the box's eph key first, so the v4 signature covers it
    let Some((eph_priv, eph_pub)) = crypto::gen_ephemeral_x25519() else {
        hlog_error!("[PEER] Ephemeral X25519 keygen failed\n");
        auth::disconnect_client(state, ci);
        return;
    };

    let ts_str = now().to_string();
    let transcript = format!(
        "irchub-peer-auth-v3|{}|{ts_str}|{}|{}|{}",
        state.hub_uuid, state.port, state.hub_friendly_name, state.bind_ip
    );
    // 2.5.7 (HM-1): v4 also binds the recipient's uuid and the box's eph
    // key.  The v3 signature stays for 2.5.6 acceptors, which read six tokens
    // and ignore the "v4=" one.  A peer added without its uuid gets the v3
    // hello alone (no v4 recipient to bind).
    let peer_uuid = state.peers[pi].uuid.clone();
    let transcript4 = (!peer_uuid.is_empty()).then(|| {
        client::peer_hello_v4_transcript(
            &state.hub_uuid,
            &ts_str,
            state.port,
            &state.hub_friendly_name,
            &state.bind_ip,
            &peer_uuid,
            &eph_pub,
        )
    });
    if transcript.len() >= 512 || transcript4.as_ref().is_some_and(|t| t.len() >= 640) {
        hlog_error!("[PEER] v3/v4 transcript too long (or eph encode failed)\n");
        auth::disconnect_client(state, ci);
        return;
    }
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    ed_seed.copy_from_slice(state.hub_ed25519_priv.get());
    let sig = crypto::ed25519_sign(&ed_seed, transcript.as_bytes());
    let sig4 = transcript4
        .as_ref()
        .map(|t| crypto::ed25519_sign(&ed_seed, t.as_bytes()));
    drop(ed_seed);

    let pack = format!(
        "HUBv3|{}|{}|{}|{}|{ts_str}|{}{}",
        state.hub_uuid,
        state.port,
        state.hub_friendly_name,
        state.bind_ip,
        crypto::b64_encode(&sig),
        sig4.map_or(String::new(), |s| format!("|v4={}", crypto::b64_encode(&s)))
    );
    if pack.len() >= 1024 {
        hlog_error!("[PEER] v3 packet too long\n");
        auth::disconnect_client(state, ci);
        return;
    }
    // The C sent msg_len + 1 bytes: the NUL terminator rides along.
    let mut plain = Zeroizing::new(pack.into_bytes());
    plain.push(0);

    let target = state.peers[pi].x25519_pub;
    let sealed = crypto::seal_send(&target, &eph_priv, &eph_pub, &plain, PEER_INFO);
    drop(eph_priv);
    let Some((enc, session_key)) = sealed else {
        hlog_error!("[PEER] Sealed-box encryption failed\n");
        auth::disconnect_client(state, ci);
        return;
    };

    {
        let c = &mut state.clients[ci];
        c.session_key = session_key;
        let Some(sock) = &mut c.sock else {
            return;
        };
        if !net::write_framed(sock, &enc) {
            hlog_warning!("[PEER] Handshake write failed\n");
            auth::disconnect_client(state, ci);
            return;
        }
        c.authenticated = true;
        // D2/Change 5: grow the buffers to the per-type bulk size now that
        // the peer is authenticated (CLIENT_HUB → MAX_SYNC_PAYLOAD) — the
        // full sync below rides these.
        c.promote_buffers();
    }
    hlog_info!("[PEER] Handshake complete with {}\n", state.clients[ci].ip);
    let peer_uuid = state.peers[pi].uuid.clone();
    irchub::client::link_offer(state, ci, Some(&peer_uuid));
    irchub::netid::link_up(state, ci); // 2.5.5: our network id before any sync
    // presence2::link_up waits for the first frame back (peer_heard): a hub
    // that is frozen still accepts the TCP connect, and must not look linked.
    // If this process is the product of an upgrade a peer drove, close that
    // run out now that there is a peer to tell (no-op otherwise).
    upgrade::report_pending(state, ci);
    irchub::uhist::send_digest(state, ci);
    irchub::upgrade::plan_send_digest(state, ci);

    // Send a full config sync immediately via the BULK queue.  The queue
    // enforces a per-peer byte budget (BULK_SOFT_BUDGET_BPS) so the
    // simultaneous startup of every hub no longer creates a cascade that
    // fills socket buffers; each hub's BULK drain is naturally staggered by
    // the poll cycle.  This replaces deferring the first sync to
    // anti-entropy (up to a 90 s wait).
    let full_sync = mesh::generate_sync_packet(state);
    let seq = state.next_lamport_seq();
    mesh::peer_enqueue_sync(
        state,
        ci,
        CMD_PEER_SYNC,
        Lane::Bulk,
        &full_sync,
        Some(("handshake_sync", seq)),
    );
    activity::send_bans(state, ci);
}

/// peer_dial(): start a non-blocking dial of peer `pi` at `ip` (an IP
/// literal: the address itself, or one its host name resolved to).  false =
/// it could not start.
fn peer_dial(state: &mut HubState, pi: usize, ip: &str, t: i64) -> bool {
    let (addr, port, uuid) = (
        state.peers[pi].ip.clone(),
        state.peers[pi].port,
        state.peers[pi].uuid.clone(),
    );
    let hp = irchub::addr::hostport(&addr, i64::from(port));
    let Some(peer_addr) = irchub::addr::sockaddr_from_ip(ip, i64::from(port)) else {
        return false;
    };
    // Review 16: non-blocking, finished by finish_dials from the main loop.
    let sock = match net::start_connect(peer_addr) {
        Ok(sock) => sock,
        Err(e) => {
            if ip != addr {
                hlog_warning!("[PEER] Failed to connect to {hp} ({ip}): {e}\n");
            } else {
                hlog_warning!("[PEER] Failed to connect to {hp}\n");
            }
            return false;
        }
    };
    if state.clients.len() >= MAX_CLIENTS {
        hlog_warning!("[PEER] Client limit reached.\n");
        return false;
    }
    let fd = {
        use std::os::fd::AsRawFd;
        sock.as_raw_fd()
    };
    // D2: outbound peers immediately exchange bulk anti-entropy sync, so
    // allocate full-size buffers up front.  The address dialed: rate limits,
    // logs and ACLs see the IP.
    let mut c = HubClient::new(sock, fd, ip, MAX_BUFFER);
    c.typ = ClientType::Hub;
    // Named as an inbound peer is once it authenticates, so what logs a
    // link's id names this one too.
    c.id = trunc_string(
        if state.peers[pi].friendly_name.is_empty() {
            "HUB-PEER"
        } else {
            &state.peers[pi].friendly_name
        },
        64,
    );
    c.last_pong_sent = 0;
    c.dialing = true;
    c.dial_started = t;
    c.dial_uuid = uuid;
    state.clients.push(c);
    true
}

/// A dial to the peer with this uuid is in flight.
fn peer_dialing(state: &HubState, uuid: &str) -> bool {
    state
        .clients
        .iter()
        .any(|c| c.dialing && c.dial_uuid == uuid)
}

/// peer_dial_resolved(): dial peer `pi` at the addresses its host name
/// resolved to: the next one in turn (dial_next), then the rest of the answer
/// while a connect fails at once (no route for that family).
fn peer_dial_resolved(state: &mut HubState, pi: usize, t: i64) {
    let n = state.peers[pi].resolved.len();
    for _ in 0..n {
        let idx = state.peers[pi].dial_next as usize % n;
        state.peers[pi].dial_next = state.peers[pi].dial_next.wrapping_add(1);
        let ip = state.peers[pi].resolved[idx].clone();
        let hp = irchub::addr::hostport(&state.peers[pi].ip, i64::from(state.peers[pi].port));
        hlog_debug!("[PEER] Attempting to connect to {hp} ({ip})...\n");
        if peer_dial(state, pi, &ip, t) {
            return;
        }
    }
}

/// hub_resolve_poll() (2.5.6): answers of the resolver thread.  A dial
/// lookup feeds its peer (the dial goes out at once); a console hub add's is
/// admin's.
fn resolve_poll(state: &mut HubState) {
    use irchub::resolve;
    let t = now();
    while let Some(res) = resolve::take() {
        if irchub::admin::addr_wait_answer(state, &res) {
            continue;
        }
        let Some(pi) = state.peers.iter().position(|p| p.resolve_job == res.id) else {
            continue; // the peer was deleted meanwhile
        };
        state.peers[pi].resolve_job = 0;
        if state.peers[pi].ip != res.name {
            continue; // its address changed
        }
        let hp = irchub::addr::hostport(&state.peers[pi].ip, i64::from(state.peers[pi].port));
        if res.err != resolve::OK {
            state.peers[pi].resolve_err = res.err;
            state.peers[pi].resolve_err_at = t;
            let who = state.who('h', &state.peers[pi].uuid);
            hlog_warning!(
                "[PEER] Cannot dial {hp} for {who}: {}\n",
                resolve::err_text(res.err)
            );
            continue;
        }
        if res.addr != state.peers[pi].resolved {
            if !state.peers[pi].resolved.is_empty() {
                hlog_info!(
                    "[PEER] {} now resolves to {}{}\n",
                    state.peers[pi].ip,
                    res.addr[0],
                    if res.addr.len() > 1 {
                        " (and more)"
                    } else {
                        ""
                    }
                );
            }
            state.peers[pi].resolved = res.addr.clone();
            state.peers[pi].dial_next = 0;
        }
        state.peers[pi].resolved_at = t;
        state.peers[pi].resolve_err = resolve::OK;
        let uuid = state.peers[pi].uuid.clone();
        if state.peers[pi].connected || peer_dialing(state, &uuid) {
            continue;
        }
        peer_dial_resolved(state, pi, t);
    }
    irchub::admin::addr_wait_tick(state, t);
    // 2.5.7 PL-2: an FCrDNS answer changed: the local bots at that address
    // (link, IRC source, or our public ip for a private link) owe an I| push
    // (hash-checked, coalesced).
    while let Some(fip) = resolve::fcrdns_take_changed() {
        for k in 0..state.clients.len() {
            let c = &state.clients[k];
            if c.typ != ClientType::Bot || !c.authenticated {
                continue;
            }
            let at = irchub::addr::ip_canon(state.bot_addr(c)).map(|(_, t)| t);
            let via_pub = irchub::pool_rec::ip_private(&c.ip)
                && !state.public_ip.is_empty()
                && irchub::addr::ip_canon(&state.public_ip)
                    .map(|(_, t)| t)
                    .as_deref()
                    == Some(fip.as_str());
            if at.as_deref() == Some(fip.as_str()) || c.bot_irc_src == fip || via_pub {
                irchub::client::bot_config_owe(&mut state.clients[k]);
            }
        }
    }
}

/// hub_check_peers(): reconnect to any peer we are not linked to.
fn check_peers(state: &mut HubState) {
    let t = now();
    resolve_poll(state);
    // hub set <hub> address marks its peer dial_now: that one goes out at
    // once; the round over every peer keeps its interval.
    let round = t - state.timers.last_peer_check >= PEER_RECONNECT_INTERVAL;
    if !round && !state.peers.iter().any(|p| p.dial_now) {
        return;
    }
    if round {
        state.timers.last_peer_check = t;
    }

    for pi in 0..state.peers.len() {
        if !round && !state.peers[pi].dial_now {
            continue;
        }
        state.peers[pi].dial_now = false;
        let uuid = state.peers[pi].uuid.clone();
        if state.peers[pi].connected || peer_dialing(state, &uuid) {
            continue;
        }
        let (ip, port) = (state.peers[pi].ip.clone(), state.peers[pi].port);
        let hp = irchub::addr::hostport(&ip, i64::from(port));
        // 2.5.6: a host name is looked up again for every attempt, on the
        // resolver thread (a lookup blocks; this is the event loop); the dial
        // goes out from resolve_poll when the answer lands.
        if irchub::addr::addr_is_name(&ip) {
            if state.peers[pi].resolve_job != 0 {
                // RS-1: a lookup that outlives its deadline is given up on (its
                // late answer matches no job and is dropped); the next round
                // asks again.
                if t - state.peers[pi].resolve_started > irchub::consts::HUB_DIAL_RESOLVE_SECS {
                    state.peers[pi].resolve_job = 0;
                    state.peers[pi].resolve_err = irchub::resolve::TIMEOUT;
                    state.peers[pi].resolve_err_at = t;
                    hlog_warning!(
                        "[PEER] Cannot dial {hp} for {}: {}\n",
                        state.who('h', &uuid),
                        irchub::resolve::err_text(irchub::resolve::TIMEOUT)
                    );
                }
                continue; // still being looked up
            }
            state.peers[pi].resolve_started = t;
            state.peers[pi].resolve_job = irchub::resolve::start(&ip);
            if state.peers[pi].resolve_job == 0 {
                hlog_warning!(
                    "[PEER] Cannot look up {hp} for {}: resolver busy\n",
                    state.who('h', &uuid)
                );
            }
            continue;
        }
        hlog_debug!("[PEER] Attempting to connect to {hp}...\n");
        if irchub::addr::ip_parse(&ip).is_none() {
            hlog_warning!(
                "[PEER] Bad address {ip} for peer {}: not an IPv4 or IPv6 address or a host \
                 name\n",
                state.who('h', &uuid)
            );
            continue;
        }
        peer_dial(state, pi, &ip, t);
    }
}

/// Review 16: finish the dials check_peers started.  Ready (writable, or an
/// error) means the connect is done: up, the HUBv3 handshake runs, unless the
/// peer linked to us meanwhile (then this dial is not needed).  Past
/// CONNECT_TIMEOUT it is given up, as the blocking connect gave up.
fn finish_dials(state: &mut HubState, ready: &[(i32, bool, bool)]) {
    let t = now();
    let mut i = 0;
    while i < state.clients.len() {
        if !state.clients[i].dialing {
            i += 1;
            continue;
        }
        let fd = state.clients[i].fd;
        let is_ready = ready.iter().any(|&(f, rd, wr)| f == fd && (rd || wr));
        let pi = state
            .peers
            .iter()
            .position(|p| p.uuid == state.clients[i].dial_uuid);
        if !is_ready && t - state.clients[i].dial_started <= CONNECT_TIMEOUT as i64 && pi.is_some()
        {
            i += 1;
            continue;
        }
        state.clients[i].dialing = false;
        let Some(pi) = pi.filter(|&pi| !state.peers[pi].connected) else {
            // the peer was deleted, or it linked to us first
            auth::disconnect_client(state, i);
            continue;
        };
        let res = if is_ready {
            state.clients[i].sock.as_ref().map_or(
                Err(std::io::Error::from(std::io::ErrorKind::NotConnected)),
                net::finish_connect,
            )
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
        };
        if let Err(e) = res {
            let hp = irchub::addr::hostport(&state.peers[pi].ip, i64::from(state.peers[pi].port));
            // the address dialed, when the peer's is a host name
            let via = if state.clients[i].ip != state.peers[pi].ip {
                format!(" ({})", state.clients[i].ip)
            } else {
                String::new()
            };
            if is_ready {
                hlog_warning!("[PEER] Failed to connect to {hp}{via}: {e}\n");
            } else {
                hlog_warning!("[PEER] Failed to connect to {hp}{via} (timed out)\n");
            }
            auth::disconnect_client(state, i);
            continue;
        }
        state.clients[i].last_seen = t;
        state.peers[pi].connected = true;
        state.peers[pi].fd = fd;
        state.mesh_state_dirty = true;
        let before = state.clients.len();
        peer_handshake(state, i, pi);
        if state.clients.len() == before {
            i += 1; // else the handshake dropped it: the next client is at i
        }
    }
}

// ---------------------------------------------------------------------------
// Maintenance
// ---------------------------------------------------------------------------

fn maintenance(state: &mut HubState) {
    let t = now();
    if state.timers.last_mesh_gossip == 0 {
        state.timers.last_mesh_gossip = t;
    }
    if state.timers.last_client_scan == 0 {
        state.timers.last_client_scan = t;
    }
    if state.timers.last_ip_cleanup == 0 {
        state.timers.last_ip_cleanup = t;
    }

    // Bot presence: gossip our own bots to the peers, expire entries nobody
    // refreshed, and push the tree to bots when it changed.  All volatile.
    presence::presence_tick(state, t);
    irchub::pool::order_tick(state, t); // the bots' server orders
    irchub::pool::rebalance_tick(state, t); // server rebalance force waves

    // Rolling network upgrade: one step per tick (no-op unless running).
    upgrade::tick(state, t);

    // Channel-request elections: probe windows and hand-off timeouts.
    irchub::elect::tick(state, t);

    // Remote bot moves (CMD_BOT_MOVE_REQ): answer the consoles still waiting.
    irchub::admin::bot_move_tick(state, t);

    // Hub roll calls (the upgrade gates): end the ones whose wait ran out.
    irchub::rollcall::tick(state, t);

    // This hub's public address: at start, then daily (never blocks).
    irchub::pubip::tick(state, t);

    // 2.5.5 network id: seal, announce, known-hub set upkeep.
    irchub::netid::tick(state, t);

    // Expired bans: one `del` per ban, self-throttled to BAN_SWEEP_INTERVAL.
    irchub::modes::bans_sweep(state, t);

    // The full config push owed to the bots, coalesced across a burst.
    client::flush_bot_config(state, t);

    // Mesh-state gossip: every 5 min as a heartbeat, or immediately when the
    // peer topology changes (connect/disconnect sets mesh_state_dirty).
    if state.mesh_state_dirty || t - state.timers.last_mesh_gossip > 300 {
        state.timers.last_mesh_gossip = t;
        state.mesh_state_dirty = false;
        if !state.peers.is_empty() {
            mesh::broadcast_mesh_state(state);
        }
    }

    // Anti-entropy: stagger the first fire 30-90 s, then every
    // MESH_ANTI_ENTROPY_INTERVAL.
    if state.timers.last_anti_entropy == 0 {
        let jitter = i64::from(30 + crypto::random_below(61));
        state.timers.last_anti_entropy = t - (MESH_ANTI_ENTROPY_INTERVAL - jitter);
    }
    if t - state.timers.last_anti_entropy > MESH_ANTI_ENTROPY_INTERVAL {
        state.timers.last_anti_entropy = t;
        if !state.peers.is_empty() {
            let full_sync = mesh::generate_sync_packet(state);
            mesh::anti_entropy_round(state, &full_sync);
            irchub::uhist::digest_all(state);
        }
    }

    // Config write debounce.
    if state.config_dirty && t - state.last_config_write >= CONFIG_WRITE_DEBOUNCE_S {
        // HM-3: a failed write keeps the dirty flag and retries after the
        // debounce interval (the failure is logged by config::write).
        if config::write(state) {
            state.config_dirty = false;
            state.config_writes = state.config_writes.wrapping_add(1);
        }
        state.last_config_write = t;
    }

    // The IP allow/deny lists changed: the accept-time check only sees new
    // connections, so close the inbound ones the lists no longer permit.
    // (The admin who made the change is permitted: the change is refused
    // otherwise.)  Outbound peer links are operator-configured, not listed.
    if state.ip_acl_changed {
        state.ip_acl_changed = false;
        let mut i = 0;
        while i < state.clients.len() {
            let c = &state.clients[i];
            if c.inbound && !irchub::addr::ip_acl_permits(state, &c.ip) {
                hlog_warning!(
                    "[ACCESS_CONTROL] Closing {}: no longer permitted by the allow/deny lists\n",
                    c.ip
                );
                auth::disconnect_client(state, i);
                continue;
            }
            i += 1;
        }
    }

    ratelimit::hub_ip_blocks_tick(state, t); // 2.5.5: end expired blocks (logged)

    // IP rate-limit cleanup: every 5 minutes.
    if t - state.timers.last_ip_cleanup > 300 {
        ratelimit::cleanup_old_ip_limits(state);
        state.timers.last_ip_cleanup = t;
    }

    // Scheduled tombstone purge: daily, leader only.
    if state.purge_days_setting > 0 {
        if state.timers.last_purge == 0 {
            state.timers.last_purge = t;
        }
        if t - state.timers.last_purge > 86400 {
            state.timers.last_purge = t;
            state.config_dirty = true; // purge_last|: a restart keeps the day
            if mesh::should_initiate_scheduled_purge(state) {
                hlog_info!(
                    "[HUB] Running scheduled purge (older than {} days)\n",
                    state.purge_days_setting
                );
                let cutoff = t - i64::from(state.purge_days_setting) * 86400;
                let purged = mesh::execute_purge(state, cutoff, None);
                if purged > 0 {
                    hlog_info!("[HUB] Scheduled purge removed {purged} tombstones\n");
                }
                mesh::broadcast_purge(state, cutoff);
            } else {
                hlog_info!("[HUB] Scheduled purge skipped (not elected leader in mesh)\n");
            }
        }
    }

    // Client timeout/ping scan: every 5 s.  There is no need to walk 50+
    // clients four times a second when the ping window is 60 s and the
    // timeout is 180 s.
    if t - state.timers.last_client_scan >= 5 {
        if state.floor_retry
            && let Some((floor, _)) =
                irchub::access::admin_floor_restore(state, "deferred recovery")
        {
            mesh::broadcast_sync_to_peers(state, &floor, -1);
        }
        state.timers.last_client_scan = t;
        let mut i = 0;
        while i < state.clients.len() {
            let c = &state.clients[i];
            // An SSH console has no pings: the console thread owns its idle
            // timeout, and the socketpair closes when the session does.
            if c.internal {
                i += 1;
                continue;
            }
            // Phase 3: a v2 peer link lives on the 15 s digest, so it is dropped
            // after P2_LINK_TIMEOUT (3 missed digests) rather than CLIENT_TIMEOUT.
            let p2_keepalive = presence2::digest_keepalive(state, c);
            // A dialled peer link that has not answered gets no longer either.
            let unheard = c.typ == ClientType::Hub && c.authenticated && !c.peer_heard;
            let idle_limit = if p2_keepalive || unheard {
                presence2::P2_LINK_TIMEOUT
            } else {
                CLIENT_TIMEOUT
            };
            if t - c.last_seen > idle_limit {
                hlog_warning!("[HUB] Client {} timed out.\n", c.ip);
                auth::disconnect_client(state, i);
                continue;
            }
            // 2.5.7 (HC-5): sequenced both ways by LINK_SEQ_DEADLINE
            if client::link_seq_overdue(state, i, t) {
                auth::disconnect_client(state, i);
                continue;
            }
            let c = &state.clients[i];
            if c.send_dead {
                hlog_warning!("[HUB] {}: send failed — dropping\n", state.who_client(i));
                auth::disconnect_client(state, i);
                continue;
            }
            // 2.5.7: a bot that overflowed its own queue during this stall and
            // took nothing for OVERFLOW_STALL_TIMEOUT floods replies it does
            // not read: dropped well before WRITE_STALL_TIMEOUT.
            if c.typ == ClientType::Bot
                && c.has_pending_writes()
                && c.write_wait_since > 0
                && c.overflow_at >= c.write_wait_since
                && t - c.write_wait_since > OVERFLOW_STALL_TIMEOUT
            {
                hlog_warning!(
                    "[HUB] {} overflowed its queue and took no output for {}s — dropping\n",
                    state.who_client(i),
                    t - c.write_wait_since
                );
                auth::disconnect_client(state, i);
                continue;
            }
            // Output queued and none of it taken for WRITE_STALL_TIMEOUT: the
            // other end stopped reading (14b).  It reconnects once healthy.
            if c.has_pending_writes()
                && c.write_wait_since > 0
                && t - c.write_wait_since > WRITE_STALL_TIMEOUT
            {
                hlog_warning!(
                    "[HUB] {} took no output for {}s — dropping\n",
                    state.who_client(i),
                    t - c.write_wait_since
                );
                auth::disconnect_client(state, i);
                continue;
            }
            // D4: reap connections that never authenticated within the
            // pre-auth window.  Uses connected_at (not last_seen) so a
            // slowloris that dribbles bytes to keep last_seen fresh is still
            // dropped.  Outbound CLIENT_HUB peers are trusted,
            // operator-configured endpoints and are exempt.
            if !c.authenticated
                && c.typ != ClientType::Hub
                && t - c.connected_at > PREAUTH_TIMEOUT_SEC
            {
                if c.bot_auth_state == irchub::state::BotAuthState::Quarantine {
                    hlog_info!(
                        "[REVOKE] Revoked {} did not answer the wipe (an older build?); \
                         closed\n",
                        state.who_client(i)
                    );
                } else {
                    hlog_warning!(
                        "[HUB] Pre-auth timeout for {} ({}s, no handshake) — dropping\n",
                        c.ip,
                        t - c.connected_at
                    );
                }
                auth::disconnect_client(state, i);
                continue;
            }
            // A deleted bot told CMD_BOT_RETIRE that never answered.
            if c.retiring && t - c.retire_sent > RETIRE_GRACE_SEC {
                hlog_info!(
                    "[REVOKE] Deleted {} did not answer the wipe; closed\n",
                    state.who_client(i)
                );
                auth::disconnect_client(state, i);
                continue;
            }
            // Phase 3: no ping on a v2 peer link — its 15 s digest is the
            // keepalive; other clients keep the 60 s ping.
            if c.authenticated && !p2_keepalive && t - c.last_seen > PING_INTERVAL {
                let ip = c.ip.clone();
                if !client::send_ping(state, i) {
                    hlog_warning!("Ping failed to {ip}. Disconnecting.\n");
                    auth::disconnect_client(state, i);
                    continue;
                }
            }
            i += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Setup wizard
// ---------------------------------------------------------------------------

/// -setup: read a user's public key — the pasted 88 chars, or a path to their
/// .public.b64 — show its fingerprint and confirm.  None on EOF.
fn setup_read_pubkey(who: &str) -> Option<String> {
    loop {
        let input = cli::ask("public key", 4096);
        if cli::eof() {
            return None;
        }
        if input.is_empty() {
            cli::err(&format!(
                "a public key is required: run ./keygen {who} on the admin's machine"
            ));
            continue;
        }
        // Private and public key files have the same shape; refuse a keygen
        // private file by name before it gets published in the a| record.
        if input.contains(".private.") {
            cli::err("that is a PRIVATE key file: it stays with the admin; give the .public.b64");
            continue;
        }
        let key = match crypto::pubkey_b64_decode(&input) {
            Some(raw) => Some((input.to_string(), raw)),
            None => {
                let from_file = fs::read_to_string(&*input).ok();
                // C: the first line, cut at its first blank
                let line = from_file.as_ref().map(|s| {
                    let l = s.lines().next().unwrap_or("");
                    l.split([' ', '\t', '\r', '\n'])
                        .next()
                        .unwrap_or("")
                        .to_string()
                });
                match line
                    .as_deref()
                    .filter(|l| !l.is_empty())
                    .and_then(|l| crypto::pubkey_b64_decode(l).map(|r| (l.to_string(), r)))
                {
                    Some(v) => Some(v),
                    None => {
                        cli::err(&format!(
                            "not an 88-char public key{} (the .public.b64, never the .private.b64)",
                            if from_file.is_some() {
                                " in that file"
                            } else {
                                ""
                            }
                        ));
                        None
                    }
                }
            }
        };
        let Some((b64, raw)) = key else { continue };
        cli::kv("fingerprint", &crypto::key_fingerprint(&raw));
        if cli::ask_yes("use this key?", true) {
            return Some(b64);
        }
        if cli::eof() {
            return None;
        }
    }
}

/// The two lines other nodes paste, from -setup's summary and -id.  The
/// address is the looked-up public one, else a specific bind (a wildcard
/// tells nobody).
fn print_paste_lines(state: &HubState, pub_b64: &str) {
    let ip = irchub::pubip::dial_address(state).unwrap_or("<this-hub's-address>");
    let name = if state.hub_friendly_name.is_empty() {
        "-"
    } else {
        state.hub_friendly_name.as_str()
    };
    cli::skv(
        "other hubs",
        "paste on the console of EACH hub that links to this one:",
    );
    print!(
        "\n   hub add {ip} {} {} {name} {pub_b64}\n\n",
        state.port, state.hub_uuid
    );
    cli::note(
        "Hub links are not shared through the mesh: every hub this one links with needs \
         this line, and this hub needs a hub add for each of them.",
    );
    cli::skv("bots", "paste on IRC (or give to ircbot -setup):");
    // "[v6]:port": what the bot's +hub reads
    let hp = irchub::addr::hostport(ip, i64::from(state.port));
    print!("\n   +hub {hp} {pub_b64}\n\n");
    if !state.public_ip.is_empty() {
        cli::note(&format!(
            "{} is this host's public address; hubs and bots on the same LAN can dial its \
             LAN address instead.",
            state.public_ip
        ));
    }
}

/// -setup: can this hub listen on ip:port?  A throwaway listener, bound
/// like the real one, then closed.  Err gets the reason.
fn setup_test_bind(ip: &str, port: i32) -> Result<(), String> {
    let Some(a) = irchub::addr::sockaddr_from_ip(ip, i64::from(port)) else {
        return Err("not an IPv4 or IPv6 address".to_string());
    };
    // as the real listener: "::" is dual-stack
    match net::test_bind(a) {
        Ok(_) => Ok(()),
        Err(e) => Err(match e.kind() {
            std::io::ErrorKind::AddrInUse => format!("port {port} is already in use"),
            std::io::ErrorKind::AddrNotAvailable => {
                format!("{ip} is not an address of this host")
            }
            std::io::ErrorKind::PermissionDenied => "ports below 1024 need privileges".to_string(),
            // strerror's text, as the C hub prints it
            _ => {
                let t = e.to_string();
                t.split(" (os error").next().unwrap_or(&t).to_string()
            }
        }),
    }
}

/// -setup "not the first hub": the network id and one hub of that network,
/// one field per prompt, each asked again until it is valid; the hub is added
/// through `admin::peer_add` (the console hub add's checks).  false = stdin
/// ended (C setup_join_network).
fn setup_join_network(state: &mut HubState) -> bool {
    cli::note(
        "Read these from a hub already on the network: ./irchub -id on its machine, or hub show <name> on the console of any hub of the network.",
    );
    let nid = loop {
        let v = cli::ask("network id", 64).to_ascii_lowercase();
        if cli::eof() {
            return false;
        }
        if irchub::netid::valid(&v) {
            break v;
        }
        cli::err("32 hex digits (the \"network id\" line of -id or hub show)");
    };
    cli::note("A hub of that network to link to:");
    let canon = loop {
        let v = cli::ask("address", 256);
        if cli::eof() {
            return false;
        }
        match irchub::addr::addr_canon(&v) {
            None => cli::err("an IPv4 or IPv6 address, or a host name"),
            Some((irchub::addr::AddrKind::Ip(_), c)) => break c,
            Some((irchub::addr::AddrKind::Name, c)) => {
                // 2.5.6: a host name is looked up now (blocking: the hub is
                // not running yet); one that does not resolve is asked again
                let r = irchub::resolve::now(&c);
                if r.err == irchub::resolve::OK {
                    cli::note(&format!("{c} resolves to {}", r.addr.join(", ")));
                    state.addr_ok = Some(r);
                    break c;
                }
                cli::err(&format!("{c}: {}", irchub::resolve::err_text(r.err)));
            }
        }
    };
    let port = loop {
        let v = cli::ask("port", 16);
        if cli::eof() {
            return false;
        }
        let (n, used) = irchub::cstr::strtoll(&v);
        if !v.is_empty() && used == v.len() && (1..=65535).contains(&n) {
            break n as i32;
        }
        cli::err("a port, 1-65535");
    };
    let uuid = loop {
        let v = cli::ask("uuid", 64).to_ascii_lowercase();
        if cli::eof() {
            return false;
        }
        let ok = irchub::cstr::is_uuid(&v);
        if ok && v != state.hub_uuid {
            break v;
        }
        cli::err(if ok {
            "that is this hub's own uuid"
        } else {
            "a uuid, 8-4-4-4-12 hex digits"
        });
    };
    let mut name = loop {
        let v = cli::ask("name", 64);
        if cli::eof() {
            return false;
        }
        if v.as_str() == "-" || name_valid(&v) {
            break v.to_string();
        }
        cli::err("letters, digits, '.', '_' or '-' (or - for none)");
    };
    if name == "-" {
        name.clear();
    }
    let key = loop {
        let v = cli::ask("public key", COMBINED_KEY_B64 + 8);
        if cli::eof() {
            return false;
        }
        let raw = irchub::admin::peer_key_decode(&v);
        let own = raw.is_some_and(|k| {
            k[..ED25519_KEY_LEN] == state.hub_ed25519_pub
                && k[ED25519_KEY_LEN..] == state.hub_x25519_pub
        });
        if raw.is_some() && !own {
            break v.to_string();
        }
        cli::err(if own {
            "that is this hub's own key"
        } else {
            "the 88-character public key (the \"public key\" line)"
        });
    };
    let added = irchub::admin::peer_add(state, &canon, port, &uuid, &name, &key);
    state.addr_ok = None;
    if let Err(e) = added {
        cli::err(&e.msg);
        return false;
    }
    state.net_join = nid.clone();
    state.net_join_ts = now();
    cli::ok(&format!(
        "joins network {nid} through {}",
        if name.is_empty() { &canon } else { &name }
    ));
    true
}

fn run_setup(state: &mut HubState) -> i32 {
    // as ircbot -setup: never write over a config, this hub's or a file
    // copied or renamed into its place, without reading it first
    if std::path::Path::new(HUB_CONFIG_FILE).exists() {
        eprintln!("Error: Config file '{HUB_CONFIG_FILE}' already exists.");
        return 1;
    }
    cli::header("irchub", HUB_VERSION, "setup");
    cli::note(&format!(
        "No {HUB_CONFIG_FILE} here yet: these steps write one, encrypted with a config password."
    ));
    let (mut admin_name, mut pub_b64_keep, mut id_fp, mut sshfp);
    let mut first_hub;
    loop {
        let mut step = 0;
        // a restart (no at the summary) begins from nothing
        state.user_records.clear();
        state.mask_records.clear();
        state.peers.clear();
        state.known_hubs.clear();
        state.net_id.clear();
        state.net_join.clear();
        state.net_sealed = false;
        state.net_id_ts = 0;
        state.net_join_ts = 0;
        admin_name = String::new();
        let mut admin_pub_b64 = String::new();

        step += 1;
        cli::step(step, "Listening");
        cli::note(
            "bind ip: one IPv4 or IPv6 address of this host to listen on, :: for every IPv4 \
             and IPv6 address, or empty for 0.0.0.0 (every IPv4 address).  Both are \
             test-bound before going on.",
        );
        loop {
            let pb = cli::ask("port", 16);
            if cli::eof() {
                return 1;
            }
            match pb.parse::<i64>() {
                Ok(v) if v > 0 && v < 65536 => state.port = v as i32,
                _ => {
                    cli::err("a port is 1-65535");
                    continue;
                }
            }
            let bind = cli::ask("bind ip (empty = 0.0.0.0)", 65);
            if cli::eof() {
                return 1;
            }
            // stored canonical (a mapped ::ffff:a.b.c.d as a.b.c.d)
            let canon = irchub::addr::ip_canon(&bind);
            if !bind.is_empty() && canon.is_none() {
                cli::err("not an IPv4 (a.b.c.d) or IPv6 address, or leave it empty for 0.0.0.0");
                continue;
            }
            state.bind_ip = match canon {
                Some((_, c)) if !bind.is_empty() => trunc_string(&c, 64),
                _ => "0.0.0.0".to_string(),
            };
            let hp = irchub::addr::hostport(&state.bind_ip, i64::from(state.port));
            if let Err(why) = setup_test_bind(&state.bind_ip, state.port) {
                cli::err(&format!("cannot listen on {hp}: {why}"));
                continue;
            }
            cli::ok(&format!(
                "{hp} is free{}",
                if bind.is_empty() {
                    " (0.0.0.0: every address of this host)"
                } else if state.bind_ip == "::" {
                    " (every IPv4 and IPv6 address of this host)"
                } else {
                    ""
                }
            ));
            break;
        }

        // What other hubs and bots should dial.  Display only: it fills the
        // paste lines below, and the running hub looks it up again at every
        // start and daily (public| in the config).
        step += 1;
        cli::step(step, "Public address");
        cli::note("Looked up over DNS (OpenDNS, then Google, then Cloudflare).");
        if let Some((ip, src)) = irchub::pubip::lookup() {
            state.public_ip = ip;
            state.public_ip_at = irchub::cstr::now();
            cli::ok(&format!(
                "{} ({})",
                state.public_ip,
                if src >= 0 {
                    irchub::pubip::source_name(src)
                } else {
                    "test hook"
                }
            ));
        } else {
            state.public_ip.clear();
            state.public_ip_at = 0;
            cli::note(
                "no answer: the lines below show <this-hub's-address>; the running hub tries \
                 again at start (hub show prints it).",
            );
        }

        step += 1;
        cli::step(step, "Name");
        cli::note("Shown on every console and in the mesh; 1-63 letters, digits, '.', '_' or '-'.");
        loop {
            let name = cli::ask("name", 128);
            if cli::eof() {
                cli::err("no hub name given");
                return 1;
            }
            if name.len() > 63 {
                cli::err("longer than 63 characters");
                continue;
            }
            if name_valid(&name) {
                state.hub_friendly_name = name.to_string();
                break;
            }
            cli::err(
                "it is written into config lines and hub handshakes: 1-63 letters, digits, '.', '_' or '-'",
            );
        }

        step += 1;
        cli::step(step, "Config password");
        loop {
            // CF2-1: a longer password is refused, never cut to fit
            let (p1, fit) = match cli::ask_secret("password", MAX_PASS) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Password terminal error: {e}");
                    return 1;
                }
            };
            if !fit {
                cli::err(&format!(
                    "that password is too long (at most {} characters): pick another",
                    MAX_PASS - 1
                ));
                continue;
            }
            let (p2, fit2) = match cli::ask_secret("confirm", MAX_PASS) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Password terminal error: {e}");
                    return 1;
                }
            };
            if fit2 && !p1.is_empty() && *p1 == *p2 {
                cli::ok("the passwords match");
                state.set_config_pass(&p1);
                break;
            }
            if cli::eof() {
                return 1;
            }
            cli::err("the passwords do not match, or are empty: again");
        }

        // Per-hub independent keypair (no shared-keypair mesh).  Generate
        // fresh and export only the public key; the private key stays inside
        // the encrypted config — no plaintext hub_private.b64 file is dumped.
        step += 1;
        cli::step(step, "Identity (generated here, Curve25519)");
        let Some(uuid) = crypto::gen_uuid_v4() else {
            cli::err("RNG failure");
            return 1;
        };
        state.hub_uuid = uuid;
        let Some((priv64, pub64)) = crypto::generate_combined_keypair() else {
            cli::err("key generation failed");
            return 1;
        };
        state.set_hub_priv(&priv64);
        state.set_hub_pub(&pub64);
        state.hub_keys_loaded = true;
        id_fp = crypto::key_fingerprint(&pub64);
        pub_b64_keep = crypto::b64_encode(&pub64);
        // What ssh shows admins on their first login to the console.
        sshfp = irchub::console::ssh_fingerprint(&state.hub_ed25519_pub);
        cli::kv("uuid", &state.hub_uuid);
        cli::kv("public key", &pub_b64_keep);
        cli::kv("fingerprint", &id_fp);
        cli::kv("host key", &format!("ssh-ed25519 {sshfp}"));
        cli::note(&format!(
            "Setup will also write the public key to hub_public.b64; the private key never leaves this machine (it is stored encrypted in {HUB_CONFIG_FILE}).  ./irchub -id prints all of this again at any time."
        ));

        // Admin user setup — creates the first a| and m| records.  Admins
        // have no password: the operator generates the admin's keypair on the
        // admin's own machine (keygen <name>) and imports only the PUBLIC key
        // here.  The hub never sees or prints a user's private key.
        // 2.5.5: the network this hub belongs to.  The first hub of a new
        // network seals an id now; any other hub names that id and one hub
        // of the network, and takes the id, admins and config from it on
        // its first link (net_join|, netid.rs).
        step += 1;
        cli::step(step, "Network");
        cli::note(
            "Every hub and bot of one network shares its network id; hubs of different networks never link.",
        );
        first_hub = cli::ask_yes("Is this the first hub of a new network?", true);
        if cli::eof() {
            return 1;
        }
        if first_hub {
            if !irchub::netid::setup_mint(state) {
                cli::err("no random bytes for a network id");
                return 1;
            }
            cli::ok(&format!("network id {} (sealed)", state.net_id));
        } else if !setup_join_network(state) {
            return 1;
        }

        if first_hub {
            step += 1;
            cli::step(step, "First admin");
            cli::note(
                "The first named admin can log in to this hub's SSH console and command bots over IRC.  Admins sign in with a Curve25519 key, not a password: on the admin's own machine run ./keygen <name> (irchub/bin/keygen or ircbot/utils/keygen), keep the <ts>_<name>.private.b64 there (chmod 600) and give the <ts>_<name>.public.b64 here.",
            );
            while admin_name.is_empty() {
                let n = cli::ask("name", 64);
                if cli::eof() {
                    break;
                }
                if n.contains(' ') || n.contains('|') {
                    cli::err("a name with no spaces or '|' (e.g. admin)");
                    continue;
                }
                admin_name = n.to_string();
            }
            if admin_name.is_empty() {
                cli::err("no admin name given: setup stopped");
                return 1;
            }
            let Some(apk) = setup_read_pubkey(&admin_name) else {
                cli::err("no public key given: setup stopped");
                return 1;
            };
            admin_pub_b64 = apk;
            let Some(admin_uuid) = crypto::gen_uuid_v4() else {
                cli::err("RNG failure");
                return 1;
            };
            let t = now();
            state.user_records.push(UserRecord {
                uuid: admin_uuid.clone(),
                name: admin_name.clone(),
                pubkey_b64: admin_pub_b64.clone(),
                has_pubkey: true,
                typ: 'a',
                is_active: true,
                last_seen: 0,
                timestamp: t,
            });

            cli::note(
                "Usermasks the admin is known by on IRC (e.g. nick!*@*.example.com); an empty line ends the list, at least one.",
            );
            let mut masks_added = 0;
            while state.mask_records.len() < MAX_HUB_USER_MASKS {
                let mask = cli::ask(&format!("usermask {}", masks_added + 1), MAX_MASK_LEN);
                if cli::eof() {
                    break;
                }
                if mask.is_empty() {
                    if masks_added == 0 {
                        cli::err("at least one usermask");
                        continue;
                    }
                    break;
                }
                if !mask.contains('!') || !mask.contains('@') {
                    cli::err("a usermask holds '!' and '@' (nick!user@host)");
                    continue;
                }
                state.mask_records.push(MaskRecord {
                    uuid: admin_uuid.clone(),
                    mask: mask.to_string(),
                    is_active: true,
                    last_used: 0,
                    timestamp: t,
                });
                masks_added += 1;
            }
        } else {
            step += 1;
            cli::step(step, "Admins");
            cli::note(
                "None asked here: admins, users, channels and bans come from the network when this hub first links.",
            );
        }

        // The summary: every answer, and what to paste elsewhere.
        cli::summary("Summary");
        cli::skv("name", &state.hub_friendly_name);
        cli::skv(
            "listening",
            &format!(
                "{}{}",
                irchub::addr::hostport(&state.bind_ip, i64::from(state.port)),
                if irchub::addr::ip_is_wild(&state.bind_ip) {
                    " (every address)"
                } else {
                    ""
                }
            ),
        );
        cli::skv(
            "public",
            if state.public_ip.is_empty() {
                "(not found)"
            } else {
                &state.public_ip
            },
        );
        cli::skv("uuid", &state.hub_uuid);
        cli::skv("key", &id_fp);
        cli::skv("host key", &format!("ssh-ed25519 {sshfp}"));
        let dot = cli::g(cli::Glyph::Dot);
        if first_hub {
            cli::skv(
                "network id",
                &format!("{} {dot} sealed (new network)", state.net_id),
            );
        } else {
            let jp = &state.peers[0];
            let mut jk = [0u8; COMBINED_KEY_LEN];
            jk[..ED25519_KEY_LEN].copy_from_slice(&jp.ed_pub);
            jk[ED25519_KEY_LEN..].copy_from_slice(&jp.x25519_pub);
            cli::skv(
                "network id",
                &format!("{} {dot} joins it on the first link", state.net_join),
            );
            cli::skv(
                "links to",
                &format!(
                    "{} {dot} {} {dot} key {}",
                    if jp.friendly_name.is_empty() {
                        "-"
                    } else {
                        jp.friendly_name.as_str()
                    },
                    irchub::addr::hostport(&jp.ip, i64::from(jp.port)),
                    crypto::key_fingerprint(&jk)
                ),
            );
            cli::skv("its uuid", &jp.uuid);
            cli::skv("admins", "from the network (none here until it links)");
        }
        if first_hub {
            let afp = crypto::pubkey_b64_decode(&admin_pub_b64)
                .map(|r| crypto::key_fingerprint(&r))
                .unwrap_or_else(|| "?".to_string());
            cli::skv("admin", &format!("{admin_name} {dot} key {afp}"));
        }
        for (i, m) in state.mask_records.iter().enumerate() {
            cli::skv(if i == 0 { "usermasks" } else { "" }, &m.mask);
        }
        if first_hub {
            cli::skv(
                "admin login",
                &format!(
                    "ssh -i <ts>_{admin_name}_ed25519 -p {} {admin_name}@{}",
                    state.port,
                    irchub::pubip::dial_address(state).unwrap_or("<this hub>")
                ),
            );
        }
        print_paste_lines(state, &pub_b64_keep);
        if !first_hub {
            let jp = &state.peers[0];
            cli::note(&format!(
                "Paste the hub add line above on the console of {}: that is the network's consent.  Until then this hub dials it and is refused.",
                if jp.friendly_name.is_empty() {
                    &jp.ip
                } else {
                    &jp.friendly_name
                }
            ));
        }
        cli::rule();
        if cli::ask_yes(&format!("write {HUB_CONFIG_FILE}?"), true) {
            break;
        }
        if cli::eof() {
            return 1;
        }
        cli::note("Starting over.");
        state.hub_ed25519_priv.wipe();
        state.hub_x25519_priv.wipe();
        state.config_pass.wipe();
    }

    let saved = config::write(state);
    state.config_pass.wipe();
    state.config_key_forget();
    state.hub_ed25519_priv.wipe();
    state.hub_x25519_priv.wipe();
    if !saved {
        cli::err(&format!("could not write {HUB_CONFIG_FILE}"));
        return 1;
    }
    let tmp = format!("hub_public.b64.{}.tmp", std::process::id());
    let export = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            let result = f
                .write_all(pub_b64_keep.as_bytes())
                .and_then(|_| f.set_permissions(fs::Permissions::from_mode(0o644)))
                .and_then(|_| f.sync_all())
                .and_then(|_| fs::rename(&tmp, "hub_public.b64"));
            if result.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            result
        });
    if let Err(e) = export {
        cli::err(&format!(
            "wrote {HUB_CONFIG_FILE}, but public key export failed ({e}). Use ./irchub -id"
        ));
        return 1;
    }
    println!();
    cli::ok(&format!("wrote {HUB_CONFIG_FILE} and hub_public.b64"));
    cli::kv("next", "./irchub -p, then ./irchub");
    if first_hub {
        cli::note(&format!(
            "-p writes a machine-bound password file, so the hub starts without typing the password; ./irchub alone asks for it.  The admin's SSH key is the <ts>_{admin_name}_ed25519 keygen wrote with the IRC key."
        ));
    } else {
        cli::note(
            "-p writes a machine-bound password file, so the hub starts without typing the password; ./irchub alone asks for it.  Once it links it takes the network's id, admins and config; the network's admins log in here with their own keys.",
        );
    }
    println!();
    0
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

fn accept_one(state: &mut HubState, six: bool) {
    let l = if six {
        &state.listener6
    } else {
        &state.listener
    };
    let Some(listener) = l else {
        return;
    };
    let Ok((sock, addr)) = listener.accept() else {
        return;
    };
    let incoming_ip = net::peer_ip(&addr);

    if !ratelimit::check_ip_access_lists(state, &incoming_ip) {
        hlog_warning!("[HUB] Connection from {incoming_ip} rejected (access control)\n");
        return;
    }
    if !ratelimit::startup_admit(state, &incoming_ip) {
        return; // logged inside, at most once a minute
    }
    if !ratelimit::is_ip_allowed(state, &incoming_ip) {
        return; // logged inside (a block: at its start and end)
    }
    if state.clients.len() >= MAX_CLIENTS {
        return;
    }
    let fd = {
        use std::os::fd::AsRawFd;
        sock.as_raw_fd()
    };
    // D2: unauthenticated clients get a small buffer; it is grown to the
    // per-type bulk size once the handshake completes.
    let mut c = HubClient::new(sock, fd, &incoming_ip, PREAUTH_BUF_SIZE);
    c.inbound = true;
    c.last_pong_sent = 0;
    // First bytes decide: "SSH-" goes to the console.
    c.sniff_pending = true;
    c.sniff_deadline_ms = now_ms() + CONSOLE_SNIFF_MS;
    c.conn_counted = true;
    state.clients.push(c);
    ratelimit::increment_active_connections(state, &incoming_ip);
    hlog_info!("[HUB] Incoming connect: {incoming_ip}\n");
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// First-bytes sniff.  Bot and peer frames start with a 4-byte length;
/// "SSH-" read as one is ~1.4 GB, never valid, so the split is exact.  The
/// bytes are only peeked: the console gets the stream untouched.
fn sniff(state: &mut HubState) {
    let t = now_ms();
    let mut i = 0;
    while i < state.clients.len() {
        let c = &state.clients[i];
        if !c.sniff_pending || c.fd <= 0 {
            i += 1;
            continue;
        }
        let mut head = [0u8; 4];
        let r = nix::sys::socket::recv(
            c.fd,
            &mut head,
            nix::sys::socket::MsgFlags::MSG_PEEK | nix::sys::socket::MsgFlags::MSG_DONTWAIT,
        );
        match r {
            Ok(4) => {
                state.clients[i].sniff_pending = false;
                if &head == b"SSH-" {
                    irchub::console::handoff(state, i);
                    continue;
                }
            }
            Ok(0) => {
                auth::disconnect_client(state, i);
                continue;
            }
            Err(nix::errno::Errno::EAGAIN) | Err(nix::errno::Errno::EINTR) | Ok(_) => {
                if t >= c.sniff_deadline_ms {
                    // bot/peer protocol from here
                    state.clients[i].sniff_pending = false;
                }
            }
            Err(_) => {
                auth::disconnect_client(state, i);
                continue;
            }
        }
        i += 1;
    }
}

/// One readable SSH console link: read what the socketpair has.
fn read_console(state: &mut HubState, ci: usize) {
    state.clients[ci].compact_recv();
    let space = state.clients[ci]
        .recv_cap
        .saturating_sub(state.clients[ci].recv_buf.len());
    let r = {
        let c = &mut state.clients[ci];
        let Some(l) = c.console.as_mut() else { return };
        let mut chunk = vec![0u8; space.min(64 * 1024)];
        match std::io::Read::read(&mut l.stream, &mut chunk) {
            Ok(n) => {
                c.recv_buf.extend_from_slice(&chunk[..n]);
                Ok(n)
            }
            Err(e) => Err(e),
        }
    };
    match r {
        Ok(0) if space > 0 => {
            auth::disconnect_client(state, ci);
            return;
        }
        Ok(_) => state.clients[ci].last_seen = now(),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(_) => {
            auth::disconnect_client(state, ci);
            return;
        }
    }
    client::handle_client_data(state, ci);
}

/// One readable client: fill its buffer, then hand whole frames to the pump.
fn read_one(state: &mut HubState, fd: i32) {
    let Some(ci) = state.client_by_fd(fd) else {
        return;
    };
    if state.clients[ci].internal {
        read_console(state, ci);
        return;
    }
    state.clients[ci].compact_recv();
    let space = state.clients[ci]
        .recv_cap
        .saturating_sub(state.clients[ci].recv_buf.len());

    if space > 0 {
        let n = {
            let c = &mut state.clients[ci];
            let Some(sock) = &mut c.sock else { return };
            let mut buf = std::mem::take(&mut c.recv_buf);
            let r = net::read_into(sock, &mut buf, space);
            c.recv_buf = buf;
            r
        };
        match n {
            Ok(0) | Err(_) => {
                auth::disconnect_client(state, ci);
                return;
            }
            Ok(_) => state.clients[ci].last_seen = now(),
        }
    } else if !state.clients[ci].has_buffered_frame() {
        // A full buffer with no whole frame in it cannot happen with a valid
        // length prefix, so the stream is bad.
        hlog_warning!("[HUB] Buffer overflow {}\n", state.clients[ci].ip);
        auth::disconnect_client(state, ci);
        return;
    }
    // A full buffer that still holds whole frames is not an overflow: handle
    // them and read the rest next pass.
    client::handle_client_data(state, ci);
}

/// HM-9: the one cleanup for an exit once the config password or the hub keys
/// are in `state`: wipe both and forget the derived config key.
fn wipe_state(state: &mut HubState) {
    state.hub_ed25519_priv.wipe();
    state.hub_x25519_priv.wipe();
    state.config_pass.wipe();
    state.config_key_forget();
}

/// An early exit of `run`: the wipe, then the pid file goes while the lock is
/// still held.
fn early_exit(state: &mut HubState, rc: i32) -> i32 {
    wipe_state(state);
    let _ = fs::remove_file(HUB_PID_FILE);
    state.pid_file = None;
    rc
}

fn run(mut state: HubState, password: Zeroizing<String>, stop: &Arc<AtomicBool>) -> i32 {
    // The config password must be in place BEFORE the load: config::load
    // rewrites the file itself when it dedups or migrates records (the
    // passwordless migration drops every password on the first start), and
    // that write reads the stored password — unset, it would re-encrypt the
    // config under an empty password and lock the hub out on the next start.
    state.set_config_pass(&password);
    if !config::load(&mut state, &password) {
        println!("Config load failed. Run -setup.");
        hlog_error!("[HUB] Config load failed.\n");
        return early_exit(&mut state, 1);
    }
    irchub::uhist::boot(&mut state);
    irchub::upgrade::plan_boot(&mut state);
    irchub::presence2::init(&mut state); // bumps the boot counter: after the config gave us our uuid
    drop(password);
    logging::set_levels(state.log_level, state.console_log_level);
    logging::set_max_size(state.log_max_size);

    // Ensure next_lamport_seq is above the time-based floor even on the first
    // boot (when no lamport_seq key exists in the config).
    let time_floor = (now() as u64) << 10;
    if state.next_lamport_seq < time_floor {
        state.next_lamport_seq = time_floor;
    }

    if state.bind_ip.is_empty() {
        state.bind_ip = "127.0.0.1".to_string();
    }

    if !state.hub_keys_loaded {
        hlog_error!("No Curve25519 keypair in config. Re-run -setup.\n");
        return early_exit(&mut state, 1);
    }
    irchub::netid::start(&mut state); // 2.5.5: network id + this hub's own key in the set
    if !state.net_join.is_empty() {
        hlog_info!(
            "[NET] set up to join network {}: it links to its configured hub, then takes the network's id, admins and config; no console login until then\n",
            &state.net_join[..8]
        );
    }

    // Per-hub independent keypairs: peers without a registered pubkey are
    // refused at handshake time — the operator must add each peer with its
    // own pubkey via the console.
    let peerless = state.peers.iter().filter(|p| !p.has_pubkey).count();
    if peerless > 0 {
        hlog_warning!(
            "[HUB] {peerless} peer(s) lack a Curve25519 pubkey and will be refused on connect. Re-add them with the key ./irchub -id prints on that hub (console: hub add / hub set <hub> key).\n"
        );
    }

    hlog_info!(
        "[HUB] Started on port {} (PID: {})\n",
        state.port,
        std::process::id()
    );

    // 2.5.5 H4: bind_ip picks the family (net::bind_addr); an empty or
    // invalid bind_ip falls back to 0.0.0.0 as before.
    let addr: SocketAddr = match net::bind_addr(&state.bind_ip, state.port) {
        Ok(a) => {
            let hp = irchub::addr::hostport(&state.bind_ip, i64::from(state.port));
            if state.bind_ip.is_empty() || state.bind_ip == "0.0.0.0" {
                hlog_info!("[HUB] Binding to 0.0.0.0:{} (all interfaces)\n", state.port);
            } else if irchub::addr::ip_is_wild(&state.bind_ip) {
                hlog_info!("[HUB] Binding to {hp} (all interfaces, IPv4 and IPv6)\n");
            } else {
                hlog_info!("[HUB] Binding to {hp}\n");
            }
            a
        }
        Err(fallback) => {
            hlog_warning!("[HUB] Invalid bind_ip: {}, using 0.0.0.0\n", state.bind_ip);
            fallback
        }
    };
    let mut addr = addr;
    let mut res = net::listen_on(addr);
    // 2.5.5 H4: "::" on a host with IPv6 turned off (no AF_INET6, or no IPv6
    // address at all) listens on every IPv4 address instead, as 0.0.0.0.
    if let Err(e) = &res
        && addr.is_ipv6()
        && irchub::addr::ip_is_wild(&state.bind_ip)
        && matches!(
            net::listen_errno(e),
            Some(nix::libc::EAFNOSUPPORT | nix::libc::EADDRNOTAVAIL)
        )
    {
        let (net::ListenError::Socket(io) | net::ListenError::Bind(io)) = e;
        hlog_warning!(
            "[HUB] IPv6 is off on this host ({}): listening on 0.0.0.0:{}, IPv4 only\n",
            net::strerror(io),
            state.port
        );
        addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            state.port as u16,
        );
        res = net::listen_on(addr);
    }
    match res {
        Ok((l, v6err)) => {
            if let Some(e) = v6err {
                hlog_warning!("[HUB] Cannot set IPV6_V6ONLY on the listener: {e}\n");
            }
            state.listener = Some(l);
            // the address actually bound, in canonical text
            state.listen_ip = irchub::addr::ip_text(&addr.ip());
            state.listen_port = state.port;
        }
        Err(net::ListenError::Socket(e)) => {
            hlog_error!(
                "[HUB] Cannot open the listening socket: {}\n",
                net::strerror(&e)
            );
            return early_exit(&mut state, 1);
        }
        Err(net::ListenError::Bind(_)) => {
            hlog_error!("[HUB] Bind failed\n");
            return early_exit(&mut state, 1);
        }
    }

    // 2.5.5 H4: bind_ip6 = a second listener, IPv6 only, beside an IPv4
    // bind_ip (one IPv4 and one IPv6 address of a host with several).  It is
    // an extra: a failure is logged and the hub runs on bind_ip alone.
    state.listener6 = None;
    state.listen_ip6.clear();
    if !state.bind_ip6.is_empty() && addr.is_ipv6() {
        hlog_warning!(
            "[HUB] bind_ip6 {} ignored: bind_ip is IPv6 already\n",
            state.bind_ip6
        );
    } else if !state.bind_ip6.is_empty() {
        let hp6 = irchub::addr::hostport(&state.bind_ip6, i64::from(state.port));
        let a6 = irchub::addr::sockaddr_from_ip(&state.bind_ip6, i64::from(state.port));
        match a6.map(net::listen_on6) {
            Some(Ok(l)) => {
                state.listener6 = Some(l);
                if let Some(a6) = a6 {
                    state.listen_ip6 = irchub::addr::ip_text(&a6.ip());
                }
                hlog_info!("[HUB] Also listening on {hp6} (IPv6)\n");
            }
            Some(Err(Some(e))) => hlog_warning!(
                "[HUB] Cannot listen on {hp6} too: {} (IPv4 only)\n",
                net::strerror(&e)
            ),
            _ => hlog_warning!(
                "[HUB] Cannot listen on {hp6} too: not an IPv6 address of this host (IPv4 only)\n"
            ),
        }
    }

    storage::init();

    // The SSH admin console (docs/console.md) shares this port: its thread
    // starts before the first accept.  A hub whose console cannot start still
    // serves its bots and peers, but no admin can reach it.
    if !irchub::console::start(&mut state) {
        hlog_error!(
            "[CONSOLE] SSH console unavailable — no admin access to this hub until it restarts\n"
        );
    }

    while state.running && !stop.load(Ordering::Relaxed) {
        check_peers(&mut state);
        maintenance(&mut state);

        // Frames already read but not yet handled (the pump's 8-per-call
        // cap): poll instead of sleeping, so they are handled this pass.
        let buffered = state.clients.iter().any(HubClient::has_buffered_frame);
        let sniffing = state.clients.iter().any(|c| c.sniff_pending);
        let timeout_ms: u16 = if buffered {
            0
        } else if sniffing {
            10
        } else {
            250
        };

        let (listener_ready, listener6_ready, wake_ready, ready) = {
            let Some(listener) = &state.listener else {
                break;
            };
            let mut watches = vec![net::watch_listener(listener)];
            if let Some(l6) = &state.listener6 {
                watches.push(net::watch_listener(l6));
            }
            let l6_slot = state.listener6.is_some();
            if let Some(core) = &state.console {
                watches.push(net::Watch {
                    fd: std::os::fd::AsFd::as_fd(&core.wake),
                    write: false,
                });
            }
            let wake_slot = state.console.is_some();
            let mut fds = Vec::with_capacity(state.clients.len());
            for c in &state.clients {
                // Not read until its first bytes are known (see sniff()).
                if c.sniff_pending {
                    continue;
                }
                if let Some(l) = &c.console {
                    watches.push(net::Watch {
                        fd: std::os::fd::AsFd::as_fd(&l.stream),
                        write: l.has_pending(),
                    });
                    fds.push(c.fd);
                    continue;
                }
                if c.fd > 0
                    && let Some(s) = &c.sock
                {
                    // Only watch writability when the per-peer queue or the
                    // in-flight cipher buffer has bytes pending.  Otherwise
                    // poll would return writable for every idle socket and
                    // burn CPU — exactly the failure mode docs/cpu.md warned
                    // about.
                    watches.push(net::watch(s, c.dialing || c.has_pending_writes()));
                    fds.push(c.fd);
                }
            }
            let r = net::poll_fds(&watches, timeout_ms);
            let lr = r[0].0;
            let l6 = usize::from(l6_slot);
            let lr6 = l6_slot && r[1].0;
            let wr = wake_slot && r[1 + l6].0;
            let skip = 1 + l6 + usize::from(wake_slot);
            let ready: Vec<(i32, bool, bool)> = fds
                .into_iter()
                .zip(r.into_iter().skip(skip))
                .map(|(f, (rd, wr))| (f, rd, wr))
                .collect();
            (lr, lr6, wr, ready)
        };

        // Dials whose connect finished (or timed out) first: a finished one
        // is a peer whose handshake goes out now.  What is still dialing is
        // left out of the passes below.
        finish_dials(&mut state, &ready);
        let ready: Vec<(i32, bool, bool)> = ready
            .into_iter()
            .filter(|&(fd, _, _)| {
                state
                    .client_by_fd(fd)
                    .is_some_and(|ci| !state.clients[ci].dialing)
            })
            .collect();

        // Drain writable peers FIRST.  This keeps URGENT op-flow traffic
        // prompt and prevents queues from accumulating across the read pass,
        // which can itself enqueue more outbound traffic.
        for &(fd, _, writable) in &ready {
            if writable && let Some(ci) = state.client_by_fd(fd) {
                queue::drain_writable(&mut state.clients[ci]);
            }
        }

        if listener_ready {
            accept_one(&mut state, false);
        }
        if listener6_ready {
            accept_one(&mut state, true);
        }
        if wake_ready {
            irchub::console::on_wake(&mut state);
        }
        if sniffing {
            sniff(&mut state);
        }

        for &(fd, readable, _) in &ready {
            if readable {
                read_one(&mut state, fd);
            } else if state
                .client_by_fd(fd)
                .is_some_and(|ci| state.clients[ci].has_buffered_frame())
            {
                // Nothing new on the socket, but frames left over from an
                // earlier read: without this they wait for the sender's next
                // packet (a burst of peer records took minutes).
                if let Some(ci) = state.client_by_fd(fd) {
                    client::handle_client_data(&mut state, ci);
                }
            }
        }

        // Events and log lines for the SSH consoles.
        irchub::console::tick(&mut state);
    }

    // Shutdown.  The locked pid file is what says "this hub is running" (to
    // tooling, and to a second copy's single-instance check), so it goes
    // last: first the port and every link close and acknowledged changes
    // still inside the write debounce reach the config, then the file is
    // unlinked while still locked, then the lock is released.  Dropping it
    // first let an immediate restart find the port still bound.
    let sig = if stop.load(Ordering::Relaxed) { 1 } else { 0 };
    hlog_info!("[HUB] Shutting down (signal {sig}).\n");
    irchub::update::stage_kill_build(); // a stage's build does not outlive the hub
    state.listener = None;
    state.listener6 = None;
    while !state.clients.is_empty() {
        let last = state.clients.len() - 1;
        auth::disconnect_client(&mut state, last);
    }
    irchub::console::stop(&mut state);
    // 2.5.6: the ACL hits are only ever written here or with a config write
    // made for something else: a hit never writes the file by itself.
    if state.acl_hits_dirty {
        state.config_dirty = true;
    }
    if state.config_dirty {
        if !config::write(&mut state) {
            hlog_error!("[HUB] The last config change could not be saved at shutdown\n");
        }
        state.config_dirty = false;
    }

    wipe_state(&mut state);

    let _ = fs::remove_file(HUB_PID_FILE);
    state.pid_file = None;
    logging::close();
    0
}

/// `irchub -selftest`: prints `selftest: OK irchub <version> <variant>` and
/// returns 0, or `selftest: FAIL <reason>` and 1.  Never writes the config
/// (config::READ_ONLY): the running build still owns it.
fn selftest() -> i32 {
    let fail = |why: &str| {
        println!("selftest: FAIL {why}");
        1
    };
    if let Some(f) = irchub::update::tls_cpu_missing() {
        return fail(&format!(
            "this CPU lacks {f}, which the Rust build's TLS needs — use the C build"
        ));
    }
    // The swap happens in this directory: one another user owns is refused at start (a
    // group/other-writable one we own is tightened there).
    if !fs::metadata(".").is_ok_and(|m| m.uid() == nix::unistd::geteuid().as_raw()) {
        return fail("this directory is not owned by this user");
    }
    if fs::metadata(HUB_CONFIG_FILE).is_err() {
        return fail(&format!("no {HUB_CONFIG_FILE}"));
    }
    // 2.5.1 reads only the 600k key; a pass file 2.5.0 never got to rewrite
    // is refused here so the upgrade reports it instead of leaving a hub that
    // cannot start.
    let password = match passfile_load(HUB_PASS_FILE) {
        Some(p) if !p.is_empty() => p,
        _ => {
            return fail(&format!(
                "cannot read {HUB_PASS_FILE} (written before 2.5.0? restart once on 2.5.0, or rewrite it with -p)"
            ));
        }
    };
    let mut state = HubState::new();
    state.log_level = HUB_DEFAULT_LOG_LEVEL;
    state.log_max_size = HUB_LOG_FILE_SIZE;
    config::READ_ONLY.store(true, std::sync::atomic::Ordering::Relaxed);
    state.set_config_pass(&password);
    let ok = config::load(&mut state, &password);
    state.config_pass.wipe();
    state.config_key_forget();
    if !ok {
        let why = config::refusal();
        return fail(if why.is_empty() {
            "the config did not load (see the log)"
        } else {
            &why
        });
    }
    println!(
        "selftest: OK irchub {HUB_VERSION} {}",
        irchub::update::host_variant()
    );
    0
}

/// `irchub -id`: print this hub's name, uuid, public key and fingerprints —
/// what another hub's `hub add` and a bot's -setup / +hub need — from the
/// config (the key lives there; hub_public.b64 is only -setup's copy), and
/// exit.  Read-only: no daemon, no PID lock, no config rewrite.
fn identity(password: Zeroizing<String>) -> i32 {
    let mut state = HubState::new();
    state.log_level = HUB_DEFAULT_LOG_LEVEL;
    state.log_max_size = HUB_LOG_FILE_SIZE;
    config::READ_ONLY.store(true, std::sync::atomic::Ordering::Relaxed);
    state.set_config_pass(&password);
    let ok = config::load(&mut state, &password);
    drop(password);
    state.config_pass.wipe();
    state.config_key_forget();
    // The public key is derived from the private key, not taken from the
    // stored pub| copy: that is what peers and bots must pin.
    let pub64 = (ok && state.hub_keys_loaded)
        .then(|| crypto::combined_pub_from_priv(&state.hub_priv_combined()));
    state.hub_ed25519_priv.wipe();
    state.hub_x25519_priv.wipe();
    if !ok {
        let why = config::refusal();
        if why.is_empty() {
            eprintln!("Cannot load {HUB_CONFIG_FILE} (wrong password?).");
        } else {
            eprintln!("Cannot load {why}");
        }
        return 1;
    }
    let Some(pub64) = pub64.filter(|_| !state.hub_uuid.is_empty()) else {
        eprintln!("{HUB_CONFIG_FILE} has no hub key or uuid; re-run -setup.");
        return 1;
    };
    if pub64[..32] != state.hub_ed25519_pub || pub64[32..] != state.hub_x25519_pub {
        eprintln!(
            "Note: the stored public key does not match the private key; the key below is the right one (console: hub set pubkey)."
        );
    }
    let pub_b64 = crypto::b64_encode(&pub64);
    let mut ed = [0u8; 32];
    ed.copy_from_slice(&pub64[..32]);
    let name = if state.hub_friendly_name.is_empty() {
        "-"
    } else {
        state.hub_friendly_name.as_str()
    };
    cli::header("irchub", HUB_VERSION, "identity");
    println!();
    cli::skv("name", name);
    cli::skv("uuid", &state.hub_uuid);
    cli::skv(
        "listening",
        &irchub::addr::hostport(
            if state.bind_ip.is_empty() {
                "0.0.0.0"
            } else {
                state.bind_ip.as_str()
            },
            i64::from(state.port),
        ),
    );
    // -id stays read-only: a fresh lookup is shown (and used for the paste
    // lines below) but never written; on failure, the address the running
    // hub last looked up.
    if let Some((ip, _src)) = irchub::pubip::lookup() {
        state.public_ip = ip;
        cli::skv("public", &format!("{} (looked up now)", state.public_ip));
    } else if !state.public_ip.is_empty() && state.public_ip_at > 0 {
        let when = jiff::Timestamp::from_second(state.public_ip_at)
            .map(|t| {
                t.to_zoned_datetime(jiff::tz::TimeZone::system())
                    .strftime("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_else(|_| "?".to_string());
        cli::skv(
            "public",
            &format!("{} (lookup failed; last looked up {when})", state.public_ip),
        );
    } else if !state.public_ip.is_empty() {
        cli::skv(
            "public",
            &format!("{} (lookup failed; stored)", state.public_ip),
        );
    } else {
        cli::skv("public", "(lookup failed; none stored)");
    }
    if state.net_id.is_empty() && !state.net_join.is_empty() {
        cli::skv(
            "network id",
            &format!(
                "joining {} (on the first link to a hub of it)",
                state.net_join
            ),
        );
    } else if state.net_id.is_empty() {
        cli::skv(
            "network id",
            "none yet (set when the first bot or hub links)",
        );
    } else {
        cli::skv(
            "network id",
            &format!(
                "{} {} {}",
                state.net_id,
                cli::g(cli::Glyph::Dot),
                if state.net_sealed {
                    "sealed"
                } else {
                    "provisional"
                }
            ),
        );
    }
    cli::skv("public key", &pub_b64);
    cli::skv("fingerprint", &crypto::key_fingerprint(&pub64));
    cli::skv(
        "host key",
        &format!("ssh-ed25519 {}", irchub::console::ssh_fingerprint(&ed)),
    );
    print_paste_lines(&state, &pub_b64);
    cli::rule();
    0
}

fn main() {
    tool::harden_process();
    logging::install_panic_hook();

    // The C hub tuned glibc's mallopt() here: each accepted connection
    // allocated a ~33 KB hub_client_t, and glibc kept freed chunks of that
    // size in the arena, so a connect/close flood grew RSS even though the
    // structs were freed.  Rust's allocator returns large blocks to the OS on
    // free, and `HubClient` no longer carries fixed 33 KB buffers (the recv
    // and writing buffers are `Vec`s sized to what is actually in flight), so
    // there is nothing to tune.

    let args: Vec<String> = std::env::args().collect();
    // -checkupdate [variant]: verify the release channel and exit; needs no
    // config, no password and no PID lock.
    if let Some(i) = args.iter().skip(1).position(|a| a == "-checkupdate") {
        std::process::exit(irchub::update::check_cli(
            args.get(i + 2).map(String::as_str),
        ));
    }
    // -selftest: could this build run here?  Loads the config exactly as a
    // start would, then exits — no daemon, no PID lock, no network.  A hub-
    // driven upgrade runs the staged new build with it before swapping.
    if args.iter().skip(1).any(|a| a == "-selftest") {
        std::process::exit(selftest());
    }
    // -selftest (above) stays in the caller's directory: the updater runs a
    // staged build from a scratch subdirectory, against this hub's config.
    let Some(self_exe) = instance_dir_enter() else {
        std::process::exit(1)
    };
    let setup_mode = args.iter().skip(1).any(|a| a == "-setup");
    let passfile_mode = args.iter().skip(1).any(|a| a == "-p");
    let identity_mode = args.iter().skip(1).any(|a| a == "-id");

    let mut state = HubState::new();
    state.log_level = HUB_DEFAULT_LOG_LEVEL;
    state.log_max_size = HUB_LOG_FILE_SIZE;
    // The console log ring lives in its own mlock'd, MADV_DONTDUMP mapping
    // (console/mod.rs); allocated before the first line is logged.
    irchub::console::log_ring_init();
    logging::attach(state.log_level, state.console_log_level, state.log_max_size);

    if setup_mode {
        // HM-9: exit() runs no destructors, so every setup exit (the early
        // `return 1`s too) goes through one wipe of the password and keys.
        let rc = run_setup(&mut state);
        wipe_state(&mut state);
        std::process::exit(rc);
    }

    // -p: create/replace .irchub.pass from an interactive password prompt.
    if passfile_mode {
        cli::header("irchub", HUB_VERSION, "password file");
        cli::note(&format!(
            "{HUB_PASS_FILE} holds the config password, bound to this machine, so the hub starts without typing it."
        ));
        println!();
        // Both typed passwords live in mlock'd buffers (C: mlock(pass1/pass2)),
        // wiped by hand before every exit (process::exit skips Drop).  Each
        // prompt's Zeroizing line is wiped as soon as it is copied in.
        let mut pass1: irchub::secret::Locked<MAX_PASS> = irchub::secret::Locked::new();
        let mut pass2: irchub::secret::Locked<MAX_PASS> = irchub::secret::Locked::new();
        loop {
            let (p1, fit) = match cli::ask_secret("password", MAX_PASS) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Password terminal error: {e}");
                    std::process::exit(1);
                }
            };
            if !fit {
                // CF2-1: no config password is longer, so this one cannot be it
                cli::err(&format!(
                    "that password is too long (at most {} characters)",
                    MAX_PASS - 1
                ));
                continue;
            }
            pass1.set_str(&p1);
            drop(p1);
            if pass1.as_str().is_empty() {
                cli::err("the password cannot be empty");
                pass1.wipe();
                pass2.wipe();
                std::process::exit(1);
            }
            let (p2, fit2) = match cli::ask_secret("confirm", MAX_PASS) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Password terminal error: {e}");
                    std::process::exit(1);
                }
            };
            pass2.set_str(&p2);
            drop(p2);
            if fit2 && pass1.as_str() == pass2.as_str() {
                break;
            }
            cli::err("the passwords do not match: again");
            pass1.wipe();
            pass2.wipe();
        }
        if !matches!(fs::symlink_metadata(HUB_CONFIG_FILE),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        {
            let mut state = HubState::new();
            config::READ_ONLY.store(true, std::sync::atomic::Ordering::Relaxed);
            state.set_config_pass(pass1.as_str());
            let valid = config::load(&mut state, pass1.as_str());
            state.config_pass.wipe();
            state.config_key_forget();
            state.hub_ed25519_priv.wipe();
            state.hub_x25519_priv.wipe();
            if !valid {
                pass1.wipe();
                pass2.wipe();
                cli::err("cannot load config, password file unchanged");
                std::process::exit(1);
            }
        }
        let ok = passfile_create(HUB_PASS_FILE, pass1.as_str());
        pass1.wipe();
        pass2.wipe();
        if ok {
            cli::ok(&format!(
                "wrote {HUB_PASS_FILE} (0600, bound to this machine)"
            ));
            cli::kv("next", "./irchub");
            println!();
            return;
        }
        cli::err(&format!("could not write {HUB_PASS_FILE}"));
        std::process::exit(1);
    }

    // Refuse to proceed without a config — it avoids prompting into a dead
    // end.
    if fs::metadata(HUB_CONFIG_FILE).is_err() {
        eprintln!("No config file found. First run: ./irchub -setup");
        std::process::exit(1);
    }

    // Password resolution: .irchub.pass, then the stdin prompt.
    let password = match passfile_load(HUB_PASS_FILE) {
        Some(p) if !p.is_empty() => p,
        _ => {
            let p = match tool::read_pass_hidden("Config Password: ", MAX_PASS) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Password terminal error: {e}");
                    std::process::exit(1);
                }
            };
            if p.is_empty() {
                eprintln!("No password provided.");
                std::process::exit(1);
            }
            p
        }
    };

    if identity_mode {
        std::process::exit(identity(password));
    }

    if irchub::update::install_in_progress() {
        eprintln!("An upgrade is installing here; not starting");
        return;
    }
    irchub::update::stage_boot_clean();
    daemonize();

    // A stop signal sets the flag; the poll loop notices within its 250 ms
    // tick and main() shuts down in order.  The handler does nothing else:
    // stdio, unlink and exit() from a handler are unsafe (the signal can land
    // inside an allocation or a log write), and exiting there skipped the
    // pending config write and the secret wipes.
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        let _ = signal_hook::flag::register(sig, Arc::clone(&stop));
    }
    // HM-6 (C signal(SIGHUP, SIG_IGN)): a stray SIGHUP no longer kills the
    // hub without its orderly stop.  A handler on a flag nobody reads is the
    // same as ignoring it, without `unsafe`; nothing reloads.
    let _ = signal_hook::flag::register(
        signal_hook::consts::SIGHUP,
        Arc::new(AtomicBool::new(false)),
    );

    // The binary an upgrade replaces, and the one <exe>.prev sits beside
    // (resolved by instance_dir_enter() at startup).
    state.executable_path = self_exe;

    let Some(pid_file) = lock_pid_file() else {
        hlog_error!("Hub already running (PID file locked)\n");
        drop(password); // exit() runs no destructors: wipe it first
        std::process::exit(1);
    };
    state.pid_file = Some(pid_file);

    std::process::exit(run(state, password, &stop));
}
