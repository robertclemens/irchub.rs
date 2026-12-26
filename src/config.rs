//! The encrypted config file (hub_config.c): the a|/o| user-record codec,
//! the writer, and the loader with its one-shot migrations.
//!
//! File layout, unchanged from the C hub:
//!
//! ```text
//! salt[SALT_SIZE] | iv[GCM_IV_LEN] | tag[GCM_TAG_LEN] | AES-256-GCM(plaintext)
//! key = PBKDF2-HMAC-SHA256(config password, salt, PBKDF2_ITERATIONS)
//! ```

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use zeroize::Zeroizing;

use crate::connlimits::Group;
use crate::consts::*;
use crate::cstr::{atoll, now, split_fields, trunc_string};
use crate::state::{HubState, IpAcl, IpAclAdd, MaskRecord, UserRecord, lww_next_ts};
use crate::{access, crypto, storage};

// ---------------------------------------------------------------------------
// a|/o| user record codec (docs/passwordless.md §3.1)
// ---------------------------------------------------------------------------
//
//   uuid|name|pubkey|add/del|last_seen|ts|<reserved, empty>
//
// pubkey may be empty (a user not given a key yet).

/// A field that is exactly a valid 88-char combined public key.
fn field_pubkey(f: &str) -> Option<String> {
    if f.len() != COMBINED_KEY_B64 {
        return None;
    }
    crypto::pubkey_b64_decode(f).map(|_| f.to_string())
}

/// hub_parse_opt_value(): the value of an opt line, `<letters>|<ts>` —
/// including the `|<ts>` form a clear produces, which a plain `%[^|]|%lld`
/// scan rejects.  `flags` gets only [a-zA-Z0-9]; None if the timestamp is
/// missing or not positive.
pub fn parse_opt_value(v: &str) -> Option<(String, i64)> {
    let bar = v.find('|')?;
    let flags: String = v[..bar]
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(MAX_OPT_FLAGS)
        .collect();
    let rest = &v[bar + 1..];
    let (ts, used) = crate::cstr::strtoll(rest);
    if used == 0 || ts <= 0 {
        return None;
    }
    // strtoll's endptr must land on end-of-string, '|' or '\r'.
    match rest.as_bytes().get(used) {
        None | Some(b'|') | Some(b'\r') => Some((flags, ts)),
        _ => None,
    }
}

/// hub_parse_user_record(): anything in the key field that is not a valid
/// key refuses the line.
pub fn parse_user_record(data: &str, typ: char) -> Option<UserRecord> {
    let f = split_fields(data, 8);
    if f.len() < 6 || !crate::cstr::is_uuid(f[0]) {
        return None;
    }
    if f[1].is_empty() || f[1].len() >= 64 {
        return None;
    }
    // HC2-3: no control bytes in a user name
    if f[1].bytes().any(|c| c < 0x20 || c == 0x7f) {
        return None;
    }
    // only an exact add or del: any other word is not a deletion
    let is_active = match f[3] {
        "add" => true,
        "del" => false,
        _ => return None,
    };
    let mut out = UserRecord {
        uuid: f[0].to_string(),
        name: f[1].to_string(),
        typ,
        is_active,
        last_seen: atoll(f[4]),
        timestamp: atoll(f[5]),
        ..Default::default()
    };
    if !f[2].is_empty() {
        out.pubkey_b64 = field_pubkey(f[2])?;
        out.has_pubkey = true;
    }
    Some(out)
}

/// hub_format_user_record(): a full line including its "\n".
pub fn format_user_record(u: &UserRecord) -> String {
    let pk = if u.has_pubkey {
        u.pubkey_b64.as_str()
    } else {
        ""
    };
    let act = if u.is_active { "add" } else { "del" };
    format!(
        "{}|{}|{}|{}|{}|{}|{}|\n",
        u.typ, u.uuid, u.name, pk, act, u.last_seen, u.timestamp
    )
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// hub_config_write().  A config that does not fit its bound is NOT written
/// (the old file is kept) — never a truncated one.
/// Set by `-selftest`: nothing may write the config the running build owns,
/// whatever migration or dedup load() would otherwise do.
pub static READ_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Tests that save or load the config file take this one at a time.
#[cfg(test)]
pub(crate) static TEST_IO: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A test whose code paths save the config but do not care about the file:
/// saves are skipped (READ_ONLY) while this is held.
#[cfg(test)]
pub(crate) struct NoSave(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

#[cfg(test)]
impl NoSave {
    pub(crate) fn new() -> NoSave {
        let g = TEST_IO.lock().unwrap_or_else(|e| e.into_inner());
        READ_ONLY.store(true, std::sync::atomic::Ordering::Relaxed);
        NoSave(g)
    }
}

#[cfg(test)]
impl Drop for NoSave {
    fn drop(&mut self) {
        READ_ONLY.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

/// g_hub_config_loading: true while `load` runs.  Stamps on disk are this
/// hub's own record and are kept whatever the clock says (a box booting with
/// its clock in the past must not drop its config): `state::ts_ahead` lets
/// them through.
pub static LOADING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How many writes have reached the disk.  A write that fails keeps the old file
/// and says nothing else, so an upgrade counts these to know its flush landed.
static CONFIG_SAVES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub fn saves() -> u64 {
    CONFIG_SAVES.load(std::sync::atomic::Ordering::Relaxed)
}

/// A save that fails keeps `config_dirty` set, whoever called: the change lives
/// only in memory until a write lands.  One log line when saving starts failing
/// and one when it works again; the maintenance tick retries after its
/// debounce, not every turn.
static CONFIG_FAILING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// False = not written (HM-3); the previous file is kept.
pub fn write(state: &mut HubState) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    let ok = write_once(state);
    if !ok {
        state.config_dirty = true;
        CONFIG_FAILING.store(true, Relaxed);
    } else if CONFIG_FAILING.swap(false, Relaxed) {
        crate::hlog_info!("[CONFIG] Saving the config works again\n");
    }
    ok
}

fn write_once(state: &mut HubState) -> bool {
    if READ_ONLY.load(std::sync::atomic::Ordering::Relaxed) {
        return true; // nothing to write: not a failure
    }
    let estimated_size = HUB_CONFIG_FIXED_MAX + state.bots.len() * HUB_CONFIG_PER_BOT_MAX;
    // Sized to the bound checked below (plus a last line): a String that has
    // to grow frees its old allocation unwiped, private key included
    // (review 2026-10-25 L1).
    let mut buf = Zeroizing::new(String::with_capacity(estimated_size + 4096));

    // first, always: version_check reads line one
    buf.push_str(&format!(
        "cv|{CFG_PRODUCT}|{HUB_VERSION}|{CFG_MIN_READER}\n"
    ));
    buf.push_str(&format!("port|{}\n", state.port));
    buf.push_str(&format!(
        "bind_ip|{}\n",
        if state.bind_ip.is_empty() {
            "127.0.0.1"
        } else {
            &state.bind_ip
        }
    ));
    if !state.bind_ip6.is_empty() {
        buf.push_str(&format!("bind_ip6|{}\n", state.bind_ip6));
    }
    if !state.public_ip.is_empty() {
        buf.push_str(&format!(
            "public|{}|{}\n",
            state.public_ip, state.public_ip_at
        ));
    }
    buf.push_str(&format!("uuid|{}\n", state.hub_uuid));
    buf.push_str(&format!("hub_name|{}\n", state.hub_friendly_name));
    // No 'admin|' line is written: admins authenticate with the public keys
    // in their a| records.  Existing files that carry one are ignored at load.
    //
    // Persist the Lamport seq so it survives a restart and stays monotonic.
    buf.push_str(&format!("lamport_seq|{}\n", state.next_lamport_seq));

    // Log settings set over CMD_ADMIN_SET_LOG_LEVEL / _SIZE: written only
    // when they differ from the defaults, so an untouched hub's file is
    // unchanged.
    if state.log_level != HUB_DEFAULT_LOG_LEVEL {
        buf.push_str(&format!("log_level|{}\n", state.log_level));
    }
    if state.console_log_level != HUB_DEFAULT_CONSOLE_LOG_LEVEL {
        buf.push_str(&format!("console_log_level|{}\n", state.console_log_level));
    }
    if state.log_max_size > 0 && state.log_max_size != HUB_LOG_FILE_SIZE {
        buf.push_str(&format!("log_size|{}\n", state.log_max_size));
    }

    // hub set ssh / hub set conn: ssh|<name>|<value> and conn|<name>|<value>,
    // only for values that differ from the built-ins.
    buf.push_str(&state.conn_cfg.lines());

    // purge_days| stays for a hub rolled back to before hs|; hs|autopurge
    // carries the stamp the mesh merges on, and wins at load.
    if state.purge_days_setting > 0 {
        buf.push_str(&format!("purge_days|{}\n", state.purge_days_setting));
    }
    // The last upgrade runs (uhist): one line each, already escaped.
    for r in &state.uhist {
        buf.push_str(&format!("uhist|{}\n", r.body));
    }
    crate::revoke::gsetting_append(state, &mut buf);
    // When the leader last ran the scheduled purge: a restart does not push
    // it another day out.
    if state.timers.last_purge > 0 {
        buf.push_str(&format!("purge_last|{}\n", state.timers.last_purge));
    }
    // The revoke list: permanent, never purged.
    crate::revoke::append(state, &mut buf);
    // 2.5.7: the global deny list, live entries and tombstones.
    crate::gacl::append(state, &mut buf);

    // D3: persist the loopback-trust flag.  Always written so the security
    // posture is explicit in the config file rather than implied by absence.
    buf.push_str(&format!(
        "trust_loopback|{}\n",
        i32::from(state.trust_loopback)
    ));
    // 2.5.5 network id + known-hub set (netid.rs)
    buf.push_str(&crate::netid::format(state));

    // Network opt flags: opt|<letters>|<timestamp>.  Written whenever the
    // value has a timestamp, including a clear (opt||<ts>): without it a
    // restarted hub has ts 0 and adopts the stale flags back from a peer.
    if state.opt_flags_ts > 0 {
        buf.push_str(&format!("opt|{}|{}\n", state.opt_flags, state.opt_flags_ts));
    }

    // The roll-up plan (upgrade plan, Task 13): hub-local, never replicated.
    // rollup|target|variant|kind|min_from|hub_target|plan_set|| — the two
    // trailing slots once held run bases (gone in 2.5.1) and are reserved,
    // always empty.  Every field was checked free
    // of '|' and line breaks before it was accepted (upgrade::plan_field_ok),
    // and is checked again here, so the line can never split or inject
    // another.
    {
        let r = &state.rollup;
        let fields = [&r.target, &r.variant, &r.kind, &r.min_from, &r.hub_target];
        if r.have_plan && fields.iter().all(|f| crate::upgrade::plan_field_ok(f)) {
            buf.push_str(&format!(
                "rollup|{}|{}|{}|{}|{}|{}||\n",
                r.target, r.variant, r.kind, r.min_from, r.hub_target, r.plan_set
            ));
        }
    }

    // The upgrade plan: uplan| when this hub drives it, uplanr| its copy of what
    // the driver published.  A plan that will not format is left out, not half
    // written.
    if state.plan.active
        && let Some(body) = crate::upgrade::plan_format(&state.plan)
    {
        buf.push_str(&format!("uplan|{body}\n"));
    }
    if !state.splan.driver.is_empty()
        && let Some(body) = crate::upgrade::plan_format(&state.splan)
    {
        buf.push_str(&format!("uplanr|{body}\n"));
    }

    for p in &state.peers {
        // Serialize the per-peer Curve25519 pubkey (88 chars base64 of the
        // 64-byte combined Ed25519+X25519 key) as the 5th field.  An empty
        // string means "no pubkey known, peer will be refused at connection
        // time".
        let mut peer_pub_b64 = String::new();
        if p.has_pubkey {
            let mut combined = [0u8; COMBINED_KEY_LEN];
            combined[..ED25519_KEY_LEN].copy_from_slice(&p.ed_pub);
            combined[ED25519_KEY_LEN..].copy_from_slice(&p.x25519_pub);
            peer_pub_b64 = crypto::b64_encode(&combined);
        }
        buf.push_str(&format!(
            "peer|{}|{}|{}|{}|{}\n",
            p.ip, p.port, p.uuid, p.friendly_name, peer_pub_b64
        ));
    }

    if state.hub_keys_loaded {
        let priv64 = state.hub_priv_combined();
        let pub64 = state.hub_pub_combined();
        let priv_b64 = Zeroizing::new(crypto::b64_encode(priv64.as_ref()));
        // pieces, not format!: its String would hold the key unwiped
        buf.push_str("key|");
        buf.push_str(priv_b64.as_str());
        buf.push('\n');
        buf.push_str(&format!("pub|{}\n", crypto::b64_encode(&pub64)));
    }

    // Global entries (skip h/n metadata, a/m/o which use typed arrays, and
    // the retired bot password p).
    for e in &state.global_entries {
        if matches!(e.key.as_str(), "h" | "n" | "a" | "m" | "o" | "p") {
            continue;
        }
        buf.push_str(&format!("{}|{}|{}\n", e.key, e.value, e.timestamp));
        // A ban's last use (activity, outside the B| record): bu|chan|mask|ts
        if e.key == "B" && e.last_used > 0 {
            let id: Vec<&str> = e.value.splitn(3, '|').collect();
            if id.len() == 3 {
                buf.push_str(&format!("bu|{}|{}|{}\n", id[0], id[1], e.last_used));
            }
        }
    }
    // K|: what the bots saw on IRC, after the c| lines it needs at load.
    storage::learned_append(state, &mut buf);

    // Local IP access lists: w|<pattern>|<added> (allow), x|... (deny).
    // The console scope (D27) is written wc|/xc|, which older hubs ignore.
    for e in &state.ip_allow {
        let k = if e.console { "wc" } else { "w" };
        buf.push_str(&format!("{k}|{}|{}\n", e.pattern(), e.added));
    }
    for e in &state.ip_deny {
        let k = if e.console { "xc" } else { "x" };
        buf.push_str(&format!("{k}|{}|{}\n", e.pattern(), e.added));
    }
    // 2.5.6: ah|<list>|<pattern>|<last_hit>|<hits> after the lists it names
    // (a key of its own: an older hub reads a third w|/x| field as an op and
    // would drop the entry; it skips an unknown key).
    for (k, l) in [("w", &state.ip_allow), ("x", &state.ip_deny)] {
        for e in l.iter().filter(|e| e.hits > 0) {
            buf.push_str(&format!(
                "ah|{k}{}|{}|{}|{}\n",
                if e.console { "c" } else { "" },
                e.pattern(),
                e.last_hit,
                e.hits
            ));
        }
    }
    for g in state.gacl.iter().filter(|g| g.e.hits > 0) {
        buf.push_str(&format!(
            "ah|g{}|{}|{}|{}\n",
            if g.e.console { "c" } else { "" },
            g.e.pattern(),
            g.e.last_hit,
            g.e.hits
        ));
    }
    // 2.5.7: am|<list>|<pattern>|<by_uuid>|<by_name>|<reason>, who added an
    // entry and why: a key of its own for the same reason as ah|.  The name
    // rides field_codec; a reason never holds '|' (refused when typed).
    for (k, l) in [("w", &state.ip_allow), ("x", &state.ip_deny)] {
        for e in l
            .iter()
            .filter(|e| !e.by_uuid.is_empty() || !e.reason.is_empty())
        {
            buf.push_str(&format!(
                "am|{k}{}|{}|{}|{}|{}\n",
                if e.console { "c" } else { "" },
                e.pattern(),
                e.by_uuid,
                crate::field_codec::escape(&e.by_name),
                e.reason
            ));
        }
    }

    // Named admin/oper records (a| and o| lines) — every record: a name
    // added, deleted and added again has one record per incarnation (each its
    // own uuid).  Writing only the first per name kept the oldest tombstone
    // and lost the live user on the next start.
    for u in &state.user_records {
        let line = format_user_record(u);
        if line.len() >= USER_LINE_MAX {
            crate::hlog_error!(
                "[CONFIG] user record for '{}' exceeds its line bound; NOT written (previous file kept)\n",
                u.name
            );
            return false;
        }
        buf.push_str(&line);
    }

    // Usermask records (m| lines) — skip masks with no surviving owner.
    for m in &state.mask_records {
        if !state.user_records.iter().any(|u| u.uuid == m.uuid) {
            continue;
        }
        buf.push_str(&format!(
            "m|{}|{}|{}|{}|{}\n",
            m.uuid,
            m.mask,
            if m.is_active { "add" } else { "del" },
            m.last_used,
            m.timestamp
        ));
    }

    // Admin flags (uf|) and oper channel bindings (uc|), after the users
    // they name; access::prune keeps them owned.
    access::append(state, &mut buf, None);

    for b in &state.bots {
        if b.uuid.is_empty() {
            continue;
        }
        // t is the authorization stamp (bot approve / bot authorize); for a
        // uuid authorized before it first connects it is the only line that
        // keeps the record.  A bot added with its key never has one: no t|0.
        if b.last_sync_time > 0 {
            buf.push_str(&format!("b|{}|t|{}\n", b.uuid, b.last_sync_time));
        }
        for e in &b.entries {
            // "seen" and "t" carry no value field.
            if e.key == "seen" || e.key == "t" {
                buf.push_str(&format!("b|{}|{}|{}\n", b.uuid, e.key, e.timestamp));
            } else {
                buf.push_str(&format!(
                    "b|{}|{}|{}|{}\n",
                    b.uuid, e.key, e.value, e.timestamp
                ));
            }
        }
    }

    if buf.len() >= estimated_size {
        crate::hlog_error!(
            "[CONFIG] config exceeds its {estimated_size}-byte bound; NOT written (previous file kept)\n"
        );
        return false;
    }

    // CRITICAL: GCM nonce reuse is catastrophic.  Bail out instead of writing
    // with a predictable IV/salt if the RNG is unavailable.
    let mut salt = [0u8; SALT_SIZE];
    let mut iv = [0u8; GCM_IV_LEN];
    if !crypto::random_bytes(&mut iv) || (!state.cfg_key_set && !crypto::random_bytes(&mut salt)) {
        crate::hlog_error!("[HUB] RAND_bytes failed; aborting config write\n");
        return false;
    }

    let key = if state.cfg_key_set {
        let sk = state.cfg_key.get();
        salt.copy_from_slice(&sk[..SALT_SIZE]);
        let mut key = crypto::Key32::new([0u8; 32]);
        key.copy_from_slice(&sk[SALT_SIZE..]);
        key
    } else {
        let key = crypto::derive_config_key(state.config_pass_bytes(), &salt, PBKDF2_ITERATIONS);
        state.config_key_keep(&salt, &key);
        key
    };

    let Some((ct, tag)) = crypto::gcm_encrypt_detached(key.as_ref(), &iv, &[], buf.as_bytes())
    else {
        crate::hlog_error!("[HUB] EVP encryption failed; aborting config write\n");
        return false;
    };

    // Write to a temp file then rename (atomic).
    let tmp = format!("{HUB_CONFIG_FILE}.tmp");
    // HC2-1: a stale or planted .tmp is removed, never followed or reused: a
    // fresh 0600 file or nothing.
    let _ = fs::remove_file(&tmp);
    let out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .mode(0o600)
        .open(&tmp);
    // Renamed over the config only when every byte reached the disk.
    let ok = match out {
        Ok(mut f) => {
            let ok = f.write_all(&salt).is_ok()
                && f.write_all(&iv).is_ok()
                && f.write_all(&tag).is_ok()
                && f.write_all(&ct).is_ok()
                && f.flush().is_ok()
                && f.sync_all().is_ok();
            drop(f);
            let ok = ok && fs::rename(&tmp, HUB_CONFIG_FILE).is_ok();
            if !ok {
                let _ = fs::remove_file(&tmp);
            } else {
                crypto::fsync_parent(HUB_CONFIG_FILE);
                CONFIG_SAVES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.acl_hits_dirty = false; // the ah| lines are on disk
            }
            ok
        }
        Err(_) => false,
    };
    if !ok && !CONFIG_FAILING.load(std::sync::atomic::Ordering::Relaxed) {
        crate::hlog_error!("[HUB] Config write failed: the previous config is kept\n");
    }
    ok
}

// ---------------------------------------------------------------------------
// Loader
// ---------------------------------------------------------------------------

/// Body of a w|/x| line, "<pattern>|<ts>", into the local IP list ('w' allow,
/// 'x' deny).  A pattern that does not parse is dropped and logged rather
/// than guessed at (the old matcher read "10.0.0.0/" as /0, i.e. every
/// address).  False when the line should not stay in the file as written:
/// dropped, a duplicate, or not in canonical form.
/// Body of an ah| line, "<w|x|wc|xc>|<pattern>|<last_hit>|<hits>" (2.5.6):
/// the hits of the loaded entry it names (list, scope and canonical
/// pattern).  A line that does not parse, or names no entry, is dropped
/// silently: the next write leaves it out.  C `load_ip_acl_hits`.
/// The loaded entry an ah| / am| line names: list + scope field ("w", "x",
/// "wc", "xc", 2.5.7 "g" / "gc" for a global entry) and canonical pattern.
/// C `acl_line_entry`.
fn acl_line_entry<'a>(state: &'a mut HubState, k: &str, pat: &str) -> Option<&'a mut IpAcl> {
    let console = k.len() == 2;
    if k.is_empty() || k.len() > 2 || (console && !k.ends_with('c')) {
        return None;
    }
    let l = match k.as_bytes()[0] {
        b'w' => &mut state.ip_allow,
        b'x' => &mut state.ip_deny,
        b'g' => {
            return state
                .gacl
                .iter_mut()
                .map(|g| &mut g.e)
                .find(|e| e.console == console && e.pattern == pat);
        }
        _ => return None,
    };
    l.iter_mut()
        .find(|e| e.console == console && e.pattern() == pat)
}

/// Body of an am| line (2.5.7), "<w|x|wc|xc>|<pattern>|<by_uuid>|<by_name>|
/// <reason>": who added the loaded entry it names, and why.  A field out of
/// bounds drops the line silently (the entry stays, without them).  C
/// `load_ip_acl_meta`.
fn load_ip_acl_meta(state: &mut HubState, v: &str) {
    let f = split_fields(v, 5);
    if f.len() != 5 || f[0].starts_with('g') {
        return;
    }
    if !(f[2].is_empty()
        || (f[2].len() == 36 && f[2].bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')))
    {
        return;
    }
    if f[3].len() > 3 * ACL_BY_NAME_MAX || f[4].len() > ACL_REASON_MAX {
        return;
    }
    let name = crate::field_codec::unescape(f[3]);
    let ctl = |s: &str| s.bytes().any(|c| c < 0x20 || c == 0x7f);
    if name.len() > ACL_BY_NAME_MAX || ctl(&name) || ctl(f[4]) {
        return;
    }
    let (uuid, reason) = (f[2].to_string(), f[4].to_string());
    let name = name.into_owned();
    if let Some(e) = acl_line_entry(state, f[0], f[1]) {
        e.by_uuid = uuid;
        e.by_name = name;
        e.reason = reason;
    }
}

fn load_ip_acl_hits(state: &mut HubState, v: &str) {
    let f = split_fields(v, 4);
    if f.len() != 4 {
        return;
    }
    let digits = |s: &str, max: usize| {
        !s.is_empty() && s.len() < max && s.bytes().all(|b| b.is_ascii_digit())
    };
    if !digits(f[2], 24) || !digits(f[3], 21) {
        return;
    }
    // HC2-6: at most 19 digits, which fit a long long; out of range is refused
    // (strtoll with errno in C)
    if f[2].len() > 19 {
        return;
    }
    let Ok(last) = f[2].parse::<i64>() else {
        return;
    };
    let Ok(hits) = f[3].parse::<u64>() else {
        return;
    };
    if let Some(e) = acl_line_entry(state, f[0], f[1]) {
        e.last_hit = last;
        e.hits = hits;
    }
}

fn load_ip_acl_line(state: &mut HubState, list: char, v: &str, console: bool) -> bool {
    let name = if list == 'w' { "allowlist" } else { "denylist" };
    let Some(s_ts) = v.rfind('|') else {
        crate::hlog_warning!("[CONFIG] Dropping {name} line without a timestamp\n");
        return false;
    };
    let ts = atoll(&v[s_ts + 1..]);
    let head = &v[..s_ts];
    // Never written; tolerate "<pattern>|add".
    let (pattern, had_op) = match head.find('|') {
        Some(i) => {
            let op = &head[i + 1..];
            if op != "add" {
                crate::hlog_warning!(
                    "[CONFIG] Dropping {name} entry '{}' (op '{}')\n",
                    trunc_string(&head[..i], 41),
                    trunc_string(op, 9)
                );
                return false;
            }
            (&head[..i], true)
        }
        None => (head, false),
    };
    let Some(mut e) = crate::addr::ip_acl_parse(pattern) else {
        crate::hlog_warning!(
            "[CONFIG] Dropping invalid {name} entry '{}' (not an IP address or CIDR)\n",
            trunc_string(pattern, 51)
        );
        return false;
    };
    e.added = ts;
    e.console = console;
    let r = crate::addr::ip_acl_add(state, list, &e);
    if r == IpAclAdd::Full {
        crate::hlog_warning!(
            "[CONFIG] {name} full ({MAX_IP_ACL_ENTRIES}); dropping {}\n",
            e.pattern()
        );
    }
    r == IpAclAdd::Added && !had_op && pattern == e.pattern()
}

/// One `b|` config line body: `<uuid>|<key>|<value...>|<ts>`, or the
/// three-field `<uuid>|t|<ts>` / `<uuid>|seen|<ts>` metadata shape.
fn load_bot_line(state: &mut HubState, v: &str) {
    let Some(s2) = v.find('|') else { return };
    let uuid = v[..s2].to_string();
    let rest = &v[s2 + 1..];
    let Some(s3) = rest.find('|') else { return };
    let bk = rest[..s3].to_string();
    let bv = &rest[s3 + 1..];

    if bk == "t" || bk == "seen" {
        // Metadata fields without a value: b|uuid|t|ts or b|uuid|seen|ts.
        storage::update_entry(state, &uuid, &bk, "", "", "", atoll(bv));
        return;
    }

    // Config entry: b|uuid|key|value|timestamp.
    let Some(s4) = bv.rfind('|') else { return };
    let ts = atoll(&bv[s4 + 1..]);
    let body = &bv[..s4];
    match body.find('|') {
        Some(p1) => {
            let value = &body[..p1];
            let rest2 = &body[p1 + 1..];
            match rest2.find('|') {
                // Three parts: value|extra|op (channel or oper).
                Some(p2) => {
                    let extra = &rest2[..p2];
                    let op = &rest2[p2 + 1..];
                    storage::update_entry(state, &uuid, &bk, value, extra, op, ts);
                }
                // Two parts: value|op (mask).
                None => {
                    storage::update_entry(state, &uuid, &bk, value, "", rest2, ts);
                }
            }
        }
        // One part: a simple value.
        None => {
            storage::update_entry(state, &uuid, &bk, body, "", "", ts);
        }
    }
}

/// One `peer|` config line body: `ip|port|uuid|friendly_name|pubkey_b64`
/// (pubkey may be empty).
fn load_peer_line(state: &mut HubState, v: &str) {
    let f: Vec<&str> = v.splitn(5, '|').collect();
    if f.len() < 4 || f[2].is_empty() {
        crate::hlog_warning!("[CONFIG] Ignoring malformed peer line\n");
        return;
    }
    if state.peers.len() >= MAX_PEERS {
        return;
    }
    let mut p = crate::state::PeerConfig {
        ip: trunc_string(f[0], HUB_ADDR_MAX),
        port: crate::cstr::atoi(f[1]),
        uuid: trunc_string(f[2], 64),
        fd: -1,
        ..Default::default()
    };
    if !f[3].is_empty() {
        p.friendly_name = trunc_string(f[3], 64);
    }
    if let Some(pk) = f.get(4)
        && !pk.is_empty()
    {
        match crypto::b64_decode(pk) {
            Some(dec) if dec.len() == COMBINED_KEY_LEN => {
                p.ed_pub.copy_from_slice(&dec[..ED25519_KEY_LEN]);
                p.x25519_pub.copy_from_slice(&dec[ED25519_KEY_LEN..]);
                p.has_pubkey = true;
            }
            other => {
                crate::hlog_warning!(
                    "[PEER] {} pubkey wrong length ({}, need {COMBINED_KEY_LEN}) — ignoring; v2 auth disabled for this peer\n",
                    state.who('h', &p.uuid),
                    other.map_or(0, |d| d.len())
                );
            }
        }
    }
    state.peers.push(p);
}

/// One `g|` config line body (the older layout): either the IP lists
/// (`g|w|<pattern>|<ts>`) or a global entry (`g|key|value...|ts`).
fn load_global_line(state: &mut HubState, v: &str) {
    let Some(s2) = v.find('|') else { return };
    let gk = v[..s2].to_string();
    let gv = &v[s2 + 1..];
    let Some(s_ts) = gv.rfind('|') else { return };
    let ts = atoll(&gv[s_ts + 1..]);
    let body = &gv[..s_ts];

    // Parse complex values based on the key:
    //   c -> value|extra|op        m -> value|op
    //   o -> value|extra|op        a, p -> value
    if gk == "c" || gk == "o" {
        // chan|key[|modes]|op — first pipe for chan, last pipe for op,
        // middle portion = extra (key or key|modes).
        let Some(p1) = body.find('|') else { return };
        let head = &body[..p1];
        let rest = &body[p1 + 1..];
        let Some(last) = rest.rfind('|') else { return };
        storage::update_global_entry(state, &gk, head, &rest[..last], &rest[last + 1..], ts);
    } else if gk == "m" {
        let Some(p1) = body.find('|') else { return };
        // Strip any trailing pipes from op (malformed config entries).
        let op = body[p1 + 1..].trim_end_matches('|');
        storage::update_global_entry(state, &gk, &body[..p1], "", op, ts);
    } else {
        storage::update_global_entry(state, &gk, body, "", "", ts);
    }
}

/// One `m|` config line body: the new `uuid|mask|add/del|last_used|ts` shape.
/// The old `mask|add/del|ts` shape has no UUID and is dropped.
fn load_mask_line(state: &mut HubState, v: &str) {
    let f = split_fields(v, 5);
    if f.len() < 5 || !crate::cstr::has_uuid_dashes(f[0]) {
        return;
    }
    if state.mask_records.len() >= MAX_HUB_USER_MASKS {
        return;
    }
    state.mask_records.push(MaskRecord {
        uuid: trunc_string(f[0], 37),
        mask: trunc_string(f[1], MAX_MASK_LEN),
        is_active: f[2].starts_with("add"),
        last_used: atoll(f[3]),
        timestamp: atoll(f[4]),
    });
}

/// One `c|` config line body: `chan|key[|modes]|op|timestamp`.
fn load_channel_line(state: &mut HubState, v: &str) {
    let Some(s_ts) = v.rfind('|') else { return };
    let ts = atoll(&v[s_ts + 1..]);
    let body = &v[..s_ts];
    let Some(p1) = body.find('|') else { return };
    let head = &body[..p1];
    let rest = &body[p1 + 1..];
    let Some(last) = rest.rfind('|') else { return };
    storage::update_global_entry(state, "c", head, &rest[..last], &rest[last + 1..], ts);
}

/// Deduplicate user records by name: for each name keep the record with the
/// highest last_seen (ties: highest timestamp; further ties: lowest UUID).
/// Orphaned mask records are remapped to the surviving UUID and duplicates
/// dropped.  This handles multiple hubs having independently migrated the
/// same admin/oper name and synced their records here.
///
/// Returns true when anything actually changed.
fn dedup_records(state: &mut HubState) -> bool {
    let mut users: Vec<UserRecord> = Vec::new();
    let mut remap: Vec<(String, String)> = Vec::new();

    for u in &state.user_records {
        // Only two live records are one user (see mesh.rs); a tombstone is a
        // past incarnation and keeps its own uuid.
        let existing = users.iter().position(|w| {
            u.is_active && w.is_active && w.typ == u.typ && w.name.eq_ignore_ascii_case(&u.name)
        });
        match existing {
            None => users.push(u.clone()),
            Some(j) => {
                let w = &users[j];
                let incoming_wins = u.last_seen > w.last_seen
                    || (u.last_seen == w.last_seen && u.timestamp > w.timestamp)
                    || (u.last_seen == w.last_seen
                        && u.timestamp == w.timestamp
                        && u.uuid < w.uuid);
                if remap.len() < MAX_HUB_USER_RECORDS {
                    if incoming_wins {
                        remap.push((w.uuid.clone(), u.uuid.clone()));
                    } else {
                        remap.push((u.uuid.clone(), w.uuid.clone()));
                    }
                }
                if incoming_wins {
                    users[j] = u.clone();
                }
                crate::hlog_debug!(
                    "[HUB] Dedup: merged duplicate '{}' {} record\n",
                    u.name,
                    u.typ
                );
            }
        }
    }

    // Flags and channel bindings follow the surviving uuid.
    for (from, to) in &remap {
        access::remap_uuid(state, from, to);
    }

    let mut masks: Vec<MaskRecord> = Vec::new();
    for m in &state.mask_records {
        let mut m = m.clone();
        // Apply UUID remapping (known loser → winner).
        // HC2-4: follow a chain (U1 -> U2 -> U3) to its final target; at most
        // remap.len() hops, so a cycle cannot spin.
        let mut moved = true;
        let mut hop = 0;
        while moved && hop <= remap.len() {
            moved = false;
            if let Some((_, to)) = remap
                .iter()
                .find(|(from, to)| *from == m.uuid && from != to)
            {
                m.uuid = to.clone();
                moved = true;
            }
            hop += 1;
        }
        // Drop masks whose UUID has no surviving owner.
        if !users.iter().any(|u| u.uuid == m.uuid) {
            crate::hlog_debug!(
                "[HUB] Dedup: dropped orphaned mask '{}' ({})\n",
                m.mask,
                state.who('u', &m.uuid)
            );
            continue;
        }
        match masks
            .iter()
            .position(|w| w.uuid == m.uuid && w.mask.eq_ignore_ascii_case(&m.mask))
        {
            Some(j) => {
                // CL-19: the newer change wins (LWW; a delete beats an add on a
                // tie), last_used is the maximum of both; the later last_used
                // alone must not bring a deleted mask back.
                let lu = m.last_used.max(masks[j].last_used);
                if m.timestamp > masks[j].timestamp
                    || (m.timestamp == masks[j].timestamp && masks[j].is_active && !m.is_active)
                {
                    masks[j] = m;
                }
                masks[j].last_used = lu;
            }
            None => {
                if masks.len() < MAX_HUB_USER_MASKS {
                    masks.push(m);
                }
            }
        }
    }

    let changed =
        users.len() != state.user_records.len() || masks.len() != state.mask_records.len();
    if changed {
        crate::hlog_info!(
            "[HUB] Config dedup: users {}->{}, masks {}->{}\n",
            state.user_records.len(),
            users.len(),
            state.mask_records.len(),
            masks.len()
        );
    }
    state.user_records = users;
    state.mask_records = masks;
    changed
}

/// hub_config_load().
/// The products a version line may name: this one and the other program's,
/// whose config a renamed or copied file would be (cfg_product_known in C).
fn cfg_product_known(p: &str) -> bool {
    p == "ircbot" || p == "irchub"
}

/// "N.N.N", digits only, at most CFG_VERSION_MAX bytes.
fn cfg_version_valid(v: &str) -> bool {
    v.len() <= CFG_VERSION_MAX
        && v.split('.').count() == 3
        && v.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The last refusal of version_check, one line: the file, the reason and both
/// sides (binary and config, product + version).  -selftest's FAIL line and
/// -id print it; empty after a load it did not refuse (C g_cfg_refusal).
static REFUSAL: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub fn refusal() -> String {
    REFUSAL.lock().map(|g| g.clone()).unwrap_or_default()
}

fn refusal_set(msg: String) {
    if let Ok(mut g) = REFUSAL.lock() {
        *g = msg;
    }
}

/// The version line as the summary shows it: printable ASCII only, else
/// "(unprintable)" (it is decrypted config text; C cfg_line_show).
fn cfg_line_show(first: &str) -> String {
    let cap = 3 + CFG_PRODUCT_MAX + 1 + 2 * CFG_VERSION_MAX + 2;
    if first.len() < cap && first.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        first.to_string()
    } else {
        "(unprintable)".to_string()
    }
}

/// A refusal goes to the log, and on a start to stderr: the person who copied a
/// binary in front of a config reads the terminal, not the log.  -selftest and
/// -id (READ_ONLY) print the refusal() line instead, first, so the updater's
/// capture of the selftest output holds it.
fn cfg_version_refuse(msg: &str) {
    crate::hlog_error!("[CONFIG] {}\n", msg);
    if !READ_ONLY.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("[CONFIG] {msg}");
    }
}

/// The config version gate (plan §3): run on the decrypted plaintext before
/// any line is parsed or migrated.  false = refuse; the caller drops the
/// plaintext and leaves the file alone (hub_config.c config_version_check).
fn version_check(text: &str) -> bool {
    use crate::update::version_cmp;
    use std::cmp::Ordering;
    refusal_set(String::new());
    let filename = HUB_CONFIG_FILE;
    let first = crate::cstr::until_nul(text.split('\n').next().unwrap_or(""));
    let first = first.strip_suffix('\r').unwrap_or(first);
    let Some(body) = first.strip_prefix("cv|") else {
        if text.contains("\ncv|") {
            cfg_version_refuse(&format!(
                "{filename}: its version line is not the first line; refusing to load it"
            ));
            refusal_set(format!(
                "{filename}: version line is not the first line: binary {CFG_PRODUCT} {HUB_VERSION}"
            ));
            return false;
        }
        if version_cmp(CFG_READ_FLOOR, CFG_VERSION_LINE_SINCE) != Ordering::Less {
            cfg_version_refuse(&format!(
                "{filename} was written before {CFG_VERSION_LINE_SINCE}; this build (irchub \
                 {HUB_VERSION}) reads configs from {CFG_READ_FLOOR} on: run {CFG_READ_FLOOR} \
                 first, then this build"
            ));
            refusal_set(format!(
                "{filename}: no version line (written before {CFG_VERSION_LINE_SINCE}): binary {CFG_PRODUCT} {HUB_VERSION} reads configs from {CFG_READ_FLOOR}"
            ));
            return false;
        }
        crate::hlog_info!(
            "[CONFIG] {} has no version line (written before {}): read as before; the next write adds it.\n",
            filename,
            CFG_VERSION_LINE_SINCE
        );
        return true;
    };
    // cv|<product>|<writer>|<min_reader>: the product first, so a config of
    // the other program is refused before its versions mean anything here
    let mut f = body.splitn(3, '|');
    let fields = (f.next(), f.next(), f.next());
    let (product, writer, reader) = match fields {
        (Some(p), Some(w), Some(r))
            if first.len() < 3 + CFG_PRODUCT_MAX + 1 + 2 * CFG_VERSION_MAX + 2
                && cfg_product_known(p)
                && cfg_version_valid(w)
                && cfg_version_valid(r) =>
        {
            (p, w, r)
        }
        _ => {
            cfg_version_refuse(&format!(
                "{filename}: malformed version line; refusing to load it"
            ));
            refusal_set(format!(
                "{filename}: malformed version line: binary {CFG_PRODUCT} {HUB_VERSION}, config {}",
                cfg_line_show(first)
            ));
            return false;
        }
    };
    if product != CFG_PRODUCT {
        cfg_version_refuse(&format!(
            "{filename} is an {product} config, not an {CFG_PRODUCT} one (a renamed or \
             copied file?); refusing to load it"
        ));
        refusal_set(format!(
            "{filename}: product mismatch: binary {CFG_PRODUCT} {HUB_VERSION}, config {product} {writer} (min reader {reader})"
        ));
        return false;
    }
    if version_cmp(writer, CFG_READ_FLOOR) == Ordering::Less {
        cfg_version_refuse(&format!(
            "{filename} was written by irchub {writer}; this build ({HUB_VERSION}) reads \
             configs written by {CFG_READ_FLOOR} or newer: run {CFG_READ_FLOOR} first (upgrade \
             start takes the steps), then this build"
        ));
        refusal_set(format!(
            "{filename}: config too old: binary {CFG_PRODUCT} {HUB_VERSION} reads configs from {CFG_READ_FLOOR}, config {product} {writer} (min reader {reader})"
        ));
        return false;
    }
    if version_cmp(reader, HUB_VERSION) == Ordering::Greater {
        cfg_version_refuse(&format!(
            "{filename} was written by irchub {writer} and needs irchub {reader} or \
             newer; this build is {HUB_VERSION}"
        ));
        refusal_set(format!(
            "{filename}: binary too old: binary {CFG_PRODUCT} {HUB_VERSION}, config {product} {writer} needs {reader} or newer"
        ));
        return false;
    }
    if version_cmp(writer, HUB_VERSION) == Ordering::Greater {
        crate::hlog_info!(
            "[CONFIG] {} was written by the newer irchub {}: lines this build does not know go at its next write.\n",
            filename,
            writer
        );
    }
    true
}

pub fn load(state: &mut HubState, password: &[u8]) -> bool {
    LOADING.store(true, std::sync::atomic::Ordering::Relaxed);
    // The uhist| lines may come before the hs|upgradehistory line (2.5.6 wrote
    // them in that order): hold up to the hard maximum, trim once at the end.
    state.uhist_loading = true;
    let ok = load_inner(state, password);
    state.uhist_loading = false;
    crate::uhist::trim(state);
    LOADING.store(false, std::sync::atomic::Ordering::Relaxed);
    ok
}

fn saved_counter(value: &str) -> u64 {
    let digits = value.trim();
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    digits.parse().unwrap_or(0)
}
fn config_read_error(err: &std::io::Error) -> String {
    if err.kind() == std::io::ErrorKind::NotFound {
        "[HUB] Config file not found\n".into()
    } else {
        format!(
            "[HUB] Failed to read {HUB_CONFIG_FILE}: {}\n",
            crate::net::strerror(err)
        )
    }
}

fn load_inner(state: &mut HubState, password: &[u8]) -> bool {
    refusal_set(String::new());
    // a|/o| lines that did not parse.
    let mut cfg_bad_users = 0u32;
    // w|/x| lines dropped, merged or canonicalised.
    let mut cfg_acl_fixed = 0u32;

    if let Ok(md) = fs::metadata(HUB_CONFIG_FILE) {
        let mode = md.permissions().mode();
        if mode & 0o177 != 0 {
            crate::hlog_warning!(
                "[HUB] {HUB_CONFIG_FILE} has insecure permissions {:04o} — should be 0600\n",
                mode & 0o777
            );
        }
    }

    let file = match fs::read(HUB_CONFIG_FILE) {
        Ok(file) => file,
        Err(err) => {
            crate::hlog_error!("{}", config_read_error(&err));
            return false;
        }
    };
    let hdr = SALT_SIZE + GCM_IV_LEN + GCM_TAG_LEN;
    // HC2-5: a config is far smaller than the 256 MiB cap
    if file.len() <= hdr || file.len() - hdr > (256usize << 20) {
        crate::hlog_error!("[HUB] Invalid config file size\n");
        return false;
    }
    let salt = &file[..SALT_SIZE];
    let iv = &file[SALT_SIZE..SALT_SIZE + GCM_IV_LEN];
    let tag = &file[SALT_SIZE + GCM_IV_LEN..hdr];
    let ct = &file[hdr..];

    let key = crypto::derive_config_key(password, salt, PBKDF2_ITERATIONS);
    let Some(plain) = crypto::gcm_decrypt_detached(key.as_ref(), iv, &[], ct, tag) else {
        crate::hlog_error!(
            "[HUB] Config decryption failed (wrong password, corrupted file, or written before 2.5.0: run 2.5.0 once)\n"
        );
        return false;
    };
    state.config_key_keep(salt, &key);
    let text = Zeroizing::new(String::from_utf8_lossy(&plain).into_owned());
    drop(plain);
    if !version_check(&text) {
        state.config_key_forget();
        return false;
    }

    state.bots.clear();
    state.peers.clear();
    state.revoked.clear();

    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        let sep = line.find('|').or_else(|| line.find(':'));
        let Some(sep) = sep else { continue };
        let k = &line[..sep];
        let v = &line[sep + 1..];

        // net_id| / hubkey| (2.5.5)
        if crate::netid::load_line(state, k, v) {
            continue;
        }
        match k {
            "port" => state.port = crate::cstr::atoi(v),
            "bind_ip" => state.bind_ip = trunc_string(v, 64),
            "bind_ip6" => state.bind_ip6 = trunc_string(v, 64),
            // public|<ip>|<ts>: only ever a looked-up global IPv4 address
            // (or a test-hooks build's documentation pin, pubip::keepable)
            "public" => {
                let (ip, at) = v.split_once('|').unwrap_or((v, ""));
                if crate::pubip::keepable(ip) {
                    state.public_ip = ip.to_string();
                    state.public_ip_at = crate::cstr::atoll(at).max(0);
                }
            }
            "uuid" => state.hub_uuid = trunc_string(v, 64),
            // Only update when non-empty, so an empty line cannot blank out
            // an existing name.
            "hub_name" => {
                if !v.is_empty() {
                    state.hub_friendly_name = trunc_string(v, 64);
                }
            }
            "log_level" => {
                state.log_level = crate::cstr::atoi(v).clamp(LOG_NONE, LOG_DEBUG);
                // Live from here on, as C's state->log_level is: what the rest
                // of the load finds wrong reaches the log.
                crate::logging::set_levels(state.log_level, state.console_log_level);
            }
            "console_log_level" => {
                state.console_log_level = crate::cstr::atoi(v).clamp(LOG_NONE, LOG_DEBUG);
            }
            "log_size" => {
                state.log_max_size = v
                    .trim()
                    .parse::<i64>()
                    .unwrap_or(0)
                    .clamp(HUB_LOG_SIZE_MIN, HUB_LOG_SIZE_MAX);
            }
            // Pre-hs| layout; an hs|autopurge line (stamped) wins over it.
            "purge_days" => {
                if state.purge_days_ts == 0 {
                    state.purge_days_setting = crate::cstr::atoi(v).max(0);
                }
            }
            "hs" => {
                if crate::revoke::gsetting_ingest(state, v).is_none() {
                    crate::hlog_warning!("[CONFIG] Ignoring an hs| line this hub does not know\n");
                }
            }
            "purge_last" => {
                let pl = crate::cstr::atoll(v);
                state.timers.last_purge = if pl > 0 { pl } else { 0 };
            }
            "rv" => match crate::revoke::parse(v) {
                Some(rv) => {
                    crate::revoke::merge(state, &rv);
                }
                None => crate::hlog_warning!("[CONFIG] Ignoring a malformed rv| line\n"),
            },
            // D3: exempt 127.0.0.1/::1 from rate limiting only when
            // explicitly set.  An absent key leaves the secure default.
            "trust_loopback" => {
                state.trust_loopback = v.starts_with('1')
                    || v.eq_ignore_ascii_case("true")
                    || v.eq_ignore_ascii_case("yes");
            }
            // opt|<letters>|<timestamp>, or opt||<timestamp> after a clear.
            "opt" => {
                if let Some((flags, ts)) = parse_opt_value(v) {
                    state.opt_flags = flags;
                    state.opt_flags_ts = ts;
                }
            }
            // rollup|target|variant|kind|min_from|hub_target|plan_set|base|hub_base
            // — see write(); the two base slots are read past and ignored.
            // A line that does not parse cleanly is dropped
            // whole: no plan is better than half of one.
            "rollup" => {
                let f: Vec<&str> = v.split('|').collect();
                let caps = [64, 8, 8, 64, 64, 0, 512, 512];
                let ok = f.len() == 8
                    && !f[0].is_empty()
                    && f.iter().zip(caps).all(|(x, cap)| {
                        cap == 0 || (x.len() < cap && crate::upgrade::plan_field_ok(x))
                    });
                let ts = if ok { crate::cstr::atoll(f[5]) } else { 0 };
                if ok && ts > 0 {
                    let r = &mut state.rollup;
                    r.target = f[0].to_string();
                    r.variant = f[1].to_string();
                    r.kind = f[2].to_string();
                    r.min_from = f[3].to_string();
                    r.hub_target = f[4].to_string();
                    r.plan_set = ts;
                    r.have_plan = true;
                } else {
                    state.rollup = Default::default();
                    crate::hlog_warning!("[CONFIG] Ignoring a malformed rollup| line\n");
                }
            }
            "uhist" => {
                if !crate::uhist::load_line(state, v) {
                    crate::hlog_warning!("[CONFIG] Ignoring a malformed uhist| line\n");
                }
            }
            // Dropped whole when it does not parse: no plan is better than half
            // of one, and the admin can start again.
            "uplan" => match crate::upgrade::plan_parse(v) {
                Some(mut p) => {
                    p.active = true;
                    state.plan = p;
                }
                None => {
                    state.plan = Default::default();
                    crate::hlog_warning!("[CONFIG] Ignoring a malformed uplan| line\n");
                }
            },
            "uplanr" => match crate::upgrade::plan_parse(v) {
                Some(p) => state.splan = p,
                None => {
                    state.splan = Default::default();
                    crate::hlog_warning!("[CONFIG] Ignoring a malformed uplanr| line\n");
                }
            },
            "lamport_seq" => {
                let loaded_seq = saved_counter(v);
                // Bump past max(saved_seq, time_based_floor) so the seq stays
                // monotonic even if the clock or the saved value lagged.
                // Shifting left 10 bits gives ~1024 seqs/second of headroom
                // before any real tick fires.
                let time_floor = (now() as u64) << 10;
                state.next_lamport_seq = loaded_seq.max(time_floor);
            }
            "key" => match crypto::b64_decode(v) {
                Some(d) if d.len() == COMBINED_KEY_LEN => {
                    let mut c = [0u8; COMBINED_KEY_LEN];
                    c.copy_from_slice(&d);
                    state.set_hub_priv(&c);
                    crypto::wipe(&mut c);
                    state.hub_keys_loaded = true;
                }
                Some(_) => crate::hlog_error!(
                    "[HUB] Hub private key in config is not 64 bytes. Re-run -setup with a Curve25519 key.\n"
                ),
                None => {}
            },
            "pub" => {
                if let Some(d) = crypto::b64_decode(v)
                    && d.len() == COMBINED_KEY_LEN
                {
                    let mut c = [0u8; COMBINED_KEY_LEN];
                    c.copy_from_slice(&d);
                    state.set_hub_pub(&c);
                }
            }
            "peer" => load_peer_line(state, v),
            "b" => load_bot_line(state, v),
            // Older layout of the local IP lists: g|<w|x>|<pattern>|<ts>
            "g" if v.starts_with("w|") || v.starts_with("x|") => {
                let list = v.as_bytes()[0] as char;
                load_ip_acl_line(state, list, &v[2..], false);
                cfg_acl_fixed += 1; // rewrite as w|/x|
            }
            "g" => load_global_line(state, v),
            // hub_parse_user_record: uuid|name|pubkey|act|seen|ts|
            "a" | "o" => {
                if state.user_records.len() < MAX_HUB_USER_RECORDS {
                    match parse_user_record(v, k.as_bytes()[0] as char) {
                        Some(u) => state.user_records.push(u),
                        None => {
                            crate::hlog_warning!("[CONFIG] Ignoring malformed {} line\n", k);
                            // Rewrite without the unparseable line.
                            cfg_bad_users += 1;
                        }
                    }
                }
            }
            "m" => load_mask_line(state, v),
            // Admin flags / oper channel bindings (access.rs).  Records of a
            // user that never loads go with access::prune below.
            "uf" | "uc" => {
                if access::ingest(state, k.as_bytes()[1] as char, v, false).is_none() {
                    crate::hlog_warning!("[CONFIG] Ignoring invalid {} line\n", k);
                }
            }
            "c" => load_channel_line(state, v),
            // 2.4.5 records: key|value|ts.  The same ingest point as the wire,
            // so a hand-edited or damaged line is dropped, not trusted.  Case
            // variants of one channel / mask (from an older c|-style store)
            // merge there, newest stamp wins.
            "C" | "D" | "B" | "N" | "S" | "J" => {
                if let Some(p) = v.rfind('|') {
                    storage::put_record(state, k, &v[..p], atoll(&v[p + 1..]));
                }
            }
            // K|chan|key|modes|ts: kept only for a channel managed here (c| is
            // written first); anything else is an orphan and stays behind.
            "K" => {
                if !storage::learned_ingest(state, v) {
                    crate::hlog_debug!("[CONFIG] Dropped K| line for a channel not managed here\n");
                }
            }
            // bu|<#chan|*>|<mask>|<last_used>: a ban's last use, written right
            // after its B| line (activity, outside LWW).  No live ban: dropped.
            "bu" => {
                let f: Vec<&str> = v.split('|').collect();
                if f.len() == 3
                    && let Some(i) = crate::modes::ban_used_slot(state, f[0], f[1])
                {
                    let lu = atoll(f[2]);
                    let slot = &mut state.global_entries[i].last_used;
                    if lu > *slot {
                        *slot = lu;
                    }
                }
            }
            "w" | "x" | "wc" | "xc"
                if !load_ip_acl_line(state, k.as_bytes()[0] as char, v, k.len() == 2) =>
            {
                cfg_acl_fixed += 1;
            }
            "ah" => load_ip_acl_hits(state, v),
            "am" => load_ip_acl_meta(state, v),
            "gx" => match crate::gacl::parse(v) {
                Some(g) => {
                    crate::gacl::merge(state, &g);
                }
                None => {
                    crate::hlog_warning!(
                        "[CONFIG] Dropping invalid gx| line '{}'\n",
                        crate::cstr::trunc_string(v, 61)
                    );
                }
            },
            // An invalid line leaves the built-in: a damaged file never
            // loosens a limit below its floor.
            "ssh" | "conn" => {
                let g = if k == "ssh" { Group::Ssh } else { Group::Conn };
                if !state.conn_cfg.load(g, v) {
                    crate::hlog_warning!(
                        "[CONFIG] Ignoring invalid {k} setting '{}'\n",
                        trunc_string(v, 41)
                    );
                }
            }
            _ => {}
        }
    }

    let dedup_changed = dedup_records(state);
    // Drop flag / binding records with no user, then give every user that
    // has none what they could do before flags (admins +a, opers *).
    let access_before = state.uflag_records.len() + state.uchan_records.len();
    access::prune(state);
    let mut access_changed = state.uflag_records.len() + state.uchan_records.len() != access_before;
    access_changed |= access::migrate(state) > 0;
    // One rewrite for all of it: dedup, access migration, and unparseable
    // user lines or IP-list lines that were dropped or canonicalised.
    if (dedup_changed || access_changed || cfg_bad_users > 0 || cfg_acl_fixed > 0) && !write(state)
    {
        crate::hlog_warning!(
            "[HUB] Config was changed while loading but could not be saved; the changes are in memory only and are redone at the next start\n"
        );
    }

    for u in &state.user_records {
        if u.is_active && !u.has_pubkey {
            crate::hlog_warning!(
                "[HUB] {} '{}' has no public key and cannot authenticate until given one (admin console: userkey)\n",
                if u.typ == 'a' { "Admin" } else { "Oper" },
                u.name
            );
        }
    }
    true
}

/// Bump the stamp of an existing replicated record.  Exported so the admin
/// handlers read the same rule the storage layer does.
pub fn next_record_ts(prev: i64) -> i64 {
    lww_next_ts(prev)
}

#[cfg(test)]
mod tests {

    /// A save that fails keeps `config_dirty` set (and the writer never clears it).
    /// The save is made to fail before it touches any file (a user record past its
    /// line bound); the success path is covered by the C probe.
    #[test]
    fn failed_save_keeps_config_dirty() {
        let _g = TEST_IO.lock().unwrap_or_else(|e| e.into_inner()); // no other test turns saving off
        let mut state = HubState::new();
        state.user_records.push(crate::state::UserRecord {
            uuid: "d0000000-0000-4000-8000-000000000002".into(),
            name: "x".repeat(USER_LINE_MAX),
            typ: 'o',
            is_active: true,
            timestamp: 1,
            ..Default::default()
        });
        state.config_dirty = false;
        assert!(!write(&mut state));
        assert!(state.config_dirty);
        state.config_dirty = false;
        assert!(!write(&mut state)); // the next failure sets it again
        assert!(state.config_dirty);
    }

    #[test]
    fn config_read_errors_include_actual_cause() {
        use nix::libc::{EACCES, EISDIR, ENOENT};
        let msg = |errno| config_read_error(&std::io::Error::from_raw_os_error(errno));
        assert_eq!(msg(ENOENT), "[HUB] Config file not found\n");
        assert_eq!(
            msg(EACCES),
            format!("[HUB] Failed to read {HUB_CONFIG_FILE}: Permission denied\n")
        );
        assert_eq!(
            msg(EISDIR),
            format!("[HUB] Failed to read {HUB_CONFIG_FILE}: Is a directory\n")
        );
    }

    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE\
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAg=";

    fn real_key() -> String {
        let (_, p) = crypto::generate_combined_keypair().unwrap();
        crypto::b64_encode(&p)
    }

    /// C `cl19` (fix1223 vec_probe): the newer mask record wins at load, a
    /// delete beats an add on a tie, last_used is the maximum.
    #[test]
    fn mask_merge_matches_c() {
        let run = |recs: &[(bool, i64, i64)]| {
            let mut s = HubState::new();
            s.user_records.push(UserRecord {
                uuid: "22222222-2222-4222-8222-222222222222".into(),
                name: "root".into(),
                typ: 'a',
                is_active: true,
                timestamp: 50,
                last_seen: 50,
                ..Default::default()
            });
            for &(act, ts, lu) in recs {
                s.mask_records.push(MaskRecord {
                    uuid: "22222222-2222-4222-8222-222222222222".into(),
                    mask: "*!*@gone.example.net".into(),
                    is_active: act,
                    last_used: lu,
                    timestamp: ts,
                });
            }
            dedup_records(&mut s);
            s.mask_records
                .iter()
                .map(|m| (m.is_active, m.timestamp, m.last_used))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            run(&[(true, 100, 900), (false, 200, 0)]),
            [(false, 200, 900)]
        );
        assert_eq!(run(&[(true, 100, 0), (false, 100, 0)]), [(false, 100, 0)]);
        assert_eq!(run(&[(false, 100, 5), (true, 100, 0)]), [(false, 100, 5)]);
        assert_eq!(run(&[(false, 200, 0), (true, 300, 50)]), [(true, 300, 50)]);
        assert_eq!(run(&[(true, 300, 0), (false, 200, 70)]), [(true, 300, 70)]);
        assert_eq!(run(&[(true, 100, 7), (true, 100, 9)]), [(true, 100, 9)]);
    }

    #[test]
    fn saved_lamport_exceeds_clock_floor() {
        let mut s = HubState::new();
        let floor = 1_800_000_000u64 << 10;
        let saved = floor + 99;
        s.next_lamport_seq = saved_counter(&saved.to_string()).max(floor);
        assert_eq!(s.next_lamport_seq(), saved + 1);
        assert_eq!(saved_counter("18446744073709551616"), 0);
        assert_eq!(saved_counter("+77"), 0);
    }
    #[test]
    fn user_record_new_shape_roundtrips() {
        let k = real_key();
        let line = format!("11111111-2222-3333-4444-555555555555|rob|{k}|add|10|20|");
        let u = parse_user_record(&line, 'a').unwrap();
        assert_eq!(u.name, "rob");
        assert!(u.has_pubkey);
        assert_eq!(u.pubkey_b64, k);
        assert!(u.is_active);
        assert_eq!((u.last_seen, u.timestamp), (10, 20));
        assert_eq!(format_user_record(&u), format!("a|{line}\n"));
    }

    #[test]
    fn password_era_shape_is_refused() {
        let k = real_key();
        let line = format!("11111111-2222-3333-4444-555555555555|rob|hunter2|add|10|20|{k}");
        assert!(parse_user_record(&line, 'a').is_none());
        // A user not given a key yet: an empty key field.
        let u =
            parse_user_record("11111111-2222-3333-4444-555555555555|rob||add|10|20|", 'a').unwrap();
        assert!(!u.has_pubkey);
    }

    #[test]
    fn user_record_rejects_bad_shapes() {
        assert!(parse_user_record("not-a-uuid|rob|k|add|1|2|", 'a').is_none());
        assert!(
            parse_user_record("11111111-2222-3333-4444-555555555555||k|add|1|2|", 'a').is_none()
        );
        // Fewer than 6 fields.
        assert!(
            parse_user_record("11111111-2222-3333-4444-555555555555|rob|k|add|1", 'a').is_none()
        );
        // A field-3 value that is 88 chars but not a valid key is refused.
        assert!(
            parse_user_record(
                &format!("11111111-2222-3333-4444-555555555555|rob|{KEY}|add|1|2|"),
                'a',
            )
            .is_none()
        );
    }

    #[test]
    fn opt_value_accepts_a_clear() {
        assert_eq!(
            parse_opt_value("h|1700000000"),
            Some(("h".into(), 1700000000))
        );
        assert_eq!(
            parse_opt_value("|1700000000"),
            Some((String::new(), 1700000000))
        );
        assert_eq!(parse_opt_value("h|0"), None);
        assert_eq!(parse_opt_value("h"), None);
        assert_eq!(parse_opt_value("h|12x"), None);
        // Only [a-zA-Z0-9] survives, capped at MAX_OPT_FLAGS.
        assert_eq!(parse_opt_value("h!|5"), Some(("h".into(), 5)));
    }
}
