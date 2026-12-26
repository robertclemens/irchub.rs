//! The hub's own signed self-update (`hub_update.c`).
//!
//! This is the hub-side twin of `ircbot.rs`'s updater, and it exists for one
//! reason: a network upgrade that can move every bot but not the hubs leaves
//! the mesh permanently mixed.  The orchestration in [`crate::upgrade`]
//! already treats peer hubs and this hub as nodes of a run; what lives here is
//! what a node needs to actually *be* upgraded — fetch a signed manifest, pick
//! the artifact that fits this host, install it atomically and keep the old
//! one so the run can be rolled back.
//!
//! Trust model, identical to the bot's: the manifest is verified against the
//! pinned Ed25519 key in [`HUB_UPDATE_PUBKEY_B64`] before a single field in it
//! is read, and each artifact against the SHA-256 the signed manifest gives.
//! An empty pinned key disables updates entirely (fail closed).

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use crate::consts::*;
use crate::state::HubState;
use crate::{config, crypto};

// ---------------------------------------------------------------------------
// Host capability probe (answered in CMD_UPGRADE_READY)
// ---------------------------------------------------------------------------

/// Both answers describe the RUNNING binary, not the machine in the abstract:
/// a hub reports what it can be replaced with.  The arch is spelled the way
/// `uname -m` spells it, to match the manifest; the libc is decided at compile
/// time because the binary is already linked against one.
pub fn host_arch() -> String {
    std::env::consts::ARCH.to_string()
}

/// The host's C library, at run time (2.5.4, irchub
/// docs/plans/2026-11-20_artifact_choice_plan.md §3): on Linux "gnu" when a
/// glibc program loader is present — whatever libc this build itself uses, so
/// a static (musl) build on Ubuntu can still take a gnu artifact — else
/// "musl"; elsewhere the OS name in lower case (freebsd, netbsd, openbsd,
/// darwin), which no Linux row ever matches.  C `hub_update_host_libc`.
pub fn host_libc() -> String {
    if cfg!(target_os = "linux") {
        const LOADERS: [&str; 5] = [
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/ld-linux-x86-64.so.2",
            "/lib/ld-linux-aarch64.so.1",
            "/lib/ld-linux-armhf.so.3",
            "/lib/ld-linux.so.2",
        ];
        return if LOADERS.iter().any(|l| std::path::Path::new(l).exists()) {
            "gnu".to_string()
        } else {
            "musl".to_string()
        };
    }
    nix::sys::utsname::uname()
        .ok()
        .map(|u| {
            u.sysname()
                .to_string_lossy()
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// The host's glibc version (the highest GLIBC_x.y its libc.so.6 defines,
/// read from that file's version table — elf_needs.rs), or None; asked once.
/// The same in a static and a glibc build, and in the C trees.  A pre-filter
/// only: the new build's -selftest decides.  C `host_glibc`.
fn host_glibc() -> Option<String> {
    static GLIBC: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    GLIBC.get_or_init(crate::elf_needs::glibc).clone()
}

/// The variant this binary was built from.  Same value the compiled release
/// URL carries, so "keep my variant" and the URL can never disagree.
pub fn host_variant() -> &'static str {
    HUB_UPDATE_VARIANT
}

// ---------------------------------------------------------------------------
// Version comparison
// ---------------------------------------------------------------------------

/// glibc `strverscmp` ("v2.10.0" > "v2.9.1"), carried here rather than linked
/// so a hub on musl or an older libc compares versions the same way every
/// other node does.
fn strverscmp(s1: &str, s2: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (a, b) = (s1.as_bytes(), s2.as_bytes());
    let at = |v: &[u8], i: usize| v.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while at(a, i) == at(b, i) {
        if at(a, i) == 0 {
            return Ordering::Equal;
        }
        i += 1;
    }
    let (mut c1, mut c2) = (at(a, i), at(b, i));
    if c1.is_ascii_digit() && c2.is_ascii_digit() {
        let mut state = Ordering::Equal;
        let (mut p1, mut p2) = (i + 1, i + 1);
        loop {
            if state == Ordering::Equal {
                state = c1.cmp(&c2);
            }
            c1 = if at(a, p1).is_ascii_digit() {
                p1 += 1;
                at(a, p1 - 1)
            } else {
                0
            };
            c2 = if at(b, p2).is_ascii_digit() {
                p2 += 1;
                at(b, p2 - 1)
            } else {
                0
            };
            if c1 == 0 && c2 == 0 {
                break;
            }
            if c1 == 0 {
                return Ordering::Less;
            }
            if c2 == 0 {
                return Ordering::Greater;
            }
        }
        return state;
    }
    c1.cmp(&c2)
}

/// Release manifests spell versions with a leading 'v' ("v2.3.0") while
/// HUB_VERSION does not ("2.4.0").  Compare them on the numeric part alone:
/// `strverscmp("v0.0.1", "2.4.0")` would otherwise compare 'v' against '2' and
/// report a downgrade as an upgrade, which is exactly what the downgrade guard
/// exists to stop.
fn strip_v(v: &str) -> &str {
    v.strip_prefix('v')
        .or_else(|| v.strip_prefix('V'))
        .unwrap_or(v)
}

/// `hub_update_version_cmp()`.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    strverscmp(strip_v(a), strip_v(b))
}

fn version_eq(a: &str, b: &str) -> bool {
    strip_v(a).eq_ignore_ascii_case(strip_v(b))
}

// ---------------------------------------------------------------------------
// Release base
// ---------------------------------------------------------------------------

/// Test hook, compiled in only with the `test-hooks` feature (the testnet's
/// builds; never a release): a non-empty IRCHUB_UPDATE_BASE repoints the
/// updater at a local irchub-releases root over `file://`, and
/// IRCHUB_UPDATE_PUBKEY / IRCHUB_BOT_RELEASE_BASE are read alongside it.  A
/// production binary has no code that reads any of them: its roots and key
/// are the compiled-in ones, so nobody who can set the daemon's environment
/// can point it at their own signed releases.  A run never names a base
/// either: every node reads its own root, the only one its key can verify.
#[cfg(feature = "test-hooks")]
fn env_base() -> Option<String> {
    std::env::var("IRCHUB_UPDATE_BASE")
        .ok()
        .filter(|s| !s.is_empty())
}

#[cfg(not(feature = "test-hooks"))]
fn env_base() -> Option<String> {
    None
}

/// A test hook beside env_base(), read only while it is set.
#[cfg(feature = "test-hooks")]
fn env_hook(name: &str) -> Option<String> {
    env_base()?;
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// The bots' release root, for reading their manifest (roll-up stepping and
/// the console's release list): the compiled-in tree, or in a test-hooks
/// build IRCHUB_BOT_RELEASE_BASE.
pub fn bot_root() -> String {
    #[cfg(feature = "test-hooks")]
    if let Some(b) = env_hook("IRCHUB_BOT_RELEASE_BASE") {
        return b;
    }
    HUB_BOT_RELEASE_BASE.to_string()
}

/// `irchub -checkupdate [variant]`: fetch the irchub release manifest and its
/// signature exactly as a hub self-upgrade does — `<root>/<variant>`, the
/// compiled-in root and pinned key unless IRCHUB_UPDATE_BASE says otherwise —
/// verify one against the other, and report.  Nothing past the manifest is
/// downloaded and nothing is installed, so an operator (or the testnet) can
/// prove a host reaches and trusts the real release channel — TLS, CA store,
/// pinned key — without upgrading anything.  Returns the exit code: 0 =
/// verified.
pub fn check_cli(variant: Option<&str>) -> i32 {
    let want = variant.filter(|v| !v.is_empty()).unwrap_or(host_variant());
    if want.len() > 7 || want.contains(['/', ';', '|', '&', '`', '$', ' ', '\t', '\r', '\n']) {
        println!("checkupdate: FAIL malformed variant");
        return 1;
    }
    let tree = format!("{}/{want}", effective_root(""));
    let manifest = match fetch_verified_manifest(&tree, 0) {
        Ok(m) => m,
        Err(e) => {
            println!("checkupdate: FAIL {e} ({tree})");
            return 1;
        }
    };
    let mut rows = 0;
    let mut newest = String::new();
    for line in manifest.lines() {
        let Some(version) = line.split_whitespace().next() else {
            continue;
        };
        if line.starts_with('#') {
            continue;
        }
        rows += 1;
        if newest.is_empty() || version_cmp(version, &newest) == std::cmp::Ordering::Greater {
            newest = version.to_string();
        }
    }
    println!(
        "checkupdate: OK {want} manifest verified: {rows} release row(s), newest {}, running {HUB_VERSION}",
        if newest.is_empty() { "-" } else { &newest }
    );
    0
}

/// The hub release root: the operator's env override, else the compiled-in
/// root.  `root`, when given, is a tree the caller names explicitly (the
/// bots' ircbot-releases root, for the roll-up and the release list).
fn effective_root(root: &str) -> String {
    if !root.is_empty() {
        return root.to_string();
    }
    env_base().unwrap_or_else(|| HUB_UPDATE_BASE.to_string())
}

/// An https:// URL whose host is exactly github.com, githubusercontent.com
/// or a subdomain of it (raw. for manifests; downloads redirect to
/// objects.).  "Contains github.com" let https://evil.example/github.com
/// through; userinfo (github.com@evil.example) is refused outright.
fn url_host_trusted(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    // UP-3: the authority ends at / ? #; any '@' in it is userinfo (a ':'
    // before the '@' used to hide it); only then is the port cut off.
    let alen = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest[..alen].contains('@') {
        return false;
    }
    let end = rest.find(['/', ':', '?', '#']).unwrap_or(rest.len());
    let host = rest[..end].to_ascii_lowercase();
    host == "github.com"
        || host == "githubusercontent.com"
        || host.ends_with(".githubusercontent.com")
}

fn validate_url(url: &str) -> bool {
    // Reject shell metacharacters regardless of source.
    if url.contains([';', '|', '&', '`', '$']) {
        return false;
    }
    if let Some(b) = env_base()
        && url.starts_with(&b)
    {
        return true;
    }
    url_host_trusted(url)
}

// ---------------------------------------------------------------------------
// Fetch
// ---------------------------------------------------------------------------

/// The first CPU feature graviola needs that this machine lacks, or `None`.
///
/// graviola 0.4.1 *asserts* on its required features, and it does so lazily —
/// on the first crypto call, deep inside a TLS handshake — not when the
/// provider is built.  A `catch_unwind` around provider construction therefore
/// guarded nothing (run 96e79880: an Ivy Bridge bot died mid-download).  The
/// features are checked here, in graviola's own order, so the name reported
/// matches its panic text.
pub fn tls_cpu_missing() -> Option<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        if !std::arch::is_x86_feature_detected!("aes") {
            return Some("aes");
        }
        if !std::arch::is_x86_feature_detected!("pclmulqdq") {
            return Some("pclmulqdq");
        }
        if !std::arch::is_x86_feature_detected!("bmi1") {
            return Some("bmi1");
        }
        if !std::arch::is_x86_feature_detected!("adx") {
            return Some("adx");
        }
        if !std::arch::is_x86_feature_detected!("avx") {
            return Some("avx");
        }
        if !std::arch::is_x86_feature_detected!("avx2") {
            return Some("avx2");
        }
        None
    }
    #[cfg(target_arch = "aarch64")]
    {
        if !std::arch::is_aarch64_feature_detected!("neon") {
            return Some("neon");
        }
        if !std::arch::is_aarch64_feature_detected!("aes") {
            return Some("aes");
        }
        if !std::arch::is_aarch64_feature_detected!("pmull") {
            return Some("pmull");
        }
        if !std::arch::is_aarch64_feature_detected!("sha2") {
            return Some("sha2");
        }
        None
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Some("a supported architecture (x86_64/aarch64)")
    }
}

/// Why HTTPS cannot be used on this machine, in the words an admin reads in
/// the upgrade status, or `None` when it can.
fn tls_refusal() -> Option<String> {
    tls_cpu_missing()
        .map(|f| format!("this CPU lacks {f}, which the Rust build's TLS needs — use the C build"))
}

/// Install the rustls provider once, and say whether HTTPS is usable at all.
///
/// The C hub gets TLS from libcurl and runs anywhere.  Here it comes from
/// graviola, which is x86_64/aarch64 only and asserts on the CPU features it
/// needs: the features are checked first (see [`tls_cpu_missing`]), so on a
/// CPU it does not support the provider is never built, graviola is never
/// entered and only the updater is unavailable.
fn tls_ready() -> bool {
    use std::sync::OnceLock;
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        tls_cpu_missing().is_none()
            && std::panic::catch_unwind(|| {
                let _ = rustls_graviola::default_provider().install_default();
            })
            .is_ok()
    })
}

// Manifest reads made from the event loop (a PREPARE answer, the console's
// release list) run on a short budget: the hub serves nothing while a fetch
// blocks, and a peer link that misses its pings is a worse outcome than a
// node answering "unable: manifest fetch failed".  0 = the full budget, for
// COMMIT, which is about to restart the process anyway.
fn agent_with_budget(q: u64) -> ureq::Agent {
    ureq::Agent::config_builder()
        .user_agent("irchub-updater/1.0")
        .tls_config(crate::ca_certs::ureq_tls())
        .timeout_connect(Some(std::time::Duration::from_secs(if q > 0 {
            5
        } else {
            30
        })))
        .timeout_global(Some(std::time::Duration::from_secs(if q > 0 {
            q
        } else {
            HUB_UPDATE_FETCH_TIMEOUT
        })))
        .build()
        .into()
}

/// A `file://` URL is read straight off disk: ureq speaks HTTP only, while the
/// C updater gets this for free from libcurl.  Reachable only under the base
/// override (`validate_url` still rejects it otherwise), and the signature and
/// hash checks are unchanged either way.
fn file_url_path(url: &str) -> Option<&str> {
    url.strip_prefix("file://")
}

fn fetch(url: &str, limit: u64, budget: u64) -> Option<Vec<u8>> {
    if let Some(path) = file_url_path(url) {
        let meta = std::fs::metadata(path).ok()?;
        if meta.len() > limit {
            return None;
        }
        return std::fs::read(path).ok();
    }
    if !tls_ready() {
        return None;
    }
    let mut resp = agent_with_budget(budget).get(url).call().ok()?;
    resp.body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .ok()
}

/// `std::io::copy`, telling `tick` as it goes when the size is known.
fn copy_with(
    r: &mut dyn std::io::Read,
    w: &mut dyn std::io::Write,
    total: u64,
    tick: &mut dyn FnMut(u64, u64),
) -> bool {
    let mut buf = [0u8; 65536];
    let mut got = 0u64;
    loop {
        match r.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                if w.write_all(&buf[..n]).is_err() {
                    return false;
                }
                got += n as u64;
                if total > 0 {
                    tick(got, total);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// Byte-copy with an explicit mode (C `copy_file`): no symlink followed at the
/// destination, the mode set on a stale file too (UP-7), synced, and the
/// destination removed on failure.
fn copy_file(src: &str, dst: &str, mode: u32) -> bool {
    let Ok(mut input) = std::fs::File::open(src) else {
        return false;
    };
    let Ok(mut out) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(dst)
    else {
        return false;
    };
    let _ = out.set_permissions(std::fs::Permissions::from_mode(mode));
    let ok = std::io::copy(&mut input, &mut out).is_ok() && out.sync_all().is_ok();
    drop(out);
    if !ok {
        let _ = std::fs::remove_file(dst);
    }
    ok
}

/// As `download`; `tick` hears the bytes so far against the size the server gave.
fn download_with(url: &str, path: &str, tick: &mut dyn FnMut(u64, u64)) -> bool {
    if let Some(src) = file_url_path(url) {
        return std::fs::metadata(src).is_ok_and(|m| m.len() <= HUB_UPDATE_MAX_ARCHIVE)
            && copy_file(src, path, 0o600);
    }
    if !tls_ready() {
        return false;
    }
    let Ok(mut resp) = agent_with_budget(0).get(url).call() else {
        return false;
    };
    let total = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    // 0600 from the start: no world-readable window on a file we are about to
    // unpack and run.
    let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
    else {
        return false;
    };
    // UP-7: an existing file keeps no looser mode
    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    let mut reader = resp
        .body_mut()
        .with_config()
        .limit(HUB_UPDATE_MAX_ARCHIVE)
        .reader();
    let ok = copy_with(&mut reader, &mut f, total, tick) && f.flush().is_ok();
    if !ok {
        let _ = std::fs::remove_file(path);
    }
    ok
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/// Fetch releases.txt and its detached signature and verify one against the
/// other before any field in the manifest is trusted.
fn fetch_verified_manifest(base: &str, budget: u64) -> Result<String, String> {
    // Pinned key; only a test-hooks build takes a throwaway one.
    #[cfg(feature = "test-hooks")]
    let pubkey_b64 =
        env_hook("IRCHUB_UPDATE_PUBKEY").unwrap_or_else(|| HUB_UPDATE_PUBKEY_B64.to_string());
    #[cfg(not(feature = "test-hooks"))]
    let pubkey_b64 = HUB_UPDATE_PUBKEY_B64.to_string();
    if pubkey_b64.is_empty() {
        return Err("hub updater disabled (no signing key configured)".to_string());
    }
    let pk = crypto::update_pubkey_b64_decode(&pubkey_b64)
        .ok_or("configured update public key is malformed")?;
    if file_url_path(base).is_none()
        && let Some(why) = tls_refusal()
    {
        return Err(why);
    }

    let man = fetch(
        &format!("{base}/releases.txt"),
        HUB_UPDATE_MAX_MANIFEST,
        budget,
    )
    .ok_or("failed to download release manifest")?;
    let sig = fetch(
        &format!("{base}/releases.sig"),
        HUB_UPDATE_MAX_MANIFEST,
        budget,
    )
    .ok_or("failed to download release signature")?;
    let sig_bytes = crypto::b64_decode(String::from_utf8_lossy(&sig).trim_end())
        .filter(|s| s.len() == 64)
        .ok_or("release signature is malformed")?;
    if !crypto::ed25519_verify(&pk, &man, &sig_bytes) {
        return Err("release manifest signature INVALID — possible tampering".to_string());
    }
    String::from_utf8(man).map_err(|_| "release manifest is not text".to_string())
}

/// A short-lived copy of a VERIFIED manifest per tree URL, for the callers
/// that run on the event loop (a plan step, `upgrade start`, a roll-up
/// presence burst): one fetch serves them all.  Only text that passed the
/// signature check is stored; a failed read is only remembered for
/// `MANIFEST_FAIL_TTL_S` (M-21), never as text.  C `fetch_manifest_cached`.
const MANIFEST_CACHE_SLOTS: usize = 4;
const MANIFEST_CACHE_TTL_S: u64 = 60;
const MANIFEST_CACHE_MAX: usize = 1024 * 1024;

struct ManifestSlot {
    tree: String,
    text: String,
    at: std::time::Instant,
}

static MANIFEST_CACHE: std::sync::Mutex<Vec<ManifestSlot>> = std::sync::Mutex::new(Vec::new());

/// M-21: a failed read is remembered for this long per tree, with the message
/// it gave, so one request that asks about many nodes asks a dead release
/// server once.  The same answer comes back as the failed fetch gave; the
/// admin's next command clears it (`manifest_cache_clear`).
const MANIFEST_FAIL_TTL_S: u64 = 15;

struct FailSlot {
    tree: String,
    err: String,
    at: std::time::Instant,
}

static MANIFEST_FAIL: std::sync::Mutex<Vec<FailSlot>> = std::sync::Mutex::new(Vec::new());

/// The remembered failure of `tree` at `now`, if one is still fresh.
fn fail_memo_get(tree: &str, now: std::time::Instant) -> Option<String> {
    let mut f = MANIFEST_FAIL.lock().ok()?;
    let ttl = std::time::Duration::from_secs(MANIFEST_FAIL_TTL_S);
    f.retain(|s| now.saturating_duration_since(s.at) < ttl);
    f.iter().find(|s| s.tree == tree).map(|s| s.err.clone())
}

/// Remember that reading `tree` failed with `err` at `now`.
fn fail_memo_put(tree: &str, err: &str, now: std::time::Instant) {
    if let Ok(mut f) = MANIFEST_FAIL.lock() {
        f.retain(|s| s.tree != tree);
        if f.len() >= MANIFEST_CACHE_SLOTS
            && let Some(old) = (0..f.len()).min_by_key(|&i| f[i].at)
        {
            f.remove(old);
        }
        f.push(FailSlot {
            tree: tree.to_string(),
            err: err.to_string(),
            at: now,
        });
    }
}

/// Drop every cached manifest: an admin's `upgrade start` / releases view
/// reads what is published now (a release made seconds ago included).
pub fn manifest_cache_clear() {
    if let Ok(mut c) = MANIFEST_CACHE.lock() {
        c.clear();
    }
    if let Ok(mut f) = MANIFEST_FAIL.lock() {
        f.clear();
    }
}

fn fetch_manifest_cached(tree: &str) -> Result<String, String> {
    let ttl = std::time::Duration::from_secs(MANIFEST_CACHE_TTL_S);
    if let Ok(mut c) = MANIFEST_CACHE.lock() {
        c.retain(|s| s.at.elapsed() < ttl);
        if let Some(s) = c.iter().find(|s| s.tree == tree) {
            return Ok(s.text.clone());
        }
    }
    if let Some(e) = fail_memo_get(tree, std::time::Instant::now()) {
        return Err(e);
    }
    let m = match fetch_verified_manifest(tree, HUB_UPDATE_QUICK_TIMEOUT) {
        Ok(m) => m,
        Err(e) => {
            fail_memo_put(tree, &e, std::time::Instant::now());
            return Err(e);
        }
    };
    if m.is_empty() || m.len() > MANIFEST_CACHE_MAX {
        return Ok(m);
    }
    if let Ok(mut c) = MANIFEST_CACHE.lock() {
        c.retain(|s| s.tree != tree);
        if c.len() >= MANIFEST_CACHE_SLOTS
            && let Some(old) = (0..c.len()).min_by_key(|&i| c[i].at)
        {
            c.remove(old);
        }
        c.push(ManifestSlot {
            tree: tree.to_string(),
            text: m.clone(),
            at: std::time::Instant::now(),
        });
    }
    Ok(m)
}

/// One artifact row.  Columns 1-5 are the format ircbot's original updater
/// parses; 6-9 were appended for the network upgrade and are absent from older
/// manifests, which is why they default to a source build that fits anything.
struct ManifestRow {
    url: String,
    hash: String,
    kind: String,
    arch: String,
    libc: String,
    min_from: String,
    /// Column 10: the CPU features this artifact needs ("-" = none).
    cpu: String,
    /// Column 11: archive + unpacked bytes, 0 = unknown.
    size: u64,
    /// Column 12: a gnu row's minimum glibc, "-" = none.
    libc_min: String,
    /// Column 13: a gnu row's libraries + versions, "-" = none.
    needs: String,
}

/// Can a host of `arch`/`libc` take a row with these columns?  A binary row
/// with libc "any" is a static Linux build: only gnu / musl hosts take it;
/// source fits any libc.  Shared by `fits_host` and `has_build`; C
/// `row_platform_fits`.
fn platform_fits(row_arch: &str, row_libc: &str, row_kind: &str, arch: &str, libc: &str) -> bool {
    if row_arch != "any" && !row_arch.eq_ignore_ascii_case(arch) {
        return false;
    }
    if row_libc == "any" {
        !row_kind.eq_ignore_ascii_case("bin") || libc == "gnu" || libc == "musl"
    } else {
        row_libc.eq_ignore_ascii_case(libc)
    }
}

impl ManifestRow {
    /// Ok when this host can take the row, else why not.  A binary row with
    /// libc "any" is a static Linux build: only Linux hosts (gnu / musl) take
    /// it.  A gnu row whose libc_min is newer than this host's known glibc is
    /// skipped without a download; unknown leaves it to -selftest.  C
    /// `row_fits_host`.
    fn fits_host(&self) -> Result<(), String> {
        if !platform_fits(
            &self.arch,
            &self.libc,
            &self.kind,
            &host_arch(),
            &host_libc(),
        ) {
            return Err("no artifact for this host arch/libc".to_string());
        }
        let bin = self.kind.eq_ignore_ascii_case("bin");
        if bin
            && self.libc.eq_ignore_ascii_case("gnu")
            && !self.libc_min.is_empty()
            && self.libc_min != "-"
            && let Some(g) = host_glibc()
            && version_cmp(&g, &self.libc_min) == std::cmp::Ordering::Less
        {
            return Err(format!(
                "this host's glibc {g} is older than the gnu build's {}",
                self.libc_min
            ));
        }
        // Column 13: every library the gnu build needs, with the versions it
        // requires, present here — read from the host's own files, nothing
        // downloaded (plan §4a).
        if bin && self.libc != "any" {
            crate::elf_needs::check(&self.needs).map_err(|m| format!("the gnu build needs {m}"))?;
        }
        Ok(())
    }

    /// The host's own libc's build first (gnu: distro-patched shared
    /// libraries), then the static Linux build, then source.  C `row_rank`.
    fn rank(&self) -> u8 {
        if !self.kind.eq_ignore_ascii_case("bin") {
            2
        } else if self.libc == "any" {
            1
        } else {
            0
        }
    }

    /// What a candidate is called in logs: gnu, static or src.
    fn label(&self) -> &'static str {
        ["gnu", "static", "src"][usize::from(self.rank())]
    }
}

// ---- Preflight (PREPARE) ----------------------------------------------
//
// Can this host take the build at all?  Asked before anything changes, so a
// full disk or a read-only directory is an "unable" with a reason an admin can
// act on, not a failed restart.  Each reason starts with a fixed code word
// (disk:, dir:, exe:, exec:, tool:, net:).  Only a probe file is written, and
// it is gone again before this returns.  The instance dir is the cwd.

fn preflight_tool(name: &str) -> bool {
    let path = std::env::var("PATH").ok().filter(|p| !p.is_empty());
    path.as_deref()
        .unwrap_or("/usr/bin:/bin")
        .split(':')
        .filter(|d| !d.is_empty())
        .any(|d| {
            let c = format!("{d}/{name}");
            nix::unistd::access(c.as_str(), nix::unistd::AccessFlags::X_OK).is_ok()
        })
}

fn io_text(e: &std::io::Error) -> String {
    nix::errno::Errno::from_raw(e.raw_os_error().unwrap_or(0))
        .desc()
        .to_string()
}

fn preflight_dir_probe(dir: &str) -> Result<(), String> {
    let (probe, moved) = (".upgrade.probe", ".upgrade.probe2");
    let done = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(probe)?;
        f.write_all(b"x")?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(probe, moved)
    })();
    let _ = std::fs::remove_file(probe);
    let _ = std::fs::remove_file(moved);
    done.map_err(|e| format!("dir: cannot write {}: {}", clip(dir, 160), io_text(&e)))
}

/// The binary must be ours, and not immutable: a hard link fails on that where
/// a rename could not be tried without moving it.  A filesystem with no hard
/// links at all still passes: it is a different errno.
fn preflight_exe(exe: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(exe)
        .map_err(|e| format!("exe: cannot read {}: {}", clip(exe, 160), io_text(&e)))?;
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(format!(
            "exe: cannot replace {}: owned by another user",
            clip(exe, 160)
        ));
    }
    let probe = ".upgrade.probe3";
    let _ = std::fs::remove_file(probe);
    let linked = std::fs::hard_link(exe, probe);
    let _ = std::fs::remove_file(probe);
    if let Err(e) = linked
        && [nix::errno::Errno::EPERM, nix::errno::Errno::EACCES]
            .map(|n| n as i32)
            .contains(&e.raw_os_error().unwrap_or(0))
    {
        return Err(format!(
            "exe: cannot replace {}: {}",
            clip(exe, 160),
            io_text(&e)
        ));
    }
    Ok(())
}

/// A stage note's length, as C `stage_say` (`char clean[192]`).
const STAGE_NOTE_MAX: usize = 191;

fn clip(s: &str, cap: usize) -> &str {
    let mut end = s.len().min(cap);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Everything the swap will write, plus a margin.  A manifest row without the
/// size column gets a fixed allowance; a source build always gets one on top,
/// for its objects.
fn preflight_space(
    dir: &str,
    exe: &str,
    cfg: &str,
    size: u64,
    is_bin: bool,
    variant: &str,
) -> Result<(), String> {
    use nix::sys::statvfs::{FsFlags, statvfs};
    let Ok(sv) = statvfs(".") else {
        return Ok(()); // unknown: the stage will tell
    };
    if sv.flags().contains(FsFlags::ST_NOEXEC) {
        return Err(format!("exec: {} is mounted noexec", clip(dir, 160)));
    }
    if sv.files() > 0 && sv.files_available() < UPGRADE_MIN_INODES {
        return Err(format!("disk: no free inodes in {}", clip(dir, 160)));
    }
    let mut need = size;
    if need == 0 && is_bin {
        need = UPGRADE_SPACE_BIN_DEFAULT;
    }
    // Saturating sums: a size column near u64::MAX must read as "needs more
    // than there is", never panic (overflow-checks are on). C sat_add_ull.
    if !is_bin {
        need = need.saturating_add(if variant == "rs" {
            UPGRADE_SPACE_BUILD_RS
        } else {
            UPGRADE_SPACE_BUILD_C
        });
    }
    need = need.saturating_add(std::fs::metadata(cfg).map(|m| m.len()).unwrap_or(0));
    need = need.saturating_add(std::fs::metadata(exe).map(|m| m.len()).unwrap_or(0));
    need = need.saturating_add(UPGRADE_SPACE_MARGIN);
    let have = sv.blocks_available().saturating_mul(sv.fragment_size());
    if have < need {
        return Err(format!(
            "disk: needs {} MB in {}, has {} MB",
            need / (1024 * 1024) + 1,
            clip(dir, 160),
            have / (1024 * 1024)
        ));
    }
    Ok(())
}

/// HEAD on the artifact.  A server that does not do HEAD says nothing either
/// way, so it passes and the download decides.
fn preflight_artifact(url: &str) -> Result<(), String> {
    let name = clip(url.rsplit('/').next().unwrap_or(url), 120);
    if let Some(path) = file_url_path(url) {
        return std::fs::metadata(path)
            .map(|_| ())
            .map_err(|e| format!("net: cannot reach {name}: {}", io_text(&e)));
    }
    if !tls_ready() {
        return Ok(()); // the manifest read has already said why
    }
    match agent_with_budget(HUB_UPDATE_QUICK_TIMEOUT).head(url).call() {
        Ok(_) | Err(ureq::Error::StatusCode(405 | 501)) => Ok(()),
        Err(ureq::Error::StatusCode(code)) => Err(format!("net: {code} from {name}")),
        Err(e) => Err(format!("net: cannot reach {name}: {e}")),
    }
}

fn preflight_host(
    exe: &str,
    cfg: &str,
    url: &str,
    size: u64,
    kind: &str,
    variant: &str,
) -> Result<(), String> {
    let dir = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    preflight_space(
        &dir,
        exe,
        cfg,
        size,
        kind.eq_ignore_ascii_case("bin"),
        variant,
    )?;
    preflight_dir_probe(&dir)?;
    preflight_exe(exe)?;
    if nix::unistd::access("/bin/bash", nix::unistd::AccessFlags::X_OK).is_err() {
        return Err("tool: /bin/bash not found".to_string());
    }
    if !preflight_tool("tar") {
        return Err("tool: tar not found".to_string());
    }
    preflight_artifact(url)
}

fn parse_row(line: &str) -> Option<(String, ManifestRow)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 5 {
        return None;
    }
    let caps = [63, 63, 511, 127, 255, 7, 31, 15, 63, 255, 20, 15, 511];
    if f.iter().zip(caps).any(|(s, c)| s.len() > c) {
        return None;
    }
    let at = |i: usize, dflt: &str| f.get(i).copied().unwrap_or(dflt).to_string();
    Some((
        f[0].to_string(),
        ManifestRow {
            url: f[2].to_string(),
            hash: f[3].to_string(),
            kind: at(5, "src"),
            arch: at(6, "any"),
            libc: at(7, "any"),
            min_from: at(8, "*"),
            cpu: at(9, "-"),
            // Too many digits saturates, as C's %llu (glibc strtoull) does.
            size: f
                .get(10)
                .and_then(|v| match v.parse::<u64>() {
                    Ok(n) => Some(n),
                    Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => Some(u64::MAX),
                    Err(_) => None,
                })
                .unwrap_or(0),
            libc_min: at(11, "-"),
            needs: at(12, "-"),
        },
    ))
}

/// Candidates manifest_candidates keeps per version (C MANIFEST_CANDIDATES_MAX).
const MANIFEST_CANDIDATES_MAX: usize = 8;

/// Every artifact for `version` this host can take, best first (rank: the
/// host's own libc's build, the static build, source; manifest order within a
/// rank), or why there is none.  The caller tries them in turn: the first
/// whose download, hash and -selftest pass is installed (irchub plan §2).
///
/// Build dependencies are NOT checked as the bot's updater does: the hub has
/// no dependency prober, and a source build that cannot compile fails in the
/// stage or the upgrade script, which restores the retained binary.  C
/// `manifest_candidates`.
fn manifest_candidates(
    manifest: &str,
    version: &str,
    variant: &str,
) -> Result<Vec<ManifestRow>, String> {
    let mut why = "requested version is not in the manifest".to_string();
    let mut rows: Vec<ManifestRow> = Vec::new();

    for line in manifest
        .split('\n')
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let Some((row_ver, row)) = parse_row(line) else {
            continue;
        };
        if !version_eq(&row_ver, version) {
            continue;
        }
        if !validate_url(&row.url) {
            why = "untrusted artifact URL in manifest".to_string();
            continue;
        }
        if let Err(e) = row.fits_host() {
            why = e;
            continue;
        }
        if let Some(f) = cpu_missing(&row.cpu, &host_arch(), host_cpu_features()) {
            why = format!("this CPU lacks {f}, which the {variant} build needs");
            continue;
        }
        if row.min_from != "*"
            && version_cmp(HUB_VERSION, &row.min_from) == std::cmp::Ordering::Less
        {
            why = format!(
                "running version is below the artifact's min_from {}",
                row.min_from
            );
            continue;
        }
        if rows.len() < MANIFEST_CANDIDATES_MAX {
            rows.push(row);
        }
    }
    // Stable: manifest order within a rank.
    rows.sort_by_key(ManifestRow::rank);
    if rows.is_empty() { Err(why) } else { Ok(rows) }
}

/// The best candidate alone (the checks that only need to know one fits).
fn manifest_select(manifest: &str, version: &str, variant: &str) -> Result<ManifestRow, String> {
    manifest_candidates(manifest, version, variant).map(|mut v| v.remove(0))
}

// ---------------------------------------------------------------------------
// Capability answer (PREPARE)
// ---------------------------------------------------------------------------

/// Is `target_ver` a version this hub could move to at all?  Answered at
/// PREPARE time, before anything is downloaded, so a run's roster is honest
/// about a hub that has no usable artifact.  `min_from` is what the driving
/// hub sent; empty or "*" means the manifest decides.  `Err` is the reason.
/// Multi-version stepping (upgrade plan, Task 7).
///
/// A manifest row may declare a `min_from_version`: the oldest release it is
/// willing to be installed over.  A node further back than that cannot jump
/// straight to the target, so the run walks it there one release at a time.
/// This reads the manifest for ANOTHER node — a bot on its own release tree,
/// or a peer hub — so the host arch/libc filter is deliberately not applied:
/// the node itself picks the artifact when it commits.  Returns the highest
/// version `cur_ver` may take right now on the way to `target_ver`.
pub fn next_step(
    root: &str,
    variant: &str,
    cur_ver: &str,
    target_ver: &str,
) -> Result<String, String> {
    if target_ver.is_empty() {
        return Err("no target version".to_string());
    }
    let root = effective_root(root);
    // HL4-4: the variant may come from a peer or bot announcement: only the
    // two build names are ever a path segment.
    let var = if variant == "c" || variant == "rs" {
        variant
    } else {
        host_variant()
    };
    let manifest = fetch_manifest_cached(&format!("{root}/{var}"))?;
    next_step_in(&manifest, cur_ver, target_ver)
        .ok_or_else(|| format!("no release in the manifest can be installed over {cur_ver}"))
}

/// The row-scan behind [`next_step`], split out so it can be tested without a
/// manifest to fetch and a signature to make.
fn next_step_in(manifest: &str, cur_ver: &str, target_ver: &str) -> Option<String> {
    let mut best: Option<String> = None;
    for line in manifest
        .split('\n')
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let Some((row_ver, row)) = parse_row(line) else {
            continue;
        };
        // Strictly forward, and never past where the run is going.
        if version_cmp(&row_ver, cur_ver) != std::cmp::Ordering::Greater {
            continue;
        }
        if version_cmp(&row_ver, target_ver) == std::cmp::Ordering::Greater {
            continue;
        }
        // Reachable from where the node is now.
        if row.min_from != "*" && version_cmp(cur_ver, &row.min_from) == std::cmp::Ordering::Less {
            continue;
        }
        if best
            .as_deref()
            .is_none_or(|b| version_cmp(&row_ver, b) == std::cmp::Ordering::Greater)
        {
            best = Some(row_ver);
        }
    }
    best
}

/// The checks that need no network: version order, variant, min_from and the
/// unattended-restart password file.  Same version is only "already running"
/// when the variant matches too — a different variant is a switch between the
/// C and Rust builds, which is exactly what an admin's "name=c" asks.
fn can_take_local(target_ver: &str, want_variant: &str, min_from: &str) -> Result<(), String> {
    if target_ver.is_empty() {
        return Err("no target version".to_string());
    }
    let same_variant = want_variant == host_variant();
    match version_cmp(target_ver, HUB_VERSION) {
        std::cmp::Ordering::Equal if same_variant => {
            return Err("already running the target version".to_string());
        }
        std::cmp::Ordering::Less => {
            return Err("target is older than the running version".to_string());
        }
        _ => {}
    }
    if !min_from.is_empty()
        && min_from != "*"
        && version_cmp(HUB_VERSION, min_from) == std::cmp::Ordering::Less
    {
        return Err("running version is below the target's min_from".to_string());
    }
    // An unattended restart needs the machine-bound password file; without it
    // the new binary would stop at a password prompt with nobody to answer.
    if !std::path::Path::new(HUB_PASS_FILE).exists() {
        return Err(format!("no {HUB_PASS_FILE}; cannot restart unattended"));
    }
    Ok(())
}

fn bad_url_chars(s: &str) -> bool {
    s.contains([';', '|', '&', '`', '$', ' ', '\t', '\r', '\n'])
}

fn bad_variant(v: &str) -> bool {
    v.is_empty() || v.len() > 7 || v.contains(['/', ';', '|', '&', '`', '$', ' ', '\t', '\r', '\n'])
}

/// Is `target_ver` a version this hub could move to?  Answered at PREPARE
/// time, and it answers everything COMMIT will need short of the download
/// itself: the signed manifest for the wanted variant must verify and list an
/// artifact that fits this host.  A node that says "ready" here and then
/// cannot fetch its artifact at COMMIT is what turns a routine run into an
/// abort, so the question is asked in full up front.  `min_from` is what the
/// driving hub sent; empty or "*" means the manifest decides.  `Err` is the
/// reason.
pub fn can_take(target_ver: &str, variant: &str, min_from: &str) -> Result<(), String> {
    let want_variant = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    can_take_local(target_ver, want_variant, min_from)?;
    let root = effective_root("");
    if root.len() >= 512 || bad_url_chars(&root) || bad_variant(want_variant) {
        return Err("rejected malformed manifest base or variant".to_string());
    }
    let manifest =
        fetch_verified_manifest(&format!("{root}/{want_variant}"), HUB_UPDATE_QUICK_TIMEOUT)?;
    // the stage tries each candidate in turn: so does this
    let rows = match manifest_candidates(&manifest, target_ver, want_variant) {
        Ok(rows) => rows,
        // This CPU cannot run the wanted build: say so, and when the OTHER
        // build of the same version fits, say that too.  Never switches.
        Err(why) if why.starts_with("this CPU lacks ") => {
            let other = if want_variant == "c" { "rs" } else { "c" };
            let fits =
                fetch_verified_manifest(&format!("{root}/{other}"), HUB_UPDATE_QUICK_TIMEOUT)
                    .is_ok_and(|m| manifest_select(&m, target_ver, other).is_ok());
            return Err(if fits {
                format!("{why} — the {other} build fits: select this node with ={other}")
            } else {
                why
            });
        }
        Err(why) => return Err(why),
    };
    let Ok(exe) = std::env::current_exe() else {
        return Ok(()); // unknown: the commit's own check will say
    };
    // One candidate that fits is enough; when none does, the best one's reason is told.
    let mut first: Option<String> = None;
    for row in &rows {
        let name = row.url.rsplit('/').next().unwrap_or(&row.url);
        if !name.starts_with("irchub-") {
            first.get_or_insert_with(|| "manifest artifact is not a irchub release".to_string());
            continue;
        }
        match preflight_host(
            &exe.display().to_string(),
            HUB_CONFIG_FILE,
            &row.url,
            row.size,
            &row.kind,
            want_variant,
        ) {
            Ok(()) => return Ok(()),
            Err(why) => {
                let unreachable = why.starts_with("net: cannot reach");
                first.get_or_insert(why);
                if unreachable {
                    break; // the host does not answer: no 8 s for each row
                }
            }
        }
    }
    Err(first.unwrap_or_default())
}

/// Does this release have something this host can install: a build for its arch and
/// libc, or source?  An unreadable manifest says nothing either way, so it passes.
///
/// UP-18: the variant comes from a bot or peer report, so as in
/// [`next_step`] only the two build names are a path segment (anything else
/// is the host's own); a root that could split a URL or a shell word, as
/// `release_tree` refuses it, has no build.  arch/libc match case-blind, as
/// `row_fits_host` does.
pub fn has_build(root: &str, variant: &str, ver: &str, arch: &str, libc: &str) -> bool {
    let base = if root.is_empty() {
        effective_root("")
    } else {
        root.to_string()
    };
    if base.len() >= 512 || base.contains([';', '|', '&', '`', '$', ' ', '\t', '\r', '\n']) {
        return false;
    }
    let var = if variant == "c" || variant == "rs" {
        variant
    } else {
        host_variant()
    };
    let tree = format!("{base}/{var}");
    if tree.len() >= 600 {
        return true;
    }
    let Ok(manifest) = fetch_manifest_cached(&tree) else {
        return true;
    };
    manifest.lines().any(|line| {
        if line.starts_with('#') {
            return false;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() >= 5
            && version_eq(f[0], ver)
            && platform_fits(
                f.get(6).copied().unwrap_or("any"),
                f.get(7).copied().unwrap_or("any"),
                f.get(5).copied().unwrap_or("src"),
                arch,
                libc,
            )
    })
}

/// One release a manifest lists: its version and date.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub date: String,
}

/// The distinct versions in a manifest, newest first, at most `max` (the
/// newest kept) — the row scan behind [`list_releases`].
fn releases_in(manifest: &str, max: usize) -> Vec<Release> {
    let mut out: Vec<Release> = Vec::new();
    for line in manifest.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut t = line.split_whitespace();
        let (Some(version), Some(date)) = (t.next(), t.next()) else {
            continue;
        };
        if version.len() > 63 || version.contains(['|', ';', '&', '`', '$']) {
            continue;
        }
        let date: String = date.chars().take(15).collect();
        if out
            .iter()
            .any(|r| version_cmp(&r.version, version) == std::cmp::Ordering::Equal)
        {
            continue;
        }
        if out.len() >= max {
            // Full: keep the newest `max` — replace the oldest if this is newer.
            let Some(oldest) =
                (0..out.len()).min_by(|&a, &b| version_cmp(&out[a].version, &out[b].version))
            else {
                continue;
            };
            if version_cmp(version, &out[oldest].version) != std::cmp::Ordering::Greater {
                continue;
            }
            out[oldest] = Release {
                version: version.to_string(),
                date,
            };
            continue;
        }
        out.push(Release {
            version: version.to_string(),
            date,
        });
    }
    out.sort_by(|a, b| version_cmp(&b.version, &a.version));
    out
}

/// List the distinct versions a release tree offers, newest first — what
/// the console shows so an admin picks a version instead of typing one.  The
/// manifest is signature-verified like any other read of it; an unverifiable
/// one lists nothing.  An empty `root` is this hub's own release root.
pub fn list_releases(root: &str, variant: &str, max: usize) -> Result<Vec<Release>, String> {
    let root = if root.is_empty() {
        effective_root("")
    } else {
        root.to_string()
    };
    if root.len() >= 512 || bad_url_chars(&root) || bad_variant(variant) {
        return Err("malformed release base".to_string());
    }
    let manifest = fetch_verified_manifest(&format!("{root}/{variant}"), HUB_UPDATE_QUICK_TIMEOUT)?;
    Ok(releases_in(&manifest, max))
}

// ---------------------------------------------------------------------------
// Marker and rollback
// ---------------------------------------------------------------------------

/// exec() throws away everything the old process knew, so the upgrade id and
/// the version we were aiming at are left in a file for the new binary to
/// find.  Read exactly once, on the first authenticated peer link after the
/// restart, and removed there.
///
/// `id|version|variant`.  The variant is what makes a C<->Rust switch at the
/// same version checkable: without it the old build, restored by the script's
/// watchdog, would read the marker and report "ok".
pub fn marker_write(upgrade_id: &str, target_ver: &str, variant: &str) -> bool {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(HUB_UPGRADE_MARKER_FILE)
        .and_then(|mut f| {
            // UP-7: the mode of an existing file too
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            f.write_all(format!("{upgrade_id}|{target_ver}|{variant}\n").as_bytes())?;
            // On disk before the exec: a crash after COMMIT must not leave it
            // empty (RUP-B7; the directory is synced at the end of failback_stage).
            f.sync_all()
        })
        .is_ok()
}

/// Parse a marker line: `(id, version, variant)`.  A two-field marker (an older
/// build wrote it) has no variant: "".
fn parse_marker(line: &str) -> Option<(String, String, String)> {
    let line = line.trim_end_matches(['\r', '\n']);
    let mut f = line.splitn(3, '|');
    let id = f.next().filter(|s| !s.is_empty() && s.len() <= 63)?;
    let ver = f.next().filter(|s| !s.is_empty() && s.len() <= 63)?;
    let variant: String = f.next().unwrap_or("").chars().take(15).collect();
    Some((id.to_string(), ver.to_string(), variant))
}

/// Read and consume the marker.  `None` for every ordinary start.
pub fn take_pending() -> Option<(String, String, String)> {
    let body = std::fs::read_to_string(HUB_UPGRADE_MARKER_FILE).ok();
    // Consumed whatever it said: a marker we cannot parse must not be retried
    // on every reconnect for the rest of this process's life.
    let _ = std::fs::remove_file(HUB_UPGRADE_MARKER_FILE);
    parse_marker(&body?)
}

/// The same bytes?  Both regular files, read in blocks.  C `rollback_same_bytes`.
fn rollback_same_bytes(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::io::Read;
    let (Ok(mut fa), Ok(mut fb)) = (std::fs::File::open(a), std::fs::File::open(b)) else {
        return false;
    };
    // fread-like: fill each block, so a short read does not look like a difference.
    fn fill(f: &mut std::fs::File, buf: &mut [u8]) -> Option<usize> {
        let mut n = 0;
        while n < buf.len() {
            match f.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(n)
    }
    let (mut x, mut y) = ([0u8; 4096], [0u8; 4096]);
    loop {
        let (Some(nx), Some(ny)) = (fill(&mut fa, &mut x), fill(&mut fb, &mut y)) else {
            return false;
        };
        if nx != ny || x[..nx] != y[..ny] {
            return false;
        }
        if nx == 0 {
            return true;
        }
    }
}

/// Keep the live config under `saved` until the binary is back (UP-5).  A
/// rollback runs in the one process that holds the pid lock, so a `saved` that
/// exists when it starts is always a leftover of an earlier rollback that died
/// or could not clean up (never a live one).  The leftover must neither block
/// every later rollback nor be destroyed, as it may be the only copy of a
/// config: the same file as the live config (a hard link) or one with its bytes
/// is dropped; a different one is kept as <saved>.old and the live config is
/// linked afresh.  C `rollback_save_live`.
fn rollback_save_live(cfg: &std::path::Path, saved: &std::path::Path) -> bool {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    let err = match fs::hard_link(cfg, saved) {
        Ok(()) => return true,
        Err(err) => err,
    };
    let (a, b) = (fs::symlink_metadata(saved), fs::symlink_metadata(cfg));
    let (Ok(a), Ok(b)) = (a, b) else {
        crate::hlog_error!(
            "[UPGRADE] Could not save the live config as {}: {err}\n",
            saved.display()
        );
        return false;
    };
    if err.raw_os_error() != Some(nix::errno::Errno::EEXIST as i32) || !a.is_file() {
        crate::hlog_error!(
            "[UPGRADE] Could not save the live config as {}: {err}\n",
            saved.display()
        );
        return false;
    }
    if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
        return true; // the same file: a link
    }
    if rollback_same_bytes(saved, cfg) {
        if let Err(e) = fs::remove_file(saved) {
            crate::hlog_error!(
                "[UPGRADE] Could not remove the leftover {}: {e}\n",
                saved.display()
            );
            return false;
        }
    } else {
        let mut old = saved.as_os_str().to_owned();
        old.push(".old");
        let old = std::path::PathBuf::from(old);
        if let Err(e) = fs::rename(saved, &old) {
            crate::hlog_error!(
                "[UPGRADE] Could not set aside the leftover {}: {e}\n",
                saved.display()
            );
            return false;
        }
        crate::hlog_warning!(
            "[UPGRADE] A different config was left at {}; kept as {}\n",
            saved.display(),
            old.display()
        );
    }
    if let Err(e) = fs::hard_link(cfg, saved) {
        crate::hlog_error!(
            "[UPGRADE] Could not save the live config as {}: {e}\n",
            saved.display()
        );
        return false;
    }
    true
}

// Restore the config first and keep a recovery link until the binary is back.
fn rollback_files(
    exe: &std::path::Path,
    prev_exe: &std::path::Path,
    cfg: &std::path::Path,
    prev_cfg: &std::path::Path,
    saved_cfg: &std::path::Path,
) -> Option<bool> {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    let retained = match fs::symlink_metadata(prev_cfg) {
        Ok(meta) => Some(meta),
        Err(err) if err.raw_os_error() == Some(nix::errno::Errno::ENOENT as i32) => None,
        Err(err) => {
            crate::hlog_error!(
                "[UPGRADE] Could not inspect {}: {err}\n",
                prev_cfg.display()
            );
            return None;
        }
    };
    let remove_saved = || {
        if let Err(err) = fs::remove_file(saved_cfg) {
            crate::hlog_error!(
                "[UPGRADE] Could not remove {}: {err}\n",
                saved_cfg.display()
            );
        }
    };
    let mut cfg_replaced = false;
    if let Some(retained) = &retained {
        let live = match fs::symlink_metadata(cfg) {
            Ok(meta) if meta.is_file() && retained.is_file() => meta,
            _ => {
                crate::hlog_error!(
                    "[UPGRADE] Cannot roll back without regular live and retained configs\n"
                );
                return None;
            }
        };
        if let Err(err) = nix::unistd::access(prev_cfg, nix::unistd::AccessFlags::R_OK) {
            crate::hlog_error!("[UPGRADE] Could not read {}: {err}\n", prev_cfg.display());
            return None;
        }
        // A failed link leaves both configs alone; a leftover .live from an
        // earlier rollback is dealt with, never overwritten and never a block.
        if !rollback_save_live(cfg, saved_cfg) {
            return None;
        }
        // Renaming two names for the same inode succeeds without moving either.
        cfg_replaced = (live.dev(), live.ino()) != (retained.dev(), retained.ino());
        if cfg_replaced && let Err(err) = fs::rename(prev_cfg, cfg) {
            crate::hlog_error!(
                "[UPGRADE] Could not restore {}: {err}\n",
                prev_cfg.display()
            );
            remove_saved();
            return None;
        }
    }
    if let Err(err) = fs::rename(prev_exe, exe) {
        crate::hlog_error!(
            "[UPGRADE] Could not restore {}: {err}\n",
            prev_exe.display()
        );
        if cfg_replaced {
            if let Err(err) = fs::hard_link(cfg, prev_cfg) {
                crate::hlog_error!(
                    "[UPGRADE] Could not put back {}: {err}\n",
                    prev_cfg.display()
                );
            }
            if let Err(err) = fs::rename(saved_cfg, cfg) {
                crate::hlog_error!(
                    "[UPGRADE] Could not restore the live config from {}: {err}\n",
                    saved_cfg.display()
                );
            }
        } else if retained.is_some() {
            remove_saved();
        }
        return None;
    }
    if retained.is_some() {
        remove_saved();
    }
    Some(retained.is_some())
}

/// Put back the binary and config an upgrade retained, then restart onto them.
/// Used for CMD_UPGRADE_ABORT: by the time it arrives the new build is already
/// the running process, so undoing it means another exec.
pub fn rollback(state: &mut HubState, reason: &str) -> bool {
    use std::path::Path;

    let exe = state.executable_path.clone();
    if exe.is_empty() {
        return false;
    }
    let prev_exe = format!("{exe}{HUB_UPGRADE_PREV_SUFFIX}");
    let prev_cfg = format!("{HUB_CONFIG_FILE}{HUB_UPGRADE_PREV_SUFFIX}");
    if nix::unistd::access(prev_exe.as_str(), nix::unistd::AccessFlags::X_OK).is_err() {
        crate::hlog_error!("[UPGRADE] Rollback requested ({reason}) but no retained binary\n");
        return false;
    }
    crate::hlog_warning!("[UPGRADE] Rolling back to the retained build: {reason}\n");
    let Some(cfg_restored) = rollback_files(
        Path::new(&exe),
        Path::new(&prev_exe),
        Path::new(HUB_CONFIG_FILE),
        Path::new(&prev_cfg),
        Path::new(&format!("{HUB_CONFIG_FILE}.live")),
    ) else {
        return false;
    };
    let _ = std::fs::remove_file(HUB_UPGRADE_MARKER_FILE);
    failback_mark_restored(reason);

    // Not over a restored config: it is the retained build's own file, and
    // this build would write it in its format (2.5.0+: a PBKDF2 count older
    // builds cannot read).  What changed since comes back from the peers.
    if !cfg_restored {
        config::write(state);
    }
    state.pid_file = None;
    let _ = std::fs::remove_file(HUB_PID_FILE);
    std::thread::sleep(std::time::Duration::from_secs(1));
    let err = Command::new(&exe).exec();
    eprintln!("exec of the restored build failed: {err}");
    std::process::exit(1);
}

// ---------------------------------------------------------------------------
// Install
// ---------------------------------------------------------------------------

/// One upgrade's failback script, the same text in all four trees.  A node must
/// recover by itself: its admin may have no shell on the host.  It is called from
/// the upgrade script's background loop every 10 s and from a temporary crontab
/// line every minute, which outlives a reboot or a killed loop.  It holds no
/// secrets, and removes itself and the line once the new build confirms or the
/// old one is back.
const FAILBACK_BODY: &str = r##"umask 077
PATH="${PATH:-}:/usr/bin:/bin"; export PATH
cd "$D" 2>/dev/null || exit 1
STATE=.upgrade.state; CONF=.upgrade.confirmed; SELF=${SELF:-.upgrade.failback}
FAILF=.upgrade.failback
LOCK=.upgrade.lock; TRIES=.upgrade.tries; PREV="$EXE.prev"
FAILTAG="# $PRODUCT:failback:$D:"; PRODTAG="# $PRODUCT:production:$D:"
# A hardened daemon is not dumpable, so its /proc/<pid>/exe cannot be read: the
# pid file and the process name say whether it is ours.
COMM=$(basename "$EXE" | cut -c1-15)
HLOCK="${HOME:-$D}/.irc-cron.lock"
HELD=""

take_lock() {
  i=0; e=0
  while :; do
    if ( set -C; echo $$ >"$1" ) 2>/dev/null; then HELD="$HELD $1"; return 0; fi
    h=$(cat "$1" 2>/dev/null)
    # Empty: its holder may be between create and write; look once more first.
    if [ -z "$h" ] && [ "$e" = 0 ]; then e=1; sleep 1; continue; fi
    e=0
    if [ -n "$h" ] && kill -0 "$h" 2>/dev/null; then
      i=$((i + 1)); [ "$i" -ge "$2" ] && return 1
      sleep 1
    elif { rm -f "$1.tk$$"; ( set -C; echo $$ >"$1.tk$$" ) 2>/dev/null; } &&
         [ -s "$1.tk$$" ] && ln "$1.tk$$" "$1.take" 2>/dev/null; then
      # $1.take is only ever linked in with its pid already written, so it is
      # never empty (a full disk fails the write, and no name appears).  Only its
      # holder clears a stale $1, and only while it still names the dead holder it
      # saw: two waiters can never both take over.
      rm -f "$1.tk$$"
      [ "$(cat "$1" 2>/dev/null)" = "$h" ] && rm -f "$1"
      rm -f "$1.take"
    else
      rm -f "$1.tk$$"
      t=$(cat "$1.take" 2>/dev/null)
      # An empty .take can only be an older script's, left by a failed write: look
      # once more, then remove it.
      if [ -z "$t" ] && [ -e "$1.take" ]; then
        sleep 1; t=$(cat "$1.take" 2>/dev/null)
        [ -z "$t" ] && rm -f "$1.take"
      elif [ -n "$t" ] && ! kill -0 "$t" 2>/dev/null; then rm -f "$1.take"; fi
      i=$((i + 1)); [ "$i" -ge "$2" ] && return 1
      sleep 1
    fi
  done
}
drop_locks() { for l in $HELD; do rm -f "$l"; done; HELD=""; }
trap drop_locks EXIT

clean() { printf '%s' "$1" | tr -d '|\r\n' | cut -c1-160; }
set_state() { # phase pid note
  printf '%s|%s|%s|%s|%s\n' "$ID" "$1" "$(date +%s)" "$2" "$(clean "$3")" >"$STATE.tmp" &&
    mv -f "$STATE.tmp" "$STATE"
}
read_state() {
  rid=""; phase=""; since=0; spid=""; note=""
  [ -f "$STATE" ] || return 1
  IFS='|' read -r rid phase since spid note <"$STATE" || return 1
  [ "$rid" = "$ID" ]
}
pid_now() { [ -f "$PIDF" ] && tr -dc 0-9 <"$PIDF"; }
alive() {
  p=$(pid_now)
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null && [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$COMM" ]
}
start_exe() { "$EXE" </dev/null >/dev/null 2>&1 & }

# Read, change, write, read back, compare.  Only an answer that says there is
# no crontab counts as empty: any other read error writes nothing, so a bad read
# can never wipe an admin's jobs.  Only a line holding this tag changes, along with
# tagged lines whose directory is gone; every other line stays as it was.
cron_read() { # file
  if ! crontab -l >"$1" 2>"$1.err"; then
    grep -Eqi 'no crontab|no such file|does not exist' "$1.err" || return 1
    : >"$1"
  fi
}
cron_sweep() { # in out
  sed -nE 's/.*# (ircbot|irchub):(production|failback):(\/[^:]*):$/\3/p' "$1" |
    while IFS= read -r dd; do [ -d "$dd" ] || printf ':%s:\n' "$dd"; done >"$2.dead" || return 1
  if [ -s "$2.dead" ]; then
    grep -vF -f "$2.dead" "$1" >"$2"
    gst=$?
    [ "$gst" -le 1 ] || return "$gst"
  else
    cp "$1" "$2" || return 1
  fi
}
cron_edit() { # add|remove|orphan tag line
  command -v crontab >/dev/null 2>&1 || return 3
  take_lock "$HLOCK" 15 || return 5  # busy: the binary runs it again soon
  T=".upgrade.cron.$$"; rc=1; n=0
  # orphan: remove, but only while no upgrade script is here.  Looked at under
  # the lock, so an upgrade that is starting keeps its line.
  if [ "$1" = orphan ]; then
    [ -e "$FAILF" ] && n=3 && rc=0
    set -- remove "$2"
  fi
  while [ "$n" -lt 3 ]; do
    n=$((n + 1))
    cron_read "$T.cur" || break
    if [ "$1" = remove ]; then
      grep -qF "$2" "$T.cur"
      gst=$?
      [ "$gst" -eq 1 ] && { rc=0; break; }
      [ "$gst" -eq 0 ] || { sleep 1; continue; }
    fi
    if [ "$1" = add ] && grep -qxF "$3" "$T.cur"; then rc=0; break; fi
    cron_sweep "$T.cur" "$T.swept" || { sleep 1; continue; }
    grep -vF "$2" "$T.swept" >"$T.rest"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    cp "$T.rest" "$T.new" || { sleep 1; continue; }
    if [ "$1" = add ]; then
      printf '%s\n' "$3" >>"$T.new" || { sleep 1; continue; }
    fi
    crontab "$T.new" >/dev/null 2>&1 || { sleep 1; continue; }
    crontab -l >"$T.chk" 2>/dev/null || { sleep 1; continue; }
    grep -vF "$2" "$T.chk" >"$T.filt"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    grep -v '^# \(DO NOT EDIT\|(\)' "$T.filt" >"$T.a"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    grep -v '^# \(DO NOT EDIT\|(\)' "$T.rest" >"$T.b"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    if cmp -s "$T.a" "$T.b"; then
      if [ "$1" = add ]; then grep -qF "$2" "$T.chk" && { rc=0; break; }
      else grep -qF "$2" "$T.chk" || { rc=0; break; }; fi
    fi
    sleep 1
  done
  rm -f "$T".*
  rm -f "$HLOCK"; HELD=$(printf '%s' "$HELD" | sed "s| $HLOCK||")
  return "$rc"
}
# An upgrade's line whose script is gone: a "done" that found the crontab lock
# busy left it behind.  A helper that finds the lock busy here exits 5 (busy),
# and the binary runs it again in 10-30 s.
orphan_or_busy() {
  [ -e "$FAILF" ] && return 0
  command -v crontab >/dev/null 2>&1 || return 0
  T=".upgrade.cron.$$"
  cron_read "$T.fo" || { rm -f "$T".*; return 0; }
  grep -qF "$FAILTAG" "$T.fo"; f=$?
  rm -f "$T".*
  [ "$f" = 0 ] || return 0
  cron_edit orphan "$FAILTAG"
  [ $? = 5 ] && { rm -f "$SELF"; exit 5; }
  return 0
}
fail_line() {
  printf "* * * * * [ -x '%s/%s' ] && '%s/%s' tick >/dev/null 2>&1 %s\n" \
    "$D" "$SELF" "$D" "$SELF" "$FAILTAG"
}
prod_line() {
  printf "*/5 * * * * [ -x '%s' ] && IRC_CRON=1 '%s' >/dev/null 2>&1 %s\n" \
    "$EXE" "$EXE" "$PRODTAG"
}
# What this instance's production line is: 0 ours, 10 a hand-written line runs
# this binary, 11 none, 3 no crontab tool, 1 it cannot be read.
cron_status() {
  command -v crontab >/dev/null 2>&1 || return 3
  T=".upgrade.cron.$$"
  cron_read "$T.st" || { rm -f "$T".*; return 1; }
  rc=11
  if grep -qF "$PRODTAG" "$T.st"; then rc=0
  elif grep -vE '^[[:space:]]*#' "$T.st" | grep -qF "$EXE"; then rc=10
  fi
  rm -f "$T".*
  return "$rc"
}
safe_path() { case "$D" in *[!A-Za-z0-9._/-]*) return 1 ;; esac; }
# 2.5.6: a tagged line in an older form (it touched .cron.seen) is rewritten;
# the copy cron starts now stamps the pid file instead (IRC_CRON=1).
cron_fresh() {
  safe_path || return 0
  T=".upgrade.cron.$$"
  if cron_read "$T.ln" && ! grep -qxF "$(prod_line)" "$T.ln"; then
    rm -f "$T".*
    [ -f "$PIDF" ] && touch "$PIDF"
    rm -f .cron.seen
    cron_edit add "$PRODTAG" "$(prod_line)"
  fi
  rm -f "$T".*
}

# keep = leave the state file, for the build that has to report it
finish() {
  cron_edit remove "$FAILTAG"
  [ "${1:-}" = keep ] || rm -f "$STATE"
  rm -f "$CONF" "$TRIES" "$SELF" "./$SCRIPT"
  drop_locks
  exit 1
}

# CL-25: a saved pid is the installer's only while its command line says so.
ours() { # pid
  [ -n "$SCRIPT" ] && [ -r "/proc/$1/cmdline" ] || return 1
  case "$(tr '\0' ' ' <"/proc/$1/cmdline" 2>/dev/null)" in *"$SCRIPT"*) return 0 ;; esac
  return 1
}

restore() { # reason
  read_state
  [ -n "$spid" ] && [ "$spid" != "$PPID" ] && [ "$spid" != "$$" ] && ours "$spid" && kill "$spid" 2>/dev/null
  if alive; then
    p=$(pid_now); kill "$p" 2>/dev/null
    i=0
    while kill -0 "$p" 2>/dev/null && [ "$i" -lt 5 ]; do sleep 1; i=$((i + 1)); done
    kill -9 "$p" 2>/dev/null
  fi
  if [ ! -f "$PREV" ]; then
    [ -x "$EXE" ] && ! alive && start_exe
    set_state failback-gave-up "" "$1; no previous build retained"
    return
  fi
  mv -f "$EXE" "$EXE.failed" 2>/dev/null
  if ! mv -f "$PREV" "$EXE"; then
    mv -f "$EXE.failed" "$EXE" 2>/dev/null
    set_state failback-gave-up "" "$1; could not restore the previous build"
    return
  fi
  cn=""
  if [ -s "$CFG.prev" ]; then
    chmod 600 "$CFG.prev" && mv -f "$CFG.prev" "$CFG" || cn="; could not restore the previous config"
  fi
  rm -f "$PIDF"
  set_state restored "" "$1$cn"
  start_exe
}

tick() {
  # Another upgrade's state: it is about to replace this script, so leave it be.
  read_state || { [ -n "$rid" ] && exit 1; finish; }
  now=$(date +%s); age=$((now - since))
  if [ "$now" -ge "$HARD" ]; then
    case "$phase" in
      restored|failback-gave-up) ;;
      *) set_state failback-gave-up "" "the upgrade never finished" ;;
    esac
    finish keep
  fi
  case "$phase" in
    installing)
      if ! kill -0 "$spid" 2>/dev/null; then restore "the install was interrupted"
      elif [ "$age" -ge "$INSTALL_LIMIT" ]; then restore "the install took over $INSTALL_LIMIT s"
      fi ;;
    started)
      if [ -f "$CONF" ] && [ "$(cat "$CONF" 2>/dev/null)" = "$ID" ] && alive; then finish
      elif ! alive; then
        [ "$age" -ge "$WATCH" ] && restore "the new build did not stay up"
      elif [ "$age" -ge "$CONFIRM_LIMIT" ]; then restore "$NOTE within $CONFIRM_LIMIT s"
      fi ;;
    restored)
      alive && finish keep
      t=$(cat "$TRIES" 2>/dev/null); t=$((${t:-0} + 1)); echo "$t" >"$TRIES"
      if [ "$t" -ge 5 ]; then
        set_state failback-gave-up "" "$note; the previous build will not start"
        finish keep
      fi
      start_exe ;;
    failback-gave-up) finish keep ;;
    *) finish ;;
  esac
  return 0
}

# The cron-* arguments are a one-shot helper's: it runs once and removes itself.
case "${1:-tick}" in
  install)
    safe_path || exit 3
    cron_edit add "$FAILTAG" "$(fail_line)"; exit $? ;;
  phase) take_lock "$LOCK" 20 && set_state "$2" "$3" "" ;;
  restore) take_lock "$LOCK" 20 && restore "$2" ;;
  done) take_lock "$LOCK" 20 || exit 5; finish ;;
  # A loop names its upgrade: a loop that outlived it stops here, touching nothing.
  tick) [ -n "${2:-}" ] && [ "$2" != "$ID" ] && exit 1
    take_lock "$LOCK" 2 || exit 0; tick ;;
  cron-status) orphan_or_busy; cron_status; rc=$?
    [ "$rc" = 0 ] && { cron_fresh; cron_status; rc=$?; }
    rm -f "$SELF"; exit "$rc" ;;
  cron-on)
    orphan_or_busy
    cron_status; rc=$?
    [ "$rc" = 0 ] && { cron_fresh; cron_status; rc=$?; }
    if [ "$rc" = 11 ]; then
      if safe_path; then
        [ -f "$PIDF" ] && touch "$PIDF"  # the stamp starts now
        cron_edit add "$PRODTAG" "$(prod_line)" && cron_status; rc=$?
      else
        rc=4
      fi
    fi
    rm -f "$SELF"; exit "$rc" ;;
  cron-off)
    orphan_or_busy
    rc=0
    cron_edit remove "$PRODTAG" || rc=$?
    if [ "$rc" = 0 ]; then cron_status; rc=$?; fi
    rm -f "$SELF"; exit "$rc" ;;
esac
exit 0
"##;
const FAILBACK_FILE: &str = ".upgrade.failback";
const FAILBACK_STATE: &str = ".upgrade.state";
const FAILBACK_CONFIRM: &str = ".upgrade.confirmed";

fn failback_quoted(name: &str, value: &str) -> String {
    format!("{name}='{}'\n", value.replace('\'', "'\\''"))
}

/// Run the script with one argument; its exit status, -1 if it could not run.
fn failback_run(arg: &str) -> i32 {
    Command::new(format!("./{FAILBACK_FILE}"))
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .and_then(|s| s.code())
        .unwrap_or(-1)
}

/// Ends a previous failback with `run("done")`.  As C `failback_clear`: a
/// script that cannot be run (missing, no execute bit, will not start, any
/// exit status) is ignored and the caller goes on (DL-07).  The one exception
/// is a script that stays busy twice (exit 5): a tick holds its lock inside
/// finish() and would delete what the new upgrade lays down, so false = refuse.
fn failback_done(file: &str, run: &mut dyn FnMut(&str) -> i32) -> bool {
    if nix::unistd::access(file, nix::unistd::AccessFlags::X_OK).is_err() {
        return true;
    }
    let mut rc = run("done");
    if rc == CRON_RC_BUSY {
        rc = run("done");
    }
    if rc == CRON_RC_BUSY {
        crate::hlog_warning!("[UPGRADE] Failback cleanup deferred ({rc})\n");
        return false;
    }
    true
}

/// Takes the upgrade back out of cron and off the disk.
fn failback_clear() -> bool {
    if !failback_done(FAILBACK_FILE, &mut failback_run) {
        return false;
    }
    failback_state_remove();
    true
}

/// The state and confirm files go whatever the script answered (C `failback_clear`):
/// a state left as "installing" with our pid makes the build that starts next
/// refuse to run.  For the callers that go on after a busy script.
fn failback_state_remove() {
    let _ = std::fs::remove_file(FAILBACK_STATE);
    let _ = std::fs::remove_file(FAILBACK_CONFIRM);
}

/// CL-26: an in-process rollback must not take its own safety net away before the
/// old build is running.  The script is left in place with the state set to
/// "restored": its tick starts the old build if the exec that follows fails or the
/// build exits at once, and cleans up once it is alive.  No script, or a state
/// that cannot be rewritten: the plain clear, as before.
fn failback_mark_restored(why: &str) {
    let text = if nix::unistd::access(FAILBACK_FILE, nix::unistd::AccessFlags::X_OK).is_ok() {
        std::fs::read_to_string(FAILBACK_STATE).ok()
    } else {
        None
    };
    let first = text.as_deref().and_then(|t| t.lines().next());
    let Some((id, rest)) = first
        .and_then(|l| l.split_once('|'))
        .filter(|(id, _)| !id.is_empty())
    else {
        if !failback_clear() {
            failback_state_remove();
        }
        return;
    };
    if rest.starts_with("restored|") || rest.starts_with("failback-gave-up|") {
        return; // the script is already on it
    }
    let note: String = why
        .chars()
        .filter(|c| !matches!(c, '|' | '\r' | '\n'))
        .take(160)
        .collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let tmp = format!("{FAILBACK_STATE}.tmp");
    let _ = std::fs::remove_file(&tmp);
    let wrote = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(&tmp)
        .and_then(|mut f| f.write_all(format!("{id}|restored|{now}||{note}\n").as_bytes()))
        .is_ok();
    if wrote && std::fs::rename(&tmp, FAILBACK_STATE).is_ok() {
        return;
    }
    let _ = std::fs::remove_file(&tmp);
    if !failback_clear() {
        failback_state_remove();
    }
}

/// CL-24: set when the confirm could not be written; the hub tick tries again
/// while the state still says "started", or a good build is rolled back.
static CONFIRM_RETRY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The new build is up and has proved it can do its job.
pub fn failback_confirm() {
    CONFIRM_RETRY.store(false, std::sync::atomic::Ordering::Relaxed);
    let line = match std::fs::read_to_string(FAILBACK_STATE) {
        Ok(line) => line,
        Err(e) => {
            // a state that could not be read is tried again; none at all is not
            if e.kind() != std::io::ErrorKind::NotFound {
                CONFIRM_RETRY.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            return;
        }
    };
    let Some((id, rest)) = line.split_once('|') else {
        return;
    };
    if !rest.starts_with("started|") {
        return;
    }
    let tmp = format!("{FAILBACK_CONFIRM}.tmp");
    let _ = std::fs::remove_file(&tmp);
    let wrote = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(&tmp)
        .and_then(|mut f| f.write_all(format!("{id}\n").as_bytes()))
        .is_ok();
    if !wrote || std::fs::rename(&tmp, FAILBACK_CONFIRM).is_err() {
        CONFIRM_RETRY.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// From the hub tick: a confirm that failed is written again.
pub fn failback_confirm_retry() {
    if CONFIRM_RETRY.load(std::sync::atomic::Ordering::Relaxed) {
        failback_confirm();
    }
}

/// Why this build is running instead of the one asked for: the note the script
/// wrote when it restored it.  Taken once.
pub fn failback_note() -> Option<String> {
    let line = std::fs::read_to_string(FAILBACK_STATE).ok()?;
    let line = line.lines().next()?;
    let (_, rest) = line.split_once('|')?;
    if !rest.starts_with("restored|") && !rest.starts_with("failback-gave-up|") {
        return None;
    }
    let note = rest.rsplit('|').next()?;
    if note.is_empty() {
        return None;
    }
    let out = note.to_string();
    let _ = std::fs::remove_file(FAILBACK_STATE);
    Some(out)
}

// ---- Production crontab line ---------------------------------------------
//
// An instance's keepalive line, tagged "# <product>:production:<dir>:".  Off
// unless a hub says otherwise, and only ever this one tagged line: everything
// else in the crontab is read and left alone.  The script runs as a child, so a
// slow crontab never holds up the event loop.
const CRON_HELPER: &str = ".cron.helper";

struct CronState {
    child: Option<std::process::Child>,
    started: u64,
    next: u64,
    stat: u64,
    wanted: i8, // -1 no hub has said, 0 off, 1 on
    status: String,
    ours: bool,
}

static CRON: std::sync::Mutex<CronState> = std::sync::Mutex::new(CronState {
    child: None,
    started: 0,
    next: 0,
    stat: 0,
    wanted: -1,
    status: String::new(),
    ours: false,
});

fn cron_now() -> u64 {
    // through `cstr::now`: the clock-step test hook moves every wall read
    u64::try_from(crate::cstr::now()).unwrap_or(0)
}

fn cron_note(c: &mut CronState, rc: i32, now: u64) {
    c.ours = rc == 0;
    c.status = match rc {
        0 => "yes",
        10 => "manual",
        _ if rc == 11 || (rc == 3 && c.wanted != 1) => "no",
        3 => "failed:no crontab tool",
        4 => "failed:unsafe path",
        CRON_RC_BUSY => "busy",
        124 => "failed:timed out",
        _ => "failed:cannot read crontab",
    }
    .to_string();
    // Ours: look at the stamp in this same pass, so a host whose cron is dead
    // stays "silent" instead of reading "yes" for a minute after every check.
    c.stat = if c.ours { 0 } else { now };
    // Another node held the lock: soon, not in an hour, and never later than an
    // order that arrived meanwhile has already asked for.
    if rc == CRON_RC_BUSY {
        let spread = u64::from(std::process::id())
            .wrapping_mul(2_654_435_761)
            .wrapping_add(now)
            % CRON_BUSY_RETRY_SPAN;
        c.next = c.next.min(now + CRON_BUSY_RETRY_MIN + spread);
    }
}

/// The helper's work files are `.upgrade.cron.<its pid>.*`: a helper that was
/// killed could not remove them, and they hold a copy of the crontab.
fn cron_work_rm(pid: u32) {
    let pre = format!(".upgrade.cron.{pid}.");
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if e.file_name().to_str().is_some_and(|n| n.starts_with(&pre)) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// What `cron_tick` last found: yes, silent, manual, no, busy or failed:<why>.
pub fn cron_status() -> String {
    CRON.lock().map(|c| c.status.clone()).unwrap_or_default()
}

/// When the next look at the line is due (0 = at once): hub stats.
pub fn cron_next() -> u64 {
    CRON.lock().map(|c| c.next).unwrap_or(0)
}

/// A hub's order.
pub fn cron_set(on: bool) {
    if let Ok(mut c) = CRON.lock() {
        let want = i8::from(on);
        if want != c.wanted {
            c.next = 0;
        }
        c.wanted = want;
    }
}

/// True when the status changed, so the hub should hear it.
pub fn cron_tick(exe: &str) -> bool {
    let Ok(mut c) = CRON.lock() else {
        return false;
    };
    let now = cron_now();
    let before = c.status.clone();
    if let Some(child) = c.child.as_mut() {
        let pid = child.id();
        match child.try_wait() {
            Ok(None) => {
                if now.saturating_sub(c.started) > CRON_HELPER_TIMEOUT
                    && let Some(ch) = c.child.as_mut()
                {
                    kill_group(ch);
                }
                return false;
            }
            Ok(Some(st)) => {
                // UP-8: a helper killed at CRON_HELPER_TIMEOUT is "timed out"
                // (124), not a read error
                let rc = st.code().unwrap_or(
                    if std::os::unix::process::ExitStatusExt::signal(&st).is_some() {
                        124
                    } else {
                        1
                    },
                );
                cron_work_rm(pid);
                c.child = None;
                let _ = std::fs::remove_file(CRON_HELPER);
                cron_note(&mut c, rc, now);
            }
            Err(_) => {
                cron_work_rm(pid);
                c.child = None;
                let _ = std::fs::remove_file(CRON_HELPER);
                cron_note(&mut c, 1, now);
            }
        }
    }
    if now >= c.next && !exe.is_empty() {
        let mut fail = None;
        if c.wanted == 1 && !std::path::Path::new(HUB_PASS_FILE).exists() {
            fail = Some(format!("no {}", HUB_PASS_FILE));
        } else if !failback_write(
            CRON_HELPER,
            exe,
            "",
            true,
            HUB_CONFIG_FILE,
            HUB_PID_FILE,
            HUB_UPGRADE_SCRIPT,
            "",
            CRON_HELPER,
        ) {
            fail = Some("cannot write here".to_string());
        }
        if let Some(why) = fail {
            c.ours = false;
            // C: snprintf into g_cron_status[CRON_STATUS_MAX + 1]
            c.status = crate::cstr::trunc_string(&format!("failed:{why}"), CRON_STATUS_MAX + 1);
            c.ours = false; // a failed check is not "ours": no later line may overwrite it
            c.next = now + CRON_CHECK_SECS;
        } else {
            let arg = match c.wanted {
                1 => "cron-on",
                0 => "cron-off",
                _ => "cron-status",
            };
            if let Ok(child) = Command::new(format!("./{CRON_HELPER}"))
                .arg(arg)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
            {
                c.child = Some(child);
                c.started = now;
            } else {
                let _ = std::fs::remove_file(CRON_HELPER);
                c.ours = false;
                c.status = "failed:cannot start the helper".to_string();
                c.ours = false;
            }
            // Set before it finishes: an order that arrives meanwhile clears this,
            // and must not be overwritten when this child ends.
            c.next = now + CRON_CHECK_SECS;
        }
    }
    // Each run of the line (IRC_CRON=1) stamps the pid file: the copy cron
    // starts finds it locked and sets its mtime before it exits, and a start
    // by cron writes it afresh.  No stamp for CRON_SILENT_SECS: no cron daemon.
    if c.ours && now.saturating_sub(c.stat) >= 60 {
        c.stat = now;
        let seen = std::fs::metadata(HUB_PID_FILE)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let quiet = seen.is_none_or(|s| now.saturating_sub(s) > CRON_SILENT_SECS);
        c.status = if quiet { "silent" } else { "yes" }.to_string();
    }
    before != c.status
}

/// A keepalive line can fire while an upgrade installs, when no daemon holds the
/// pid lock.  Starting the old build then would make the new one refuse to start,
/// so a start waits that out.  A stale file past its limits stops nothing.
pub fn install_in_progress() -> bool {
    let Ok(line) = std::fs::read_to_string(FAILBACK_STATE) else {
        return false;
    };
    let f: Vec<&str> = line.trim_end().split('|').collect();
    if f.get(1) != Some(&"installing") {
        return false;
    }
    let (Some(since), Some(pid)) = (
        f.get(2).and_then(|v| v.parse::<u64>().ok()),
        f.get(3).and_then(|v| v.parse::<i32>().ok()),
    ) else {
        return false;
    };
    if pid <= 0 || cron_now().saturating_sub(since) > UPGRADE_BUILD_SECS + 60 {
        return false;
    }
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Lay the script down, before anything changes.  The state goes first: a tick
/// that finds none takes the script away again, and exec keeps this pid, so it
/// already names the upgrade script.
/// The script, for one upgrade (FAILBACK_FILE) or one crontab change (CRON_HELPER).
#[allow(clippy::too_many_arguments)]
fn failback_write(
    path: &str,
    exe: &str,
    id: &str,
    is_bin: bool,
    cfg: &str,
    pidf: &str,
    script: &str,
    note: &str,
    self_name: &str,
) -> bool {
    let Some(slash) = exe.rfind('/') else {
        return false;
    };
    let dir = &exe[..slash];
    let install = if is_bin {
        UPGRADE_INSTALL_SECS
    } else {
        UPGRADE_BUILD_SECS
    };
    let now = cron_now();
    let mut text =
        String::from("#!/bin/sh\n# Written by irchub: removes itself.  See its README.\n");
    for (name, value) in [
        ("PRODUCT", "irchub"),
        ("SELF", self_name),
        ("D", dir),
        ("EXE", exe),
        ("ID", id),
        ("CFG", cfg),
        ("PIDF", pidf),
        ("SCRIPT", script),
        ("NOTE", note),
    ] {
        text.push_str(&failback_quoted(name, value));
    }
    text.push_str(&format!(
        "INSTALL_LIMIT={install}\nCONFIRM_LIMIT={UPGRADE_CONFIRM_SECS}\nWATCH={UPGRADE_WATCH_SECS}\nHARD={}\n",
        now + install + UPGRADE_CONFIRM_SECS + UPGRADE_FAILBACK_EXPIRY
    ));
    text.push_str(FAILBACK_BODY);
    // On disk before it is renamed into place: cron runs it after a crash.
    let wrote = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(path)
        .and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.set_permissions(std::fs::Permissions::from_mode(0o700))?;
            f.sync_all()
        })
        .is_ok();
    if !wrote {
        let _ = std::fs::remove_file(path);
    }
    wrote
}

fn failback_stage(
    exe: &str,
    id: &str,
    is_bin: bool,
    cfg: &str,
    pidf: &str,
    script: &str,
    note: &str,
) -> bool {
    // The state first: a tick that finds none takes the script away again, and
    // the previous upgrade's loop may still tick.  Its script, finding this
    // upgrade's state, leaves it be.
    let now = cron_now();
    let _ = std::fs::remove_file(FAILBACK_CONFIRM);
    let tmp = format!("{FAILBACK_STATE}.tmp");
    let state = format!("{id}|installing|{now}|{}|\n", std::process::id());
    let wrote = std::fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(state.as_bytes())?;
        f.sync_all()
    });
    if wrote.is_err() || std::fs::rename(&tmp, FAILBACK_STATE).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    // Then the script, whole or not at all: a tick never runs a half-written one.
    let stmp = format!("{FAILBACK_FILE}.tmp");
    if !failback_write(
        &stmp,
        exe,
        id,
        is_bin,
        cfg,
        pidf,
        script,
        note,
        FAILBACK_FILE,
    ) || std::fs::rename(&stmp, FAILBACK_FILE).is_err()
    {
        let _ = std::fs::remove_file(&stmp);
        let _ = std::fs::remove_file(FAILBACK_STATE);
        return false;
    }
    // Last of the commit's files (marker, upgrade.sh, .prev copies, state,
    // script): one sync of the instance directory makes their names durable.
    let _ = crypto::fsync_parent(FAILBACK_FILE);
    true
}

// ---- Staging -------------------------------------------------------------
//
// Get the new build ready and proven while the old one keeps running.  A thread
// works in its own directory and reports its progress to the event loop.
// Only the current worker can publish a completed build for COMMIT.
const STAGE_DIR: &str = ".upgrade.stage";
const STAGE_WORK: &str = ".upgrade.stage.work.";

#[derive(Default)]
struct StageState {
    gen_id: u64,
    id: String,
    ver: String,
    /// UP-9: the build this stage is for; a COMMIT naming another must not use it.
    var: String,
    phase: String,
    code: String,
    note: String,
    started: u64,
    said: u64,
    done: u64,
    ready: bool,
    running: bool,
    changed: bool,
}

static STAGE: std::sync::Mutex<Option<StageState>> = std::sync::Mutex::new(None);
static STAGE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// The process group of the build `stage_run` runs now (cargo or make and every
/// compiler under it), 0 when none: a stop or the daemon's exit kills it whole.
static STAGE_BUILD_PGID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Kill a child and everything it started: it leads a process group of its own.
fn kill_group(child: &mut std::process::Child) {
    let killed = i32::try_from(child.id()).is_ok_and(|p| {
        nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(p),
            nix::sys::signal::Signal::SIGKILL,
        )
        .is_ok()
    });
    if !killed {
        let _ = child.kill();
    }
}

/// The daemon is exiting, or the stage was called off: the running build goes
/// now, not when the stage thread next looks (the thread dies with the process
/// and would leave it running).
pub fn stage_kill_build() {
    if let Ok(_guard) = STAGE.lock() {
        stage_cancel_build();
    }
}

// Called with STAGE locked to exclude a worker spawning a command.
fn stage_cancel_build() {
    STAGE_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let g = STAGE_BUILD_PGID.swap(0, std::sync::atomic::Ordering::Relaxed);
    if g > 0 {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(g),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
}

const STAGE_ASIDE: &str = ".upgrade.stage.old.";

/// Retire the published directory so a new stage can publish in its place.
/// Remove it in the background, or here if it cannot be renamed.
fn stage_rm() {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if !std::path::Path::new(STAGE_DIR).exists() {
        return;
    }
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let aside = format!("{STAGE_ASIDE}{}.{n}", std::process::id());
    if std::fs::rename(STAGE_DIR, &aside).is_ok() {
        stage_rm_detached(aside);
    } else {
        let _ = std::fs::remove_dir_all(STAGE_DIR);
    }
}

fn stage_rm_detached(dir: String) {
    if std::thread::Builder::new()
        .spawn({
            let dir = dir.clone();
            move || {
                let _ = std::fs::remove_dir_all(dir);
            }
        })
        .is_err()
    {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// In the thread: one note, unless a newer stage has replaced this one.
fn stage_say(id: u64, phase: &str, code: &str, note: &str) {
    if let Ok(mut g) = STAGE.lock()
        && let Some(s) = g.as_mut()
        && s.running
        && s.gen_id == id
        && !stage_cancelled(id)
    {
        if s.phase != phase {
            s.changed = true;
        }
        s.phase = phase.to_string();
        s.code = code.to_string();
        s.note = note.replace(['|', '\r', '\n'], " ");
    }
}

fn stage_cancelled(id: u64) -> bool {
    STAGE_GEN.load(std::sync::atomic::Ordering::Relaxed) != id
}

/// A child with a limit, and a way out if the stage is called off.  Err is the
/// first line it wrote, or that it ran out of time.
fn stage_run(id: u64, work: &str, cmd: &mut Command, limit: u64) -> Result<(), String> {
    let log = format!("{work}/run.log");
    let out = std::fs::File::create(&log).map_err(|e| e.to_string())?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let mut child = {
        let _guard = STAGE.lock().map_err(|e| e.to_string())?;
        if stage_cancelled(id) {
            return Err("the stage was cancelled".to_string());
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .process_group(0)
            .spawn()
            .map_err(|e| e.to_string())?;
        STAGE_BUILD_PGID.store(
            i32::try_from(child.id()).unwrap_or(0),
            std::sync::atomic::Ordering::Relaxed,
        );
        child
    };
    let res = stage_wait(id, &mut child, &log, limit);
    // Only ours: a newer stage may already have put its own build here.
    let _ = STAGE_BUILD_PGID.compare_exchange(
        i32::try_from(child.id()).unwrap_or(0),
        0,
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
    );
    res
}

fn stage_wait(
    id: u64,
    child: &mut std::process::Child,
    log: &str,
    limit: u64,
) -> Result<(), String> {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(limit);
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => return Ok(()),
            Ok(Some(_)) => {
                let text = std::fs::read_to_string(log).unwrap_or_default();
                return Err(text
                    .lines()
                    .next()
                    .unwrap_or("it exited with an error")
                    .to_string());
            }
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if stage_cancelled(id) || std::time::Instant::now() > end {
            kill_group(child);
            let _ = child.wait();
            return Err("ran past its limit".to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// One stage's download, in the stage's own thread, saying how far it has got.
fn download_said(id: u64, url: &str, path: &str) -> bool {
    let mut last = -1i64;
    // None until the first report, which goes out at once.  (Back-dating
    // Instant::now() instead panics on a host up for less than that long.)
    let mut said: Option<std::time::Instant> = None;
    download_with(url, path, &mut |got, total| {
        let pct = (got * 100 / total.max(1)) as i64;
        if pct != last && said.is_none_or(|t| t.elapsed().as_secs() >= 2) {
            last = pct;
            said = Some(std::time::Instant::now());
            stage_say(id, "fetching", "", &format!("{pct}%"));
        }
    })
}

/// Files make has compiled so far: a top-level .c with its object in place.
fn stage_count_c(dir: &str) -> (usize, usize) {
    let (mut total, mut done) = (0, 0);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(base) = name.to_str().and_then(|n| n.strip_suffix(".c")) else {
            continue;
        };
        if base.is_empty() || base.len() > 198 {
            continue;
        }
        total += 1;
        if ["", "build/", "build/obj/", "obj/"]
            .iter()
            .any(|w| std::path::Path::new(&format!("{dir}/{w}{base}.o")).exists())
        {
            done += 1;
        }
    }
    (total, done)
}

/// Crates cargo has got to, against the packages its lock file names.
fn stage_count_crates(dir: &str) -> (usize, usize) {
    let total = std::fs::read_to_string(format!("{dir}/Cargo.lock"))
        .map(|t| t.lines().filter(|l| l.starts_with("[[package]]")).count())
        .unwrap_or(0);
    let done = std::fs::read_dir(format!("{dir}/target/release/.fingerprint"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                .count()
        })
        .unwrap_or(0);
    (total, done)
}

/// How far a build has got, in the words of the note: "40% 18 of 45 files", or
/// "~60% 120 of 200 crates", whose sizes differ too much for more than an estimate.
fn stage_build_note(dir: &str) -> Option<String> {
    let crates = std::path::Path::new(&format!("{dir}/Cargo.toml")).exists();
    let (total, done) = if crates {
        stage_count_crates(dir)
    } else {
        stage_count_c(dir)
    };
    if total == 0 {
        return None;
    }
    let done = done.min(total);
    let pct = (done * 100 / total).min(99);
    Some(if crates {
        format!("~{pct}% {done} of {total} crates")
    } else {
        format!("{pct}% {done} of {total} files")
    })
}

/// `stage_run` for a build: at most one look every 5 s, and a word only on a change.
fn stage_run_build(
    id: u64,
    work: &str,
    dir: &str,
    cmd: &mut Command,
    limit: u64,
) -> Result<(), String> {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = {
        let (stop, dir) = (stop.clone(), dir.to_string());
        std::thread::spawn(move || {
            let mut last = String::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some(note) = stage_build_note(&dir)
                    && note != last
                {
                    stage_say(id, "building", "src", &note);
                    last = note;
                }
                for _ in 0..25 {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
        })
    };
    let r = stage_run(id, work, cmd, limit);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = watcher.join();
    r
}

/// The whole job, on its own thread.
fn stage_job(
    id: u64,
    work: &str,
    ver: &str,
    variant: &str,
) -> Result<(&'static str, String), (&'static str, String)> {
    // A run names no variant unless the admin chose one: this host's own, as at PREPARE.
    let variant = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    stage_say(id, "fetching", "", "");
    let root = effective_root("");
    let manifest = fetch_verified_manifest(&format!("{root}/{variant}"), 0).map_err(|t| {
        (
            if t.contains("signature") {
                "sig"
            } else {
                "net"
            },
            t,
        )
    })?;
    let rows = manifest_candidates(&manifest, ver, variant).map_err(|e| ("build", e))?;
    // Every candidate in turn (gnu, static, src — irchub plan §2) until one
    // builds and passes its -selftest here.  C `stage_child`.
    let mut last = ("build", String::new());
    // What failed before the build that is staged: the "staged" note carries
    // it ("static; the gnu build: <why>"), since the "trying" notes in between
    // can be replaced before the daemon reads them.  C `fell` (191 bytes).
    let mut fell = String::new();
    for (i, row) in rows.iter().enumerate() {
        if stage_cancelled(id) {
            return Err(("stopped", "the stage was cancelled".to_string()));
        }
        match stage_one(id, work, row) {
            Ok(()) => {
                let word = if row.kind.eq_ignore_ascii_case("bin") {
                    "bin"
                } else {
                    "src"
                };
                let note = format!("{}{}", row.label(), fell);
                return Ok((word, clip(&note, STAGE_NOTE_MAX).to_string()));
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(format!("{work}/build"));
                let _ = std::fs::remove_file(format!("{work}/archive.tar.gz"));
                if let Some(next) = rows.get(i + 1) {
                    let note = format!(
                        "the {} build: {}; trying the {} build",
                        row.label(),
                        clip(&e.1, 300),
                        next.label()
                    );
                    stage_say(id, "fetching", "", &note);
                    if fell.len() < STAGE_NOTE_MAX {
                        fell.push_str(&format!("; the {} build: {}", row.label(), clip(&e.1, 120)));
                        fell.truncate(clip(&fell, STAGE_NOTE_MAX).len());
                    }
                }
                last = e;
            }
        }
    }
    Err(last)
}

/// One candidate, in the stage job: fetch, verify, unpack, build (source),
/// -selftest, and keep the result in the worker's directory.  C `stage_one`.
fn stage_one(id: u64, work: &str, row: &ManifestRow) -> Result<(), (&'static str, String)> {
    let is_bin = row.kind.eq_ignore_ascii_case("bin");
    let word = if is_bin { "bin" } else { "src" };
    let archive = format!("{work}/archive.tar.gz");
    if !download_said(id, &row.url, &archive) {
        return Err(("net", "artifact download failed".to_string()));
    }
    stage_say(id, "verifying", word, "");
    if !crypto::sha256_file_hex(&archive).is_some_and(|h| h.eq_ignore_ascii_case(&row.hash)) {
        return Err(("hash", "artifact SHA-256 mismatch".to_string()));
    }
    let bdir = format!("{work}/build");
    std::fs::create_dir(&bdir)
        .map_err(|_| ("dir", "could not make the build directory".to_string()))?;
    stage_run(
        id,
        work,
        Command::new("tar").args(["-xzf", &archive, "--strip-components=1", "-C", &bdir]),
        120,
    )
    .map_err(|_| ("archive", "could not unpack the artifact".to_string()))?;
    let mut bin = format!("{bdir}/irchub");
    if !is_bin {
        stage_say(id, "building", "src", "");
        let cargo = format!("{bdir}/Cargo.toml");
        let limit = UPGRADE_BUILD_SECS - 60;
        let ran = if std::path::Path::new(&cargo).exists() {
            bin = format!("{bdir}/target/release/irchub");
            stage_run_build(
                id,
                work,
                &bdir,
                Command::new("cargo").args(["build", "--release", "--manifest-path", &cargo]),
                limit,
            )
        } else {
            let r = stage_run_build(
                id,
                work,
                &bdir,
                Command::new("make").args(["-C", &bdir]),
                limit,
            );
            if !std::path::Path::new(&bin).exists()
                || std::path::Path::new(&format!("{bdir}/bin/irchub")).exists()
            {
                bin = format!("{bdir}/bin/irchub");
            }
            r
        };
        match ran {
            Err(e) if e.contains("past its limit") => {
                return Err(("build", "the build ran past its limit".to_string()));
            }
            Err(e) => return Err(("build", format!("the build failed: {}", clip(&e, 200)))),
            Ok(()) => {}
        }
    }
    if !std::path::Path::new(&bin).exists() {
        return Err(("archive", "the artifact holds no irchub binary".to_string()));
    }
    let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700));
    stage_say(id, "testing", word, "");
    stage_run(
        id,
        work,
        Command::new(&bin).arg("-selftest"),
        SELFTEST_TIMEOUT,
    )
    .map_err(|e| {
        (
            "selftest",
            format!("new build failed its selftest: {}", clip(&e, 200)),
        )
    })?;
    // CL-04: on the disk before it counts as staged.
    std::fs::File::open(&bin)
        .and_then(|f| f.sync_all())
        .map_err(|_| ("dir", "could not sync the staged build".to_string()))?;
    std::fs::rename(&bin, format!("{work}/new"))
        .map_err(|_| ("dir", "could not keep the staged build".to_string()))?;
    let _ = crypto::fsync_parent(&format!("{work}/new"));
    let _ = std::fs::remove_dir_all(&bdir);
    let _ = std::fs::remove_file(&archive);
    Ok(())
}

/// Finish under the stage lock. The completed build becomes visible to COMMIT
/// and the event loop together.
fn stage_finish(
    s: &mut StageState,
    id: u64,
    work: &str,
    published: &str,
    result: Result<(&str, String), (&str, String)>,
) -> bool {
    if s.gen_id != id || !s.running {
        return false;
    }
    let (phase, code, note) = match result {
        Ok((code, note)) if std::fs::rename(work, published).is_ok() => ("staged", code, note),
        Ok(_) => (
            "failed",
            "stopped",
            "the stage stopped before it finished".to_string(),
        ),
        Err((code, note)) => ("failed", code, note),
    };
    s.phase = phase.to_string();
    s.code = code.to_string();
    s.note = note.replace(['|', '\r', '\n'], " ");
    s.running = false;
    s.changed = true;
    s.ready = phase == "staged";
    s.done = cron_now();
    s.ready
}

/// The staged build is still there to be run (C `access(STAGE_DIR "/new", X_OK)`).
fn stage_new_runnable() -> bool {
    path_runnable(&format!("{STAGE_DIR}/new"))
}

fn path_runnable(path: &str) -> bool {
    nix::unistd::access(path, nix::unistd::AccessFlags::X_OK).is_ok()
}

/// A repeated STAGE start that changes nothing: the same run, build and variant,
/// and either still working or ready with its files (`runnable`) still there.  A
/// ready stage whose files are gone is restarted (C `hub_update_stage_start`).
fn stage_start_is_repeat(
    s: &StageState,
    id: &str,
    ver: &str,
    variant: &str,
    runnable: bool,
) -> bool {
    stage_is_for(s, id, ver, variant) && (s.running || (s.ready && runnable))
}

/// Is this stage for exactly this run id, version and (normalised) variant?
fn stage_is_for(s: &StageState, id: &str, ver: &str, variant: &str) -> bool {
    let want = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    s.id == id && s.ver == ver && s.var == want
}

/// A hub's STAGE.  Starting again for the same run and build is a no-op, so a
/// repeat costs nothing; a changed version or variant restarts the stage.
pub fn stage_start(id: &str, ver: &str, variant: &str) {
    let Ok(mut g) = STAGE.lock() else {
        return;
    };
    if let Some(s) = g.as_ref()
        && stage_start_is_repeat(s, id, ver, variant, stage_new_runnable())
    {
        return; // a ready stage whose files are gone is restarted below
    }
    stage_cancel_build();
    stage_rm();
    let gen_id = STAGE_GEN.load(std::sync::atomic::Ordering::Relaxed);
    let mut s = StageState {
        gen_id,
        id: id.to_string(),
        ver: ver.to_string(),
        var: if variant.is_empty() {
            host_variant().to_string()
        } else {
            variant.to_string()
        },
        phase: "fetching".to_string(),
        started: cron_now(),
        running: true,
        ..Default::default()
    };
    let work = match nix::unistd::mkdtemp(format!("{STAGE_WORK}XXXXXX").as_str()) {
        Ok(path) => path
            .into_os_string()
            .into_string()
            .expect("ASCII stage path"),
        Err(_) => {
            s.phase = "failed".to_string();
            s.code = "dir".to_string();
            s.note = format!("could not make {STAGE_DIR}");
            s.running = false;
            *g = Some(s);
            return;
        }
    };
    *g = Some(s);
    let (ver, variant) = (ver.to_string(), variant.to_string());
    std::thread::spawn(move || {
        let result = stage_job(gen_id, &work, &ver, &variant);
        if let Ok(mut g) = STAGE.lock()
            && let Some(s) = g.as_mut()
            && !stage_cancelled(gen_id)
            && stage_finish(s, gen_id, &work, STAGE_DIR, result)
        {
            return;
        }
        let _ = std::fs::remove_dir_all(work);
    });
}

/// Clear the stage only when it belongs to run `id`: a late abort of an older run
/// must not drop the build staged for a newer one.
pub fn stage_clear_for(id: &str) {
    let mine = STAGE
        .lock()
        .is_ok_and(|g| g.as_ref().is_some_and(|s| !id.is_empty() && s.id == id));
    if mine {
        stage_clear();
    }
}

#[cfg(test)]
pub(crate) fn stage_test_set(id: &str) {
    *STAGE.lock().unwrap() = Some(StageState {
        id: id.to_string(),
        ..Default::default()
    });
}

#[cfg(test)]
pub(crate) fn stage_test_id() -> String {
    STAGE
        .lock()
        .unwrap()
        .as_ref()
        .map_or(String::new(), |s| s.id.clone())
}

pub fn stage_clear() {
    if let Ok(mut g) = STAGE.lock() {
        stage_cancel_build();
        if g.take().is_some() {
            stage_rm();
        }
    }
}

/// The last report could not be sent (link unavailable or send rejected);
/// say the current state again on the next tick.
pub fn stage_unsaid() {
    if let Ok(mut g) = STAGE.lock()
        && let Some(s) = g.as_mut()
    {
        s.said = 0;
    }
}

/// When the hub should hear: the run's id and "phase|code|note".
pub fn stage_tick() -> Option<(String, String)> {
    let now = cron_now();
    let mut g = STAGE.lock().ok()?;
    let s = g.as_mut()?;
    if s.running && now.saturating_sub(s.started) > UPGRADE_BUILD_SECS {
        stage_cancel_build();
        s.gen_id = STAGE_GEN.load(std::sync::atomic::Ordering::Relaxed);
        s.ready = false;
        s.running = false;
        s.phase = "failed".to_string();
        s.code = "limit".to_string();
        s.note = "the stage ran past its limit".to_string();
        s.changed = true;
    }
    if s.ready && now.saturating_sub(s.done) > UPGRADE_STAGE_KEEP {
        *g = None;
        stage_rm();
        None
    } else if s.changed
        || s.said == 0
        || (s.running && now.saturating_sub(s.said) >= UPGRADE_STAGE_BEAT)
    {
        // A beat while it works: silence is how the driver tells a stage has died.
        s.changed = false;
        s.said = now;
        Some((s.id.clone(), format!("{}|{}|{}", s.phase, s.code, s.note)))
    } else {
        None
    }
}

/// A stage belongs to one process: whatever a dead one left is rubbish.
pub fn stage_boot_clean() {
    // On this thread: a removal thread would die with the process at an exit
    // or exec and leave .upgrade.stage.old.* behind for good (seen on a
    // production hub, 2026-12-06).  Called once the pid lock is held (after
    // daemonize()), never before: a second copy started by the keepalive cron
    // line must not delete the running hub's stage.  The C build forks a
    // detached rm; a dead stage is small enough to wait for.
    let _ = std::fs::remove_dir_all(STAGE_DIR);
    // and what an earlier process had set aside but not finished removing
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str()
                && (n.starts_with(STAGE_ASIDE)
                    || n.strip_prefix(STAGE_WORK).is_some_and(|suffix| {
                        suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
                    }))
            {
                let _ = std::fs::remove_dir_all(n);
            }
        }
    }
}

/// Upgrade tidy (2.5.6, hub_update.c): <exe>.prev and .irchub.cnf.prev
/// (abort / failback) and any set-aside stage go HUB_UPGRADE_TIDY_SECS after
/// the newest of them, once no upgrade runs here.  The files' own times are the
/// clock: nothing to store, and a restart does not reset it.
fn tidy_newest(exe: &str) -> (i64, String, String) {
    use std::os::unix::fs::MetadataExt;
    let prev_exe = format!("{exe}{HUB_UPGRADE_PREV_SUFFIX}");
    let prev_cfg = format!("{HUB_CONFIG_FILE}{HUB_UPGRADE_PREV_SUFFIX}");
    let mut t = 0i64;
    if !exe.is_empty()
        && let Ok(m) = std::fs::symlink_metadata(&prev_exe)
    {
        t = t.max(m.mtime());
    }
    if let Ok(m) = std::fs::symlink_metadata(&prev_cfg) {
        t = t.max(m.mtime());
    }
    // the build a failback took out (the script's mv "$EXE" "$EXE.failed")
    if !exe.is_empty()
        && let Ok(m) = std::fs::symlink_metadata(format!("{exe}.failed"))
    {
        t = t.max(m.mtime());
    }
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(STAGE_ASIDE))
                && let Ok(m) = std::fs::symlink_metadata(e.path())
            {
                t = t.max(m.ctime()); // rename sets ctime
            }
        }
    }
    (t, prev_exe, prev_cfg)
}

/// When the leftovers go (0: there are none).
pub fn tidy_due(exe: &str) -> i64 {
    let (t, _, _) = tidy_newest(exe);
    if t > 0 { t + HUB_UPGRADE_TIDY_SECS } else { 0 }
}

/// Removes one kept file: true when it was removed, false when it was not
/// there; any other failure is logged and counted in `errs`.
fn tidy_remove(path: &str, errs: &mut u32) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            *errs += 1;
            crate::hlog_warning!("[UPGRADE] Could not remove {path}: {e}\n");
            false
        }
    }
}

/// Once a minute from the hub tick.  `busy`: an upgrade or plan is active on
/// this hub; a marker, an install or a stage here count too.  True when it
/// removed a file or scheduled a stage removal.
pub fn tidy_tick(exe: &str, busy: bool) -> bool {
    static NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let now = crate::cstr::now();
    if now < NEXT.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    NEXT.store(now + 60, std::sync::atomic::Ordering::Relaxed);
    let staging = STAGE
        .lock()
        .ok()
        .is_some_and(|g| g.as_ref().is_some_and(|s| s.running));
    if busy
        || staging
        || std::path::Path::new(HUB_UPGRADE_MARKER_FILE).exists()
        || install_in_progress()
    {
        return false;
    }
    let (t, prev_exe, prev_cfg) = tidy_newest(exe);
    if t == 0 || now < t + HUB_UPGRADE_TIDY_SECS {
        return false;
    }
    let mut errs = 0;
    let mut rm = |p: &str| tidy_remove(p, &mut errs);
    let had_exe = !exe.is_empty() && rm(&prev_exe);
    let had_cfg = rm(&prev_cfg);
    let had_failed = !exe.is_empty() && rm(&format!("{exe}.failed"));
    let mut stages = 0;
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str()
                && n.starts_with(STAGE_ASIDE)
            {
                stage_rm_detached(n.to_string());
                stages += 1;
            }
        }
    }
    if errs > 0 {
        // A file that will not go: look again in an hour, not every minute.
        NEXT.store(now + 3600, std::sync::atomic::Ordering::Relaxed);
    }
    if !(had_exe || had_cfg || had_failed || stages > 0) {
        return false;
    }
    crate::hlog_info!(
        "[UPGRADE] Removed what the last upgrade kept for rollback (previous build: {}, previous config: {}, failed build: {}, set-aside stages scheduled: {}) after {} days\n",
        if had_exe { "yes" } else { "no" },
        if had_cfg { "yes" } else { "no" },
        if had_failed { "yes" } else { "no" },
        stages,
        HUB_UPGRADE_TIDY_SECS / 86400
    );
    true
}

/// The staged build for this run, ready to swap in.
fn stage_ready_for(id: &str, ver: &str, variant: &str) -> bool {
    let want = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    STAGE.lock().ok().is_some_and(|g| {
        g.as_ref()
            .is_some_and(|s| s.ready && s.id == id && s.ver == ver && s.var == want)
            && stage_new_runnable()
    })
}

/// Where the stage of this run stands (review UP-6): Ok(true) staged and
/// ready, Ok(false) still working (or its last change not yet reported, so
/// the driver hears it first), Err((code, note)) failed or gone.  C
/// `hub_update_stage_state`.
pub fn stage_state(id: &str, ver: &str, variant: &str) -> Result<bool, (String, String)> {
    let gone = || {
        Err((
            "stopped".to_string(),
            "the stage for this commit is gone".to_string(),
        ))
    };
    let Ok(g) = STAGE.lock() else {
        return gone();
    };
    let Some(s) = g.as_ref().filter(|s| s.id == id && s.ver == ver) else {
        return gone();
    };
    if s.running || s.changed {
        return Ok(false);
    }
    drop(g);
    if stage_ready_for(id, ver, variant) {
        return Ok(true);
    }
    let g = STAGE.lock().ok();
    let s = g.as_ref().and_then(|g| g.as_ref());
    let code = s.map(|s| s.code.clone()).filter(|c| !c.is_empty());
    let note = s.map(|s| s.note.clone()).filter(|c| !c.is_empty());
    Err((
        code.unwrap_or_else(|| "stopped".to_string()),
        note.unwrap_or_else(|| "the stage stopped before it finished".to_string()),
    ))
}

/// The upgrade script: the staged build goes in.  The previous binary stays
/// at `<exe>.prev` — the driving hub, not the script, decides whether to keep
/// it.
///
/// It ends in a startup watchdog.  The new build daemonizes, so the script
/// outlives it: start it, give it UPGRADE_WATCH_SECS, and if its daemon is not
/// alive by then put the retained build (and config) back and start that
/// instead.  A build that cannot even come up — a CPU it cannot run on, a
/// config it cannot read — then costs one restart, not a dead node only an
/// admin can revive.  The marker is kept (by the rollback path too), so the
/// old build reports "version-mismatch" on its first peer link and the driver
/// learns of it at once.  The hub execs this script, so OLD_PID is usually
/// the script itself; waiting on it would only burn 30 s of every restart.
fn upgrade_script(pid: u32, exe: &str) -> String {
    // Fetched, built and selftested by the stage while the old build ran:
    // only the swap is left.  Nothing else is installed (review UP-6).
    let build = format!(
        "NEW_BIN=\"{STAGE_DIR}/new\"\n[ -x \"$NEW_BIN\" ] || rollback \"the staged build is gone\""
    );
    // UP-4: the path is single-quoted once, never expanded.
    let exe_def = failback_quoted("EXE", exe);
    format!(
        r#"#!/bin/bash
set -u
{exe_def}OLD_PID={pid}
for i in $(seq 1 30); do
  [ "$OLD_PID" = "$$" ] && break
  kill -0 $OLD_PID 2>/dev/null || break
  sleep 1
done
rollback() {{
  echo "[UPGRADE] FAILED: $1 — restoring previous build"
  ./{FAILBACK_FILE} restore "$1"
  wait
  grep -qx "OLD_PID=$OLD_PID" ./{HUB_UPGRADE_SCRIPT} 2>/dev/null && rm -f ./{HUB_UPGRADE_SCRIPT}
  exit 0
}}
./{FAILBACK_FILE} phase installing $$
FB_ID=$(cut -d'|' -f1 <"{FAILBACK_STATE}" 2>/dev/null)
( while ./{FAILBACK_FILE} tick "$FB_ID"; do sleep 10; done ) </dev/null >/dev/null 2>&1 &
{build}
mv -f "$NEW_BIN" "$EXE" || rollback "could not install new binary"
chmod 700 "$EXE"
rm -f "{HUB_PID_FILE}"
rm -rf {STAGE_DIR} 2>/dev/null
./{FAILBACK_FILE} phase started $$
"$EXE" </dev/null >/dev/null 2>&1
wait
grep -qx "OLD_PID=$OLD_PID" ./{HUB_UPGRADE_SCRIPT} 2>/dev/null && rm -f ./{HUB_UPGRADE_SCRIPT}
exit 0
"#
    )
}

/// Run the upgrade this hub was committed to.  `Err` means nothing was touched
/// (the caller answers CMD_UPGRADE_RESULT fail and stays on the current
/// build); on success this does not return — the process is replaced and
/// reports in after the restart.
pub fn commit(
    state: &mut HubState,
    upgrade_id: &str,
    target_ver: &str,
    variant: &str,
) -> Result<(), String> {
    if state.executable_path.is_empty() {
        return Err("this hub does not know its own executable path".to_string());
    }
    let want_variant = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    if bad_variant(want_variant) {
        return Err("rejected malformed variant".to_string());
    }
    can_take_local(target_ver, want_variant, "")?;
    crate::hlog_info!(
        "[UPGRADE] Commit {upgrade_id}: {} -> {target_ver} (variant {want_variant})\n",
        HUB_VERSION
    );

    // Only a staged build goes in (review UP-6): the caller has the stage get
    // one ready first, so the event loop never downloads or tests.
    if !stage_ready_for(upgrade_id, target_ver, want_variant) {
        return Err("no build is staged for this commit".to_string());
    }
    crate::hlog_info!("[UPGRADE] Using the build staged for {target_ver}\n");

    // End the previous upgrade's failback before laying down anything of this
    // one.  Its loop may be inside finish(), which edits cron for a second or
    // more before removing the state, the script and upgrade.sh: whatever this
    // upgrade had written by then would go with them (nightly 2026-11-06).
    // "done" waits on the lock a tick holds, so that tick is over when it returns.
    if !failback_clear() {
        return Err("previous failback cleanup incomplete".to_string());
    }

    // Flush the live config, then snapshot the pair we may have to restore.
    // The config is copied (this hub still needs it); the binary is renamed,
    // which is atomic and leaves <exe>.prev ready for a rollback.
    let saves = config::saves();
    config::write(state);
    if config::saves() == saves {
        return Err("could not save the config before the swap".to_string());
    }
    let exe = state.executable_path.clone();
    let prev_exe = format!("{exe}{HUB_UPGRADE_PREV_SUFFIX}");
    let prev_cfg = format!("{HUB_CONFIG_FILE}{HUB_UPGRADE_PREV_SUFFIX}");
    if !copy_file(HUB_CONFIG_FILE, &prev_cfg, 0o600) {
        return Err("could not snapshot config for rollback".to_string());
    }
    // Both are copied: <exe> stays in place until the new one is renamed over
    // it, so there is never a moment with no binary there.
    let prev_tmp = format!("{prev_exe}.tmp");
    if !copy_file(&exe, &prev_tmp, 0o700) || std::fs::rename(&prev_tmp, &prev_exe).is_err() {
        let _ = std::fs::remove_file(&prev_tmp);
        let _ = std::fs::remove_file(&prev_cfg);
        return Err("could not retain previous binary".to_string());
    }

    // From here a failure is the script's to handle: it restores <exe>.prev
    // and restarts the old build rather than leaving this hub with no binary.
    let script = upgrade_script(std::process::id(), &exe);
    let staged = marker_write(upgrade_id, target_ver, want_variant)
        && OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o700)
            .open(format!("{HUB_UPGRADE_SCRIPT}.tmp"))
            .and_then(|mut f| {
                f.write_all(script.as_bytes())?;
                f.set_permissions(std::fs::Permissions::from_mode(0o700))?;
                f.sync_all()
            })
            .and_then(|_| std::fs::rename(format!("{HUB_UPGRADE_SCRIPT}.tmp"), HUB_UPGRADE_SCRIPT))
            .map_err(|_| {
                let _ = std::fs::remove_file(format!("{HUB_UPGRADE_SCRIPT}.tmp"));
            })
            .is_ok()
        && failback_stage(
            &exe,
            upgrade_id,
            true,
            HUB_CONFIG_FILE,
            HUB_PID_FILE,
            HUB_UPGRADE_SCRIPT,
            "no peer link",
        );
    if !staged {
        if !failback_clear() {
            failback_state_remove();
        }
        let _ = std::fs::remove_file(HUB_UPGRADE_MARKER_FILE);
        let _ = std::fs::remove_file(&prev_exe);
        let _ = std::fs::remove_file(&prev_cfg);
        return Err("could not stage the upgrade script".to_string());
    }

    let cron = failback_run("install");
    if cron != 0 {
        crate::hlog_warning!(
            "[UPGRADE] No cron failback on this host ({cron}): it will not survive a reboot during this upgrade\n"
        );
    }
    crate::hlog_info!("[UPGRADE] Installing {target_ver} and restarting\n");
    state.pid_file = None;
    std::thread::sleep(std::time::Duration::from_secs(1));
    let err = Command::new(format!("./{HUB_UPGRADE_SCRIPT}")).exec();
    // exec failed: <exe> was never moved.
    crate::hlog_info!("[UPGRADE] Could not run {HUB_UPGRADE_SCRIPT}: {err}\n");
    if !failback_clear() {
        failback_state_remove();
    }
    let _ = std::fs::remove_file(&prev_exe);
    let _ = std::fs::remove_file(&prev_cfg); // holds the hub key: no leftover snapshot
    let _ = std::fs::remove_file(HUB_UPGRADE_MARKER_FILE);
    eprintln!("exec of the upgrade script failed: {err}");
    // CL-03: the old build is still in place, so start it rather than leave the hub down.
    let _ = Command::new(&state.executable_path).exec();
    std::process::exit(1);
}

/// The feature names this host's CPU reports (/proc/cpuinfo `flags` on
/// x86_64, `Features` on aarch64).  Read once.
type CpuFeatures = std::collections::HashSet<String>;
fn host_cpu_features() -> Option<&'static CpuFeatures> {
    use std::sync::OnceLock;
    static SET: OnceLock<Option<CpuFeatures>> = OnceLock::new();
    SET.get_or_init(|| cpuinfo_features(&std::fs::read_to_string("/proc/cpuinfo").ok()?))
        .as_ref()
}
fn cpuinfo_features(text: &str) -> Option<CpuFeatures> {
    let (_, flags) = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| matches!(k.trim(), "flags" | "Features"))?;
    Some(flags.split_whitespace().map(str::to_string).collect())
}

/// The first feature a manifest `cpu` column (column 10) needs that `have`
/// lacks on `arch`, or `None`.  "-" or empty = no requirement; an entry may
/// be arch-qualified ("x86_64:avx2") and then applies only on that arch;
/// "neon" is accepted for aarch64's "asimd".
fn cpu_missing<'a>(spec: &'a str, arch: &str, have: Option<&CpuFeatures>) -> Option<&'a str> {
    let have = have?;
    if spec.is_empty() || spec == "-" {
        return None;
    }
    spec.split(',').filter(|e| !e.is_empty()).find_map(|entry| {
        let feat = match entry.split_once(':') {
            Some((a, f)) if a == arch => f,
            Some(_) => return None,
            None => entry,
        };
        let ok = have.contains(feat) || (feat == "neon" && have.contains("asimd"));
        (!ok).then_some(feat)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn platform_fits_shares_static_rule() {
        // a static binary (libc any) does not fit a non-Linux host; source does
        assert!(!platform_fits("any", "any", "bin", "x86_64", "bsd"));
        assert!(platform_fits("any", "any", "src", "x86_64", "bsd"));
        assert!(platform_fits("any", "any", "bin", "x86_64", "musl"));
        assert!(platform_fits("X86_64", "GNU", "bin", "x86_64", "gnu"));
        assert!(!platform_fits("aarch64", "any", "src", "x86_64", "gnu"));
    }

    #[test]
    fn stage_repeat_needs_same_version_and_variant() {
        let s = StageState {
            id: "r1".into(),
            ver: "2.5.7".into(),
            var: host_variant().to_string(),
            ..Default::default()
        };
        assert!(stage_is_for(&s, "r1", "2.5.7", ""));
        assert!(stage_is_for(&s, "r1", "2.5.7", host_variant()));
        assert!(!stage_is_for(&s, "r1", "2.5.8", ""));
        let other = if host_variant() == "c" { "rs" } else { "c" };
        assert!(!stage_is_for(&s, "r1", "2.5.7", other));
        assert!(!stage_is_for(&s, "r2", "2.5.7", ""));
    }

    #[test]
    fn tidy_remove_tells_missing_from_failed() {
        let dir = std::env::temp_dir().join(format!("tidyrm{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let f = dir.join("f");
        std::fs::write(&f, b"x").unwrap();
        let mut errs = 0;
        assert!(tidy_remove(f.to_str().unwrap(), &mut errs));
        assert!(!tidy_remove(f.to_str().unwrap(), &mut errs));
        assert_eq!(errs, 0);
        // a directory is not removable with remove_file: a real failure
        assert!(!tidy_remove(dir.join("sub").to_str().unwrap(), &mut errs));
        assert_eq!(errs, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m21_failed_manifest_fetch_is_remembered_for_15_s() {
        let t0 = std::time::Instant::now();
        let tree = "https://m21.example/rel/a";
        assert_eq!(fail_memo_get(tree, t0), None);
        fail_memo_put(tree, "failed to download release manifest", t0);
        let s14 = t0 + std::time::Duration::from_secs(14);
        assert_eq!(
            fail_memo_get(tree, s14).as_deref(),
            Some("failed to download release manifest")
        );
        // other trees are asked on their own
        assert_eq!(fail_memo_get("https://m21.example/rel/b", s14), None);
        // gone after the TTL, and the admin's next command clears it at once
        let s15 = t0 + std::time::Duration::from_secs(MANIFEST_FAIL_TTL_S);
        assert_eq!(fail_memo_get(tree, s15), None);
        fail_memo_put(tree, "x", t0);
        manifest_cache_clear();
        assert_eq!(fail_memo_get(tree, t0), None);
        // at most MANIFEST_CACHE_SLOTS trees, the oldest goes
        for i in 0..=MANIFEST_CACHE_SLOTS {
            fail_memo_put(
                &format!("https://m21.example/t{i}"),
                "e",
                t0 + std::time::Duration::from_secs(i as u64),
            );
        }
        let now = t0 + std::time::Duration::from_secs(MANIFEST_CACHE_SLOTS as u64);
        assert_eq!(fail_memo_get("https://m21.example/t0", now), None);
        assert!(fail_memo_get("https://m21.example/t1", now).is_some());
        manifest_cache_clear();
    }

    #[test]
    fn m21_cached_fetch_asks_a_dead_tree_once() {
        // a file:// tree with no manifest fails the same way every time
        manifest_cache_clear();
        let tree = "file:///nonexistent-m21-tree";
        let first = fetch_manifest_cached(tree);
        assert!(first.is_err());
        let again = fail_memo_get(tree, std::time::Instant::now());
        assert_eq!(again.as_deref(), first.as_ref().err().map(String::as_str));
        assert_eq!(fetch_manifest_cached(tree), first);
        manifest_cache_clear();
    }

    /// M-26: the take_lock text is the C hub's, byte for byte.
    #[test]
    fn m26_take_lock_script_text_is_the_c_text() {
        for needle in [
            "    elif { rm -f \"$1.tk$$\"; ( set -C; echo $$ >\"$1.tk$$\" ) 2>/dev/null; } &&\n         [ -s \"$1.tk$$\" ] && ln \"$1.tk$$\" \"$1.take\" 2>/dev/null; then\n",
            "      # $1.take is only ever linked in with its pid already written, so it is\n      # never empty (a full disk fails the write, and no name appears).  Only its\n      # holder clears a stale $1, and only while it still names the dead holder it\n      # saw: two waiters can never both take over.\n      rm -f \"$1.tk$$\"\n",
            "    else\n      rm -f \"$1.tk$$\"\n      t=$(cat \"$1.take\" 2>/dev/null)\n      # An empty .take can only be an older script's, left by a failed write: look\n      # once more, then remove it.\n      if [ -z \"$t\" ] && [ -e \"$1.take\" ]; then\n        sleep 1; t=$(cat \"$1.take\" 2>/dev/null)\n        [ -z \"$t\" ] && rm -f \"$1.take\"\n      elif [ -n \"$t\" ] && ! kill -0 \"$t\" 2>/dev/null; then rm -f \"$1.take\"; fi\n",
        ] {
            assert!(FAILBACK_BODY.contains(needle), "{needle}");
        }
        assert!(!FAILBACK_BODY.contains("( set -C; echo $$ >\"$1.take\" )"));
    }

    /// M-26 behaviour: with a full disk (write fails) no empty .take appears and
    /// the lock is not taken; an old empty .take is cleared.
    #[test]
    fn m26_take_lock_runs_in_sh() {
        let body = FAILBACK_BODY.split("drop_locks()").next().unwrap();
        let start = body.find("take_lock() {").unwrap();
        let func = &body[start..];
        let dir = std::env::temp_dir().join(format!("m26-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("l");
        // a dead holder's lock, and an empty .take left by an older script
        std::fs::write(&lock, "999999\n").unwrap();
        std::fs::write(dir.join("l.take"), "").unwrap();
        let script = format!(
            "HELD=''\n{func}\ndrop_locks() {{ :; }}\ntake_lock '{}' 8 && echo got\n",
            lock.display()
        );
        let out = Command::new("sh").arg("-c").arg(script).output().unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("got"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!dir.join("l.take").exists());
        assert!(
            !std::fs::read_dir(&dir).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tk"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// DL-07: an old failback that cannot be run no longer blocks a later upgrade.
    #[test]
    fn dl07_unrunnable_failback_is_ignored() {
        let dir = std::env::temp_dir().join(format!("dl07-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("fb");
        let fs = f.to_str().unwrap();
        let mut calls = Vec::new();
        // missing
        assert!(failback_done(fs, &mut |a| {
            calls.push(a.to_string());
            0
        }));
        // present, no execute bit: not run, ignored
        std::fs::write(&f, "#!/bin/sh\nexit 1\n").unwrap();
        assert!(failback_done(fs, &mut |a| {
            calls.push(a.to_string());
            0
        }));
        assert!(calls.is_empty());
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o700)).unwrap();
        // runs once, any status other than busy is ignored (the script could
        // not start: -1 / 127; or it left itself behind: 0, 1, 2)
        for rc in [-1, 127, 0, 1, 2] {
            calls.clear();
            assert!(failback_done(fs, &mut |a| {
                calls.push(a.to_string());
                rc
            }));
            assert_eq!(calls, ["done"]);
        }
        // busy once, then free: goes on
        let mut n = 0;
        assert!(failback_done(fs, &mut |_| {
            n += 1;
            if n == 1 { CRON_RC_BUSY } else { 1 }
        }));
        // busy twice: a live tick holds the lock; refuse
        assert!(!failback_done(fs, &mut |_| CRON_RC_BUSY));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejected_stage_report_is_retried() {
        use crate::{consts::*, queue, state::*};
        let mut state = HubState::new();
        state.follow_id = "run".into();
        state.follow_origin = "driver".into();
        state.hub_uuid = "local".into();
        let mut c = HubClient::new_detached(7, "127.0.0.1", MAX_BUFFER);
        c.typ = ClientType::Hub;
        c.authenticated = true;
        state.clients.push(c);
        state.peers.push(PeerConfig {
            uuid: "driver".into(),
            connected: true,
            fd: 7,
            ..Default::default()
        });
        for _ in 0..MAX_QUEUE_PER_LANE {
            assert!(queue::send_urgent(&mut state.clients[0], CMD_PING, ""));
        }
        *STAGE.lock().unwrap() = Some(StageState {
            id: "run".into(),
            phase: "failed".into(),
            changed: true,
            ..Default::default()
        });
        crate::upgrade::stage_tick(&mut state);
        assert_eq!(STAGE.lock().unwrap().as_ref().unwrap().said, 0);
        state.clients[0] = HubClient::new_detached(7, "127.0.0.1", MAX_BUFFER);
        state.clients[0].typ = ClientType::Hub;
        state.clients[0].authenticated = true;
        crate::upgrade::stage_tick(&mut state);
        assert_ne!(STAGE.lock().unwrap().as_ref().unwrap().said, 0);
        *STAGE.lock().unwrap() = None;
    }

    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn busy_done_preserves_restore_files() {
        let root = nix::unistd::mkdtemp(&std::env::temp_dir().join("irchub-done-XXXXXX")).unwrap();
        let files = [
            FAILBACK_STATE,
            FAILBACK_CONFIRM,
            FAILBACK_FILE,
            "upgrade.sh",
        ];
        for file in files {
            std::fs::write(root.join(file), "keep").unwrap();
        }
        std::fs::write(root.join(".upgrade.lock"), std::process::id().to_string()).unwrap();
        // Skip the real wait and keep cron entirely out of this test.
        let script = FAILBACK_BODY
            .replace("done) take_lock", "done) cron_edit() { :; }; take_lock")
            .replace(
                "take_lock \"$LOCK\" 20 || exit 5",
                "take_lock \"$LOCK\" 1 || exit 5",
            );
        let status = Command::new("sh")
            .current_dir(&root)
            .env("D", &root)
            .env("HOME", &root)
            .env("EXE", "irchub")
            .env("SCRIPT", "upgrade.sh")
            .args(["-c", &script, "test", "done"])
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(CRON_RC_BUSY));
        for file in files {
            assert_eq!(std::fs::read(root.join(file)).unwrap(), b"keep");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rollback_files_preserves_both_configs_on_failure() {
        use std::fs;
        let root =
            nix::unistd::mkdtemp(&std::env::temp_dir().join("irchub-rollback-XXXXXX")).unwrap();
        let exe = root.join("hub");
        let prev_exe = root.join("hub.prev");
        let cfg = root.join("cfg");
        let prev = root.join("cfg.prev");
        let saved = root.join("cfg.live");
        let restore = || rollback_files(&exe, &prev_exe, &cfg, &prev, &saved);
        fs::write(&exe, "new").unwrap();
        fs::write(&prev_exe, "old").unwrap();
        fs::write(&cfg, "current").unwrap();
        fs::write(&prev, "retained").unwrap();
        fs::write(&saved, "recovery").unwrap();
        fs::remove_file(&prev_exe).unwrap();
        // A leftover recovery copy that differs is kept aside (fix 2026-12-23,
        // C rollback_save_live), never overwritten or deleted, and the failed
        // rollback still leaves both configs as they were.
        assert_eq!(restore(), None);
        let aside = root.join("cfg.live.old");
        assert_eq!(fs::read(&aside).unwrap(), b"recovery");
        assert!(!saved.exists());
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        assert_eq!(fs::read(&cfg).unwrap(), b"current");
        assert_eq!(fs::read(&prev).unwrap(), b"retained");

        fs::remove_file(&aside).unwrap();
        assert_eq!(restore(), None);
        assert_eq!(fs::read(&cfg).unwrap(), b"current");
        assert_eq!(fs::read(&prev).unwrap(), b"retained");
        assert!(!saved.exists());

        fs::write(&prev_exe, "old").unwrap();
        assert_eq!(restore(), Some(true));
        assert_eq!(fs::read(&exe).unwrap(), b"old");
        assert_eq!(fs::read(&cfg).unwrap(), b"retained");
        assert!(!prev.exists() && !saved.exists());
        fs::remove_dir_all(root).unwrap();
    }

    /// Fix 2026-12-23 (C probe case A): a stage marked ready whose files are
    /// gone is restarted, not trusted; a working one, or a ready one with its
    /// files, is a no-op.
    #[test]
    fn stage_ready_without_files_is_restarted() {
        let v = host_variant();
        let mk = |running: bool, ready: bool| StageState {
            id: "run-a".into(),
            ver: "2.9.9".into(),
            var: v.to_string(),
            running,
            ready,
            ..Default::default()
        };
        assert!(stage_start_is_repeat(
            &mk(false, true),
            "run-a",
            "2.9.9",
            v,
            true
        ));
        assert!(!stage_start_is_repeat(
            &mk(false, true),
            "run-a",
            "2.9.9",
            v,
            false
        )); // unfixed: true
        assert!(stage_start_is_repeat(
            &mk(true, false),
            "run-a",
            "2.9.9",
            v,
            false
        ));
        assert!(!stage_start_is_repeat(
            &mk(false, false),
            "run-a",
            "2.9.9",
            v,
            true
        ));
        assert!(!stage_start_is_repeat(
            &mk(false, true),
            "run-b",
            "2.9.9",
            v,
            true
        ));
        assert!(!stage_start_is_repeat(
            &mk(false, true),
            "run-a",
            "3.0.0",
            v,
            true
        ));
        // the files test is access(X_OK): present but not executable is not ready
        let root = nix::unistd::mkdtemp(&std::env::temp_dir().join("irchub-stnew-XXXXXX")).unwrap();
        let f = root.join("new");
        let p = f.to_str().unwrap();
        assert!(!path_runnable(p));
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        assert!(!path_runnable(p));
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        assert!(path_runnable(p));
        std::fs::remove_dir_all(root).unwrap();
    }

    fn leftover_root() -> std::path::PathBuf {
        nix::unistd::mkdtemp(&std::env::temp_dir().join("irchub-leftover-XXXXXX")).unwrap()
    }

    /// Fix 2026-12-23 (C probe case H): a leftover .irchub.cnf.live neither
    /// blocks a rollback nor is destroyed.
    #[test]
    fn rollback_leftover_live_config_is_handled() {
        use std::fs;
        let root = leftover_root();
        let (exe, prev_exe) = (root.join("hub"), root.join("hub.prev"));
        let (cfg, prev, saved) = (
            root.join("cfg"),
            root.join("cfg.prev"),
            root.join("cfg.live"),
        );
        let old = root.join("cfg.live.old");
        let setup = || {
            for f in [&exe, &prev_exe, &cfg, &prev, &saved, &old] {
                let _ = fs::remove_file(f);
            }
            let _ = fs::remove_dir(&saved);
            fs::write(&exe, "new").unwrap();
            fs::write(&prev_exe, "old").unwrap();
            fs::write(&cfg, "live-cfg").unwrap();
            fs::write(&prev, "prev-cfg").unwrap();
        };
        let restore = || rollback_files(&exe, &prev_exe, &cfg, &prev, &saved);
        // no leftover: the usual rollback
        setup();
        assert_eq!(restore(), Some(true));
        assert_eq!(fs::read(&cfg).unwrap(), b"prev-cfg");
        assert_eq!(fs::read(&exe).unwrap(), b"old");
        assert!(!saved.exists() && !old.exists());
        // a leftover that is a hard link of the live config
        setup();
        fs::hard_link(&cfg, &saved).unwrap();
        assert_eq!(restore(), Some(true)); // unfixed: refused every time
        assert_eq!(fs::read(&cfg).unwrap(), b"prev-cfg");
        assert!(!saved.exists() && !old.exists());
        // a leftover copy with the same bytes
        setup();
        fs::write(&saved, "live-cfg").unwrap();
        assert_eq!(restore(), Some(true));
        assert_eq!(fs::read(&cfg).unwrap(), b"prev-cfg");
        assert!(!saved.exists() && !old.exists());
        // the same bytes, longer than one block
        setup();
        let big = "x".repeat(9000);
        fs::write(&cfg, &big).unwrap();
        fs::write(&saved, &big).unwrap();
        assert_eq!(restore(), Some(true));
        assert!(!old.exists());
        // a leftover that differs: kept as .old, the rollback goes on
        setup();
        fs::write(&saved, "older-good-cfg").unwrap();
        assert_eq!(restore(), Some(true));
        assert_eq!(fs::read(&cfg).unwrap(), b"prev-cfg");
        assert_eq!(fs::read(&old).unwrap(), b"older-good-cfg");
        assert!(!saved.exists());
        // an older .old is replaced, not stacked
        setup();
        fs::write(&old, "ancient").unwrap();
        fs::write(&saved, "newer-leftover").unwrap();
        assert_eq!(restore(), Some(true));
        assert_eq!(fs::read(&old).unwrap(), b"newer-leftover");
        // a leftover that is a directory or a symlink is never followed or removed: refused
        setup();
        fs::create_dir(&saved).unwrap();
        assert_eq!(restore(), None);
        assert_eq!(fs::read(&cfg).unwrap(), b"live-cfg");
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        fs::remove_dir(&saved).unwrap();
        setup();
        std::os::unix::fs::symlink(&cfg, &saved).unwrap();
        assert_eq!(restore(), None);
        assert_eq!(fs::read(&cfg).unwrap(), b"live-cfg");
        assert!(fs::symlink_metadata(&saved).is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rollback_files_distinguishes_missing_and_invalid_snapshots() {
        use std::fs;
        let root =
            nix::unistd::mkdtemp(&std::env::temp_dir().join("irchub-rollback-XXXXXX")).unwrap();
        let exe = root.join("hub");
        let prev_exe = root.join("hub.prev");
        let cfg = root.join("cfg");
        let prev = root.join("cfg.prev");
        let saved = root.join("cfg.live");
        let restore = || rollback_files(&exe, &prev_exe, &cfg, &prev, &saved);
        fs::write(&prev_exe, "old").unwrap();
        fs::write(&cfg, "current").unwrap();
        std::os::unix::fs::symlink("missing", &prev).unwrap();
        assert_eq!(restore(), None);
        assert!(!exe.exists());
        fs::remove_file(&prev).unwrap();
        fs::hard_link(&cfg, &prev).unwrap();
        assert_eq!(restore(), Some(true));
        assert!(!saved.exists());
        fs::remove_file(&prev).unwrap();
        fs::write(&prev_exe, "older").unwrap();
        assert_eq!(restore(), Some(false));
        assert_eq!(fs::read(&exe).unwrap(), b"older");
        assert_eq!(fs::read(&cfg).unwrap(), b"current");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stage_publishes_only_the_current_running_generation() {
        let root = nix::unistd::mkdtemp(&std::env::temp_dir().join("irchub-stage-XXXXXX")).unwrap();
        let old = root.join("old");
        let current = root.join("current");
        let published = root.join(STAGE_DIR);
        for (work, contents) in [(&old, "old"), (&current, "current")] {
            std::fs::create_dir(work).unwrap();
            std::fs::write(work.join("new"), contents).unwrap();
        }
        let mut stage = StageState {
            gen_id: 2,
            running: true,
            ..Default::default()
        };
        let published_path = published.to_str().unwrap();
        let complete = |stage: &mut StageState, id, work| {
            stage_finish(
                stage,
                id,
                work,
                published_path,
                Ok(("bin", "static".into())),
            )
        };

        assert!(!complete(&mut stage, 1, old.to_str().unwrap()));
        assert!(!published.exists());
        assert!(stage.running);
        stage.running = false;
        assert!(!complete(&mut stage, 2, current.to_str().unwrap()));
        assert!(!published.exists());

        stage.running = true;
        assert!(complete(&mut stage, 2, current.to_str().unwrap()));
        assert!(!complete(&mut stage, 1, old.to_str().unwrap()));
        std::fs::remove_dir_all(&old).unwrap();
        assert_eq!(
            std::fs::read_to_string(published.join("new")).unwrap(),
            "current"
        );
        assert!(stage.ready && !stage.running);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn url_host_trusted_refuses_userinfo_behind_a_colon() {
        // UP-3
        assert!(url_host_trusted("https://github.com/x/y"));
        assert!(url_host_trusted("https://github.com:443/x"));
        assert!(!url_host_trusted("https://github.com@evil.example/x"));
        assert!(!url_host_trusted("https://github.com:x@evil.example/x"));
        assert!(!url_host_trusted("https://evil.example/?a=github.com"));
    }

    /// The downgrade guard compares through version_cmp, which must ignore a
    /// leading 'v' on either side — strverscmp alone ranks "v0.0.1" above
    /// "2.0" because it compares 'v' against '2'.
    #[test]
    fn version_cmp_ignores_v_prefix() {
        assert_eq!(strverscmp("v0.0.1", "2.0"), Greater);
        assert_eq!(version_cmp("v0.0.1", "2.0"), Less);
        assert_eq!(version_cmp("v2.0", "2.0"), Equal);
        assert_eq!(version_cmp("2.1", "v2.0"), Greater);
        assert_eq!(version_cmp("v2.10.0", "v2.9.1"), Greater);
        assert!(version_eq("v2.0", "2.0"));
    }

    /// A prebuilt binary for this host beats the source row; an unusable
    /// binary row falls back to source rather than failing the upgrade.
    #[test]
    fn manifest_prefers_matching_binary() {
        let src = "v9.0 2026-09-21 https://github.com/x/y/v9.tar.gz aa none src any any *";
        let bin = format!(
            "v9.0 2026-09-21 https://github.com/x/y/v9-bin.tar.gz bb none bin {} {} *",
            host_arch(),
            host_libc()
        );
        let other =
            "v9.0 2026-09-21 https://github.com/x/y/v9-sparc.tar.gz cc none bin sparc64 gnu *";

        let m = format!("# comment\n{src}\n{bin}\n");
        assert_eq!(manifest_select(&m, "9.0", "c").unwrap().kind, "bin");
        let m = format!("{other}\n{src}\n");
        assert_eq!(manifest_select(&m, "v9.0", "c").unwrap().kind, "src");
        let m = format!("{other}\n");
        assert!(manifest_select(&m, "v9.0", "c").is_err());
        assert!(manifest_select(&m, "v1.0", "c").is_err());
    }

    /// min_from is a floor on the version we may upgrade FROM: a row that
    /// demands more than we run is skipped, which is what makes a driving hub
    /// walk the intermediate releases.
    #[test]
    fn manifest_honors_min_from() {
        let row = "v9.0 2026-09-21 https://github.com/x/y/v9.tar.gz aa none src any any 99.0";
        assert!(manifest_select(row, "9.0", "c").is_err());
        let row = "v9.0 2026-09-21 https://github.com/x/y/v9.tar.gz aa none src any any 1.0";
        assert!(manifest_select(row, "9.0", "c").is_ok());
    }

    #[test]
    fn names_and_urls() {
        assert!(validate_url("https://github.com/x/y/archive/v1.tar.gz"));
        assert!(!validate_url("https://github.com/x;rm"));
        assert!(!validate_url("http://github.com/x"));
        assert!(!validate_url("file:///tmp/x.tar.gz"));
    }

    /// A manifest where 3.0.0 refuses to be installed over anything older
    /// than 2.0.0, so a 1.x node has to go through 2.0.0 first.
    const STEP_MANIFEST: &str = "\
# version date url sha256 deps kind arch libc min_from
v1.5.0 2026-01-01 https://github.com/x/a.tar.gz aa none bin any any *
v2.0.0 2026-02-01 https://github.com/x/b.tar.gz bb none bin any any *
v3.0.0 2026-03-01 https://github.com/x/c.tar.gz cc none bin any any v2.0.0
";

    #[test]
    fn next_step_walks_a_min_from_wall() {
        // 1.0.0 cannot take 3.0.0 (min_from v2.0.0), so it takes 2.0.0 first,
        // and from there the target itself.
        assert_eq!(
            next_step_in(STEP_MANIFEST, "1.0.0", "3.0.0").as_deref(),
            Some("v2.0.0")
        );
        assert_eq!(
            next_step_in(STEP_MANIFEST, "2.0.0", "3.0.0").as_deref(),
            Some("v3.0.0")
        );
    }

    #[test]
    fn next_step_never_passes_the_target_or_goes_back() {
        // The target caps the walk...
        assert_eq!(
            next_step_in(STEP_MANIFEST, "1.0.0", "2.0.0").as_deref(),
            Some("v2.0.0")
        );
        // ...and a node already at or past the target has no step to take.
        assert_eq!(next_step_in(STEP_MANIFEST, "3.0.0", "3.0.0"), None);
        assert_eq!(next_step_in(STEP_MANIFEST, "9.0.0", "3.0.0"), None);
    }

    #[test]
    fn next_step_is_empty_when_nothing_is_reachable() {
        let walled = "v3.0.0 2026-03-01 https://github.com/x/c.tar.gz cc none bin any any v2.0.0\n";
        assert_eq!(next_step_in(walled, "1.0.0", "3.0.0"), None);
    }

    /// A target that is not strictly newer is refused before anything is
    /// fetched, and so is one below its own min_from.
    #[test]
    fn can_take_refuses_non_upgrades() {
        assert!(can_take(HUB_VERSION, "", "").is_err());
        assert!(can_take("0.1", "", "").is_err());
        assert!(can_take("", "", "").is_err());
        assert!(can_take("99.0", "", "98.0").is_err());
        // Same version on the other build is a switch, not "already running"
        // (it then fails later on the password file / manifest, not here).
        assert_eq!(
            can_take_local(HUB_VERSION, host_variant(), "").unwrap_err(),
            "already running the target version"
        );
        assert_ne!(
            can_take_local(HUB_VERSION, "c", "").err().as_deref(),
            Some("already running the target version")
        );
    }

    #[test]
    fn marker_carries_the_variant() {
        assert_eq!(
            parse_marker("abc|2.4.3|c\n"),
            Some(("abc".into(), "2.4.3".into(), "c".into()))
        );
        // A marker an older build wrote has no variant.
        assert_eq!(
            parse_marker("abc|2.4.3\n"),
            Some(("abc".into(), "2.4.3".into(), String::new()))
        );
        assert_eq!(parse_marker("|2.4.3"), None);
        assert_eq!(parse_marker("abc"), None);
    }

    #[test]
    fn releases_are_distinct_and_newest_first() {
        let m = "# c\nv2.4.1 2026-09-23 u h none bin x any *\nv2.4.1 2026-09-23 u2 h none src any any *\nv2.4.10 2026-09-26 u h none bin x any *\nv2.4.2 2026-09-24 u h none bin x any *\n";
        let r = releases_in(m, 24);
        let v: Vec<&str> = r.iter().map(|x| x.version.as_str()).collect();
        assert_eq!(v, ["v2.4.10", "v2.4.2", "v2.4.1"]);
        assert_eq!(r[0].date, "2026-09-26");
        let r = releases_in(m, 2);
        let v: Vec<&str> = r.iter().map(|x| x.version.as_str()).collect();
        assert_eq!(v, ["v2.4.10", "v2.4.2"]);
    }

    #[test]
    fn watchdog_script_shape() {
        let s = upgrade_script(42, "/x/irchub");
        // only the staged build goes in: tested by the stage, never here (UP-6)
        assert!(!s.contains("-selftest"));
        assert!(!s.contains("tar -xzf"));
        assert!(!s.contains("hub_build_tmp"));
        assert!(!s.contains("UPGRADE_DIR"));
        assert!(s.contains(&format!("NEW_BIN=\"{STAGE_DIR}/new\"")));
        assert!(s.contains(r#"[ "$OLD_PID" = "$$" ] && break"#));
        assert!(s.contains("phase started $$"));
        // Neither rollback path removes the marker.
        assert!(!s.contains(HUB_UPGRADE_MARKER_FILE));
    }

    #[test]
    fn cpu_column() {
        let have = cpuinfo_features(
            "processor\t: 0\nflags\t\t: fpu aes pclmulqdq avx\n\nprocessor\t: 1\nflags\t\t: fpu aes avx2\n",
        );
        assert_eq!(cpu_missing("-", "x86_64", have.as_ref()), None);
        assert_eq!(cpu_missing("", "x86_64", have.as_ref()), None);
        assert_eq!(
            cpu_missing("aes,pclmulqdq,avx", "x86_64", have.as_ref()),
            None
        );
        assert_eq!(
            cpu_missing("aes,avx2,bmi1", "x86_64", have.as_ref()),
            Some("avx2")
        );
        assert_eq!(
            cpu_missing("aarch64:sha2,x86_64:avx", "x86_64", have.as_ref()),
            None
        );
        assert_eq!(
            cpu_missing("aarch64:sha2,x86_64:adx", "x86_64", have.as_ref()),
            Some("adx")
        );
        assert_eq!(
            cpu_missing("aes", "x86_64", cpuinfo_features("").as_ref()),
            None
        );
        assert_eq!(
            cpu_missing("aes", "x86_64", cpuinfo_features("flags:").as_ref()),
            Some("aes")
        );
        let arm = cpuinfo_features("Features\t: fp asimd aes pmull sha2\n");
        assert_eq!(
            cpu_missing("neon,aes,pmull,sha2", "aarch64", arm.as_ref()),
            None
        );
        assert_eq!(
            cpu_missing("x86_64:avx2,aarch64:neon", "aarch64", arm.as_ref()),
            None
        );
    }

    #[test]
    fn cpu_column_missing_is_none() {
        let (_, row) =
            parse_row("v9.0 2026-09-20 https://github.com/x/y/v9.tar.gz aa none src any any *")
                .unwrap();
        assert_eq!(row.cpu, "-");
        let (_, row) = parse_row(
            "v9.0 2026-09-20 https://github.com/x/y/v9.tar.gz aa none bin x86_64 any * aes,avx2",
        )
        .unwrap();
        assert_eq!(row.cpu, "aes,avx2");
    }
}
