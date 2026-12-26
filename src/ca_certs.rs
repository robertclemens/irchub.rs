//! The one CA-certificate rule of the bot and the hub (2.5.7, irchub
//! docs/plans/2026-12-22_tls_and_hardening_plan.md section 2): ca_certs.c, rule
//! for rule.  Byte-identical in irchub.rs and ircbot.rs.  Used by the bot's IRC
//! TLS check, the bot's updater and the hub's updater (ureq), so all three
//! trust the same list:
//!
//!   1. SSL_CERT_FILE, when set, is the host's list.  An explicit choice: when
//!      it is unusable there is NO fallback (the check then fails closed or
//!      reads as unverified, and the log says why).
//!   2. Otherwise the host's list is the first of the usual bundle paths that
//!      is readable and holds at least one certificate.
//!   3. Then `CA_FALLBACK_FILE` (a compile-time environment variable, empty
//!      and unused in our builds): a path to a root CA file, never bundled
//!      content.
//!   4. None usable: `CaSrc::None`.  Every certificate check fails, the
//!      updater refuses HTTPS, one [WARN] line says so.  Nothing else stops:
//!      a program without a list still starts, links and talks plain IRC or
//!      tls=noverify.  There is no list inside the program, and never a retry
//!      because a list rejected a certificate.
//!
//! The choice is made on first use and kept.  Differences from the C rule:
//! OpenSSL's compiled-in default file is not tried (Rust has no libssl) and a
//! PEM block counts as a certificate when rustls accepts it as a trust
//! anchor.

use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

pub const CA_PATH_MAX: usize = 256;
/// The most of one list file read (a host bundle is about 200 KB).
const CA_FILE_MAX: u64 = 16 * 1024 * 1024;
/// A build's own pointer to a root CA file, tried last (C `CA_FALLBACK_FILE`);
/// build with `CA_FALLBACK_FILE=/path/roots.pem cargo build`.  Empty: none.
const FALLBACK_FILE: &str = match option_env!("CA_FALLBACK_FILE") {
    Some(p) => p,
    None => "",
};

/// The host's usual bundle paths: the bot's IRC list, the bot's and the hub's
/// updater list, joined (C `k_bundles`).
const BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL, Rocky, Fedora
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // RHEL (extracted)
    "/etc/ssl/ca-bundle.pem",             // openSUSE
    "/etc/ssl/cert.pem",                  // BSDs, macOS, Alpine
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaSrc {
    /// the host's list, path in `path`
    Host,
    /// SSL_CERT_FILE is set and unusable: no fallback
    ExplicitBad,
    /// no usable list on this host: nothing verifies
    None,
}

#[derive(Clone, Debug)]
pub struct CaChoice {
    pub src: CaSrc,
    /// host file, or the unusable SSL_CERT_FILE
    pub path: String,
    /// certificates in the chosen list (0 when bad)
    pub certs: usize,
    /// ExplicitBad: what is wrong with it
    pub why: &'static str,
    /// the host list's certificates (empty for the others)
    der: Vec<CertificateDer<'static>>,
}

static CHOICE: OnceLock<CaChoice> = OnceLock::new();
type LogFn = fn(&str);
static LOGGER: Mutex<LogGate> = Mutex::new(LogGate {
    f: None,
    done: false,
});

/// The certificates of a PEM text that rustls takes as trust anchors.
fn parse_pem(data: &[u8]) -> Vec<CertificateDer<'static>> {
    let mut all = Vec::new();
    for item in CertificateDer::pem_slice_iter(data) {
        match item {
            Ok(c) => all.push(c),
            // a broken block makes the whole file unusable, as OpenSSL reads it (C
            // `X509_STORE_load_locations` fails) and the next list is tried
            Err(_) => return Vec::new(),
        }
    }
    let mut store = RootCertStore::empty();
    let mut good = Vec::new();
    for c in all {
        let (added, _) = store.add_parsable_certificates([c.clone()]);
        if added > 0 {
            good.push(c);
        }
    }
    good
}

/// A file is usable when it is readable and holds at least one certificate.
fn file_certs(path: &str) -> Vec<CertificateDer<'static>> {
    let Ok(f) = std::fs::File::open(Path::new(path)) else {
        return Vec::new();
    };
    let mut data = Vec::new();
    if f.take(CA_FILE_MAX).read_to_end(&mut data).is_err() {
        return Vec::new();
    }
    parse_pem(&data)
}

fn make_choice() -> CaChoice {
    let env = std::env::var_os("SSL_CERT_FILE")
        .filter(|e| !e.is_empty())
        .map(|e| e.to_string_lossy().into_owned());
    // tests only: a colon-separated list replaces the usual paths
    #[cfg(feature = "test-hooks")]
    let hook = std::env::var("CAS_TEST_HOSTLIST").ok();
    #[cfg(not(feature = "test-hooks"))]
    let hook: Option<String> = None;
    choose(env.as_deref(), hook.as_deref(), &BUNDLES)
}

/// The rule itself: `env` = SSL_CERT_FILE when set and not empty, `hook` =
/// the test-hooks host-list replacement, `bundles` the usual host paths.
fn choose(env: Option<&str>, hook: Option<&str>, bundles: &[&str]) -> CaChoice {
    choose_fb(env, hook, bundles, FALLBACK_FILE)
}

/// `choose` with the build's CA_FALLBACK_FILE as a parameter (tests).
fn choose_fb(env: Option<&str>, hook: Option<&str>, bundles: &[&str], fallback: &str) -> CaChoice {
    let mut c = CaChoice {
        src: CaSrc::None,
        path: String::new(),
        certs: 0,
        why: "",
        der: Vec::new(),
    };
    if let Some(env) = env {
        // the host's list by explicit choice: never replaced by another
        let mut cut = env.len().min(CA_PATH_MAX - 1);
        while !env.is_char_boundary(cut) {
            cut -= 1;
        }
        c.path = env[..cut].to_string();
        if env.len() >= CA_PATH_MAX {
            c.src = CaSrc::ExplicitBad;
            c.why = "path too long";
        } else if std::fs::File::open(env).is_err() {
            c.src = CaSrc::ExplicitBad;
            c.why = "cannot read it";
        } else {
            let der = file_certs(env);
            if der.is_empty() {
                c.src = CaSrc::ExplicitBad;
                c.why = "no certificates in it";
            } else {
                c.src = CaSrc::Host;
                c.certs = der.len();
                c.der = der;
            }
        }
        return c;
    }
    if let Some(hl) = hook {
        for p in hl.split(':').filter(|p| !p.is_empty()) {
            let der = file_certs(p);
            if !der.is_empty() && p.len() < CA_PATH_MAX {
                c.src = CaSrc::Host;
                c.path = p.to_string();
                c.certs = der.len();
                c.der = der;
                return c;
            }
        }
    }
    for p in bundles.iter().filter(|_| hook.is_none()) {
        let der = file_certs(p);
        if !der.is_empty() {
            c.src = CaSrc::Host;
            c.path = (*p).to_string();
            c.certs = der.len();
            c.der = der;
            return c;
        }
    }
    if !fallback.is_empty() && fallback.len() < CA_PATH_MAX {
        let der = file_certs(fallback);
        if !der.is_empty() {
            c.src = CaSrc::Host;
            c.path = fallback.to_string();
            c.certs = der.len();
            c.der = der;
        }
    }
    c
}

/// The process's choice, made on the first call.
pub fn choice() -> &'static CaChoice {
    let c = CHOICE.get_or_init(make_choice);
    flush_log();
    c
}

/// The one-line log gate: the line goes out once, when both a logger and a
/// choice exist.
struct LogGate {
    f: Option<LogFn>,
    done: bool,
}

/// The line to log now, if the gate opens: a logger, a choice, not yet done.
fn gate_take(g: &Mutex<LogGate>, choice: Option<&CaChoice>) -> Option<(LogFn, String)> {
    let mut g = g.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match g.f {
        Some(f) if !g.done && choice.is_some() => {
            g.done = true;
            choice.map(|c| (f, describe_of(c)))
        }
        _ => None,
    }
}

fn flush_log() {
    if let Some((f, line)) = gate_take(&LOGGER, CHOICE.get()) {
        f(&line);
    }
}

/// One line saying which list is in use ("[INFO] CA certificates: ..." or a
/// "[WARN] ..." for an unusable SSL_CERT_FILE or no list at all), no newline.
pub fn describe() -> String {
    describe_of(CHOICE.get_or_init(make_choice))
}

fn describe_of(c: &CaChoice) -> String {
    match c.src {
        CaSrc::Host => format!(
            "[INFO] CA certificates: the host's list {} ({} certificates)",
            c.path, c.certs
        ),
        CaSrc::ExplicitBad => format!(
            "[WARN] CA certificates: SSL_CERT_FILE={} is not usable ({}); no other list is used; fix it, then restart. Certificates will not verify and updates cannot be downloaded",
            c.path, c.why
        ),
        CaSrc::None => "[WARN] CA certificates: no usable list on this host; install the ca-certificates package or set SSL_CERT_FILE, then restart. Certificates will not verify and updates cannot be downloaded".to_string(),
    }
}

/// The line goes to `f` once per process: at once when a logger is registered
/// and the choice is made, else when the second of the two happens.  A process
/// that never registers one never logs.
pub fn set_logger(f: LogFn) {
    {
        let mut g = LOGGER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.f = Some(f);
    }
    flush_log();
}

/// The chosen list as a rustls root store; empty for `ExplicitBad` and `None`
/// (nothing verifies).  C `ca_load_store`.
pub fn root_store() -> RootCertStore {
    store_of(choice())
}

fn store_of(c: &CaChoice) -> RootCertStore {
    let mut store = RootCertStore::empty();
    match c.src {
        CaSrc::Host => {
            store.add_parsable_certificates(c.der.iter().cloned());
        }
        CaSrc::ExplicitBad | CaSrc::None => {}
    }
    store
}

/// The updater's HTTPS (ureq): the same list, full verification.  An unusable
/// SSL_CERT_FILE or no list at all is an empty list, so every fetch fails
/// closed.  ureq's own default root set (`RootCerts::WebPki`) is never used:
/// without its feature it would panic, so every arm names its roots.  Never a
/// list that turns verification off.
pub fn ureq_tls() -> ureq::tls::TlsConfig {
    ureq_of(choice())
}

fn ureq_of(c: &CaChoice) -> ureq::tls::TlsConfig {
    let roots = match c.src {
        CaSrc::Host => ureq::tls::RootCerts::Specific(Arc::new(
            c.der
                .iter()
                .map(|d| ureq::tls::Certificate::from_der(d.as_ref()).to_owned())
                .collect(),
        )),
        CaSrc::ExplicitBad | CaSrc::None => ureq::tls::RootCerts::Specific(Arc::new(Vec::new())),
    };
    ureq::tls::TlsConfig::builder().root_certs(roots).build()
}

#[cfg(test)]
mod tests {
    //! Mirrors tools/unit/tls1222_ca_probe.c.  The rule is exercised through
    //! `choose` (the process's own choice is made once, from the environment);
    //! the throwaway CAs and the server certificate are made at test time with
    //! the `openssl` command (a test that cannot make them says so and skips).
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::time::Duration;

    struct Fx {
        dir: PathBuf,
    }

    fn sh(dir: &Path, args: &[&str]) -> bool {
        Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    impl Fx {
        /// ca-a.pem (signs srv.pem for localhost), ca-b.pem (signs nothing),
        /// empty.pem, garbage.pem, noperm.pem
        fn new() -> Option<Fx> {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "ca-certs-{}-{}",
                std::process::id(),
                N.fetch_add(1, SeqCst)
            ));
            std::fs::create_dir_all(&dir).ok()?;
            let f = Fx { dir: dir.clone() };
            let d = &dir;
            for k in ["a.key", "b.key", "srv.key"] {
                if !sh(
                    d,
                    &[
                        "genpkey",
                        "-algorithm",
                        "EC",
                        "-pkeyopt",
                        "ec_paramgen_curve:P-256",
                        "-out",
                        k,
                    ],
                ) {
                    return None;
                }
            }
            for (k, o, cn) in [
                ("a.key", "ca-a.pem", "/CN=ca a"),
                ("b.key", "ca-b.pem", "/CN=ca b"),
            ] {
                if !sh(
                    d,
                    &[
                        "req",
                        "-x509",
                        "-new",
                        "-key",
                        k,
                        "-sha256",
                        "-days",
                        "30",
                        "-subj",
                        cn,
                        "-addext",
                        "basicConstraints=critical,CA:TRUE",
                        "-out",
                        o,
                    ],
                ) {
                    return None;
                }
            }
            std::fs::write(
                d.join("ext"),
                "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
            )
            .ok()?;
            if !sh(
                d,
                &[
                    "req",
                    "-new",
                    "-key",
                    "srv.key",
                    "-subj",
                    "/CN=localhost",
                    "-out",
                    "srv.csr",
                ],
            ) || !sh(
                d,
                &[
                    "x509",
                    "-req",
                    "-in",
                    "srv.csr",
                    "-CA",
                    "ca-a.pem",
                    "-CAkey",
                    "a.key",
                    "-CAcreateserial",
                    "-sha256",
                    "-days",
                    "30",
                    "-extfile",
                    "ext",
                    "-out",
                    "srv.pem",
                ],
            ) {
                return None;
            }
            std::fs::write(d.join("empty.pem"), "").ok()?;
            std::fs::write(d.join("garbage.pem"), "this is not a certificate\n").ok()?;
            std::fs::write(
                d.join("noperm.pem"),
                std::fs::read(d.join("ca-a.pem")).ok()?,
            )
            .ok()?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join("noperm.pem"), std::fs::Permissions::from_mode(0o000))
                .ok()?;
            Some(f)
        }
        fn p(&self, n: &str) -> String {
            self.dir.join(n).to_string_lossy().into_owned()
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    macro_rules! fx {
        () => {
            match Fx::new() {
                Some(f) => f,
                None => {
                    eprintln!("skip: openssl cannot make the throwaway certificates");
                    return;
                }
            }
        };
    }

    /// A TLS (and HTTPS) server for localhost with srv.pem; serves connections
    /// until the test ends.  Returns the port.
    fn server(f: &Fx) -> u16 {
        use rustls::pki_types::PrivateKeyDer;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(f.p("srv.pem"))
            .unwrap()
            .flatten()
            .collect();
        let key = PrivateKeyDer::from_pem_file(f.p("srv.key")).unwrap();
        let provider = Arc::new(rustls_graviola::default_provider());
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for st in l.incoming().flatten() {
                let cfg = cfg.clone();
                std::thread::spawn(move || {
                    let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
                    let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                        return;
                    };
                    let mut tls = rustls::StreamOwned::new(conn, st);
                    let mut b = [0u8; 1024];
                    if tls.read(&mut b).is_ok_and(|n| n > 0) {
                        let _ = tls.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        let _ = tls.flush();
                        tls.conn.send_close_notify();
                        let _ = tls.flush();
                    }
                });
            }
        });
        port
    }

    /// A client handshake to localhost:port with `store`: Ok = verified.
    fn tls_try(store: RootCertStore, port: u16) -> Result<(), String> {
        let provider = Arc::new(rustls_graviola::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut st = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        st.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.complete_io(&mut st)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// An HTTPS GET of https://localhost:port/ with the updater's TLS config.
    fn ureq_try(c: &CaChoice, port: u16) -> Result<u16, String> {
        let _ = rustls_graviola::default_provider().install_default();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(ureq_of(c))
            .https_only(true)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        agent
            .get(format!("https://localhost:{port}/"))
            .call()
            .map(|r| r.status().as_u16())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn ca_host_list_used_no_builtin_added() {
        let f = fx!();
        let c = choose(None, Some(&f.p("ca-a.pem")), &[]);
        assert!(c.src == CaSrc::Host && c.path == f.p("ca-a.pem") && c.certs == 1);
        let port = server(&f);
        let st = store_of(&c);
        assert_eq!(st.len(), 1); // the host's single CA: no other list added
        assert!(tls_try(st, port).is_ok());
    }

    #[test]
    fn ca_first_host_path_missing_the_second_used() {
        let f = fx!();
        let hook = format!("{}:{}", f.p("missing.pem"), f.p("ca-a.pem"));
        let c = choose(None, Some(&hook), &[]);
        assert!(c.src == CaSrc::Host && c.path == f.p("ca-a.pem"));
        // the same through the usual-paths list
        let c = choose(None, None, &[&f.p("missing.pem"), &f.p("ca-a.pem")]);
        assert!(c.src == CaSrc::Host && c.path == f.p("ca-a.pem"));
    }

    /// No usable host list: `None` (when the build names no CA_FALLBACK_FILE),
    /// nothing loaded, no list of our own.
    fn none_case(hook: &str) {
        let c = choose_fb(None, Some(hook), &[], "");
        assert_eq!(c.src, CaSrc::None);
        assert_eq!(c.certs, 0);
        assert_eq!(store_of(&c).len(), 0);
    }

    #[test]
    fn ca_no_host_list_none() {
        let f = fx!();
        none_case(&f.p("missing.pem"));
    }

    #[test]
    fn ca_empty_host_list_none() {
        let f = fx!();
        none_case(&f.p("empty.pem"));
    }

    #[test]
    fn ca_garbage_host_list_none() {
        let f = fx!();
        none_case(&f.p("garbage.pem"));
    }

    #[test]
    fn ca_unreadable_host_list_none() {
        let f = fx!();
        if std::fs::File::open(f.p("noperm.pem")).is_ok() {
            return; // root reads it
        }
        none_case(&format!("{}:{}", f.p("noperm.pem"), f.p("missing.pem")));
    }

    #[test]
    fn ca_fallback_file_empty_by_default() {
        // our builds name none: the rule ends at None
        assert!(FALLBACK_FILE.is_empty());
    }

    #[test]
    fn ca_fallback_file_last_and_only_then() {
        let f = fx!();
        let fb = f.p("ca-a.pem");
        // no host list: the fallback file is the list
        let c = choose_fb(None, Some(&f.p("missing.pem")), &[], &fb);
        assert!(c.src == CaSrc::Host && c.path == fb && c.certs == 1);
        let c = choose_fb(None, None, &[&f.p("empty.pem")], &fb);
        assert!(c.src == CaSrc::Host && c.path == fb);
        // the host's list comes first
        let c = choose_fb(None, Some(&f.p("ca-b.pem")), &[], &fb);
        assert!(c.src == CaSrc::Host && c.path == f.p("ca-b.pem"));
        // an unusable SSL_CERT_FILE: no fallback
        let c = choose_fb(Some("/nonexistent/ca.pem"), None, &[], &fb);
        assert!(c.src == CaSrc::ExplicitBad && c.certs == 0);
        // an unusable fallback file is no list
        let c = choose_fb(None, Some(&f.p("missing.pem")), &[], &f.p("garbage.pem"));
        assert_eq!(c.src, CaSrc::None);
    }

    #[test]
    fn ca_host_list_not_trusting_the_cert_is_not_retried() {
        let f = fx!();
        let c = choose(None, Some(&f.p("ca-b.pem")), &[]); // good list, not the server's CA
        let port = server(&f);
        assert!(tls_try(store_of(&c), port).is_err());
        assert!(tls_try(store_of(&c), port).is_err()); // a second dial: still no fallback
        assert!(c.src == CaSrc::Host && c.path == f.p("ca-b.pem"));
        assert!(ureq_try(&c, port).is_err()); // and the updater does not retry with the built-in one
        assert_eq!(c.src, CaSrc::Host);
    }

    #[test]
    fn ca_none_fails_closed_tls_and_ureq() {
        let f = fx!();
        let c = choose_fb(None, Some(&f.p("missing.pem")), &[], "");
        assert_eq!(c.src, CaSrc::None);
        assert_eq!(
            describe_of(&c),
            "[WARN] CA certificates: no usable list on this host; install the ca-certificates package or set SSL_CERT_FILE, then restart. Certificates will not verify and updates cannot be downloaded"
        );
        let port = server(&f);
        assert!(tls_try(store_of(&c), port).is_err());
        assert!(ureq_try(&c, port).is_err()); // the updater's fetch is refused
    }

    #[test]
    fn ca_ureq_with_the_host_list() {
        let f = fx!();
        let c = choose(None, Some(&f.p("ca-a.pem")), &[]);
        let port = server(&f);
        assert_eq!(ureq_try(&c, port), Ok(200));
    }

    fn explicit_bad(file: &str, f: &Fx) {
        // a good host list exists: it must not be used
        let c = choose(Some(file), Some(&f.p("ca-a.pem")), &[]);
        assert!(c.src == CaSrc::ExplicitBad && c.certs == 0);
        let d = describe_of(&c);
        assert!(d.contains("[WARN]") && d.contains("SSL_CERT_FILE"), "{d}");
        let port = server(f);
        assert_eq!(store_of(&c).len(), 0); // nothing loaded: no other list, no host list
        assert!(tls_try(store_of(&c), port).is_err());
        assert!(ureq_try(&c, port).is_err()); // the fetch fails
    }

    #[test]
    fn ca_ssl_cert_file_missing_no_fallback() {
        let f = fx!();
        explicit_bad("/nonexistent/ca.pem", &f);
    }

    #[test]
    fn ca_ssl_cert_file_empty_no_fallback() {
        let f = fx!();
        explicit_bad(&f.p("empty.pem"), &f);
    }

    #[test]
    fn ca_ssl_cert_file_garbage_no_fallback() {
        let f = fx!();
        explicit_bad(&f.p("garbage.pem"), &f);
    }

    #[test]
    fn ca_ssl_cert_file_good_wins_over_the_host_paths() {
        let f = fx!();
        let c = choose(Some(&f.p("ca-a.pem")), Some(&f.p("ca-b.pem")), &[]);
        assert!(c.src == CaSrc::Host && c.path == f.p("ca-a.pem"));
        let port = server(&f);
        assert!(tls_try(store_of(&c), port).is_ok());
        assert_eq!(ureq_try(&c, port), Ok(200));
        // a path of CA_PATH_MAX bytes or more is not usable either
        let long = "x".repeat(CA_PATH_MAX);
        assert_eq!(choose(Some(&long), None, &[]).src, CaSrc::ExplicitBad);
    }

    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn sink(line: &str) {
        LINES.lock().unwrap().push(line.to_string());
    }

    #[test]
    fn ca_logged_once_logger_first() {
        let f = fx!();
        LINES.lock().unwrap().clear();
        let g = Mutex::new(LogGate {
            f: None,
            done: false,
        });
        let c = choose_fb(None, Some(&f.p("missing.pem")), &[], "");
        g.lock().unwrap().f = Some(sink); // before the choice
        assert!(LINES.lock().unwrap().is_empty());
        for _ in 0..3 {
            if let Some((f, l)) = gate_take(&g, Some(&c)) {
                f(&l);
            }
        }
        let l = LINES.lock().unwrap().clone();
        assert_eq!(l.len(), 1);
        assert!(
            l[0].starts_with("[WARN] CA certificates: no usable list on this host"),
            "{}",
            l[0]
        );
        LINES.lock().unwrap().clear();
    }

    #[test]
    fn ca_logged_once_logger_after_the_choice() {
        let f = fx!();
        let g = Mutex::new(LogGate {
            f: None,
            done: false,
        });
        let c = choose(None, Some(&f.p("ca-a.pem")), &[]);
        assert!(gate_take(&g, Some(&c)).is_none()); // nobody listening yet
        g.lock().unwrap().f = Some(sink);
        let first = gate_take(&g, Some(&c));
        assert!(gate_take(&g, Some(&c)).is_none());
        let (_, line) = first.expect("one line");
        assert!(
            line.contains("the host's list ") && line.contains(&f.p("ca-a.pem")),
            "{line}"
        );
        assert!(gate_take(&g, None).is_none());
    }

    #[test]
    fn ca_pem_with_no_certificate_counts_zero() {
        assert!(parse_pem(b"").is_empty());
        assert!(
            parse_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_empty()
        );
        assert!(parse_pem(&[0xff; 64]).is_empty());
    }
}

#[cfg(test)]
mod fix1224b_store_tests {
    /// DL-26: a broken PEM block makes the whole file unusable, as OpenSSL reads it.
    #[test]
    fn broken_block_means_no_certs() {
        let bad = b"-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n";
        assert!(super::parse_pem(bad).is_empty());
    }
}
