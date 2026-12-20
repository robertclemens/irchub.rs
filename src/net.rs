//! Socket plumbing for the hub's poll loop: the listener, outbound peer
//! connects with a timeout, blocking writes, one-shot non-blocking sends, and
//! the frame envelope shared by every code path that talks to a client.
//!
//! The C hub ran `select()` over blocking sockets and used
//! `send(..., MSG_DONTWAIT | MSG_NOSIGNAL)` on the queue-drain path only.
//! That split is reproduced exactly: `write_all` is the blocking write the
//! handshake paths use (every frame after it is queued: `client::client_send`),
//! `send_dontwait` is the one-shot send the drain uses, and `poll_fds` replaces `select()` (poll(2) has no FD_SETSIZE
//! ceiling, and the hub already indexes clients by fd, never by set bit).

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::time::Duration;

use nix::poll::{PollFd, PollFlags, PollTimeout};
use nix::sys::socket::MsgFlags;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::consts::*;

/// Why [`listen_on`] gave up: the socket could not be opened, or bound.
pub enum ListenError {
    Socket(io::Error),
    Bind(io::Error),
}

/// One stream socket of `addr`'s family with SO_REUSEADDR, and for IPv6 an
/// explicit IPV6_V6ONLY (2.5.5 H4, hub_listen_v6only): off on a wildcard
/// "::" (dual-stack: IPv4 clients arrive as ::ffff:a.b.c.d), on for a
/// specific IPv6 address; the default would be the host's
/// net.ipv6.bindv6only.  The second value is the V6ONLY error, if any.
fn listen_socket(addr: SocketAddr) -> io::Result<(Socket, Option<io::Error>)> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    let mut v6err = None;
    if let SocketAddr::V6(a) = addr {
        v6err = sock.set_only_v6(!a.ip().is_unspecified()).err();
    }
    Ok((sock, v6err))
}

/// The listener on `addr` (from [`bind_addr`]), backlog 10.  Ok carries
/// the IPV6_V6ONLY error to log as a warning, as the C hub does.
pub fn listen_on(addr: SocketAddr) -> Result<(TcpListener, Option<io::Error>), ListenError> {
    let (sock, v6err) = listen_socket(addr).map_err(ListenError::Socket)?;
    sock.bind(&SockAddr::from(addr))
        .map_err(ListenError::Bind)?;
    sock.listen(10).map_err(ListenError::Bind)?;
    // HM-5: non-blocking, so an accept() after a connection that was reset
    // between poll and accept (BSD kernels drop it) cannot block the loop.
    sock.set_nonblocking(true).map_err(ListenError::Bind)?;
    Ok((TcpListener::from(sock), v6err))
}

/// strerror(errno) text for an I/O error, as the C hub logs it.
pub fn strerror(e: &io::Error) -> &'static str {
    nix::errno::Errno::from_raw(e.raw_os_error().unwrap_or(0)).desc()
}

/// The errno of a [`listen_on`] failure.
pub fn listen_errno(e: &ListenError) -> Option<i32> {
    match e {
        ListenError::Socket(e) | ListenError::Bind(e) => e.raw_os_error(),
    }
}

/// 2.5.5 H4: the bind_ip6 listener -- IPv6 only (IPV6_V6ONLY on), with
/// SO_REUSEADDR, backlog 10.  Err(None): no AF_INET6 socket at all (the C
/// hub's "not an IPv6 address of this host"); Err(Some(e)): a setsockopt,
/// bind or listen that failed.
pub fn listen_on6(addr: SocketAddr) -> Result<TcpListener, Option<io::Error>> {
    if !addr.is_ipv6() {
        return Err(None);
    }
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).map_err(|_| None)?;
    sock.set_reuse_address(true).map_err(Some)?;
    sock.set_only_v6(true).map_err(Some)?;
    sock.bind(&SockAddr::from(addr)).map_err(Some)?;
    sock.listen(10).map_err(Some)?;
    sock.set_nonblocking(true).map_err(Some)?; // HM-5
    Ok(TcpListener::from(sock))
}

/// -setup's test bind: a throwaway socket bound and listened (backlog 1)
/// like the real listener, then closed.
pub fn test_bind(addr: SocketAddr) -> io::Result<()> {
    let (sock, _) = listen_socket(addr)?;
    sock.bind(&SockAddr::from(addr))?;
    sock.listen(1)
}

/// The bind address.  2.5.5 H4: bind_ip picks the family -- an IPv4 literal
/// (0.0.0.0 = every IPv4 address) listens AF_INET, an IPv6 literal AF_INET6
/// ("::" dual-stack).  Empty or "0.0.0.0" is INADDR_ANY; `Err(any)` reports
/// a bind_ip that is not a literal, so the caller can log it before falling
/// back to 0.0.0.0.
pub fn bind_addr(bind_ip: &str, port: i32) -> Result<SocketAddr, SocketAddr> {
    let any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as u16);
    if bind_ip.is_empty() || bind_ip == "0.0.0.0" {
        return Ok(any);
    }
    crate::addr::sockaddr_from_ip(bind_ip, i64::from(port)).ok_or(any)
}

/// Review 16: start an outbound peer connect without waiting for it (the
/// blocking one froze the hub for up to CONNECT_TIMEOUT per dead peer).  The
/// socket is non-blocking until [`finish_connect`].  `addr` comes from
/// `addr::sockaddr_from_ip` (a literal, either family; names are never
/// resolved).
pub fn start_connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    match sock.connect(&SockAddr::from(addr)) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(nix::libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    Ok(TcpStream::from(sock))
}

/// The connect [`start_connect`] began, once poll says it is done: its
/// outcome, and on success the blocking socket with the SO_SNDTIMEO the C
/// hub's dial always had (everything after the connect is as before).
pub fn finish_connect(s: &TcpStream) -> io::Result<()> {
    if let Some(e) = s.take_error()? {
        return Err(e);
    }
    s.peer_addr()?; // a connect still in flight has no peer yet
    s.set_nonblocking(false)?;
    s.set_write_timeout(Some(Duration::from_secs(CONNECT_TIMEOUT)))?;
    Ok(())
}

/// The canonical text of an accepted peer address (hub_sockaddr_ip): a
/// v4-mapped client is plain IPv4 from here on (ACLs, rate limits, logs,
/// roster ip).
pub fn peer_ip(addr: &SocketAddr) -> String {
    crate::addr::sockaddr_ip(addr)
}

/// `write(fd, buf, n) == n` on a blocking socket: true only on a full write.
pub fn write_all(sock: &mut TcpStream, buf: &[u8]) -> bool {
    sock.write_all(buf).is_ok()
}

/// One length-prefixed frame (`htonl(len) || body`) written blocking.
pub fn write_framed(sock: &mut TcpStream, body: &[u8]) -> bool {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    write_all(sock, &out)
}

/// What one `send(..., MSG_DONTWAIT | MSG_NOSIGNAL)` did.
pub enum SendOutcome {
    /// Bytes accepted by the kernel.
    Sent(usize),
    /// EAGAIN / EWOULDBLOCK / EINTR — try again on the next POLLOUT.
    WouldBlock,
    /// A hard error; the caller drops the in-flight buffer and logs it.
    Error(io::Error),
}

/// The drain path's one-shot non-blocking send.
pub fn send_dontwait(sock: &TcpStream, buf: &[u8]) -> SendOutcome {
    match nix::sys::socket::send(
        sock.as_raw_fd(),
        buf,
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
    ) {
        Ok(n) => SendOutcome::Sent(n),
        Err(nix::errno::Errno::EAGAIN) | Err(nix::errno::Errno::EINTR) => SendOutcome::WouldBlock,
        Err(e) => SendOutcome::Error(io::Error::from_raw_os_error(e as i32)),
    }
}

/// One read(2) of at most `space` bytes appended to `into`.  `Ok(0)` is EOF —
/// the C loop treats `n <= 0` as a disconnect, and so does every caller here.
pub fn read_into(sock: &mut TcpStream, into: &mut Vec<u8>, space: usize) -> io::Result<usize> {
    if space == 0 {
        return Ok(0);
    }
    let mut chunk = vec![0u8; space.min(64 * 1024)];
    let n = sock.read(&mut chunk)?;
    into.extend_from_slice(&chunk[..n]);
    Ok(n)
}

/// Read exactly `buf.len()` bytes, or fail (what the retired hub_admin's recv_all did).
pub fn read_exact(sock: &mut TcpStream, buf: &mut [u8]) -> bool {
    sock.read_exact(buf).is_ok()
}

/// What one fd wants watched this pass.
#[derive(Clone, Copy)]
pub struct Watch<'a> {
    pub fd: BorrowedFd<'a>,
    pub write: bool,
}

/// One poll(2) pass.  Returns, per entry in `watch`, whether it is readable
/// and whether it is writable.  A poll error yields "nothing ready", which is
/// what `if (select(...) < 0) continue;` did.
pub fn poll_fds(watch: &[Watch<'_>], timeout_ms: u16) -> Vec<(bool, bool)> {
    let mut fds: Vec<PollFd> = watch
        .iter()
        .map(|w| {
            let mut flags = PollFlags::POLLIN;
            if w.write {
                flags |= PollFlags::POLLOUT;
            }
            PollFd::new(w.fd, flags)
        })
        .collect();
    if let Err(e) = nix::poll::poll(&mut fds, PollTimeout::from(timeout_ms)) {
        if e != nix::errno::Errno::EINTR {
            // HM-11: a persistent EINVAL must not hot-spin
            static LOGGED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                crate::hlog_error!("[HUB] select failed: {}\n", e.desc());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        return vec![(false, false); watch.len()];
    }
    fds.iter()
        .map(|p| {
            let r = p.revents().unwrap_or(PollFlags::empty());
            // A hangup or error makes the fd readable so the read path reaps
            // it, exactly as select() reported such a socket ready.
            let readable =
                r.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR);
            let writable = r.contains(PollFlags::POLLOUT);
            (readable, writable)
        })
        .collect()
}

/// A borrowed fd for a stream, for [`poll_fds`].
pub fn watch(sock: &TcpStream, write: bool) -> Watch<'_> {
    Watch {
        fd: sock.as_fd(),
        write,
    }
}

/// A borrowed fd for the listener.
pub fn watch_listener(l: &TcpListener) -> Watch<'_> {
    Watch {
        fd: l.as_fd(),
        write: false,
    }
}

/// The wire envelope inside an encrypted frame:
///   `plain[0]` = cmd, `plain[1..5]` = inner payload length, `plain[5..]` =
///   payload.
///
/// The inner length is stamped in NETWORK order for bot-destined opcodes and
/// in HOST order for peers and admins.  The bot's frame parser ntohl()s the
/// field unconditionally, so every opcode a bot receives must be big-endian;
/// peers and admins ignore the field entirely and keep the host order the
/// original protocol shipped with.  CMD_BOT_TREE joined the bot list late —
/// without it the bot computed a garbage length, failed its bounds check and
/// silently dropped every tree push.  CMD_CHAN_DO is queued behind a config
/// push (`client::send_cmd_to_bot_after_config`).
pub fn inner_len_is_network_order(cmd: u8) -> bool {
    matches!(
        cmd,
        CMD_CONFIG_DATA | CMD_BOT_TREE | CMD_ACTIVITY_REPLY | CMD_CHAN_DO
    )
}

/// Build `cmd || inner_len || payload`.  `network_order` picks how the length
/// field is stamped (see [`inner_len_is_network_order`]).
pub fn frame_plain(cmd: u8, payload: &[u8], network_order: bool) -> Vec<u8> {
    let mut plain = Vec::with_capacity(5 + payload.len());
    plain.push(cmd);
    let n = payload.len() as u32;
    plain.extend_from_slice(&if network_order {
        n.to_be_bytes()
    } else {
        n.to_ne_bytes()
    });
    plain.extend_from_slice(payload);
    plain
}
