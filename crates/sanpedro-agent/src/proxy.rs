use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream,
    ToSocketAddrs,
};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

// libc 0.2.192 exports `AF_VSOCK` for gnu but not musl, and does not export
// `SOCK_CLOEXEC` for either linux target. On Linux `SOCK_CLOEXEC` equals `O_CLOEXEC`.
#[cfg(target_env = "musl")]
const AF_VSOCK: libc::c_int = 40;
#[cfg(not(target_env = "musl"))]
const AF_VSOCK: libc::c_int = libc::AF_VSOCK;
const SOCK_CLOEXEC: libc::c_int = libc::O_CLOEXEC;

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDR_TYPE_NOT_SUPPORTED: u8 = 0x08;

const MAX_PROXY_CONNS: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Bidirectional byte stream used by the RFC 1928 SOCKS5 handler.
///
/// Abstracted over `VsockStream`, `TcpStream`, and `UnixStream` so the full
/// protocol implementation can be unit-tested without vsock hardware.
pub trait ProxyStream: Read + Write + Send + 'static {
    fn try_clone_stream(&self) -> io::Result<Self>
    where
        Self: Sized;

    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()>;

    fn set_handshake_timeout(&self, timeout: Option<Duration>);
}

pub struct VsockStream {
    fd: OwnedFd,
}

impl VsockStream {
    /// Wrap an already-open `AF_VSOCK` stream file descriptor.
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    fn set_sock_timeout(&self, opt: libc::c_int, timeout: Option<Duration>) {
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        if let Some(dur) = timeout {
            tv.tv_sec = dur.as_secs().try_into().unwrap_or(0);
            tv.tv_usec = dur.subsec_micros().into();
        }
        // SAFETY: `self.fd` is an open socket descriptor and `tv` has the
        // exact layout expected by `SO_RCVTIMEO` / `SO_SNDTIMEO`.
        unsafe {
            let _ = libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `self.fd` is valid and `buf` is writable for `buf.len()` bytes.
            let rc = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if rc >= 0 {
                return Ok(rc as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `self.fd` is valid and `buf` is readable for `buf.len()` bytes.
            let rc = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if rc >= 0 {
                return Ok(rc as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ProxyStream for VsockStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open fd with `O_CLOEXEC`.
        let dup_fd = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup_fd` is a newly created unique descriptor owned by us.
        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        Ok(Self { fd: owned })
    }

    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        let how = match how {
            Shutdown::Read => libc::SHUT_RD,
            Shutdown::Write => libc::SHUT_WR,
            Shutdown::Both => libc::SHUT_RDWR,
        };
        // SAFETY: `self.fd` is an open socket descriptor.
        let rc = unsafe { libc::shutdown(self.fd.as_raw_fd(), how) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_handshake_timeout(&self, timeout: Option<Duration>) {
        self.set_sock_timeout(libc::SO_RCVTIMEO, timeout);
        self.set_sock_timeout(libc::SO_SNDTIMEO, timeout);
    }
}

impl ProxyStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }

    fn set_handshake_timeout(&self, timeout: Option<Duration>) {
        let _ = self.set_read_timeout(timeout);
        let _ = self.set_write_timeout(timeout);
    }
}

impl ProxyStream for UnixStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }

    fn set_handshake_timeout(&self, timeout: Option<Duration>) {
        let _ = self.set_read_timeout(timeout);
        let _ = self.set_write_timeout(timeout);
    }
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn send_reply<W: Write>(stream: &mut W, rep: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    match bound {
        Some(SocketAddr::V4(addr)) => {
            let mut buf = [0u8; 10];
            buf[0] = SOCKS_VERSION;
            buf[1] = rep;
            buf[2] = 0x00;
            buf[3] = ATYP_IPV4;
            buf[4..8].copy_from_slice(&addr.ip().octets());
            buf[8..10].copy_from_slice(&addr.port().to_be_bytes());
            stream.write_all(&buf)?;
        }
        Some(SocketAddr::V6(addr)) => {
            let mut buf = [0u8; 22];
            buf[0] = SOCKS_VERSION;
            buf[1] = rep;
            buf[2] = 0x00;
            buf[3] = ATYP_IPV6;
            buf[4..20].copy_from_slice(&addr.ip().octets());
            buf[20..22].copy_from_slice(&addr.port().to_be_bytes());
            stream.write_all(&buf)?;
        }
        None => {
            let buf = [SOCKS_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
            stream.write_all(&buf)?;
        }
    }
    stream.flush()
}

pub fn io_error_to_reply(err: &io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => return REP_CONNECTION_REFUSED,
        io::ErrorKind::NetworkUnreachable => return REP_NETWORK_UNREACHABLE,
        io::ErrorKind::HostUnreachable => return REP_HOST_UNREACHABLE,
        _ => {}
    }
    match err.raw_os_error() {
        Some(libc::ECONNREFUSED) => REP_CONNECTION_REFUSED,
        Some(libc::ENETUNREACH) => REP_NETWORK_UNREACHABLE,
        Some(libc::EHOSTUNREACH | libc::ENETDOWN | libc::EHOSTDOWN) => REP_HOST_UNREACHABLE,
        _ => REP_GENERAL_FAILURE,
    }
}

fn connect_addrs_with_budget(addrs: &[SocketAddr], budget: Duration) -> Result<TcpStream, u8> {
    if addrs.is_empty() {
        return Err(REP_HOST_UNREACHABLE);
    }
    let deadline = Instant::now() + budget;
    let mut last_rep = REP_HOST_UNREACHABLE;
    for (idx, addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(last_rep);
        }
        let left = (addrs.len() - idx) as u32;
        let per_attempt = (remaining / left).max(Duration::from_secs(2).min(remaining));
        match TcpStream::connect_timeout(addr, per_attempt) {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                last_rep = io_error_to_reply(&err);
            }
        }
    }
    Err(last_rep)
}

/// Handle a single RFC 1928 SOCKS5 `CONNECT` session on `client`.
///
/// Authentication is enforced on the host sidecar when configured; the guest
/// accepts `NO AUTH` (`0x00`) over the private vsock channel.
pub fn handle_socks5_stream<S: ProxyStream>(mut client: S) -> io::Result<()> {
    client.set_handshake_timeout(Some(HANDSHAKE_TIMEOUT));

    // 1. Greeting: VER (1) | NMETHODS (1) | METHODS (1..=255)
    let mut header = [0u8; 2];
    client.read_exact(&mut header)?;
    if header[0] != SOCKS_VERSION {
        return Ok(());
    }
    let nmethods = header[1] as usize;
    if nmethods == 0 {
        let _ = client.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]);
        let _ = client.flush();
        return Ok(());
    }
    let mut methods = [0u8; 255];
    client.read_exact(&mut methods[..nmethods])?;
    if !methods[..nmethods].contains(&AUTH_NONE) {
        let _ = client.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]);
        let _ = client.flush();
        return Ok(());
    }
    client.write_all(&[SOCKS_VERSION, AUTH_NONE])?;
    client.flush()?;

    // 2. Request: VER (1) | CMD (1) | RSV (1) | ATYP (1) | DST.ADDR | DST.PORT (2)
    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != SOCKS_VERSION {
        let _ = send_reply(&mut client, REP_GENERAL_FAILURE, None);
        return Ok(());
    }
    if req[1] != CMD_CONNECT {
        let _ = send_reply(&mut client, REP_COMMAND_NOT_SUPPORTED, None);
        return Ok(());
    }

    let addrs: Vec<SocketAddr> = match req[3] {
        ATYP_IPV4 => {
            let mut raw = [0u8; 6];
            client.read_exact(&mut raw)?;
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            vec![SocketAddr::V4(SocketAddrV4::new(ip, port))]
        }
        ATYP_IPV6 => {
            let mut raw = [0u8; 18];
            client.read_exact(&mut raw)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            vec![SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))]
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            client.read_exact(&mut len_buf)?;
            let domain_len = len_buf[0] as usize;
            if domain_len == 0 {
                let _ = send_reply(&mut client, REP_HOST_UNREACHABLE, None);
                return Ok(());
            }
            let mut domain_buf = vec![0u8; domain_len + 2];
            client.read_exact(&mut domain_buf)?;
            let port = u16::from_be_bytes([domain_buf[domain_len], domain_buf[domain_len + 1]]);
            let Ok(host) = std::str::from_utf8(&domain_buf[..domain_len]) else {
                let _ = send_reply(&mut client, REP_HOST_UNREACHABLE, None);
                return Ok(());
            };
            if let Ok(ip) = host.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, port)]
            } else {
                match (host, port).to_socket_addrs() {
                    Ok(iter) => iter.collect(),
                    Err(_) => {
                        let _ = send_reply(&mut client, REP_HOST_UNREACHABLE, None);
                        return Ok(());
                    }
                }
            }
        }
        _ => {
            let _ = send_reply(&mut client, REP_ADDR_TYPE_NOT_SUPPORTED, None);
            return Ok(());
        }
    };

    // 3. Connect outbound inside the guest's live network/VPN/DNS stack.
    let mut upstream = match connect_addrs_with_budget(&addrs, CONNECT_TIMEOUT) {
        Ok(stream) => stream,
        Err(rep) => {
            let _ = send_reply(&mut client, rep, None);
            return Ok(());
        }
    };
    let _ = upstream.set_nodelay(true);
    client.set_handshake_timeout(None);

    let bound = upstream.local_addr().ok();
    send_reply(&mut client, REP_SUCCEEDED, bound)?;

    // 4. Bidirectional relay with half-close propagation.
    let mut client_r = client.try_clone_stream()?;
    let mut upstream_w = upstream.try_clone()?;

    let forward = thread::Builder::new()
        .name("sanpedro-socks5-tx".into())
        .spawn(move || {
            let _ = io::copy(&mut client_r, &mut upstream_w);
            let _ = upstream_w.shutdown(Shutdown::Write);
        });

    let Ok(forward_handle) = forward else {
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown_stream(Shutdown::Both);
        return Ok(());
    };

    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown_stream(Shutdown::Write);
    let _ = forward_handle.join();
    Ok(())
}

fn serve_socks5_vsock(port: u32) -> io::Result<()> {
    let raw_fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is a newly created descriptor owned by this function.
    let listen_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = AF_VSOCK as libc::sa_family_t;
    addr.svm_port = port;
    addr.svm_cid = libc::VMADDR_CID_ANY;

    let rc = unsafe {
        libc::bind(
            listen_fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    if unsafe { libc::listen(listen_fd.as_raw_fd(), 128) } < 0 {
        return Err(io::Error::last_os_error());
    }

    eprintln!("[sanpedro-agent] SOCKS5 proxy listening on vsock port {port}");

    let active_conns = Arc::new(AtomicUsize::new(0));
    loop {
        let client_fd: RawFd = unsafe {
            libc::accept4(
                listen_fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("[sanpedro-agent] SOCKS5 vsock accept error: {err}");
            thread::sleep(Duration::from_millis(50));
            continue;
        }
        // SAFETY: `client_fd` is a newly accepted descriptor owned by us.
        let owned_client = unsafe { OwnedFd::from_raw_fd(client_fd) };

        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_PROXY_CONNS {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            drop(owned_client);
            continue;
        }
        let guard = ActiveConnGuard(Arc::clone(&active_conns));
        let stream = VsockStream::from_owned_fd(owned_client);
        let spawned = thread::Builder::new()
            .name("sanpedro-socks5-conn".into())
            .spawn(move || {
                let _guard = guard;
                let _ = handle_socks5_stream(stream);
            });
        if let Err(err) = spawned {
            // `guard` and `stream` drop cleanly if thread creation fails (e.g. EAGAIN).
            eprintln!("[sanpedro-agent] SOCKS5 worker spawn failed: {err}");
        }
    }
}

/// Start the guest SOCKS5 server on `AF_VSOCK` `port` in a background thread.
///
/// Never panics PID 1 if thread creation or socket setup fails.
pub fn start_socks5_vsock_server(port: u32) {
    let spawned = thread::Builder::new()
        .name("sanpedro-socks5".into())
        .spawn(move || {
            if let Err(err) = serve_socks5_vsock(port) {
                eprintln!("[sanpedro-agent] SOCKS5 vsock server stopped: {err}");
            }
        });
    if let Err(err) = spawned {
        eprintln!("[sanpedro-agent] failed to spawn SOCKS5 vsock server thread: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;
    use tempfile::tempdir;

    fn spawn_echo_server(bind: &str) -> io::Result<(SocketAddr, thread::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind)?;
        let addr = listener.local_addr()?;
        let handle = thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if conn.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });
        Ok((addr, handle))
    }

    fn spawn_tcp_socks5_once() -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_socks5_stream(stream);
            }
        });
        (addr, handle)
    }

    #[test]
    fn socks5_connect_ipv4_relays_and_half_closes() {
        let (echo_addr, echo_handle) = spawn_echo_server("127.0.0.1:0").unwrap();
        let (proxy_addr, proxy_handle) = spawn_tcp_socks5_once();

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        let SocketAddr::V4(v4) = echo_addr else {
            panic!("expected IPv4 echo server");
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&v4.ip().octets());
        req.extend_from_slice(&v4.port().to_be_bytes());
        client.write_all(&req).unwrap();

        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], REP_SUCCEEDED);
        assert_eq!(rep[2], 0x00);
        assert_eq!(rep[3], ATYP_IPV4);

        client.write_all(b"hello over socks5").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).unwrap();
        assert_eq!(echoed, b"hello over socks5");

        echo_handle.join().unwrap();
        proxy_handle.join().unwrap();
    }

    #[test]
    fn socks5_connect_domain_over_unix_stream() {
        let (echo_addr, echo_handle) = spawn_echo_server("127.0.0.1:0").unwrap();
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("proxy.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server_handle = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_socks5_stream(stream);
            }
        });

        let mut client = UnixStream::connect(&sock_path).unwrap();
        client.write_all(&[0x05, 0x02, 0x02, 0x00]).unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        let domain = b"localhost";
        let mut req = vec![0x05, 0x01, 0x00, ATYP_DOMAIN, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).unwrap();

        let mut rep_hdr = [0u8; 4];
        client.read_exact(&mut rep_hdr).unwrap();
        assert_eq!(rep_hdr[0], 0x05);
        assert_eq!(rep_hdr[1], REP_SUCCEEDED);
        match rep_hdr[3] {
            ATYP_IPV4 => {
                let mut rest = [0u8; 6];
                client.read_exact(&mut rest).unwrap();
            }
            ATYP_IPV6 => {
                let mut rest = [0u8; 18];
                client.read_exact(&mut rest).unwrap();
            }
            other => panic!("unexpected reply atyp {other}"),
        }

        client.write_all(b"domain-dns-ok").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).unwrap();
        assert_eq!(echoed, b"domain-dns-ok");

        echo_handle.join().unwrap();
        server_handle.join().unwrap();
    }

    #[test]
    fn socks5_connect_ipv6_when_loopback_available() {
        let Ok((echo_addr, echo_handle)) = spawn_echo_server("[::1]:0") else {
            return;
        };
        let (proxy_addr, proxy_handle) = spawn_tcp_socks5_once();

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        let SocketAddr::V6(v6) = echo_addr else {
            panic!("expected IPv6 echo server");
        };
        let mut req = vec![0x05, 0x01, 0x00, ATYP_IPV6];
        req.extend_from_slice(&v6.ip().octets());
        req.extend_from_slice(&v6.port().to_be_bytes());
        client.write_all(&req).unwrap();

        let mut rep = [0u8; 22];
        client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], REP_SUCCEEDED);
        assert_eq!(rep[3], ATYP_IPV6);

        client.write_all(b"ipv6-ok").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).unwrap();
        assert_eq!(echoed, b"ipv6-ok");

        echo_handle.join().unwrap();
        proxy_handle.join().unwrap();
    }

    #[test]
    fn socks5_rejects_missing_no_auth_method() {
        let (proxy_addr, proxy_handle) = spawn_tcp_socks5_once();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0x05, AUTH_NO_ACCEPTABLE]);
        proxy_handle.join().unwrap();
    }

    #[test]
    fn socks5_rejects_unsupported_command_and_atyp() {
        let (proxy_addr, proxy_handle) = spawn_tcp_socks5_once();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut m = [0u8; 2];
        client.read_exact(&mut m).unwrap();
        client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], REP_COMMAND_NOT_SUPPORTED);
        proxy_handle.join().unwrap();

        let (proxy_addr, proxy_handle) = spawn_tcp_socks5_once();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        client.read_exact(&mut m).unwrap();
        client.write_all(&[0x05, 0x01, 0x00, 0x09]).unwrap();
        client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], REP_ADDR_TYPE_NOT_SUPPORTED);
        proxy_handle.join().unwrap();
    }

    /// Reserve an ephemeral loopback TCP port without calling `listen()`.
    ///
    /// Keeping the bound fd open prevents the kernel from reassigning the port
    /// to parallel tests or outbound ephemeral sockets, while ensuring any
    /// `connect()` to it fails deterministically with `ECONNREFUSED`.
    fn reserve_closed_loopback_port() -> (u16, OwnedFd) {
        // SAFETY: creating a plain AF_INET TCP socket with CLOEXEC.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "socket failed: {}", io::Error::last_os_error());
        // SAFETY: `fd` is a newly created unique descriptor owned by us.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        addr.sin_port = 0;

        // SAFETY: `addr` is a properly initialized `sockaddr_in`.
        let rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "bind failed: {}", io::Error::last_os_error());

        let mut bound: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: `bound` is valid writable storage of size `len`.
        let rc = unsafe {
            libc::getsockname(
                owned.as_raw_fd(),
                (&raw mut bound).cast::<libc::sockaddr>(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "getsockname failed: {}", io::Error::last_os_error());
        (u16::from_be(bound.sin_port), owned)
    }

    #[test]
    fn socks5_reports_connection_refused() {
        let (closed_port, _reserved_sock) = reserve_closed_loopback_port();
        let (proxy_addr, proxy_handle) = spawn_tcp_socks5_once();
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut m = [0u8; 2];
        client.read_exact(&mut m).unwrap();

        let mut req = vec![0x05, 0x01, 0x00, ATYP_IPV4, 127, 0, 0, 1];
        req.extend_from_slice(&closed_port.to_be_bytes());
        client.write_all(&req).unwrap();

        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], REP_CONNECTION_REFUSED);
        proxy_handle.join().unwrap();
    }

    #[test]
    fn error_mapping_covers_rfc1928_codes() {
        assert_eq!(
            io_error_to_reply(&io::Error::from_raw_os_error(libc::ECONNREFUSED)),
            REP_CONNECTION_REFUSED
        );
        assert_eq!(
            io_error_to_reply(&io::Error::from_raw_os_error(libc::ENETUNREACH)),
            REP_NETWORK_UNREACHABLE
        );
        assert_eq!(
            io_error_to_reply(&io::Error::from_raw_os_error(libc::EHOSTUNREACH)),
            REP_HOST_UNREACHABLE
        );
    }
}
