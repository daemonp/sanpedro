use crate::config::ProxyConfig;
use anyhow::{Context, Result};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const RFC1929_VERSION: u8 = 0x01;
const RFC1929_SUCCESS: u8 = 0x00;
const RFC1929_FAILURE: u8 = 0x01;

const MAX_PROXY_CONNS: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const GUEST_SOCK_RETRY_WINDOW: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct ProxySidecarConfig {
    pub bind: IpAddr,
    pub port: u16,
    pub proxy_sock: PathBuf,
    pub username: String,
    pub password: String,
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Constant-time byte-slice equality to avoid timing side channels on proxy auth.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ba ^ bb;
    }
    diff == 0
}

fn percent_encode_userinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Format a bind IP address for inclusion in a `socks5h://` URL authority.
pub fn format_proxy_host(bind: &str) -> String {
    match bind.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        Ok(IpAddr::V4(ip)) => ip.to_string(),
        Err(_) => bind.to_string(),
    }
}

/// Format the display `socks5h://` URL without credentials (safe for `status` output).
pub fn proxy_display_url(proxy: &ProxyConfig) -> String {
    format!(
        "socks5h://{}:{}",
        format_proxy_host(&proxy.bind),
        proxy.port
    )
}

/// Format the full `socks5h://` URL, including percent-encoded `user:pass@` when auth is enabled.
pub fn proxy_url(proxy: &ProxyConfig) -> String {
    let host = format_proxy_host(&proxy.bind);
    if proxy.password.is_empty() {
        format!("socks5h://{host}:{}", proxy.port)
    } else {
        let user = if proxy.username.is_empty() {
            "sanpedro"
        } else {
            proxy.username.as_str()
        };
        format!(
            "socks5h://{}:{}@{host}:{}",
            percent_encode_userinfo(user),
            percent_encode_userinfo(&proxy.password),
            proxy.port
        )
    }
}

fn format_shell_value(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value.bytes().any(|b| {
            !(b.is_ascii_alphanumeric()
                || matches!(b, b':' | b'/' | b'.' | b'-' | b'_' | b'~' | b'@' | b'%'))
        });
    if !needs_quotes {
        return value.to_string();
    }
    let escaped = value.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Render shell export lines suitable for `eval "$(sanpedro <jail> proxy env)"`.
pub fn render_proxy_env(proxy: &ProxyConfig) -> String {
    let url = format_shell_value(&proxy_url(proxy));
    format!("export ALL_PROXY={url}\nexport HTTP_PROXY={url}\nexport HTTPS_PROXY={url}\n")
}

/// Check whether the host TCP proxy listener is currently accepting connections.
pub fn is_proxy_listening(bind: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let Ok(ip) = bind.parse::<IpAddr>() else {
        return false;
    };
    let probe_ip = match ip {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    TcpStream::connect_timeout(&SocketAddr::new(probe_ip, port), Duration::from_millis(250)).is_ok()
}

fn connect_guest_proxy_sock(path: &Path) -> io::Result<UnixStream> {
    let deadline = Instant::now() + GUEST_SOCK_RETRY_WINDOW;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::PermissionDenied
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(err),
        }
    }
}

fn relay_tcp_unix(mut client: TcpStream, mut guest: UnixStream) {
    let Ok(mut client_r) = client.try_clone() else {
        return;
    };
    let Ok(mut guest_w) = guest.try_clone() else {
        return;
    };

    let forward = thread::Builder::new()
        .name("sanpedro-proxy-tx".into())
        .spawn(move || {
            let _ = io::copy(&mut client_r, &mut guest_w);
            let _ = guest_w.shutdown(Shutdown::Write);
        });

    let Ok(forward_handle) = forward else {
        let _ = client.shutdown(Shutdown::Both);
        let _ = guest.shutdown(Shutdown::Both);
        return;
    };

    let _ = io::copy(&mut guest, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = forward_handle.join();
}

/// Enforce RFC 1929 username/password authentication on the host sidecar, then
/// open the guest vsock Unix socket and rewrite the SOCKS5 greeting to `NO AUTH`
/// before handing off to the bidirectional byte relay.
fn authenticate_and_connect_guest(
    client: &mut TcpStream,
    cfg: &ProxySidecarConfig,
) -> io::Result<Option<UnixStream>> {
    let _ = client.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = client.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    // 1. Client SOCKS5 method greeting: VER | NMETHODS | METHODS...
    let mut header = [0u8; 2];
    client.read_exact(&mut header)?;
    if header[0] != SOCKS_VERSION {
        return Ok(None);
    }
    let nmethods = header[1] as usize;
    if nmethods == 0 {
        let _ = client.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]);
        let _ = client.flush();
        return Ok(None);
    }
    let mut methods = [0u8; 255];
    client.read_exact(&mut methods[..nmethods])?;
    if !methods[..nmethods].contains(&AUTH_USERPASS) {
        let _ = client.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]);
        let _ = client.flush();
        return Ok(None);
    }
    client.write_all(&[SOCKS_VERSION, AUTH_USERPASS])?;
    client.flush()?;

    // 2. RFC 1929 subnegotiation: VER(0x01) | ULEN | UNAME | PLEN | PASSWD
    let mut sub_hdr = [0u8; 2];
    client.read_exact(&mut sub_hdr)?;
    if sub_hdr[0] != RFC1929_VERSION {
        let _ = client.write_all(&[RFC1929_VERSION, RFC1929_FAILURE]);
        let _ = client.flush();
        return Ok(None);
    }
    let ulen = sub_hdr[1] as usize;
    let mut uname = vec![0u8; ulen];
    client.read_exact(&mut uname)?;

    let mut plen_buf = [0u8; 1];
    client.read_exact(&mut plen_buf)?;
    let plen = plen_buf[0] as usize;
    let mut passwd = vec![0u8; plen];
    client.read_exact(&mut passwd)?;

    let expected_user = if cfg.username.is_empty() {
        "sanpedro"
    } else {
        cfg.username.as_str()
    };
    let user_ok = ct_eq(&uname, expected_user.as_bytes());
    let pass_ok = ct_eq(&passwd, cfg.password.as_bytes());
    if !(user_ok && pass_ok) {
        let _ = client.write_all(&[RFC1929_VERSION, RFC1929_FAILURE]);
        let _ = client.flush();
        return Ok(None);
    }

    // 3. Connect to guest proxy.sock and complete NO AUTH greeting with guest.
    let mut guest = connect_guest_proxy_sock(&cfg.proxy_sock)?;
    let _ = guest.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = guest.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    guest.write_all(&[SOCKS_VERSION, 0x01, AUTH_NONE])?;
    guest.flush()?;

    let mut guest_reply = [0u8; 2];
    guest.read_exact(&mut guest_reply)?;
    if guest_reply != [SOCKS_VERSION, AUTH_NONE] {
        return Ok(None);
    }

    // 4. Confirm RFC 1929 auth success to the host client; both ends now expect CONNECT.
    client.write_all(&[RFC1929_VERSION, RFC1929_SUCCESS])?;
    client.flush()?;

    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = guest.set_read_timeout(None);
    let _ = guest.set_write_timeout(None);
    Ok(Some(guest))
}

fn handle_host_connection(
    mut client: TcpStream,
    cfg: Arc<ProxySidecarConfig>,
    _guard: ActiveConnGuard,
) {
    let guest = if cfg.password.is_empty() {
        // SOCKS5 is client-speaks-first; peek 1 byte so TCP health probes
        // (`is_proxy_listening`) that immediately close do not open a vsock
        // connection to the guest.
        let _ = client.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let mut probe = [0u8; 1];
        match client.peek(&mut probe) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let _ = client.set_read_timeout(None);
        match connect_guest_proxy_sock(&cfg.proxy_sock) {
            Ok(stream) => stream,
            Err(_) => return,
        }
    } else {
        match authenticate_and_connect_guest(&mut client, &cfg) {
            Ok(Some(stream)) => stream,
            Ok(None) | Err(_) => return,
        }
    };
    relay_tcp_unix(client, guest);
}

/// Host TCP-to-vsock (`proxy.sock`) SOCKS5 sidecar with optional RFC 1929 auth.
///
/// Stopping the VM drops this guard, which terminates the accept loop cleanly.
#[must_use = "dropping the guard stops the host SOCKS5 proxy listener"]
pub struct ProxyGuard {
    stop: Arc<AtomicBool>,
    local_addr: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl ProxyGuard {
    pub fn start(cfg: ProxySidecarConfig) -> Result<Self> {
        let bind_addr = SocketAddr::new(cfg.bind, cfg.port);
        if !cfg.bind.is_loopback() && cfg.password.is_empty() {
            eprintln!(
                "[sanpedro] warning: SOCKS5 proxy bound to non-loopback address {bind_addr} without authentication (set `[proxy] password` in project.toml)"
            );
        }
        let listener = TcpListener::bind(bind_addr)
            .with_context(|| format!("failed to bind host SOCKS5 proxy listener on {bind_addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("failed to query bound SOCKS5 proxy address")?;
        listener
            .set_nonblocking(true)
            .context("failed to set SOCKS5 proxy listener nonblocking")?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let cfg = Arc::new(cfg);
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = thread::Builder::new()
            .name("sanpedro-proxy".into())
            .spawn(move || {
                while !stop_clone.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                            if prev >= MAX_PROXY_CONNS {
                                active_conns.fetch_sub(1, Ordering::AcqRel);
                                drop(stream);
                                continue;
                            }
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_nodelay(true);
                            let guard = ActiveConnGuard(Arc::clone(&active_conns));
                            let cfg_conn = Arc::clone(&cfg);
                            if thread::Builder::new()
                                .name("sanpedro-proxy-conn".into())
                                .spawn(move || handle_host_connection(stream, cfg_conn, guard))
                                .is_err()
                            {
                                // `guard` dropped on spawn failure.
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25));
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .context("failed to spawn host SOCKS5 proxy thread")?;

        Ok(Self {
            stop,
            local_addr,
            thread: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use tempfile::tempdir;

    #[test]
    fn url_and_env_formatting_handles_auth_and_ipv6() {
        let plain = ProxyConfig {
            enabled: true,
            bind: "127.0.0.1".into(),
            port: 1081,
            username: String::new(),
            password: String::new(),
        };
        assert_eq!(proxy_display_url(&plain), "socks5h://127.0.0.1:1081");
        assert_eq!(proxy_url(&plain), "socks5h://127.0.0.1:1081");
        assert_eq!(
            render_proxy_env(&plain),
            "export ALL_PROXY=socks5h://127.0.0.1:1081\n\
             export HTTP_PROXY=socks5h://127.0.0.1:1081\n\
             export HTTPS_PROXY=socks5h://127.0.0.1:1081\n"
        );

        let authed = ProxyConfig {
            enabled: true,
            bind: "127.0.0.1".into(),
            port: 1082,
            username: "corp user".into(),
            password: "p@ss:word/1".into(),
        };
        assert_eq!(proxy_display_url(&authed), "socks5h://127.0.0.1:1082");
        assert_eq!(
            proxy_url(&authed),
            "socks5h://corp%20user:p%40ss%3Aword%2F1@127.0.0.1:1082"
        );

        let v6 = ProxyConfig {
            enabled: true,
            bind: "::1".into(),
            port: 1083,
            username: String::new(),
            password: String::new(),
        };
        assert_eq!(proxy_url(&v6), "socks5h://[::1]:1083");
        assert_eq!(
            render_proxy_env(&v6),
            "export ALL_PROXY='socks5h://[::1]:1083'\n\
             export HTTP_PROXY='socks5h://[::1]:1083'\n\
             export HTTPS_PROXY='socks5h://[::1]:1083'\n"
        );
    }

    #[test]
    fn proxy_guard_relays_no_auth_and_stops_cleanly_on_drop() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("proxy.sock");
        let guest_listener = UnixListener::bind(&sock_path).unwrap();

        let guest_thread = thread::spawn(move || {
            let (mut conn, _) = guest_listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"ping-via-proxy");
            conn.write_all(b"pong-from-guest").unwrap();
            let _ = conn.shutdown(Shutdown::Write);
        });

        let guard = ProxyGuard::start(ProxySidecarConfig {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            proxy_sock: sock_path,
            username: String::new(),
            password: String::new(),
        })
        .unwrap();
        let port = guard.local_addr().port();
        assert!(is_proxy_listening("127.0.0.1", port));

        let mut client = TcpStream::connect(guard.local_addr()).unwrap();
        client.write_all(b"ping-via-proxy").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, b"pong-from-guest");

        guest_thread.join().unwrap();
        drop(guard);
        // Sibling parallel tests may hold a forked pre-exec FD momentarily until CLOEXEC runs.
        let deadline = Instant::now() + Duration::from_secs(1);
        while is_proxy_listening("127.0.0.1", port) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!is_proxy_listening("127.0.0.1", port));
    }

    #[test]
    fn proxy_guard_enforces_rfc1929_auth_and_rewrites_guest_greeting() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("proxy.sock");
        let guest_listener = UnixListener::bind(&sock_path).unwrap();

        // Guest only expects a single connection (after valid auth!) with NO AUTH greeting.
        let guest_thread = thread::spawn(move || {
            let (mut conn, _) = guest_listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            conn.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            conn.write_all(&[0x05, 0x00]).unwrap();

            let mut payload = [0u8; 7];
            conn.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"CONNECT");
            conn.write_all(b"OK").unwrap();
            let _ = conn.shutdown(Shutdown::Write);
        });

        let guard = ProxyGuard::start(ProxySidecarConfig {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            proxy_sock: sock_path,
            username: "alice".into(),
            password: "secret".into(),
        })
        .unwrap();

        // 1. Client offering only NO AUTH is rejected before touching guest.
        {
            let mut c = TcpStream::connect(guard.local_addr()).unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut rep = [0u8; 2];
            c.read_exact(&mut rep).unwrap();
            assert_eq!(rep, [0x05, AUTH_NO_ACCEPTABLE]);
        }

        // 2. Client with wrong password is rejected before touching guest.
        {
            let mut c = TcpStream::connect(guard.local_addr()).unwrap();
            c.write_all(&[0x05, 0x02, 0x00, 0x02]).unwrap();
            let mut rep = [0u8; 2];
            c.read_exact(&mut rep).unwrap();
            assert_eq!(rep, [0x05, AUTH_USERPASS]);

            let mut auth = vec![0x01, 5];
            auth.extend_from_slice(b"alice");
            auth.push(5);
            auth.extend_from_slice(b"wrong");
            c.write_all(&auth).unwrap();
            let mut auth_rep = [0u8; 2];
            c.read_exact(&mut auth_rep).unwrap();
            assert_eq!(auth_rep, [0x01, RFC1929_FAILURE]);
        }

        // 3. Client with valid credentials succeeds and relays through guest.
        {
            let mut c = TcpStream::connect(guard.local_addr()).unwrap();
            c.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut rep = [0u8; 2];
            c.read_exact(&mut rep).unwrap();
            assert_eq!(rep, [0x05, AUTH_USERPASS]);

            let mut auth = vec![0x01, 5];
            auth.extend_from_slice(b"alice");
            auth.push(6);
            auth.extend_from_slice(b"secret");
            c.write_all(&auth).unwrap();
            let mut auth_rep = [0u8; 2];
            c.read_exact(&mut auth_rep).unwrap();
            assert_eq!(auth_rep, [0x01, RFC1929_SUCCESS]);

            c.write_all(b"CONNECT").unwrap();
            c.shutdown(Shutdown::Write).unwrap();
            let mut out = Vec::new();
            c.read_to_end(&mut out).unwrap();
            assert_eq!(out, b"OK");
        }

        guest_thread.join().unwrap();
        drop(guard);
    }
}
