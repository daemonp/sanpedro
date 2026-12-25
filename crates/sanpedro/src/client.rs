use anyhow::{Context, Result, anyhow, bail};
use sanpedro_proto::codec::{decode_b64, encode_b64, read_frame, write_frame};
use sanpedro_proto::rpc::{ClientMessage, PtySize, ServerMessage, ServiceAction};
use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static WINCH_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigwinch(_: libc::c_int) {
    WINCH_FLAG.store(true, Ordering::SeqCst);
}

pub fn is_stdin_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

pub fn is_stdout_tty() -> bool {
    unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
}

struct TerminalRawGuard {
    orig: libc::termios,
}

impl TerminalRawGuard {
    fn enter() -> Result<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut orig) } != 0 {
            return Err(io::Error::last_os_error()).context("tcgetattr failed");
        }
        let mut raw = orig;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error()).context("tcsetattr raw failed");
        }
        Ok(Self { orig })
    }
}

impl Drop for TerminalRawGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
        }
    }
}

fn query_tty_size() -> PtySize {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0
        && ws.ws_col > 0
        && ws.ws_row > 0
    {
        PtySize {
            cols: ws.ws_col,
            rows: ws.ws_row,
        }
    } else {
        PtySize { cols: 80, rows: 24 }
    }
}

fn apply_socket_timeout(stream: &UnixStream, timeout: Option<Duration>) -> Result<()> {
    stream
        .set_read_timeout(timeout)
        .context("failed to set control socket read timeout")?;
    stream
        .set_write_timeout(timeout)
        .context("failed to set control socket write timeout")?;
    Ok(())
}

fn sockaddr_un_for(sock_path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = sock_path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid unix socket path",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // SAFETY: `bytes.len() < addr.sun_path.len()` was checked above and `addr`
    // is zero-initialized, so `sun_path` stays NUL-terminated.
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            bytes.len(),
        );
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    Ok((addr, addr_len))
}

fn connect_unix_with_timeout(sock_path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let (addr, addr_len) = sockaddr_un_for(sock_path)?;
    // SAFETY: creates a standalone non-blocking, close-on-exec AF_UNIX socket.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is newly created and exclusively owned here.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned_fd.as_raw_fd();
    let deadline = Instant::now() + timeout;

    loop {
        // SAFETY: `fd` is open and `addr` holds a valid `sockaddr_un` of length `addr_len`.
        let rc = unsafe {
            libc::connect(
                fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out connecting to unix socket",
                    ));
                }
            }
            // On Linux, AF_UNIX stream `connect()` returns EAGAIN (not
            // EINPROGRESS) when the listener's backlog is full. A blocking
            // connect would wait indefinitely until the listener drains it.
            Some(libc::EAGAIN) => {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for unix socket backlog",
                    ));
                };
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for unix socket backlog",
                    ));
                }
                thread::sleep(remaining.min(Duration::from_millis(20)));
            }
            Some(libc::EINPROGRESS) => {
                loop {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out connecting to unix socket",
                        ));
                    };
                    let timeout_ms =
                        remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: `pfd` points to a valid single `pollfd`.
                    let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                    if poll_rc == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out connecting to unix socket",
                        ));
                    }
                    if poll_rc < 0 {
                        let poll_err = io::Error::last_os_error();
                        if poll_err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        return Err(poll_err);
                    }
                    break;
                }
                let mut so_error: libc::c_int = 0;
                let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: `so_error` and `opt_len` match the expected SOL_SOCKET/SO_ERROR buffer.
                let gs_rc = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut so_error as *mut libc::c_int).cast(),
                        &mut opt_len,
                    )
                };
                if gs_rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                if so_error != 0 {
                    return Err(io::Error::from_raw_os_error(so_error));
                }
                break;
            }
            _ => return Err(err),
        }
    }

    let stream = UnixStream::from(owned_fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

pub struct AgentClient {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl AgentClient {
    /// Connect with no read/write timeout.
    ///
    /// [`Self::exec_piped`] and [`Self::exec_pty`] must use this. A short
    /// timeout would cut a quiet interactive session.
    pub fn connect(sock_path: &Path) -> Result<Self> {
        Self::connect_bounded(sock_path, None)
    }

    /// Connect and bound control-plane connect, read, and write operations.
    pub fn connect_with_timeout(sock_path: &Path, timeout: Duration) -> Result<Self> {
        Self::connect_bounded(sock_path, Some(timeout))
    }

    fn connect_bounded(sock_path: &Path, timeout: Option<Duration>) -> Result<Self> {
        let stream = match timeout {
            Some(dur) => connect_unix_with_timeout(sock_path, dur),
            None => UnixStream::connect(sock_path),
        }
        .with_context(|| format!("failed to connect to {}", sock_path.display()))?;
        apply_socket_timeout(&stream, timeout)?;
        let reader_stream = stream.try_clone()?;
        apply_socket_timeout(&reader_stream, timeout)?;
        Ok(Self {
            reader: BufReader::new(reader_stream),
            writer: stream,
        })
    }

    pub fn request(&mut self, msg: &ClientMessage) -> Result<ServerMessage> {
        write_frame(&mut self.writer, msg)?;
        let resp: ServerMessage = read_frame(&mut self.reader)?
            .ok_or_else(|| anyhow!("guest agent closed connection unexpectedly"))?;
        if let ServerMessage::Error { message } = resp {
            bail!("guest agent error: {message}");
        }
        Ok(resp)
    }

    pub fn ping(&mut self) -> Result<u64> {
        match self.request(&ClientMessage::Ping)? {
            ServerMessage::Pong { uptime_secs } => Ok(uptime_secs),
            other => bail!("unexpected ping response: {other:?}"),
        }
    }

    pub fn status(&mut self) -> Result<ServerMessage> {
        self.request(&ClientMessage::Status)
    }

    pub fn shutdown(&mut self, timeout_ms: u64) -> Result<()> {
        let _ = self.request(&ClientMessage::Shutdown { timeout_ms })?;
        Ok(())
    }

    pub fn launch_gui(
        &mut self,
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        log_name: String,
    ) -> Result<(u32, String)> {
        match self.request(&ClientMessage::LaunchGui {
            argv,
            cwd,
            env,
            log_name,
        })? {
            ServerMessage::GuiLaunched { pid, log_path } => Ok((pid, log_path)),
            other => bail!("unexpected launch_gui response: {other:?}"),
        }
    }

    pub fn service(&mut self, name: &str, action: ServiceAction) -> Result<ServerMessage> {
        self.request(&ClientMessage::Service {
            name: name.to_string(),
            action,
        })
    }

    /// Run a non-interactive command inside the guest without forwarding host
    /// stdin/stdout, returning its exit code and captured stderr.
    pub fn exec_quiet(
        self,
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
    ) -> Result<(i32, String)> {
        let (code, _stdout, stderr) = self.exec_capture(argv, cwd, env)?;
        Ok((code, stderr))
    }

    /// Run a non-interactive command inside the guest without touching host
    /// stdin/stdout, returning `(exit_code, stdout, stderr)`.
    pub fn exec_capture(
        mut self,
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
    ) -> Result<(i32, String, String)> {
        write_frame(
            &mut self.writer,
            &ClientMessage::Exec {
                argv,
                cwd,
                env,
                pty: None,
            },
        )?;
        write_frame(&mut self.writer, &ClientMessage::StdinEof)?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;
        while let Some(msg) = read_frame::<_, ServerMessage>(&mut self.reader)? {
            match msg {
                ServerMessage::Stdout { data_b64 } => {
                    let bytes = decode_b64(&data_b64)?;
                    stdout.extend_from_slice(&bytes);
                }
                ServerMessage::Stderr { data_b64 } => {
                    let bytes = decode_b64(&data_b64)?;
                    stderr.extend_from_slice(&bytes);
                }
                ServerMessage::Exit { code } => {
                    exit_code = Some(code);
                    break;
                }
                ServerMessage::Error { message } => {
                    bail!("guest exec error: {message}");
                }
                _ => {}
            }
        }
        let exit_code =
            exit_code.context("guest agent disconnected before reporting process exit")?;
        Ok((
            exit_code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        ))
    }

    pub fn exec_piped(
        mut self,
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
    ) -> Result<i32> {
        write_frame(
            &mut self.writer,
            &ClientMessage::Exec {
                argv,
                cwd,
                env,
                pty: None,
            },
        )?;

        let writer = Arc::new(Mutex::new(self.writer));
        let w_stdin = Arc::clone(&writer);
        let stdin_closed = Arc::new(AtomicBool::new(false));
        let stdin_closed_bg = Arc::clone(&stdin_closed);

        thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 8192];
            loop {
                if stdin_closed_bg.load(Ordering::Relaxed) {
                    break;
                }
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let mut w = w_stdin.lock().unwrap();
                        let _ = write_frame(&mut *w, &ClientMessage::StdinEof);
                        break;
                    }
                    Ok(n) => {
                        let mut w = w_stdin.lock().unwrap();
                        if write_frame(
                            &mut *w,
                            &ClientMessage::Stdin {
                                data_b64: encode_b64(&buf[..n]),
                            },
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        let mut exit_code: Option<i32> = None;
        while let Some(msg) = read_frame::<_, ServerMessage>(&mut self.reader)? {
            match msg {
                ServerMessage::Stdout { data_b64 } => {
                    let bytes = decode_b64(&data_b64)?;
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                }
                ServerMessage::Stderr { data_b64 } => {
                    let bytes = decode_b64(&data_b64)?;
                    stderr.write_all(&bytes)?;
                    stderr.flush()?;
                }
                ServerMessage::Exit { code } => {
                    exit_code = Some(code);
                    break;
                }
                ServerMessage::Error { message } => {
                    stdin_closed.store(true, Ordering::Relaxed);
                    bail!("guest exec error: {message}");
                }
                _ => {}
            }
        }
        stdin_closed.store(true, Ordering::Relaxed);
        exit_code.context("guest agent disconnected before reporting process exit")
    }

    pub fn exec_pty(
        mut self,
        argv: Vec<String>,
        cwd: Option<String>,
        mut env: BTreeMap<String, String>,
    ) -> Result<i32> {
        struct PtySessionCleanup {
            done: Arc<AtomicBool>,
            winch_thread: Option<thread::JoinHandle<()>>,
            prev_sigwinch: libc::sighandler_t,
        }
        impl Drop for PtySessionCleanup {
            fn drop(&mut self) {
                self.done.store(true, Ordering::Relaxed);
                if let Some(handle) = self.winch_thread.take() {
                    let _ = handle.join();
                }
                unsafe {
                    let _ = libc::signal(libc::SIGWINCH, self.prev_sigwinch);
                }
            }
        }

        if !env.contains_key("TERM")
            && let Ok(term) = std::env::var("TERM")
        {
            env.insert("TERM".into(), term);
        }
        let initial_size = query_tty_size();
        let _raw_guard = TerminalRawGuard::enter()?;

        WINCH_FLAG.store(false, Ordering::SeqCst);
        let prev_sigwinch = unsafe {
            libc::signal(
                libc::SIGWINCH,
                handle_sigwinch as *const () as libc::sighandler_t,
            )
        };

        write_frame(
            &mut self.writer,
            &ClientMessage::Exec {
                argv,
                cwd,
                env,
                pty: Some(initial_size),
            },
        )?;

        let writer = Arc::new(Mutex::new(self.writer));
        let done = Arc::new(AtomicBool::new(false));

        let w_winch = Arc::clone(&writer);
        let done_winch = Arc::clone(&done);
        let t_winch = thread::spawn(move || {
            while !done_winch.load(Ordering::Relaxed) {
                if WINCH_FLAG.swap(false, Ordering::SeqCst) {
                    let sz = query_tty_size();
                    let mut w = w_winch.lock().unwrap();
                    let _ = write_frame(
                        &mut *w,
                        &ClientMessage::Resize {
                            cols: sz.cols,
                            rows: sz.rows,
                        },
                    );
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let _cleanup = PtySessionCleanup {
            done: Arc::clone(&done),
            winch_thread: Some(t_winch),
            prev_sigwinch,
        };

        let w_stdin = Arc::clone(&writer);
        let done_stdin = Arc::clone(&done);
        thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 4096];
            while !done_stdin.load(Ordering::Relaxed) {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let mut w = w_stdin.lock().unwrap();
                        let _ = write_frame(&mut *w, &ClientMessage::StdinEof);
                        break;
                    }
                    Ok(n) => {
                        let mut w = w_stdin.lock().unwrap();
                        if write_frame(
                            &mut *w,
                            &ClientMessage::Stdin {
                                data_b64: encode_b64(&buf[..n]),
                            },
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let mut stdout = io::stdout();
        let mut exit_code: Option<i32> = None;
        while let Some(msg) = read_frame::<_, ServerMessage>(&mut self.reader)? {
            match msg {
                ServerMessage::Stdout { data_b64 } | ServerMessage::Stderr { data_b64 } => {
                    let bytes = decode_b64(&data_b64)?;
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                }
                ServerMessage::Exit { code } => {
                    exit_code = Some(code);
                    break;
                }
                ServerMessage::Error { message } => {
                    bail!("guest pty exec error: {message}");
                }
                _ => {}
            }
        }
        exit_code.context("guest agent disconnected before reporting process exit")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanpedro_proto::codec::{read_frame, write_frame};
    use sanpedro_proto::rpc::{ClientMessage, ServerMessage};
    use std::io::BufReader;
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    fn serve_once(
        sock: &std::path::Path,
        reply: impl FnOnce(ClientMessage) -> Option<ServerMessage> + Send + 'static,
    ) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(sock).unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let msg: ClientMessage = read_frame(&mut reader).unwrap().unwrap();
            if let Some(resp) = reply(msg) {
                write_frame(stream, &resp).unwrap();
            }
        })
    }

    #[test]
    fn ping_returns_agent_uptime() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let server = serve_once(&sock, |msg| {
            assert!(matches!(msg, ClientMessage::Ping));
            Some(ServerMessage::Pong { uptime_secs: 7 })
        });

        let mut client = AgentClient::connect(&sock).unwrap();
        assert_eq!(client.ping().unwrap(), 7);
        server.join().unwrap();
    }

    #[test]
    fn agent_error_frame_surfaces_the_message() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let server = serve_once(&sock, |_| {
            Some(ServerMessage::Error {
                message: "disk full".into(),
            })
        });

        let err = AgentClient::connect(&sock).unwrap().status().unwrap_err();
        assert!(err.to_string().contains("disk full"), "{err}");
        server.join().unwrap();
    }

    #[test]
    fn unexpected_ping_reply_is_an_error() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let server = serve_once(&sock, |_| Some(ServerMessage::Ack));

        let err = AgentClient::connect(&sock).unwrap().ping().unwrap_err();
        assert!(err.to_string().contains("unexpected"), "{err}");
        server.join().unwrap();
    }

    #[test]
    fn closed_agent_connection_is_an_error() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let server = serve_once(&sock, |_| None);

        let err = AgentClient::connect(&sock).unwrap().ping().unwrap_err();
        assert!(err.to_string().contains("closed"), "{err}");
        server.join().unwrap();
    }

    #[test]
    fn shutdown_sends_timeout_and_accepts_ack() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let server = serve_once(&sock, |msg| {
            assert_eq!(msg, ClientMessage::Shutdown { timeout_ms: 5000 });
            Some(ServerMessage::Ack)
        });

        AgentClient::connect(&sock).unwrap().shutdown(5000).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn connect_with_timeout_ping_does_not_wait_out_a_silent_peer() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(1500));
            let _ = write_frame(&mut stream, &ServerMessage::Pong { uptime_secs: 1 });
        });

        let timeout = Duration::from_millis(200);
        let started = Instant::now();
        let result = AgentClient::connect_with_timeout(&sock, timeout)
            .unwrap()
            .ping();
        let elapsed = started.elapsed();

        let err = result.expect_err("a peer that accepts and sleeps must not complete ping");
        assert!(
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io_err| {
                        matches!(
                            io_err.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        )
                    })
            }),
            "expected a socket timeout, got {err:#}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "ping waited {elapsed:?}, past the {timeout:?} control timeout"
        );
        server.join().unwrap();
    }

    #[test]
    fn connect_with_timeout_does_not_hang_on_full_backlog() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let (addr, addr_len) = sockaddr_un_for(&sock).unwrap();

        let raw_fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(raw_fd >= 0);
        let listener = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        assert_eq!(
            unsafe {
                libc::bind(
                    listener.as_raw_fd(),
                    (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                    addr_len,
                )
            },
            0
        );
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);

        // Fill the listen backlog without calling accept().
        let mut fillers = Vec::new();
        let mut saw_eagain = false;
        for _ in 0..32 {
            let cfd = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(cfd >= 0);
            let client = unsafe { OwnedFd::from_raw_fd(cfd) };
            let rc = unsafe {
                libc::connect(
                    client.as_raw_fd(),
                    (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                    addr_len,
                )
            };
            if rc == 0 {
                fillers.push(client);
            } else {
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN)
                );
                saw_eagain = true;
                break;
            }
        }
        assert!(saw_eagain, "failed to saturate unix socket listen backlog");

        let timeout = Duration::from_millis(120);
        let started = Instant::now();
        let err = match AgentClient::connect_with_timeout(&sock, timeout) {
            Ok(_) => panic!("connect must time out when backlog is full"),
            Err(err) => err,
        };
        let elapsed = started.elapsed();

        assert!(
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .is_some_and(|io_err| io_err.kind() == io::ErrorKind::TimedOut)
            }),
            "expected TimedOut, got {err:#}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "connect waited {elapsed:?}, past the {timeout:?} timeout"
        );
        drop(fillers);
        drop(listener);
    }
}
