use crate::exec::{handle_exec_piped, handle_exec_pty};
use crate::reaper::child_reaper;
use crate::service::{
    AgentState, handle_launch_gui, handle_service, handle_shutdown, snapshot_status,
};
use sanpedro_proto::boot::BootConfig;
use sanpedro_proto::codec::{read_frame, write_frame};
use sanpedro_proto::rpc::{ClientMessage, ServerMessage};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;

// libc 0.2.192 exports `AF_VSOCK` for gnu but not musl, and does not export
// `SOCK_CLOEXEC` for either linux target. On Linux `SOCK_CLOEXEC` equals `O_CLOEXEC`.
#[cfg(target_env = "musl")]
const AF_VSOCK: libc::c_int = 40;
#[cfg(not(target_env = "musl"))]
const AF_VSOCK: libc::c_int = libc::AF_VSOCK;
const SOCK_CLOEXEC: libc::c_int = libc::O_CLOEXEC;

pub struct AgentRuntime {
    pub boot: BootConfig,
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub display_ready: bool,
    pub is_test_mode: bool,
    pub state: Mutex<AgentState>,
}

impl AgentRuntime {
    pub fn new(
        boot: BootConfig,
        runtime_dir: PathBuf,
        state_dir: PathBuf,
        display_ready: bool,
        is_test_mode: bool,
    ) -> Self {
        Self {
            boot,
            runtime_dir,
            state_dir,
            display_ready,
            is_test_mode,
            state: Mutex::new(AgentState::new()),
        }
    }

    pub fn set_helper_pids(&self, pids: Vec<u32>) {
        let mut st = self.state.lock().unwrap();
        st.helper_pids = pids;
    }

    #[allow(dead_code)]
    pub fn add_helper_pid(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.lock().unwrap();
        st.helper_pids.push(pid);
    }
}

pub fn handle_stream<R, W>(reader: R, writer: W, rt: Arc<AgentRuntime>)
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let mut buf_reader = BufReader::new(reader);
    let writer = Arc::new(Mutex::new(writer));

    while let Ok(Some(msg)) = read_frame::<_, ClientMessage>(&mut buf_reader) {
        match msg {
            ClientMessage::Ping => {
                let uptime_secs = rt.state.lock().unwrap().boot_time.elapsed().as_secs();
                let mut w = writer.lock().unwrap();
                if write_frame(&mut *w, &ServerMessage::Pong { uptime_secs }).is_err() {
                    break;
                }
            }
            ClientMessage::Status => {
                let report = snapshot_status(&rt.state, rt.boot.display.as_str(), rt.display_ready);
                let mut w = writer.lock().unwrap();
                if write_frame(&mut *w, &report).is_err() {
                    break;
                }
            }
            ClientMessage::Exec {
                argv,
                cwd,
                env,
                pty,
            } => {
                let result = match pty {
                    Some(size) => handle_exec_pty(
                        &rt.boot,
                        &rt.runtime_dir,
                        &argv,
                        cwd.as_deref(),
                        &env,
                        size,
                        buf_reader,
                        Arc::clone(&writer),
                    ),
                    None => handle_exec_piped(
                        &rt.boot,
                        &rt.runtime_dir,
                        &argv,
                        cwd.as_deref(),
                        &env,
                        buf_reader,
                        Arc::clone(&writer),
                    ),
                };
                if let Err(err) = result {
                    let mut w = writer.lock().unwrap();
                    let _ = write_frame(
                        &mut *w,
                        &ServerMessage::Error {
                            message: format!("exec session failed: {err}"),
                        },
                    );
                }
                return;
            }
            ClientMessage::LaunchGui {
                argv,
                cwd,
                env,
                log_name,
            } => {
                let reply = handle_launch_gui(
                    &rt.state,
                    &rt.boot,
                    &rt.runtime_dir,
                    &rt.state_dir,
                    &argv,
                    cwd.as_deref(),
                    &env,
                    &log_name,
                );
                let mut w = writer.lock().unwrap();
                if write_frame(&mut *w, &reply).is_err() {
                    break;
                }
            }
            ClientMessage::Service { name, action } => {
                let reply = handle_service(
                    &rt.state,
                    &rt.boot,
                    &rt.runtime_dir,
                    &rt.state_dir,
                    name,
                    action,
                );
                let mut w = writer.lock().unwrap();
                if write_frame(&mut *w, &reply).is_err() {
                    break;
                }
            }
            ClientMessage::Shutdown { timeout_ms } => {
                {
                    let mut w = writer.lock().unwrap();
                    let _ = write_frame(&mut *w, &ServerMessage::Ack);
                }
                handle_shutdown(&rt.state, timeout_ms, rt.is_test_mode);
                return;
            }
            ClientMessage::Stdin { .. }
            | ClientMessage::StdinEof
            | ClientMessage::Resize { .. }
            | ClientMessage::Signal { .. } => {
                let mut w = writer.lock().unwrap();
                let _ = write_frame(
                    &mut *w,
                    &ServerMessage::Error {
                        message: "unexpected stream frame outside exec session".into(),
                    },
                );
            }
        }
    }
}

pub fn serve_unix_listener(listener: UnixListener, rt: Arc<AgentRuntime>) -> io::Result<()> {
    for stream in listener.incoming() {
        let stream = stream?;
        let read_half = stream.try_clone()?;
        let rt_c = Arc::clone(&rt);
        thread::spawn(move || handle_stream(read_half, stream, rt_c));
        if rt
            .state
            .lock()
            .unwrap()
            .shutdown_requested
            .load(Ordering::SeqCst)
        {
            break;
        }
    }
    Ok(())
}

fn close_fd(fd: RawFd) {
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
}

pub fn serve_vsock(port: u32, rt: Arc<AgentRuntime>) -> io::Result<()> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = AF_VSOCK as libc::sa_family_t;
    addr.svm_port = port;
    addr.svm_cid = libc::VMADDR_CID_ANY;

    let rc = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        close_fd(fd);
        return Err(err);
    }

    if unsafe { libc::listen(fd, 64) } < 0 {
        let err = io::Error::last_os_error();
        close_fd(fd);
        return Err(err);
    }

    // Own every waitpid(-1). Detached GUI apps, services, and grandchildren
    // reparented onto PID 1 are collected by this thread, never via Child::wait.
    let _ = child_reaper();

    loop {
        let client_fd: RawFd =
            unsafe { libc::accept4(fd, std::ptr::null_mut(), std::ptr::null_mut(), SOCK_CLOEXEC) };
        if client_fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            close_fd(fd);
            return Err(err);
        }

        let dup_fd = unsafe { libc::fcntl(client_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            close_fd(client_fd);
            continue;
        }

        let reader = unsafe { File::from_raw_fd(client_fd) };
        let writer = unsafe { File::from_raw_fd(dup_fd) };
        let rt_c = Arc::clone(&rt);
        thread::spawn(move || handle_stream(reader, writer, rt_c));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanpedro_proto::boot::{BootConfig, DisplayMode, NetMode};
    use sanpedro_proto::codec::{decode_b64, read_frame, write_frame};
    use sanpedro_proto::rpc::{ClientMessage, PtySize, ServerMessage, ServiceAction};
    use std::collections::BTreeMap;
    use std::io::BufReader;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use tempfile::tempdir;

    fn spawn_test_server() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let boot = BootConfig {
            project_name: "test".into(),
            hostname: "sanpedro-test".into(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            display: DisplayMode::None,
            net: NetMode::Tsi,
            net_config: None,
            clipboard: false,
            pipewire: false,
            socks5_proxy: false,
            notifications: false,
            warp_enabled: false,
            fido2: false,
            opencode_port: None,
            title_prefix: "[test] ".into(),
            nameservers: vec![],
            env: BTreeMap::new(),
            mounts: vec![],
        };
        let rt = Arc::new(AgentRuntime::new(
            boot,
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            false,
            true,
        ));
        std::thread::spawn(move || {
            let _ = serve_unix_listener(listener, rt);
        });
        (dir, sock)
    }

    #[test]
    fn ping_and_status_work() {
        let (_dir, sock) = spawn_test_server();
        let stream = UnixStream::connect(&sock).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        write_frame(&mut writer, &ClientMessage::Ping).unwrap();
        let pong: ServerMessage = read_frame(&mut reader).unwrap().unwrap();
        assert!(matches!(pong, ServerMessage::Pong { .. }));

        write_frame(&mut writer, &ClientMessage::Status).unwrap();
        let status: ServerMessage = read_frame(&mut reader).unwrap().unwrap();
        assert!(matches!(status, ServerMessage::StatusReport { .. }));
    }

    #[test]
    fn exec_piped_captures_stdout_stderr_and_exit_code() {
        let (_dir, sock) = spawn_test_server();
        let stream = UnixStream::connect(&sock).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        write_frame(
            &mut writer,
            &ClientMessage::Exec {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo out-line; echo err-line >&2; exit 7".into(),
                ],
                cwd: Some("/tmp".into()),
                env: BTreeMap::new(),
                pty: None,
            },
        )
        .unwrap();
        write_frame(&mut writer, &ClientMessage::StdinEof).unwrap();

        let mut out = String::new();
        let mut err = String::new();
        let mut exit_code = None;
        while let Some(msg) = read_frame::<_, ServerMessage>(&mut reader).unwrap() {
            match msg {
                ServerMessage::Stdout { data_b64 } => {
                    out.push_str(&String::from_utf8_lossy(&decode_b64(&data_b64).unwrap()));
                }
                ServerMessage::Stderr { data_b64 } => {
                    err.push_str(&String::from_utf8_lossy(&decode_b64(&data_b64).unwrap()));
                }
                ServerMessage::Exit { code } => {
                    exit_code = Some(code);
                    break;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert_eq!(out.trim(), "out-line");
        assert_eq!(err.trim(), "err-line");
        assert_eq!(exit_code, Some(7));
    }

    #[test]
    fn exec_piped_returns_exit_without_stdin_eof() {
        let (_dir, sock) = spawn_test_server();
        let stream = UnixStream::connect(&sock).unwrap();
        // Host stdin stays open. Exit must not wait for StdinEof.
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        write_frame(
            &mut writer,
            &ClientMessage::Exec {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo done; exit 3".into()],
                cwd: Some("/tmp".into()),
                env: BTreeMap::new(),
                pty: None,
            },
        )
        .unwrap();

        let started = std::time::Instant::now();
        let exit_code = loop {
            if started.elapsed() >= std::time::Duration::from_secs(2) {
                panic!("Exit did not arrive within 2s");
            }
            match read_frame::<_, ServerMessage>(&mut reader) {
                Ok(Some(ServerMessage::Exit { code })) => break code,
                Ok(Some(ServerMessage::Stdout { .. } | ServerMessage::Stderr { .. })) => {}
                Ok(Some(other)) => panic!("unexpected frame: {other:?}"),
                Ok(None) => panic!("connection closed before Exit"),
                Err(err) => panic!(
                    "failed waiting for Exit after {:?}: {err}",
                    started.elapsed()
                ),
            }
        };
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "Exit took {:?}",
            started.elapsed()
        );
        assert_eq!(exit_code, 3);
    }

    #[test]
    fn exec_pty_runs_interactive_command_and_resizes() {
        let (_dir, sock) = spawn_test_server();
        let stream = UnixStream::connect(&sock).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        write_frame(
            &mut writer,
            &ClientMessage::Exec {
                argv: vec!["/bin/sh".into(), "-c".into(), "tty; echo pty-ok".into()],
                cwd: Some("/tmp".into()),
                env: BTreeMap::new(),
                pty: Some(PtySize {
                    cols: 100,
                    rows: 30,
                }),
            },
        )
        .unwrap();
        write_frame(
            &mut writer,
            &ClientMessage::Resize {
                cols: 120,
                rows: 40,
            },
        )
        .unwrap();

        let mut out = String::new();
        let mut exit_code = None;
        while let Some(msg) = read_frame::<_, ServerMessage>(&mut reader).unwrap() {
            match msg {
                ServerMessage::Stdout { data_b64 } => {
                    out.push_str(&String::from_utf8_lossy(&decode_b64(&data_b64).unwrap()));
                }
                ServerMessage::Exit { code } => {
                    exit_code = Some(code);
                    break;
                }
                _ => {}
            }
        }
        assert!(out.contains("/dev/pts/"), "expected pty path in {out:?}");
        assert!(out.contains("pty-ok"), "expected pty-ok in {out:?}");
        assert_eq!(exit_code, Some(0));
    }

    #[test]
    fn service_lifecycle_start_status_logs_stop() {
        let (dir, sock) = spawn_test_server();
        let log_path = dir.path().join("svc.log").to_string_lossy().into_owned();

        let call = |msg: ClientMessage| -> ServerMessage {
            let stream = UnixStream::connect(&sock).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            write_frame(&mut writer, &msg).unwrap();
            read_frame(&mut reader).unwrap().unwrap()
        };

        // `/usr/bin/echo` is a separate process that flushes on exit. Bash's
        // builtin echo fully buffers when stdout is a file, so
        // `echo svc-started; sleep 30` would not reach the log until the shell exits.
        let start = call(ClientMessage::Service {
            name: "demo".into(),
            action: ServiceAction::Start {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "/usr/bin/echo svc-started; sleep 30".into(),
                ],
                cwd: "/tmp".into(),
                env: BTreeMap::new(),
                log_path,
                port: Some(4101),
            },
        });
        assert!(matches!(
            start,
            ServerMessage::ServiceReply {
                running: true,
                port: Some(4101),
                ..
            }
        ));

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut logs = call(ClientMessage::Service {
            name: "demo".into(),
            action: ServiceAction::Logs { tail_lines: 10 },
        });
        while std::time::Instant::now() < deadline {
            if let ServerMessage::ServiceReply {
                logs: Some(text), ..
            } = &logs
                && text.contains("svc-started")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            logs = call(ClientMessage::Service {
                name: "demo".into(),
                action: ServiceAction::Logs { tail_lines: 10 },
            });
        }
        match logs {
            ServerMessage::ServiceReply {
                logs: Some(text), ..
            } => {
                assert!(text.contains("svc-started"), "logs were {text:?}");
            }
            other => panic!("unexpected logs reply: {other:?}"),
        }

        let stop = call(ClientMessage::Service {
            name: "demo".into(),
            action: ServiceAction::Stop,
        });
        assert!(matches!(
            stop,
            ServerMessage::ServiceReply { running: false, .. }
        ));
    }

    #[test]
    fn launch_gui_records_job_and_log_path() {
        let (_dir, sock) = spawn_test_server();
        let stream = UnixStream::connect(&sock).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        write_frame(
            &mut writer,
            &ClientMessage::LaunchGui {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo gui-ok".into()],
                cwd: Some("/tmp".into()),
                env: BTreeMap::new(),
                log_name: "demo-gui".into(),
            },
        )
        .unwrap();

        let reply: ServerMessage = read_frame(&mut reader).unwrap().unwrap();
        match reply {
            ServerMessage::GuiLaunched { pid, log_path } => {
                assert!(pid > 0);
                assert!(
                    log_path.ends_with("demo-gui.log"),
                    "log path was {log_path}"
                );
            }
            other => panic!("unexpected launch reply: {other:?}"),
        }
    }

    #[test]
    fn shutdown_in_test_mode_acks_without_exiting_process() {
        let (_dir, sock) = spawn_test_server();
        let stream = UnixStream::connect(&sock).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        write_frame(&mut writer, &ClientMessage::Shutdown { timeout_ms: 20 }).unwrap();
        let ack: ServerMessage = read_frame(&mut reader).unwrap().unwrap();
        assert!(matches!(ack, ServerMessage::Ack));
    }
}
