use crate::boot::{detach_session, drop_privileges_and_chdir, open_safe_log_file};
use crate::exec::build_child_env;
use crate::mounts::ensure_no_symlink_components;
use crate::reaper::child_reaper;
use sanpedro_proto::boot::BootConfig;
use sanpedro_proto::rpc::{JobInfo, ServerMessage, ServiceAction, ServiceStatus};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

const LOG_TAIL_MAX_BYTES: u64 = 256 * 1024;

pub struct ManagedService {
    pub pid: u32,
    pub port: Option<u16>,
    pub log_path: PathBuf,
    exit_rx: Receiver<i32>,
    exited: bool,
}

pub struct JobRecord {
    pub pid: u32,
    pub command: String,
}

pub struct AgentState {
    pub boot_time: Instant,
    pub active_jobs: HashMap<u32, JobRecord>,
    pub services: HashMap<String, ManagedService>,
    pub helper_pids: Vec<u32>,
    pub shutdown_requested: AtomicBool,
}

impl Default for AgentState {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentState {
    pub fn new() -> Self {
        Self {
            boot_time: Instant::now(),
            active_jobs: HashMap::new(),
            services: HashMap::new(),
            helper_pids: Vec::new(),
            shutdown_requested: AtomicBool::new(false),
        }
    }
}

fn pid_alive(pid: u32) -> bool {
    // `kill(0, 0)` signals the caller's process group. Never treat 0 as a job.
    if pid == 0 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

fn refresh_service(svc: &mut ManagedService) -> bool {
    if svc.exited {
        return false;
    }
    // Pull any pending zombie into the channel before we poll it. Never
    // `try_wait` — the reaper owns `waitpid(-1)`.
    child_reaper().reap_once();
    match svc.exit_rx.try_recv() {
        Ok(_) | Err(TryRecvError::Disconnected) => {
            svc.exited = true;
            false
        }
        Err(TryRecvError::Empty) => true,
    }
}

pub fn tail_file_lines(path: &Path, tail_lines: usize) -> String {
    if ensure_no_symlink_components(path).is_err() {
        return String::new();
    }
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(_) => return String::new(),
    };
    let len = match file.metadata() {
        Ok(meta) if meta.is_file() => meta.len(),
        _ => return String::new(),
    };
    let start = len.saturating_sub(LOG_TAIL_MAX_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let to_read = (len - start).min(LOG_TAIL_MAX_BYTES) as usize;
    let mut buf = vec![0u8; to_read];
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return String::new(),
        }
    }
    buf.truncate(filled);
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    // Drop the partial line the window may have started in the middle of.
    if start > 0
        && let Some(pos) = text.find('\n')
    {
        text.drain(..=pos);
    }
    let lines: Vec<&str> = text.lines().collect();
    let from = lines.len().saturating_sub(tail_lines);
    let mut out = lines[from..].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

pub fn snapshot_status(
    state: &Mutex<AgentState>,
    display_backend: &str,
    display_ready: bool,
) -> ServerMessage {
    let mut st = state.lock().unwrap();
    st.active_jobs.retain(|pid, _| pid_alive(*pid));
    let active_jobs = st
        .active_jobs
        .values()
        .map(|j| JobInfo {
            pid: j.pid,
            command: j.command.clone(),
        })
        .collect();
    let mut services = Vec::new();
    for (name, svc) in &mut st.services {
        let running = refresh_service(svc);
        services.push(ServiceStatus {
            name: name.clone(),
            running,
            pid: if running { Some(svc.pid) } else { None },
            port: svc.port,
        });
    }
    ServerMessage::StatusReport {
        uptime_secs: st.boot_time.elapsed().as_secs(),
        active_jobs,
        services,
        display_backend: display_backend.to_string(),
        display_ready,
    }
}

fn service_reply(
    name: String,
    running: bool,
    pid: Option<u32>,
    port: Option<u16>,
    logs: Option<String>,
) -> ServerMessage {
    ServerMessage::ServiceReply {
        name,
        running,
        pid,
        port,
        logs,
    }
}

fn refuse_log(log_path: &str, state_dir: &Path) -> String {
    format!(
        "refusing service log path '{log_path}' outside {}",
        state_dir.display()
    )
}

fn strictly_inside(path: &Path, root: &Path) -> bool {
    path.starts_with(root) && path != root
}

/// `log_path` must be an absolute file strictly inside `state_dir`, with no
/// `..` and no symlink component. The final component may not exist yet.
fn confine_service_log(state_dir: &Path, log_path: &str) -> Result<PathBuf, String> {
    if log_path.is_empty() || log_path.as_bytes().contains(&0) {
        return Err(format!("refusing service log path '{log_path}'"));
    }
    let requested = PathBuf::from(log_path);
    let anchored = requested.is_absolute()
        && matches!(
            requested.components().next_back(),
            Some(Component::Normal(_))
        )
        && !requested
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::Prefix(_)));
    if !anchored {
        return Err(format!("refusing service log path '{log_path}'"));
    }

    let canonical_root = fs::canonicalize(state_dir)
        .map_err(|err| format!("service state dir {}: {err}", state_dir.display()))?;
    if !strictly_inside(&requested, state_dir) && !strictly_inside(&requested, &canonical_root) {
        return Err(refuse_log(log_path, state_dir));
    }

    ensure_no_symlink_components(&requested)
        .map_err(|err| format!("refusing service log path '{log_path}': {err}"))?;

    if let Some(parent) = requested.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && !canon_parent.starts_with(&canonical_root)
        && !canon_parent.starts_with(state_dir)
    {
        return Err(refuse_log(log_path, state_dir));
    }
    Ok(requested)
}

fn open_log_pair(path: &Path, uid: u32, gid: u32) -> io::Result<(File, File)> {
    let log = open_safe_log_file(path, uid, gid)?;
    let err = log.try_clone()?;
    Ok((log, err))
}

struct StartRequest {
    name: String,
    argv: Vec<String>,
    cwd: String,
    env: BTreeMap<String, String>,
    log_path: String,
    port: Option<u16>,
}

fn start_service(
    st: &mut AgentState,
    boot: &BootConfig,
    runtime_dir: &Path,
    state_dir: &Path,
    req: StartRequest,
) -> ServerMessage {
    if req.argv.is_empty() {
        return ServerMessage::Error {
            message: "service argv cannot be empty".into(),
        };
    }
    if let Some(existing) = st.services.get_mut(&req.name)
        && refresh_service(existing)
    {
        return service_reply(req.name, true, Some(existing.pid), existing.port, None);
    }

    let log_pb = match confine_service_log(state_dir, &req.log_path) {
        Ok(path) => path,
        Err(message) => return ServerMessage::Error { message },
    };
    let (log_file, log_err) = match open_log_pair(&log_pb, boot.uid, boot.gid) {
        Ok(pair) => pair,
        Err(e) => {
            return ServerMessage::Error {
                message: format!("failed to open service log {}: {e}", log_pb.display()),
            };
        }
    };

    let full_env = build_child_env(boot, runtime_dir, &req.env);
    let mut cmd = Command::new(&req.argv[0]);
    cmd.args(&req.argv[1..])
        .env_clear()
        .envs(&full_env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    detach_session(&mut cmd);
    drop_privileges_and_chdir(&mut cmd, boot.uid, boot.gid, Some(&req.cwd));

    match child_reaper().spawn_registered(&mut cmd) {
        Ok((child, exit_rx)) => {
            let pid = child.id();
            // Dropping Child does not wait or kill. The reaper reports exit.
            drop(child);
            st.services.insert(
                req.name.clone(),
                ManagedService {
                    pid,
                    port: req.port,
                    log_path: log_pb,
                    exit_rx,
                    exited: false,
                },
            );
            service_reply(req.name, true, Some(pid), req.port, None)
        }
        Err(e) => ServerMessage::Error {
            message: format!("failed to spawn service '{}': {e}", req.name),
        },
    }
}

fn signal_tree(pid: u32, sig: i32) {
    // `kill(-1)` signals every process we can reach. Never do that, and never
    // signal pid 0 (our own process group).
    if pid <= 1 {
        return;
    }
    let pid = pid as libc::pid_t;
    unsafe {
        // Services and helpers call setsid(), so `pid` is the process-group
        // leader. Only fall back to signaling `pid` directly when the group
        // does not exist (`ESRCH`), avoiding double delivery.
        if libc::kill(-pid, sig) != 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            let _ = libc::kill(pid, sig);
        }
    }
}

fn stop_service(state: &Mutex<AgentState>, name: String) -> ServerMessage {
    let (pid, port) = {
        let mut st = state.lock().unwrap();
        let Some(svc) = st.services.get_mut(&name) else {
            return service_reply(name, false, None, None, None);
        };
        if !refresh_service(svc) {
            return service_reply(name, false, None, svc.port, None);
        }
        (svc.pid, svc.port)
    };

    signal_tree(pid, libc::SIGTERM);
    let is_still_running = || {
        let mut st = state.lock().unwrap();
        match st.services.get_mut(&name) {
            Some(svc) if svc.pid == pid => refresh_service(svc),
            _ => false,
        }
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && is_still_running() {
        thread::sleep(Duration::from_millis(50));
    }
    if is_still_running() {
        signal_tree(pid, libc::SIGKILL);
        let kill_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < kill_deadline && is_still_running() {
            thread::sleep(Duration::from_millis(25));
        }
        let mut st = state.lock().unwrap();
        if let Some(svc) = st.services.get_mut(&name)
            && svc.pid == pid
        {
            svc.exited = true;
        }
    }
    service_reply(name, false, None, port, None)
}

pub fn handle_service(
    state: &Mutex<AgentState>,
    boot: &BootConfig,
    runtime_dir: &Path,
    state_dir: &Path,
    name: String,
    action: ServiceAction,
) -> ServerMessage {
    match action {
        ServiceAction::Start {
            argv,
            cwd,
            env,
            log_path,
            port,
        } => {
            let mut st = state.lock().unwrap();
            start_service(
                &mut st,
                boot,
                runtime_dir,
                state_dir,
                StartRequest {
                    name,
                    argv,
                    cwd,
                    env,
                    log_path,
                    port,
                },
            )
        }
        ServiceAction::Stop => stop_service(state, name),
        ServiceAction::Status => {
            let mut st = state.lock().unwrap();
            match st.services.get_mut(&name) {
                Some(svc) => {
                    let running = refresh_service(svc);
                    service_reply(
                        name,
                        running,
                        if running { Some(svc.pid) } else { None },
                        svc.port,
                        None,
                    )
                }
                None => service_reply(name, false, None, None, None),
            }
        }
        ServiceAction::Logs { tail_lines } => {
            let mut st = state.lock().unwrap();
            match st.services.get_mut(&name) {
                Some(svc) => {
                    let running = refresh_service(svc);
                    let pid = if running { Some(svc.pid) } else { None };
                    let port = svc.port;
                    let log_path = svc.log_path.clone();
                    drop(st);
                    service_reply(
                        name,
                        running,
                        pid,
                        port,
                        Some(tail_file_lines(&log_path, tail_lines)),
                    )
                }
                None => service_reply(name, false, None, None, Some(String::new())),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)] // launch request plus the runtime directories it logs into
pub fn handle_launch_gui(
    state: &Mutex<AgentState>,
    boot: &BootConfig,
    runtime_dir: &Path,
    state_dir: &Path,
    argv: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
    log_name: &str,
) -> ServerMessage {
    if argv.is_empty() {
        return ServerMessage::Error {
            message: "GUI argv cannot be empty".into(),
        };
    }
    let filtered: String = log_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    let stem = if filtered.is_empty() {
        "gui"
    } else {
        filtered.as_str()
    };
    let log_pb = state_dir.join(format!("{stem}.log"));
    let (log_file, log_err) = match open_log_pair(&log_pb, boot.uid, boot.gid) {
        Ok(pair) => pair,
        Err(e) => {
            return ServerMessage::Error {
                message: format!("failed to open GUI log {}: {e}", log_pb.display()),
            };
        }
    };

    let full_env = build_child_env(boot, runtime_dir, extra_env);
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .envs(&full_env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    detach_session(&mut cmd);
    drop_privileges_and_chdir(
        &mut cmd,
        boot.uid,
        boot.gid,
        Some(cwd.unwrap_or("/workspace")),
    );

    match child_reaper().spawn_registered(&mut cmd) {
        Ok((child, _exit_rx)) => {
            let pid = child.id();
            // Detached on purpose. Dropping Child does not wait or kill; the
            // process-wide reaper collects the zombie.
            drop(child);
            let mut st = state.lock().unwrap();
            st.active_jobs.insert(
                pid,
                JobRecord {
                    pid,
                    command: argv[0].clone(),
                },
            );
            ServerMessage::GuiLaunched {
                pid,
                log_path: log_pb.to_string_lossy().into_owned(),
            }
        }
        Err(e) => ServerMessage::Error {
            message: format!("failed to spawn GUI app '{}': {e}", argv[0]),
        },
    }
}

pub fn handle_shutdown(state: &Mutex<AgentState>, timeout_ms: u64, is_test_mode: bool) {
    let pids: Vec<u32> = {
        let mut st = state.lock().unwrap();
        st.shutdown_requested.store(true, Ordering::SeqCst);
        let mut all: Vec<u32> = st
            .services
            .values_mut()
            .filter_map(|s| refresh_service(s).then_some(s.pid))
            .collect();
        st.active_jobs.retain(|&pid, _| pid_alive(pid));
        all.extend(st.active_jobs.keys().copied());
        st.helper_pids.retain(|&pid| pid_alive(pid));
        all.extend(st.helper_pids.iter().copied());
        all
    };

    for &pid in &pids {
        signal_tree(pid, libc::SIGTERM);
    }

    // Keep the SIGTERM grace period bounded so shutdown fits inside the host's
    // 8s stop budget even if the client requests a longer timeout.
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(3000));
    while Instant::now() < deadline {
        child_reaper().reap_once();
        if pids.iter().all(|&p| !pid_alive(p)) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let mut sent_kill = false;
    for &pid in &pids {
        if pid_alive(pid) {
            signal_tree(pid, libc::SIGKILL);
            sent_kill = true;
        }
    }
    if sent_kill {
        let kill_deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < kill_deadline {
            child_reaper().reap_once();
            if pids.iter().all(|&p| !pid_alive(p)) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    } else {
        child_reaper().reap_once();
    }

    if !is_test_mode {
        unsafe {
            libc::sync();
            if libc::getpid() == 1 {
                // libkrun exposes no ACPI power-off device; reboot=k listens for
                // the i8042 reset triggered by RB_AUTOBOOT to exit the VMM cleanly.
                libc::reboot(libc::RB_AUTOBOOT);
            }
        }
        std::process::exit(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanpedro_proto::boot::{BootConfig, DisplayMode, NetMode};
    use sanpedro_proto::rpc::ServiceAction;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn test_boot() -> BootConfig {
        BootConfig {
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
            fido2: false,
            opencode_port: None,
            title_prefix: "[test] ".into(),
            nameservers: vec![],
            env: BTreeMap::new(),
            mounts: vec![],
        }
    }

    fn start_with_log(state_dir: &Path, log_path: &str) -> (Mutex<AgentState>, ServerMessage) {
        let state = Mutex::new(AgentState::new());
        let reply = handle_service(
            &state,
            &test_boot(),
            state_dir,
            state_dir,
            "demo".into(),
            ServiceAction::Start {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo pwned".into()],
                cwd: "/tmp".into(),
                env: BTreeMap::new(),
                log_path: log_path.into(),
                port: None,
            },
        );
        (state, reply)
    }

    #[test]
    fn service_rejects_log_path_outside_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().join("sentinel.log");
        fs::write(&sentinel, "sentinel\n").unwrap();

        for log_path in ["/etc/shadow", sentinel.to_str().unwrap()] {
            let (state, reply) = start_with_log(dir.path(), log_path);
            assert!(
                matches!(reply, ServerMessage::Error { .. }),
                "{log_path}: {reply:?}"
            );
            assert!(state.lock().unwrap().services.is_empty());
        }
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "sentinel\n");

        let escape_name = format!(
            "{}-escape.log",
            dir.path().file_name().unwrap().to_string_lossy()
        );
        let escaped = dir.path().parent().unwrap().join(&escape_name);
        let _ = fs::remove_file(&escaped);
        let (state, reply) = start_with_log(dir.path(), &format!("../{escape_name}"));
        assert!(
            matches!(reply, ServerMessage::Error { .. }),
            "../escape: {reply:?}"
        );
        assert!(state.lock().unwrap().services.is_empty());
        assert!(
            !escaped.exists(),
            "escaped log was created at {}",
            escaped.display()
        );
    }

    #[test]
    fn service_rejects_symlink_log_path_inside_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target.log");
        fs::write(&target, "sentinel\n").unwrap();

        let link = dir.path().join("svc.log");
        symlink(&target, &link).unwrap();
        let (state, reply) = start_with_log(dir.path(), link.to_str().unwrap());
        assert!(
            matches!(reply, ServerMessage::Error { .. }),
            "symlink file: {reply:?}"
        );
        assert!(state.lock().unwrap().services.is_empty());
        assert_eq!(fs::read_to_string(&target).unwrap(), "sentinel\n");

        let sub = dir.path().join("sub");
        symlink(outside.path(), &sub).unwrap();
        let nested = sub.join("escape.log");
        let (state, reply) = start_with_log(dir.path(), nested.to_str().unwrap());
        assert!(
            matches!(reply, ServerMessage::Error { .. }),
            "symlink dir: {reply:?}"
        );
        assert!(state.lock().unwrap().services.is_empty());
        assert!(!outside.path().join("escape.log").exists());
    }

    #[test]
    fn tail_file_lines_handles_large_file_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.log");
        let mut file = File::create(&path).unwrap();
        let payload = "x".repeat(200);
        for i in 0..2000 {
            writeln!(file, "{i:04} {payload}").unwrap();
        }
        file.flush().unwrap();
        assert!(file.metadata().unwrap().len() > LOG_TAIL_MAX_BYTES);

        let last_three = tail_file_lines(&path, 3);
        let lines: Vec<_> = last_three.lines().collect();
        assert_eq!(lines.len(), 3, "{last_three:?}");
        assert!(lines[0].starts_with("1997 "), "{lines:?}");
        assert!(lines[1].starts_with("1998 "), "{lines:?}");
        assert!(lines[2].starts_with("1999 "), "{lines:?}");

        let bounded = tail_file_lines(&path, 100_000);
        assert!(bounded.contains("1999 "));
        assert!(
            !bounded.starts_with("0000 ") && !bounded.contains("\n0000 "),
            "tail escaped the 256KiB window"
        );
        assert!(bounded.len() <= LOG_TAIL_MAX_BYTES as usize + 1);
    }
}
