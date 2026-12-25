use crate::client::AgentClient;
use crate::config::{GlobalConfig, ProjectConfig};
use crate::display::{DisplayBackend, SidecarGuard, apply_cross_domain_env};
use crate::fido::{FidoBrokerConfig, FidoBrokerGuard};
use crate::krun_ffi::{
    KRUN_FS_ROOT_TAG, KRUN_KERNEL_FORMAT_ELF, KRUN_LOG_LEVEL_WARN, KRUN_LOG_STYLE_AUTO,
    KRUN_LOG_TARGET_DEFAULT, KrunLib,
};
use crate::lock::{VmLock, cleanup_stale_run_files, is_vm_locked, read_pid, write_pid};
use crate::net::{NetBackend, build_guest_net_config, start_passt_sidecar};
use crate::notify::{NotifyBrokerConfig, NotifyBrokerGuard};
use crate::preflight::{preflight_check_krun, preflight_check_no_overlays};
use crate::proxy::{ProxyGuard, ProxySidecarConfig};
use crate::store::{ProjectPaths, custom_kernel_path, shared_fido_lock_path};
use crate::userns::{load_host_userns_map, spawn_in_userns};
use anyhow::{Context, Result, bail};
use sanpedro_proto::boot::{
    BootConfig, CONTROL_VSOCK_PORT, DisplayMode, FIDO_VSOCK_PORT, NOTIFY_VSOCK_PORT, NetMode,
    PROXY_VSOCK_PORT,
};

/// Kernel command line matching `libkrunfw5` defaults for custom ELF kernels.
const CUSTOM_KERNEL_CMDLINE: &str = "reboot=k panic=-1 panic_print=0 nomodule console=hvc0 rootfstype=virtiofs rw quiet no-kvmapf init=/init.krun";
use sanpedro_proto::rpc::{ServerMessage, ServiceAction};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub fn parse_resolv_conf(contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in contents.lines() {
        // Strip inline comments (`#` or `;`).
        let no_comment = line.split(['#', ';']).next().unwrap_or("");
        let mut tokens = no_comment.split_whitespace();
        if tokens.next() != Some("nameserver") {
            continue;
        }
        let Some(addr) = tokens.next() else {
            continue;
        };
        if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                out.push(addr.to_string());
            }
        } else if !addr.is_empty() && !addr.starts_with("127.") && addr != "::1" {
            out.push(addr.to_string());
        }
    }
    if out.is_empty() {
        vec!["1.1.1.1".into(), "9.9.9.9".into()]
    } else {
        out
    }
}

fn nameservers_from_file(path: &Path) -> Vec<String> {
    match fs::read_to_string(path) {
        Ok(content) => parse_resolv_conf(&content),
        Err(_) => vec!["1.1.1.1".into(), "9.9.9.9".into()],
    }
}

pub fn read_host_nameservers() -> Vec<String> {
    nameservers_from_file(Path::new("/etc/resolv.conf"))
}

fn raise_nofile_rlimit() {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            rlim.rlim_cur = rlim.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rlim);
        }
    }
}

struct RunDirCleanup {
    run_dir: PathBuf,
}

impl Drop for RunDirCleanup {
    fn drop(&mut self) {
        cleanup_stale_run_files(&self.run_dir);
    }
}

fn unlink_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("failed to remove {}", path.display())),
    }
}

fn wait_until_unlocked(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !is_vm_locked(path) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Check whether `pid` appears to be a `sanpedro` process (or the current
/// binary, e.g. under `cargo test`) before `stop --force` sends signals.
/// Prevents killing an unrelated process if `vm.pid` was recycled.
fn pid_looks_like_sanpedro(pid: u32) -> bool {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if let Ok(exe) = fs::read_link(proc_dir.join("exe")) {
        if let Ok(self_exe) = std::env::current_exe()
            && exe == self_exe
        {
            return true;
        }
        if let Some(name) = exe.file_name().and_then(|n| n.to_str())
            && name.starts_with("sanpedro")
        {
            return true;
        }
    }
    if let Ok(cmdline) = fs::read(proc_dir.join("cmdline"))
        && let Some(arg0) = cmdline.split(|&b| b == 0).next()
    {
        let arg0 = String::from_utf8_lossy(arg0);
        if Path::new(arg0.as_ref())
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("sanpedro"))
        {
            return true;
        }
    }
    false
}

fn signal_vm(pid: u32, sig: libc::c_int) {
    // pid 1 is init. A negative pid is a process group; never synthesize one
    // from init or from an unparsable value.
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return;
    };
    if pid <= 1 {
        return;
    }
    unsafe {
        let _ = libc::kill(pid, sig);
        // Detached runners call `setsid`, so this pid leads its group and
        // `-pid` reaps sidecars. Foreground mode does not; signaling `-pid`
        // there can kill the caller's process group. Only signal the group
        // when this pid actually leads it.
        if libc::getpgid(pid) == pid {
            let _ = libc::kill(-pid, sig);
        }
    }
}

fn cleanup_stopped(paths: &ProjectPaths) {
    // Hold the flock for the whole unlink. A check-then-clean race lets a
    // concurrent start publish sockets that we then delete. If the lock is
    // busy, another VM is live — leave its run files alone. Never unlink
    // `vm.lock`: `flock` must stay attached to the same inode.
    if let Ok(_lock) = VmLock::try_acquire(&paths.vm_lock) {
        cleanup_stale_run_files(&paths.run_dir);
    }
}

/// `NetBackend::configure_krun` must run before the control port. A leftover
/// `agent.sock` inode makes `listen` fail, so unlink it first.
fn configure_control_vsock(
    krun: &KrunLib,
    net: &NetBackend,
    ctx_id: u32,
    paths: &ProjectPaths,
) -> Result<()> {
    net.configure_krun(krun, ctx_id, paths)?;
    unlink_if_present(&paths.agent_sock)?;
    krun.add_vsock_port2(ctx_id, CONTROL_VSOCK_PORT, &paths.agent_sock, true)
}

fn ensure_run_dir_perms(run_dir: &Path) -> Result<()> {
    fs::create_dir_all(run_dir)
        .with_context(|| format!("failed to create run directory {}", run_dir.display()))?;
    fs::set_permissions(run_dir, fs::Permissions::from_mode(0o700)).with_context(|| {
        format!(
            "failed to chmod run directory {} to 0700",
            run_dir.display()
        )
    })?;
    let host_gid = unsafe { libc::getgid() };
    let meta = fs::metadata(run_dir)
        .with_context(|| format!("failed to stat run directory {}", run_dir.display()))?;
    if meta.gid() != host_gid {
        let c_path = CString::new(run_dir.as_os_str().as_bytes())
            .with_context(|| format!("run directory path contains NUL: {}", run_dir.display()))?;
        // SAFETY: `c_path` is a valid NUL-terminated path for the duration of the call.
        let rc =
            unsafe { libc::chown(c_path.as_ptr(), !0 as libc::uid_t, host_gid as libc::gid_t) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err(err).with_context(|| {
                format!(
                    "failed to chown run directory {} to gid {host_gid}",
                    run_dir.display()
                )
            });
        }
    }
    Ok(())
}

fn ensure_socket_mode_0600(path: &Path) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to chmod socket {} to 0600", path.display()))
}

/// Create (or truncate) a host-owned log file before a namespaced child runs.
/// A stale non-regular entry or one owned by the namespace-root uid (100000)
/// is removed first so reopening as the host uid cannot fail with `EACCES` or
/// follow a symlink.
fn prepare_log_file(path: &Path) -> Result<fs::File> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let host_uid = unsafe { libc::geteuid() };
            if !meta.file_type().is_file() || meta.uid() != host_uid {
                match fs::remove_file(path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("failed to remove stale log {}", path.display())
                        });
                    }
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("failed to stat log {}", path.display()));
        }
    }
    fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("failed to create log {}", path.display()))
}

/// Build the argv for the internal `__vm-krun` entrypoint. Pure so the
/// supervisor can be tested without spawning libkrun.
pub fn build_krun_child_args(
    name: &str,
    host_uid: u32,
    host_gid: u32,
    foreground: bool,
    fido2: bool,
) -> Vec<String> {
    let mut args = vec![
        "__vm-krun".to_string(),
        name.to_string(),
        "--host-uid".to_string(),
        host_uid.to_string(),
        "--host-gid".to_string(),
        host_gid.to_string(),
    ];
    if foreground {
        args.push("--foreground".to_string());
    }
    if fido2 {
        args.push("--fido2".to_string());
    }
    args
}

/// Construct the child `Command` run inside the passthrough user namespace.
///
/// Cross-domain environment overrides are applied only to the child command;
/// the host supervisor's own environment is never mutated.
pub fn build_vm_krun_command(
    exe: &Path,
    proj: &ProjectConfig,
    foreground: bool,
    host_uid: u32,
    host_gid: u32,
    fido2_enabled: bool,
    display: &DisplayBackend,
) -> Command {
    let mut cmd = Command::new(exe);
    cmd.args(build_krun_child_args(
        &proj.name,
        host_uid,
        host_gid,
        foreground,
        fido2_enabled,
    ));
    if foreground {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }
    if let DisplayBackend::CrossDomain { pipewire, .. } = display {
        apply_cross_domain_env(&mut cmd, *pipewire);
    }
    cmd
}

static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn record_forwarded_signal(sig: libc::c_int) {
    PENDING_SIGNAL.store(sig, Ordering::SeqCst);
}

struct SignalForwardGuard {
    old_term: libc::sighandler_t,
    old_int: libc::sighandler_t,
}

impl SignalForwardGuard {
    fn install() -> Self {
        // SAFETY: `libc::signal` installs an async-signal-safe handler that only
        // stores the signal number in an atomic. The previous handlers are
        // restored when this guard drops.
        unsafe {
            let old_term = libc::signal(
                libc::SIGTERM,
                record_forwarded_signal as *const () as libc::sighandler_t,
            );
            let old_int = libc::signal(
                libc::SIGINT,
                record_forwarded_signal as *const () as libc::sighandler_t,
            );
            Self { old_term, old_int }
        }
    }
}

impl Drop for SignalForwardGuard {
    fn drop(&mut self) {
        // SAFETY: restores the handlers saved by `install`.
        unsafe {
            libc::signal(libc::SIGTERM, self.old_term);
            libc::signal(libc::SIGINT, self.old_int);
        }
    }
}

fn take_pending_signal() -> Option<i32> {
    match PENDING_SIGNAL.swap(0, Ordering::SeqCst) {
        0 => None,
        sig => Some(sig),
    }
}

fn bail_if_startup_interrupted(proj: &ProjectConfig) -> Result<()> {
    if let Some(sig) = take_pending_signal() {
        bail!("VM '{}' startup interrupted by signal {sig}", proj.name);
    }
    Ok(())
}

/// Wait for the `__vm-krun` child, forwarding SIGTERM/SIGINT to it so dropping
/// the sidecar/fido guards and releasing `vm.lock` happens only after exit.
/// The caller must already have installed a [`SignalForwardGuard`].
fn wait_forwarding_signals(child: &mut std::process::Child) -> Result<std::process::ExitStatus> {
    let child_pid = child.id() as libc::pid_t;
    let mut first_forwarded_at: Option<Instant> = None;
    let mut kill_sent = false;
    loop {
        if let Some(sig) = take_pending_signal() {
            // SAFETY: forwarding the received signal to our own child pid.
            unsafe {
                let _ = libc::kill(child_pid, sig);
            }
            if first_forwarded_at.is_none() {
                first_forwarded_at = Some(Instant::now());
            }
        }
        if let Some(status) = child.try_wait().context("waiting for __vm-krun child")? {
            PENDING_SIGNAL.store(0, Ordering::SeqCst);
            return Ok(status);
        }
        if !kill_sent
            && let Some(first) = first_forwarded_at
            && first.elapsed() >= Duration::from_secs(3)
        {
            // SAFETY: `__vm-krun` did not exit within the grace period; force it
            // so the supervisor can reap it and drop sidecars cleanly.
            unsafe {
                let _ = libc::kill(child_pid, libc::SIGKILL);
            }
            kill_sent = true;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Wait for libkrun to bind a `listen=true` vsock Unix socket (e.g. `agent.sock`
/// or `proxy.sock`), then hand its ownership to the host supervisor's uid/gid
/// and apply `mode` so host processes can connect. Runs inside `__vm-krun`
/// because libkrun binds the socket only after `start_enter`.
fn spawn_vsock_sock_fixup(
    sock: PathBuf,
    label: &'static str,
    mode: libc::mode_t,
    host_uid: u32,
    host_gid: u32,
) {
    let spawned = thread::Builder::new()
        .name(format!("sanpedro-{label}-fixup"))
        .spawn(move || {
            let Ok(c_path) = CString::new(sock.as_os_str().as_bytes()) else {
                eprintln!(
                    "[sanpedro] warning: {label} path contains NUL: {}",
                    sock.display()
                );
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                match fs::symlink_metadata(&sock) {
                    Ok(meta) if meta.file_type().is_socket() => {
                        // SAFETY: `c_path` is a valid NUL-terminated path.
                        let rc =
                            unsafe { libc::lchown(c_path.as_ptr(), host_uid, host_gid) };
                        if rc != 0 {
                            let err = io::Error::last_os_error();
                            eprintln!(
                                "[sanpedro] warning: failed to lchown {label} {} to {host_uid}:{host_gid}: {err}",
                                sock.display()
                            );
                        }
                        let rc = unsafe { libc::chmod(c_path.as_ptr(), mode) };
                        if rc != 0 {
                            let err = io::Error::last_os_error();
                            eprintln!(
                                "[sanpedro] warning: failed to chmod {label} {} to {mode:04o}: {err}",
                                sock.display()
                            );
                        }
                        return;
                    }
                    _ => {}
                }
                thread::sleep(Duration::from_millis(20));
            }
            eprintln!(
                "[sanpedro] warning: timed out after 10s waiting for {label} {} to appear",
                sock.display()
            );
        });
    if let Err(err) = spawned {
        eprintln!("[sanpedro] warning: failed to start {label} permission watcher: {err}");
    }
}

fn create_vm_context(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
    krun: &KrunLib,
    ctx_id: u32,
) -> Result<()> {
    krun.set_vm_config(ctx_id, proj.cpus, proj.ram_mib)?;
    krun.set_root(ctx_id, &paths.rootfs)?;

    krun.add_virtiofs3(ctx_id, "home", &paths.home, 0, false)?;
    krun.add_virtiofs3(ctx_id, "workspace", &paths.workspace, 0, false)?;
    krun.add_virtiofs3(ctx_id, "shared", &global.shared_dir_path(), 0, true)?;
    Ok(())
}

pub fn run_vm_in_process(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
    foreground: bool,
) -> Result<()> {
    PENDING_SIGNAL.store(0, Ordering::SeqCst);
    let _signal_guard = SignalForwardGuard::install();

    let plan = preflight_check_no_overlays(global, proj, paths)?;
    bail_if_startup_interrupted(proj)?;
    // Validate the host userns mapping in the host supervisor only; inside
    // `__vm-krun` getuid() is namespace root (host 100000), not the host user.
    let userns_map = load_host_userns_map().context("preparing host user namespace map")?;

    // Declared before later fallible work so a start failure drops the sidecar
    // and run files first, then releases `vm.lock`.
    let lock = VmLock::try_acquire(&paths.vm_lock)?;
    let cleanup = RunDirCleanup {
        run_dir: paths.run_dir.clone(),
    };
    cleanup_stale_run_files(&paths.run_dir);
    ensure_run_dir_perms(&paths.run_dir)?;
    // Pre-create the console log as the host uid before libkrun opens it inside
    // the user namespace, where a 0077 umask would otherwise leave it owned by
    // namespace root (100000:100000) and unreadable to the host supervisor.
    drop(prepare_log_file(&paths.console_log)?);
    write_pid(&paths.vm_pid, std::process::id())?;

    let kernel_path = custom_kernel_path(global);
    let fido2_enabled = proj.yubikey.fido2 && kernel_path.is_file();
    if proj.yubikey.fido2 && !kernel_path.is_file() {
        eprintln!(
            "[sanpedro] custom kernel {} not found; falling back to libkrunfw5 without YubiKey FIDO2 (run `sanpedro kernel build`)",
            kernel_path.display()
        );
    }
    if proj.net == NetMode::Passt && !kernel_path.is_file() {
        eprintln!(
            "[sanpedro] custom kernel {} not found; net = \"passt\" requires the custom kernel for WireGuard and policy routing (run `sanpedro kernel build`)",
            kernel_path.display()
        );
    }

    // Host-side FIDO broker retains access to `/dev/hidraw*` ACLs on host uid 1000.
    let fido_broker = if fido2_enabled {
        let guard = FidoBrokerGuard::start(
            paths.fido_sock.clone(),
            FidoBrokerConfig {
                project_name: proj.name.clone(),
                allowed_rp_ids: proj.yubikey.allowed_rp_ids.clone(),
                lock_path: shared_fido_lock_path(global),
            },
        )?;
        // `run_dir` is 0700 owned by the host user; 0600 keeps the socket
        // private. The userns `__vm-krun` child (namespace root) opens it via
        // CAP_DAC_OVERRIDE over the mapped host_uid:host_gid owner.
        ensure_socket_mode_0600(&paths.fido_sock)?;
        Some(guard)
    } else {
        None
    };
    bail_if_startup_interrupted(proj)?;

    let proxy_guard = if proj.proxy.enabled && proj.proxy.port > 0 {
        let bind_ip: std::net::IpAddr = proj
            .proxy
            .bind
            .parse()
            .with_context(|| format!("invalid proxy.bind '{}'", proj.proxy.bind))?;
        let guard = ProxyGuard::start(ProxySidecarConfig {
            bind: bind_ip,
            port: proj.proxy.port,
            proxy_sock: paths.proxy_sock.clone(),
            username: proj.proxy.username.clone(),
            password: proj.proxy.password.clone(),
        })?;
        Some(guard)
    } else {
        None
    };
    bail_if_startup_interrupted(proj)?;

    let notifications_enabled = proj.notifications.enabled && proj.display != DisplayMode::None;
    let notify_broker = if notifications_enabled {
        let guard = NotifyBrokerGuard::start(
            paths.notify_sock.clone(),
            NotifyBrokerConfig {
                project_name: proj.name.clone(),
                title_prefix: proj.window.title_prefix.clone(),
            },
        )?;
        ensure_socket_mode_0600(&paths.notify_sock)?;
        Some(guard)
    } else {
        None
    };
    bail_if_startup_interrupted(proj)?;

    let mut sidecar = SidecarGuard::empty();
    start_passt_sidecar(&plan.net, paths, &mut sidecar)?;
    bail_if_startup_interrupted(proj)?;
    plan.display.start_sidecar(&paths.run_dir, &mut sidecar)?;
    bail_if_startup_interrupted(proj)?;

    let exe = std::env::current_exe().context("failed to locate current sanpedro executable")?;
    let host_uid = unsafe { libc::getuid() };
    let host_gid = unsafe { libc::getgid() };
    let mut cmd = build_vm_krun_command(
        &exe,
        proj,
        foreground,
        host_uid,
        host_gid,
        fido2_enabled,
        &plan.display,
    );
    bail_if_startup_interrupted(proj)?;
    let mut child = spawn_in_userns(&mut cmd, &userns_map)
        .context("spawning __vm-krun inside host user namespace")?;
    let status = wait_forwarding_signals(&mut child)?;

    drop(notify_broker);
    drop(proxy_guard);
    drop(fido_broker);
    drop(sidecar);
    drop(cleanup);
    drop(lock);

    if !status.success() {
        bail!("VM '{}' child exited unexpectedly ({status})", proj.name);
    }
    Ok(())
}

/// Run libkrun inside the passthrough user namespace as namespace root.
///
/// Host UID/GID are passed explicitly so the guest still runs as the host user
/// (1000) rather than namespace root.
pub fn run_krun_in_userns(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
    foreground: bool,
    host_uid: u32,
    host_gid: u32,
    fido2_enabled: bool,
) -> Result<()> {
    // NOTE: never call `load_host_userns_map()` here; inside the userns
    // getuid() is 0 and /etc/subuid lookups would target the wrong user.
    let plan = preflight_check_krun(global, proj, paths)?;

    raise_nofile_rlimit();

    let krun = &plan.krun;
    krun.init_log(
        KRUN_LOG_TARGET_DEFAULT,
        KRUN_LOG_LEVEL_WARN,
        KRUN_LOG_STYLE_AUTO,
        0,
    )?;

    let ctx_id = krun.create_ctx()?;
    create_vm_context(global, proj, paths, krun, ctx_id)?;

    for vmnt in &plan.mounts.virtiofs_mounts {
        krun.add_virtiofs3(ctx_id, &vmnt.tag, &vmnt.host_dir, 0, vmnt.ro)?;
    }

    // Load the custom kernel for FIDO2 OR passt networking, independently.
    // `passt` needs the custom kernel's WireGuard/policy-routing options.
    let kernel_path = custom_kernel_path(global);
    if kernel_path.is_file() && (fido2_enabled || proj.net == NetMode::Passt) {
        krun.set_kernel(
            ctx_id,
            &kernel_path,
            KRUN_KERNEL_FORMAT_ELF,
            None,
            Some(CUSTOM_KERNEL_CMDLINE),
        )?;
    }

    let mut nameservers = if proj.network.dns.is_empty() {
        read_host_nameservers()
    } else {
        proj.network.dns.clone()
    };
    if proj.net == NetMode::Passt && !proj.network.ipv6 {
        nameservers
            .retain(|ns| !matches!(ns.parse::<std::net::IpAddr>(), Ok(std::net::IpAddr::V6(_))));
    }
    let proxy_enabled = proj.proxy.enabled && proj.proxy.port > 0;
    let notifications_enabled = proj.notifications.enabled && proj.display != DisplayMode::None;
    let boot_cfg = BootConfig {
        project_name: proj.name.clone(),
        hostname: format!("sanpedro-{}", proj.name),
        uid: host_uid,
        gid: host_gid,
        display: proj.display,
        net: proj.net,
        clipboard: proj.clipboard,
        fido2: fido2_enabled,
        opencode_port: Some(proj.opencode.port),
        net_config: build_guest_net_config(proj),
        pipewire: proj.pipewire,
        socks5_proxy: proxy_enabled,
        notifications: notifications_enabled,
        warp_enabled: proj.warp.enabled,
        title_prefix: proj.window.title_prefix.clone(),
        nameservers,
        env: proj.env.clone(),
        mounts: plan.mounts.guest_mounts.clone(),
    };
    let boot_json = serde_json::to_vec(&boot_cfg)?;

    // `MountPlan.overlay_blobs` owns the pinned bytes. Do not move or mutate
    // those `Vec<u8>`s: libkrun keeps the pointers until `krun_start_enter`
    // returns or the process exits inside the VM.
    if !plan.mounts.overlay_blobs.is_empty() {
        krun.fs_add_overlay_dir(ctx_id, KRUN_FS_ROOT_TAG, "sanpedro-files", 0o040755)?;
        for blob in &plan.mounts.overlay_blobs {
            // SAFETY: `blob.bytes` is owned by `plan` and is not reallocated
            // before `entered` is produced below.
            unsafe {
                krun.fs_add_overlay_file(
                    ctx_id,
                    KRUN_FS_ROOT_TAG,
                    &blob.overlay_rel_path,
                    &blob.bytes,
                    0o100444,
                    false,
                )?;
            }
        }
    }
    // SAFETY: `boot_json` stays in this frame until after `start_enter` returns.
    unsafe {
        krun.fs_add_overlay_file(
            ctx_id,
            KRUN_FS_ROOT_TAG,
            "sanpedro-boot.json",
            &boot_json,
            0o100444,
            false,
        )?;
    }

    configure_control_vsock(krun, &plan.net, ctx_id, paths)?;

    // libkrun binds `agent.sock` inside `start_enter`; this thread waits for it
    // and hands it to the host uid/gid with mode 0660.
    spawn_vsock_sock_fixup(
        paths.agent_sock.clone(),
        "agent.sock",
        0o660,
        host_uid,
        host_gid,
    );

    if proxy_enabled {
        unlink_if_present(&paths.proxy_sock)?;
        krun.add_vsock_port2(ctx_id, PROXY_VSOCK_PORT, &paths.proxy_sock, true)?;
        spawn_vsock_sock_fixup(
            paths.proxy_sock.clone(),
            "proxy.sock",
            0o600,
            host_uid,
            host_gid,
        );
    }

    if fido2_enabled {
        krun.add_vsock_port2(ctx_id, FIDO_VSOCK_PORT, &paths.fido_sock, false)?;
    }

    if notifications_enabled {
        krun.add_vsock_port2(ctx_id, NOTIFY_VSOCK_PORT, &paths.notify_sock, false)?;
    }

    plan.display.configure_krun(krun, ctx_id)?;

    krun.set_rlimits(
        ctx_id,
        &["6=8192:16384".to_string(), "7=65536:65536".to_string()],
    )?;

    if !foreground {
        krun.set_console_output(ctx_id, &paths.console_log)?;
    }

    krun.set_workdir(ctx_id, "/")?;
    krun.set_exec(
        ctx_id,
        "/init.sanpedro",
        &["/sanpedro-boot.json".to_string()],
        &[
            "SANPEDRO_BOOT_CONFIG=/sanpedro-boot.json".to_string(),
            "KRUN_INIT_PID1=1".to_string(),
        ],
    )?;

    let entered = krun.start_enter(ctx_id);
    drop(boot_json);
    drop(plan);
    entered
}

/// Bound for control-plane RPCs (`ping`, `shutdown`, `status`, `service`).
/// Interactive `exec_piped` / `exec_pty` sessions stay on `AgentClient::connect`
/// so a quiet shell is not cut by a short read timeout.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);

fn connect_control(sock: &Path) -> Result<AgentClient> {
    AgentClient::connect_with_timeout(sock, CONTROL_TIMEOUT)
}

const SYNC_OPENCODE_SERVICE_PY: &str = r#"
import json, os, pathlib, tempfile

cfg_dir = pathlib.Path.home() / ".config" / "opencode"
cfg_dir.mkdir(parents=True, exist_ok=True)
target = cfg_dir / "service.json"
if target.is_symlink():
    raise SystemExit(0)

data = {}
if target.exists():
    raw = target.read_text()
    if raw.strip():
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise SystemExit("service.json must be a JSON object")
        data = parsed

data.setdefault("hostname", "0.0.0.0")
data["port"] = int(os.environ["SANPEDRO_OC_PORT"])
data["password"] = os.environ["SANPEDRO_OC_PASSWORD"]

fd, tmp_path = tempfile.mkstemp(prefix=".service.json.", dir=cfg_dir)
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp_path, target)
except BaseException:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
"#;

pub fn opencode_serve_action(proj: &ProjectConfig) -> ServiceAction {
    let env = BTreeMap::from([(
        "OPENCODE_SERVER_PASSWORD".to_string(),
        proj.opencode.password.clone(),
    )]);
    ServiceAction::Start {
        argv: vec![
            "opencode".into(),
            "serve".into(),
            "--service".into(),
            "--hostname".into(),
            "0.0.0.0".into(),
            "--port".into(),
            proj.opencode.port.to_string(),
        ],
        cwd: "/workspace".into(),
        env,
        log_path: "/home/sanpedro/.local/state/sanpedro/opencode.log".into(),
        port: Some(proj.opencode.port),
    }
}

/// Sync `/home/sanpedro/.config/opencode/service.json` with the project's port,
/// password, and default `hostname = "0.0.0.0"` without passing secrets in argv.
pub fn sync_opencode_service_config(proj: &ProjectConfig, paths: &ProjectPaths) -> Result<()> {
    let client = connect_control(&paths.agent_sock)?;
    let env = BTreeMap::from([
        (
            "SANPEDRO_OC_PORT".to_string(),
            proj.opencode.port.to_string(),
        ),
        (
            "SANPEDRO_OC_PASSWORD".to_string(),
            proj.opencode.password.clone(),
        ),
    ]);
    let (code, stderr) = client.exec_quiet(
        vec![
            "python3".into(),
            "-c".into(),
            SYNC_OPENCODE_SERVICE_PY.into(),
        ],
        Some("/home/sanpedro".into()),
        env,
    )?;
    if code != 0 {
        bail!(
            "failed to sync guest opencode service.json (exit {code}): {}",
            stderr.trim()
        );
    }
    Ok(())
}

pub fn start_opencode_service(proj: &ProjectConfig, paths: &ProjectPaths) -> Result<()> {
    let mut client = connect_control(&paths.agent_sock)?;
    if let ServerMessage::ServiceReply { running: true, .. } =
        client.service("opencode", ServiceAction::Status)?
    {
        return Ok(());
    }
    drop(client);
    sync_opencode_service_config(proj, paths)?;
    let mut client = AgentClient::connect_with_timeout(&paths.agent_sock, Duration::from_secs(5))?;
    let _ = client.service("opencode", opencode_serve_action(proj))?;
    Ok(())
}

fn tail_log_lines(path: &Path, max_lines: usize) -> String {
    let log = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn console_log_tail(path: &Path) -> String {
    tail_log_lines(path, 20)
}

pub fn start_vm(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
    foreground: bool,
) -> Result<()> {
    if is_vm_locked(&paths.vm_lock) {
        if connect_control(&paths.agent_sock)
            .and_then(|mut client| client.ping())
            .is_ok()
        {
            return Ok(());
        }
        bail!(
            "project '{}' lockfile is held but agent.sock is unreachable; try `sanpedro {} stop --force`",
            proj.name,
            proj.name
        );
    }

    // Run preflight in the parent so configuration errors surface immediately
    // and no lock is taken for a VM that cannot boot.
    let _ = preflight_check_no_overlays(global, proj, paths)?;

    if foreground {
        let result = run_vm_in_process(global, proj, paths, true);
        if result.is_err() {
            cleanup_stopped(paths);
        }
        return result;
    }

    ensure_run_dir_perms(&paths.run_dir)?;
    let supervisor_log = paths.run_dir.join("supervisor.log");
    let supervisor_out = prepare_log_file(&supervisor_log)?;
    let supervisor_err = supervisor_out.try_clone().with_context(|| {
        format!(
            "failed to clone supervisor log {}",
            supervisor_log.display()
        )
    })?;

    let exe = std::env::current_exe().context("failed to locate current sanpedro executable")?;
    let mut cmd = Command::new(exe);
    cmd.args(["__vm-run", &proj.name])
        .stdin(Stdio::null())
        .stdout(Stdio::from(supervisor_out))
        .stderr(Stdio::from(supervisor_err));
    // SAFETY: `pre_exec` runs in the forked child before exec. `setsid` is
    // async-signal-safe and detaches the runner from the caller's terminal.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("failed to spawn detached VM runner")?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            cleanup_stopped(paths);
            let console_tail = console_log_tail(&paths.console_log);
            let supervisor_tail = console_log_tail(&supervisor_log);
            let mut detail = format!(
                "VM '{}' exited early ({status}). Console log ({}):\n{console_tail}\nSupervisor log ({}):\n{supervisor_tail}",
                proj.name,
                paths.console_log.display(),
                supervisor_log.display(),
            );
            if proj.net == NetMode::Passt {
                detail.push_str(&format!(
                    "\nPasst log ({}):\n{}",
                    paths.passt_log.display(),
                    console_log_tail(&paths.passt_log),
                ));
            }
            bail!("{detail}");
        }
        if paths.agent_sock.exists()
            && let Ok(mut client) = connect_control(&paths.agent_sock)
            && client.ping().is_ok()
        {
            if proj.opencode.autostart
                && let Err(err) = start_opencode_service(proj, paths)
            {
                eprintln!("warning: opencode autostart failed: {err}");
            }
            if proj.ssh.enabled
                && let Err(err) = crate::ssh::start_ssh_service(proj, paths)
            {
                eprintln!("warning: sshd autostart failed: {err}");
            }
            if proj.warp.enabled
                && proj.warp.autostart
                && let Err(err) = crate::warp::start_warp_service(proj, paths)
            {
                eprintln!("warning: warp autostart failed: {err}");
            }
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }

    // Timed out waiting for the guest agent; terminate the detached runner so
    // it does not linger holding vm.lock and blocking retries.
    signal_vm(child.id(), libc::SIGTERM);
    let kill_wait = Instant::now() + Duration::from_secs(2);
    while Instant::now() < kill_wait {
        if !matches!(child.try_wait(), Ok(None)) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if matches!(child.try_wait(), Ok(None)) {
        signal_vm(child.id(), libc::SIGKILL);
        let _ = child.wait();
    }
    cleanup_stopped(paths);

    bail!(
        "timed out waiting for VM '{}' guest agent on {} (check {})",
        proj.name,
        paths.agent_sock.display(),
        paths.console_log.display()
    );
}

pub fn ensure_running(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
) -> Result<()> {
    if is_vm_locked(&paths.vm_lock)
        && let Ok(mut client) = connect_control(&paths.agent_sock)
        && client.ping().is_ok()
    {
        return Ok(());
    }
    start_vm(global, proj, paths, false)
}

pub fn stop_vm(paths: &ProjectPaths, force: bool) -> Result<()> {
    stop_vm_within(paths, force, Duration::from_secs(8), Duration::from_secs(2))
}

fn stop_vm_within(
    paths: &ProjectPaths,
    force: bool,
    graceful: Duration,
    term: Duration,
) -> Result<()> {
    if !is_vm_locked(&paths.vm_lock) {
        cleanup_stopped(paths);
        return Ok(());
    }

    let shutdown_sent = connect_control(&paths.agent_sock)
        .and_then(|mut client| client.shutdown(5_000))
        .is_ok();

    if (shutdown_sent || !force) && wait_until_unlocked(&paths.vm_lock, graceful) {
        cleanup_stopped(paths);
        return Ok(());
    }

    if !force {
        bail!(
            "VM did not shut down within {}s; re-run with `--force` to terminate PID {:?}",
            graceful.as_secs().max(1),
            read_pid(&paths.vm_pid)
        );
    }

    if let Some(pid) = read_pid(&paths.vm_pid) {
        if !pid_looks_like_sanpedro(pid) {
            bail!(
                "refusing to signal PID {pid} from {}: process does not match sanpedro (stale pidfile or lock held by another operation)",
                paths.vm_pid.display()
            );
        }
        signal_vm(pid, libc::SIGTERM);
        if !wait_until_unlocked(&paths.vm_lock, term) {
            signal_vm(pid, libc::SIGKILL);
            if !wait_until_unlocked(&paths.vm_lock, Duration::from_millis(500)) {
                bail!(
                    "VM lock {} is still held after SIGKILL of PID {pid}",
                    paths.vm_lock.display()
                );
            }
        }
    } else if is_vm_locked(&paths.vm_lock) {
        bail!(
            "VM lock {} is held but {} has no pid to signal",
            paths.vm_lock.display(),
            paths.vm_pid.display()
        );
    }

    if is_vm_locked(&paths.vm_lock) {
        bail!(
            "VM lock {} is still held after stop",
            paths.vm_lock.display()
        );
    }
    cleanup_stopped(paths);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GlobalConfig, NetworkConfig, OpenCodeConfig, ProjectConfig, WindowConfig};
    use crate::lock::{VmLock, is_vm_locked};
    use crate::store::ProjectPaths;
    use sanpedro_proto::boot::{DisplayMode, NetMode};
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::thread;
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    fn sample_project() -> ProjectConfig {
        ProjectConfig {
            name: "acme".into(),
            cpus: 4,
            ram_mib: 8192,
            net: NetMode::Tsi,
            display: DisplayMode::None,
            clipboard: true,
            pipewire: false,
            workspace_path: String::new(),
            opencode: OpenCodeConfig {
                autostart: false,
                port: 4101,
                password: "pw".into(),
            },
            ssh: crate::config::SshConfig::default(),
            proxy: crate::config::ProxyConfig::default(),
            notifications: crate::config::NotificationsConfig::default(),
            warp: crate::config::WarpConfig::default(),
            window: WindowConfig {
                class: "sanpedro-acme".into(),
                title_prefix: "[acme] ".into(),
            },
            yubikey: crate::config::YubiKeyConfig::default(),
            network: NetworkConfig::default(),
            env: BTreeMap::new(),
            mounts: vec![],
        }
    }

    fn paths_in(dir: &Path) -> ProjectPaths {
        let run = dir.join("run");
        fs::create_dir_all(&run).unwrap();
        ProjectPaths {
            root: dir.to_path_buf(),
            config_file: dir.join("project.toml"),
            rootfs: dir.join("rootfs"),
            rootfs_prev: dir.join("rootfs.prev"),
            home: dir.join("home"),
            workspace: dir.join("workspace"),
            agent_sock: run.join("agent.sock"),
            waypipe_sock: run.join("waypipe.sock"),
            fido_sock: run.join("fido.sock"),
            proxy_sock: run.join("proxy.sock"),
            notify_sock: run.join("notify.sock"),
            passt_sock: run.join("passt.sock"),
            passt_log: run.join("passt.log"),
            vm_lock: run.join("vm.lock"),
            vm_pid: run.join("vm.pid"),
            console_log: run.join("console.log"),
            run_dir: run,
        }
    }

    struct KillOnDrop(Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn_lock_holder(lock_path: &Path) -> (KillOnDrop, PathBuf) {
        let ready = lock_path.with_extension("ready");
        let _ = fs::remove_file(&ready);
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("vm::tests::hold_lock_until_signal")
            .arg("--exact")
            .env("SANPEDRO_HOLD_LOCK", lock_path)
            .env("SANPEDRO_HOLD_READY", &ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !ready.is_file() {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ready.is_file(), "lock holder did not acquire vm.lock");
        (KillOnDrop(child), ready)
    }

    #[test]
    fn hold_lock_until_signal() {
        let Ok(lock_path) = std::env::var("SANPEDRO_HOLD_LOCK") else {
            return;
        };
        let ready = std::env::var("SANPEDRO_HOLD_READY").unwrap();
        let lock = VmLock::try_acquire(Path::new(&lock_path)).unwrap();
        fs::write(ready, b"ready").unwrap();
        loop {
            thread::park_timeout(Duration::from_secs(60));
            let _ = &lock;
        }
    }

    #[test]
    fn parses_nameservers_from_resolv_conf() {
        let sample = "# comment\nsearch lan\nnameserver 1.1.1.1\nnameserver 127.0.0.53\nnameserver 9.9.9.9\n";
        let ns = parse_resolv_conf(sample);
        assert_eq!(ns, vec!["1.1.1.1", "9.9.9.9"]);
    }

    #[test]
    fn falls_back_when_only_loopback_nameservers_exist() {
        let sample = "nameserver 127.0.0.53\n";
        assert_eq!(parse_resolv_conf(sample), vec!["1.1.1.1", "9.9.9.9"]);
    }

    #[test]
    fn skips_ipv6_loopback_and_blank_resolv_conf() {
        assert_eq!(
            parse_resolv_conf("nameserver ::1\nnameserver 8.8.8.8\n"),
            vec!["8.8.8.8"]
        );
        assert_eq!(
            parse_resolv_conf("# none\n"),
            vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
        );
    }

    #[test]
    fn missing_resolv_conf_falls_back_to_public_resolvers() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("no-resolv.conf");
        assert_eq!(
            nameservers_from_file(&missing),
            vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
        );
    }

    #[test]
    fn run_vm_in_process_does_not_hold_lock_when_preflight_fails() {
        let tmp = tempdir().unwrap();
        let global = GlobalConfig {
            data_dir: tmp.path().to_string_lossy().into_owned(),
            shared_dir: tmp.path().join("shared").to_string_lossy().into_owned(),
            ..GlobalConfig::default()
        };
        let proj = sample_project();
        let paths = ProjectPaths::from_project(&global, &proj);
        fs::create_dir_all(&paths.run_dir).unwrap();

        let err = run_vm_in_process(&global, &proj, &paths, true).unwrap_err();

        assert!(
            err.to_string().contains("rootfs") || err.to_string().contains("init.sanpedro"),
            "{err}"
        );
        assert!(
            !is_vm_locked(&paths.vm_lock),
            "a failed start must release run/vm.lock"
        );
    }

    fn assert_lock_unlocked_and_reusable(path: &Path, inode: u64) {
        assert!(
            path.is_file(),
            "vm.lock must stay so flock keeps the same inode"
        );
        assert_eq!(fs::metadata(path).unwrap().ino(), inode);
        assert!(!is_vm_locked(path));
        let guard = VmLock::try_acquire(path).expect("idle vm.lock must be reusable");
        assert!(is_vm_locked(path));
        assert_eq!(
            fs::metadata(path).unwrap().ino(),
            inode,
            "re-acquiring vm.lock must not replace its inode"
        );
        drop(guard);
        assert!(!is_vm_locked(path));
    }

    #[test]
    fn stop_when_idle_removes_sockets_and_pid_but_keeps_reusable_lock() {
        let tmp = tempdir().unwrap();
        let paths = paths_in(tmp.path());
        for name in ["agent.sock", "waypipe.sock", "vm.pid", "vm.lock"] {
            fs::write(paths.run_dir.join(name), b"stale").unwrap();
        }
        fs::write(&paths.console_log, b"keep-log").unwrap();
        let inode = fs::metadata(&paths.vm_lock).unwrap().ino();

        stop_vm(&paths, false).unwrap();

        assert!(!paths.agent_sock.exists());
        assert!(!paths.waypipe_sock.exists());
        assert!(!paths.vm_pid.exists());
        assert_lock_unlocked_and_reusable(&paths.vm_lock, inode);
        assert_eq!(fs::read(&paths.console_log).unwrap(), b"keep-log");
    }

    #[test]
    fn cleanup_stopped_keeps_run_files_while_locked_and_clears_them_when_idle() {
        let tmp = tempdir().unwrap();
        let paths = paths_in(tmp.path());
        let (holder, _ready) = spawn_lock_holder(&paths.vm_lock);
        let inode = fs::metadata(&paths.vm_lock).unwrap().ino();
        fs::write(&paths.agent_sock, b"live").unwrap();
        fs::write(&paths.vm_pid, b"42\n").unwrap();

        cleanup_stopped(&paths);

        assert!(
            paths.agent_sock.exists(),
            "cleanup_stopped must not delete agent.sock while vm.lock is held"
        );
        assert!(
            paths.vm_pid.exists(),
            "cleanup_stopped must not delete vm.pid while vm.lock is held"
        );
        assert_eq!(fs::metadata(&paths.vm_lock).unwrap().ino(), inode);

        drop(holder);

        cleanup_stopped(&paths);

        assert!(!paths.agent_sock.exists());
        assert!(!paths.vm_pid.exists());
        assert_lock_unlocked_and_reusable(&paths.vm_lock, inode);
    }

    #[test]
    fn stop_without_force_leaves_live_lock_and_sockets() {
        let tmp = tempdir().unwrap();
        let paths = paths_in(tmp.path());
        let (holder, _ready) = spawn_lock_holder(&paths.vm_lock);
        fs::write(&paths.vm_pid, format!("{}\n", holder.0.id())).unwrap();
        fs::write(&paths.agent_sock, b"live").unwrap();

        let err = stop_vm_within(
            &paths,
            false,
            Duration::from_millis(40),
            Duration::from_millis(40),
        )
        .unwrap_err();

        assert!(err.to_string().contains("did not shut down"), "{err}");
        assert!(is_vm_locked(&paths.vm_lock));
        assert!(paths.vm_lock.exists());
        assert!(
            paths.agent_sock.exists(),
            "stop must not unlink sockets while vm.lock is still held"
        );
    }

    #[test]
    fn stop_force_kills_holder_and_releases_lock() {
        let tmp = tempdir().unwrap();
        let paths = paths_in(tmp.path());
        let (mut holder, _ready) = spawn_lock_holder(&paths.vm_lock);
        let inode = fs::metadata(&paths.vm_lock).unwrap().ino();
        fs::write(&paths.vm_pid, format!("{}\n", holder.0.id())).unwrap();
        fs::write(&paths.agent_sock, b"live").unwrap();
        fs::write(&paths.waypipe_sock, b"live").unwrap();

        stop_vm_within(
            &paths,
            true,
            Duration::from_millis(40),
            Duration::from_millis(200),
        )
        .unwrap();

        let status = holder
            .0
            .wait()
            .expect("holder should already have been killed");
        assert!(!status.success() || status.code().is_none());
        assert!(!paths.agent_sock.exists());
        assert!(!paths.waypipe_sock.exists());
        assert!(!paths.vm_pid.exists());
        assert_lock_unlocked_and_reusable(&paths.vm_lock, inode);
    }

    #[test]
    fn stop_force_keeps_sockets_when_the_lock_survives_the_kill() {
        let tmp = tempdir().unwrap();
        let paths = paths_in(tmp.path());
        let (_holder, _ready) = spawn_lock_holder(&paths.vm_lock);
        // pid 1 must never be signalled, so the holder keeps the lock.
        fs::write(&paths.vm_pid, "1\n").unwrap();
        fs::write(&paths.agent_sock, b"live").unwrap();

        let err = stop_vm_within(
            &paths,
            true,
            Duration::from_millis(20),
            Duration::from_millis(20),
        )
        .unwrap_err();

        assert!(is_vm_locked(&paths.vm_lock), "{err}");
        assert!(
            paths.agent_sock.exists(),
            "sockets must stay while vm.lock is held: {err}"
        );
        assert!(paths.vm_lock.exists());
    }

    #[test]
    fn stop_force_kills_holder_when_agent_backlog_is_full() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        let tmp = tempdir().unwrap();
        let paths = paths_in(tmp.path());

        let raw_fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(raw_fd >= 0);
        let listener = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let bytes = paths.agent_sock.as_os_str().as_bytes();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr().cast::<libc::c_char>(),
                addr.sun_path.as_mut_ptr(),
                bytes.len(),
            );
        }
        let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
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
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN)
                );
                break;
            }
        }
        assert!(
            !fillers.is_empty(),
            "expected at least one queued connection"
        );

        let (mut holder, _ready) = spawn_lock_holder(&paths.vm_lock);
        let inode = fs::metadata(&paths.vm_lock).unwrap().ino();
        fs::write(&paths.vm_pid, format!("{}\n", holder.0.id())).unwrap();

        let started = Instant::now();
        stop_vm_within(
            &paths,
            true,
            Duration::from_secs(5),
            Duration::from_millis(200),
        )
        .unwrap();
        let elapsed = started.elapsed();

        let status = holder.0.wait().expect("holder should have been killed");
        assert!(!status.success() || status.code().is_none());
        assert!(
            elapsed < Duration::from_secs(4),
            "force stop took {elapsed:?} with a full agent backlog (should skip 5s graceful wait)"
        );
        assert!(!paths.agent_sock.exists());
        assert!(!paths.vm_pid.exists());
        assert_lock_unlocked_and_reusable(&paths.vm_lock, inode);
    }

    #[test]
    fn ensure_run_dir_perms_sets_mode_0700() {
        let tmp = tempdir().unwrap();
        let run = tmp.path().join("run");
        fs::create_dir_all(&run).unwrap();
        fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).unwrap();

        ensure_run_dir_perms(&run).unwrap();

        let meta = fs::metadata(&run).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert_eq!(meta.gid(), unsafe { libc::getgid() });
    }

    #[test]
    fn prepare_log_file_truncates_and_tail_log_lines_returns_last_lines() {
        let tmp = tempdir().unwrap();
        let log = tmp.path().join("supervisor.log");
        fs::write(&log, b"previous run output\n").unwrap();

        drop(prepare_log_file(&log).unwrap());

        assert_eq!(fs::read(&log).unwrap(), b"");
        assert!(fs::metadata(&log).unwrap().uid() == unsafe { libc::geteuid() });

        let mut contents = String::new();
        for line in 1..=25 {
            contents.push_str(&format!("line-{line}\n"));
        }
        fs::write(&log, contents).unwrap();
        let tail = tail_log_lines(&log, 20);
        assert!(tail.starts_with("line-6\n"), "{tail}");
        assert!(tail.ends_with("line-25"), "{tail}");
        assert!(!tail.contains("line-5\n"), "{tail}");
        assert_eq!(tail_log_lines(&tmp.path().join("missing.log"), 20), "");
    }

    #[test]
    fn builds_krun_child_args_and_flags() {
        assert_eq!(
            build_krun_child_args("spike", 1000, 1000, false, false),
            vec![
                "__vm-krun",
                "spike",
                "--host-uid",
                "1000",
                "--host-gid",
                "1000"
            ]
        );

        assert_eq!(
            build_krun_child_args("spike", 1000, 1001, true, true),
            vec![
                "__vm-krun",
                "spike",
                "--host-uid",
                "1000",
                "--host-gid",
                "1001",
                "--foreground",
                "--fido2"
            ]
        );
    }

    fn command_args(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    fn command_envs(cmd: &Command) -> BTreeMap<String, Option<String>> {
        cmd.get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    #[test]
    fn build_vm_krun_command_forwards_flags_and_cross_domain_env() {
        let proj = sample_project();
        let exe = Path::new("/opt/sanpedro");
        let bg = std::env::var_os("DISPLAY");
        let bg_pw_remote = std::env::var_os("PIPEWIRE_REMOTE");
        let bg_pw_runtime = std::env::var_os("PIPEWIRE_RUNTIME_DIR");

        let cmd = build_vm_krun_command(exe, &proj, true, 1000, 1000, true, &DisplayBackend::None);
        assert_eq!(cmd.get_program(), exe.as_os_str());
        assert_eq!(
            command_args(&cmd),
            vec![
                "__vm-krun",
                "acme",
                "--host-uid",
                "1000",
                "--host-gid",
                "1000",
                "--foreground",
                "--fido2"
            ]
        );
        assert!(command_envs(&cmd).is_empty());

        let cross_no_pipewire = DisplayBackend::CrossDomain {
            wayland_socket: PathBuf::from("/run/user/1000/wayland-1"),
            pipewire: false,
            vram_shm_bytes: 0,
        };
        let cmd = build_vm_krun_command(exe, &proj, false, 1000, 1001, false, &cross_no_pipewire);
        assert_eq!(
            command_args(&cmd),
            vec![
                "__vm-krun",
                "acme",
                "--host-uid",
                "1000",
                "--host-gid",
                "1001"
            ]
        );
        let envs = command_envs(&cmd);
        assert_eq!(envs.get("DISPLAY"), Some(&None));
        assert_eq!(envs.get("PIPEWIRE_REMOTE"), Some(&None));
        assert_eq!(
            envs.get("PIPEWIRE_RUNTIME_DIR"),
            Some(&Some("/dev/null".to_string()))
        );

        let cross_pipewire = DisplayBackend::CrossDomain {
            wayland_socket: PathBuf::from("/run/user/1000/wayland-1"),
            pipewire: true,
            vram_shm_bytes: 0,
        };
        let cmd = build_vm_krun_command(exe, &proj, false, 1000, 1000, false, &cross_pipewire);
        let envs = command_envs(&cmd);
        assert_eq!(envs.get("DISPLAY"), Some(&None));
        assert!(!envs.keys().any(|key| key.starts_with("PIPEWIRE_")));

        // The supervisor's own environment must not be mutated.
        assert_eq!(std::env::var_os("DISPLAY"), bg);
        assert_eq!(std::env::var_os("PIPEWIRE_REMOTE"), bg_pw_remote);
        assert_eq!(std::env::var_os("PIPEWIRE_RUNTIME_DIR"), bg_pw_runtime);
    }
}
