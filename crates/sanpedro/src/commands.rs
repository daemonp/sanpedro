use crate::cli::{
    AutostartAction, Command, DesktopAction, ImageCommand, KernelCommand, OpenCodeAction,
    ProxyAction, SessionConnect, ShellKind, SshAction, WarpAction, session_connect,
};
use crate::client::{AgentClient, is_stdin_tty, is_stdout_tty};
use crate::completions::{complete_words, completion_script, format_candidates};
use crate::config::{
    GlobalConfig, MountSpec, default_config_path, load_global_config, load_project_config,
    save_project_config,
};
use crate::doctor::{print_doctor_report, run_doctor};
use crate::lock::{is_vm_locked, read_pid};
use crate::proxy::{
    format_proxy_host, is_proxy_listening, proxy_display_url, proxy_url, render_proxy_env,
};
use crate::ssh::{
    parse_ssh_pubkey_input, remove_key_from_authorized_keys, render_ssh_client_config,
    start_ssh_service, sync_ssh_host_files,
};
use crate::store::{
    InitOptions, ProjectPaths, ensure_proxy_port, ensure_ssh_port, gc_storage,
    init_project_with_options, is_rootfs_outdated, list_projects, load_project, remove_project,
    rollback_project, upgrade_project,
};
use crate::vm::{
    ensure_running, run_krun_in_userns, run_vm_in_process, start_opencode_service, start_vm,
    stop_vm, sync_opencode_service_config,
};
use crate::warp::{
    GUEST_WARP_SERVICE, query_warp_cli_status, require_warp_enabled, start_warp_service,
    warp_cli_argv,
};
use anyhow::{Context, Result, bail};
use sanpedro_proto::boot::{DisplayMode, NetMode};
use sanpedro_proto::rpc::{ServerMessage, ServiceAction};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command as ProcCommand;

fn locate_script_with(
    env_var: &str,
    rel_path: &str,
    exe_path: Option<&Path>,
    manifest_dir: &Path,
) -> Result<PathBuf> {
    if let Ok(path) = std::env::var(env_var) {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let cwd_candidate = PathBuf::from(rel_path);
    if cwd_candidate.is_file() {
        return Ok(cwd_candidate);
    }
    // Packaged installation: e.g. /usr/bin/sanpedro -> /usr/share/sanpedro/<rel_path>
    if let Some(prefix) = exe_path.and_then(|p| p.parent()).and_then(|p| p.parent()) {
        let sibling_candidate = prefix.join("share/sanpedro").join(rel_path);
        if sibling_candidate.is_file() {
            return Ok(sibling_candidate);
        }
    }
    let system_candidate = Path::new("/usr/share/sanpedro").join(rel_path);
    if system_candidate.is_file() {
        return Ok(system_candidate);
    }
    let manifest_candidate = manifest_dir.join("../..").join(rel_path);
    if manifest_candidate.is_file() {
        return Ok(manifest_candidate);
    }
    bail!(
        "could not locate {rel_path} (set {env_var}, install sanpedro assets, or run from repo root)"
    )
}

fn locate_build_script() -> Result<PathBuf> {
    let exe = std::env::current_exe().ok();
    locate_script_with(
        "SANPEDRO_BUILD_SCRIPT",
        "rootfs/build.sh",
        exe.as_deref(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

fn locate_kernel_build_script() -> Result<PathBuf> {
    let exe = std::env::current_exe().ok();
    locate_script_with(
        "SANPEDRO_KERNEL_BUILD_SCRIPT",
        "kernel/build.sh",
        exe.as_deref(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

/// Open the guest agent using the policy from [`session_connect`].
///
/// Control RPCs call [`AgentClient::connect_with_timeout`]. Interactive and
/// streaming sessions call [`AgentClient::connect`] so a quiet shell is not
/// cut by a short read timeout.
fn connect_agent(policy: SessionConnect, sock: &Path) -> Result<AgentClient> {
    match policy {
        SessionConnect::Control(timeout) => AgentClient::connect_with_timeout(sock, timeout),
        SessionConnect::Interactive => AgentClient::connect(sock),
    }
}

fn expect_policy(policy: Option<SessionConnect>) -> Result<SessionConnect> {
    policy.context("internal error: command opens an agent socket without a connect policy")
}

fn run_interactive_tool(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    binary: &str,
    args: Vec<String>,
) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    ensure_running(global, &proj, &paths)?;
    let mut argv = vec![binary.to_string()];
    argv.extend(args);
    let client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
    if is_stdin_tty() && is_stdout_tty() {
        client.exec_pty(argv, Some("/workspace".into()), BTreeMap::new())
    } else {
        client.exec_piped(argv, Some("/workspace".into()), BTreeMap::new())
    }
}

#[derive(Debug, serde::Serialize)]
struct ListEntryJson {
    name: String,
    state: &'static str,
    net: &'static str,
    display: &'static str,
    opencode_port: u16,
    workspace: String,
    rootfs_outdated: bool,
}

#[derive(Debug, serde::Serialize)]
struct ServiceStatusJson {
    name: String,
    running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
}

#[derive(Debug, serde::Serialize)]
struct JobStatusJson {
    pid: u32,
    command: String,
}

#[derive(Debug, serde::Serialize)]
struct ProjectStatusJson {
    name: String,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_pid: Option<u32>,
    cpus: u8,
    ram_mib: u32,
    net: &'static str,
    display: &'static str,
    workspace: String,
    opencode_port: u16,
    opencode_autostart: bool,
    ssh_port: u16,
    ssh_enabled: bool,
    proxy_enabled: bool,
    proxy_bind: String,
    proxy_port: u16,
    notifications_enabled: bool,
    warp_enabled: bool,
    warp_autostart: bool,
    yubikey_fido2: bool,
    rootfs_outdated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    uptime_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_backend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_ready: Option<bool>,
    services: Vec<ServiceStatusJson>,
    active_jobs: Vec<JobStatusJson>,
}

fn collect_project_status(
    global: &GlobalConfig,
    proj: &crate::config::ProjectConfig,
    paths: &ProjectPaths,
    policy: Option<SessionConnect>,
) -> Result<ProjectStatusJson> {
    let running = is_vm_locked(&paths.vm_lock);
    let host_pid = if running {
        read_pid(&paths.vm_pid)
    } else {
        None
    };
    let mut out = ProjectStatusJson {
        name: proj.name.clone(),
        state: if running { "running" } else { "stopped" },
        host_pid,
        cpus: proj.cpus,
        ram_mib: proj.ram_mib,
        net: proj.net.as_str(),
        display: proj.display.as_str(),
        workspace: paths.workspace.display().to_string(),
        opencode_port: proj.opencode.port,
        opencode_autostart: proj.opencode.autostart,
        ssh_port: proj.ssh.port,
        ssh_enabled: proj.ssh.enabled,
        proxy_enabled: proj.proxy.enabled,
        proxy_bind: proj.proxy.bind.clone(),
        proxy_port: proj.proxy.port,
        notifications_enabled: proj.notifications.enabled && proj.display != DisplayMode::None,
        warp_enabled: proj.warp.enabled,
        warp_autostart: proj.warp.autostart,
        yubikey_fido2: proj.yubikey.fido2,
        rootfs_outdated: is_rootfs_outdated(global, paths),
        uptime_secs: None,
        display_backend: None,
        display_ready: None,
        services: Vec::new(),
        active_jobs: Vec::new(),
    };

    if running {
        let policy = expect_policy(policy)?;
        if let Ok(mut client) = connect_agent(policy, &paths.agent_sock)
            && let Ok(ServerMessage::StatusReport {
                uptime_secs,
                active_jobs,
                services,
                display_backend,
                display_ready,
            }) = client.status()
        {
            out.uptime_secs = Some(uptime_secs);
            out.display_backend = Some(display_backend);
            out.display_ready = Some(display_ready);
            out.services = services
                .into_iter()
                .map(|s| ServiceStatusJson {
                    name: s.name,
                    running: s.running,
                    pid: s.pid,
                    port: s.port,
                })
                .collect();
            out.active_jobs = active_jobs
                .into_iter()
                .map(|j| JobStatusJson {
                    pid: j.pid,
                    command: j.command,
                })
                .collect();
        }
    }
    Ok(out)
}

fn format_service_line(s: &ServiceStatusJson) -> String {
    let state = if s.running { "running" } else { "stopped" };
    let mut details = Vec::new();
    if let Some(pid) = s.pid {
        details.push(format!("pid {pid}"));
    }
    if let Some(port) = s.port {
        details.push(format!("port {port}"));
    }
    if details.is_empty() {
        format!("{} ({state})", s.name)
    } else {
        format!("{} ({state}, {})", s.name, details.join(", "))
    }
}

fn print_project_status_human(st: &ProjectStatusJson) {
    println!("Jail:      {}", st.name);
    println!("State:     {}", st.state);
    if let Some(pid) = st.host_pid {
        println!("Host PID:  {pid}");
    }
    println!("Resources: {} vCPUs, {} MiB RAM", st.cpus, st.ram_mib);
    println!("Backends:  net={}, display={}", st.net, st.display);
    println!("Workspace: {}", st.workspace);
    if st.rootfs_outdated {
        println!(
            "Rootfs:    outdated (run `sanpedro {} upgrade` after stopping)",
            st.name
        );
    }
    println!(
        "OpenCode:  port {} (autostart={})",
        st.opencode_port, st.opencode_autostart
    );
    if st.ssh_port > 0 {
        println!(
            "SSH:       port {} (enabled={})",
            st.ssh_port, st.ssh_enabled
        );
    }
    if st.proxy_port > 0 {
        println!(
            "Proxy:     socks5h://{}:{} (enabled={})",
            format_proxy_host(&st.proxy_bind),
            st.proxy_port,
            st.proxy_enabled
        );
    }
    if st.warp_enabled {
        println!("WARP:      enabled (autostart={})", st.warp_autostart);
    }
    println!("YubiKey:   fido2={}", st.yubikey_fido2);
    println!(
        "Notifications: {}",
        if st.notifications_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );

    if let Some(uptime) = st.uptime_secs {
        println!("Uptime:    {uptime}s");
    }
    if let (Some(backend), Some(ready)) = (&st.display_backend, st.display_ready) {
        println!("Display:   {backend} (ready={ready})");
    }
    if st.state == "running" && st.uptime_secs.is_some() {
        if st.services.is_empty() {
            println!("Services:  none");
        } else {
            for service in &st.services {
                println!("Service:   {}", format_service_line(service));
            }
        }
        for job in &st.active_jobs {
            println!("Job:       pid {} ({})", job.pid, job.command);
        }
    }
}

fn build_image(global: &GlobalConfig, action: ImageCommand) -> Result<i32> {
    match action {
        ImageCommand::Build => {
            let script = locate_build_script()?;
            let status = ProcCommand::new(&script)
                .env("SANPEDRO_DATA_DIR", global.data_dir_path())
                .status()
                .with_context(|| format!("failed to execute {}", script.display()))?;
            Ok(status.code().unwrap_or(1))
        }
    }
}

fn build_kernel(global: &GlobalConfig, action: KernelCommand) -> Result<i32> {
    match action {
        KernelCommand::Build => {
            let script = locate_kernel_build_script()?;
            let status = ProcCommand::new(&script)
                .env("SANPEDRO_DATA_DIR", global.data_dir_path())
                .status()
                .with_context(|| format!("failed to execute {}", script.display()))?;
            Ok(status.code().unwrap_or(1))
        }
    }
}

fn parse_mount_flag(raw: &str) -> Result<MountSpec> {
    let parts: Vec<&str> = raw.split(':').collect();
    match parts.as_slice() {
        [host, guest] if !host.is_empty() && !guest.is_empty() => Ok(MountSpec {
            host: (*host).to_string(),
            guest: (*guest).to_string(),
            ro: true,
        }),
        [host, guest, mode] if !host.is_empty() && !guest.is_empty() => {
            let ro = match *mode {
                "ro" => true,
                "rw" => false,
                other => bail!("invalid mount mode '{other}' in '{raw}'; expected 'ro' or 'rw'"),
            };
            Ok(MountSpec {
                host: (*host).to_string(),
                guest: (*guest).to_string(),
                ro,
            })
        }
        _ => bail!(
            "invalid --mount '{raw}': expected HOST:GUEST or HOST:GUEST:ro|rw (e.g. ~/.agents/skills:/home/sanpedro/.agents/skills:ro)"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn init(
    global: &GlobalConfig,
    name: &str,
    workspace: Option<&str>,
    net: Option<NetMode>,
    display: Option<DisplayMode>,
    cpus: Option<u8>,
    ram_mib: Option<u32>,
    raw_mounts: Vec<String>,
    ssh: bool,
    raw_ssh_keys: Vec<String>,
    proxy: bool,
    no_notifications: bool,
    warp: bool,
) -> Result<i32> {
    let mounts: Vec<MountSpec> = raw_mounts
        .iter()
        .map(|raw| parse_mount_flag(raw))
        .collect::<Result<Vec<_>>>()?;
    let mut ssh_authorized_keys = Vec::new();
    for raw in &raw_ssh_keys {
        for key in parse_ssh_pubkey_input(raw)? {
            if !ssh_authorized_keys.contains(&key) {
                ssh_authorized_keys.push(key);
            }
        }
    }
    let ssh_enabled = ssh || !ssh_authorized_keys.is_empty();
    let (proj, paths) = init_project_with_options(
        global,
        name,
        InitOptions {
            workspace,
            net,
            display,
            cpus,
            ram_mib,
            mounts,
            ssh_enabled,
            ssh_authorized_keys,
            proxy_enabled: proxy,
            no_notifications,
            warp_enabled: warp,
        },
    )?;
    if proj.ssh.enabled {
        sync_ssh_host_files(&proj, &paths)?;
    }
    println!("Initialized jail '{}'", proj.name);
    println!("  Config:    {}", paths.config_file.display());
    println!("  Rootfs:    {}", paths.rootfs.display());
    println!("  Home:      {}", paths.home.display());
    println!("  Workspace: {}", paths.workspace.display());
    println!("  OpenCode:  http://127.0.0.1:{}", proj.opencode.port);
    if proj.ssh.enabled {
        println!(
            "  SSH:       sanpedro@127.0.0.1:{} (enabled)",
            proj.ssh.port
        );
    }
    if proj.proxy.enabled {
        println!("  Proxy:     {} (enabled)", proxy_display_url(&proj.proxy));
    }
    if proj.warp.enabled {
        println!(
            "  WARP:      enabled (net={}, autostart={})",
            proj.net.as_str(),
            proj.warp.autostart
        );
    }
    println!();
    println!(
        "Credentials are isolated per jail (never copied from host). Enter or authenticate inside:"
    );
    println!("  sanpedro {}", proj.name);
    if proj.ssh.enabled {
        println!("  sanpedro {} ssh", proj.name);
    }
    if proj.proxy.enabled {
        println!("  eval \"$(sanpedro {} proxy env)\"", proj.name);
    }
    if proj.warp.enabled {
        println!("  sanpedro {} warp start", proj.name);
        println!("  sanpedro {} warp cli registration new <org>", proj.name);
    }
    println!("  sanpedro {} gh auth login", proj.name);
    println!("  sanpedro {} claude", proj.name);
    println!("  sanpedro {} agy", proj.name);
    println!("  sanpedro {} opencode", proj.name);
    Ok(0)
}

fn list(global: &GlobalConfig, json: bool) -> Result<i32> {
    let items = list_projects(global)?;
    if json {
        let rows: Vec<ListEntryJson> = items
            .into_iter()
            .map(|(proj, paths)| ListEntryJson {
                state: if is_vm_locked(&paths.vm_lock) {
                    "running"
                } else {
                    "stopped"
                },
                net: proj.net.as_str(),
                display: proj.display.as_str(),
                opencode_port: proj.opencode.port,
                rootfs_outdated: is_rootfs_outdated(global, &paths),
                workspace: paths.workspace.display().to_string(),
                name: proj.name,
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(0);
    }
    if items.is_empty() {
        println!("No jails configured. Create one with `sanpedro init <name>`.");
        return Ok(0);
    }
    println!(
        "{:<16} {:<9} {:<8} {:<13} {:<9} WORKSPACE",
        "NAME", "STATE", "NET", "DISPLAY", "OPENCODE"
    );
    for (proj, paths) in items {
        let state = if is_vm_locked(&paths.vm_lock) {
            "running"
        } else {
            "stopped"
        };
        let suffix = if is_rootfs_outdated(global, &paths) {
            " [outdated]"
        } else {
            ""
        };
        println!(
            "{:<16} {:<9} {:<8} {:<13} {:<9} {}{suffix}",
            proj.name,
            state,
            proj.net.as_str(),
            proj.display.as_str(),
            proj.opencode.port,
            paths.workspace.display()
        );
    }
    Ok(0)
}

fn status(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: Option<String>,
    json: bool,
) -> Result<i32> {
    if let Some(name) = name {
        let (proj, paths) = load_project(global, &name)?;
        let st = collect_project_status(global, &proj, &paths, policy)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&st)?);
        } else {
            print_project_status_human(&st);
        }
    } else {
        let items = list_projects(global)?;
        if json {
            let mut all = Vec::with_capacity(items.len());
            for (proj, paths) in &items {
                all.push(collect_project_status(global, proj, paths, policy)?);
            }
            println!("{}", serde_json::to_string_pretty(&all)?);
            return Ok(0);
        }
        if items.is_empty() {
            println!("No jails configured.");
            return Ok(0);
        }
        for (i, (proj, paths)) in items.iter().enumerate() {
            if i > 0 {
                println!("---");
            }
            let st = collect_project_status(global, proj, paths, policy)?;
            print_project_status_human(&st);
        }
    }
    Ok(0)
}

fn doctor(global: &GlobalConfig, json: bool) -> Result<i32> {
    let report = run_doctor(global);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_doctor_report(&report);
    }
    Ok(if report.ok { 0 } else { 1 })
}

fn resolve_log_path(paths: &ProjectPaths, stream: &str) -> Result<PathBuf> {
    if stream.is_empty() || stream.contains('/') || stream.contains('\\') || stream.contains("..") {
        bail!("invalid log stream '{stream}'");
    }
    let path = match stream {
        "console" => paths.console_log.clone(),
        "supervisor" => paths.run_dir.join("supervisor.log"),
        "passt" => paths.passt_log.clone(),
        "waypipe" => paths.run_dir.join("waypipe-host.log"),
        other => {
            let filename = if other.ends_with(".log") {
                other.to_string()
            } else {
                format!("{other}.log")
            };
            paths.home.join(".local/state/sanpedro").join(filename)
        }
    };
    Ok(path)
}

fn logs(
    global: &GlobalConfig,
    name: &str,
    stream: &str,
    lines: usize,
    follow: bool,
    list_only: bool,
) -> Result<i32> {
    let (_proj, paths) = load_project(global, name)?;
    if list_only {
        let mut found: Vec<(String, PathBuf, u64)> = Vec::new();
        for (label, path) in [
            ("console", paths.console_log.clone()),
            ("supervisor", paths.run_dir.join("supervisor.log")),
            ("passt", paths.passt_log.clone()),
            ("waypipe", paths.run_dir.join("waypipe-host.log")),
        ] {
            if let Ok(meta) = fs::metadata(&path) {
                found.push((label.to_string(), path, meta.len()));
            }
        }
        let guest_state = paths.home.join(".local/state/sanpedro");
        if let Ok(entries) = fs::read_dir(&guest_state) {
            let mut guest_logs: Vec<(String, PathBuf, u64)> = entries
                .flatten()
                .filter_map(|e| {
                    let fname = e.file_name().to_str()?.to_string();
                    let stem = fname.strip_suffix(".log")?.to_string();
                    let meta = e.metadata().ok()?;
                    meta.is_file().then_some((stem, e.path(), meta.len()))
                })
                .collect();
            guest_logs.sort_by(|a, b| a.0.cmp(&b.0));
            found.extend(guest_logs);
        }
        if found.is_empty() {
            println!("No log files found yet for '{name}'.");
        } else {
            for (label, path, size) in found {
                println!("{label:<18} {:>8} B  {}", size, path.display());
            }
        }
        return Ok(0);
    }

    let path = resolve_log_path(&paths, stream)?;
    if !path.is_file() {
        bail!(
            "log stream '{stream}' not found at {} (run `sanpedro {name} logs --list` to see available streams)",
            path.display()
        );
    }

    if follow {
        let status = ProcCommand::new("tail")
            .args(["-n", &lines.to_string(), "-F"])
            .arg(&path)
            .status()
            .with_context(|| format!("failed to run `tail -F {}`", path.display()))?;
        return Ok(status.code().unwrap_or(1));
    }

    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read log {}", path.display()))?;
    let all: Vec<&str> = raw.lines().collect();
    let start = all.len().saturating_sub(lines);
    for line in &all[start..] {
        println!("{line}");
    }
    Ok(0)
}

fn edit(global: &GlobalConfig, name: &str) -> Result<i32> {
    let (_proj, paths) = load_project(global, name)?;
    let editor = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("EDITOR").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "vi".to_string());
    let mut parts = editor.split_whitespace();
    let bin = parts.next().unwrap_or("vi");
    let status = ProcCommand::new(bin)
        .args(parts)
        .arg(&paths.config_file)
        .status()
        .with_context(|| format!("failed to launch editor '{editor}'"))?;
    if !status.success() {
        return Ok(status.code().unwrap_or(1));
    }
    let updated = load_project_config(&paths.config_file).with_context(|| {
        format!(
            "configuration validation failed after editing {}",
            paths.config_file.display()
        )
    })?;
    if updated.name != name {
        bail!(
            "config `name` changed from '{name}' to '{}'; renaming jails in project.toml is not supported",
            updated.name
        );
    }
    if is_vm_locked(&paths.vm_lock) {
        println!(
            "Validated {}. Note: '{name}' is currently running — run `sanpedro {name} restart` to apply changes.",
            paths.config_file.display()
        );
    } else {
        println!("Validated {}.", paths.config_file.display());
    }
    Ok(0)
}

fn rollback(global: &GlobalConfig, name: &str) -> Result<i32> {
    let paths = rollback_project(global, name)?;
    println!(
        "Rolled back '{name}' rootfs from previous snapshot (former rootfs kept at {})",
        paths.rootfs_prev.display()
    );
    Ok(0)
}

fn start(global: &GlobalConfig, name: &str, foreground: bool) -> Result<i32> {
    let (mut proj, paths) = load_project(global, name)?;
    if proj.proxy.enabled && proj.proxy.port == 0 {
        ensure_proxy_port(global, &mut proj, &paths)?;
    }
    start_vm(global, &proj, &paths, foreground)?;
    if !foreground {
        println!("Started VM '{}'", proj.name);
    }
    Ok(0)
}

fn stop(global: &GlobalConfig, name: &str, force: bool) -> Result<i32> {
    let (_proj, paths) = load_project(global, name)?;
    stop_vm(&paths, force)?;
    println!("Stopped VM '{name}'");
    Ok(0)
}

fn restart(global: &GlobalConfig, name: &str, force: bool) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    if is_vm_locked(&paths.vm_lock) {
        stop_vm(&paths, force)?;
    }
    start_vm(global, &proj, &paths, false)?;
    println!("Restarted VM '{}'", proj.name);
    Ok(0)
}

fn shell(global: &GlobalConfig, policy: Option<SessionConnect>, name: &str) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    ensure_running(global, &proj, &paths)?;
    let client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
    if is_stdin_tty() && is_stdout_tty() {
        client.exec_pty(
            vec!["/bin/zsh".into(), "-l".into()],
            Some("/workspace".into()),
            BTreeMap::new(),
        )
    } else {
        client.exec_piped(
            vec!["/bin/zsh".into()],
            Some("/workspace".into()),
            BTreeMap::new(),
        )
    }
}

fn exec(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    cwd: Option<String>,
    tty: bool,
    cmd: Vec<String>,
) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    ensure_running(global, &proj, &paths)?;
    let client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
    let cwd = cwd.unwrap_or_else(|| "/workspace".into());
    if tty && is_stdin_tty() && is_stdout_tty() {
        client.exec_pty(cmd, Some(cwd), BTreeMap::new())
    } else {
        client.exec_piped(cmd, Some(cwd), BTreeMap::new())
    }
}

fn chromium_argv(proj: &crate::config::ProjectConfig, extra_args: &[String]) -> Vec<String> {
    let mut argv = vec![
        "/usr/bin/chromium".to_string(),
        "--ozone-platform=wayland".to_string(),
        "--enable-features=UseOzonePlatform".to_string(),
        format!("--class={}", proj.window.class),
        "--user-data-dir=/home/sanpedro/.config/chromium".to_string(),
        "--no-first-run".to_string(),
    ];
    if !extra_args.is_empty() {
        // End of options: URLs or user arguments must not inject Chromium flags.
        argv.push("--".to_string());
        argv.extend(extra_args.iter().cloned());
    }
    argv
}

fn ghostty_argv(proj: &crate::config::ProjectConfig, cmd: &[String]) -> Vec<String> {
    let title = format!("{}Terminal", proj.window.title_prefix);
    let mut argv = vec![
        "/usr/bin/ghostty".to_string(),
        "--gtk-single-instance=false".to_string(),
        format!("--class={}", proj.window.class),
        format!("--title={title}"),
        "--working-directory=/workspace".to_string(),
    ];
    if !cmd.is_empty() {
        argv.push("-e".to_string());
        argv.extend(cmd.iter().cloned());
    }
    argv
}

fn opencode_desktop_argv(args: &[String]) -> Vec<String> {
    let mut argv = vec!["/usr/bin/opencode-desktop".to_string()];
    argv.extend(args.iter().cloned());
    argv
}

fn quote_desktop_arg(arg: &str) -> String {
    let escaped_pct = arg.replace('%', "%%");
    let needs_quote = escaped_pct.is_empty()
        || escaped_pct.chars().any(|c| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '>'
                        | '<'
                        | '~'
                        | '|'
                        | '&'
                        | ';'
                        | '$'
                        | '*'
                        | '?'
                        | '#'
                        | '('
                        | ')'
                        | '`'
                )
        });
    if !needs_quote {
        return escaped_pct;
    }
    let mut out = String::with_capacity(escaped_pct.len() + 2);
    out.push('"');
    for c in escaped_pct.chars() {
        if matches!(c, '"' | '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn format_desktop_exec(argv: &[String]) -> String {
    argv.iter()
        .map(|a| quote_desktop_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn validate_desktop_filename(name: &str) -> Result<String> {
    let filename = if name.ends_with(".desktop") {
        name.to_string()
    } else {
        format!("{name}.desktop")
    };
    if filename == ".desktop"
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
    {
        bail!("invalid .desktop filename '{name}'");
    }
    Ok(filename)
}

fn host_applications_dir() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("applications"));
    }
    let home = std::env::var("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".local/share/applications"))
}

fn require_gui_display(proj: &crate::config::ProjectConfig, paths: &ProjectPaths) -> Result<()> {
    if proj.display == DisplayMode::None {
        bail!(
            "project '{}' has display = \"none\"; set display = \"cross-domain\" or \"waypipe\" in {}",
            proj.name,
            paths.config_file.display()
        );
    }
    Ok(())
}

fn chrome(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    url: Option<String>,
) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    require_gui_display(&proj, &paths)?;
    ensure_running(global, &proj, &paths)?;
    let extra: Vec<String> = url.into_iter().collect();
    let argv = chromium_argv(&proj, &extra);
    let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
    let (pid, log_path) = client.launch_gui(
        argv,
        Some("/workspace".into()),
        BTreeMap::new(),
        "chromium".into(),
    )?;
    println!(
        "Launched Chromium for '{}' (guest PID {}, class={}, log={log_path})",
        proj.name, pid, proj.window.class
    );
    Ok(0)
}

fn term(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    cmd: Vec<String>,
) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    require_gui_display(&proj, &paths)?;
    ensure_running(global, &proj, &paths)?;
    let argv = ghostty_argv(&proj, &cmd);
    let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
    let (pid, log_path) = client.launch_gui(
        argv,
        Some("/workspace".into()),
        BTreeMap::new(),
        "ghostty".into(),
    )?;
    println!(
        "Launched Ghostty for '{}' (guest PID {}, class={}, log={log_path})",
        proj.name, pid, proj.window.class
    );
    Ok(0)
}

fn opencode_desktop(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    args: Vec<String>,
) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    require_gui_display(&proj, &paths)?;
    if !paths.rootfs.join("usr/bin/opencode-desktop").exists() {
        bail!(
            "opencode-desktop is not installed in '{}' rootfs; run `sanpedro {} stop && sanpedro {} upgrade` after `sanpedro image build`",
            proj.name,
            proj.name,
            proj.name
        );
    }
    ensure_running(global, &proj, &paths)?;
    sync_opencode_service_config(&proj, &paths)?;
    let argv = opencode_desktop_argv(&args);
    let env = BTreeMap::from([("OPENCODE_DISABLE_AUTOUPDATE".to_string(), "1".to_string())]);
    let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
    let (pid, log_path) = client.launch_gui(
        argv,
        Some("/workspace".into()),
        env,
        "opencode-desktop".into(),
    )?;
    println!(
        "Launched OpenCode Desktop for '{}' (guest PID {}, log={log_path})",
        proj.name, pid
    );
    Ok(0)
}

fn autostart(global: &GlobalConfig, name: &str, action: AutostartAction) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    let autostart_dir = paths.home.join(".config/autostart");
    match action {
        AutostartAction::List => {
            let mut found = Vec::new();
            for (scope, dir) in [
                ("system", paths.rootfs.join("etc/xdg/autostart")),
                ("user", autostart_dir),
            ] {
                if let Ok(entries) = fs::read_dir(&dir) {
                    let mut names: Vec<String> = entries
                        .flatten()
                        .filter_map(|e| {
                            let n = e.file_name().to_str()?.to_string();
                            n.ends_with(".desktop").then_some(n)
                        })
                        .collect();
                    names.sort();
                    for n in names {
                        found.push((scope, n));
                    }
                }
            }
            if found.is_empty() {
                println!("No autostart entries configured for '{}'.", proj.name);
            } else {
                for (scope, n) in found {
                    println!("{scope}\t{n}");
                }
            }
            Ok(0)
        }
        AutostartAction::Enable { target, args } => {
            fs::create_dir_all(&autostart_dir)
                .with_context(|| format!("failed to create {}", autostart_dir.display()))?;
            let (filename, contents) = match target.as_str() {
                "chromium" => {
                    let exec = format_desktop_exec(&chromium_argv(&proj, &args));
                    (
                        "sanpedro-chromium.desktop".to_string(),
                        format!(
                            "[Desktop Entry]\nType=Application\nName=Chromium ({})\nExec={exec}\nPath=/workspace\nTryExec=/usr/bin/chromium\nTerminal=false\n",
                            proj.name
                        ),
                    )
                }
                "ghostty" => {
                    let exec = format_desktop_exec(&ghostty_argv(&proj, &args));
                    (
                        "sanpedro-ghostty.desktop".to_string(),
                        format!(
                            "[Desktop Entry]\nType=Application\nName=Ghostty ({})\nExec={exec}\nPath=/workspace\nTryExec=/usr/bin/ghostty\nTerminal=false\n",
                            proj.name
                        ),
                    )
                }
                "opencode-desktop" => {
                    let mut env_argv = vec![
                        "/usr/bin/env".to_string(),
                        "OPENCODE_DISABLE_AUTOUPDATE=1".to_string(),
                    ];
                    env_argv.extend(opencode_desktop_argv(&args));
                    let exec = format_desktop_exec(&env_argv);
                    (
                        "sanpedro-opencode-desktop.desktop".to_string(),
                        format!(
                            "[Desktop Entry]\nType=Application\nName=OpenCode Desktop ({})\nExec={exec}\nPath=/workspace\nTryExec=/usr/bin/opencode-desktop\nTerminal=false\n",
                            proj.name
                        ),
                    )
                }
                raw => {
                    let src = Path::new(raw);
                    if !src.is_file() {
                        bail!(
                            "unknown autostart target '{raw}'; pass 'chromium', 'ghostty', 'opencode-desktop', or a path to a .desktop file"
                        );
                    }
                    let fname = src
                        .file_name()
                        .and_then(|n| n.to_str())
                        .context("invalid .desktop filename")?;
                    let fname = validate_desktop_filename(fname)?;
                    let body = fs::read_to_string(src)
                        .with_context(|| format!("failed to read {}", src.display()))?;
                    (fname, body)
                }
            };
            let dest = autostart_dir.join(&filename);
            fs::write(&dest, contents)
                .with_context(|| format!("failed to write {}", dest.display()))?;
            println!(
                "Enabled autostart '{filename}' for '{}' ({})",
                proj.name,
                dest.display()
            );
            Ok(0)
        }
        AutostartAction::Disable { target } => {
            let filename = match target.as_str() {
                "chromium" => "sanpedro-chromium.desktop".to_string(),
                "ghostty" => "sanpedro-ghostty.desktop".to_string(),
                "opencode-desktop" => "sanpedro-opencode-desktop.desktop".to_string(),
                other => validate_desktop_filename(other)?,
            };
            let dest = autostart_dir.join(&filename);
            if dest.exists() {
                fs::remove_file(&dest)
                    .with_context(|| format!("failed to remove {}", dest.display()))?;
                println!("Disabled autostart '{filename}' for '{}'", proj.name);
            } else {
                println!("Autostart '{filename}' was not enabled for '{}'", proj.name);
            }
            Ok(0)
        }
    }
}

fn desktop(global: &GlobalConfig, name: &str, action: DesktopAction) -> Result<i32> {
    let (proj, _paths) = load_project(global, name)?;
    let apps_dir = host_applications_dir()?;
    let chromium_file = apps_dir.join(format!("sanpedro-{}-chromium.desktop", proj.name));
    let ghostty_file = apps_dir.join(format!("sanpedro-{}-ghostty.desktop", proj.name));
    let opencode_desktop_file =
        apps_dir.join(format!("sanpedro-{}-opencode-desktop.desktop", proj.name));
    match action {
        DesktopAction::Install => {
            fs::create_dir_all(&apps_dir)
                .with_context(|| format!("failed to create {}", apps_dir.display()))?;
            let bin = std::env::current_exe()
                .context("failed to locate current sanpedro binary")?
                .display()
                .to_string();
            let chromium_exec =
                format_desktop_exec(&[bin.clone(), proj.name.clone(), "chrome".into()]);
            let ghostty_exec =
                format_desktop_exec(&[bin.clone(), proj.name.clone(), "term".into()]);
            let opencode_desktop_exec =
                format_desktop_exec(&[bin, proj.name.clone(), "opencode".into(), "desktop".into()]);
            fs::write(
                &chromium_file,
                format!(
                    "[Desktop Entry]\nType=Application\nName=Chromium ({})\nComment=Isolated San Pedro workspace browser\nExec={chromium_exec}\nIcon=chromium\nTerminal=false\nCategories=Network;WebBrowser;\nStartupWMClass={}\n",
                    proj.name, proj.window.class
                ),
            )?;
            fs::write(
                &ghostty_file,
                format!(
                    "[Desktop Entry]\nType=Application\nName=Ghostty ({})\nComment=Isolated San Pedro workspace terminal\nExec={ghostty_exec}\nIcon=com.mitchellh.ghostty\nTerminal=false\nCategories=System;TerminalEmulator;\nStartupWMClass={}\n",
                    proj.name, proj.window.class
                ),
            )?;
            fs::write(
                &opencode_desktop_file,
                format!(
                    "[Desktop Entry]\nType=Application\nName=OpenCode Desktop ({})\nComment=Isolated San Pedro OpenCode desktop app\nExec={opencode_desktop_exec}\nIcon=opencode\nTerminal=false\nCategories=Development;\nStartupWMClass=ai.opencode.desktop\n",
                    proj.name
                ),
            )?;
            println!("Installed host launchers:");
            println!("  {}", chromium_file.display());
            println!("  {}", ghostty_file.display());
            println!("  {}", opencode_desktop_file.display());
            Ok(0)
        }
        DesktopAction::Remove => {
            for path in [&chromium_file, &ghostty_file, &opencode_desktop_file] {
                if path.exists() {
                    fs::remove_file(path)
                        .with_context(|| format!("failed to remove {}", path.display()))?;
                    println!("Removed {}", path.display());
                }
            }
            Ok(0)
        }
    }
}

fn opencode(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    action: Option<OpenCodeAction>,
) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    match action {
        None => run_interactive_tool(global, policy, name, "opencode", Vec::new()),
        Some(OpenCodeAction::Start) => {
            ensure_running(global, &proj, &paths)?;
            start_opencode_service(&proj, &paths)?;
            println!(
                "OpenCode server started for '{}' at http://127.0.0.1:{}",
                proj.name, proj.opencode.port
            );
            Ok(0)
        }
        Some(OpenCodeAction::Stop) => {
            if !is_vm_locked(&paths.vm_lock) {
                println!("VM '{}' is stopped.", proj.name);
                return Ok(0);
            }
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            let _ = client.service("opencode", ServiceAction::Stop)?;
            println!("OpenCode server stopped for '{}'", proj.name);
            Ok(0)
        }
        Some(OpenCodeAction::Status) => {
            if !is_vm_locked(&paths.vm_lock) {
                println!(
                    "OpenCode '{}' stopped (VM not running, configured port {})",
                    proj.name, proj.opencode.port
                );
                return Ok(0);
            }
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            if let ServerMessage::ServiceReply {
                running, pid, port, ..
            } = client.service("opencode", ServiceAction::Status)?
            {
                let state = if running { "running" } else { "stopped" };
                let pid_str = pid.map_or_else(|| "none".to_string(), |p| p.to_string());
                println!(
                    "OpenCode '{}': {state} (pid={pid_str}, url=http://127.0.0.1:{})",
                    proj.name,
                    port.unwrap_or(proj.opencode.port)
                );
            }
            Ok(0)
        }
        Some(OpenCodeAction::Logs { lines }) => {
            ensure_running(global, &proj, &paths)?;
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            if let ServerMessage::ServiceReply {
                logs: Some(text), ..
            } = client.service("opencode", ServiceAction::Logs { tail_lines: lines })?
            {
                print!("{text}");
            }
            Ok(0)
        }
        Some(OpenCodeAction::Attach) => {
            ensure_running(global, &proj, &paths)?;
            start_opencode_service(&proj, &paths)?;
            let url = format!("http://127.0.0.1:{}", proj.opencode.port);
            if is_stdin_tty() && is_stdout_tty() {
                let status = ProcCommand::new("opencode")
                    .args(["--server", &url])
                    .env("OPENCODE_SERVER_PASSWORD", &proj.opencode.password)
                    .status()
                    .context("failed to run host `opencode --server`")?;
                Ok(status.code().unwrap_or(1))
            } else {
                println!("URL:      {url}");
                println!(
                    "Command:  OPENCODE_SERVER_PASSWORD={} opencode --server {url}",
                    proj.opencode.password
                );
                Ok(0)
            }
        }
        Some(OpenCodeAction::Desktop { args }) => opencode_desktop(global, policy, name, args),
        Some(OpenCodeAction::Pair { url, remote, yes }) => {
            ensure_running(global, &proj, &paths)?;
            start_opencode_service(&proj, &paths)?;
            let loopback_only_passt =
                proj.net == NetMode::Passt && !crate::net::opencode_forward_is_non_loopback(&proj);
            let detected_ip = if url.is_none() && !remote {
                if loopback_only_passt {
                    Some(Ipv4Addr::LOCALHOST)
                } else {
                    detect_host_lan_ip()
                }
            } else {
                None
            };
            let has_url = url.is_some();
            let port = proj.opencode.port;
            let (argv, auto_url) = opencode_pair_args(port, url, remote, yes, detected_ip);
            let mapping = match proj.net {
                NetMode::Passt => "passt",
                NetMode::Tsi => "TSI",
            };
            if let Some(u) = auto_url {
                if loopback_only_passt {
                    eprintln!(
                        "[sanpedro] OpenCode port {port} is bound to loopback on the host via {mapping} (127.0.0.1:{port}); pairing with {u} (pass --url <url> to override, or configure a non-loopback tcp_forwards entry to expose it on the LAN)"
                    );
                } else {
                    eprintln!(
                        "[sanpedro] port {port} is mapped on the host via {mapping}; pairing with {u} (pass --url http://127.0.0.1:{port} for local-only, or --url <url> to override)"
                    );
                }
            } else if !has_url && !remote {
                if loopback_only_passt {
                    eprintln!(
                        "[sanpedro] OpenCode port {port} is bound to loopback on the host via {mapping} (127.0.0.1:{port}); pair locally or pass --url <url> to override"
                    );
                } else {
                    eprintln!(
                        "[sanpedro] port {port} is mapped on the host via {mapping} (use http://127.0.0.1:{port} locally, or pass --url http://<host-ip>:{port} for other devices)"
                    );
                }
            }
            let client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            if is_stdin_tty() && is_stdout_tty() {
                client.exec_pty(argv, Some("/workspace".into()), BTreeMap::new())
            } else {
                client.exec_piped(argv, Some("/workspace".into()), BTreeMap::new())
            }
        }
    }
}

fn detect_host_lan_ip() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // connect() on a UDP socket only consults the routing table; no packets are sent.
    sock.connect((Ipv4Addr::new(1, 1, 1, 1), 80)).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() => {
            Some(ip)
        }
        _ => None,
    }
}

fn opencode_pair_args(
    port: u16,
    url: Option<String>,
    remote: bool,
    yes: bool,
    detected_ip: Option<Ipv4Addr>,
) -> (Vec<String>, Option<String>) {
    let mut argv = vec!["opencode".to_string(), "pair".to_string()];
    let auto_url = match (url, remote) {
        (Some(u), _) => {
            argv.push("--url".to_string());
            argv.push(u);
            None
        }
        (None, false) => detected_ip.map(|ip| {
            let u = format!("http://{ip}:{port}");
            argv.push("--url".to_string());
            argv.push(u.clone());
            u
        }),
        (None, true) => None,
    };
    if remote {
        argv.push("--remote".to_string());
    }
    if yes {
        argv.push("--yes".to_string());
    }
    (argv, auto_url)
}

fn upgrade(global: &GlobalConfig, name: &str) -> Result<i32> {
    let paths = upgrade_project(global, name)?;
    println!(
        "Upgraded '{name}' rootfs from base (previous snapshot kept at {}; home/ and workspace/ preserved)",
        paths.rootfs_prev.display()
    );
    Ok(0)
}

fn gc(global: &GlobalConfig, dry_run: bool, no_podman: bool) -> Result<i32> {
    let report = gc_storage(global, dry_run)?;
    let verb = if dry_run { "Would remove" } else { "Removed" };
    if report.removed_paths.is_empty() {
        println!("No stale rootfs trees found.");
    } else {
        for path in &report.removed_paths {
            println!("{verb}: {}", path.display());
        }
    }
    if !report.skipped_projects.is_empty() {
        println!(
            "Skipped locked/running projects (stop to remove rootfs.prev): {}",
            report.skipped_projects.join(", ")
        );
    }

    if !no_podman {
        let mut cmd = ProcCommand::new("podman");
        if dry_run {
            cmd.args([
                "images",
                "--filter",
                "dangling=true",
                "--format",
                "Would prune image: {{.ID}} ({{.Size}}, {{.CreatedSince}})",
            ]);
        } else {
            cmd.args(["image", "prune", "-f"]);
        }
        match cmd.status() {
            Ok(status) if status.success() => {}
            Ok(status) => {
                bail!("podman exited with {status} while pruning dangling images");
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                println!("podman not found; skipping Podman image prune.");
            }
            Err(err) => {
                return Err(err).context("failed to run podman for image prune");
            }
        }
    }
    Ok(0)
}

fn remove(global: &GlobalConfig, name: &str, yes: bool) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    if !yes {
        if proj.workspace_path.is_empty() {
            print!(
                "This will permanently delete {} (including home/ and workspace/).\nType '{name}' to confirm: ",
                paths.root.display()
            );
        } else {
            print!(
                "This will permanently delete {} (including rootfs/ and home/; external workspace {} will be preserved).\nType '{name}' to confirm: ",
                paths.root.display(),
                paths.workspace.display()
            );
        }
        io::stdout().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        if input.trim() != name {
            bail!("aborted: confirmation did not match '{name}'");
        }
    }
    remove_project(global, name)?;
    println!("Removed project '{name}'");
    Ok(0)
}

fn vm_run(global: &GlobalConfig, name: &str) -> Result<i32> {
    let (mut proj, paths) = load_project(global, name)?;
    if proj.proxy.enabled && proj.proxy.port == 0 {
        ensure_proxy_port(global, &mut proj, &paths)?;
    }
    run_vm_in_process(global, &proj, &paths, false)?;
    Ok(0)
}

fn proxy(global: &GlobalConfig, name: &str, action: Option<ProxyAction>) -> Result<i32> {
    let (mut proj, paths) = load_project(global, name)?;
    let port = ensure_proxy_port(global, &mut proj, &paths)?;
    match action {
        None | Some(ProxyAction::Url) => {
            if !proj.proxy.enabled {
                eprintln!(
                    "warning: SOCKS5 proxy is disabled for '{}' (set `[proxy] enabled = true` in {} and restart)",
                    proj.name,
                    paths.config_file.display()
                );
            }
            println!("{}", proxy_url(&proj.proxy));
            Ok(0)
        }
        Some(ProxyAction::Env) => {
            if !proj.proxy.enabled {
                eprintln!(
                    "warning: SOCKS5 proxy is disabled for '{}' (set `[proxy] enabled = true` in {} and restart)",
                    proj.name,
                    paths.config_file.display()
                );
            }
            print!("{}", render_proxy_env(&proj.proxy));
            Ok(0)
        }
        Some(ProxyAction::Status) => {
            let vm_running = is_vm_locked(&paths.vm_lock);
            let listening =
                vm_running && proj.proxy.enabled && is_proxy_listening(&proj.proxy.bind, port);
            let auth = !proj.proxy.password.is_empty();
            println!(
                "Proxy '{}': enabled={}, listening={}, auth={}",
                proj.name, proj.proxy.enabled, listening, auth
            );
            println!("  Bind: {}:{}", proj.proxy.bind, port);
            println!("  URL:  {}", proxy_display_url(&proj.proxy));
            Ok(0)
        }
    }
}

fn warp(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    action: Option<WarpAction>,
) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
    match action {
        None | Some(WarpAction::Status) => {
            if !is_vm_locked(&paths.vm_lock) {
                println!(
                    "WARP '{}' stopped (VM not running, enabled={}, autostart={})",
                    proj.name, proj.warp.enabled, proj.warp.autostart
                );
                return Ok(0);
            }
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            let mut warp_running = false;
            if let ServerMessage::ServiceReply { running, pid, .. } =
                client.service(GUEST_WARP_SERVICE, ServiceAction::Status)?
            {
                warp_running = running;
                let state = if running { "running" } else { "stopped" };
                let pid_str = pid.map_or_else(|| "none".to_string(), |p| p.to_string());
                println!(
                    "WARP '{}': {state} (pid={pid_str}, enabled={}, autostart={})",
                    proj.name, proj.warp.enabled, proj.warp.autostart
                );
            }
            drop(client);
            if warp_running {
                match query_warp_cli_status(&paths) {
                    Ok((_code, stdout, stderr)) => {
                        if !stdout.is_empty() {
                            print!("{stdout}");
                        }
                        if !stderr.is_empty() {
                            eprint!("{stderr}");
                        }
                    }
                    Err(err) => {
                        eprintln!("warning: failed to query `warp-cli status`: {err}");
                    }
                }
            }
            Ok(0)
        }
        Some(WarpAction::Start) => {
            require_warp_enabled(&proj, &paths)?;
            ensure_running(global, &proj, &paths)?;
            let pid = start_warp_service(&proj, &paths)?;
            let pid_str = pid.map_or_else(|| "unknown".to_string(), |p| p.to_string());
            println!("WARP daemon started for '{}' (pid={pid_str})", proj.name);
            Ok(0)
        }
        Some(WarpAction::Stop) => {
            if !is_vm_locked(&paths.vm_lock) {
                println!("VM '{}' is stopped.", proj.name);
                return Ok(0);
            }
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            let _ = client.service(GUEST_WARP_SERVICE, ServiceAction::Stop)?;
            println!("WARP daemon stopped for '{}'", proj.name);
            Ok(0)
        }
        Some(WarpAction::Logs { lines }) => {
            if is_vm_locked(&paths.vm_lock) {
                let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
                if let ServerMessage::ServiceReply {
                    logs: Some(text), ..
                } = client.service(
                    GUEST_WARP_SERVICE,
                    ServiceAction::Logs { tail_lines: lines },
                )? {
                    print!("{text}");
                }
                return Ok(0);
            }
            let log_path = paths.home.join(".local/state/sanpedro/warp.log");
            if !log_path.is_file() {
                return Ok(0);
            }
            let raw = fs::read_to_string(&log_path)
                .with_context(|| format!("failed to read log {}", log_path.display()))?;
            let all: Vec<&str> = raw.lines().collect();
            let start = all.len().saturating_sub(lines);
            for line in &all[start..] {
                println!("{line}");
            }
            Ok(0)
        }
        Some(WarpAction::Cli { args }) => {
            if !proj.warp.enabled {
                eprintln!(
                    "warning: Cloudflare WARP is disabled for '{}' (set `[warp] enabled = true` with `net = \"passt\"` in {})",
                    proj.name,
                    paths.config_file.display()
                );
            }
            ensure_running(global, &proj, &paths)?;
            let argv = warp_cli_argv(&args);
            let client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            if is_stdin_tty() && is_stdout_tty() {
                client.exec_pty(argv, Some("/workspace".into()), BTreeMap::new())
            } else {
                client.exec_piped(argv, Some("/workspace".into()), BTreeMap::new())
            }
        }
    }
}

fn ssh(
    global: &GlobalConfig,
    policy: Option<SessionConnect>,
    name: &str,
    action: Option<SshAction>,
    extra_args: Vec<String>,
) -> Result<i32> {
    let (mut proj, paths) = load_project(global, name)?;
    match action {
        None => {
            ensure_ssh_port(global, &mut proj, &paths)?;
            if proj.net == NetMode::Passt && !proj.ssh.enabled && is_vm_locked(&paths.vm_lock) {
                bail!(
                    "SSH port {} is not forwarded by the running `passt` sidecar; enable `[ssh] enabled = true` in {} and run `sanpedro {} restart`",
                    proj.ssh.port,
                    paths.config_file.display(),
                    proj.name
                );
            }
            if !proj.ssh.enabled {
                proj.ssh.enabled = true;
                save_project_config(&paths.config_file, &proj)?;
            }
            let auth_keys_path = paths.home.join(".ssh/authorized_keys");
            let has_keys = !proj.ssh.authorized_keys.is_empty()
                || fs::read_to_string(&auth_keys_path)
                    .ok()
                    .is_some_and(|s| s.lines().any(|l| !l.trim().is_empty()));
            if !has_keys {
                bail!(
                    "no SSH public keys authorized for '{}'; add one with `sanpedro {} ssh key-add ~/.ssh/id_ed25519.pub`",
                    proj.name,
                    proj.name
                );
            }
            ensure_running(global, &proj, &paths)?;
            start_ssh_service(&proj, &paths)?;
            let status = ProcCommand::new("ssh")
                .args([
                    "-p",
                    &proj.ssh.port.to_string(),
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    "sanpedro@127.0.0.1",
                ])
                .args(extra_args)
                .status()
                .context("failed to run host `ssh`")?;
            Ok(status.code().unwrap_or(1))
        }
        Some(SshAction::Start) => {
            ensure_ssh_port(global, &mut proj, &paths)?;
            if proj.net == NetMode::Passt && !proj.ssh.enabled && is_vm_locked(&paths.vm_lock) {
                bail!(
                    "SSH port {} is not forwarded by the running `passt` sidecar; set `[ssh] enabled = true` in {} and run `sanpedro {} restart`",
                    proj.ssh.port,
                    paths.config_file.display(),
                    proj.name
                );
            }
            if !proj.ssh.enabled {
                proj.ssh.enabled = true;
                save_project_config(&paths.config_file, &proj)?;
            }
            ensure_running(global, &proj, &paths)?;
            start_ssh_service(&proj, &paths)?;
            println!(
                "SSH daemon started for '{}' at sanpedro@127.0.0.1:{}",
                proj.name, proj.ssh.port
            );
            Ok(0)
        }
        Some(SshAction::Stop) => {
            if !is_vm_locked(&paths.vm_lock) {
                println!("VM '{}' is stopped.", proj.name);
                return Ok(0);
            }
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            let _ = client.service("sshd", ServiceAction::Stop)?;
            println!("SSH daemon stopped for '{}'", proj.name);
            Ok(0)
        }
        Some(SshAction::Status) => {
            let port = ensure_ssh_port(global, &mut proj, &paths)?;
            if !is_vm_locked(&paths.vm_lock) {
                println!(
                    "SSH '{}' stopped (VM not running, enabled={}, port={port})",
                    proj.name, proj.ssh.enabled
                );
                return Ok(0);
            }
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            if let ServerMessage::ServiceReply {
                running,
                pid,
                port: live_port,
                ..
            } = client.service("sshd", ServiceAction::Status)?
            {
                let state = if running { "running" } else { "stopped" };
                let pid_str = pid.map_or_else(|| "none".to_string(), |p| p.to_string());
                println!(
                    "SSH '{}': {state} (pid={pid_str}, target=sanpedro@127.0.0.1:{})",
                    proj.name,
                    live_port.unwrap_or(port)
                );
            }
            Ok(0)
        }
        Some(SshAction::Logs { lines }) => {
            ensure_running(global, &proj, &paths)?;
            let mut client = connect_agent(expect_policy(policy)?, &paths.agent_sock)?;
            if let ServerMessage::ServiceReply {
                logs: Some(text), ..
            } = client.service("sshd", ServiceAction::Logs { tail_lines: lines })?
            {
                print!("{text}");
            }
            Ok(0)
        }
        Some(SshAction::Config) => {
            ensure_ssh_port(global, &mut proj, &paths)?;
            print!("{}", render_ssh_client_config(&proj));
            Ok(0)
        }
        Some(SshAction::KeyAdd { key }) => {
            ensure_ssh_port(global, &mut proj, &paths)?;
            let parsed = parse_ssh_pubkey_input(&key)?;
            let mut added = 0usize;
            for k in parsed {
                if !proj.ssh.authorized_keys.contains(&k) {
                    proj.ssh.authorized_keys.push(k);
                    added += 1;
                }
            }
            save_project_config(&paths.config_file, &proj)?;
            sync_ssh_host_files(&proj, &paths)?;
            println!(
                "Authorized {added} new SSH key(s) for '{}' (total: {})",
                proj.name,
                proj.ssh.authorized_keys.len()
            );
            Ok(0)
        }
        Some(SshAction::KeyList) => {
            if proj.ssh.authorized_keys.is_empty() {
                println!(
                    "No SSH keys configured in project.toml for '{}'. Add one with `sanpedro {} ssh key-add ~/.ssh/id_ed25519.pub`.",
                    proj.name, proj.name
                );
            } else {
                for (i, key) in proj.ssh.authorized_keys.iter().enumerate() {
                    println!("{}: {key}", i + 1);
                }
            }
            Ok(0)
        }
        Some(SshAction::KeyRm { target }) => {
            let idx = if let Ok(one_based) = target.parse::<usize>()
                && one_based >= 1
                && one_based <= proj.ssh.authorized_keys.len()
            {
                Some(one_based - 1)
            } else {
                proj.ssh
                    .authorized_keys
                    .iter()
                    .position(|k| k.contains(&target))
            };
            let Some(i) = idx else {
                bail!(
                    "no authorized SSH key matched '{target}' for '{}' (run `sanpedro {} ssh key-list`)",
                    proj.name,
                    proj.name
                );
            };
            let removed = proj.ssh.authorized_keys.remove(i);
            save_project_config(&paths.config_file, &proj)?;
            remove_key_from_authorized_keys(&paths, &removed)?;
            println!("Removed SSH key from '{}'", proj.name);
            Ok(0)
        }
    }
}

fn completions(shell: ShellKind) -> Result<i32> {
    print!("{}", completion_script(shell));
    Ok(0)
}

fn complete(
    global: &GlobalConfig,
    shell: ShellKind,
    cword: usize,
    words: &[String],
) -> Result<i32> {
    let candidates = complete_words(global, cword, words);
    print!("{}", format_candidates(shell, &candidates));
    Ok(0)
}

pub fn dispatch(command: Command) -> Result<i32> {
    let policy = session_connect(&command);
    let global = load_global_config(&default_config_path())?;

    match command {
        Command::Image { action } => build_image(&global, action),
        Command::Kernel { action } => build_kernel(&global, action),
        Command::Init {
            name,
            workspace,
            net,
            display,
            cpus,
            ram_mib,
            mounts,
            ssh,
            ssh_keys,
            proxy,
            no_notifications,
            warp,
        } => init(
            &global,
            &name,
            workspace.as_deref(),
            net,
            display,
            cpus,
            ram_mib,
            mounts,
            ssh,
            ssh_keys,
            proxy,
            no_notifications,
            warp,
        ),
        Command::List { json } => list(&global, json),
        Command::Status { name, json } => status(&global, policy, name, json),
        Command::Doctor { json } => doctor(&global, json),
        Command::Logs {
            name,
            stream,
            lines,
            follow,
            list: list_only,
        } => logs(&global, &name, &stream, lines, follow, list_only),
        Command::Edit { name } => edit(&global, &name),
        Command::Rollback { name } => rollback(&global, &name),
        Command::Start { name, foreground } => start(&global, &name, foreground),
        Command::Stop { name, force } => stop(&global, &name, force),
        Command::Restart { name, force } => restart(&global, &name, force),
        Command::Shell { name } => shell(&global, policy, &name),
        Command::Exec {
            name,
            cwd,
            tty,
            cmd,
        } => exec(&global, policy, &name, cwd, tty, cmd),
        Command::Chrome { name, url } => chrome(&global, policy, &name, url),
        Command::Term { name, cmd } => term(&global, policy, &name, cmd),
        Command::Autostart { name, action } => autostart(&global, &name, action),
        Command::Desktop { name, action } => desktop(&global, &name, action),
        Command::Opencode { name, action } => opencode(&global, policy, &name, action),
        Command::Ssh {
            name,
            action,
            extra_args,
        } => ssh(&global, policy, &name, action, extra_args),
        Command::Proxy { name, action } => proxy(&global, &name, action),
        Command::Warp { name, action } => warp(&global, policy, &name, action),
        Command::Claude { name, args } => {
            run_interactive_tool(&global, policy, &name, "claude", args)
        }
        Command::Agy { name, args } => run_interactive_tool(&global, policy, &name, "agy", args),
        Command::Gh { name, args } => run_interactive_tool(&global, policy, &name, "gh", args),
        Command::Upgrade { name } => upgrade(&global, &name),
        Command::Gc { dry_run, no_podman } => gc(&global, dry_run, no_podman),
        Command::Rm { name, yes } => remove(&global, &name, yes),
        Command::Completions { shell } => completions(shell),
        Command::Complete {
            shell,
            cword,
            words,
        } => complete(&global, shell, cword, &words),
        Command::VmRun { name } => vm_run(&global, &name),
        Command::UsernsExec { args } => {
            let code = crate::userns::userns_exec_main(&args)?;
            Ok(code)
        }
        Command::VmKrun {
            name,
            foreground,
            host_uid,
            host_gid,
            fido2,
        } => {
            let (proj, paths) = load_project(&global, &name)?;
            run_krun_in_userns(
                &global, &proj, &paths, foreground, host_uid, host_gid, fido2,
            )?;
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_exec_quoting_and_filename_validation() {
        assert_eq!(
            format_desktop_exec(&[
                "/usr/bin/ghostty".into(),
                "--title=[spike] Terminal".into(),
                "100%".into(),
            ]),
            r#"/usr/bin/ghostty "--title=[spike] Terminal" 100%%"#
        );
        assert_eq!(
            validate_desktop_filename("my-app").unwrap(),
            "my-app.desktop"
        );
        assert_eq!(
            validate_desktop_filename("my-app.desktop").unwrap(),
            "my-app.desktop"
        );
        assert!(validate_desktop_filename("../evil").is_err());
        assert!(validate_desktop_filename("a/b.desktop").is_err());
    }

    #[test]
    fn opencode_pair_args_auto_detects_lan_url_unless_overridden() {
        let lan = Some(Ipv4Addr::new(192, 168, 0, 48));

        let (argv, auto_url) = opencode_pair_args(4102, None, false, false, lan);
        assert_eq!(auto_url.as_deref(), Some("http://192.168.0.48:4102"));
        assert_eq!(
            argv,
            vec!["opencode", "pair", "--url", "http://192.168.0.48:4102"]
        );

        let (argv, auto_url) = opencode_pair_args(
            4102,
            Some("http://127.0.0.1:4102".into()),
            false,
            false,
            lan,
        );
        assert_eq!(auto_url, None);
        assert_eq!(
            argv,
            vec!["opencode", "pair", "--url", "http://127.0.0.1:4102"]
        );

        let (argv, auto_url) = opencode_pair_args(4102, None, true, true, lan);
        assert_eq!(auto_url, None);
        assert_eq!(argv, vec!["opencode", "pair", "--remote", "--yes"]);

        let (argv, auto_url) = opencode_pair_args(4102, None, false, false, None);
        assert_eq!(auto_url, None);
        assert_eq!(argv, vec!["opencode", "pair"]);
    }

    #[test]
    fn resolve_log_path_supports_notify_stream() {
        let global = GlobalConfig {
            data_dir: "/tmp/sanpedro-test-logs".into(),
            ..GlobalConfig::default()
        };
        let paths = ProjectPaths::for_project(&global, "acme", None);
        assert_eq!(
            resolve_log_path(&paths, "notify").unwrap(),
            paths.home.join(".local/state/sanpedro/notify.log")
        );
    }

    #[test]
    fn locate_script_resolves_packaged_prefix_before_manifest_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_exe = tmp.path().join("bin/sanpedro");
        let packaged_script = tmp.path().join("share/sanpedro/rootfs/build.sh");
        std::fs::create_dir_all(fake_exe.parent().unwrap()).unwrap();
        std::fs::create_dir_all(packaged_script.parent().unwrap()).unwrap();
        std::fs::write(&fake_exe, b"").unwrap();
        std::fs::write(&packaged_script, b"#!/bin/sh\n").unwrap();

        let missing_manifest = tmp.path().join("no-such-manifest/crates/sanpedro");
        let found = locate_script_with(
            "SANPEDRO_TEST_NONEXISTENT_BUILD_SCRIPT",
            "rootfs/build.sh",
            Some(&fake_exe),
            &missing_manifest,
        )
        .unwrap();
        // When run from the repo root, cwd `./rootfs/build.sh` takes precedence;
        // otherwise the sibling `<prefix>/share/sanpedro/rootfs/build.sh` wins.
        if Path::new("rootfs/build.sh").is_file() {
            assert_eq!(found, PathBuf::from("rootfs/build.sh"));
        } else {
            assert_eq!(found, packaged_script);
        }

        // With a unique relative path absent from cwd & /usr/share/sanpedro,
        // the sibling `<prefix>/share/sanpedro/...` path is always chosen.
        let unique_script = tmp.path().join("share/sanpedro/custom/test-build.sh");
        std::fs::create_dir_all(unique_script.parent().unwrap()).unwrap();
        std::fs::write(&unique_script, b"#!/bin/sh\n").unwrap();
        let found_unique = locate_script_with(
            "SANPEDRO_TEST_NONEXISTENT_BUILD_SCRIPT",
            "custom/test-build.sh",
            Some(&fake_exe),
            &missing_manifest,
        )
        .unwrap();
        assert_eq!(found_unique, unique_script);
    }
}
