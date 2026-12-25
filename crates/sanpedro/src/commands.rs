use crate::cli::{
    AutostartAction, Command, DesktopAction, ImageCommand, KernelCommand, OpenCodeAction,
    SessionConnect, ShellKind, session_connect,
};
use crate::client::{AgentClient, is_stdin_tty, is_stdout_tty};
use crate::completions::{complete_words, completion_script, format_candidates};
use crate::config::{GlobalConfig, MountSpec, default_config_path, load_global_config};
use crate::lock::{is_vm_locked, read_pid};
use crate::store::{
    InitOptions, ProjectPaths, gc_storage, init_project_with_options, list_projects, load_project,
    remove_project, upgrade_project,
};
use crate::vm::{
    ensure_running, run_krun_in_userns, run_vm_in_process, start_opencode_service, start_vm,
    stop_vm, sync_opencode_service_config,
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

fn locate_build_script() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("SANPEDRO_BUILD_SCRIPT") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let cwd_candidate = PathBuf::from("rootfs/build.sh");
    if cwd_candidate.is_file() {
        return Ok(cwd_candidate);
    }
    let manifest_candidate =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rootfs/build.sh");
    if manifest_candidate.is_file() {
        return Ok(manifest_candidate);
    }
    bail!("could not locate rootfs/build.sh (set SANPEDRO_BUILD_SCRIPT or run from repo root)")
}

fn locate_kernel_build_script() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("SANPEDRO_KERNEL_BUILD_SCRIPT") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let cwd_candidate = PathBuf::from("kernel/build.sh");
    if cwd_candidate.is_file() {
        return Ok(cwd_candidate);
    }
    let manifest_candidate =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../kernel/build.sh");
    if manifest_candidate.is_file() {
        return Ok(manifest_candidate);
    }
    bail!(
        "could not locate kernel/build.sh (set SANPEDRO_KERNEL_BUILD_SCRIPT or run from repo root)"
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

fn print_project_status(
    proj: &crate::config::ProjectConfig,
    paths: &ProjectPaths,
    policy: Option<SessionConnect>,
) -> Result<()> {
    let running = is_vm_locked(&paths.vm_lock);
    println!("Project:   {}", proj.name);
    println!("State:     {}", if running { "running" } else { "stopped" });
    if running && let Some(pid) = read_pid(&paths.vm_pid) {
        println!("Host PID:  {pid}");
    }
    println!("Resources: {} vCPUs, {} MiB RAM", proj.cpus, proj.ram_mib);
    println!(
        "Backends:  net={}, display={}",
        proj.net.as_str(),
        proj.display.as_str()
    );
    println!("Workspace: {}", paths.workspace.display());
    println!(
        "OpenCode:  port {} (autostart={})",
        proj.opencode.port, proj.opencode.autostart
    );
    println!("YubiKey:   fido2={}", proj.yubikey.fido2);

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
            println!("Uptime:    {uptime_secs}s");
            println!("Display:   {display_backend} (ready={display_ready})");
            if services.is_empty() {
                println!("Services:  none");
            } else {
                for service in services {
                    println!(
                        "Service:   {} running={} pid={:?} port={:?}",
                        service.name, service.running, service.pid, service.port
                    );
                }
            }
            if !active_jobs.is_empty() {
                for job in active_jobs {
                    println!("Job:       pid={} cmd={}", job.pid, job.command);
                }
            }
        }
    }
    Ok(())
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
) -> Result<i32> {
    let mounts: Vec<MountSpec> = raw_mounts
        .iter()
        .map(|raw| parse_mount_flag(raw))
        .collect::<Result<Vec<_>>>()?;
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
        },
    )?;
    println!("Initialized jail '{}'", proj.name);
    println!("  Config:    {}", paths.config_file.display());
    println!("  Rootfs:    {}", paths.rootfs.display());
    println!("  Home:      {}", paths.home.display());
    println!("  Workspace: {}", paths.workspace.display());
    println!("  OpenCode:  http://127.0.0.1:{}", proj.opencode.port);
    println!();
    println!(
        "Credentials are isolated per jail (never copied from host). Enter or authenticate inside:"
    );
    println!("  sanpedro {}", proj.name);
    println!("  sanpedro {} gh auth login", proj.name);
    println!("  sanpedro {} claude", proj.name);
    println!("  sanpedro {} agy", proj.name);
    println!("  sanpedro {} opencode", proj.name);
    Ok(0)
}

fn list(global: &GlobalConfig) -> Result<i32> {
    let items = list_projects(global)?;
    if items.is_empty() {
        println!("No projects configured. Create one with `sanpedro init <name>`.");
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
        println!(
            "{:<16} {:<9} {:<8} {:<13} {:<9} {}",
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
) -> Result<i32> {
    if let Some(name) = name {
        let (proj, paths) = load_project(global, &name)?;
        print_project_status(&proj, &paths, policy)?;
    } else {
        let items = list_projects(global)?;
        if items.is_empty() {
            println!("No projects configured.");
            return Ok(0);
        }
        for (i, (proj, paths)) in items.iter().enumerate() {
            if i > 0 {
                println!("---");
            }
            print_project_status(proj, paths, policy)?;
        }
    }
    Ok(0)
}

fn start(global: &GlobalConfig, name: &str, foreground: bool) -> Result<i32> {
    let (proj, paths) = load_project(global, name)?;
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
                println!(
                    "OpenCode '{}': running={running}, pid={pid:?}, url=http://127.0.0.1:{}",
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
    let (_proj, paths) = load_project(global, name)?;
    if !yes {
        print!(
            "This will permanently delete {} (including home/ and workspace/).\nType '{name}' to confirm: ",
            paths.root.display()
        );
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
    let (proj, paths) = load_project(global, name)?;
    run_vm_in_process(global, &proj, &paths, false)?;
    Ok(0)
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
        } => init(
            &global,
            &name,
            workspace.as_deref(),
            net,
            display,
            cpus,
            ram_mib,
            mounts,
        ),
        Command::List => list(&global),
        Command::Status { name } => status(&global, policy, name),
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
}
