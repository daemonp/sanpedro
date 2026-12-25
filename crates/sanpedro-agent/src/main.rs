use sanpedro_agent::autostart::launch_xdg_autostart;
use sanpedro_agent::boot::{
    seed_default_chromium_flags, seed_default_opencode_config,
    seed_default_opencode_service_config, seed_default_shell_config, seed_default_starship_config,
    setup_device_permissions, setup_guest_network, setup_hostname, setup_loopback,
    setup_resolv_conf_for_net, setup_runtime_dir, setup_warp_state, start_guest_audio,
    start_session_dbus,
};
use sanpedro_agent::display::start_display_bridge;
use sanpedro_agent::fido::start_fido_uhid_bridge;
use sanpedro_agent::mounts::{apply_guest_mounts, mount_virtual_fs};
use sanpedro_agent::notify::{run_notify_daemon, start_notify_daemon};
use sanpedro_agent::proxy::start_socks5_vsock_server;
use sanpedro_agent::server::{AgentRuntime, serve_vsock};
use sanpedro_proto::boot::{BootConfig, CONTROL_VSOCK_PORT, DisplayMode, PROXY_VSOCK_PORT};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn load_boot_config() -> Result<BootConfig, String> {
    let path = std::env::var("SANPEDRO_BOOT_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::args().nth(1))
        .unwrap_or_else(|| "/sanpedro-boot.json".to_string());
    let data = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read boot config '{path}': {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("failed to parse boot config '{path}': {e}"))
}

fn wait_for_dbus_socket(runtime_dir: &Path, pid: u32) {
    let bus_sock = runtime_dir.join("bus");
    let deadline = Instant::now() + Duration::from_secs(2);
    while !bus_sock.exists() && Instant::now() < deadline {
        // Stop waiting early if dbus-daemon exited.
        if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("__notify-daemon") {
        if let Err(e) = run_notify_daemon() {
            eprintln!("[sanpedro-notify] fatal: {e}");
            std::process::exit(1);
        }
        return;
    }

    // Orphaned grandchildren must reparent here so ChildReaper's waitpid(-1)
    // collects them even when libkrun boots this process as PID 2.
    let subreaper = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if subreaper != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("[sanpedro-agent] PR_SET_CHILD_SUBREAPER failed: {err}");
    }

    eprintln!("[sanpedro-agent] starting PID {}", std::process::id());
    if let Err(e) = mount_virtual_fs() {
        eprintln!("[sanpedro-agent] virtual fs mount failed: {e}");
        std::process::exit(1);
    }

    let cfg = match load_boot_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[sanpedro-agent] {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = apply_guest_mounts(&cfg.mounts, cfg.uid, cfg.gid) {
        eprintln!("[sanpedro-agent] guest mounts failed: {e}");
        std::process::exit(1);
    }
    if let Err(e) = setup_hostname(&cfg.hostname) {
        eprintln!("[sanpedro-agent] hostname setup warning: {e}");
    }
    if let Err(e) = setup_loopback() {
        eprintln!("[sanpedro-agent] loopback setup warning: {e}");
    }
    if let Err(e) = setup_guest_network(cfg.net_config.as_ref()) {
        eprintln!("[sanpedro-agent] guest network setup warning: {e}");
    }
    if let Err(e) = setup_resolv_conf_for_net(&cfg.nameservers, cfg.net) {
        eprintln!("[sanpedro-agent] resolv.conf setup warning: {e}");
    }
    if let Err(e) = seed_default_opencode_config(cfg.uid, cfg.gid) {
        eprintln!("[sanpedro-agent] opencode default config warning: {e}");
    }
    if let Err(e) = seed_default_opencode_service_config(cfg.opencode_port, cfg.uid, cfg.gid) {
        eprintln!("[sanpedro-agent] opencode service config warning: {e}");
    }
    if let Err(e) = seed_default_shell_config(cfg.uid, cfg.gid) {
        eprintln!("[sanpedro-agent] default shell config warning: {e}");
    }
    if let Err(e) = seed_default_starship_config(cfg.uid, cfg.gid) {
        eprintln!("[sanpedro-agent] default starship config warning: {e}");
    }
    if let Err(e) = seed_default_chromium_flags(cfg.uid, cfg.gid) {
        eprintln!("[sanpedro-agent] default chromium flags warning: {e}");
    }

    let runtime_dir = match setup_runtime_dir(cfg.uid, cfg.gid) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[sanpedro-agent] XDG_RUNTIME_DIR setup failed: {e}");
            std::process::exit(1);
        }
    };

    if (cfg.warp_enabled || Path::new("/usr/bin/warp-svc").is_file())
        && let Err(e) = setup_warp_state(cfg.uid, cfg.gid)
    {
        eprintln!("[sanpedro-agent] warp state setup warning: {e}");
    }

    let dbus_pid = match start_session_dbus(&runtime_dir, cfg.uid, cfg.gid) {
        Ok(child) => Some(child.id()),
        Err(e) => {
            eprintln!("[sanpedro-agent] session dbus warning: {e}");
            None
        }
    };
    if let Some(pid) = dbus_pid {
        wait_for_dbus_socket(&runtime_dir, pid);
    }

    let notify_pid = if cfg.notifications && dbus_pid.is_some() {
        match start_notify_daemon(&runtime_dir, cfg.uid, cfg.gid) {
            Ok(child) => Some(child.id()),
            Err(e) => {
                eprintln!("[sanpedro-agent] notify daemon warning: {e}");
                None
            }
        }
    } else {
        None
    };

    if let Err(e) = setup_device_permissions(cfg.uid, cfg.gid) {
        eprintln!("[sanpedro-agent] device node permissions failed: {e}");
        std::process::exit(1);
    }

    let audio_children = if cfg.display == DisplayMode::CrossDomain && cfg.pipewire {
        match start_guest_audio(&runtime_dir, cfg.uid, cfg.gid) {
            Ok(children) => children,
            Err(e) => {
                eprintln!("[sanpedro-agent] guest audio startup warning: {e}");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    if cfg.fido2 {
        let _ = start_fido_uhid_bridge(true, cfg.uid, cfg.gid);
    }

    let (display_ready, display_pid) = match start_display_bridge(&cfg, &runtime_dir) {
        Ok(bridge) => (bridge.ready, bridge.child.map(|c| c.id())),
        Err(e) => {
            eprintln!("[sanpedro-agent] display bridge warning: {e}");
            (false, None)
        }
    };

    let rt = Arc::new(AgentRuntime::new(
        cfg,
        runtime_dir,
        PathBuf::from("/home/sanpedro/.local/state/sanpedro"),
        display_ready,
        false,
    ));
    let mut helper_pids = Vec::new();
    if let Some(pid) = dbus_pid {
        helper_pids.push(pid);
    }
    if let Some(pid) = notify_pid {
        helper_pids.push(pid);
    }
    helper_pids.extend(audio_children.iter().map(|child| child.id()));
    if let Some(pid) = display_pid {
        helper_pids.push(pid);
    }
    rt.set_helper_pids(helper_pids);

    if display_ready {
        launch_xdg_autostart(&rt.state, &rt.boot, &rt.runtime_dir, &rt.state_dir);
    }

    if rt.boot.socks5_proxy {
        start_socks5_vsock_server(PROXY_VSOCK_PORT);
    }

    eprintln!("[sanpedro-agent] listening on vsock port {CONTROL_VSOCK_PORT}");
    if let Err(e) = serve_vsock(CONTROL_VSOCK_PORT, rt) {
        eprintln!("[sanpedro-agent] vsock server exited with error: {e}");
        std::process::exit(1);
    }
}
