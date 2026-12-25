use crate::boot::{detach_session, drop_privileges_pre_exec, open_safe_log_file};
use sanpedro_proto::boot::{BootConfig, DisplayMode, WAYPIPE_VSOCK_PORT};
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub struct DisplayBridge {
    pub backend: DisplayMode,
    pub ready: bool,
    pub child: Option<Child>,
}

pub fn build_sommelier_args(clipboard: bool) -> Vec<String> {
    let mut args = vec![
        "--parent".to_string(),
        "--virtgpu-channel".to_string(),
        "--socket=wayland-0".to_string(),
    ];
    if !clipboard {
        args.push("--data-driver=noop".to_string());
    }
    args
}

pub fn build_waypipe_args(title_prefix: &str) -> Vec<String> {
    let mut args = vec![
        "--vsock".to_string(),
        "--socket".to_string(),
        WAYPIPE_VSOCK_PORT.to_string(),
        "--display".to_string(),
        "wayland-0".to_string(),
        "--no-gpu".to_string(),
    ];
    if !title_prefix.is_empty() {
        // One argv element so a prefix starting with `-` is not parsed as a flag.
        args.push(format!("--title-prefix={title_prefix}"));
    }
    args.extend([
        "server".to_string(),
        "--".to_string(),
        "/usr/bin/sleep".to_string(),
        "infinity".to_string(),
    ]);
    args
}

fn wait_for_socket(path: &Path, child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        if !matches!(child.try_wait(), Ok(None)) {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
    path.exists()
}

pub fn start_display_bridge(cfg: &BootConfig, runtime_dir: &Path) -> io::Result<DisplayBridge> {
    let (program, args) = match cfg.display {
        DisplayMode::None => {
            return Ok(DisplayBridge {
                backend: DisplayMode::None,
                ready: false,
                child: None,
            });
        }
        DisplayMode::CrossDomain => (
            "/usr/local/bin/sommelier",
            build_sommelier_args(cfg.clipboard),
        ),
        DisplayMode::Waypipe => ("/usr/bin/waypipe", build_waypipe_args(&cfg.title_prefix)),
    };

    let wayland_sock = runtime_dir.join("wayland-0");
    if wayland_sock.exists() {
        let _ = std::fs::remove_file(&wayland_sock);
    }

    let log = open_safe_log_file(
        Path::new("/home/sanpedro/.local/state/sanpedro/display.log"),
        cfg.uid,
        cfg.gid,
    )?;
    let log_err = log.try_clone()?;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("HOME", "/home/sanpedro")
        .env("USER", "sanpedro")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    detach_session(&mut cmd);
    drop_privileges_pre_exec(&mut cmd, cfg.uid, cfg.gid);

    let mut child = cmd.spawn()?;
    let ready = wait_for_socket(&wayland_sock, &mut child, Duration::from_secs(5));
    let child = if matches!(child.try_wait(), Ok(None)) {
        Some(child)
    } else {
        None
    };
    Ok(DisplayBridge {
        backend: cfg.display,
        ready,
        child,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sommelier_args_include_virtgpu_and_socket() {
        let with_clip = build_sommelier_args(true);
        assert!(with_clip.contains(&"--parent".to_string()));
        assert!(with_clip.contains(&"--virtgpu-channel".to_string()));
        assert!(with_clip.contains(&"--socket=wayland-0".to_string()));
        assert!(!with_clip.contains(&"--data-driver=noop".to_string()));

        let no_clip = build_sommelier_args(false);
        assert!(no_clip.contains(&"--data-driver=noop".to_string()));
    }

    #[test]
    fn waypipe_args_use_vsock_port_and_title_prefix() {
        let args = build_waypipe_args("[acme] ");
        assert!(args.contains(&"--vsock".to_string()));
        assert!(args.contains(&WAYPIPE_VSOCK_PORT.to_string()));
        assert!(args.contains(&"--display".to_string()));
        assert!(args.contains(&"wayland-0".to_string()));
        assert!(args.contains(&"--title-prefix=[acme] ".to_string()));
        assert!(
            !args
                .iter()
                .any(|arg| arg == "--title-prefix" || arg == "[acme] ")
        );

        let dashed = build_waypipe_args("-secret");
        assert!(dashed.contains(&"--title-prefix=-secret".to_string()));
        assert!(
            !dashed
                .iter()
                .any(|arg| arg == "-secret" || arg == "--title-prefix")
        );
    }
}
