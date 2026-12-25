use crate::config::ProjectConfig;
use crate::krun_ffi::{
    KRUN_FEATURE_GPU, KrunLib, VIRGLRENDERER_DRM, VIRGLRENDERER_NO_VIRGL,
    VIRGLRENDERER_RENDER_SERVER, VIRGLRENDERER_THREAD_SYNC, VIRGLRENDERER_USE_ASYNC_FENCE_CB,
    VIRGLRENDERER_USE_EGL, VIRGLRENDERER_VENUS,
};
use crate::store::ProjectPaths;
use anyhow::{Context, Result, bail};
use sanpedro_proto::boot::{DisplayMode, WAYPIPE_VSOCK_PORT};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// 2 GiB host vRAM SHM window for virglrenderer/DRM DMA-BUF allocations.
const DEFAULT_VRAM_SHM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

pub struct SidecarGuard {
    children: Vec<Child>,
    cleanup_paths: Vec<PathBuf>,
}

impl SidecarGuard {
    pub fn empty() -> Self {
        Self {
            children: Vec::new(),
            cleanup_paths: Vec::new(),
        }
    }

    pub fn push(&mut self, child: Child, sock_path: PathBuf) {
        self.children.push(child);
        self.cleanup_paths.push(sock_path);
    }

    /// Wait until the most recently pushed sidecar creates `sock_path`, failing
    /// immediately if that child exits first or if `timeout` elapses.
    pub fn wait_for_socket(
        &mut self,
        sock_path: &Path,
        label: &str,
        timeout: Duration,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if sock_path.exists() {
                return Ok(());
            }
            let status = self
                .children
                .last_mut()
                .context("wait_for_socket called before pushing a sidecar child")?
                .try_wait()
                .with_context(|| format!("failed to poll {label}"))?;
            if let Some(status) = status {
                bail!(
                    "{label} exited before creating {} ({status})",
                    sock_path.display()
                );
            }
            if Instant::now() >= deadline {
                bail!("{label} did not create {}", sock_path.display());
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

/// Environment overrides applied to the `__vm-krun` child `Command` so libkrun
/// auto-discovers only Wayland (never X11) and disables PipeWire when not
/// requested. Applying them to the child command keeps the host supervisor's
/// process environment untouched.
pub fn apply_cross_domain_env(cmd: &mut Command, pipewire: bool) {
    let (removed, set) = cross_domain_env_changes(pipewire);
    for key in removed {
        cmd.env_remove(key);
    }
    for (key, value) in set {
        cmd.env(key, value);
    }
}

/// Pure description of the env changes made by [`apply_cross_domain_env`].
pub fn cross_domain_env_changes(
    pipewire: bool,
) -> (Vec<&'static str>, Vec<(&'static str, &'static str)>) {
    let mut removed = vec!["DISPLAY"];
    let mut set = Vec::new();
    if !pipewire {
        removed.push("PIPEWIRE_REMOTE");
        set.push(("PIPEWIRE_RUNTIME_DIR", "/dev/null"));
    }
    (removed, set)
}

impl Drop for SidecarGuard {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        for p in &self.cleanup_paths {
            let _ = fs::remove_file(p);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayBackend {
    CrossDomain {
        wayland_socket: PathBuf,
        pipewire: bool,
        vram_shm_bytes: u64,
    },
    Waypipe {
        waypipe_sock: PathBuf,
        wayland_socket: PathBuf,
    },
    None,
}

pub fn resolve_host_wayland_socket_from(
    xdg_runtime_dir: Option<&str>,
    wayland_display: Option<&str>,
) -> Option<PathBuf> {
    let display = wayland_display?;
    if display.is_empty() {
        return None;
    }
    let p = PathBuf::from(display);
    if p.is_absolute() {
        return Some(p);
    }
    let runtime = xdg_runtime_dir?;
    if runtime.is_empty() {
        return None;
    }
    Some(PathBuf::from(runtime).join(display))
}

pub fn resolve_host_wayland_socket() -> Option<PathBuf> {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let wl = std::env::var("WAYLAND_DISPLAY").ok();
    resolve_host_wayland_socket_from(xdg.as_deref(), wl.as_deref())
}

pub fn resolve_display_backend(
    proj: &ProjectConfig,
    paths: &ProjectPaths,
) -> Result<DisplayBackend> {
    match proj.display {
        DisplayMode::None => Ok(DisplayBackend::None),
        DisplayMode::CrossDomain => {
            let wayland_socket = resolve_host_wayland_socket().ok_or_else(|| {
                anyhow::anyhow!(
                    "WAYLAND_DISPLAY / XDG_RUNTIME_DIR not set; set display = \"none\" for headless VMs"
                )
            })?;
            Ok(DisplayBackend::CrossDomain {
                wayland_socket,
                pipewire: proj.pipewire,
                vram_shm_bytes: DEFAULT_VRAM_SHM_BYTES,
            })
        }
        DisplayMode::Waypipe => {
            let wayland_socket = resolve_host_wayland_socket().ok_or_else(|| {
                anyhow::anyhow!(
                    "WAYLAND_DISPLAY / XDG_RUNTIME_DIR not set; set display = \"none\" for headless VMs"
                )
            })?;
            Ok(DisplayBackend::Waypipe {
                waypipe_sock: paths.waypipe_sock.clone(),
                wayland_socket,
            })
        }
    }
}

pub fn build_virgl_flags(gpu_mode: &str) -> u32 {
    let mode_bits = match gpu_mode {
        "venus" => VIRGLRENDERER_VENUS | VIRGLRENDERER_RENDER_SERVER,
        "software" => 0,
        _ => VIRGLRENDERER_DRM,
    };
    VIRGLRENDERER_USE_EGL
        | VIRGLRENDERER_NO_VIRGL
        | mode_bits
        | VIRGLRENDERER_THREAD_SYNC
        | VIRGLRENDERER_USE_ASYNC_FENCE_CB
}

impl DisplayBackend {
    /// Start host-side display sidecars. Runs in the host `uid 1000` supervisor
    /// (outside the userns), so `waypipe client` retains host access to the
    /// Wayland socket. `None` and `CrossDomain` need no host sidecar.
    pub fn start_sidecar(&self, run_dir: &Path, sidecar: &mut SidecarGuard) -> Result<()> {
        match self {
            DisplayBackend::None | DisplayBackend::CrossDomain { .. } => Ok(()),
            DisplayBackend::Waypipe { waypipe_sock, .. } => {
                // `exists()` follows symlinks and misses a dangling socket symlink.
                if let Err(err) = fs::remove_file(waypipe_sock)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to remove stale waypipe socket {}",
                            waypipe_sock.display()
                        )
                    });
                }
                let log = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(run_dir.join("waypipe-host.log"))?;
                let log_err = log.try_clone()?;

                let child = Command::new("waypipe")
                    .arg("--socket")
                    .arg(waypipe_sock)
                    .arg("client")
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(log))
                    .stderr(Stdio::from(log_err))
                    .spawn()
                    .context(
                        "failed to spawn host `waypipe client` (install via `sudo pacman -S waypipe`)",
                    )?;

                // Own the child before the wait so a timeout or vsock error cannot detach it.
                sidecar.push(child, waypipe_sock.clone());

                sidecar.wait_for_socket(
                    waypipe_sock,
                    "host `waypipe client`",
                    Duration::from_secs(5),
                )?;

                // `run_dir` is 0700 owned by the host user; 0600 keeps the
                // socket private. The userns `__vm-krun` child (namespace root)
                // opens it via CAP_DAC_OVERRIDE over the mapped
                // host_uid:host_gid owner.
                let c_path =
                    CString::new(waypipe_sock.as_os_str().as_bytes()).with_context(|| {
                        format!(
                            "waypipe socket path contains NUL: {}",
                            waypipe_sock.display()
                        )
                    })?;
                // SAFETY: `c_path` is a valid NUL-terminated C string for the duration of the call.
                let rc = unsafe { libc::chmod(c_path.as_ptr(), 0o600) };
                if rc != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed to chmod waypipe socket {} to 0600",
                            waypipe_sock.display()
                        )
                    });
                }
                Ok(())
            }
        }
    }

    /// Configure display devices inside the userns `__vm-krun` child.
    ///
    /// Callers that allow `CrossDomain` MUST call
    /// `apply_cross_domain_env(cmd, *pipewire)` on the `__vm-krun` child
    /// `Command` before spawning it so libkrun auto-discovers only Wayland
    /// (never X11) and disables PipeWire when requested, without mutating the
    /// host supervisor's environment.
    pub fn configure_krun(&self, krun: &KrunLib, ctx_id: u32) -> Result<()> {
        match self {
            DisplayBackend::None => {
                let _ = krun.set_snd_device(ctx_id, false);
                Ok(())
            }
            DisplayBackend::CrossDomain {
                pipewire,
                vram_shm_bytes,
                ..
            } => {
                if !krun.has_feature(KRUN_FEATURE_GPU)? {
                    bail!(
                        "installed libkrun lacks GPU/virglrenderer support; switch project display to \"waypipe\""
                    );
                }
                let gpu_mode = std::env::var("SANPEDRO_GPU_MODE").unwrap_or_else(|_| "drm".into());
                let virgl_flags = build_virgl_flags(&gpu_mode);
                krun.set_gpu_options2(ctx_id, virgl_flags, *vram_shm_bytes)?;
                let _ = krun.set_snd_device(ctx_id, *pipewire);
                Ok(())
            }
            DisplayBackend::Waypipe { waypipe_sock, .. } => {
                // Guest `waypipe --vsock --socket 5001 server` connects to host CID 2 port 5001 -> waypipe_sock.
                krun.add_vsock_port2(ctx_id, WAYPIPE_VSOCK_PORT, waypipe_sock, false)?;
                let _ = krun.set_snd_device(ctx_id, false);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::krun_ffi::{
        VIRGLRENDERER_DRM, VIRGLRENDERER_NO_VIRGL, VIRGLRENDERER_RENDER_SERVER,
        VIRGLRENDERER_USE_EGL, VIRGLRENDERER_VENUS,
    };
    use std::path::PathBuf;

    #[test]
    fn resolves_wayland_socket_relative_and_absolute() {
        let rel = resolve_host_wayland_socket_from(Some("/run/user/1000"), Some("wayland-1"));
        assert_eq!(rel, Some(PathBuf::from("/run/user/1000/wayland-1")));

        let abs = resolve_host_wayland_socket_from(Some("/run/user/1000"), Some("/tmp/wl-custom"));
        assert_eq!(abs, Some(PathBuf::from("/tmp/wl-custom")));

        assert_eq!(
            resolve_host_wayland_socket_from(None, Some("wayland-1")),
            None
        );
    }

    #[test]
    fn virgl_flags_for_drm_and_venus_modes() {
        let drm = build_virgl_flags("drm");
        assert_ne!(drm & VIRGLRENDERER_DRM, 0);
        assert_ne!(drm & VIRGLRENDERER_USE_EGL, 0);
        assert_ne!(drm & VIRGLRENDERER_NO_VIRGL, 0);

        let venus = build_virgl_flags("venus");
        assert_ne!(venus & VIRGLRENDERER_VENUS, 0);
        assert_ne!(venus & VIRGLRENDERER_RENDER_SERVER, 0);
    }

    #[test]
    fn cross_domain_env_changes_cover_pipewire_on_and_off() {
        let (removed, set) = cross_domain_env_changes(true);
        assert_eq!(removed, vec!["DISPLAY"]);
        assert!(set.is_empty());

        let (removed, set) = cross_domain_env_changes(false);
        assert_eq!(removed, vec!["DISPLAY", "PIPEWIRE_REMOTE"]);
        assert_eq!(set, vec![("PIPEWIRE_RUNTIME_DIR", "/dev/null")]);

        let mut cmd = Command::new("true");
        apply_cross_domain_env(&mut cmd, false);
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&("DISPLAY".to_string(), None)));
        assert!(envs.contains(&("PIPEWIRE_REMOTE".to_string(), None)));
        assert!(envs.contains(&(
            "PIPEWIRE_RUNTIME_DIR".to_string(),
            Some("/dev/null".to_string())
        )));

        let mut cmd = Command::new("true");
        apply_cross_domain_env(&mut cmd, true);
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&("DISPLAY".to_string(), None)));
        assert!(!envs.iter().any(|(k, _)| k.starts_with("PIPEWIRE_")));
    }
}
