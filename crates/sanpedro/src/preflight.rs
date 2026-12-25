use crate::config::{
    GlobalConfig, MountSpec, ProjectConfig, expand_tilde_with_home, host_home_dir, merge_mounts,
    validate_mount_spec,
};
use crate::display::{DisplayBackend, resolve_display_backend};
use crate::krun_ffi::{KRUN_FEATURE_GPU, KRUN_FEATURE_NET, KrunLib};
use crate::net::{NetBackend, resolve_net_backend};
use crate::store::ProjectPaths;
use anyhow::{Context, Result, bail};
use sanpedro_proto::boot::{DisplayMode, GuestMount, NetMode};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct VirtioFsMount {
    pub tag: String,
    pub host_dir: PathBuf,
    pub ro: bool,
}

#[derive(Debug, Clone)]
pub struct OverlayBlob {
    /// Path relative to rootfs without leading slash (e.g. `sanpedro-files/m0`).
    pub overlay_rel_path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MountPlan {
    pub virtiofs_mounts: Vec<VirtioFsMount>,
    pub overlay_blobs: Vec<OverlayBlob>,
    pub guest_mounts: Vec<GuestMount>,
}

pub struct PreflightPlan {
    pub krun: KrunLib,
    pub net: NetBackend,
    pub display: DisplayBackend,
    pub mounts: MountPlan,
}

/// Host bytes pinned by `krun_fs_add_overlay_file` for the life of the VM.
const MAX_OVERLAY_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn validate_overlay_file(path: &Path, max_bytes: u64) -> Result<()> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat overlay file {}", path.display()))?;
    if !meta.is_file() {
        bail!(
            "overlay file must be a regular file (not a FIFO, socket, or device): {}",
            path.display()
        );
    }
    let len = meta.len();
    if len > max_bytes {
        bail!(
            "overlay file {} is {len} bytes, which exceeds the {max_bytes}-byte limit",
            path.display()
        );
    }
    Ok(())
}

fn read_overlay_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    validate_overlay_file(path, max_bytes)?;
    fs::read(path).with_context(|| format!("failed to read RO mount file {}", path.display()))
}

pub fn classify_mounts(mounts: &[MountSpec], shared_dir: &Path, home: &Path) -> Result<MountPlan> {
    classify_mounts_with(mounts, shared_dir, home, true)
}

/// Validate and classify mounts without reading overlay bytes into memory.
/// Used by the outer supervisor preflight; `__vm-krun` performs the full read.
pub fn classify_mounts_metadata_only(
    mounts: &[MountSpec],
    shared_dir: &Path,
    home: &Path,
) -> Result<MountPlan> {
    classify_mounts_with(mounts, shared_dir, home, false)
}

fn classify_mounts_with(
    mounts: &[MountSpec],
    shared_dir: &Path,
    home: &Path,
    read_overlay_bytes: bool,
) -> Result<MountPlan> {
    let mut virtiofs_mounts = Vec::new();
    let mut overlay_blobs = Vec::new();
    let mut guest_mounts = Vec::new();
    let canon_shared = fs::canonicalize(shared_dir).ok();

    for (idx, m) in mounts.iter().enumerate() {
        validate_mount_spec(m, home)?;
        let host_path = expand_tilde_with_home(&m.host, home);
        if !host_path.exists() {
            bail!(
                "configured mount host path does not exist: {} (for guest {})",
                host_path.display(),
                m.guest
            );
        }
        let canon_host = fs::canonicalize(&host_path)
            .with_context(|| format!("failed to canonicalize {}", host_path.display()))?;

        if let Some(shared_root) = &canon_shared
            && let Ok(rel) = canon_host.strip_prefix(shared_root)
        {
            if rel.as_os_str().is_empty() {
                bail!(
                    "cannot mount shared_dir itself ({}); mount a file or subdirectory under it",
                    shared_root.display()
                );
            }
            if !m.ro {
                bail!(
                    "writable mount under shared_dir is not supported (the guest mounts shared read-only): {} (set ro = true)",
                    m.host
                );
            }
            guest_mounts.push(GuestMount::SharedRel {
                rel_path: rel.to_string_lossy().into_owned(),
                guest: m.guest.clone(),
                ro: m.ro,
            });
            continue;
        }

        if canon_host.is_dir() {
            let tag = format!("m{idx}");
            virtiofs_mounts.push(VirtioFsMount {
                tag: tag.clone(),
                host_dir: canon_host,
                ro: m.ro,
            });
            guest_mounts.push(GuestMount::VirtioFs {
                tag,
                guest: m.guest.clone(),
                ro: m.ro,
            });
        } else if !m.ro {
            bail!(
                "writable single-file mount outside shared_dir is not supported: {} (mount its directory or set ro = true)",
                m.host
            );
        } else {
            let bytes = if read_overlay_bytes {
                read_overlay_file(&canon_host, MAX_OVERLAY_FILE_BYTES)?
            } else {
                validate_overlay_file(&canon_host, MAX_OVERLAY_FILE_BYTES)?;
                Vec::new()
            };
            let overlay_rel_path = format!("sanpedro-files/m{idx}");
            guest_mounts.push(GuestMount::OverlayFile {
                overlay_path: format!("/{overlay_rel_path}"),
                guest: m.guest.clone(),
            });
            overlay_blobs.push(OverlayBlob {
                overlay_rel_path,
                bytes,
            });
        }
    }

    Ok(MountPlan {
        virtiofs_mounts,
        overlay_blobs,
        guest_mounts,
    })
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let candidate = dir.join(bin);
        let meta = fs::metadata(&candidate).ok()?;
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            Some(candidate)
        } else {
            None
        }
    })
}

fn check_kvm() -> Result<()> {
    if !Path::new("/dev/kvm").exists() {
        bail!("/dev/kvm not found; KVM virtualization is required");
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .context("/dev/kvm is not openable read/write; KVM virtualization is required")?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PreflightOpts {
    create_shared_dir: bool,
    require_passt_in_path: bool,
    read_overlay_bytes: bool,
}

fn preflight_check_impl(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
    opts: PreflightOpts,
) -> Result<PreflightPlan> {
    if !paths.rootfs.is_dir() {
        bail!(
            "project rootfs {} does not exist; run `sanpedro init {}` or `sanpedro {} upgrade`",
            paths.rootfs.display(),
            proj.name,
            proj.name
        );
    }
    if !paths.rootfs.join("init.sanpedro").is_file() {
        bail!(
            "guest agent {}/init.sanpedro is missing; rebuild base image with `sanpedro image build` and run `sanpedro {} upgrade`",
            paths.rootfs.display(),
            proj.name
        );
    }
    check_kvm()?;

    let home = host_home_dir();
    if !proj.workspace_path.is_empty() {
        crate::config::validate_workspace_path(&proj.workspace_path, &home)?;
        if !paths.workspace.is_dir() {
            bail!(
                "workspace path {} does not exist or is not a directory",
                paths.workspace.display()
            );
        }
    }

    let shared_dir = global.shared_dir_path();
    if opts.create_shared_dir {
        fs::create_dir_all(&shared_dir)?;
    }
    let merged = merge_mounts(&global.mounts, &proj.mounts);
    let mounts = if opts.read_overlay_bytes {
        classify_mounts(&merged, &shared_dir, &home)?
    } else {
        classify_mounts_metadata_only(&merged, &shared_dir, &home)?
    };

    let display = resolve_display_backend(proj, paths)?;
    match &display {
        DisplayBackend::CrossDomain { wayland_socket, .. }
        | DisplayBackend::Waypipe { wayland_socket, .. } => {
            if !wayland_socket.exists() {
                bail!(
                    "host Wayland socket {} does not exist (set display = \"none\" for headless VMs)",
                    wayland_socket.display()
                );
            }
        }
        DisplayBackend::None => {}
    }

    let net = resolve_net_backend(proj);
    let krun = KrunLib::load()?;
    if proj.display == DisplayMode::CrossDomain && !krun.has_feature(KRUN_FEATURE_GPU)? {
        bail!(
            "installed libkrun lacks GPU/virgl support (krun_has_feature(KRUN_FEATURE_GPU) is false); set `display = \"waypipe\"` or `display = \"none\"`"
        );
    }
    if proj.display == DisplayMode::Waypipe && find_in_path("waypipe").is_none() {
        bail!("display = \"waypipe\" requires `waypipe` in PATH");
    }
    if proj.net == NetMode::Passt {
        if opts.require_passt_in_path && find_in_path("passt").is_none() {
            bail!(
                "net = \"passt\" requires `passt` in PATH; install it with `sudo pacman -S passt`"
            );
        }
        if !krun.has_feature(KRUN_FEATURE_NET)? {
            bail!(
                "installed libkrun lacks network backend support (krun_has_feature(KRUN_FEATURE_NET) is false); upgrade libkrun or set `net = \"tsi\"`"
            );
        }
    }

    Ok(PreflightPlan {
        krun,
        net,
        display,
        mounts,
    })
}

pub fn preflight_check(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
) -> Result<PreflightPlan> {
    preflight_check_impl(
        global,
        proj,
        paths,
        PreflightOpts {
            create_shared_dir: true,
            require_passt_in_path: true,
            read_overlay_bytes: true,
        },
    )
}

/// Supervisor-side preflight that validates everything including overlay
/// metadata/limits but leaves overlay bytes unread. `__vm-krun` reloads the
/// plan with `preflight_check_krun` and reads each overlay exactly once.
pub fn preflight_check_no_overlays(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
) -> Result<PreflightPlan> {
    preflight_check_impl(
        global,
        proj,
        paths,
        PreflightOpts {
            create_shared_dir: true,
            require_passt_in_path: true,
            read_overlay_bytes: false,
        },
    )
}

/// Preflight for the in-userns `__vm-krun` child. Verifies /dev/kvm is
/// openable, loads libkrun, and classifies mounts (reading overlay bytes once
/// since libkrun pins them). Skips supervisor-only work: `passt` PATH lookup
/// and creating the shared directory.
pub fn preflight_check_krun(
    global: &GlobalConfig,
    proj: &ProjectConfig,
    paths: &ProjectPaths,
) -> Result<PreflightPlan> {
    preflight_check_impl(
        global,
        proj,
        paths,
        PreflightOpts {
            create_shared_dir: false,
            require_passt_in_path: false,
            read_overlay_bytes: true,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        GlobalConfig, MountSpec, NetworkConfig, OpenCodeConfig, ProjectConfig, WindowConfig,
    };
    use crate::store::ProjectPaths;
    use sanpedro_proto::boot::{DisplayMode, GuestMount, NetMode};
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn classifies_directory_shared_file_and_external_ro_file() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        let skills = tmp.path().join("skills");
        let ext_file = tmp.path().join("shared.gitconfig");
        fs::create_dir_all(shared.join("opencode")).unwrap();
        fs::write(shared.join("opencode/AGENTS.md"), "# agents").unwrap();
        fs::create_dir_all(&skills).unwrap();
        fs::write(&ext_file, "[user]\nname=test\n").unwrap();

        let mounts = vec![
            MountSpec {
                host: skills.to_string_lossy().into_owned(),
                guest: "/home/sanpedro/.agents/skills".into(),
                ro: true,
            },
            MountSpec {
                host: shared
                    .join("opencode/AGENTS.md")
                    .to_string_lossy()
                    .into_owned(),
                guest: "/home/sanpedro/.config/opencode/AGENTS.md".into(),
                ro: true,
            },
            MountSpec {
                host: ext_file.to_string_lossy().into_owned(),
                guest: "/home/sanpedro/.gitconfig.shared".into(),
                ro: true,
            },
        ];

        let plan = classify_mounts(&mounts, &shared, tmp.path()).unwrap();
        assert_eq!(plan.virtiofs_mounts.len(), 1);
        assert_eq!(plan.overlay_blobs.len(), 1);
        assert_eq!(plan.guest_mounts.len(), 3);
        assert!(matches!(
            plan.guest_mounts[0],
            GuestMount::VirtioFs { ro: true, .. }
        ));
        assert!(matches!(plan.guest_mounts[1], GuestMount::SharedRel { .. }));
        assert!(matches!(
            plan.guest_mounts[2],
            GuestMount::OverlayFile { .. }
        ));
    }

    #[test]
    fn rejects_missing_host_mount_path() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        fs::create_dir_all(&shared).unwrap();
        let mounts = vec![MountSpec {
            host: tmp
                .path()
                .join("does-not-exist")
                .to_string_lossy()
                .into_owned(),
            guest: "/home/sanpedro/.missing".into(),
            ro: true,
        }];
        assert!(classify_mounts(&mounts, &shared, tmp.path()).is_err());
    }

    #[test]
    fn rejects_rw_single_file_mount_outside_shared() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        fs::create_dir_all(&shared).unwrap();
        let f = tmp.path().join("file.txt");
        fs::write(&f, "hi").unwrap();
        let mounts = vec![MountSpec {
            host: f.to_string_lossy().into_owned(),
            guest: "/home/sanpedro/file.txt".into(),
            ro: false,
        }];
        assert!(classify_mounts(&mounts, &shared, tmp.path()).is_err());
    }

    #[test]
    fn rejects_host_home_and_symlink_escape_via_validate_mount_spec() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        fs::create_dir_all(&shared).unwrap();
        let home = tmp.path().to_string_lossy().into_owned();
        let err = classify_mounts(
            &[MountSpec {
                host: home,
                guest: "/home/sanpedro/host-home".into(),
                ro: true,
            }],
            &shared,
            tmp.path(),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("host home directory contains credentials and history"),
            "{err}"
        );

        let link = tmp.path().join("escape");
        symlink(tmp.path(), &link).unwrap();
        let err = classify_mounts(
            &[MountSpec {
                host: link.to_string_lossy().into_owned(),
                guest: "/home/sanpedro/escaped".into(),
                ro: true,
            }],
            &shared,
            tmp.path(),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("host home directory contains credentials and history"),
            "{err}"
        );
    }

    #[test]
    fn preflight_rejects_missing_rootfs_init() {
        let tmp = tempdir().unwrap();
        let global = GlobalConfig {
            data_dir: tmp.path().to_string_lossy().into_owned(),
            shared_dir: tmp.path().join("shared").to_string_lossy().into_owned(),
            ..GlobalConfig::default()
        };
        let proj = ProjectConfig {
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
        };
        let paths = ProjectPaths::from_project(&global, &proj);
        fs::create_dir_all(&paths.rootfs).unwrap();
        assert!(preflight_check(&global, &proj, &paths).is_err());
    }

    #[test]
    fn rejects_non_regular_overlay_file() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        fs::create_dir_all(&shared).unwrap();

        let fifo = tmp.path().join("pipe");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c_fifo` is a NUL-terminated path in the temp dir. `mkfifo` only creates a FIFO inode.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());

        for host in [fifo.to_string_lossy().into_owned(), "/dev/null".into()] {
            let err = classify_mounts(
                &[MountSpec {
                    host,
                    guest: "/home/sanpedro/not-a-regular-file".into(),
                    ro: true,
                }],
                &shared,
                tmp.path(),
            )
            .unwrap_err();
            assert!(err.to_string().contains("regular file"), "{err}");
        }
    }

    #[test]
    fn rejects_oversized_overlay_file() {
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("blob.bin");
        fs::write(&file, [0u8; 32]).unwrap();
        let err = super::read_overlay_file(&file, 16).unwrap_err();
        assert!(
            err.to_string().contains("exceeds") && err.to_string().contains("16"),
            "{err}"
        );
        assert_eq!(super::read_overlay_file(&file, 32).unwrap().len(), 32);
    }

    #[test]
    fn rejects_mounting_shared_dir_itself() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        fs::create_dir_all(&shared).unwrap();
        let err = classify_mounts(
            &[MountSpec {
                host: shared.to_string_lossy().into_owned(),
                guest: "/home/sanpedro/all-shared".into(),
                ro: true,
            }],
            &shared,
            tmp.path(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("shared_dir"), "{err}");
    }

    #[test]
    fn metadata_only_classification_skips_overlay_bytes_but_keeps_mounts() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        fs::create_dir_all(&shared).unwrap();
        let file = tmp.path().join("blob.txt");
        fs::write(&file, b"overlay-bytes").unwrap();
        let mounts = vec![MountSpec {
            host: file.to_string_lossy().into_owned(),
            guest: "/home/sanpedro/blob.txt".into(),
            ro: true,
        }];
        let plan = classify_mounts_metadata_only(&mounts, &shared, tmp.path()).unwrap();
        assert_eq!(plan.overlay_blobs.len(), 1);
        assert_eq!(plan.overlay_blobs[0].bytes.len(), 0);
        assert!(matches!(
            plan.guest_mounts.as_slice(),
            [GuestMount::OverlayFile { .. }]
        ));
    }

    #[test]
    fn rejects_writable_shared_rel_mount() {
        let tmp = tempdir().unwrap();
        let shared = tmp.path().join("shared");
        let file = shared.join("notes.txt");
        fs::create_dir_all(&shared).unwrap();
        fs::write(&file, "hi").unwrap();
        let err = classify_mounts(
            &[MountSpec {
                host: file.to_string_lossy().into_owned(),
                guest: "/home/sanpedro/notes.txt".into(),
                ro: false,
            }],
            &shared,
            tmp.path(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("read-only"), "{err}");
    }
}
