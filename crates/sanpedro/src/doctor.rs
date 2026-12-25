use crate::config::GlobalConfig;
use crate::fido::find_fido_hidraw_paths_in;
use crate::krun_ffi::{KRUN_FEATURE_GPU, KRUN_FEATURE_NET, KrunLib};
use crate::store::{base_rootfs_dir, custom_kernel_path, read_build_meta};
use crate::userns::load_host_userns_map;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
    pub ok: bool,
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn check_kvm() -> DoctorCheck {
    let kvm = Path::new("/dev/kvm");
    if !kvm.exists() {
        return DoctorCheck {
            name: "kvm",
            status: CheckStatus::Fail,
            detail: "/dev/kvm not found".into(),
            hint: Some("Enable virtualization in BIOS and load kvm_intel/kvm_amd".into()),
        };
    }
    match OpenOptions::new().read(true).write(true).open(kvm) {
        Ok(_) => DoctorCheck {
            name: "kvm",
            status: CheckStatus::Ok,
            detail: "/dev/kvm readable and writable".into(),
            hint: None,
        },
        Err(err) => DoctorCheck {
            name: "kvm",
            status: CheckStatus::Fail,
            detail: format!("/dev/kvm inaccessible: {err}"),
            hint: Some("Add your user to the `kvm` group (sudo usermod -aG kvm $USER)".into()),
        },
    }
}

fn check_libkrun() -> DoctorCheck {
    match KrunLib::load() {
        Ok(krun) => {
            let gpu = krun.has_feature(KRUN_FEATURE_GPU).unwrap_or(false);
            let net = krun.has_feature(KRUN_FEATURE_NET).unwrap_or(false);
            DoctorCheck {
                name: "libkrun",
                status: CheckStatus::Ok,
                detail: format!("loaded libkrun.so.1 (gpu={gpu}, net={net})"),
                hint: (!gpu || !net).then(|| {
                    "Upgrade libkrun for full cross-domain Wayland GPU and passt networking support"
                        .into()
                }),
            }
        }
        Err(err) => DoctorCheck {
            name: "libkrun",
            status: CheckStatus::Fail,
            detail: format!("failed to load libkrun.so.1: {err}"),
            hint: Some("Install libkrun (e.g. `pacman -S libkrun`)".into()),
        },
    }
}

fn check_userns() -> DoctorCheck {
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if uid == 0 {
        return DoctorCheck {
            name: "userns",
            status: CheckStatus::Fail,
            detail: "running as root (uid 0); sanpedro requires an unprivileged host user".into(),
            hint: Some("Run sanpedro as your normal non-root user".into()),
        };
    }
    let has_newuidmap =
        find_in_path("newuidmap").is_some() || Path::new("/usr/bin/newuidmap").is_file();
    let has_newgidmap =
        find_in_path("newgidmap").is_some() || Path::new("/usr/bin/newgidmap").is_file();
    if !has_newuidmap || !has_newgidmap {
        return DoctorCheck {
            name: "userns",
            status: CheckStatus::Fail,
            detail: "newuidmap/newgidmap not found".into(),
            hint: Some("Install the `shadow` package".into()),
        };
    }
    match load_host_userns_map() {
        Ok(_) => DoctorCheck {
            name: "userns",
            status: CheckStatus::Ok,
            detail: format!("subuid/subgid passthrough map valid for uid={uid}, gid={gid}"),
            hint: None,
        },
        Err(err) => DoctorCheck {
            name: "userns",
            status: CheckStatus::Fail,
            detail: format!("{err:#}"),
            hint: Some(
                "Configure /etc/subuid and /etc/subgid with at least 65536 IDs for your user"
                    .into(),
            ),
        },
    }
}

fn check_btrfs(global: &GlobalConfig) -> DoctorCheck {
    let data_dir = global.data_dir_path();
    let probe = if data_dir.exists() {
        data_dir.clone()
    } else {
        data_dir
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf()
    };
    let has_bin = find_in_path("btrfs").is_some();
    if !has_bin {
        return DoctorCheck {
            name: "btrfs",
            status: CheckStatus::Warn,
            detail: "`btrfs` CLI not found; using plain directory copy fallback".into(),
            hint: Some(
                "Install `btrfs-progs` on a btrfs volume for instant CoW rootfs snapshots".into(),
            ),
        };
    }
    let is_btrfs = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(&probe)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .is_some_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "btrfs"
        });
    if is_btrfs {
        DoctorCheck {
            name: "btrfs",
            status: CheckStatus::Ok,
            detail: format!("{} is on btrfs (CoW snapshots enabled)", probe.display()),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "btrfs",
            status: CheckStatus::Warn,
            detail: format!(
                "{} is not on btrfs (using standard directory copy fallback)",
                probe.display()
            ),
            hint: None,
        }
    }
}

fn check_optional_bin(name: &'static str, bin: &str, purpose: &str) -> DoctorCheck {
    match find_in_path(bin) {
        Some(path) => DoctorCheck {
            name,
            status: CheckStatus::Ok,
            detail: format!("{}", path.display()),
            hint: None,
        },
        None => DoctorCheck {
            name,
            status: CheckStatus::Warn,
            detail: format!("`{bin}` not found in PATH ({purpose})"),
            hint: None,
        },
    }
}

fn check_wayland() -> DoctorCheck {
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let display = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
    if display.is_empty() {
        return DoctorCheck {
            name: "wayland",
            status: CheckStatus::Warn,
            detail:
                "WAYLAND_DISPLAY is not set (only headless `display = \"none\"` jails will start)"
                    .into(),
            hint: None,
        };
    }
    let sock = if Path::new(&display).is_absolute() {
        PathBuf::from(&display)
    } else {
        PathBuf::from(&runtime).join(&display)
    };
    if sock.exists() {
        DoctorCheck {
            name: "wayland",
            status: CheckStatus::Ok,
            detail: format!("socket present at {}", sock.display()),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "wayland",
            status: CheckStatus::Warn,
            detail: format!("Wayland socket {} not found", sock.display()),
            hint: None,
        }
    }
}

fn check_base_image(global: &GlobalConfig) -> DoctorCheck {
    let base = base_rootfs_dir(global);
    if !base.join("init.sanpedro").is_file() {
        return DoctorCheck {
            name: "rootfs",
            status: CheckStatus::Warn,
            detail: format!("base rootfs not built yet ({})", base.display()),
            hint: Some("Run `sanpedro image build` to build the Arch guest rootfs".into()),
        };
    }
    let stamp = read_build_meta(&base)
        .map(|m| format!("built {} ({})", m.built_at, m.git_sha))
        .unwrap_or_else(|| "present (no build stamp)".into());
    DoctorCheck {
        name: "rootfs",
        status: CheckStatus::Ok,
        detail: format!("{} — {stamp}", base.display()),
        hint: None,
    }
}

fn check_kernel(global: &GlobalConfig) -> DoctorCheck {
    let kernel = custom_kernel_path(global);
    if !kernel.is_file() {
        return DoctorCheck {
            name: "kernel",
            status: CheckStatus::Warn,
            detail: format!(
                "custom kernel not found at {} (will fall back to libkrunfw5; FIDO2 & WireGuard disabled)",
                kernel.display()
            ),
            hint: Some(
                "Run `sanpedro kernel build` for YubiKey FIDO2 and passt/WireGuard support".into(),
            ),
        };
    }
    let cfg_path = kernel.with_file_name("vmlinux.config");
    if let Ok(cfg) = fs::read_to_string(&cfg_path) {
        let missing: Vec<&str> = ["CONFIG_UHID=y", "CONFIG_WIREGUARD=y", "CONFIG_NF_TABLES=y"]
            .into_iter()
            .filter(|sym| !cfg.lines().any(|l| l.trim() == *sym))
            .collect();
        if !missing.is_empty() {
            return DoctorCheck {
                name: "kernel",
                status: CheckStatus::Warn,
                detail: format!(
                    "{} missing symbols: {}",
                    kernel.display(),
                    missing.join(", ")
                ),
                hint: Some("Rebuild with `sanpedro kernel build`".into()),
            };
        }
    }
    DoctorCheck {
        name: "kernel",
        status: CheckStatus::Ok,
        detail: format!("custom kernel ready at {}", kernel.display()),
        hint: None,
    }
}

fn check_fido() -> DoctorCheck {
    let devs = find_fido_hidraw_paths_in(Path::new("/sys/class/hidraw"), Path::new("/dev"));
    if devs.is_empty() {
        DoctorCheck {
            name: "yubikey",
            status: CheckStatus::Warn,
            detail: "no FIDO2 /dev/hidraw* device detected (plug in a YubiKey when needed)".into(),
            hint: None,
        }
    } else {
        let accessible = devs
            .iter()
            .filter(|p| OpenOptions::new().read(true).write(true).open(p).is_ok())
            .count();
        let list: Vec<String> = devs.iter().map(|p| p.display().to_string()).collect();
        if accessible > 0 {
            DoctorCheck {
                name: "yubikey",
                status: CheckStatus::Ok,
                detail: format!("{} accessible ({})", list.join(", "), accessible),
                hint: None,
            }
        } else {
            DoctorCheck {
                name: "yubikey",
                status: CheckStatus::Warn,
                detail: format!("detected {} but not readable/writable", list.join(", ")),
                hint: Some(
                    "Ensure udev uaccess rules grant your user access to the FIDO2 hidraw device"
                        .into(),
                ),
            }
        }
    }
}

pub fn run_doctor(global: &GlobalConfig) -> DoctorReport {
    let checks = vec![
        check_kvm(),
        check_libkrun(),
        check_userns(),
        check_btrfs(global),
        check_optional_bin(
            "podman",
            "podman",
            "required for `sanpedro image build` & `kernel build`",
        ),
        check_optional_bin("passt", "passt", "required for `net = \"passt\"` jails"),
        check_optional_bin(
            "waypipe",
            "waypipe",
            "required for `display = \"waypipe\"` jails",
        ),
        check_optional_bin(
            "notify",
            "notify-send",
            "optional; required for guest-to-host desktop notifications",
        ),
        check_wayland(),
        check_base_image(global),
        check_kernel(global),
        check_fido(),
    ];
    let ok = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport { checks, ok }
}

pub fn print_doctor_report(report: &DoctorReport) {
    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Ok => "[ ok ]",
            CheckStatus::Warn => "[warn]",
            CheckStatus::Fail => "[fail]",
        };
        println!("{badge} {:<9} {}", check.name, check.detail);
        if let Some(hint) = &check.hint {
            println!("                 hint: {hint}");
        }
    }
}
