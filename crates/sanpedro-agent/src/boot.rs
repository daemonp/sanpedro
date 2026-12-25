use crate::mounts::{cstr_path, ensure_no_symlink_components};
use sanpedro_proto::boot::{GuestNetConfig, NetMode};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub fn build_etc_hosts(hostname: &str) -> String {
    format!("127.0.0.1 localhost {hostname}\n::1 localhost {hostname}\n")
}

pub fn build_resolv_conf(nameservers: &[String]) -> String {
    if nameservers.is_empty() {
        return "nameserver 1.1.1.1\nnameserver 9.9.9.9\n".to_string();
    }
    let mut out = String::new();
    for ns in nameservers {
        out.push_str("nameserver ");
        out.push_str(ns);
        out.push('\n');
    }
    out
}

/// Build `/etc/resolv.conf` for the configured network backend.
///
/// Under `libkrun` 1.19.x TSI, connected UDP sockets time out while TCP and
/// unconnected UDP work (upstream smolvm#785). Adding `options use-vc` forces
/// DNS over TCP so glibc, Python, GitHub CLI, AI CLIs, and Chromium resolve
/// cleanly without hanging.
pub fn build_resolv_conf_for_net(nameservers: &[String], net: NetMode) -> String {
    let mut out = build_resolv_conf(nameservers);
    if net == NetMode::Tsi {
        out.push_str("options use-vc\n");
    }
    out
}

pub fn setup_hostname(hostname: &str) -> io::Result<()> {
    let rc = unsafe { libc::sethostname(hostname.as_ptr().cast::<libc::c_char>(), hostname.len()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // sethostname already succeeded; /etc copies are best-effort inside the guest.
    drop(fs::write("/etc/hostname", format!("{hostname}\n")));
    drop(fs::write("/etc/hosts", build_etc_hosts(hostname)));
    Ok(())
}

pub fn setup_loopback() -> io::Result<()> {
    if let Ok(status) = Command::new("/usr/bin/ip")
        .args(["link", "set", "lo", "up"])
        .status()
        && status.success()
    {
        drop(
            Command::new("/usr/bin/ip")
                .args(["addr", "replace", "127.0.0.1/8", "dev", "lo"])
                .status(),
        );
        return Ok(());
    }
    bring_loopback_up_ioctl()
}

fn bring_loopback_up_ioctl() -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(c"lo".as_ptr(), ifr.ifr_name.as_mut_ptr(), 3);
        // musl's `Ioctl` is `c_int`; glibc's is `c_ulong`. The request constants
        // are `c_ulong` on both, so cast to the platform request type.
        if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &raw mut ifr) == 0 {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            let _ = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &raw mut ifr);
        }
        libc::close(fd);
    }
    Ok(())
}

/// True when `content` has no active non-loopback `nameserver` line.
/// Comments and `127.*` / `::1` addresses do not count.
pub fn needs_resolv_conf(content: &str) -> bool {
    !content.lines().any(is_active_non_loopback_nameserver)
}

fn is_active_non_loopback_nameserver(line: &str) -> bool {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    let mut parts = line.split_whitespace();
    if parts.next() != Some("nameserver") {
        return false;
    }
    match parts.next() {
        Some(addr) => !is_loopback_nameserver(addr),
        None => false,
    }
}

fn is_loopback_nameserver(addr: &str) -> bool {
    addr == "::1" || addr.starts_with("127.")
}

fn active_nameservers(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|raw| {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut parts = line.split_whitespace();
            if parts.next() != Some("nameserver") {
                return None;
            }
            parts.next().map(str::to_string)
        })
        .collect()
}

fn has_use_vc_option(content: &str) -> bool {
    content.lines().any(|raw| {
        let line = raw.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        parts.next() == Some("options") && parts.any(|opt| opt == "use-vc")
    })
}

pub fn needs_resolv_conf_for_net(content: &str, net: NetMode) -> bool {
    needs_resolv_conf(content)
        || (net == NetMode::Tsi && !has_use_vc_option(content))
        || (net == NetMode::Passt && has_use_vc_option(content))
}

fn resolv_conf_matches(content: &str, nameservers: &[String], net: NetMode) -> bool {
    let desired: Vec<&str> = if nameservers.is_empty() {
        vec!["1.1.1.1", "9.9.9.9"]
    } else {
        nameservers.iter().map(String::as_str).collect()
    };
    let active = active_nameservers(content);
    if active.len() != desired.len()
        || active
            .iter()
            .zip(desired.iter())
            .any(|(actual, expected)| actual.as_str() != *expected)
    {
        return false;
    }
    match net {
        NetMode::Tsi => has_use_vc_option(content),
        NetMode::Passt => !has_use_vc_option(content),
    }
}

pub fn setup_resolv_conf(nameservers: &[String]) -> io::Result<()> {
    setup_resolv_conf_at(Path::new("/etc/resolv.conf"), nameservers)
}

pub fn setup_resolv_conf_for_net(nameservers: &[String], net: NetMode) -> io::Result<()> {
    setup_resolv_conf_for_net_at(Path::new("/etc/resolv.conf"), nameservers, net)
}

fn setup_resolv_conf_at(path: &Path, nameservers: &[String]) -> io::Result<()> {
    setup_resolv_conf_for_net_at(path, nameservers, NetMode::Passt)
}

fn setup_resolv_conf_for_net_at(
    path: &Path,
    nameservers: &[String],
    net: NetMode,
) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            // systemd-resolved's stub is often a dangling symlink. Unlink it
            // before writing so we replace the link instead of following it.
            fs::remove_file(path)?;
        }
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        Ok(_) | Err(_) => {}
    }
    let needs_write = match fs::read_to_string(path) {
        Ok(contents) => !resolv_conf_matches(&contents, nameservers, net),
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(err) => return Err(err),
    };
    if needs_write {
        fs::write(path, build_resolv_conf_for_net(nameservers, net))?;
    }
    Ok(())
}

pub fn setup_device_permissions(uid: u32, gid: u32) -> io::Result<()> {
    for dir in [Path::new("/dev/dri"), Path::new("/dev/snd")] {
        setup_device_permissions_in(dir, uid, gid)?;
    }
    Ok(())
}

fn setup_device_permissions_in(dir: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let path = entry?.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        // Skip subdirectories (`by-path`) and symlinks. Only character devices
        // get ownership and mode changes.
        if !meta.file_type().is_char_device() {
            continue;
        }
        lchown_path(&path, uid, gid)?;
        chmod_path(&path, 0o660)?;
    }
    Ok(())
}

fn lchown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let c_path = cstr_path(path)?;
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn chmod_path(path: &Path, mode: u32) -> io::Result<()> {
    let c_path = cstr_path(path)?;
    let rc = unsafe { libc::chmod(c_path.as_ptr(), mode as libc::mode_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Seed `/home/sanpedro/.config/opencode/opencode.json` from `/usr/share/sanpedro/opencode.json`
/// when neither `opencode.json` nor `opencode.jsonc` already exists in the client's
/// isolated home directory.
pub fn seed_default_opencode_config(uid: u32, gid: u32) -> io::Result<()> {
    seed_default_opencode_config_at(
        Path::new("/usr/share/sanpedro/opencode.json"),
        Path::new("/home/sanpedro/.config/opencode"),
        uid,
        gid,
    )
}

fn ensure_user_dir_safe(dir: &Path, uid: u32, gid: u32) -> io::Result<()> {
    ensure_no_symlink_components(dir)?;
    let created_parent = dir
        .parent()
        .is_some_and(|p| fs::symlink_metadata(p).is_err());
    let created_dir = fs::symlink_metadata(dir).is_err();
    fs::create_dir_all(dir)?;
    ensure_no_symlink_components(dir)?;
    if created_parent && let Some(parent) = dir.parent() {
        let _ = lchown_path(parent, uid, gid);
    }
    if created_dir {
        let _ = lchown_path(dir, uid, gid);
    }
    Ok(())
}

/// Safely open a user-owned append log file without following symlinks or
/// blocking on a guest-planted FIFO, and `fchown` the opened FD to `uid:gid`.
pub fn open_safe_log_file(path: &Path, uid: u32, gid: u32) -> io::Result<File> {
    ensure_no_symlink_components(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_no_symlink_components(parent)?;
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular log file {}", path.display()),
        ));
    }
    if unsafe { libc::geteuid() } == 0 {
        let _ = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
    }
    Ok(file)
}

fn seed_default_opencode_config_at(
    template: &Path,
    config_dir: &Path,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    let contents = match fs::read(template) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };

    ensure_no_symlink_components(config_dir)?;

    // Never clobber an existing file or symlink (e.g. a user-edited or RO-mounted config).
    for name in ["opencode.json", "opencode.jsonc"] {
        match fs::symlink_metadata(config_dir.join(name)) {
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }

    ensure_user_dir_safe(config_dir, uid, gid)?;

    let target = config_dir.join("opencode.json");
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target)
    {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(err) => return Err(err),
    };
    use std::io::Write;
    file.write_all(&contents)?;
    if unsafe { libc::geteuid() } == 0 {
        let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Ensure `/home/sanpedro/.config/opencode/service.json` binds `0.0.0.0` (when no
/// hostname is already set) and uses the project's assigned `port` so OpenCode
/// services inside client VMs never collide on the default port `49374`.
pub fn seed_default_opencode_service_config(
    port: Option<u16>,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    seed_default_opencode_service_config_at(
        Path::new("/home/sanpedro/.config/opencode"),
        port,
        uid,
        gid,
    )
}

fn seed_default_opencode_service_config_at(
    config_dir: &Path,
    port: Option<u16>,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let Some(port) = port else {
        return Ok(());
    };
    ensure_no_symlink_components(config_dir)?;
    let target = config_dir.join("service.json");
    let mut map = match fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_symlink() => return Ok(()),
        Ok(_) => {
            let raw = fs::read_to_string(&target)?;
            if raw.trim().is_empty() {
                serde_json::Map::new()
            } else {
                match serde_json::from_str::<serde_json::Value>(&raw) {
                    Ok(serde_json::Value::Object(obj)) => obj,
                    _ => return Ok(()),
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => serde_json::Map::new(),
        Err(err) => return Err(err),
    };

    let mut changed = false;
    if !map.contains_key("hostname") {
        map.insert(
            "hostname".to_string(),
            serde_json::Value::String("0.0.0.0".to_string()),
        );
        changed = true;
    }
    let desired_port = serde_json::Value::Number(serde_json::Number::from(port));
    if map.get("port") != Some(&desired_port) {
        map.insert("port".to_string(), desired_port);
        changed = true;
    }
    if !changed {
        return Ok(());
    }

    ensure_user_dir_safe(config_dir, uid, gid)?;
    let mut bytes = serde_json::to_vec_pretty(&serde_json::Value::Object(map))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');

    let mut tmp = None;
    let mut opened = None;
    for _ in 0..8 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = config_dir.join(format!(".service.json.{}.{seq}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(f) => {
                tmp = Some(candidate);
                opened = Some(f);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    let (Some(tmp), Some(mut file)) = (tmp, opened) else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique temp file for service.json",
        ));
    };

    use std::io::Write;
    let write_res = file.write_all(&bytes).and_then(|()| {
        if unsafe { libc::geteuid() } == 0
            && unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    });
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Seed `/home/sanpedro/.zshrc` and `/home/sanpedro/.oh-my-zsh` from `/usr/share/`
/// when they do not already exist in the client's isolated home directory.
pub fn seed_default_shell_config(uid: u32, gid: u32) -> io::Result<()> {
    seed_default_shell_config_at(
        Path::new("/usr/share/sanpedro/zshrc"),
        Path::new("/usr/share/oh-my-zsh"),
        Path::new("/home/sanpedro"),
        uid,
        gid,
    )
}

fn seed_default_shell_config_at(
    zshrc_template: &Path,
    omz_src: &Path,
    home_dir: &Path,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    let omz_target = home_dir.join(".oh-my-zsh");
    if omz_src.is_dir() && fs::symlink_metadata(&omz_target).is_err() {
        std::os::unix::fs::symlink(omz_src, &omz_target)?;
        let _ = lchown_path(&omz_target, uid, gid);
    }

    let contents = match fs::read(zshrc_template) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let target = home_dir.join(".zshrc");
    match fs::symlink_metadata(&target) {
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&target)
    {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(err) => return Err(err),
    };
    use std::io::Write;
    file.write_all(&contents)?;
    drop(file);
    lchown_path(&target, uid, gid)?;
    Ok(())
}

/// Seed `/home/sanpedro/.config/starship.toml` from `/usr/share/sanpedro/starship.toml`
/// when it does not already exist in the client's isolated home directory.
pub fn seed_default_starship_config(uid: u32, gid: u32) -> io::Result<()> {
    seed_default_config_file_at(
        Path::new("/usr/share/sanpedro/starship.toml"),
        Path::new("/home/sanpedro/.config"),
        "starship.toml",
        uid,
        gid,
    )
}

/// Seed `/home/sanpedro/.config/chromium-flags.conf` from `/usr/share/sanpedro/chromium-flags.conf`
/// when it does not already exist in the client's isolated home directory.
pub fn seed_default_chromium_flags(uid: u32, gid: u32) -> io::Result<()> {
    seed_default_config_file_at(
        Path::new("/usr/share/sanpedro/chromium-flags.conf"),
        Path::new("/home/sanpedro/.config"),
        "chromium-flags.conf",
        uid,
        gid,
    )
}

fn seed_default_config_file_at(
    template: &Path,
    config_dir: &Path,
    filename: &str,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    let contents = match fs::read(template) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };

    ensure_no_symlink_components(config_dir)?;
    // Never clobber an existing file or symlink (e.g. a user-edited or RO-mounted config).
    let target = config_dir.join(filename);
    match fs::symlink_metadata(&target) {
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    ensure_user_dir_safe(config_dir, uid, gid)?;

    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target)
    {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(err) => return Err(err),
    };
    use std::io::Write;
    file.write_all(&contents)?;
    if unsafe { libc::geteuid() } == 0 {
        let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn setup_runtime_dir(uid: u32, gid: u32) -> io::Result<PathBuf> {
    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    ensure_no_symlink_components(&runtime_dir)?;
    fs::create_dir_all(&runtime_dir)?;
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
    // lchown does not follow a final symlink, and a failure must not leave
    // XDG_RUNTIME_DIR owned by root:root.
    lchown_path(&runtime_dir, uid, gid)?;

    let state_dir = Path::new("/home/sanpedro/.local/state/sanpedro");
    ensure_no_symlink_components(state_dir)?;
    fs::create_dir_all(state_dir)?;
    ensure_no_symlink_components(state_dir)?;
    for path in [
        Path::new("/home/sanpedro/.local"),
        Path::new("/home/sanpedro/.local/state"),
        state_dir,
    ] {
        lchown_path(path, uid, gid)?;
    }
    Ok(runtime_dir)
}

/// Persist Cloudflare WARP state (`/var/lib/cloudflare-warp`) under the
/// persistent `home/` virtiofs mount (`/home/sanpedro/.local/state/sanpedro/warp`)
/// so registration, Zero Trust org enrollment, and device identity survive
/// `sanpedro <jail> upgrade`.
pub fn setup_warp_state(uid: u32, gid: u32) -> io::Result<()> {
    setup_warp_state_at(
        Path::new("/var/lib/cloudflare-warp"),
        Path::new("/home/sanpedro/.local/state/sanpedro/warp"),
        uid,
        gid,
    )
}

fn setup_warp_state_at(
    warp_link: &Path,
    persistent_dir: &Path,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    ensure_no_symlink_components(persistent_dir)?;
    let created_dir = fs::symlink_metadata(persistent_dir).is_err();
    fs::create_dir_all(persistent_dir)?;
    ensure_no_symlink_components(persistent_dir)?;
    if created_dir {
        fs::set_permissions(persistent_dir, fs::Permissions::from_mode(0o755))?;
        let _ = lchown_path(persistent_dir, uid, gid);
    }

    if let Some(parent) = warp_link.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_no_symlink_components(parent)?;
        fs::create_dir_all(parent)?;
    }

    match fs::symlink_metadata(warp_link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if fs::read_link(warp_link)? == persistent_dir {
                return Ok(());
            }
            fs::remove_file(warp_link)?;
        }
        Ok(meta) if meta.is_dir() => {
            if fs::read_dir(warp_link)?.next().is_some() {
                return Err(io::Error::other(format!(
                    "refusing to replace non-empty directory {}",
                    warp_link.display()
                )));
            }
            fs::remove_dir(warp_link)?;
        }
        Ok(_) => {
            return Err(io::Error::other(format!(
                "refusing to replace non-directory, non-symlink path {}",
                warp_link.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    std::os::unix::fs::symlink(persistent_dir, warp_link)
}

fn parse_supplementary_groups(
    passwd_contents: &str,
    group_contents: &str,
    uid: u32,
    gid: u32,
) -> Vec<libc::gid_t> {
    let mut gids: Vec<libc::gid_t> = vec![gid];
    let mut username: Option<&str> = None;
    for line in passwd_contents.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let Some(_pw) = fields.next() else {
            continue;
        };
        let Some(line_uid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if line_uid != uid {
            continue;
        }
        // `rootfs/Containerfile` uses `useradd -o -u "${SANPEDRO_UID}"`, so a
        // lower-numbered account can share our uid. Prefer `sanpedro`.
        if name == "sanpedro" {
            username = Some(name);
            break;
        }
        if username.is_none() {
            username = Some(name);
        }
    }
    let Some(username) = username else {
        return gids;
    };
    for line in group_contents.lines() {
        let mut fields = line.split(':');
        let Some(_name) = fields.next() else {
            continue;
        };
        let Some(_pw) = fields.next() else {
            continue;
        };
        let Some(group_gid) = fields.next().and_then(|s| s.parse::<libc::gid_t>().ok()) else {
            continue;
        };
        let Some(members) = fields.next() else {
            continue;
        };
        if members
            .split(',')
            .any(|m| !m.is_empty() && m.trim() == username)
            && !gids.contains(&group_gid)
        {
            gids.push(group_gid);
        }
    }
    gids
}

fn resolve_supplementary_groups(uid: u32, gid: u32) -> Vec<libc::gid_t> {
    let Ok(passwd) = fs::read_to_string("/etc/passwd") else {
        return vec![gid];
    };
    let Ok(group) = fs::read_to_string("/etc/group") else {
        return vec![gid];
    };
    parse_supplementary_groups(&passwd, &group, uid, gid)
}

pub fn detach_session(cmd: &mut Command) {
    unsafe {
        cmd.pre_exec(|| {
            let pid = libc::getpid();
            let sid = libc::getsid(0);
            if sid != pid && libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub fn drop_privileges_pre_exec(cmd: &mut Command, uid: u32, gid: u32) {
    drop_privileges_and_chdir(cmd, uid, gid, None);
}

/// Drop root privileges (supplementary groups, gid, uid) and optionally `chdir`
/// inside `pre_exec` so `chdir` never executes with `euid == 0`.
pub fn drop_privileges_and_chdir(cmd: &mut Command, uid: u32, gid: u32, cwd: Option<&str>) {
    let is_root = unsafe { libc::geteuid() } == 0;
    let gids = if is_root {
        resolve_supplementary_groups(uid, gid)
    } else {
        Vec::new()
    };
    let cwd_cstr = cwd.and_then(|p| std::ffi::CString::new(p).ok());
    if !is_root && cwd_cstr.is_none() {
        return;
    }
    unsafe {
        cmd.pre_exec(move || {
            if is_root {
                // Drop inherited root groups and apply the user's supplementary groups
                // while euid is still 0, before setuid.
                if libc::setgroups(gids.len(), gids.as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(ref c_cwd) = cwd_cstr
                && libc::chdir(c_cwd.as_ptr()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn wait_for_child_socket(path: &Path, child: &mut Child, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!(
                "{} exited before socket appeared: {status}",
                path.display()
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for socket {}", path.display()),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn start_session_dbus(runtime_dir: &Path, uid: u32, gid: u32) -> io::Result<Child> {
    let bus_sock = runtime_dir.join("bus");
    if bus_sock.exists() {
        let _ = fs::remove_file(&bus_sock);
    }
    let addr = format!("unix:path={}", bus_sock.display());
    let log_path = Path::new("/home/sanpedro/.local/state/sanpedro/dbus.log");
    let log = open_safe_log_file(log_path, uid, gid)?;
    let log_err = log.try_clone()?;

    let mut cmd = Command::new("/usr/bin/dbus-daemon");
    cmd.args(["--session", "--nofork", "--address", &addr])
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("HOME", "/home/sanpedro")
        .env("USER", "sanpedro")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    detach_session(&mut cmd);
    drop_privileges_pre_exec(&mut cmd, uid, gid);
    let mut child = cmd.spawn()?;
    if let Err(err) = wait_for_child_socket(&bus_sock, &mut child, Duration::from_secs(2)) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    Ok(child)
}

fn write_ipv6_sysctl(iface: &str, key: &str, value: &str) {
    let path = format!("/proc/sys/net/ipv6/conf/{iface}/{key}");
    if let Err(err) = fs::write(&path, value)
        && err.kind() != io::ErrorKind::NotFound
    {
        eprintln!("[sanpedro-agent] {path} write warning: {err}");
    }
}

pub fn build_ip_commands(cfg: &GuestNetConfig) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if let Some(mtu) = cfg.mtu {
        cmds.push(vec![
            "link".into(),
            "set".into(),
            cfg.iface.clone(),
            "mtu".into(),
            mtu.to_string(),
        ]);
    }
    cmds.push(vec![
        "link".into(),
        "set".into(),
        cfg.iface.clone(),
        "up".into(),
    ]);
    if let Some(cidr) = &cfg.ipv4_cidr {
        cmds.push(vec![
            "addr".into(),
            "replace".into(),
            cidr.clone(),
            "dev".into(),
            cfg.iface.clone(),
        ]);
    }
    if let Some(gw) = &cfg.ipv4_gateway {
        cmds.push(vec![
            "route".into(),
            "replace".into(),
            "default".into(),
            "via".into(),
            gw.clone(),
            "dev".into(),
            cfg.iface.clone(),
            "onlink".into(),
        ]);
    }
    if cfg.enable_ipv6 {
        if let Some(cidr) = &cfg.ipv6_cidr {
            cmds.push(vec![
                "-6".into(),
                "addr".into(),
                "replace".into(),
                cidr.clone(),
                "dev".into(),
                cfg.iface.clone(),
                "nodad".into(),
            ]);
        }
        if let Some(gw) = &cfg.ipv6_gateway {
            cmds.push(vec![
                "-6".into(),
                "route".into(),
                "replace".into(),
                "default".into(),
                "via".into(),
                gw.clone(),
                "dev".into(),
                cfg.iface.clone(),
                "onlink".into(),
            ]);
        }
    }
    cmds
}

fn validate_iface_name(iface: &str) -> io::Result<()> {
    if iface.is_empty()
        || iface == "."
        || iface.starts_with('-')
        || iface.contains('/')
        || iface.contains("..")
        || iface.chars().any(|c| c.is_whitespace() || c == '\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid network interface name {iface:?}"),
        ));
    }
    Ok(())
}

fn setup_ping_group_range_at(path: &Path) -> io::Result<()> {
    match fs::write(path, "0 2147483647\n") {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

pub fn setup_guest_network(net_config: Option<&GuestNetConfig>) -> io::Result<()> {
    let Some(cfg) = net_config else {
        return Ok(());
    };
    validate_iface_name(&cfg.iface)?;
    setup_ping_group_range_at(Path::new("/proc/sys/net/ipv4/ping_group_range"))?;
    if cfg.enable_ipv6 {
        write_ipv6_sysctl(&cfg.iface, "accept_ra", "2\n");
    } else {
        write_ipv6_sysctl(&cfg.iface, "disable_ipv6", "1\n");
    }
    for args in build_ip_commands(cfg) {
        let status = Command::new("/usr/bin/ip").args(&args).status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "/usr/bin/ip {} failed: {status}",
                args.join(" ")
            )));
        }
    }
    Ok(())
}

fn open_audio_log(state_dir: &Path, name: &str, uid: u32, gid: u32) -> io::Result<fs::File> {
    let path = state_dir.join(format!("{name}.log"));
    match open_safe_log_file(&path, uid, gid) {
        Ok(file) => Ok(file),
        Err(_) => OpenOptions::new().write(true).open("/dev/null"),
    }
}

fn wait_for_audio_socket(path: &Path, child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if path.exists() {
            return true;
        }
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return false,
            Ok(None) => {}
        }
        if Instant::now() >= deadline {
            return path.exists();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn start_guest_audio(runtime_dir: &Path, uid: u32, gid: u32) -> io::Result<Vec<Child>> {
    start_guest_audio_in(Path::new("/usr/bin"), runtime_dir, uid, gid)
}

fn start_guest_audio_in(
    bin_dir: &Path,
    runtime_dir: &Path,
    uid: u32,
    gid: u32,
) -> io::Result<Vec<Child>> {
    let bus_addr = format!("unix:path={}", runtime_dir.join("bus").display());
    let binaries = ["pipewire", "wireplumber", "pipewire-pulse"];
    let available: Vec<&str> = binaries
        .iter()
        .copied()
        .filter(|name| bin_dir.join(name).is_file())
        .collect();
    for missing in binaries
        .iter()
        .copied()
        .filter(|name| !available.contains(name))
    {
        eprintln!(
            "[sanpedro-agent] guest audio: missing {}/{missing}, skipping",
            bin_dir.display()
        );
    }

    let state_dir = Path::new("/home/sanpedro/.local/state/sanpedro");
    let mut children = Vec::new();
    for name in available {
        let binary = bin_dir.join(name);
        let log = open_audio_log(state_dir, name, uid, gid)?;
        let log_err = log.try_clone()?;
        let mut cmd = Command::new(&binary);
        cmd.env("XDG_RUNTIME_DIR", runtime_dir)
            .env("HOME", "/home/sanpedro")
            .env("USER", "sanpedro")
            .env("DBUS_SESSION_BUS_ADDRESS", &bus_addr)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        detach_session(&mut cmd);
        drop_privileges_pre_exec(&mut cmd, uid, gid);
        match cmd.spawn() {
            Ok(mut child) => {
                if name == "pipewire" {
                    let _ = wait_for_audio_socket(
                        &runtime_dir.join("pipewire-0"),
                        &mut child,
                        Duration::from_secs(2),
                    );
                }
                children.push(child);
            }
            Err(err) => {
                eprintln!(
                    "[sanpedro-agent] guest audio: failed to start {}: {err}",
                    binary.display()
                );
            }
        }
    }
    Ok(children)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_etc_hosts() {
        let hosts = build_etc_hosts("sanpedro-acme");
        assert!(hosts.contains("127.0.0.1 localhost sanpedro-acme"));
        assert!(hosts.contains("::1 localhost sanpedro-acme"));
    }

    #[test]
    fn formats_resolv_conf_with_fallback() {
        assert_eq!(
            build_resolv_conf(&[]),
            "nameserver 1.1.1.1\nnameserver 9.9.9.9\n"
        );
        assert_eq!(
            build_resolv_conf(&["10.0.0.53".into()]),
            "nameserver 10.0.0.53\n"
        );
    }

    #[test]
    fn needs_resolv_conf_ignores_comments_and_loopback() {
        assert!(needs_resolv_conf(""));
        assert!(needs_resolv_conf("# nameserver 1.1.1.1\n"));
        assert!(needs_resolv_conf("nameserver 127.0.0.53\n"));
        assert!(needs_resolv_conf("nameserver ::1\n"));
        assert!(needs_resolv_conf(
            "nameserver 127.0.0.1\n# nameserver 8.8.8.8\n"
        ));
        assert!(needs_resolv_conf("search example.com\noptions ndots:1\n"));
        assert!(!needs_resolv_conf("nameserver 1.1.1.1\n"));
        assert!(!needs_resolv_conf("# stub\nnameserver 10.0.0.53\n"));
        assert!(!needs_resolv_conf("nameserver 8.8.8.8 # comment\n"));
        assert!(!needs_resolv_conf(
            "nameserver 127.0.0.53\nnameserver 9.9.9.9\n"
        ));
    }

    #[test]
    fn setup_resolv_conf_replaces_symlink_and_loopback_stub() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        let dangling = dir.path().join("run").join("systemd").join("resolve");
        std::os::unix::fs::symlink(&dangling, &path).unwrap();

        setup_resolv_conf_at(&path, &["10.0.0.53".into()]).unwrap();

        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(!meta.file_type().is_symlink());
        assert_eq!(fs::read_to_string(&path).unwrap(), "nameserver 10.0.0.53\n");

        fs::write(&path, "nameserver 127.0.0.53\n").unwrap();
        setup_resolv_conf_at(&path, &[]).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 1.1.1.1\nnameserver 9.9.9.9\n"
        );

        fs::write(&path, "# keep\nnameserver 9.9.9.9\n").unwrap();
        setup_resolv_conf_at(&path, &["1.1.1.1".into()]).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "nameserver 1.1.1.1\n");

        // Matching nameservers are left alone, preserving comments/options.
        fs::write(&path, "# keep\nnameserver 1.1.1.1\n").unwrap();
        setup_resolv_conf_at(&path, &["1.1.1.1".into()]).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# keep\nnameserver 1.1.1.1\n"
        );
    }

    #[test]
    fn resolv_conf_rewrites_when_nameservers_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        fs::write(&path, "nameserver 10.0.0.53\n").unwrap();

        setup_resolv_conf_for_net_at(&path, &["192.0.2.53".into()], NetMode::Passt).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 192.0.2.53\n"
        );

        setup_resolv_conf_for_net_at(
            &path,
            &["192.0.2.53".into(), "192.0.2.54".into()],
            NetMode::Passt,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 192.0.2.53\nnameserver 192.0.2.54\n"
        );
    }

    #[test]
    fn tsi_resolv_conf_adds_use_vc_and_rewrites_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");

        assert_eq!(
            build_resolv_conf_for_net(&[], NetMode::Tsi),
            "nameserver 1.1.1.1\nnameserver 9.9.9.9\noptions use-vc\n"
        );
        assert_eq!(
            build_resolv_conf_for_net(&[], NetMode::Passt),
            "nameserver 1.1.1.1\nnameserver 9.9.9.9\n"
        );

        // Existing valid nameservers without `options use-vc` get rewritten under TSI.
        fs::write(&path, "nameserver 1.1.1.1\nnameserver 9.9.9.9\n").unwrap();
        setup_resolv_conf_for_net_at(&path, &["1.1.1.1".into()], NetMode::Tsi).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 1.1.1.1\noptions use-vc\n"
        );

        // Existing file already enabling `use-vc` with matching nameservers is preserved.
        fs::write(&path, "nameserver 1.1.1.1\noptions edns0 use-vc\n").unwrap();
        setup_resolv_conf_for_net_at(&path, &["1.1.1.1".into()], NetMode::Tsi).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 1.1.1.1\noptions edns0 use-vc\n"
        );

        // Changing configured nameservers rewrites even when `use-vc` is present.
        fs::write(&path, "nameserver 8.8.8.8\noptions edns0 use-vc\n").unwrap();
        setup_resolv_conf_for_net_at(&path, &["1.1.1.1".into()], NetMode::Tsi).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 1.1.1.1\noptions use-vc\n"
        );

        // Commented-out `use-vc` does not count.
        assert!(needs_resolv_conf_for_net(
            "nameserver 1.1.1.1\n# options use-vc\n",
            NetMode::Tsi
        ));
    }

    #[test]
    fn passt_resolv_conf_omits_and_strips_use_vc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");

        assert_eq!(
            build_resolv_conf_for_net(&["10.0.0.53".into()], NetMode::Passt),
            "nameserver 10.0.0.53\n"
        );

        // A stale TSI `options use-vc` line is rewritten away under passt.
        fs::write(&path, "nameserver 10.0.0.53\noptions use-vc\n").unwrap();
        setup_resolv_conf_for_net_at(&path, &["10.0.0.53".into()], NetMode::Passt).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "nameserver 10.0.0.53\n");

        // A clean passt file with matching nameservers is left alone.
        setup_resolv_conf_for_net_at(&path, &["10.0.0.53".into()], NetMode::Passt).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "nameserver 10.0.0.53\n");
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn builds_dual_stack_ip_commands_for_passt() {
        let cfg = GuestNetConfig {
            iface: "eth0".into(),
            ipv4_cidr: Some("10.0.2.15/24".into()),
            ipv4_gateway: Some("10.0.2.2".into()),
            ipv6_cidr: Some("fd00:c10::2/64".into()),
            ipv6_gateway: Some("fd00:c10::1".into()),
            mtu: Some(1420),
            enable_ipv6: true,
        };
        let cmds = build_ip_commands(&cfg);
        assert!(cmds.contains(&strings(&["link", "set", "eth0", "mtu", "1420"])));
        assert!(cmds.contains(&strings(&["link", "set", "eth0", "up"])));
        assert!(cmds.contains(&strings(&[
            "addr",
            "replace",
            "10.0.2.15/24",
            "dev",
            "eth0"
        ])));
        assert!(cmds.contains(&strings(&[
            "route", "replace", "default", "via", "10.0.2.2", "dev", "eth0", "onlink"
        ])));
        assert!(cmds.contains(&strings(&[
            "-6",
            "addr",
            "replace",
            "fd00:c10::2/64",
            "dev",
            "eth0",
            "nodad"
        ])));
        assert!(cmds.contains(&strings(&[
            "-6",
            "route",
            "replace",
            "default",
            "via",
            "fd00:c10::1",
            "dev",
            "eth0",
            "onlink"
        ])));
    }

    #[test]
    fn ipv6_disabled_skips_v6_addr_and_route() {
        let cfg = GuestNetConfig {
            iface: "eth0".into(),
            ipv4_cidr: Some("10.0.2.15/24".into()),
            ipv4_gateway: Some("10.0.2.2".into()),
            ipv6_cidr: Some("fd00:c10::2/64".into()),
            ipv6_gateway: Some("fd00:c10::1".into()),
            mtu: None,
            enable_ipv6: false,
        };
        let cmds = build_ip_commands(&cfg);
        assert!(
            !cmds
                .iter()
                .any(|c| c.first().map(String::as_str) == Some("-6"))
        );
        assert!(cmds.contains(&strings(&["link", "set", "eth0", "up"])));
        assert!(cmds.contains(&strings(&[
            "addr",
            "replace",
            "10.0.2.15/24",
            "dev",
            "eth0"
        ])));
    }

    #[test]
    fn optional_cidrs_still_bring_interface_up() {
        let cfg = GuestNetConfig {
            iface: "eth0".into(),
            ipv4_cidr: None,
            ipv4_gateway: None,
            ipv6_cidr: None,
            ipv6_gateway: None,
            mtu: None,
            enable_ipv6: true,
        };
        let cmds = build_ip_commands(&cfg);
        assert_eq!(cmds, vec![strings(&["link", "set", "eth0", "up"])]);
    }

    #[test]
    fn parses_supplementary_groups_ignores_empty_names_and_prefers_sanpedro() {
        let passwd = "\
conflict:x:1000:1000::/home/conflict:/bin/sh
sanpedro:x:1000:1000::/home/sanpedro:/bin/zsh
:x:3000:3000::/:/bin/sh
";
        let group = "\
wheel:x:998:conflict
render:x:987:sanpedro
audio:x:995:
video:x:983:,sanpedro,
";
        assert_eq!(
            parse_supplementary_groups(passwd, group, 1000, 1000),
            vec![1000, 987, 983]
        );
        // Empty username never matches empty member tokens.
        let empty_user = ":x:4000:4000::/:/bin/sh\n";
        assert_eq!(
            parse_supplementary_groups(empty_user, "empty:x:999:\n", 4000, 4000),
            vec![4000]
        );
    }

    #[test]
    fn parses_supplementary_groups_deduplicated_and_fallback() {
        let passwd = "root:x:0:0::/root:/bin/sh\nsanpedro:x:1000:1000::/home/sanpedro:/bin/zsh\n";
        let group = "\
root:x:0:root
wheel:x:998:sanpedro
audio:x:995:sanpedro,other
render:x:987:sanpedro
video:x:983:other,sanpedro
sanpedro:x:1000:sanpedro
";
        assert_eq!(
            parse_supplementary_groups(passwd, group, 1000, 1000),
            vec![1000, 998, 995, 987, 983]
        );
        assert_eq!(
            parse_supplementary_groups(passwd, group, 2000, 2000),
            vec![2000]
        );
    }

    #[test]
    fn setup_guest_network_none_is_noop() {
        setup_guest_network(None).unwrap();
    }

    #[test]
    fn setup_guest_network_rejects_bad_iface() {
        for iface in ["", "../eth0", "eth0/../x", "eth 0", "eth0\n", "eth\0"] {
            let cfg = GuestNetConfig {
                iface: iface.into(),
                ipv4_cidr: None,
                ipv4_gateway: None,
                ipv6_cidr: None,
                ipv6_gateway: None,
                mtu: None,
                enable_ipv6: true,
            };
            assert!(
                setup_guest_network(Some(&cfg)).is_err(),
                "expected invalid iface {iface:?} to be rejected"
            );
        }
    }

    #[test]
    fn ping_group_range_write_is_best_effort() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ping_group_range");
        setup_ping_group_range_at(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "0 2147483647\n");

        // Missing sysctl (e.g. host kernel without unprivileged ping support) is ignored.
        setup_ping_group_range_at(&dir.path().join("missing")).unwrap();
    }

    #[test]
    fn start_guest_audio_skips_missing_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let empty_bin = dir.path().join("bin");
        fs::create_dir_all(&empty_bin).unwrap();
        let runtime = dir.path().join("run/user/1000");
        fs::create_dir_all(&runtime).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let children = start_guest_audio_in(&empty_bin, &runtime, uid, gid).unwrap();
        assert!(children.is_empty());
    }

    #[test]
    fn setup_device_permissions_skips_non_char_devices_and_missing_dirs() {
        use std::os::unix::fs::{MetadataExt, symlink};

        setup_device_permissions_in(Path::new("/tmp/sanpedro-missing-dev-dri"), 0, 0).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("regular");
        fs::write(&file_path, b"nope").unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o640)).unwrap();

        let target = dir.path().join("target");
        fs::write(&target, b"target").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        let sub = dir.path().join("by-path");
        fs::create_dir(&sub).unwrap();
        let nested = sub.join("card0");
        fs::write(&nested, b"not-a-device").unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o644)).unwrap();

        let before_file = fs::symlink_metadata(&file_path).unwrap();
        let before_link = fs::symlink_metadata(&link).unwrap();
        let before_target = fs::symlink_metadata(&target).unwrap();
        let before_sub = fs::symlink_metadata(&sub).unwrap();
        let before_nested = fs::symlink_metadata(&nested).unwrap();

        // uid 0 would change ownership if a non-device entry were chowned.
        setup_device_permissions_in(dir.path(), 0, 0).unwrap();

        let after_file = fs::symlink_metadata(&file_path).unwrap();
        let after_link = fs::symlink_metadata(&link).unwrap();
        let after_target = fs::symlink_metadata(&target).unwrap();
        let after_sub = fs::symlink_metadata(&sub).unwrap();
        let after_nested = fs::symlink_metadata(&nested).unwrap();

        assert_eq!(before_file.mode(), after_file.mode());
        assert_eq!(before_file.uid(), after_file.uid());
        assert_eq!(before_file.gid(), after_file.gid());
        assert_eq!(before_link.mode(), after_link.mode());
        assert_eq!(before_link.uid(), after_link.uid());
        assert_eq!(before_link.gid(), after_link.gid());
        assert_eq!(before_target.mode(), after_target.mode());
        assert_eq!(before_target.uid(), after_target.uid());
        assert_eq!(before_sub.mode(), after_sub.mode());
        assert_eq!(before_nested.mode(), after_nested.mode());
        assert_eq!(before_nested.uid(), after_nested.uid());
        assert_eq!(fs::read(&file_path).unwrap(), b"nope");
        assert_eq!(fs::read(&nested).unwrap(), b"not-a-device");
    }

    #[test]
    fn seed_default_opencode_config_copies_once_and_preserves_existing() {
        let dir = tempfile::tempdir().unwrap();
        let template = dir.path().join("template.json");
        let cfg_dir = dir.path().join("home/.config/opencode");
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        fs::write(&template, br#"{"plugins":["test"]}"#).unwrap();
        seed_default_opencode_config_at(&template, &cfg_dir, uid, gid).unwrap();
        let seeded = cfg_dir.join("opencode.json");
        assert_eq!(fs::read(&seeded).unwrap(), br#"{"plugins":["test"]}"#);
        assert_eq!(
            fs::metadata(&seeded).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Existing opencode.json is never overwritten.
        fs::write(&seeded, br#"{"custom":true}"#).unwrap();
        seed_default_opencode_config_at(&template, &cfg_dir, uid, gid).unwrap();
        assert_eq!(fs::read(&seeded).unwrap(), br#"{"custom":true}"#);

        // Existing opencode.jsonc prevents seeding opencode.json.
        fs::remove_file(&seeded).unwrap();
        fs::write(cfg_dir.join("opencode.jsonc"), b"{}").unwrap();
        seed_default_opencode_config_at(&template, &cfg_dir, uid, gid).unwrap();
        assert!(fs::symlink_metadata(&seeded).is_err());

        // Missing template is a no-op.
        let other = dir.path().join("other/.config/opencode");
        seed_default_opencode_config_at(&dir.path().join("missing.json"), &other, uid, gid)
            .unwrap();
        assert!(!other.exists());
    }

    #[test]
    fn seed_default_opencode_service_config_sets_port_and_hostname_safely() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join("home/.config/opencode");
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        // `None` port is a no-op.
        seed_default_opencode_service_config_at(&cfg_dir, None, uid, gid).unwrap();
        assert!(!cfg_dir.exists());

        // Creates service.json with hostname=0.0.0.0 and assigned port, mode 0600.
        seed_default_opencode_service_config_at(&cfg_dir, Some(4101), uid, gid).unwrap();
        let target = cfg_dir.join("service.json");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&target).unwrap()).unwrap();
        assert_eq!(parsed["hostname"], "0.0.0.0");
        assert_eq!(parsed["port"], 4101);

        // Preserves password and explicit hostname while updating mismatched port.
        fs::write(
            &target,
            r#"{"hostname":"127.0.0.1","port":49374,"password":"keep"}"#,
        )
        .unwrap();
        seed_default_opencode_service_config_at(&cfg_dir, Some(4102), uid, gid).unwrap();
        let updated: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&target).unwrap()).unwrap();
        assert_eq!(updated["hostname"], "127.0.0.1");
        assert_eq!(updated["port"], 4102);
        assert_eq!(updated["password"], "keep");

        // Never clobbers invalid JSON or symlinks.
        fs::write(&target, "not-json").unwrap();
        seed_default_opencode_service_config_at(&cfg_dir, Some(4103), uid, gid).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "not-json");

        let link_dir = dir.path().join("link/.config/opencode");
        fs::create_dir_all(&link_dir).unwrap();
        let ext = dir.path().join("ext.json");
        fs::write(&ext, "{}").unwrap();
        std::os::unix::fs::symlink(&ext, link_dir.join("service.json")).unwrap();
        seed_default_opencode_service_config_at(&link_dir, Some(4104), uid, gid).unwrap();
        assert_eq!(fs::read_to_string(&ext).unwrap(), "{}");
    }

    #[test]
    fn seed_default_shell_config_links_omz_and_preserves_existing_zshrc() {
        let dir = tempfile::tempdir().unwrap();
        let tmpl = dir.path().join("zshrc");
        let omz = dir.path().join("oh-my-zsh");
        let home = dir.path().join("home");
        fs::create_dir_all(&omz).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(&tmpl, "# default\n").unwrap();

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        seed_default_shell_config_at(&tmpl, &omz, &home, uid, gid).unwrap();
        assert_eq!(fs::read_link(home.join(".oh-my-zsh")).unwrap(), omz);
        assert_eq!(
            fs::read_to_string(home.join(".zshrc")).unwrap(),
            "# default\n"
        );

        fs::write(home.join(".zshrc"), "# custom\n").unwrap();
        seed_default_shell_config_at(&tmpl, &omz, &home, uid, gid).unwrap();
        assert_eq!(
            fs::read_to_string(home.join(".zshrc")).unwrap(),
            "# custom\n"
        );
    }

    #[test]
    fn seed_default_config_file_copies_once_and_preserves_existing() {
        let dir = tempfile::tempdir().unwrap();
        let tmpl = dir.path().join("starship.toml");
        let cfg_dir = dir.path().join("home").join(".config");
        fs::write(&tmpl, "[hostname]\nssh_only = false\n").unwrap();

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        seed_default_config_file_at(&tmpl, &cfg_dir, "starship.toml", uid, gid).unwrap();
        assert_eq!(
            fs::read_to_string(cfg_dir.join("starship.toml")).unwrap(),
            "[hostname]\nssh_only = false\n"
        );

        fs::write(cfg_dir.join("starship.toml"), "# custom\n").unwrap();
        seed_default_config_file_at(&tmpl, &cfg_dir, "starship.toml", uid, gid).unwrap();
        assert_eq!(
            fs::read_to_string(cfg_dir.join("starship.toml")).unwrap(),
            "# custom\n"
        );

        let flags_tmpl = dir.path().join("chromium-flags.conf");
        fs::write(&flags_tmpl, "--no-default-browser-check\n").unwrap();
        seed_default_config_file_at(&flags_tmpl, &cfg_dir, "chromium-flags.conf", uid, gid)
            .unwrap();
        assert_eq!(
            fs::read_to_string(cfg_dir.join("chromium-flags.conf")).unwrap(),
            "--no-default-browser-check\n"
        );

        // Existing symlink must not be clobbered.
        let link_dir = dir.path().join("link-cfg");
        fs::create_dir_all(&link_dir).unwrap();
        let ext = dir.path().join("ext.toml");
        fs::write(&ext, "# linked\n").unwrap();
        std::os::unix::fs::symlink(&ext, link_dir.join("starship.toml")).unwrap();
        seed_default_config_file_at(&tmpl, &link_dir, "starship.toml", uid, gid).unwrap();
        assert_eq!(fs::read_to_string(&ext).unwrap(), "# linked\n");

        // Missing template is a no-op.
        let other = dir.path().join("other");
        seed_default_config_file_at(
            &dir.path().join("missing.toml"),
            &other,
            "starship.toml",
            uid,
            gid,
        )
        .unwrap();
        assert!(!other.exists());
    }

    #[test]
    fn setup_warp_state_symlinks_empty_or_missing_and_rejects_non_empty_or_symlink_state() {
        let dir = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        // Replaces an empty directory with symlink to persistent state dir.
        let warp_link = dir.path().join("var/lib/cloudflare-warp");
        let persistent = dir.path().join("home/.local/state/sanpedro/warp");
        fs::create_dir_all(&warp_link).unwrap();
        setup_warp_state_at(&warp_link, &persistent, uid, gid).unwrap();
        assert!(persistent.is_dir());
        assert_eq!(fs::read_link(&warp_link).unwrap(), persistent);

        // Idempotent when already pointing to persistent state dir.
        setup_warp_state_at(&warp_link, &persistent, uid, gid).unwrap();
        assert_eq!(fs::read_link(&warp_link).unwrap(), persistent);

        // Replaces an existing symlink pointing elsewhere.
        let other = dir.path().join("other");
        fs::remove_file(&warp_link).unwrap();
        std::os::unix::fs::symlink(&other, &warp_link).unwrap();
        setup_warp_state_at(&warp_link, &persistent, uid, gid).unwrap();
        assert_eq!(fs::read_link(&warp_link).unwrap(), persistent);

        // Refuses to replace a non-empty directory.
        let populated = dir.path().join("var2/lib/cloudflare-warp");
        fs::create_dir_all(&populated).unwrap();
        fs::write(populated.join("reg.json"), "{}").unwrap();
        let persistent2 = dir.path().join("home2/.local/state/sanpedro/warp");
        assert!(setup_warp_state_at(&populated, &persistent2, uid, gid).is_err());
        assert!(populated.join("reg.json").is_file());

        // Refuses when persistent state path contains a symlink component.
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let evil_parent = dir.path().join("home3/.local/state/sanpedro");
        fs::create_dir_all(evil_parent.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &evil_parent).unwrap();
        let warp_link3 = dir.path().join("var3/lib/cloudflare-warp");
        assert!(setup_warp_state_at(&warp_link3, &evil_parent.join("warp"), uid, gid).is_err());
        assert!(!outside.join("warp").exists());
    }
}
