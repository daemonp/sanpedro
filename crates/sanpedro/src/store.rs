use crate::config::{
    GlobalConfig, OpenCodeConfig, ProjectConfig, WindowConfig, YubiKeyConfig,
    allocate_opencode_port, expand_tilde, generate_password, load_project_config,
    save_project_config, validate_project_name,
};
use crate::lock::VmLock;
use crate::userns::{UsernsMap, load_host_userns_map, run_in_userns};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct ProjectPaths {
    pub root: PathBuf,
    pub config_file: PathBuf,
    pub rootfs: PathBuf,
    pub rootfs_prev: PathBuf,
    pub home: PathBuf,
    pub workspace: PathBuf,
    pub run_dir: PathBuf,
    pub agent_sock: PathBuf,
    pub waypipe_sock: PathBuf,
    pub fido_sock: PathBuf,
    pub proxy_sock: PathBuf,
    pub notify_sock: PathBuf,
    pub passt_sock: PathBuf,
    pub passt_log: PathBuf,
    pub vm_lock: PathBuf,
    pub vm_pid: PathBuf,
    pub console_log: PathBuf,
}

impl ProjectPaths {
    pub fn for_project(
        global: &GlobalConfig,
        name: &str,
        workspace_override: Option<&str>,
    ) -> Self {
        let root = global.data_dir_path().join("projects").join(name);
        let run_dir = root.join("run");
        let workspace = match workspace_override {
            Some(path) if !path.is_empty() => expand_tilde(path),
            _ => root.join("workspace"),
        };
        Self {
            config_file: root.join("project.toml"),
            rootfs: root.join("rootfs"),
            rootfs_prev: root.join("rootfs.prev"),
            home: root.join("home"),
            workspace,
            agent_sock: run_dir.join("agent.sock"),
            waypipe_sock: run_dir.join("waypipe.sock"),
            fido_sock: run_dir.join("fido.sock"),
            proxy_sock: run_dir.join("proxy.sock"),
            notify_sock: run_dir.join("notify.sock"),
            passt_sock: run_dir.join("passt.sock"),
            passt_log: run_dir.join("passt.log"),
            vm_lock: run_dir.join("vm.lock"),
            vm_pid: run_dir.join("vm.pid"),
            console_log: run_dir.join("console.log"),
            run_dir,
            root,
        }
    }

    pub fn from_project(global: &GlobalConfig, proj: &ProjectConfig) -> Self {
        let workspace = if proj.workspace_path.is_empty() {
            None
        } else {
            Some(proj.workspace_path.as_str())
        };
        Self::for_project(global, &proj.name, workspace)
    }
}

pub fn base_rootfs_dir(global: &GlobalConfig) -> PathBuf {
    global.data_dir_path().join("rootfs/base")
}

pub fn custom_kernel_path(global: &GlobalConfig) -> PathBuf {
    global.data_dir_path().join("kernel/vmlinux")
}

pub fn shared_fido_lock_path(global: &GlobalConfig) -> PathBuf {
    global.data_dir_path().join("run/fido2.lock")
}

pub fn snapshot_rootfs(base: &Path, dst: &Path) -> Result<()> {
    let base_meta = match fs::symlink_metadata(base) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            bail!(
                "base rootfs {} does not exist; run `sanpedro image build` first",
                base.display()
            );
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to stat base rootfs {}", base.display()));
        }
    };
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        bail!(
            "refusing to snapshot base rootfs {}: it is not a real directory",
            base.display()
        );
    }
    if fs::symlink_metadata(dst).is_ok() {
        bail!("destination rootfs {} already exists", dst.display());
    }

    // `rootfs/base` may contain guest uid/gid 0, which is host uid/gid 100000
    // under San Pedro's passthrough user namespace. Plain host `btrfs` then fails
    // `inode_owner_or_capable` with EPERM, so run the snapshot inside the same
    // userns. Fall back to plain `btrfs` only when no userns map is available.
    let userns_map = load_host_userns_map();
    let map = userns_map.as_ref().ok();

    // Prefer a btrfs subvolume snapshot when `base` is a subvolume. A regular
    // directory, or a filesystem without permission to snapshot, falls through.
    if btrfs_ok(["subvolume", "snapshot"], &[base, dst], map) {
        return Ok(());
    }

    // A failed snapshot can leave a partial directory or subvolume behind.
    if fs::symlink_metadata(dst).is_ok() {
        delete_rootfs(dst)?;
    }

    if let Err(err) = copy_rootfs_via_userns(base, dst, map) {
        if let Err(userns_err) = &userns_map {
            return Err(err).context(format!(
                "host user namespace mapping unavailable: {userns_err:#}"
            ));
        }
        return Err(err);
    }
    Ok(())
}

fn copy_rootfs_via_userns(base: &Path, dst: &Path, map: Option<&UsernsMap>) -> Result<()> {
    let mut command = Command::new("cp");
    command
        .args(["-a", "--reflink=auto", "--"])
        .arg(base)
        .arg(dst);
    let result = match map {
        Some(map) => run_in_userns(&mut command, map).with_context(|| {
            format!(
                "failed to copy rootfs {} -> {} in user namespace",
                base.display(),
                dst.display()
            )
        }),
        None => command.status().with_context(|| {
            format!(
                "failed to copy rootfs {} -> {}",
                base.display(),
                dst.display()
            )
        }),
    };
    let status = match result {
        Ok(status) => status,
        Err(err) => {
            if fs::symlink_metadata(dst).is_ok() {
                let _ = delete_rootfs(dst);
            }
            return Err(err);
        }
    };
    if !status.success() {
        // `cp` can leave a partial directory or subvolume behind. Drop it so a
        // retry is not blocked by "destination already exists", and so callers
        // never observe a half-copied rootfs.
        if fs::symlink_metadata(dst).is_ok() {
            delete_rootfs(dst).with_context(|| {
                format!(
                    "cp -a --reflink=auto {} {} exited with {} and leftover {} could not be removed",
                    base.display(),
                    dst.display(),
                    status,
                    dst.display()
                )
            })?;
        }
        bail!(
            "cp -a --reflink=auto {} {} exited with {}",
            base.display(),
            dst.display(),
            status
        );
    }
    Ok(())
}

pub fn delete_rootfs(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to stat rootfs {}", path.display()));
        }
    };

    // Never hand a symlink to `btrfs subvolume delete`: it may follow the link
    // and destroy a subvolume outside the project.
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return fs::remove_file(path)
            .with_context(|| format!("failed to remove rootfs path {}", path.display()));
    }

    // `rootfs/base` and its snapshots can contain guest uid/gid 0 files (host
    // uid/gid 100000), so delete via the same user namespace. Fall back to a
    // plain host btrfs call only when the userns map is unavailable.
    let map = load_host_userns_map().ok();
    if btrfs_ok(["subvolume", "delete"], &[path], map.as_ref()) {
        return Ok(());
    }
    // A successful delete can race with the stat. Only NotFound means the tree
    // is gone; permission and I/O errors must not be treated as success.
    if rootfs_missing(path)? {
        return Ok(());
    }

    if let Some(map) = map.as_ref() {
        let mut command = Command::new("rm");
        command.args(["-rf", "--"]).arg(path);
        match run_in_userns(&mut command, map) {
            Ok(status) if status.success() => return Ok(()),
            Ok(status) => {
                if rootfs_missing(path)? {
                    return Ok(());
                }
                return match host_delete_rootfs(path) {
                    Ok(()) => Ok(()),
                    Err(host_err) => Err(anyhow!(
                        "rm -rf -- {} in user namespace exited with {} and host fallback failed: {host_err:#}",
                        path.display(),
                        status
                    )),
                };
            }
            Err(userns_err) => {
                // `newuidmap`/`newgidmap` may be unavailable even though the
                // map was loaded. Try host-owned deletion before giving up, and
                // keep both errors when the host fallback also fails.
                return match host_delete_rootfs(path) {
                    Ok(()) => Ok(()),
                    Err(host_err) => Err(anyhow!(
                        "failed to remove rootfs directory {} in user namespace: {userns_err:#}; host fallback failed: {host_err:#}",
                        path.display()
                    )),
                };
            }
        }
    }

    host_delete_rootfs(path)
}

fn rootfs_missing(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(err).with_context(|| format!("failed to stat rootfs {}", path.display())),
        Ok(_) => Ok(false),
    }
}

fn host_delete_rootfs(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to stat rootfs {}", path.display()));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return fs::remove_file(path)
            .with_context(|| format!("failed to remove rootfs path {}", path.display()));
    }
    if btrfs_ok(["subvolume", "delete"], &[path], None) {
        return Ok(());
    }
    if rootfs_missing(path)? {
        return Ok(());
    }
    // Fall back to removing as the host user, relaxing directory permissions
    // only when the direct removal is denied.
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            remove_dir_all_relaxing_perms(path)
                .with_context(|| format!("failed to remove rootfs directory {}", path.display()))
        }
        Err(err) => Err(err)
            .with_context(|| format!("failed to remove rootfs directory {}", path.display())),
    }
}

fn remove_dir_all_relaxing_perms(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return fs::remove_file(path);
    }
    let mode = meta.permissions().mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700))?;
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        let child_meta = fs::symlink_metadata(&child)?;
        if child_meta.file_type().is_symlink() || !child_meta.is_dir() {
            fs::remove_file(&child)?;
        } else {
            remove_dir_all_relaxing_perms(&child)?;
        }
    }
    fs::remove_dir(path)
}

fn btrfs_ok(args: [&str; 2], paths: &[&Path], map: Option<&UsernsMap>) -> bool {
    let mut command = Command::new("btrfs");
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for path in paths {
        command.arg(path);
    }
    match map {
        Some(map) => run_in_userns(&mut command, map).is_ok_and(|status| status.success()),
        None => command.output().is_ok_and(|output| output.status.success()),
    }
}

pub fn list_projects(global: &GlobalConfig) -> Result<Vec<(ProjectConfig, ProjectPaths)>> {
    let projects_dir = global.data_dir_path().join("projects");
    let entries = match fs::read_dir(&projects_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", projects_dir.display()));
        }
    };
    let mut items = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        // `file_type` does not follow symlinks. A linked `projects/<name>` must
        // not be listed: it may point outside this store.
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let cfg_path = entry.path().join("project.toml");
        if !cfg_path.is_file() {
            continue;
        }
        let proj = load_project_config(&cfg_path)?;
        // The directory name is the project identity. A toml that names a
        // different project would make `ProjectPaths` point elsewhere.
        if entry.file_name() != OsStr::new(proj.name.as_str()) {
            continue;
        }
        let paths = ProjectPaths::from_project(global, &proj);
        items.push((proj, paths));
    }
    items.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    Ok(items)
}

pub fn load_project(global: &GlobalConfig, name: &str) -> Result<(ProjectConfig, ProjectPaths)> {
    validate_project_name(name)?;
    let probe = ProjectPaths::for_project(global, name, None);
    let meta = match fs::symlink_metadata(&probe.root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(anyhow!(
                "project '{name}' not found (expected {})",
                probe.config_file.display()
            ));
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to stat project directory {}", probe.root.display())
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "project '{name}' at {} is not a real directory",
            probe.root.display()
        );
    }
    if !probe.config_file.is_file() {
        return Err(anyhow!(
            "project '{name}' not found (expected {})",
            probe.config_file.display()
        ));
    }
    let proj = load_project_config(&probe.config_file)?;
    if proj.name != name {
        bail!(
            "project directory '{name}' has mismatched name '{}' in {}",
            proj.name,
            probe.config_file.display()
        );
    }
    let paths = ProjectPaths::from_project(global, &proj);
    Ok((proj, paths))
}

#[derive(Debug, Default, Clone)]
pub struct InitOptions<'a> {
    pub workspace: Option<&'a str>,
    pub net: Option<sanpedro_proto::boot::NetMode>,
    pub display: Option<sanpedro_proto::boot::DisplayMode>,
    pub cpus: Option<u8>,
    pub ram_mib: Option<u32>,
    pub mounts: Vec<crate::config::MountSpec>,
    pub ssh_enabled: bool,
    pub ssh_authorized_keys: Vec<String>,
    pub proxy_enabled: bool,
    pub no_notifications: bool,
    pub warp_enabled: bool,
}

pub fn init_project(
    global: &GlobalConfig,
    name: &str,
    workspace_override: Option<&str>,
) -> Result<(ProjectConfig, ProjectPaths)> {
    init_project_with_options(
        global,
        name,
        InitOptions {
            workspace: workspace_override,
            ..InitOptions::default()
        },
    )
}

pub fn init_project_with_options(
    global: &GlobalConfig,
    name: &str,
    opts: InitOptions<'_>,
) -> Result<(ProjectConfig, ProjectPaths)> {
    validate_project_name(name)?;
    if opts.warp_enabled && opts.net == Some(sanpedro_proto::boot::NetMode::Tsi) {
        bail!("--warp requires --net passt (cannot combine --warp with --net tsi)");
    }
    if let Some(cpus) = opts.cpus
        && cpus == 0
    {
        bail!("--cpus must be at least 1");
    }
    if let Some(ram) = opts.ram_mib
        && ram < 256
    {
        bail!("--ram must be at least 256 MiB");
    }
    let home = crate::config::host_home_dir();
    if let Some(ws) = opts.workspace
        && !ws.is_empty()
    {
        crate::config::validate_workspace_path(ws, &home)?;
    }
    for mount in &opts.mounts {
        crate::config::validate_mount_spec(mount, &home)?;
    }

    let base = base_rootfs_dir(global);
    if !base.is_dir() {
        bail!(
            "base rootfs {} not found; run `sanpedro image build` first",
            base.display()
        );
    }

    let paths = ProjectPaths::for_project(global, name, opts.workspace);
    // `Path::exists` follows symlinks, so a dangling `projects/<name>` looks
    // free and a symlink to another directory would be written through.
    if fs::symlink_metadata(&paths.root).is_ok() {
        bail!(
            "project '{name}' already exists at {}",
            paths.root.display()
        );
    }

    let projects_dir = global.data_dir_path().join("projects");
    fs::create_dir_all(&projects_dir)
        .with_context(|| format!("failed to create {}", projects_dir.display()))?;
    // Exclusive claim. Only the caller that creates this directory may roll it
    // back; a loser must not delete the winner's project.
    match fs::create_dir(&paths.root) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            bail!(
                "project '{name}' already exists at {}",
                paths.root.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to create project directory {}",
                    paths.root.display()
                )
            });
        }
    }

    match finish_init_project(global, &base, &paths, name, opts) {
        Ok(proj) => Ok((proj, paths)),
        Err(err) => {
            discard_partial_project(&paths);
            Err(err)
        }
    }
}

fn finish_init_project(
    global: &GlobalConfig,
    base: &Path,
    paths: &ProjectPaths,
    name: &str,
    opts: InitOptions<'_>,
) -> Result<ProjectConfig> {
    let existing = list_projects(global)?;
    let existing_ports: Vec<u16> = existing
        .iter()
        .map(|(proj, _)| proj.opencode.port)
        .collect();
    let existing_ssh_ports: Vec<u16> = existing
        .iter()
        .map(|(proj, _)| proj.ssh.port)
        .filter(|&p| p > 0)
        .collect();
    let existing_proxy_ports: Vec<u16> = existing
        .iter()
        .map(|(proj, _)| proj.proxy.port)
        .filter(|&p| p > 0)
        .collect();
    let port = allocate_opencode_port(global.opencode_port_base, &existing_ports);
    let ssh_port = allocate_opencode_port(global.ssh_port_base, &existing_ssh_ports);
    let proxy_port =
        allocate_opencode_port(global.proxy_port_base.max(1024), &existing_proxy_ports);
    let password = generate_password()?;
    let net = match (opts.net, opts.warp_enabled) {
        (Some(net), _) => net,
        (None, true) => sanpedro_proto::boot::NetMode::Passt,
        (None, false) => global.default_net,
    };
    let proj = ProjectConfig {
        name: name.to_string(),
        cpus: opts.cpus.unwrap_or(global.default_cpus),
        ram_mib: opts.ram_mib.unwrap_or(global.default_ram_mib),
        net,
        display: opts.display.unwrap_or(global.default_display),
        clipboard: true,
        pipewire: true,
        workspace_path: opts.workspace.unwrap_or("").to_string(),
        opencode: OpenCodeConfig {
            autostart: false,
            port,
            password,
        },
        ssh: crate::config::SshConfig {
            enabled: opts.ssh_enabled,
            port: ssh_port,
            authorized_keys: opts.ssh_authorized_keys,
        },
        proxy: crate::config::ProxyConfig {
            enabled: opts.proxy_enabled,
            port: proxy_port,
            ..crate::config::ProxyConfig::default()
        },
        notifications: crate::config::NotificationsConfig {
            enabled: !opts.no_notifications,
        },
        warp: crate::config::WarpConfig {
            enabled: opts.warp_enabled,
            autostart: false,
        },
        window: WindowConfig {
            class: format!("sanpedro-{name}"),
            title_prefix: format!("[{name}] "),
        },
        yubikey: YubiKeyConfig::default(),
        network: crate::config::NetworkConfig::default(),
        env: BTreeMap::new(),
        mounts: opts.mounts,
    };
    write_new_project(global, base, paths, &proj)?;
    Ok(proj)
}

/// Allocate and persist a unique SSH port for jails whose `project.toml`
/// predates `[ssh]` (where `ssh.port == 0`).
pub fn ensure_ssh_port(
    global: &GlobalConfig,
    proj: &mut ProjectConfig,
    paths: &ProjectPaths,
) -> Result<u16> {
    if proj.ssh.port > 0 {
        return Ok(proj.ssh.port);
    }
    let existing_ssh_ports: Vec<u16> = list_projects(global)?
        .into_iter()
        .map(|(p, _)| p.ssh.port)
        .filter(|&p| p > 0)
        .collect();
    let port = allocate_opencode_port(global.ssh_port_base, &existing_ssh_ports);
    proj.ssh.port = port;
    save_project_config(&paths.config_file, proj)?;
    Ok(port)
}

/// Allocate and persist a unique SOCKS5 proxy port for jails whose `project.toml`
/// predates `[proxy]` (where `proxy.port == 0`).
pub fn ensure_proxy_port(
    global: &GlobalConfig,
    proj: &mut ProjectConfig,
    paths: &ProjectPaths,
) -> Result<u16> {
    if proj.proxy.port > 0 {
        return Ok(proj.proxy.port);
    }
    let existing_proxy_ports: Vec<u16> = list_projects(global)?
        .into_iter()
        .map(|(p, _)| p.proxy.port)
        .filter(|&p| p > 0)
        .collect();
    let port = allocate_opencode_port(global.proxy_port_base.max(1024), &existing_proxy_ports);
    proj.proxy.port = port;
    save_project_config(&paths.config_file, proj)?;
    Ok(port)
}

fn write_new_project(
    global: &GlobalConfig,
    base: &Path,
    paths: &ProjectPaths,
    proj: &ProjectConfig,
) -> Result<()> {
    fs::create_dir_all(&paths.home)
        .with_context(|| format!("failed to create {}", paths.home.display()))?;
    fs::create_dir_all(&paths.workspace)
        .with_context(|| format!("failed to create {}", paths.workspace.display()))?;
    fs::create_dir_all(&paths.run_dir)
        .with_context(|| format!("failed to create {}", paths.run_dir.display()))?;
    fs::create_dir_all(global.shared_dir_path()).with_context(|| {
        format!(
            "failed to create shared directory {}",
            global.shared_dir_path().display()
        )
    })?;
    snapshot_rootfs(base, &paths.rootfs)?;
    save_project_config(&paths.config_file, proj)?;
    Ok(())
}

fn discard_partial_project(paths: &ProjectPaths) {
    if fs::symlink_metadata(&paths.rootfs).is_ok() {
        let _ = delete_rootfs(&paths.rootfs);
    }
    // Only remove the directory this process exclusively created. Never follow
    // a symlink swapped in under `projects/<name>`.
    let Ok(meta) = fs::symlink_metadata(&paths.root) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let _ = fs::remove_dir_all(&paths.root);
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildMeta {
    pub built_at: String,
    pub git_sha: String,
}

pub const BUILD_META_FILENAME: &str = ".sanpedro-build.json";

pub fn read_build_meta(rootfs_dir: &Path) -> Option<BuildMeta> {
    let raw = fs::read_to_string(rootfs_dir.join(BUILD_META_FILENAME)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn is_rootfs_outdated(global: &GlobalConfig, paths: &ProjectPaths) -> bool {
    let Some(base_meta) = read_build_meta(&base_rootfs_dir(global)) else {
        return false;
    };
    match read_build_meta(&paths.rootfs) {
        Some(proj_meta) => proj_meta != base_meta,
        None => true,
    }
}

pub fn rollback_project(global: &GlobalConfig, name: &str) -> Result<ProjectPaths> {
    let (_proj, paths) = load_project(global, name)?;
    let _lock = acquire_idle_vm_lock(&paths.vm_lock, name, "before rolling back")?;

    let prev_meta = fs::symlink_metadata(&paths.rootfs_prev).with_context(|| {
        format!(
            "no previous rootfs snapshot found at {}; run `sanpedro {name} upgrade` first",
            paths.rootfs_prev.display()
        )
    })?;
    if prev_meta.file_type().is_symlink() || !prev_meta.is_dir() {
        bail!(
            "refusing to rollback: {} is not a real directory",
            paths.rootfs_prev.display()
        );
    }

    let swap_tmp = paths.root.join("rootfs.rollback");
    if fs::symlink_metadata(&swap_tmp).is_ok() {
        delete_rootfs(&swap_tmp)?;
    }

    let had_current = fs::symlink_metadata(&paths.rootfs).is_ok();
    if had_current {
        fs::rename(&paths.rootfs, &swap_tmp).with_context(|| {
            format!(
                "failed to stage current rootfs {} -> {}",
                paths.rootfs.display(),
                swap_tmp.display()
            )
        })?;
    }

    if let Err(err) = fs::rename(&paths.rootfs_prev, &paths.rootfs) {
        if had_current {
            let _ = fs::rename(&swap_tmp, &paths.rootfs);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to restore {} -> {}",
                paths.rootfs_prev.display(),
                paths.rootfs.display()
            )
        });
    }

    if had_current && let Err(err) = fs::rename(&swap_tmp, &paths.rootfs_prev) {
        // Current rootfs is already restored; keep previous at rootfs.rollback if rename fails.
        eprintln!(
            "warning: restored rootfs but could not rotate old rootfs to {}: {err}",
            paths.rootfs_prev.display()
        );
    }
    Ok(paths)
}

pub fn upgrade_project(global: &GlobalConfig, name: &str) -> Result<ProjectPaths> {
    let (_proj, paths) = load_project(global, name)?;
    // Hold the advisory lock for the whole upgrade. A probe-and-release check
    // races with `start_vm`, which can acquire the lock and boot into a rootfs
    // we are about to replace.
    let _lock = acquire_idle_vm_lock(&paths.vm_lock, name, "before upgrading")?;

    let base = base_rootfs_dir(global);
    if !base.is_dir() {
        bail!(
            "base rootfs {} not found; run `sanpedro image build` first",
            base.display()
        );
    }

    let staged = paths.root.join("rootfs.new");
    // A crashed upgrade may have left a staging tree. It is not live.
    if fs::symlink_metadata(&staged).is_ok() {
        delete_rootfs(&staged)?;
    }

    if let Err(err) = snapshot_rootfs(&base, &staged) {
        // Failure before rotation must leave both rootfs and rootfs.prev
        // untouched. Drop any partial staging tree so a retry starts clean.
        if fs::symlink_metadata(&staged).is_ok() {
            let _ = delete_rootfs(&staged);
        }
        return Err(err);
    }

    promote_staged_rootfs(&paths, &staged)?;
    Ok(paths)
}

fn promote_staged_rootfs(paths: &ProjectPaths, staged: &Path) -> Result<()> {
    if fs::symlink_metadata(&paths.rootfs_prev).is_ok() {
        delete_rootfs(&paths.rootfs_prev)?;
    }

    let moved_live = fs::symlink_metadata(&paths.rootfs).is_ok();
    if moved_live && let Err(err) = fs::rename(&paths.rootfs, &paths.rootfs_prev) {
        let _ = delete_rootfs(staged);
        return Err(err).with_context(|| {
            format!(
                "failed to move {} -> {}",
                paths.rootfs.display(),
                paths.rootfs_prev.display()
            )
        });
    }

    if let Err(err) = fs::rename(staged, &paths.rootfs) {
        // `rename` is atomic: on failure the live tree is still at
        // `rootfs.prev` (if we moved it) and the snapshot is still staged.
        if moved_live && fs::symlink_metadata(&paths.rootfs).is_err() {
            let _ = fs::rename(&paths.rootfs_prev, &paths.rootfs);
        }
        if fs::symlink_metadata(staged).is_ok() {
            let _ = delete_rootfs(staged);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to move {} -> {}",
                staged.display(),
                paths.rootfs.display()
            )
        });
    }
    Ok(())
}

pub fn remove_project(global: &GlobalConfig, name: &str) -> Result<()> {
    let (_proj, paths) = load_project(global, name)?;
    // Confirm this is the real project directory before `try_acquire` creates
    // `run/`. Following a symlink here would plant a lock inside another tree.
    ensure_real_project_dir(&paths.root, name)?;

    // Creating `run/` and holding `vm.lock` across the delete closes the race
    // with `start_vm`. On Linux the flock stays with this fd until `_lock`
    // drops, even after the lock file itself is unlinked.
    let _lock = acquire_idle_vm_lock(&paths.vm_lock, name, "first")?;
    ensure_real_project_dir(&paths.root, name)?;

    delete_rootfs(&paths.rootfs)?;
    delete_rootfs(&paths.rootfs_prev)?;
    let staged = paths.root.join("rootfs.new");
    if fs::symlink_metadata(&staged).is_ok() {
        delete_rootfs(&staged)?;
    }
    if let Err(err) = fs::remove_dir_all(&paths.root) {
        if err.kind() == io::ErrorKind::PermissionDenied {
            // `home/` or `workspace/` may contain files owned by subordinate
            // userns UIDs (e.g. from `sudo` inside the jail); remove inside
            // the passthrough user namespace.
            delete_rootfs(&paths.root)
                .with_context(|| format!("failed to remove {}", paths.root.display()))?;
        } else {
            return Err(err).with_context(|| format!("failed to remove {}", paths.root.display()));
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct GcReport {
    pub removed_paths: Vec<PathBuf>,
    pub skipped_projects: Vec<String>,
}

fn is_live_staging_dir(file_name: &str) -> bool {
    let Some(pid_str) = file_name.strip_prefix(".base-staging.") else {
        return false;
    };
    let Ok(pid) = pid_str.parse::<u32>() else {
        return false;
    };
    pid > 0 && Path::new("/proc").join(pid.to_string()).exists()
}

pub fn gc_storage(global: &GlobalConfig, dry_run: bool) -> Result<GcReport> {
    let mut report = GcReport::default();

    let rootfs_dir = global.data_dir_path().join("rootfs");
    if let Ok(entries) = fs::read_dir(&rootfs_dir) {
        let mut stale = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with(".base-old.")
                || (name_str.starts_with(".base-staging.") && !is_live_staging_dir(name_str))
            {
                stale.push(entry.path());
            }
        }
        stale.sort();
        for path in stale {
            if !dry_run {
                delete_rootfs(&path)?;
            }
            report.removed_paths.push(path);
        }
    }

    for (proj, paths) in list_projects(global)? {
        let candidates = [paths.rootfs_prev.clone(), paths.root.join("rootfs.new")];
        let existing: Vec<PathBuf> = candidates
            .iter()
            .filter(|p| fs::symlink_metadata(p).is_ok())
            .cloned()
            .collect();
        if existing.is_empty() {
            continue;
        }
        if dry_run {
            if crate::lock::is_vm_locked(&paths.vm_lock) {
                report.skipped_projects.push(proj.name);
                continue;
            }
            report.removed_paths.extend(existing);
            continue;
        }
        let _lock = match VmLock::try_acquire(&paths.vm_lock) {
            Ok(lock) => lock,
            Err(err) if lock_error_is_contended(&err) => {
                report.skipped_projects.push(proj.name);
                continue;
            }
            Err(err) => return Err(err),
        };
        for path in candidates {
            if fs::symlink_metadata(&path).is_ok() {
                delete_rootfs(&path)?;
                report.removed_paths.push(path);
            }
        }
    }

    Ok(report)
}

fn acquire_idle_vm_lock(path: &Path, name: &str, stop_hint: &str) -> Result<VmLock> {
    match VmLock::try_acquire(path) {
        Ok(lock) => Ok(lock),
        Err(err) if lock_error_is_contended(&err) => {
            bail!("project '{name}' is currently running; run `sanpedro {name} stop` {stop_hint}");
        }
        Err(err) => Err(err),
    }
}

fn lock_error_is_contended(err: &anyhow::Error) -> bool {
    err.to_string()
        .contains("already held by a running instance")
}

fn ensure_real_project_dir(path: &Path, name: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("project '{name}' not found at {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "refusing to remove project '{name}': {} is not a real directory",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GlobalConfig, save_project_config};
    use crate::lock::VmLock;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use tempfile::tempdir;

    fn make_global(tmp: &Path) -> GlobalConfig {
        let base = tmp.join("rootfs/base");
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("version.txt"), "v1").unwrap();
        GlobalConfig {
            data_dir: tmp.to_string_lossy().into_owned(),
            shared_dir: tmp.join("shared").to_string_lossy().into_owned(),
            ..GlobalConfig::default()
        }
    }

    struct DirGuard(PathBuf);

    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ModeRestore {
        path: PathBuf,
        mode: u32,
    }

    impl ModeRestore {
        fn chmod(path: &Path, mode: u32) -> Self {
            let current = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            let mut perms = fs::metadata(path).unwrap().permissions();
            perms.set_mode(mode);
            fs::set_permissions(path, perms).unwrap();
            Self {
                path: path.to_path_buf(),
                mode: current,
            }
        }
    }

    impl Drop for ModeRestore {
        fn drop(&mut self) {
            if let Ok(meta) = fs::metadata(&self.path) {
                let mut perms = meta.permissions();
                perms.set_mode(self.mode);
                let _ = fs::set_permissions(&self.path, perms);
            }
        }
    }

    fn helper_available(name: &str) -> bool {
        let mut candidates: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path| {
                std::env::split_paths(&path)
                    .map(|dir| dir.join(name))
                    .collect()
            })
            .unwrap_or_default();
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            candidates.push(Path::new(dir).join(name));
        }
        candidates.into_iter().any(|path| path.is_file())
    }

    fn userns_map_for_test() -> Option<crate::userns::UsernsMap> {
        if unsafe { libc::geteuid() } == 0 {
            return None;
        }
        if !helper_available("newuidmap") || !helper_available("newgidmap") {
            return None;
        }
        crate::userns::load_host_userns_map().ok()
    }

    fn userns_root_uid(map: &crate::userns::UsernsMap) -> u32 {
        map.uid_map
            .iter()
            .find(|range| range.inner_start == 0)
            .map(|range| range.outer_start)
            .expect("userns map must map inner uid 0")
    }

    #[test]
    fn init_allocates_unique_ports_and_copies_rootfs() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());

        let (p1, paths1) = init_project(&global, "acme", None).unwrap();
        let (p2, paths2) = init_project(&global, "beta", None).unwrap();

        assert_eq!(p1.opencode.port, 4101);
        assert_eq!(p2.opencode.port, 4102);
        assert_eq!(p1.proxy.port, 1081);
        assert_eq!(p2.proxy.port, 1082);
        assert!(!p1.proxy.enabled);
        assert_eq!(p1.proxy.bind, "127.0.0.1");
        assert_eq!(paths1.proxy_sock, paths1.run_dir.join("proxy.sock"));
        assert_ne!(p1.opencode.password, p2.opencode.password);
        assert_eq!(p1.opencode.password.len(), 32);
        assert!(p1.opencode.password.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(p1.name, "acme");
        assert!(!p1.opencode.autostart);
        assert_eq!(p1.window.class, "sanpedro-acme");
        assert_eq!(p1.window.title_prefix, "[acme] ");
        assert!(p1.workspace_path.is_empty());
        assert_eq!(p1.cpus, global.default_cpus);
        assert!(paths1.home.is_dir());
        assert!(paths1.workspace.is_dir());
        assert!(paths1.run_dir.is_dir());
        assert_eq!(
            fs::read_to_string(paths1.rootfs.join("version.txt")).unwrap(),
            "v1"
        );
        assert!(paths2.config_file.is_file());
        let mode = fs::metadata(&paths1.config_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(list_projects(&global).unwrap().len(), 2);
        assert!(global.shared_dir_path().is_dir());
    }

    #[test]
    fn init_with_proxy_and_ensure_proxy_port_allocates_unique_ports() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());

        let (p1, _paths1) = init_project_with_options(
            &global,
            "corp",
            InitOptions {
                proxy_enabled: true,
                ..InitOptions::default()
            },
        )
        .unwrap();
        assert!(p1.proxy.enabled);
        assert_eq!(p1.proxy.port, 1081);

        let (mut p2, paths2) = init_project(&global, "legacy", None).unwrap();
        p2.proxy.port = 0;
        save_project_config(&paths2.config_file, &p2).unwrap();

        let allocated = ensure_proxy_port(&global, &mut p2, &paths2).unwrap();
        assert_eq!(allocated, 1082);
        assert_eq!(p2.proxy.port, 1082);
        let reloaded = load_project_config(&paths2.config_file).unwrap();
        assert_eq!(reloaded.proxy.port, 1082);
    }

    #[test]
    fn init_with_warp_defaults_net_to_passt_and_rejects_explicit_tsi() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());

        let (proj, paths) = init_project_with_options(
            &global,
            "corp",
            InitOptions {
                warp_enabled: true,
                ..InitOptions::default()
            },
        )
        .unwrap();
        assert!(proj.warp.enabled);
        assert!(!proj.warp.autostart);
        assert_eq!(proj.net, sanpedro_proto::boot::NetMode::Passt);
        let reloaded = load_project_config(&paths.config_file).unwrap();
        assert_eq!(reloaded.net, sanpedro_proto::boot::NetMode::Passt);
        assert!(reloaded.warp.enabled);

        let err = init_project_with_options(
            &global,
            "bad-warp",
            InitOptions {
                net: Some(sanpedro_proto::boot::NetMode::Tsi),
                warp_enabled: true,
                ..InitOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("--warp requires --net passt"));
        assert!(!tmp.path().join("projects/bad-warp").exists());
    }

    #[test]
    fn init_rejects_invalid_name_existing_dir_and_missing_base_without_garbage() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());

        let invalid = init_project(&global, "Bad_Name", None).unwrap_err();
        assert!(invalid.to_string().contains("invalid project name"));
        assert!(!tmp.path().join("projects").exists());
        assert!(!global.shared_dir_path().exists());

        let bare = GlobalConfig {
            data_dir: tmp.path().join("empty").to_string_lossy().into_owned(),
            shared_dir: tmp
                .path()
                .join("empty-shared")
                .to_string_lossy()
                .into_owned(),
            ..GlobalConfig::default()
        };
        let missing = init_project(&bare, "acme", None).unwrap_err();
        assert!(missing.to_string().contains("base rootfs"));
        assert!(!tmp.path().join("empty/projects/acme").exists());
        assert!(!bare.shared_dir_path().exists());

        let (_proj, paths) = init_project(&global, "acme", None).unwrap();
        fs::write(paths.home.join("keep.txt"), "home-state").unwrap();
        let again = init_project(&global, "acme", None).unwrap_err();
        assert!(again.to_string().contains("already exists"));
        assert_eq!(
            fs::read_to_string(paths.home.join("keep.txt")).unwrap(),
            "home-state"
        );
        assert_eq!(
            fs::read_to_string(paths.rootfs.join("version.txt")).unwrap(),
            "v1"
        );
        assert_eq!(list_projects(&global).unwrap().len(), 1);
    }

    #[test]
    fn upgrade_replaces_rootfs_preserves_home_and_workspace_and_keeps_prev() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let (_proj, paths) = init_project(&global, "acme", None).unwrap();

        fs::write(paths.home.join("keep.txt"), "home-state").unwrap();
        fs::write(paths.workspace.join("code.rs"), "fn main() {}").unwrap();
        fs::write(base_rootfs_dir(&global).join("version.txt"), "v2").unwrap();

        upgrade_project(&global, "acme").unwrap();

        assert_eq!(
            fs::read_to_string(paths.rootfs.join("version.txt")).unwrap(),
            "v2"
        );
        assert_eq!(
            fs::read_to_string(paths.rootfs_prev.join("version.txt")).unwrap(),
            "v1"
        );
        assert_eq!(
            fs::read_to_string(paths.home.join("keep.txt")).unwrap(),
            "home-state"
        );
        assert_eq!(
            fs::read_to_string(paths.workspace.join("code.rs")).unwrap(),
            "fn main() {}"
        );
    }

    #[test]
    fn upgrade_removes_stale_prev_before_saving_new_one() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let (_proj, paths) = init_project(&global, "acme", None).unwrap();

        fs::create_dir_all(paths.rootfs_prev.join("nested")).unwrap();
        fs::write(paths.rootfs_prev.join("nested/stale.txt"), "old-prev").unwrap();
        fs::write(paths.rootfs_prev.join("version.txt"), "v0").unwrap();
        fs::write(base_rootfs_dir(&global).join("version.txt"), "v2").unwrap();

        upgrade_project(&global, "acme").unwrap();

        assert!(!paths.rootfs_prev.join("nested/stale.txt").exists());
        assert_eq!(
            fs::read_to_string(paths.rootfs_prev.join("version.txt")).unwrap(),
            "v1"
        );
        assert_eq!(
            fs::read_to_string(paths.rootfs.join("version.txt")).unwrap(),
            "v2"
        );

        fs::write(base_rootfs_dir(&global).join("version.txt"), "v3").unwrap();
        upgrade_project(&global, "acme").unwrap();
        assert_eq!(
            fs::read_to_string(paths.rootfs.join("version.txt")).unwrap(),
            "v3"
        );
        assert_eq!(
            fs::read_to_string(paths.rootfs_prev.join("version.txt")).unwrap(),
            "v2"
        );
    }

    #[test]
    fn upgrade_and_remove_refuse_while_vm_lock_is_held() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let (_proj, paths) = init_project(&global, "acme", None).unwrap();
        fs::write(paths.home.join("keep.txt"), "home-state").unwrap();
        fs::write(base_rootfs_dir(&global).join("version.txt"), "v2").unwrap();

        let _guard = VmLock::try_acquire(&paths.vm_lock).unwrap();

        let upgrade_err = upgrade_project(&global, "acme").unwrap_err();
        assert!(upgrade_err.to_string().contains("currently running"));
        assert_eq!(
            fs::read_to_string(paths.rootfs.join("version.txt")).unwrap(),
            "v1"
        );
        assert!(!paths.rootfs_prev.exists());
        assert_eq!(
            fs::read_to_string(paths.home.join("keep.txt")).unwrap(),
            "home-state"
        );

        let remove_err = remove_project(&global, "acme").unwrap_err();
        assert!(remove_err.to_string().contains("currently running"));
        assert!(paths.root.is_dir());
        assert!(paths.home.is_dir());
        assert!(paths.rootfs.is_dir());
    }

    #[test]
    fn remove_project_deletes_directory_when_stopped() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let (_proj, paths) = init_project(&global, "acme", None).unwrap();
        assert!(paths.root.exists());
        remove_project(&global, "acme").unwrap();
        assert!(!paths.root.exists());
        assert!(list_projects(&global).unwrap().is_empty());
    }

    #[test]
    fn remove_preserves_external_workspace() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let workspace = tmp.path().join("external-ws");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(workspace.join("keep.rs"), "fn keep() {}").unwrap();

        let (proj, paths) =
            init_project(&global, "acme", Some(workspace.to_str().unwrap())).unwrap();
        assert_eq!(proj.workspace_path, workspace.to_str().unwrap());
        assert_eq!(paths.workspace, workspace);
        assert!(paths.home.is_dir());
        assert!(!paths.root.join("workspace").exists());

        remove_project(&global, "acme").unwrap();
        assert!(!paths.root.exists());
        assert_eq!(
            fs::read_to_string(workspace.join("keep.rs")).unwrap(),
            "fn keep() {}"
        );
    }

    #[test]
    fn snapshot_refuses_missing_base_and_existing_destination() {
        let tmp = tempdir().unwrap();
        let missing = tmp.path().join("no-base");
        let dst = tmp.path().join("dst");
        let err = snapshot_rootfs(&missing, &dst).unwrap_err();
        assert!(err.to_string().contains("does not exist"));
        assert!(!dst.exists());

        let base = tmp.path().join("base");
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("version.txt"), "v1").unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("keep.txt"), "keep").unwrap();
        let err = snapshot_rootfs(&base, &dst).unwrap_err();
        assert!(err.to_string().contains("already exists"));
        assert_eq!(fs::read_to_string(dst.join("keep.txt")).unwrap(), "keep");
    }

    #[test]
    fn snapshot_rejects_symlinked_base() {
        let tmp = tempdir().unwrap();
        let real_base = tmp.path().join("real-base");
        fs::create_dir_all(&real_base).unwrap();
        fs::write(real_base.join("version.txt"), "v1").unwrap();
        let linked_base = tmp.path().join("base-link");
        std::os::unix::fs::symlink(&real_base, &linked_base).unwrap();
        let dst = tmp.path().join("dst");

        let err = snapshot_rootfs(&linked_base, &dst).unwrap_err();
        assert!(
            err.to_string().contains("not a real directory"),
            "unexpected error: {err}"
        );
        assert!(!dst.exists());
        assert_eq!(
            fs::read_to_string(real_base.join("version.txt")).unwrap(),
            "v1"
        );
    }

    #[test]
    fn delete_rootfs_is_noop_when_missing_and_removes_directory() {
        let tmp = tempdir().unwrap();
        delete_rootfs(&tmp.path().join("missing")).unwrap();

        let dir = tmp.path().join("rootfs");
        fs::create_dir_all(dir.join("nested")).unwrap();
        fs::write(dir.join("nested/a.txt"), "a").unwrap();
        delete_rootfs(&dir).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn delete_rootfs_removes_symlink_without_following_it() {
        let tmp = tempdir().unwrap();
        let target = tmp.path().join("real");
        fs::create_dir_all(target.join("nested")).unwrap();
        fs::write(target.join("nested/keep.txt"), "keep").unwrap();
        let link = tmp.path().join("rootfs");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        delete_rootfs(&link).unwrap();

        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(
            fs::read_to_string(target.join("nested/keep.txt")).unwrap(),
            "keep"
        );
    }

    #[test]
    fn delete_rootfs_removes_unreadable_nested_directory() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("rootfs");
        let locked = dir.join("run/systemd/dissect-root");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        delete_rootfs(&dir).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn delete_rootfs_removes_userns_owned_tree() {
        let Some(map) = userns_map_for_test() else {
            return;
        };
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("rootfs");
        fs::create_dir_all(&dir).unwrap();

        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(
                "set -eu; printf 'owned' > \"$1/owned.txt\"; \
                 mkdir -p \"$1/nested\"; printf 'nested' > \"$1/nested/child.txt\"",
            )
            .arg("sh")
            .arg(&dir);
        let status = crate::userns::run_in_userns(&mut cmd, &map).unwrap();
        assert!(
            status.success(),
            "creating userns-owned tree failed: {status}"
        );

        let root_uid = userns_root_uid(&map);
        assert_eq!(fs::metadata(dir.join("owned.txt")).unwrap().uid(), root_uid);
        assert_eq!(
            fs::metadata(dir.join("nested/child.txt")).unwrap().uid(),
            root_uid
        );

        delete_rootfs(&dir).unwrap();
        assert!(fs::symlink_metadata(&dir).is_err());
    }

    #[test]
    fn snapshot_and_delete_btrfs_subvolume_when_supported() {
        let target =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/sanpedro-btrfs-tests");
        fs::create_dir_all(&target).unwrap();
        let probe = target.join(format!(
            "probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _guard = DirGuard(probe.clone());
        fs::create_dir_all(&probe).unwrap();

        let base = probe.join("base");
        let created = Command::new("btrfs")
            .args(["subvolume", "create"])
            .arg(&base)
            .output();
        let Ok(created) = created else {
            return;
        };
        if !created.status.success() {
            return;
        }
        fs::write(base.join("version.txt"), "v1").unwrap();

        let dst = probe.join("snap");
        snapshot_rootfs(&base, &dst).unwrap();
        assert_eq!(fs::read_to_string(dst.join("version.txt")).unwrap(), "v1");
        assert_eq!(
            fs::metadata(&dst).unwrap().ino(),
            256,
            "snapshot of a btrfs subvolume must itself be a subvolume, not a reflink copy"
        );

        delete_rootfs(&dst).unwrap();
        assert!(!dst.exists());
        delete_rootfs(&base).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn snapshot_rootfs_preserves_btrfs_subvolume_for_userns_owned_base() {
        let Some(map) = userns_map_for_test() else {
            return;
        };
        let target =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/sanpedro-btrfs-tests");
        fs::create_dir_all(&target).unwrap();
        let probe = target.join(format!(
            "userns-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _guard = DirGuard(probe.clone());
        fs::create_dir_all(&probe).unwrap();

        let base = probe.join("base");
        let created = Command::new("btrfs")
            .args(["subvolume", "create"])
            .arg(&base)
            .output();
        let Ok(created) = created else {
            return;
        };
        if !created.status.success() {
            return;
        }

        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("printf 'v1' > \"$1/version.txt\"")
            .arg("sh")
            .arg(&base);
        let status = crate::userns::run_in_userns(&mut cmd, &map).unwrap();
        assert!(
            status.success(),
            "writing userns-owned file failed: {status}"
        );
        assert_eq!(
            fs::metadata(base.join("version.txt")).unwrap().uid(),
            userns_root_uid(&map)
        );

        let dst = probe.join("snap");
        snapshot_rootfs(&base, &dst).unwrap();
        assert_eq!(fs::read_to_string(dst.join("version.txt")).unwrap(), "v1");
        assert_eq!(
            fs::metadata(&dst).unwrap().ino(),
            256,
            "snapshot of a userns-owned base must itself be a btrfs subvolume, not a copy"
        );

        delete_rootfs(&dst).unwrap();
        delete_rootfs(&base).unwrap();
        assert!(fs::symlink_metadata(&dst).is_err());
        assert!(fs::symlink_metadata(&base).is_err());
    }

    #[test]
    fn load_project_rejects_mismatched_name_and_symlinked_project() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let (proj, paths) = init_project(&global, "acme", None).unwrap();

        let mut tampered = proj.clone();
        tampered.name = "other".to_string();
        save_project_config(&paths.config_file, &tampered).unwrap();

        let mismatch = load_project(&global, "acme").unwrap_err();
        assert!(mismatch.to_string().contains("mismatched"), "{mismatch}");
        assert!(
            list_projects(&global).unwrap().is_empty(),
            "directory name must match project.toml name"
        );

        tampered.name = "acme".to_string();
        save_project_config(&paths.config_file, &tampered).unwrap();
        assert_eq!(load_project(&global, "acme").unwrap().0.name, "acme");

        let projects = global.data_dir_path().join("projects");
        let link = projects.join("beta");
        std::os::unix::fs::symlink(&paths.root, &link).unwrap();
        let linked = load_project(&global, "beta").unwrap_err();
        assert!(
            linked.to_string().contains("not a real directory"),
            "{linked}"
        );
        assert!(load_project(&global, "acme").is_ok());
        assert_eq!(list_projects(&global).unwrap().len(), 1);

        let dangling = projects.join("ghost");
        std::os::unix::fs::symlink("/no/such/sanpedro-project", &dangling).unwrap();
        let dangling_err = load_project(&global, "ghost").unwrap_err();
        assert!(
            dangling_err.to_string().contains("not a real directory"),
            "{dangling_err}"
        );
        assert!(
            fs::symlink_metadata(&dangling)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn init_project_rejects_dangling_symlink() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let projects = global.data_dir_path().join("projects");
        fs::create_dir_all(&projects).unwrap();
        let link = projects.join("acme");
        std::os::unix::fs::symlink("/no/such/sanpedro-project", &link).unwrap();

        let err = init_project(&global, "acme", None).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!link.join("project.toml").exists());
        assert!(!link.join("rootfs").exists());
        assert!(list_projects(&global).unwrap().is_empty());

        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), "keep").unwrap();
        let followed = projects.join("beta");
        std::os::unix::fs::symlink(&outside, &followed).unwrap();
        let followed_err = init_project(&global, "beta", None).unwrap_err();
        assert!(
            followed_err.to_string().contains("already exists"),
            "{followed_err}"
        );
        assert_eq!(
            fs::read_to_string(outside.join("keep.txt")).unwrap(),
            "keep"
        );
        assert!(!outside.join("project.toml").exists());
        assert!(!outside.join("rootfs").exists());
    }

    #[test]
    fn upgrade_failed_snapshot_leaves_rootfs_and_prev_intact() {
        if userns_map_for_test().is_some() {
            // With a host userns map, the `cp` fallback runs as namespace root
            // and has CAP_DAC_OVERRIDE over the mapped owner of a mode-000
            // file, so a mode-000 file no longer makes the copy fail.
            return;
        }
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let (_proj, paths) = init_project(&global, "acme", None).unwrap();

        fs::write(base_rootfs_dir(&global).join("version.txt"), "v2").unwrap();
        upgrade_project(&global, "acme").unwrap();
        fs::write(paths.home.join("keep.txt"), "home-state").unwrap();
        fs::write(paths.rootfs.join("marker.txt"), "live").unwrap();
        fs::write(paths.rootfs_prev.join("marker.txt"), "prev").unwrap();

        let base = base_rootfs_dir(&global);
        let blocked = base.join("blocked");
        fs::create_dir(&blocked).unwrap();
        let secret = blocked.join("secret.txt");
        fs::write(&secret, "nope").unwrap();
        // Mode 000 on the file, not the directory: `cp` fails mid-copy, and the
        // partial staging tree stays removable (a 000 directory cannot be walked).
        let _restore = ModeRestore::chmod(&secret, 0o000);

        fs::write(base.join("version.txt"), "v3").unwrap();
        let err = upgrade_project(&global, "acme").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("cp") || msg.contains("copy rootfs") || msg.contains("Permission"),
            "{msg}"
        );

        assert_eq!(
            fs::read_to_string(paths.rootfs.join("version.txt")).unwrap(),
            "v2"
        );
        assert_eq!(
            fs::read_to_string(paths.rootfs.join("marker.txt")).unwrap(),
            "live"
        );
        assert_eq!(
            fs::read_to_string(paths.rootfs_prev.join("version.txt")).unwrap(),
            "v1"
        );
        assert_eq!(
            fs::read_to_string(paths.rootfs_prev.join("marker.txt")).unwrap(),
            "prev"
        );
        assert!(fs::symlink_metadata(paths.root.join("rootfs.new")).is_err());
        assert_eq!(
            fs::read_to_string(paths.home.join("keep.txt")).unwrap(),
            "home-state"
        );
        drop(_restore);
    }

    #[test]
    fn snapshot_removes_partial_destination_when_copy_fails() {
        if userns_map_for_test().is_some() {
            // As above, namespace root can read a mapped-owner mode-000 file.
            return;
        }
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        fs::create_dir_all(base.join("nested")).unwrap();
        fs::write(base.join("nested/a.txt"), "a").unwrap();
        let blocked = base.join("blocked");
        fs::create_dir(&blocked).unwrap();
        let secret = blocked.join("secret.txt");
        fs::write(&secret, "nope").unwrap();
        let _restore = ModeRestore::chmod(&secret, 0o000);

        let dst = tmp.path().join("dst");
        let err = snapshot_rootfs(&base, &dst).unwrap_err();
        assert!(
            err.to_string().contains("cp") || err.to_string().contains("copy rootfs"),
            "{err}"
        );
        assert!(
            fs::symlink_metadata(&dst).is_err(),
            "partial destination must be removed after a failed copy"
        );
        drop(_restore);
    }

    #[test]
    fn gc_storage_removes_stale_trees_respects_dry_run_and_skips_locked_projects() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());

        let (_, idle_paths) = init_project(&global, "idle", None).unwrap();
        let (_, busy_paths) = init_project(&global, "busy", None).unwrap();

        let rootfs_dir = global.data_dir_path().join("rootfs");
        let old_base = rootfs_dir.join(".base-old.123");
        let dead_staging = rootfs_dir.join(".base-staging.999999999");
        let live_staging = rootfs_dir.join(format!(".base-staging.{}", std::process::id()));
        for dir in [&old_base, &dead_staging, &live_staging] {
            fs::create_dir_all(dir).unwrap();
        }

        fs::create_dir_all(&idle_paths.rootfs_prev).unwrap();
        let idle_new = idle_paths.root.join("rootfs.new");
        fs::create_dir_all(&idle_new).unwrap();
        fs::create_dir_all(&busy_paths.rootfs_prev).unwrap();

        let _busy_lock = VmLock::try_acquire(&busy_paths.vm_lock).unwrap();

        let dry = gc_storage(&global, true).unwrap();
        assert_eq!(dry.skipped_projects, vec!["busy"]);
        assert!(dry.removed_paths.contains(&old_base));
        assert!(dry.removed_paths.contains(&dead_staging));
        assert!(!dry.removed_paths.contains(&live_staging));
        assert!(dry.removed_paths.contains(&idle_paths.rootfs_prev));
        assert!(dry.removed_paths.contains(&idle_new));
        assert!(old_base.exists());
        assert!(idle_paths.rootfs_prev.exists());

        let real = gc_storage(&global, false).unwrap();
        assert_eq!(real.skipped_projects, vec!["busy"]);
        assert!(!old_base.exists());
        assert!(!dead_staging.exists());
        assert!(live_staging.exists());
        assert!(!idle_paths.rootfs_prev.exists());
        assert!(!idle_new.exists());
        assert!(idle_paths.rootfs.exists());
        assert!(busy_paths.rootfs_prev.exists());
    }

    #[test]
    fn rollback_swaps_rootfs_and_prev_and_tracks_build_meta() {
        let tmp = tempdir().unwrap();
        let global = make_global(tmp.path());
        let base = base_rootfs_dir(&global);
        fs::write(
            base.join(BUILD_META_FILENAME),
            r#"{"built_at":"2026-12-25T00:00:00Z","git_sha":"aaa111"}"#,
        )
        .unwrap();

        let (_, paths) = init_project(&global, "acme", None).unwrap();
        assert!(!is_rootfs_outdated(&global, &paths));
        // Rollback fails cleanly before any upgrade has occurred.
        assert!(rollback_project(&global, "acme").is_err());

        // Simulate a newer base image and upgrade.
        fs::write(base.join("marker"), "v2").unwrap();
        fs::write(
            base.join(BUILD_META_FILENAME),
            r#"{"built_at":"2026-12-25T01:00:00Z","git_sha":"bbb222"}"#,
        )
        .unwrap();
        assert!(is_rootfs_outdated(&global, &paths));
        upgrade_project(&global, "acme").unwrap();
        assert!(!is_rootfs_outdated(&global, &paths));
        assert_eq!(
            fs::read_to_string(paths.rootfs.join("marker")).unwrap(),
            "v2"
        );

        // Rollback restores v1 and keeps v2 at rootfs.prev.
        rollback_project(&global, "acme").unwrap();
        assert!(is_rootfs_outdated(&global, &paths));
        assert!(!paths.rootfs.join("marker").exists());
        assert_eq!(
            fs::read_to_string(paths.rootfs_prev.join("marker")).unwrap(),
            "v2"
        );
    }
}
