use sanpedro_proto::boot::{DisplayMode, NetMode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML at {path}: {source}")]
    TomlRead {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to serialize TOML: {0}")]
    TomlWrite(#[from] toml::ser::Error),
    #[error("invalid project name '{0}': must match ^[a-z0-9][a-z0-9-]{{0,31}}$")]
    InvalidProjectName(String),
    #[error("invalid jail name '{0}': conflicts with a reserved global sanpedro command")]
    ReservedProjectName(String),
    #[error(
        "forbidden mount host '{host}': refusing to mount credential/state directory wholesale ({reason})"
    )]
    ForbiddenMount { host: String, reason: String },
    #[error("invalid guest mount path '{0}': must be an absolute path without '..'")]
    InvalidGuestPath(String),
    #[error("invalid network config: {0}")]
    InvalidNetworkConfig(String),
    #[error("invalid proxy config: {0}")]
    InvalidProxyConfig(String),
    #[error("invalid warp config: {0}")]
    InvalidWarpConfig(String),
    #[error("failed to read randomness: {0}")]
    Random(String),
}

fn default_data_dir() -> String {
    "~/.local/share/sanpedro".into()
}
fn default_shared_dir() -> String {
    "~/.config/sanpedro/shared".into()
}
fn default_cpus() -> u8 {
    4
}
fn default_ram_mib() -> u32 {
    8192
}
fn default_net() -> NetMode {
    NetMode::Tsi
}
fn default_display() -> DisplayMode {
    DisplayMode::CrossDomain
}
fn default_opencode_port_base() -> u16 {
    4101
}
fn default_ssh_port_base() -> u16 {
    2221
}
fn default_proxy_port_base() -> u16 {
    1081
}
fn default_proxy_bind() -> String {
    "127.0.0.1".into()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    pub host: String,
    pub guest: String,
    #[serde(default = "default_true")]
    pub ro: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalConfig {
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    #[serde(default = "default_shared_dir")]
    pub shared_dir: String,
    #[serde(default = "default_cpus")]
    pub default_cpus: u8,
    #[serde(default = "default_ram_mib")]
    pub default_ram_mib: u32,
    #[serde(default = "default_net")]
    pub default_net: NetMode,
    #[serde(default = "default_display")]
    pub default_display: DisplayMode,
    #[serde(default = "default_opencode_port_base")]
    pub opencode_port_base: u16,
    #[serde(default = "default_ssh_port_base")]
    pub ssh_port_base: u16,
    #[serde(default = "default_proxy_port_base")]
    pub proxy_port_base: u16,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            shared_dir: default_shared_dir(),
            default_cpus: default_cpus(),
            default_ram_mib: default_ram_mib(),
            default_net: default_net(),
            default_display: default_display(),
            opencode_port_base: default_opencode_port_base(),
            ssh_port_base: default_ssh_port_base(),
            proxy_port_base: default_proxy_port_base(),
            mounts: Vec::new(),
        }
    }
}

impl GlobalConfig {
    pub fn data_dir_path(&self) -> PathBuf {
        expand_tilde(&self.data_dir)
    }

    pub fn shared_dir_path(&self) -> PathBuf {
        expand_tilde(&self.shared_dir)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenCodeConfig {
    #[serde(default)]
    pub autostart: bool,
    pub port: u16,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WindowConfig {
    #[serde(default)]
    pub class: String,
    #[serde(default)]
    pub title_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YubiKeyConfig {
    #[serde(default = "default_true")]
    pub fido2: bool,
    #[serde(default)]
    pub allowed_rp_ids: Vec<String>,
}

impl Default for YubiKeyConfig {
    fn default() -> Self {
        Self {
            fido2: true,
            allowed_rp_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub ipv4_addr: Option<String>,
    #[serde(default)]
    pub ipv4_gateway: Option<String>,
    #[serde(default)]
    pub ipv6_addr: Option<String>,
    #[serde(default)]
    pub ipv6_gateway: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default)]
    pub outbound_if4: Option<String>,
    #[serde(default)]
    pub outbound_if6: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub tcp_forwards: Vec<String>,
    #[serde(default)]
    pub udp_forwards: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            ipv4_addr: None,
            ipv4_gateway: None,
            ipv6_addr: None,
            ipv6_gateway: None,
            mtu: None,
            ipv6: true,
            outbound_if4: None,
            outbound_if6: None,
            dns: Vec::new(),
            tcp_forwards: Vec::new(),
            udp_forwards: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub authorized_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_proxy_bind")]
    pub bind: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_proxy_bind(),
            port: 0,
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WarpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub autostart: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawProjectConfig")]
pub struct ProjectConfig {
    pub name: String,
    pub cpus: u8,
    pub ram_mib: u32,
    pub net: NetMode,
    pub display: DisplayMode,
    pub clipboard: bool,
    pub pipewire: bool,
    pub workspace_path: String,
    pub opencode: OpenCodeConfig,
    pub ssh: SshConfig,
    pub proxy: ProxyConfig,
    pub notifications: NotificationsConfig,
    #[serde(default)]
    pub warp: WarpConfig,
    pub window: WindowConfig,
    pub yubikey: YubiKeyConfig,
    pub network: NetworkConfig,
    pub env: BTreeMap<String, String>,
    pub mounts: Vec<MountSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProjectConfig {
    name: String,
    #[serde(default = "default_cpus")]
    cpus: u8,
    #[serde(default = "default_ram_mib")]
    ram_mib: u32,
    #[serde(default = "default_net")]
    net: NetMode,
    #[serde(default = "default_display")]
    display: DisplayMode,
    #[serde(default = "default_true")]
    clipboard: bool,
    #[serde(default = "default_true")]
    pipewire: bool,
    #[serde(default)]
    workspace_path: String,
    opencode: OpenCodeConfig,
    #[serde(default)]
    ssh: SshConfig,
    #[serde(default)]
    proxy: ProxyConfig,
    #[serde(default)]
    notifications: NotificationsConfig,
    #[serde(default)]
    warp: WarpConfig,
    #[serde(default)]
    window: WindowConfig,
    #[serde(default)]
    yubikey: YubiKeyConfig,
    #[serde(default)]
    network: NetworkConfig,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    mounts: Vec<MountSpec>,
}

impl TryFrom<RawProjectConfig> for ProjectConfig {
    type Error = ConfigError;

    fn try_from(mut raw: RawProjectConfig) -> Result<Self, Self::Error> {
        validate_network_config(&raw.network)?;
        if !raw.proxy.password.is_empty() && raw.proxy.username.is_empty() {
            raw.proxy.username = "sanpedro".to_string();
        }
        validate_proxy_config(&raw.proxy)?;
        validate_warp_config(&raw.warp, raw.net)?;
        let class = if raw.window.class.is_empty() {
            format!("sanpedro-{}", raw.name)
        } else {
            raw.window.class
        };
        let title_prefix = if raw.window.title_prefix.is_empty() {
            format!("[{}] ", raw.name)
        } else {
            raw.window.title_prefix
        };
        Ok(Self {
            name: raw.name,
            cpus: raw.cpus,
            ram_mib: raw.ram_mib,
            net: raw.net,
            display: raw.display,
            clipboard: raw.clipboard,
            pipewire: raw.pipewire,
            workspace_path: raw.workspace_path,
            opencode: raw.opencode,
            ssh: raw.ssh,
            proxy: raw.proxy,
            notifications: raw.notifications,
            warp: raw.warp,
            window: WindowConfig {
                class,
                title_prefix,
            },
            yubikey: raw.yubikey,
            network: raw.network,
            env: raw.env,
            mounts: raw.mounts,
        })
    }
}

pub fn host_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"))
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    expand_tilde_with_home(raw, &host_home_dir())
}

pub fn expand_tilde_with_home(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

pub fn default_config_path() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("sanpedro/config.toml");
    }
    host_home_dir().join(".config/sanpedro/config.toml")
}

pub fn load_global_config(path: &Path) -> Result<GlobalConfig, ConfigError> {
    let mut cfg = match fs::read_to_string(path) {
        Ok(content) => {
            toml::from_str::<GlobalConfig>(&content).map_err(|source| ConfigError::TomlRead {
                path: path.to_path_buf(),
                source,
            })?
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => GlobalConfig::default(),
        Err(source) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if let Ok(env_data) = std::env::var("SANPEDRO_DATA_DIR")
        && !env_data.is_empty()
    {
        cfg.data_dir = env_data;
    } else if cfg.data_dir == default_data_dir()
        && let Ok(xdg_data) = std::env::var("XDG_DATA_HOME")
        && !xdg_data.is_empty()
    {
        cfg.data_dir = PathBuf::from(xdg_data)
            .join("sanpedro")
            .to_string_lossy()
            .into_owned();
    }
    let home = host_home_dir();
    for m in &cfg.mounts {
        validate_mount_spec(m, &home)?;
    }
    Ok(cfg)
}

pub fn validate_workspace_path(raw: &str, home: &Path) -> Result<(), ConfigError> {
    if raw.is_empty() {
        return Ok(());
    }
    let spec = MountSpec {
        host: raw.to_string(),
        guest: "/workspace".to_string(),
        ro: false,
    };
    validate_mount_spec(&spec, home)
}

pub fn load_project_config(path: &Path) -> Result<ProjectConfig, ConfigError> {
    let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let proj: ProjectConfig = toml::from_str(&content).map_err(|source| ConfigError::TomlRead {
        path: path.to_path_buf(),
        source,
    })?;
    validate_project_name(&proj.name)?;
    validate_network_config(&proj.network)?;
    validate_proxy_config(&proj.proxy)?;
    validate_warp_config(&proj.warp, proj.net)?;
    let home = host_home_dir();
    validate_workspace_path(&proj.workspace_path, &home)?;
    for m in &proj.mounts {
        validate_mount_spec(m, &home)?;
    }
    Ok(proj)
}

pub fn save_project_config(path: &Path, proj: &ProjectConfig) -> Result<(), ConfigError> {
    let content = toml::to_string_pretty(proj)?;
    write_private_atomic(path, content.as_bytes())
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| ConfigError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"),
    })?;

    let (tmp_path, mut file) = create_private_temp(parent, file_name)?;
    let write_result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: tmp_path,
            source,
        });
    }

    fs::rename(&tmp_path, path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        ConfigError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;
    Ok(())
}

fn create_private_temp(
    parent: &Path,
    file_name: &std::ffi::OsStr,
) -> Result<(PathBuf, fs::File), ConfigError> {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    const ATTEMPTS: usize = 8;

    let mut last_exists: Option<(PathBuf, io::Error)> = None;
    for _ in 0..ATTEMPTS {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let mut tmp_name = OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(".{}.{nanos}.{seq}.tmp", std::process::id()));
        let tmp_path = parent.join(tmp_name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            // Someone else owns this name. Never unlink a file we did not create.
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                last_exists = Some((tmp_path, source));
            }
            Err(source) => {
                return Err(ConfigError::Io {
                    path: tmp_path,
                    source,
                });
            }
        }
    }

    let (path, source) = last_exists.unwrap_or_else(|| {
        (
            parent.join(file_name),
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted private temp file names",
            ),
        )
    });
    Err(ConfigError::Io { path, source })
}

/// Top-level global command names that cannot be used as jail names because
/// `sanpedro <jail> [command]` shares the first positional namespace.
pub const RESERVED_JAIL_NAMES: &[&str] = &[
    "init",
    "new",
    "list",
    "ls",
    "status",
    "doctor",
    "image",
    "kernel",
    "gc",
    "completions",
    "help",
    "version",
];

pub fn is_reserved_jail_name(name: &str) -> bool {
    RESERVED_JAIL_NAMES.contains(&name)
}

pub fn validate_project_name(name: &str) -> Result<(), ConfigError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(ConfigError::InvalidProjectName(name.into()));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ConfigError::InvalidProjectName(name.into()));
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(ConfigError::InvalidProjectName(name.into()));
    }
    if is_reserved_jail_name(name) {
        return Err(ConfigError::ReservedProjectName(name.into()));
    }
    Ok(())
}

fn is_ipv4_cidr(raw: &str) -> bool {
    let Some((addr, prefix)) = raw.split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    addr.parse::<Ipv4Addr>().is_ok() && prefix.parse::<u8>().is_ok_and(|value| value <= 32)
}

fn is_ipv6_cidr(raw: &str) -> bool {
    let Some((addr, prefix)) = raw.split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    addr.parse::<Ipv6Addr>().is_ok() && prefix.parse::<u8>().is_ok_and(|value| value <= 128)
}

fn is_valid_ifname(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && !name.starts_with('-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_forward(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.starts_with('-')
        && !spec.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn validate_network_config(net: &NetworkConfig) -> Result<(), ConfigError> {
    if let Some(addr) = &net.ipv4_addr
        && !is_ipv4_cidr(addr)
    {
        return Err(ConfigError::InvalidNetworkConfig(format!(
            "ipv4_addr '{addr}' must be an IPv4 address with /prefix in 0..=32"
        )));
    }
    if let Some(gateway) = &net.ipv4_gateway
        && gateway.parse::<Ipv4Addr>().is_err()
    {
        return Err(ConfigError::InvalidNetworkConfig(format!(
            "ipv4_gateway '{gateway}' must be an IPv4 address"
        )));
    }
    if let Some(addr) = &net.ipv6_addr
        && !is_ipv6_cidr(addr)
    {
        return Err(ConfigError::InvalidNetworkConfig(format!(
            "ipv6_addr '{addr}' must be an IPv6 address with /prefix in 0..=128"
        )));
    }
    if let Some(gateway) = &net.ipv6_gateway
        && gateway.parse::<Ipv6Addr>().is_err()
    {
        return Err(ConfigError::InvalidNetworkConfig(format!(
            "ipv6_gateway '{gateway}' must be an IPv6 address"
        )));
    }
    for entry in &net.dns {
        if entry.parse::<IpAddr>().is_err() {
            return Err(ConfigError::InvalidNetworkConfig(format!(
                "dns entry '{entry}' must be an IP address"
            )));
        }
    }
    if let Some(mtu) = net.mtu {
        if !(68..=65520).contains(&mtu) {
            return Err(ConfigError::InvalidNetworkConfig(format!(
                "mtu {mtu} must be between 68 and 65520"
            )));
        }
        if net.ipv6 && mtu < 1280 {
            return Err(ConfigError::InvalidNetworkConfig(format!(
                "mtu {mtu} must be at least 1280 when ipv6 is enabled"
            )));
        }
    }
    for (field, value) in [
        ("outbound_if4", &net.outbound_if4),
        ("outbound_if6", &net.outbound_if6),
    ] {
        if let Some(name) = value
            && !is_valid_ifname(name)
        {
            return Err(ConfigError::InvalidNetworkConfig(format!(
                "{field} '{name}' must be 1..=15 characters of [A-Za-z0-9_.-] and not start with '-'"
            )));
        }
    }
    for (field, specs) in [
        ("tcp_forwards", &net.tcp_forwards),
        ("udp_forwards", &net.udp_forwards),
    ] {
        for spec in specs {
            if !is_valid_forward(spec) {
                return Err(ConfigError::InvalidNetworkConfig(format!(
                    "{field} entry '{spec}' must be non-empty, not start with '-', and contain no whitespace or control characters"
                )));
            }
        }
    }
    Ok(())
}

pub fn validate_proxy_config(proxy: &ProxyConfig) -> Result<(), ConfigError> {
    if proxy.bind.parse::<IpAddr>().is_err() {
        return Err(ConfigError::InvalidProxyConfig(format!(
            "bind '{}' must be a valid IPv4 or IPv6 address",
            proxy.bind
        )));
    }
    if proxy.port != 0 && proxy.port < 1024 {
        return Err(ConfigError::InvalidProxyConfig(format!(
            "port {} must be >= 1024 (or 0 to auto-allocate)",
            proxy.port
        )));
    }
    if proxy.username.len() > 255 {
        return Err(ConfigError::InvalidProxyConfig(
            "username must be at most 255 bytes (RFC 1929)".into(),
        ));
    }
    if proxy.password.len() > 255 {
        return Err(ConfigError::InvalidProxyConfig(
            "password must be at most 255 bytes (RFC 1929)".into(),
        ));
    }
    if !proxy.password.is_empty() && proxy.username.is_empty() {
        return Err(ConfigError::InvalidProxyConfig(
            "username must be non-empty when password is set".into(),
        ));
    }
    Ok(())
}

pub fn validate_warp_config(warp: &WarpConfig, net: NetMode) -> Result<(), ConfigError> {
    if warp.autostart && !warp.enabled {
        return Err(ConfigError::InvalidWarpConfig(
            "warp.autostart = true requires warp.enabled = true".into(),
        ));
    }
    if warp.enabled && net != NetMode::Passt {
        return Err(ConfigError::InvalidWarpConfig(
            "Cloudflare WARP requires net = \"passt\" (for TUN, WireGuard, and nftables); set `net = \"passt\"` in project.toml".into(),
        ));
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

const FORBIDDEN_HOME_DIRS: &[(&str, &str)] = &[
    ("", "host home directory contains credentials and history"),
    (
        ".claude",
        "contains Claude Code credentials and session history",
    ),
    (
        ".config/opencode",
        "contains OpenCode credentials and session history",
    ),
    (
        ".gemini",
        "contains Antigravity/Gemini credentials and session history",
    ),
    (
        ".gemini/config",
        "contains Antigravity/Gemini credentials and session history",
    ),
    (".ssh", "contains host SSH private keys"),
    (".config/gh", "contains host GitHub CLI OAuth tokens"),
    (
        ".config/chromium",
        "contains host Chromium browser profile and cookies",
    ),
];

fn has_unexpanded_home_syntax(raw: &str) -> bool {
    if raw.contains("$HOME") || raw.contains("${HOME}") {
        return true;
    }
    match raw.strip_prefix('~') {
        Some(rest) => !rest.is_empty() && !rest.starts_with('/'),
        None => false,
    }
}

fn forbidden_host(host: &str, reason: &str) -> ConfigError {
    ConfigError::ForbiddenMount {
        host: host.to_owned(),
        reason: reason.to_owned(),
    }
}

const SYMLINK_HOP_LIMIT: u8 = 40;

enum Unresolved {
    Normal(OsString),
    ParentDir,
}

enum UnresolvedKind {
    Normal(OsString),
    ParentDir,
    CurDir,
    Stop,
}

/// Resolve `path` as far as the filesystem allows.
///
/// `fs::canonicalize` runs on the raw path first so the kernel evaluates
/// symlinks before `..`. Lexical collapsing first would turn
/// `/safe/link/..` (`link` → `~/.claude`) into `/safe` and hide a home escape.
/// A missing suffix is re-applied only after the existing prefix, including a
/// dangling symlink, has been resolved. Trailing `/` and `.` are stripped
/// before `lstat` so that suffix is not mistaken for a missing symlink.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    resolve_canonical(path, SYMLINK_HOP_LIMIT).unwrap_or_else(|| path.to_path_buf())
}

/// Path to pass to `lstat` / `readlink`.
///
/// Linux follows a final symlink when the path ends in `/` or `/.` and returns
/// ENOENT if that symlink is dangling. Rebuilding from components drops those
/// suffixes and any `CurDir`, while keeping `RootDir`, `Normal`, and `ParentDir`.
fn symlink_probe(path: &Path) -> PathBuf {
    let mut probe = PathBuf::new();
    for component in path.components() {
        if matches!(component, Component::CurDir) {
            continue;
        }
        probe.push(component.as_os_str());
    }
    if probe.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        probe
    }
}

fn resolve_canonical(path: &Path, hops: u8) -> Option<PathBuf> {
    if path.as_os_str().is_empty() || hops == 0 {
        return None;
    }
    if let Ok(canon) = fs::canonicalize(path) {
        return Some(canon);
    }

    let mut missing = Vec::new();
    let mut cursor = path.to_path_buf();
    let prefix = loop {
        if cursor.as_os_str().is_empty() {
            return None;
        }
        // Never lstat `dangling/`, `dangling/.`, or `dangling/./…`. Those
        // suffixes follow the symlink; a dangling target then looks missing
        // and `split_unresolved` would pop the link itself.
        let probe = symlink_probe(&cursor);
        match fs::symlink_metadata(&probe) {
            Ok(_) => break probe,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let (parent, comp) = split_unresolved(&cursor)?;
                missing.push(comp);
                cursor = parent;
            }
            Err(_) => return None,
        }
    };

    let mut canon = resolve_prefix(&prefix, hops)?;
    for comp in missing.iter().rev() {
        match comp {
            Unresolved::ParentDir => {
                canon.pop();
            }
            Unresolved::Normal(name) => canon.push(name),
        }
    }
    Some(canon)
}

fn resolve_prefix(path: &Path, hops: u8) -> Option<PathBuf> {
    let path = symlink_probe(path);
    if let Ok(canon) = fs::canonicalize(&path) {
        return Some(canon);
    }
    if hops == 0 || !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_symlink()) {
        return None;
    }
    let target = fs::read_link(&path).ok()?;
    let next = if target.is_relative() {
        match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(target),
            _ => target,
        }
    } else {
        target
    };
    resolve_canonical(&next, hops - 1)
}

fn split_unresolved(path: &Path) -> Option<(PathBuf, Unresolved)> {
    let mut cursor = path.to_path_buf();
    loop {
        match unresolved_kind(&cursor)? {
            UnresolvedKind::CurDir => {
                if !cursor.pop() {
                    return None;
                }
            }
            UnresolvedKind::Normal(name) => {
                if !cursor.pop() {
                    return None;
                }
                return Some((cursor, Unresolved::Normal(name)));
            }
            UnresolvedKind::ParentDir => {
                if !cursor.pop() {
                    return None;
                }
                return Some((cursor, Unresolved::ParentDir));
            }
            UnresolvedKind::Stop => return None,
        }
    }
}

fn unresolved_kind(path: &Path) -> Option<UnresolvedKind> {
    Some(match path.components().next_back()? {
        Component::Normal(name) => UnresolvedKind::Normal(name.to_os_string()),
        Component::ParentDir => UnresolvedKind::ParentDir,
        Component::CurDir => UnresolvedKind::CurDir,
        Component::RootDir | Component::Prefix(_) => UnresolvedKind::Stop,
    })
}

fn contains_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

fn covers_forbidden(candidate: &Path, forbidden: &Path) -> bool {
    !candidate.as_os_str().is_empty()
        && candidate.is_absolute()
        && (candidate == forbidden || forbidden.starts_with(candidate))
}

fn forbidden_reason(candidate: &Path, home_root: &Path) -> Option<&'static str> {
    if home_root.as_os_str().is_empty() {
        return None;
    }
    let home_root = normalize_lexical(home_root);
    for &(rel, reason) in FORBIDDEN_HOME_DIRS {
        let joined = if rel.is_empty() {
            home_root.clone()
        } else {
            home_root.join(rel)
        };
        let lexical = normalize_lexical(&joined);
        let canonical = canonicalize_best_effort(&lexical);
        if covers_forbidden(candidate, &lexical) || covers_forbidden(candidate, &canonical) {
            return Some(reason);
        }
    }
    None
}

pub fn validate_mount_spec(mount: &MountSpec, home: &Path) -> Result<(), ConfigError> {
    let guest = Path::new(&mount.guest);
    let guest_norm = normalize_lexical(guest);
    if !guest.is_absolute()
        || guest
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        || guest_norm == Path::new("/")
    {
        return Err(ConfigError::InvalidGuestPath(mount.guest.clone()));
    }

    if has_unexpanded_home_syntax(&mount.host) {
        return Err(forbidden_host(
            &mount.host,
            "host path contains unexpanded $HOME or ~user syntax",
        ));
    }

    let expanded = expand_tilde_with_home(&mount.host, home);
    if expanded.as_os_str().is_empty() || !expanded.is_absolute() {
        return Err(forbidden_host(
            &mount.host,
            "host path must be an absolute path after tilde expansion",
        ));
    }

    // `..` is trusted only after the kernel has resolved symlinks. If the path
    // does not exist, lexical collapse of an unresolved suffix is a bypass.
    if contains_parent_dir(&expanded) && fs::canonicalize(&expanded).is_err() {
        return Err(forbidden_host(
            &mount.host,
            "host path contains '..' that could not be canonicalized",
        ));
    }

    let lexical = normalize_lexical(&expanded);
    let canonical = canonicalize_best_effort(&expanded);
    let lexical_home = normalize_lexical(home);
    let canonical_home = canonicalize_best_effort(home);
    for candidate in [&expanded, &lexical, &canonical] {
        for home_root in [&lexical_home, &canonical_home] {
            if let Some(reason) = forbidden_reason(candidate, home_root) {
                return Err(forbidden_host(&mount.host, reason));
            }
        }
    }
    Ok(())
}

fn guest_key(guest: &str) -> PathBuf {
    normalize_lexical(Path::new(guest))
}

fn upsert_mount(merged: &mut Vec<MountSpec>, mount: &MountSpec) {
    let key = guest_key(&mount.guest);
    if let Some(existing) = merged
        .iter_mut()
        .find(|existing| guest_key(&existing.guest) == key)
    {
        *existing = mount.clone();
    } else {
        merged.push(mount.clone());
    }
}

pub fn merge_mounts(global: &[MountSpec], project: &[MountSpec]) -> Vec<MountSpec> {
    let mut merged = Vec::new();
    for mount in global.iter().chain(project) {
        upsert_mount(&mut merged, mount);
    }
    merged
}

pub fn allocate_opencode_port(base: u16, existing_ports: &[u16]) -> u16 {
    let used: HashSet<u16> = existing_ports.iter().copied().collect();
    let mut port = base.max(1);
    while used.contains(&port) {
        port = port.checked_add(1).expect("exhausted TCP port range");
    }
    port
}

pub fn generate_password() -> Result<String, ConfigError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| ConfigError::Random(e.to_string()))?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    #[test]
    fn global_config_defaults_match_spec() {
        let cfg: GlobalConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.data_dir, "~/.local/share/sanpedro");
        assert_eq!(cfg.shared_dir, "~/.config/sanpedro/shared");
        assert_eq!(cfg.default_cpus, 4);
        assert_eq!(cfg.default_ram_mib, 8192);
        assert_eq!(cfg.default_net, NetMode::Tsi);
        assert_eq!(cfg.default_display, DisplayMode::CrossDomain);
        assert_eq!(cfg.opencode_port_base, 4101);
        assert_eq!(cfg.ssh_port_base, 2221);
        assert_eq!(cfg.proxy_port_base, 1081);
        assert!(cfg.mounts.is_empty());
    }

    #[test]
    fn project_config_round_trip_and_defaults() {
        let raw = r#"
name = "acme"
[opencode]
port = 4101
password = "deadbeef"
"#;
        let proj: ProjectConfig = toml::from_str(raw).unwrap();
        assert_eq!(proj.name, "acme");
        assert_eq!(proj.cpus, 4);
        assert_eq!(proj.ram_mib, 8192);
        assert_eq!(proj.net, NetMode::Tsi);
        assert_eq!(proj.display, DisplayMode::CrossDomain);
        assert!(proj.clipboard);
        assert!(proj.pipewire);
        assert!(proj.workspace_path.is_empty());
        assert!(!proj.opencode.autostart);
        assert_eq!(proj.window.class, "sanpedro-acme");
        assert_eq!(proj.window.title_prefix, "[acme] ");
    }

    #[test]
    fn allocate_port_skips_used_ports() {
        assert_eq!(allocate_opencode_port(4101, &[]), 4101);
        assert_eq!(allocate_opencode_port(4101, &[4101, 4102]), 4103);
        assert_eq!(allocate_opencode_port(4101, &[4101, 4103]), 4102);
    }

    #[test]
    fn rejects_wholesale_secret_directories() {
        let home = PathBuf::from("/home/tester");
        for forbidden in [
            "/home/tester/.claude",
            "/home/tester/.config/opencode",
            "/home/tester/.gemini/config",
            "/home/tester/.ssh",
            "/home/tester/.config/gh",
            "/home/tester/.config/chromium",
        ] {
            let m = MountSpec {
                host: forbidden.into(),
                guest: "/home/sanpedro/bad".into(),
                ro: true,
            };
            assert!(
                validate_mount_spec(&m, &home).is_err(),
                "expected {forbidden} to be rejected"
            );
        }

        let allowed = MountSpec {
            host: "/home/tester/.agents/skills".into(),
            guest: "/home/sanpedro/.agents/skills".into(),
            ro: true,
        };
        assert!(validate_mount_spec(&allowed, &home).is_ok());
    }

    #[test]
    fn merge_mounts_project_overrides_same_guest_path() {
        let global = vec![
            MountSpec {
                host: "~/.agents/skills".into(),
                guest: "/home/sanpedro/.agents/skills".into(),
                ro: true,
            },
            MountSpec {
                host: "~/.config/sanpedro/shared/a".into(),
                guest: "/home/sanpedro/.a".into(),
                ro: true,
            },
        ];
        let project = vec![MountSpec {
            host: "~/.config/sanpedro/shared/a-override".into(),
            guest: "/home/sanpedro/.a".into(),
            ro: true,
        }];
        let merged = merge_mounts(&global, &project);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].host, "~/.agents/skills");
        assert_eq!(merged[1].host, "~/.config/sanpedro/shared/a-override");
    }

    #[test]
    fn validates_project_names() {
        assert!(validate_project_name("acme").is_ok());
        assert!(validate_project_name("client-01").is_ok());
        assert!(validate_project_name("").is_err());
        assert!(validate_project_name("../escape").is_err());
        assert!(validate_project_name("BadCaps").is_err());
        assert!(validate_project_name("-leading-dash").is_err());
    }

    #[test]
    fn generates_unique_hex_passwords() {
        let a = generate_password().unwrap();
        let b = generate_password().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn allocate_port_treats_zero_base_as_one() {
        assert_eq!(allocate_opencode_port(0, &[]), 1);
        assert_eq!(allocate_opencode_port(0, &[1, 2]), 3);
    }

    #[test]
    fn rejects_ancestor_mounts_but_allows_curated_file() {
        let home = PathBuf::from("/home/tester");
        for host in ["~/.config", "/home", "/", "/home/tester/.."] {
            let m = MountSpec {
                host: host.into(),
                guest: "/home/sanpedro/bad".into(),
                ro: true,
            };
            assert!(
                validate_mount_spec(&m, &home).is_err(),
                "expected ancestor mount {host} to be rejected"
            );
        }

        let allowed = MountSpec {
            host: "~/.config/opencode/AGENTS.md".into(),
            guest: "/home/sanpedro/.config/opencode/AGENTS.md".into(),
            ro: true,
        };
        assert!(
            validate_mount_spec(&allowed, &home).is_ok(),
            "curated file inside a forbidden directory must stay mountable"
        );
    }

    #[test]
    fn rejects_empty_relative_and_unexpanded_host_paths() {
        let home = PathBuf::from("/home/tester");
        for host in ["", ".claude", "$HOME/.claude", "~user/.claude"] {
            let m = MountSpec {
                host: host.into(),
                guest: "/home/sanpedro/bad".into(),
                ro: true,
            };
            assert!(
                validate_mount_spec(&m, &home).is_err(),
                "expected host {host:?} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_guest_filesystem_root() {
        let home = PathBuf::from("/home/tester");
        let m = MountSpec {
            host: "/var/data".into(),
            guest: "/".into(),
            ro: true,
        };
        assert!(validate_mount_spec(&m, &home).is_err());
    }

    #[test]
    fn rejects_symlink_to_forbidden_dir_and_symlink_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let fake_home = dir.path().join("fake_home");
        std::fs::create_dir_all(fake_home.join(".claude")).unwrap();

        let exact = dir.path().join("exact_claude");
        std::os::unix::fs::symlink(fake_home.join(".claude"), &exact).unwrap();
        let exact_mount = MountSpec {
            host: exact.to_string_lossy().into_owned(),
            guest: "/mnt/bad".into(),
            ro: true,
        };
        assert!(
            validate_mount_spec(&exact_mount, &fake_home).is_err(),
            "symlink pointing at .claude must be rejected"
        );

        let home_link = dir.path().join("home_link");
        std::os::unix::fs::symlink(&fake_home, &home_link).unwrap();
        let through = home_link.join(".claude");
        let through_mount = MountSpec {
            host: through.to_string_lossy().into_owned(),
            guest: "/mnt/bad".into(),
            ro: true,
        };
        assert!(
            validate_mount_spec(&through_mount, &fake_home).is_err(),
            "path through a symlink ancestor of .claude must be rejected"
        );

        let ancestor_mount = MountSpec {
            host: home_link.to_string_lossy().into_owned(),
            guest: "/mnt/bad".into(),
            ro: true,
        };
        assert!(
            validate_mount_spec(&ancestor_mount, &fake_home).is_err(),
            "symlink to the home directory must be rejected"
        );

        let real_home = dir.path().join("var_home");
        std::fs::create_dir_all(real_home.join(".ssh")).unwrap();
        let linked_home = dir.path().join("linked_home");
        std::os::unix::fs::symlink(&real_home, &linked_home).unwrap();
        let via_real = MountSpec {
            host: real_home.join(".ssh").to_string_lossy().into_owned(),
            guest: "/mnt/bad".into(),
            ro: true,
        };
        assert!(
            validate_mount_spec(&via_real, &linked_home).is_err(),
            "canonical path of a symlinked home's .ssh must be rejected"
        );
    }

    #[test]
    fn rejects_symlink_parent_dir_escape() {
        let dir = tempfile::tempdir().unwrap();
        let fake_home = dir.path().join("fake_home");
        std::fs::create_dir_all(fake_home.join(".claude")).unwrap();

        let safe = dir.path().join("safe");
        std::fs::create_dir_all(&safe).unwrap();
        let link = safe.join("link");
        std::os::unix::fs::symlink(fake_home.join(".claude"), &link).unwrap();

        let escape = link.join("..");
        assert_eq!(
            canonicalize_best_effort(&escape),
            std::fs::canonicalize(&fake_home).unwrap(),
            "symlink must be resolved before .. is evaluated"
        );
        match validate_mount_spec(
            &MountSpec {
                host: escape.to_string_lossy().into_owned(),
                guest: "/mnt/bad".into(),
                ro: true,
            },
            &fake_home,
        ) {
            Err(ConfigError::ForbiddenMount { reason, .. }) => {
                assert!(
                    reason.contains("home directory"),
                    "safe/link/.. must resolve to home, got {reason}"
                );
            }
            other => panic!("expected ForbiddenMount for safe/link/.., got {other:?}"),
        }

        let unresolved = link.join("missing").join("..");
        assert!(
            validate_mount_spec(
                &MountSpec {
                    host: unresolved.to_string_lossy().into_owned(),
                    guest: "/mnt/bad".into(),
                    ro: true,
                },
                &fake_home,
            )
            .is_err(),
            ".. after an unresolved symlink suffix must be rejected"
        );

        let dangling = safe.join("dangling_ssh");
        std::os::unix::fs::symlink(fake_home.join(".ssh"), &dangling).unwrap();
        assert!(
            validate_mount_spec(
                &MountSpec {
                    host: dangling.to_string_lossy().into_owned(),
                    guest: "/mnt/bad".into(),
                    ro: true,
                },
                &fake_home,
            )
            .is_err(),
            "dangling symlink to a missing forbidden directory must be rejected"
        );

        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        assert!(
            validate_mount_spec(
                &MountSpec {
                    host: safe
                        .join("..")
                        .join("outside")
                        .to_string_lossy()
                        .into_owned(),
                    guest: "/mnt/ok".into(),
                    ro: true,
                },
                &fake_home,
            )
            .is_ok(),
            "canonicalized .. that lands outside forbidden directories must stay mountable"
        );
    }

    #[test]
    fn resolves_dangling_symlink_with_trailing_slash_or_dot() {
        let dir = tempfile::tempdir().unwrap();
        let fake_home = dir.path().join("fake_home");
        std::fs::create_dir_all(&fake_home).unwrap();
        let safe = dir.path().join("safe");
        std::fs::create_dir_all(&safe).unwrap();

        let dangling = safe.join("dangling_ssh");
        std::os::unix::fs::symlink(fake_home.join(".ssh"), &dangling).unwrap();
        let expected = std::fs::canonicalize(&fake_home).unwrap().join(".ssh");

        let with_suffix = |suffix: &str| {
            let mut raw = dangling.as_os_str().to_owned();
            raw.push(suffix);
            PathBuf::from(raw)
        };
        let with_slash = with_suffix("/");
        let with_dot = with_suffix("/.");
        let with_dot_sub = with_suffix("/./sub");
        assert!(with_slash.as_os_str().to_string_lossy().ends_with('/'));
        assert!(with_dot.as_os_str().to_string_lossy().ends_with("/."));
        assert!(
            with_dot_sub
                .as_os_str()
                .to_string_lossy()
                .ends_with("/./sub")
        );

        assert_eq!(
            canonicalize_best_effort(&with_slash),
            expected,
            "dangling/ must lstat the symlink, not treat it as missing"
        );
        assert_eq!(
            canonicalize_best_effort(&with_dot),
            expected,
            "dangling/. must lstat the symlink, not pop it as CurDir"
        );
        assert_eq!(
            canonicalize_best_effort(&with_dot_sub),
            expected.join("sub"),
            "dangling/./sub must follow the symlink before the missing suffix"
        );

        let via_slash_target = safe.join("via_slash_target");
        std::os::unix::fs::symlink(&with_slash, &via_slash_target).unwrap();
        assert!(
            std::fs::read_link(&via_slash_target)
                .unwrap()
                .as_os_str()
                .to_string_lossy()
                .ends_with('/'),
            "symlink target must end in /"
        );
        assert_eq!(
            canonicalize_best_effort(&via_slash_target),
            expected,
            "a symlink whose target ends in / must still be followed"
        );

        for host in [&with_slash, &with_dot, &via_slash_target] {
            match validate_mount_spec(
                &MountSpec {
                    host: host.to_string_lossy().into_owned(),
                    guest: "/mnt/bad".into(),
                    ro: true,
                },
                &fake_home,
            ) {
                Err(ConfigError::ForbiddenMount { .. }) => {}
                other => panic!(
                    "expected ForbiddenMount for {}, got {other:?}",
                    host.display()
                ),
            }
        }
    }

    #[test]
    fn merge_mounts_dedups_trailing_slash_guest_paths() {
        let global = vec![MountSpec {
            host: "/data/a".into(),
            guest: "/home/sanpedro/.a".into(),
            ro: true,
        }];
        let project = vec![MountSpec {
            host: "/data/a-override".into(),
            guest: "/home/sanpedro/.a/".into(),
            ro: false,
        }];
        let merged = merge_mounts(&global, &project);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].host, "/data/a-override");
        assert!(!merged[0].ro);
    }

    #[test]
    fn merge_mounts_dedups_global_guest_paths() {
        let global = vec![
            MountSpec {
                host: "/data/a".into(),
                guest: "/home/sanpedro/.a".into(),
                ro: true,
            },
            MountSpec {
                host: "/data/a-dup".into(),
                guest: "/home/sanpedro/.a/".into(),
                ro: false,
            },
        ];
        let merged = merge_mounts(&global, &[]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].host, "/data/a-dup");
        assert!(!merged[0].ro);
    }

    #[test]
    fn project_config_file_round_trip_is_owner_readable_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("project.toml");
        let proj = ProjectConfig {
            name: "acme".into(),
            cpus: 2,
            ram_mib: 1024,
            net: NetMode::Passt,
            display: DisplayMode::None,
            clipboard: false,
            pipewire: false,
            workspace_path: "/work".into(),
            opencode: OpenCodeConfig {
                autostart: true,
                port: 4109,
                password: "secret-password".into(),
            },
            ssh: SshConfig::default(),
            proxy: ProxyConfig::default(),
            notifications: NotificationsConfig { enabled: false },
            warp: WarpConfig::default(),
            window: WindowConfig {
                class: "custom-class".into(),
                title_prefix: "custom ".into(),
            },
            yubikey: YubiKeyConfig {
                fido2: false,
                allowed_rp_ids: vec!["github.com".into()],
            },
            network: NetworkConfig::default(),
            env: BTreeMap::from([("FOO".into(), "bar".into())]),
            mounts: Vec::new(),
        };

        save_project_config(&path, &proj).unwrap();
        let loaded = load_project_config(&path).unwrap();
        assert_eq!(loaded, proj);

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn parses_network_section_and_defaults_when_omitted() {
        let legacy = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
"#;
        let proj: ProjectConfig = toml::from_str(legacy).unwrap();
        assert_eq!(proj.network, NetworkConfig::default());
        assert!(proj.network.ipv6);
        assert!(proj.network.tcp_forwards.is_empty());
        assert!(proj.network.udp_forwards.is_empty());
        assert!(proj.network.dns.is_empty());
        assert_eq!(proj.network.mtu, None);
        assert_eq!(proj.network.ipv4_addr, None);
        assert_eq!(proj.network.outbound_if4, None);

        let raw = r#"
name = "acme"
net = "passt"
[opencode]
port = 4101
password = "pw"
[network]
ipv4_addr = "10.0.2.15/24"
ipv4_gateway = "10.0.2.2"
ipv6 = true
mtu = 1420
outbound_if4 = "wg0"
outbound_if6 = "wg0"
dns = ["1.1.1.1", "2606:4700:4700::1111"]
tcp_forwards = ["127.0.0.1/4101:4101"]
udp_forwards = ["127.0.0.1/51820:51820"]
"#;
        let proj: ProjectConfig = toml::from_str(raw).unwrap();
        assert_eq!(proj.net, NetMode::Passt);
        assert_eq!(proj.network.ipv4_addr.as_deref(), Some("10.0.2.15/24"));
        assert_eq!(proj.network.ipv4_gateway.as_deref(), Some("10.0.2.2"));
        assert_eq!(proj.network.mtu, Some(1420));
        assert!(proj.network.ipv6);
        assert_eq!(proj.network.outbound_if4.as_deref(), Some("wg0"));
        assert_eq!(proj.network.outbound_if6.as_deref(), Some("wg0"));
        assert_eq!(
            proj.network.dns,
            vec!["1.1.1.1".to_string(), "2606:4700:4700::1111".to_string()]
        );
        assert_eq!(
            proj.network.tcp_forwards,
            vec!["127.0.0.1/4101:4101".to_string()]
        );
        assert_eq!(
            proj.network.udp_forwards,
            vec!["127.0.0.1/51820:51820".to_string()]
        );

        let serialized = toml::to_string(&proj).unwrap();
        let reparsed: ProjectConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed, proj);
    }

    #[test]
    fn project_config_defaults_yubikey_fido2_to_true() {
        let toml_str = r#"
name = "legacy"
[opencode]
port = 4101
password = "pw"
"#;
        let parsed: ProjectConfig = toml::from_str(toml_str).unwrap();
        assert!(parsed.yubikey.fido2);
        assert!(parsed.yubikey.allowed_rp_ids.is_empty());
    }

    fn valid_dual_stack_network() -> NetworkConfig {
        NetworkConfig {
            ipv4_addr: Some("10.0.2.15/24".into()),
            ipv4_gateway: Some("10.0.2.2".into()),
            ipv6_addr: Some("fd00::15/64".into()),
            ipv6_gateway: Some("fd00::2".into()),
            mtu: Some(1420),
            ipv6: true,
            outbound_if4: Some("wg0".into()),
            outbound_if6: Some("eth0.1".into()),
            dns: vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()],
            tcp_forwards: vec!["127.0.0.1/4101:4101".into()],
            udp_forwards: vec!["127.0.0.1/51820:51820".into()],
        }
    }

    #[test]
    fn validate_network_config_accepts_valid_dual_stack() {
        assert!(validate_network_config(&NetworkConfig::default()).is_ok());
        assert!(validate_network_config(&valid_dual_stack_network()).is_ok());
    }

    #[test]
    fn validate_network_config_rejects_bad_addresses_and_dns() {
        let base = valid_dual_stack_network();

        let mut flag_injection = base.clone();
        flag_injection.tcp_forwards = vec!["-p /tmp/x".into()];
        assert!(validate_network_config(&flag_injection).is_err());

        let mut dns_newline = base.clone();
        dns_newline.dns = vec!["1.1.1.1\n127.0.0.1".into()];
        assert!(validate_network_config(&dns_newline).is_err());

        let mut bare_v4 = base.clone();
        bare_v4.ipv4_addr = Some("10.0.2.15".into());
        assert!(validate_network_config(&bare_v4).is_err());

        let mut prefix_too_large = base.clone();
        prefix_too_large.ipv4_addr = Some("10.0.2.15/33".into());
        assert!(validate_network_config(&prefix_too_large).is_err());

        let mut negative_prefix = base.clone();
        negative_prefix.ipv6_addr = Some("fd00::15/-1".into());
        assert!(validate_network_config(&negative_prefix).is_err());

        let mut bare_v6 = base.clone();
        bare_v6.ipv6_addr = Some("fd00::15".into());
        assert!(validate_network_config(&bare_v6).is_err());

        let mut bad_v4_gateway = base.clone();
        bad_v4_gateway.ipv4_gateway = Some("10.0.2.2/24".into());
        assert!(validate_network_config(&bad_v4_gateway).is_err());

        let mut bad_v6_gateway = base.clone();
        bad_v6_gateway.ipv6_gateway = Some("-fd00::2".into());
        assert!(validate_network_config(&bad_v6_gateway).is_err());

        let mut bad_dns_dash = base;
        bad_dns_dash.dns = vec!["-1.1.1.1".into()];
        assert!(validate_network_config(&bad_dns_dash).is_err());
    }

    #[test]
    fn validate_network_config_rejects_invalid_mtu() {
        let mut cfg = valid_dual_stack_network();

        cfg.mtu = Some(0);
        assert!(validate_network_config(&cfg).is_err());

        cfg.mtu = Some(1000);
        assert!(validate_network_config(&cfg).is_err());

        cfg.mtu = Some(1279);
        assert!(validate_network_config(&cfg).is_err());

        cfg.mtu = Some(67);
        assert!(validate_network_config(&cfg).is_err());

        cfg.mtu = Some(65520);
        assert!(validate_network_config(&cfg).is_ok());

        cfg.mtu = Some(1000);
        cfg.ipv6 = false;
        assert!(validate_network_config(&cfg).is_ok());

        cfg.mtu = Some(68);
        assert!(validate_network_config(&cfg).is_ok());
    }

    #[test]
    fn validate_network_config_rejects_bad_interfaces_and_forwards() {
        let base = valid_dual_stack_network();

        for bad in [
            "-eth0",
            "eth0/1",
            "eth0 eth1",
            "nul\0name",
            "",
            "abcdefghijklmnop",
        ] {
            let mut cfg = base.clone();
            cfg.outbound_if4 = Some(bad.into());
            assert!(
                validate_network_config(&cfg).is_err(),
                "expected outbound_if4 {bad:?} to be rejected"
            );

            let mut cfg6 = base.clone();
            cfg6.outbound_if6 = Some(bad.into());
            assert!(
                validate_network_config(&cfg6).is_err(),
                "expected outbound_if6 {bad:?} to be rejected"
            );
        }

        let mut ok_ifname = base.clone();
        ok_ifname.outbound_if4 = Some("wg_0-1.test".into());
        assert!(validate_network_config(&ok_ifname).is_ok());

        for bad in [
            "",
            "-p /tmp/x",
            "127.0.0.1/4101:4101\n",
            "127.0.0.1 4101:4101",
            "foo\0bar",
        ] {
            let mut tcp = base.clone();
            tcp.tcp_forwards = vec![bad.into()];
            assert!(
                validate_network_config(&tcp).is_err(),
                "expected tcp forward {bad:?} to be rejected"
            );

            let mut udp = base.clone();
            udp.udp_forwards = vec![bad.into()];
            assert!(
                validate_network_config(&udp).is_err(),
                "expected udp forward {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn project_config_parse_rejects_invalid_network() {
        let raw = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
[network]
tcp_forwards = ["-p /tmp/x"]
"#;
        assert!(toml::from_str::<ProjectConfig>(raw).is_err());
    }

    #[test]
    fn proxy_config_defaults_and_validation() {
        let legacy = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
"#;
        let proj: ProjectConfig = toml::from_str(legacy).unwrap();
        assert_eq!(proj.proxy, ProxyConfig::default());
        assert!(!proj.proxy.enabled);
        assert_eq!(proj.proxy.bind, "127.0.0.1");
        assert_eq!(proj.proxy.port, 0);
        assert!(proj.proxy.username.is_empty());
        assert!(proj.proxy.password.is_empty());

        // Setting password without username defaults username to "sanpedro".
        let with_pw = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
[proxy]
enabled = true
port = 1081
password = "secret"
"#;
        let proj: ProjectConfig = toml::from_str(with_pw).unwrap();
        assert!(proj.proxy.enabled);
        assert_eq!(proj.proxy.bind, "127.0.0.1");
        assert_eq!(proj.proxy.port, 1081);
        assert_eq!(proj.proxy.username, "sanpedro");
        assert_eq!(proj.proxy.password, "secret");

        // Invalid bind IP is rejected.
        let bad_bind = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
[proxy]
bind = "not-an-ip"
"#;
        assert!(toml::from_str::<ProjectConfig>(bad_bind).is_err());

        // Privileged port (< 1024) is rejected.
        let low_port = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
[proxy]
port = 80
"#;
        assert!(toml::from_str::<ProjectConfig>(low_port).is_err());

        // Direct validation rejects empty username when password is set.
        assert!(
            validate_proxy_config(&ProxyConfig {
                password: "secret".into(),
                ..ProxyConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn config_rejects_unknown_fields_and_reserved_names() {
        let typo = r#"
name = "acme"
ram_mb = 4096
[opencode]
port = 4101
password = "pw"
"#;
        assert!(toml::from_str::<ProjectConfig>(typo).is_err());
        assert!(toml::from_str::<GlobalConfig>("unknown_key = true\n").is_err());
        assert!(validate_project_name("doctor").is_err());
        assert!(validate_project_name("ls").is_err());
        assert!(validate_project_name("completions").is_err());
        assert!(validate_workspace_path("~", Path::new("/home/user")).is_err());
        assert!(validate_workspace_path("~/.ssh", Path::new("/home/user")).is_err());
        assert!(validate_workspace_path("~/src/acme", Path::new("/home/user")).is_ok());
    }

    #[test]
    fn notifications_config_defaults_enabled_and_rejects_unknown_fields() {
        let legacy = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
"#;
        let proj: ProjectConfig = toml::from_str(legacy).unwrap();
        assert_eq!(proj.notifications, NotificationsConfig { enabled: true });

        let disabled = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
[notifications]
enabled = false
"#;
        let proj: ProjectConfig = toml::from_str(disabled).unwrap();
        assert!(!proj.notifications.enabled);

        let bad = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
[notifications]
rate_limit = 5
"#;
        assert!(toml::from_str::<ProjectConfig>(bad).is_err());
    }

    #[test]
    fn warp_config_defaults_and_validation() {
        let legacy = r#"
name = "acme"
[opencode]
port = 4101
password = "pw"
"#;
        let proj: ProjectConfig = toml::from_str(legacy).unwrap();
        assert_eq!(proj.warp, WarpConfig::default());
        assert!(!proj.warp.enabled);
        assert!(!proj.warp.autostart);

        let valid = r#"
name = "acme"
net = "passt"
[opencode]
port = 4101
password = "pw"
[warp]
enabled = true
autostart = true
"#;
        let proj: ProjectConfig = toml::from_str(valid).unwrap();
        assert!(proj.warp.enabled);
        assert!(proj.warp.autostart);

        // WARP under net = "tsi" is rejected.
        let tsi_warp = r#"
name = "acme"
net = "tsi"
[opencode]
port = 4101
password = "pw"
[warp]
enabled = true
"#;
        assert!(toml::from_str::<ProjectConfig>(tsi_warp).is_err());

        // autostart = true without enabled = true is rejected.
        let autostart_without_enabled = r#"
name = "acme"
net = "passt"
[opencode]
port = 4101
password = "pw"
[warp]
enabled = false
autostart = true
"#;
        assert!(toml::from_str::<ProjectConfig>(autostart_without_enabled).is_err());

        // Unknown field under [warp] is rejected.
        let unknown_warp = r#"
name = "acme"
net = "passt"
[opencode]
port = 4101
password = "pw"
[warp]
enabled = true
bogus = 1
"#;
        assert!(toml::from_str::<ProjectConfig>(unknown_warp).is_err());
    }
}
