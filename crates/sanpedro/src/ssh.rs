use crate::client::AgentClient;
use crate::config::{ProjectConfig, expand_tilde};
use crate::store::ProjectPaths;
use anyhow::{Context, Result, bail};
use sanpedro_proto::rpc::{ServerMessage, ServiceAction};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

const GUEST_SSH_STATE_DIR: &str = "/home/sanpedro/.local/state/sanpedro/ssh";
const GUEST_SSH_HOST_KEY: &str = "/home/sanpedro/.local/state/sanpedro/ssh/ssh_host_ed25519_key";
const GUEST_SSHD_CONFIG: &str = "/home/sanpedro/.local/state/sanpedro/ssh/sshd_config";
const GUEST_SSHD_PID: &str = "/home/sanpedro/.local/state/sanpedro/ssh/sshd.pid";
const GUEST_SSHD_LOG: &str = "/home/sanpedro/.local/state/sanpedro/sshd.log";
const GUEST_AUTHORIZED_KEYS: &str = "/home/sanpedro/.ssh/authorized_keys";

const ALLOWED_KEY_PREFIXES: &[&str] = &[
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
    "sk-ssh-ed25519@openssh.com ",
    "sk-ecdsa-sha2-nistp256@openssh.com ",
];

/// Validate a single SSH public key line (rejecting private keys, empty lines,
/// and embedded newlines).
pub fn validate_ssh_pubkey_line(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        bail!("SSH public key cannot be empty or a comment");
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        bail!("SSH public key must be a single line");
    }
    if trimmed.contains("PRIVATE KEY") {
        bail!("refusing private key input; pass a public key (*.pub) instead");
    }
    if !ALLOWED_KEY_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        bail!(
            "unsupported SSH public key format (expected ssh-ed25519, ssh-rsa, ecdsa-sha2-*, or sk-*)"
        );
    }
    let mut parts = trimmed.split_whitespace();
    let _algo = parts.next();
    let Some(blob) = parts.next() else {
        bail!("SSH public key is missing key data");
    };
    if blob.len() < 16 {
        bail!("SSH public key data looks truncated");
    }
    Ok(trimmed.to_string())
}

/// Parse an SSH public key argument, accepting either a file path (e.g.
/// `~/.ssh/id_ed25519.pub`) or a raw public key string.
pub fn parse_ssh_pubkey_input(raw: &str) -> Result<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.contains("PRIVATE KEY") {
        bail!("refusing private key input; pass a public key (*.pub) instead");
    }
    if ALLOWED_KEY_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return Ok(vec![validate_ssh_pubkey_line(trimmed)?]);
    }
    let path = expand_tilde(trimmed);
    if !path.is_file() {
        bail!(
            "'{raw}' is neither a recognized SSH public key nor an existing file (pass e.g. ~/.ssh/id_ed25519.pub)"
        );
    }
    let body = fs::read_to_string(&path)
        .with_context(|| format!("failed to read SSH public key file {}", path.display()))?;
    if body.contains("PRIVATE KEY") {
        bail!(
            "refusing {}: file contains a private key; pass the matching .pub file instead",
            path.display()
        );
    }
    let mut keys = Vec::new();
    for line in body.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        keys.push(validate_ssh_pubkey_line(l)?);
    }
    if keys.is_empty() {
        bail!("no SSH public keys found in {}", path.display());
    }
    Ok(keys)
}

/// Render a hardened unprivileged `sshd_config` for the guest user (`sanpedro`).
///
/// Running `sshd` unprivileged as `sanpedro` on a non-privileged port (`>= 1024`)
/// requires neither root nor systemd, persists host keys in persistent `home/`
/// across `rootfs` upgrades, and enforces pubkey-only authentication.
pub fn render_sshd_config(port: u16) -> String {
    format!(
        "\
# Managed by sanpedro; edit project.toml [ssh] instead.
Port {port}
ListenAddress 0.0.0.0
HostKey {GUEST_SSH_HOST_KEY}
PidFile {GUEST_SSHD_PID}
AuthorizedKeysFile {GUEST_AUTHORIZED_KEYS}
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin no
AllowUsers sanpedro
StrictModes yes
Subsystem sftp /usr/lib/ssh/sftp-server
"
    )
}

/// Render a ready-to-paste `~/.ssh/config` stanza for connecting from the host
/// (or VS Code Remote-SSH / Zed / rsync / scp).
pub fn render_ssh_client_config(proj: &ProjectConfig) -> String {
    format!(
        "\
Host sanpedro-{name}
    HostName 127.0.0.1
    Port {port}
    User sanpedro
    StrictHostKeyChecking accept-new
",
        name = proj.name,
        port = proj.ssh.port
    )
}

fn write_mode_0600(path: &Path, content: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("failed to write {}", path.display()))?;
    file.write_all(content.as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to chmod 0600 {}", path.display()))?;
    Ok(())
}

/// Ensure host-backed guest home directories have `StrictModes`-compatible
/// permissions, write `sshd_config`, and merge `proj.ssh.authorized_keys` into
/// `home/.ssh/authorized_keys` without dropping keys added directly inside the jail.
pub fn sync_ssh_host_files(proj: &ProjectConfig, paths: &ProjectPaths) -> Result<()> {
    if proj.ssh.port < 1024 {
        bail!(
            "ssh.port {} must be >= 1024 (unprivileged guest sshd cannot bind privileged ports)",
            proj.ssh.port
        );
    }

    // OpenSSH `StrictModes yes` refuses login if `$HOME` is group- or world-writable.
    if let Ok(meta) = fs::metadata(&paths.home) {
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            fs::set_permissions(&paths.home, fs::Permissions::from_mode(mode & !0o022))
                .with_context(|| {
                    format!(
                        "failed to tighten permissions on {} for sshd StrictModes",
                        paths.home.display()
                    )
                })?;
        }
    }

    let ssh_state_dir = paths.home.join(".local/state/sanpedro/ssh");
    fs::create_dir_all(&ssh_state_dir)
        .with_context(|| format!("failed to create {}", ssh_state_dir.display()))?;
    fs::set_permissions(&ssh_state_dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to chmod 0700 {}", ssh_state_dir.display()))?;

    let cfg_path = ssh_state_dir.join("sshd_config");
    write_mode_0600(&cfg_path, &render_sshd_config(proj.ssh.port))?;

    let dot_ssh = paths.home.join(".ssh");
    fs::create_dir_all(&dot_ssh)
        .with_context(|| format!("failed to create {}", dot_ssh.display()))?;
    fs::set_permissions(&dot_ssh, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to chmod 0700 {}", dot_ssh.display()))?;

    let auth_keys_path = dot_ssh.join("authorized_keys");
    let mut existing: Vec<String> = match fs::read_to_string(&auth_keys_path) {
        Ok(raw) => raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read {}", auth_keys_path.display()));
        }
    };

    let mut changed = !auth_keys_path.exists();
    for key in &proj.ssh.authorized_keys {
        let validated = validate_ssh_pubkey_line(key)?;
        if !existing.iter().any(|k| k == &validated) {
            existing.push(validated);
            changed = true;
        }
    }
    if changed {
        let mut body = existing.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        write_mode_0600(&auth_keys_path, &body)?;
    } else {
        fs::set_permissions(&auth_keys_path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to chmod 0600 {}", auth_keys_path.display()))?;
    }
    Ok(())
}

/// Remove a key from `home/.ssh/authorized_keys` if present (called by `ssh key-rm`).
pub fn remove_key_from_authorized_keys(paths: &ProjectPaths, key: &str) -> Result<()> {
    let auth_keys_path = paths.home.join(".ssh/authorized_keys");
    let Ok(raw) = fs::read_to_string(&auth_keys_path) else {
        return Ok(());
    };
    let remaining: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != key.trim())
        .collect();
    let mut body = remaining.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    write_mode_0600(&auth_keys_path, &body)
}

pub fn sshd_service_action(port: u16) -> ServiceAction {
    ServiceAction::Start {
        argv: vec![
            "/usr/bin/sshd".into(),
            "-D".into(),
            "-e".into(),
            "-f".into(),
            GUEST_SSHD_CONFIG.into(),
        ],
        cwd: "/workspace".into(),
        env: BTreeMap::new(),
        log_path: GUEST_SSHD_LOG.into(),
        port: Some(port),
    }
}

/// Ensure persistent ed25519 host key exists, sync `sshd_config` and
/// `authorized_keys`, and start the supervised `sshd` service inside the guest.
pub fn start_ssh_service(proj: &ProjectConfig, paths: &ProjectPaths) -> Result<()> {
    sync_ssh_host_files(proj, paths)?;

    let host_key = paths
        .home
        .join(".local/state/sanpedro/ssh/ssh_host_ed25519_key");
    if !host_key.is_file() {
        let client = AgentClient::connect_with_timeout(&paths.agent_sock, Duration::from_secs(10))?;
        let (code, stderr) = client.exec_quiet(
            vec![
                "/usr/bin/ssh-keygen".into(),
                "-q".into(),
                "-t".into(),
                "ed25519".into(),
                "-N".into(),
                String::new(),
                "-f".into(),
                GUEST_SSH_HOST_KEY.into(),
            ],
            Some(GUEST_SSH_STATE_DIR.into()),
            BTreeMap::new(),
        )?;
        if code != 0 {
            bail!(
                "failed to generate guest SSH host key (exit {code}): {}",
                stderr.trim()
            );
        }
    }

    let mut client = AgentClient::connect_with_timeout(&paths.agent_sock, Duration::from_secs(5))?;
    match client.service("sshd", sshd_service_action(proj.ssh.port))? {
        ServerMessage::ServiceReply { running: true, .. } => Ok(()),
        ServerMessage::ServiceReply { running: false, .. } => {
            bail!(
                "guest sshd service did not start (check `sanpedro {} logs sshd`)",
                proj.name
            )
        }
        ServerMessage::Error { message } => bail!("sshd start error: {message}"),
        other => bail!("unexpected sshd start reply: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        GlobalConfig, NetworkConfig, OpenCodeConfig, SshConfig, WindowConfig, YubiKeyConfig,
    };
    use sanpedro_proto::boot::{DisplayMode, NetMode};
    use tempfile::tempdir;

    fn sample_proj(port: u16, keys: Vec<String>) -> ProjectConfig {
        ProjectConfig {
            name: "acme".into(),
            cpus: 4,
            ram_mib: 8192,
            net: NetMode::Passt,
            display: DisplayMode::CrossDomain,
            clipboard: true,
            pipewire: true,
            workspace_path: String::new(),
            opencode: OpenCodeConfig {
                autostart: false,
                port: 4101,
                password: "pw".into(),
            },
            ssh: SshConfig {
                enabled: true,
                port,
                authorized_keys: keys,
            },
            proxy: crate::config::ProxyConfig::default(),
            notifications: crate::config::NotificationsConfig::default(),
            warp: crate::config::WarpConfig::default(),
            window: WindowConfig {
                class: "sanpedro-acme".into(),
                title_prefix: "[acme] ".into(),
            },
            yubikey: YubiKeyConfig::default(),
            network: NetworkConfig::default(),
            env: BTreeMap::new(),
            mounts: Vec::new(),
        }
    }

    #[test]
    fn validates_pubkeys_and_rejects_private_keys() {
        let good = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJMockKeyMaterialForTestingOnly user@host";
        assert_eq!(validate_ssh_pubkey_line(good).unwrap(), good);

        let dir = tempdir().unwrap();
        let pub_file = dir.path().join("id_ed25519.pub");
        fs::write(&pub_file, format!("# comment\n{good}\n")).unwrap();
        assert_eq!(
            parse_ssh_pubkey_input(pub_file.to_str().unwrap()).unwrap(),
            vec![good.to_string()]
        );

        let priv_file = dir.path().join("id_ed25519");
        fs::write(
            &priv_file,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(parse_ssh_pubkey_input(priv_file.to_str().unwrap()).is_err());
        assert!(validate_ssh_pubkey_line("-----BEGIN OPENSSH PRIVATE KEY-----").is_err());
        assert!(validate_ssh_pubkey_line("garbage-key").is_err());
    }

    #[test]
    fn sync_ssh_host_files_writes_hardened_config_and_merges_keys() {
        let dir = tempdir().unwrap();
        let global = GlobalConfig {
            data_dir: dir.path().display().to_string(),
            ..GlobalConfig::default()
        };
        let paths = ProjectPaths::for_project(&global, "acme", None);
        fs::create_dir_all(&paths.home).unwrap();
        // Simulate group-writable home that would violate StrictModes.
        fs::set_permissions(&paths.home, fs::Permissions::from_mode(0o775)).unwrap();

        let key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJMockKeyOne1111111111111111111 a@host";
        let key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJMockKeyTwo2222222222222222222 b@host";

        // Pre-populate one key inside guest home to prove merge preserves it.
        fs::create_dir_all(paths.home.join(".ssh")).unwrap();
        fs::write(paths.home.join(".ssh/authorized_keys"), format!("{key1}\n")).unwrap();

        let proj = sample_proj(2221, vec![key2.to_string()]);
        sync_ssh_host_files(&proj, &paths).unwrap();

        let home_mode = fs::metadata(&paths.home).unwrap().permissions().mode() & 0o777;
        assert_eq!(home_mode & 0o022, 0);

        let cfg =
            fs::read_to_string(paths.home.join(".local/state/sanpedro/ssh/sshd_config")).unwrap();
        assert!(cfg.contains("Port 2221"));
        assert!(cfg.contains("PasswordAuthentication no"));
        assert!(cfg.contains("PermitRootLogin no"));
        assert!(cfg.contains("StrictModes yes"));

        let auth = fs::read_to_string(paths.home.join(".ssh/authorized_keys")).unwrap();
        assert!(auth.contains(key1));
        assert!(auth.contains(key2));

        let client_cfg = render_ssh_client_config(&proj);
        assert!(client_cfg.contains("Host sanpedro-acme"));
        assert!(client_cfg.contains("Port 2221"));
    }

    #[test]
    fn rejects_privileged_ssh_port() {
        let dir = tempdir().unwrap();
        let global = GlobalConfig {
            data_dir: dir.path().display().to_string(),
            ..GlobalConfig::default()
        };
        let paths = ProjectPaths::for_project(&global, "acme", None);
        fs::create_dir_all(&paths.home).unwrap();

        let proj = sample_proj(22, vec![]);
        assert!(sync_ssh_host_files(&proj, &paths).is_err());
    }
}
