use crate::client::AgentClient;
use crate::config::ProjectConfig;
use crate::store::ProjectPaths;
use anyhow::{Result, bail};
use sanpedro_proto::boot::NetMode;
use sanpedro_proto::rpc::{ServerMessage, ServiceAction};
use std::collections::BTreeMap;
use std::time::Duration;

pub const GUEST_WARP_SERVICE: &str = "warp";
pub const GUEST_WARP_BIN: &str = "/usr/bin/warp-svc";
pub const GUEST_WARP_CLI: &str = "/usr/bin/warp-cli";
pub const GUEST_WARP_LOG: &str = "/home/sanpedro/.local/state/sanpedro/warp.log";

/// Allow headroom for starting system D-Bus (up to 3s) plus spawning `warp-svc`.
const WARP_START_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound for `warp-cli status` inside `sanpedro <jail> warp status`.
const WARP_STATUS_CLI_TIMEOUT: Duration = Duration::from_secs(5);

pub fn warp_service_action() -> ServiceAction {
    ServiceAction::Start {
        argv: vec![GUEST_WARP_BIN.into()],
        cwd: "/".into(),
        env: BTreeMap::new(),
        log_path: GUEST_WARP_LOG.into(),
        port: None,
    }
}

pub fn warp_cli_argv(args: &[String]) -> Vec<String> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(GUEST_WARP_CLI.to_string());
    argv.extend(args.iter().cloned());
    argv
}

pub fn require_warp_enabled(proj: &ProjectConfig, paths: &ProjectPaths) -> Result<()> {
    if !proj.warp.enabled {
        bail!(
            "Cloudflare WARP is disabled for '{}'; set `[warp] enabled = true` (and `net = \"passt\"`) in {} (or run `sanpedro {} edit`)",
            proj.name,
            paths.config_file.display(),
            proj.name
        );
    }
    if proj.net != NetMode::Passt {
        bail!(
            "Cloudflare WARP requires `net = \"passt\"` for '{}'; update {} and restart",
            proj.name,
            paths.config_file.display()
        );
    }
    Ok(())
}

/// Start the supervised guest `warp-svc` service (and system D-Bus if needed).
pub fn start_warp_service(proj: &ProjectConfig, paths: &ProjectPaths) -> Result<Option<u32>> {
    require_warp_enabled(proj, paths)?;

    let mut client = AgentClient::connect_with_timeout(&paths.agent_sock, WARP_START_TIMEOUT)?;
    match client.service(GUEST_WARP_SERVICE, warp_service_action())? {
        ServerMessage::ServiceReply {
            running: true, pid, ..
        } => Ok(pid),
        ServerMessage::ServiceReply { running: false, .. } => {
            bail!(
                "guest warp service did not start (check `sanpedro {} logs warp`)",
                proj.name
            )
        }
        ServerMessage::Error { message } => bail!("warp start error: {message}"),
        other => bail!("unexpected warp start reply: {other:?}"),
    }
}

/// Run `warp-cli status` inside a running jail and return `(exit_code, stdout, stderr)`.
pub fn query_warp_cli_status(paths: &ProjectPaths) -> Result<(i32, String, String)> {
    let client = AgentClient::connect_with_timeout(&paths.agent_sock, WARP_STATUS_CLI_TIMEOUT)?;
    client.exec_capture(
        vec![GUEST_WARP_CLI.into(), "status".into()],
        Some("/workspace".into()),
        BTreeMap::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        GlobalConfig, NetworkConfig, OpenCodeConfig, ProxyConfig, SshConfig, WarpConfig,
        WindowConfig, YubiKeyConfig,
    };
    use sanpedro_proto::boot::DisplayMode;
    use tempfile::tempdir;

    fn sample_proj(net: NetMode, warp: WarpConfig) -> ProjectConfig {
        ProjectConfig {
            name: "corp".into(),
            cpus: 4,
            ram_mib: 8192,
            net,
            display: DisplayMode::CrossDomain,
            clipboard: true,
            pipewire: true,
            workspace_path: String::new(),
            opencode: OpenCodeConfig {
                autostart: false,
                port: 4101,
                password: "pw".into(),
            },
            ssh: SshConfig::default(),
            proxy: ProxyConfig::default(),
            notifications: crate::config::NotificationsConfig::default(),
            warp,
            window: WindowConfig {
                class: "sanpedro-corp".into(),
                title_prefix: "[corp] ".into(),
            },
            yubikey: YubiKeyConfig::default(),
            network: NetworkConfig::default(),
            env: BTreeMap::new(),
            mounts: Vec::new(),
        }
    }

    #[test]
    fn builds_warp_service_and_cli_argv() {
        assert_eq!(
            warp_service_action(),
            ServiceAction::Start {
                argv: vec!["/usr/bin/warp-svc".into()],
                cwd: "/".into(),
                env: BTreeMap::new(),
                log_path: "/home/sanpedro/.local/state/sanpedro/warp.log".into(),
                port: None,
            }
        );
        assert_eq!(
            warp_cli_argv(&["registration".into(), "new".into(), "acme".into()]),
            vec!["/usr/bin/warp-cli", "registration", "new", "acme"]
        );
        assert_eq!(warp_cli_argv(&[]), vec!["/usr/bin/warp-cli"]);
    }

    #[test]
    fn require_warp_enabled_checks_flag_and_passt_net() {
        let dir = tempdir().unwrap();
        let global = GlobalConfig {
            data_dir: dir.path().display().to_string(),
            ..GlobalConfig::default()
        };
        let paths = ProjectPaths::for_project(&global, "corp", None);

        let disabled = sample_proj(NetMode::Passt, WarpConfig::default());
        assert!(require_warp_enabled(&disabled, &paths).is_err());

        let wrong_net = sample_proj(
            NetMode::Tsi,
            WarpConfig {
                enabled: true,
                autostart: false,
            },
        );
        assert!(require_warp_enabled(&wrong_net, &paths).is_err());

        let valid = sample_proj(
            NetMode::Passt,
            WarpConfig {
                enabled: true,
                autostart: false,
            },
        );
        assert!(require_warp_enabled(&valid, &paths).is_ok());
    }
}
