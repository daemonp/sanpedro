use crate::config::ProjectConfig;
use crate::display::SidecarGuard;
use crate::krun_ffi::{COMPAT_NET_FEATURES, KRUN_TSI_HIJACK_INET, KrunLib};
use crate::store::ProjectPaths;
use anyhow::{Context, Result};
use sanpedro_proto::boot::{GuestNetConfig, NetMode};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const DEFAULT_PASST_IPV4_CIDR: &str = "10.0.2.15/24";
pub const DEFAULT_PASST_IPV4_GATEWAY: &str = "10.0.2.2";

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum NetBackend {
    Tsi,
    Passt {
        mac: [u8; 6],
        ipv4_cidr: String,
        ipv4_gateway: String,
        ipv6_cidr: Option<String>,
        ipv6_gateway: Option<String>,
        mtu: Option<u16>,
        ipv6: bool,
        outbound_if4: Option<String>,
        outbound_if6: Option<String>,
        dns: Vec<String>,
        tcp_forwards: Vec<String>,
        udp_forwards: Vec<String>,
    },
}

/// Stable locally administered unicast MAC (`02:xx:xx:xx:xx:xx`) per project.
pub fn deterministic_mac(project_name: &str) -> [u8; 6] {
    // FNV-1a 64-bit hash of the project name.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in project_name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let bytes = hash.to_le_bytes();
    let mut mac = [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]];
    // clear multicast bit, set locally administered bit
    mac[0] = (mac[0] & 0xfc) | 0x02;
    mac
}

/// Whether the host kernel allows binding an IPv6 loopback socket.
pub fn has_loopback_ipv6() -> bool {
    std::net::TcpListener::bind("[::1]:0").is_ok()
}

fn port_spec_contains(spec: &str, port: u16) -> bool {
    let mut included = false;
    for raw_item in spec.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let (negated, body) = match item.strip_prefix('~') {
            Some(rest) => (true, rest),
            None => (false, item),
        };
        let matched = if let Some((start_s, end_s)) = body.split_once('-') {
            match (start_s.parse::<u16>(), end_s.parse::<u16>()) {
                (Ok(start), Ok(end)) => start <= port && port <= end,
                _ => false,
            }
        } else {
            body.parse::<u16>().ok() == Some(port)
        };
        if matched {
            included = !negated;
        }
    }
    included
}

/// Whether a passt `-t` TCP forward spec targets `port` (either as guest port
/// or by claiming `port` on the host, or via `all`/`none`).
/// Handles `[hostaddr/]<ports>[:<guestports>]`, comma lists, and `a-b` ranges.
fn forward_targets_port(spec: &str, port: u16) -> bool {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return true;
    }
    if trimmed.eq_ignore_ascii_case("none") {
        return false;
    }
    // Strip optional binding-address prefix (`127.0.0.1/`, `::1/`, `[::1]/`).
    let ports = trimmed.rsplit_once('/').map_or(trimmed, |(_, ports)| ports);
    if let Some((host_ports, guest_ports)) = ports.rsplit_once(':') {
        port_spec_contains(guest_ports, port) || port_spec_contains(host_ports, port)
    } else {
        port_spec_contains(ports, port)
    }
}

fn forward_host_is_non_loopback(spec: &str) -> bool {
    let Some((host, _ports)) = spec.rsplit_once('/') else {
        // No host address means passt binds all interfaces.
        return true;
    };
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host == "*" {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !ip.is_loopback();
    }
    !host.eq_ignore_ascii_case("localhost")
}

/// Whether the effective OpenCode TCP forward(s) under `passt` expose the
/// server on a non-loopback host address. Under `passt` the default forwards
/// bind only host loopback, so `opencode pair` should default to `127.0.0.1`
/// unless the user configured a non-loopback forward for the OpenCode port.
/// Other net backends keep the historical LAN-IP default.
pub fn opencode_forward_is_non_loopback(proj: &ProjectConfig) -> bool {
    if proj.net != NetMode::Passt {
        return true;
    }
    let port = proj.opencode.port;
    if port == 0 {
        return false;
    }
    let matching: Vec<&String> = proj
        .network
        .tcp_forwards
        .iter()
        .filter(|spec| forward_targets_port(spec, port))
        .collect();
    if matching.is_empty() {
        // Default OpenCode forwards bind `127.0.0.1` (and optionally `::1`).
        return false;
    }
    matching
        .into_iter()
        .any(|spec| forward_host_is_non_loopback(spec))
}

pub fn resolve_net_backend(proj: &ProjectConfig) -> NetBackend {
    match proj.net {
        NetMode::Tsi => NetBackend::Tsi,
        NetMode::Passt => {
            let net = &proj.network;
            let mut tcp_forwards = net.tcp_forwards.clone();
            let ipv6_loopback = net.ipv6 && has_loopback_ipv6();
            let port = proj.opencode.port;
            if port > 0
                && !tcp_forwards
                    .iter()
                    .any(|spec| forward_targets_port(spec, port))
            {
                tcp_forwards.push(format!("127.0.0.1/{port}:{port}"));
                if ipv6_loopback {
                    tcp_forwards.push(format!("::1/{port}:{port}"));
                }
            }
            if proj.ssh.enabled
                && proj.ssh.port > 0
                && !tcp_forwards
                    .iter()
                    .any(|spec| forward_targets_port(spec, proj.ssh.port))
            {
                let ssh_port = proj.ssh.port;
                tcp_forwards.push(format!("127.0.0.1/{ssh_port}:{ssh_port}"));
                if ipv6_loopback {
                    tcp_forwards.push(format!("::1/{ssh_port}:{ssh_port}"));
                }
            }
            NetBackend::Passt {
                mac: deterministic_mac(&proj.name),
                ipv4_cidr: net
                    .ipv4_addr
                    .clone()
                    .unwrap_or_else(|| DEFAULT_PASST_IPV4_CIDR.to_string()),
                ipv4_gateway: net
                    .ipv4_gateway
                    .clone()
                    .unwrap_or_else(|| DEFAULT_PASST_IPV4_GATEWAY.to_string()),
                ipv6_cidr: net.ipv6_addr.clone(),
                ipv6_gateway: net.ipv6_gateway.clone(),
                mtu: net.mtu,
                ipv6: net.ipv6,
                outbound_if4: net.outbound_if4.clone(),
                outbound_if6: net.outbound_if6.clone(),
                dns: net.dns.clone(),
                tcp_forwards,
                udp_forwards: net.udp_forwards.clone(),
            }
        }
    }
}

pub fn build_guest_net_config(proj: &ProjectConfig) -> Option<GuestNetConfig> {
    match resolve_net_backend(proj) {
        NetBackend::Tsi => None,
        NetBackend::Passt {
            ipv4_cidr,
            ipv4_gateway,
            ipv6_cidr,
            ipv6_gateway,
            mtu,
            ipv6,
            ..
        } => Some(GuestNetConfig {
            iface: "eth0".into(),
            ipv4_cidr: Some(ipv4_cidr),
            ipv4_gateway: Some(ipv4_gateway),
            ipv6_cidr,
            ipv6_gateway,
            mtu,
            enable_ipv6: ipv6,
        }),
    }
}

pub fn build_passt_args(net: &NetBackend, sock_path: &Path, log_path: &Path) -> Vec<String> {
    let NetBackend::Passt {
        ipv4_cidr,
        ipv4_gateway,
        ipv6_cidr,
        ipv6_gateway,
        mtu,
        ipv6,
        outbound_if4,
        outbound_if6,
        dns,
        tcp_forwards,
        udp_forwards,
        ..
    } = net
    else {
        return Vec::new();
    };

    let mut args = vec![
        "-f".to_string(),
        "-q".to_string(),
        "-1".to_string(),
        "-s".to_string(),
        sock_path.to_string_lossy().into_owned(),
        "-l".to_string(),
        log_path.to_string_lossy().into_owned(),
        // `passt -a` takes ADDR[/PREFIXLEN] (verified against passt 2026_10_02).
        "-a".to_string(),
        ipv4_cidr.clone(),
        "-g".to_string(),
        ipv4_gateway.clone(),
    ];
    // `-a` and `-g` may each be specified up to twice (once per address family).
    if *ipv6 {
        if let Some(cidr) = ipv6_cidr {
            args.push("-a".to_string());
            args.push(cidr.clone());
        }
        if let Some(gateway) = ipv6_gateway {
            args.push("-g".to_string());
            args.push(gateway.clone());
        }
    }
    if let Some(mtu) = mtu {
        args.push("-m".to_string());
        args.push(mtu.to_string());
    }
    if !*ipv6 {
        args.push("-4".to_string());
    }
    if let Some(iface) = outbound_if4 {
        args.push("--outbound-if4".to_string());
        args.push(iface.clone());
    }
    if *ipv6 && let Some(iface) = outbound_if6 {
        args.push("--outbound-if6".to_string());
        args.push(iface.clone());
    }
    for server in dns {
        if !*ipv6 && server.parse::<std::net::Ipv6Addr>().is_ok() {
            continue;
        }
        args.push("-D".to_string());
        args.push(server.clone());
    }
    for spec in tcp_forwards {
        args.push("-t".to_string());
        args.push(spec.clone());
    }
    for spec in udp_forwards {
        args.push("-u".to_string());
        args.push(spec.clone());
    }
    args
}

pub fn start_passt_sidecar(
    net: &NetBackend,
    paths: &ProjectPaths,
    sidecar: &mut SidecarGuard,
) -> Result<()> {
    if matches!(net, NetBackend::Tsi) {
        return Ok(());
    }

    match fs::remove_file(&paths.passt_sock) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to remove stale passt socket {}",
                    paths.passt_sock.display()
                )
            });
        }
    }

    // Truncate any previous run's log so startup diagnostics only reflect this attempt.
    fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&paths.passt_log)
        .with_context(|| format!("failed to create passt log {}", paths.passt_log.display()))?;

    let args = build_passt_args(net, &paths.passt_sock, &paths.passt_log);
    let child = Command::new("passt")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to spawn `passt` (install via `sudo pacman -S passt`)")?;

    // Own the child before waiting so a timeout or later error cannot detach it.
    sidecar.push(child, paths.passt_sock.clone());

    if let Err(err) =
        sidecar.wait_for_socket(&paths.passt_sock, "host `passt`", Duration::from_secs(5))
    {
        let tail = fs::read_to_string(&paths.passt_log)
            .ok()
            .map(|log| {
                let lines: Vec<&str> = log.lines().collect();
                let start = lines.len().saturating_sub(20);
                lines[start..].join("\n")
            })
            .filter(|tail| !tail.trim().is_empty());
        return Err(match tail {
            Some(tail) => err.context(format!(
                "host `passt` log ({}):\n{tail}",
                paths.passt_log.display()
            )),
            None => err,
        });
    }

    // `run_dir` is 0700 owned by the host user; 0600 keeps the socket private.
    // The userns `__vm-krun` child (namespace root) opens it via
    // CAP_DAC_OVERRIDE over the mapped host_uid:host_gid owner.
    fs::set_permissions(&paths.passt_sock, fs::Permissions::from_mode(0o600)).with_context(
        || {
            format!(
                "failed to chmod passt socket {} to 0600",
                paths.passt_sock.display()
            )
        },
    )?;
    Ok(())
}

impl NetBackend {
    /// Configures the `libkrun` vsock/network devices. Must be called BEFORE `krun_add_vsock_port2`.
    pub fn configure_krun(&self, krun: &KrunLib, ctx_id: u32, paths: &ProjectPaths) -> Result<()> {
        match self {
            NetBackend::Tsi => {
                krun.disable_implicit_vsock(ctx_id)?;
                krun.add_vsock(ctx_id, KRUN_TSI_HIJACK_INET)?;
                Ok(())
            }
            NetBackend::Passt { mac, .. } => {
                krun.disable_implicit_vsock(ctx_id)?;
                krun.add_vsock(ctx_id, 0)?;
                krun.add_net_unixstream(
                    ctx_id,
                    Some(&paths.passt_sock),
                    -1,
                    mac,
                    COMPAT_NET_FEATURES,
                    0,
                )?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{NetworkConfig, OpenCodeConfig, ProjectConfig, WindowConfig};
    use sanpedro_proto::boot::{DisplayMode, NetMode};
    use std::collections::BTreeMap;

    fn sample_project(net: NetMode) -> ProjectConfig {
        ProjectConfig {
            name: "acme".into(),
            cpus: 4,
            ram_mib: 8192,
            net,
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
        }
    }

    fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
        args.windows(2).any(|w| w[0] == flag && w[1] == value)
    }

    #[test]
    fn deterministic_mac_is_stable_unicast_and_distinct() {
        let m1 = deterministic_mac("acme");
        let m2 = deterministic_mac("acme");
        let m3 = deterministic_mac("globex");

        assert_eq!(m1, m2);
        assert_ne!(m1, m3);
        // locally administered (bit 1 set) and unicast (bit 0 clear)
        assert_eq!(m1[0] & 0b0000_0011, 0b0000_0010);
        assert_eq!(m3[0] & 0b0000_0011, 0b0000_0010);
    }

    #[test]
    fn resolves_tsi_and_passt_defaults() {
        assert_eq!(
            resolve_net_backend(&sample_project(NetMode::Tsi)),
            NetBackend::Tsi
        );
        let NetBackend::Passt {
            mac,
            ipv4_cidr,
            ipv4_gateway,
            ipv6: true,
            tcp_forwards,
            ..
        } = resolve_net_backend(&sample_project(NetMode::Passt))
        else {
            panic!("expected passt backend");
        };
        assert_eq!(mac, deterministic_mac("acme"));
        assert_eq!(ipv4_cidr, DEFAULT_PASST_IPV4_CIDR);
        assert_eq!(ipv4_gateway, DEFAULT_PASST_IPV4_GATEWAY);
        let mut expected = vec!["127.0.0.1/4101:4101".to_string()];
        if has_loopback_ipv6() {
            expected.push("::1/4101:4101".to_string());
        }
        assert_eq!(tcp_forwards, expected);
    }

    #[test]
    fn build_passt_args_default_dual_stack() {
        let backend = resolve_net_backend(&sample_project(NetMode::Passt));
        let args = build_passt_args(
            &backend,
            Path::new("/run/sanpedro/passt.sock"),
            Path::new("/run/sanpedro/passt.log"),
        );

        for flag in ["-f", "-q", "-1", "-s", "-l"] {
            assert!(args.iter().any(|a| a == flag), "missing {flag}: {args:?}");
        }
        assert!(has_pair(&args, "-s", "/run/sanpedro/passt.sock"));
        assert!(has_pair(&args, "-l", "/run/sanpedro/passt.log"));
        assert!(has_pair(&args, "-a", "10.0.2.15/24"));
        assert!(has_pair(&args, "-g", "10.0.2.2"));
        assert!(has_pair(&args, "-t", "127.0.0.1/4101:4101"));
        assert_eq!(has_pair(&args, "-t", "::1/4101:4101"), has_loopback_ipv6());
        assert!(!args.iter().any(|a| a == "-4"));
    }

    #[test]
    fn build_passt_args_ipv6_false_adds_dash_4_and_strips_ipv6() {
        let mut proj = sample_project(NetMode::Passt);
        proj.network = NetworkConfig {
            ipv6_addr: Some("fd00:c10::2/64".into()),
            ipv6_gateway: Some("fd00:c10::1".into()),
            ipv6: false,
            outbound_if6: Some("wg0".into()),
            dns: vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()],
            ..NetworkConfig::default()
        };
        let backend = resolve_net_backend(&proj);
        let args = build_passt_args(
            &backend,
            Path::new("/run/passt.sock"),
            Path::new("/run/passt.log"),
        );

        assert!(args.iter().any(|a| a == "-4"));
        assert!(has_pair(&args, "-a", "10.0.2.15/24"));
        assert!(has_pair(&args, "-g", "10.0.2.2"));
        assert!(!has_pair(&args, "-a", "fd00:c10::2/64"));
        assert!(!has_pair(&args, "-g", "fd00:c10::1"));
        assert!(!args.iter().any(|a| a == "--outbound-if6"));
        assert!(has_pair(&args, "-D", "1.1.1.1"));
        assert!(!has_pair(&args, "-D", "2606:4700:4700::1111"));
        assert!(has_pair(&args, "-t", "127.0.0.1/4101:4101"));
        assert!(!has_pair(&args, "-t", "::1/4101:4101"));
    }

    #[test]
    fn build_passt_args_explicit_overrides_pass_through_verbatim() {
        let mut proj = sample_project(NetMode::Passt);
        proj.network = NetworkConfig {
            ipv4_addr: Some("10.42.0.15/24".into()),
            ipv4_gateway: Some("10.42.0.2".into()),
            ipv6_addr: Some("fd00:c10::2/64".into()),
            ipv6_gateway: Some("fd00:c10::1".into()),
            mtu: Some(1420),
            ipv6: true,
            outbound_if4: Some("wg0".into()),
            outbound_if6: Some("wg0".into()),
            dns: vec!["1.1.1.1".into(), "9.9.9.9".into()],
            tcp_forwards: vec!["127.0.0.1/8080:8080".into()],
            udp_forwards: vec!["127.0.0.1/51820:51820".into()],
        };
        let backend = resolve_net_backend(&proj);
        let args = build_passt_args(
            &backend,
            Path::new("/run/passt.sock"),
            Path::new("/run/passt.log"),
        );

        assert!(has_pair(&args, "-a", "10.42.0.15/24"));
        assert!(has_pair(&args, "-a", "fd00:c10::2/64"));
        assert!(has_pair(&args, "-g", "10.42.0.2"));
        assert!(has_pair(&args, "-g", "fd00:c10::1"));
        assert!(has_pair(&args, "-m", "1420"));
        assert!(has_pair(&args, "--outbound-if4", "wg0"));
        assert!(has_pair(&args, "--outbound-if6", "wg0"));
        assert!(has_pair(&args, "-D", "1.1.1.1"));
        assert!(has_pair(&args, "-D", "9.9.9.9"));
        assert!(has_pair(&args, "-t", "127.0.0.1/8080:8080"));
        assert!(has_pair(&args, "-u", "127.0.0.1/51820:51820"));
        // Custom forwards for other ports do not suppress the OpenCode default.
        assert!(has_pair(&args, "-t", "127.0.0.1/4101:4101"));
        assert_eq!(has_pair(&args, "-t", "::1/4101:4101"), has_loopback_ipv6());
        assert!(!args.iter().any(|a| a == "-4"));
    }

    #[test]
    fn custom_tcp_forwards_preserve_opencode_forward_without_duplicating() {
        let mut proj = sample_project(NetMode::Passt);
        proj.network.tcp_forwards = vec!["127.0.0.1/8080:8080".into()];
        let NetBackend::Passt { tcp_forwards, .. } = resolve_net_backend(&proj) else {
            panic!("expected passt backend");
        };
        assert!(tcp_forwards.contains(&"127.0.0.1/8080:8080".to_string()));
        let opencode_forwards: Vec<&str> = tcp_forwards
            .iter()
            .filter(|spec| forward_targets_port(spec, proj.opencode.port))
            .map(String::as_str)
            .collect();
        let mut expected = vec!["127.0.0.1/4101:4101"];
        if has_loopback_ipv6() {
            expected.push("::1/4101:4101");
        }
        assert_eq!(opencode_forwards, expected);

        for explicit in [
            "127.0.0.1/4101:4101",
            "0.0.0.0/4101:4101",
            "4101",
            "::1/4101:4101",
        ] {
            proj.network.tcp_forwards = vec![explicit.to_string()];
            let NetBackend::Passt { tcp_forwards, .. } = resolve_net_backend(&proj) else {
                panic!("expected passt backend");
            };
            assert_eq!(tcp_forwards, vec![explicit.to_string()]);
        }

        // Enabled SSH adds loopback forward for ssh.port; disabled SSH does not.
        let mut ssh_proj = sample_project(NetMode::Passt);
        ssh_proj.ssh.port = 2221;
        ssh_proj.ssh.enabled = false;
        let NetBackend::Passt { tcp_forwards, .. } = resolve_net_backend(&ssh_proj) else {
            panic!("expected passt backend");
        };
        assert!(!tcp_forwards.iter().any(|f| f.contains("2221")));

        ssh_proj.ssh.enabled = true;
        let NetBackend::Passt { tcp_forwards, .. } = resolve_net_backend(&ssh_proj) else {
            panic!("expected passt backend");
        };
        assert!(tcp_forwards.iter().any(|f| f == "127.0.0.1/2221:2221"));
    }

    #[test]
    fn opencode_forward_is_non_loopback_checks_effective_bind_address() {
        // Non-passt backends have no loopback-only forward restriction.
        assert!(opencode_forward_is_non_loopback(&sample_project(
            NetMode::Tsi
        )));

        // Default passt forwards bind loopback only.
        assert!(!opencode_forward_is_non_loopback(&sample_project(
            NetMode::Passt
        )));

        let mut proj = sample_project(NetMode::Passt);
        proj.network.tcp_forwards = vec!["127.0.0.1/8080:8080".into()];
        assert!(!opencode_forward_is_non_loopback(&proj));

        for (spec, expected) in [
            ("127.0.0.1/4101:4101", false),
            ("::1/4101:4101", false),
            ("[::1]/4101:4101", false),
            ("localhost/4101:4101", false),
            ("0.0.0.0/4101:4101", true),
            ("0.0.0.0/4100-4110", true),
            ("0.0.0.0/4100,4101,4102", true),
            ("127.0.0.1/4100-4110", false),
            ("none", false),
            ("all", true),
            ("[::]/4101:4101", true),
            ("192.168.1.10/4101:4101", true),
            ("4101", true),
            ("4101:4101", true),
        ] {
            proj.network.tcp_forwards = vec![spec.to_string()];
            assert_eq!(
                opencode_forward_is_non_loopback(&proj),
                expected,
                "spec {spec}"
            );
        }
    }

    #[test]
    fn build_guest_net_config_for_tsi_and_passt() {
        assert_eq!(build_guest_net_config(&sample_project(NetMode::Tsi)), None);

        let passt = build_guest_net_config(&sample_project(NetMode::Passt)).expect("passt config");
        assert_eq!(passt.iface, "eth0");
        assert_eq!(passt.ipv4_cidr.as_deref(), Some(DEFAULT_PASST_IPV4_CIDR));
        assert_eq!(
            passt.ipv4_gateway.as_deref(),
            Some(DEFAULT_PASST_IPV4_GATEWAY)
        );
        assert_eq!(passt.ipv6_cidr, None);
        assert_eq!(passt.ipv6_gateway, None);
        assert_eq!(passt.mtu, None);
        assert!(passt.enable_ipv6);

        let mut proj = sample_project(NetMode::Passt);
        proj.network = NetworkConfig {
            ipv4_addr: Some("10.42.0.15/24".into()),
            ipv4_gateway: Some("10.42.0.2".into()),
            ipv6_addr: Some("fd00:c10::2/64".into()),
            ipv6_gateway: Some("fd00:c10::1".into()),
            mtu: Some(1420),
            ipv6: false,
            ..NetworkConfig::default()
        };
        let passt = build_guest_net_config(&proj).expect("passt config");
        assert_eq!(passt.ipv4_cidr.as_deref(), Some("10.42.0.15/24"));
        assert_eq!(passt.ipv4_gateway.as_deref(), Some("10.42.0.2"));
        assert_eq!(passt.ipv6_cidr.as_deref(), Some("fd00:c10::2/64"));
        assert_eq!(passt.ipv6_gateway.as_deref(), Some("fd00:c10::1"));
        assert_eq!(passt.mtu, Some(1420));
        assert!(!passt.enable_ipv6);
    }
}
