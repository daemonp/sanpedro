use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CONTROL_VSOCK_PORT: u32 = 5000;
pub const WAYPIPE_VSOCK_PORT: u32 = 5001;
pub const FIDO_VSOCK_PORT: u32 = 5002;
pub const PROXY_VSOCK_PORT: u32 = 5003;
pub const NOTIFY_VSOCK_PORT: u32 = 5004;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisplayMode {
    CrossDomain,
    Waypipe,
    None,
}

impl DisplayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CrossDomain => "cross-domain",
            Self::Waypipe => "waypipe",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetMode {
    Tsi,
    Passt,
}

impl NetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tsi => "tsi",
            Self::Passt => "passt",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestMount {
    /// Separate virtiofs directory device mounted at `/mnt/sanpedro-mounts/<tag>` and bind-mounted to `guest`.
    VirtioFs {
        tag: String,
        guest: String,
        ro: bool,
    },
    /// File or directory inside `/mnt/sanpedro-shared/<rel_path>` bind-mounted to `guest`.
    SharedRel {
        rel_path: String,
        guest: String,
        ro: bool,
    },
    /// Single host file injected via `krun_fs_add_overlay_file` at `overlay_path` and RO bind-mounted to `guest`.
    OverlayFile { overlay_path: String, guest: String },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestNetConfig {
    pub iface: String,
    #[serde(default)]
    pub ipv4_cidr: Option<String>,
    #[serde(default)]
    pub ipv4_gateway: Option<String>,
    #[serde(default)]
    pub ipv6_cidr: Option<String>,
    #[serde(default)]
    pub ipv6_gateway: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootConfig {
    pub project_name: String,
    pub hostname: String,
    pub uid: u32,
    pub gid: u32,
    pub display: DisplayMode,
    pub net: NetMode,
    pub clipboard: bool,
    #[serde(default)]
    pub fido2: bool,
    #[serde(default)]
    pub opencode_port: Option<u16>,
    #[serde(default)]
    pub net_config: Option<GuestNetConfig>,
    #[serde(default)]
    pub pipewire: bool,
    #[serde(default)]
    pub socks5_proxy: bool,
    #[serde(default)]
    pub notifications: bool,
    #[serde(default)]
    pub warp_enabled: bool,
    pub title_prefix: String,
    pub nameservers: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub mounts: Vec<GuestMount>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_config_json_round_trip() {
        let cfg = BootConfig {
            project_name: "acme".into(),
            hostname: "sanpedro-acme".into(),
            uid: 1000,
            gid: 1000,
            display: DisplayMode::CrossDomain,
            net: NetMode::Tsi,
            clipboard: true,
            fido2: true,
            opencode_port: Some(4101),
            net_config: Some(GuestNetConfig {
                iface: "eth0".into(),
                ipv4_cidr: Some("10.0.2.15/24".into()),
                ipv4_gateway: Some("10.0.2.2".into()),
                ipv6_cidr: Some("fd00::15/64".into()),
                ipv6_gateway: Some("fd00::2".into()),
                mtu: Some(1420),
                enable_ipv6: true,
            }),
            pipewire: true,
            socks5_proxy: true,
            notifications: true,
            warp_enabled: true,
            title_prefix: "[acme] ".into(),
            nameservers: vec!["1.1.1.1".into(), "9.9.9.9".into()],
            env: BTreeMap::from([("EDITOR".into(), "nvim".into())]),
            mounts: vec![
                GuestMount::VirtioFs {
                    tag: "m0".into(),
                    guest: "/home/sanpedro/.agents/skills".into(),
                    ro: true,
                },
                GuestMount::SharedRel {
                    rel_path: "opencode/AGENTS.md".into(),
                    guest: "/home/sanpedro/.config/opencode/AGENTS.md".into(),
                    ro: true,
                },
                GuestMount::OverlayFile {
                    overlay_path: "/sanpedro-files/m1".into(),
                    guest: "/home/sanpedro/.gitconfig.shared".into(),
                },
            ],
        };

        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: BootConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cfg);

        // Legacy BootConfig JSON without new optional fields uses defaults.
        let mut legacy: serde_json::Value = serde_json::from_str(&json).unwrap();
        legacy.as_object_mut().unwrap().remove("fido2");
        legacy.as_object_mut().unwrap().remove("opencode_port");
        legacy.as_object_mut().unwrap().remove("net_config");
        legacy.as_object_mut().unwrap().remove("pipewire");
        legacy.as_object_mut().unwrap().remove("socks5_proxy");
        legacy.as_object_mut().unwrap().remove("notifications");
        legacy.as_object_mut().unwrap().remove("warp_enabled");
        let legacy_decoded: BootConfig = serde_json::from_value(legacy).unwrap();
        assert!(!legacy_decoded.fido2);
        assert_eq!(legacy_decoded.opencode_port, None);
        assert_eq!(legacy_decoded.net_config, None);
        assert!(!legacy_decoded.pipewire);
        assert!(!legacy_decoded.socks5_proxy);
        assert!(!legacy_decoded.notifications);
        assert!(!legacy_decoded.warp_enabled);
    }

    #[test]
    fn guest_net_config_defaults_optional_fields() {
        let cfg: GuestNetConfig = serde_json::from_str(r#"{"iface":"eth0"}"#).unwrap();
        assert_eq!(
            cfg,
            GuestNetConfig {
                iface: "eth0".into(),
                ipv4_cidr: None,
                ipv4_gateway: None,
                ipv6_cidr: None,
                ipv6_gateway: None,
                mtu: None,
                enable_ipv6: true,
            }
        );
    }
}
