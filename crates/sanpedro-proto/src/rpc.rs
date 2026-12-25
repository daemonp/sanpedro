use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ServiceAction {
    Start {
        argv: Vec<String>,
        cwd: String,
        env: BTreeMap<String, String>,
        log_path: String,
        port: Option<u16>,
    },
    Stop,
    Status,
    Logs {
        tail_lines: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Ping,
    Status,
    Exec {
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        pty: Option<PtySize>,
    },
    Stdin {
        data_b64: String,
    },
    StdinEof,
    Resize {
        cols: u16,
        rows: u16,
    },
    Signal {
        signum: i32,
    },
    LaunchGui {
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        log_name: String,
    },
    Service {
        name: String,
        action: ServiceAction,
    },
    Shutdown {
        timeout_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobInfo {
    pub pid: u32,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub running: bool,
    pub pid: Option<u32>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Pong {
        uptime_secs: u64,
    },
    StatusReport {
        uptime_secs: u64,
        active_jobs: Vec<JobInfo>,
        services: Vec<ServiceStatus>,
        display_backend: String,
        display_ready: bool,
    },
    Stdout {
        data_b64: String,
    },
    Stderr {
        data_b64: String,
    },
    Exit {
        code: i32,
    },
    GuiLaunched {
        pid: u32,
        log_path: String,
    },
    ServiceReply {
        name: String,
        running: bool,
        pid: Option<u32>,
        port: Option<u16>,
        logs: Option<String>,
    },
    Ack,
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_messages_round_trip() {
        let client_msgs = vec![
            ClientMessage::Ping,
            ClientMessage::Status,
            ClientMessage::Exec {
                argv: vec!["/bin/bash".into(), "-l".into()],
                cwd: Some("/workspace".into()),
                env: BTreeMap::from([("TERM".into(), "xterm-256color".into())]),
                pty: Some(PtySize {
                    cols: 120,
                    rows: 40,
                }),
            },
            ClientMessage::Stdin {
                data_b64: "aGVsbG8K".into(),
            },
            ClientMessage::StdinEof,
            ClientMessage::Resize { cols: 80, rows: 24 },
            ClientMessage::Signal { signum: 2 },
            ClientMessage::LaunchGui {
                argv: vec!["chromium".into(), "--ozone-platform=wayland".into()],
                cwd: Some("/workspace".into()),
                env: BTreeMap::new(),
                log_name: "chromium".into(),
            },
            ClientMessage::Service {
                name: "opencode".into(),
                action: ServiceAction::Start {
                    argv: vec!["opencode".into(), "serve".into()],
                    cwd: "/workspace".into(),
                    env: BTreeMap::from([("OPENCODE_SERVER_PASSWORD".into(), "secret".into())]),
                    log_path: "/home/sanpedro/.local/state/sanpedro/opencode.log".into(),
                    port: Some(4101),
                },
            },
            ClientMessage::Service {
                name: "opencode".into(),
                action: ServiceAction::Logs { tail_lines: 50 },
            },
            ClientMessage::Shutdown { timeout_ms: 5000 },
        ];

        for msg in client_msgs {
            let s = serde_json::to_string(&msg).unwrap();
            let back: ClientMessage = serde_json::from_str(&s).unwrap();
            assert_eq!(back, msg);
        }

        let server_msgs = vec![
            ServerMessage::Pong { uptime_secs: 42 },
            ServerMessage::StatusReport {
                uptime_secs: 42,
                active_jobs: vec![JobInfo {
                    pid: 123,
                    command: "chromium".into(),
                }],
                services: vec![ServiceStatus {
                    name: "opencode".into(),
                    running: true,
                    pid: Some(456),
                    port: Some(4101),
                }],
                display_backend: "cross-domain".into(),
                display_ready: true,
            },
            ServerMessage::Stdout {
                data_b64: "b3V0".into(),
            },
            ServerMessage::Stderr {
                data_b64: "ZXJy".into(),
            },
            ServerMessage::Exit { code: 0 },
            ServerMessage::GuiLaunched {
                pid: 789,
                log_path: "/home/sanpedro/.local/state/sanpedro/chromium.log".into(),
            },
            ServerMessage::ServiceReply {
                name: "opencode".into(),
                running: true,
                pid: Some(456),
                port: Some(4101),
                logs: Some("listening\n".into()),
            },
            ServerMessage::Ack,
            ServerMessage::Error {
                message: "boom".into(),
            },
        ];

        for msg in server_msgs {
            let s = serde_json::to_string(&msg).unwrap();
            let back: ServerMessage = serde_json::from_str(&s).unwrap();
            assert_eq!(back, msg);
        }
    }
}
