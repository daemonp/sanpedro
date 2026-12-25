use clap::{Parser, Subcommand};
use std::time::Duration;

/// Bound for short control-plane RPCs (`status`, `LaunchGui`, OpenCode stop/status/logs).
const CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(2);

/// `opencode serve` can take longer than a ping to acknowledge Start.
const OPENCODE_START_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Parser)]
#[command(
    name = "sanpedro",
    version,
    about = "Isolated libkrun consulting workspaces"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum ImageCommand {
    /// Build or rebuild the immutable Arch base rootfs
    Build,
}

#[derive(Debug, Subcommand)]
pub enum KernelCommand {
    /// Build the custom microVM kernel with UHID/HIDRAW support for shared YubiKey FIDO2
    Build,
}

#[derive(Debug, Subcommand)]
pub enum OpenCodeAction {
    /// Start headless `opencode serve` in /workspace
    Start,
    /// Stop headless `opencode serve`
    Stop,
    /// Show headless `opencode serve` status and connection URL
    Status,
    /// Print recent `opencode serve` logs
    Logs {
        #[arg(long, default_value_t = 100)]
        lines: usize,
    },
    /// Attach host OpenCode CLI to the project's authenticated server
    Attach,
    /// Launch OpenCode Desktop as a native Hyprland Wayland window (auto-starts VM)
    Desktop {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Print a one-time pairing link mapped to the project's OpenCode port
    Pair {
        /// Use an external HTTP(S) server URL in pairing links
        #[arg(long)]
        url: Option<String>,
        /// Pair through OpenTunnel remote access (passes --remote to `opencode pair`)
        #[arg(long)]
        remote: bool,
        /// Accept enabling remote access without a terminal prompt
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum AutostartAction {
    /// List guest `.desktop` autostart entries for this project
    List,
    /// Enable autostart for `chromium`, `ghostty`, `opencode-desktop`, or a path to a `.desktop` file
    Enable {
        target: String,
        /// Optional URL (for `chromium`) or command arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Disable autostart for `chromium`, `ghostty`, `opencode-desktop`, or a `.desktop` filename
    Disable { target: String },
}

#[derive(Debug, Subcommand)]
pub enum DesktopAction {
    /// Install host `~/.local/share/applications/` launchers for Chromium, Ghostty, and OpenCode Desktop
    Install,
    /// Remove host launcher `.desktop` files for this project
    Remove,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage the base Arch guest rootfs image
    Image {
        #[command(subcommand)]
        action: ImageCommand,
    },
    /// Manage the custom microVM kernel (enables UHID/HIDRAW YubiKey FIDO2)
    Kernel {
        #[command(subcommand)]
        action: KernelCommand,
    },
    /// Create a new isolated client workspace
    Init {
        name: String,
        #[arg(long)]
        workspace: Option<String>,
    },
    /// List configured projects, running state, backends, and OpenCode port
    List,
    /// Detailed status for one or all projects
    Status { name: Option<String> },
    /// Boot a client microVM (detached by default)
    Start {
        name: String,
        #[arg(long)]
        foreground: bool,
    },
    /// Gracefully shut down a running client microVM
    Stop {
        name: String,
        #[arg(long)]
        force: bool,
    },
    /// Open an interactive PTY shell inside /workspace (auto-starts VM)
    Shell { name: String },
    /// Execute a command inside the client microVM (auto-starts VM)
    Exec {
        name: String,
        #[arg(long)]
        cwd: Option<String>,
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },
    /// Launch Chromium as a native Hyprland Wayland window (auto-starts VM)
    Chrome { name: String, url: Option<String> },
    /// Launch Ghostty terminal as a native Hyprland Wayland window (auto-starts VM)
    #[command(alias = "ghostty")]
    Term {
        name: String,
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Launch OpenCode Desktop as a native Hyprland Wayland window (auto-starts VM)
    OpencodeDesktop {
        name: String,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Manage guest XDG `.desktop` autostart entries (run on VM boot)
    Autostart {
        name: String,
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Install or remove host `.desktop` launcher entries for this project
    Desktop {
        name: String,
        #[command(subcommand)]
        action: DesktopAction,
    },
    /// Manage headless `opencode serve` or run interactive `opencode` in /workspace
    Opencode {
        name: String,
        #[command(subcommand)]
        action: Option<OpenCodeAction>,
    },
    /// Run Claude Code (`claude`) inside /workspace (auto-starts VM)
    // Help is disabled so `sanpedro claude <name> --help` reaches the guest binary.
    #[command(disable_help_flag = true)]
    Claude {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run Antigravity CLI (`agy`) inside /workspace (auto-starts VM)
    // Help is disabled so `sanpedro agy <name> --help` reaches the guest binary.
    #[command(disable_help_flag = true)]
    Agy {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run GitHub CLI (`gh`) inside /workspace (auto-starts VM)
    // Help is disabled so `sanpedro gh <name> --help` reaches the guest binary.
    #[command(disable_help_flag = true)]
    Gh {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Replace rootfs/ with a fresh snapshot of base/, preserving home/ and workspace/
    Upgrade { name: String },
    /// Reclaim stale rootfs.prev / staging trees and dangling Podman images
    Gc {
        /// Show what would be removed without deleting anything
        #[arg(long)]
        dry_run: bool,
        /// Skip pruning dangling Podman images
        #[arg(long)]
        no_podman: bool,
    },
    /// Remove a project (requires confirmation before deleting home/ and workspace/)
    Rm {
        name: String,
        #[arg(long)]
        yes: bool,
    },
    /// Internal detached VM launcher entrypoint
    #[command(name = "__vm-run", hide = true)]
    VmRun { name: String },
    /// Internal entrypoint that runs a command inside the passthrough user namespace
    #[command(name = "__userns-exec", hide = true)]
    UsernsExec {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Internal entrypoint that runs libkrun inside the passthrough user namespace
    #[command(name = "__vm-krun", hide = true)]
    VmKrun {
        name: String,
        #[arg(long)]
        foreground: bool,
        #[arg(long)]
        host_uid: u32,
        #[arg(long)]
        host_gid: u32,
        #[arg(long)]
        fido2: bool,
    },
}

/// How a command opens the guest agent socket.
///
/// Control RPCs are bounded so a silent peer cannot hang `status` or a GUI
/// launch. Interactive and streaming sessions have no timeout: a short read
/// timeout would cut a quiet shell, `exec`, or coding-agent stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionConnect {
    Control(Duration),
    Interactive,
}

/// Socket policy for guest-agent RPCs. `None` means this command does not
/// open the agent socket.
pub fn session_connect(command: &Command) -> Option<SessionConnect> {
    match command {
        Command::Status { .. }
        | Command::Chrome { .. }
        | Command::Term { .. }
        | Command::OpencodeDesktop { .. } => Some(SessionConnect::Control(CONTROL_RPC_TIMEOUT)),
        Command::Opencode { action, .. } => Some(opencode_session(action)),
        Command::Shell { .. }
        | Command::Exec { .. }
        | Command::Claude { .. }
        | Command::Agy { .. }
        | Command::Gh { .. } => Some(SessionConnect::Interactive),
        Command::Image { .. }
        | Command::Kernel { .. }
        | Command::Init { .. }
        | Command::List
        | Command::Start { .. }
        | Command::Stop { .. }
        | Command::Autostart { .. }
        | Command::Desktop { .. }
        | Command::Upgrade { .. }
        | Command::Gc { .. }
        | Command::Rm { .. }
        | Command::VmRun { .. }
        | Command::UsernsExec { .. }
        | Command::VmKrun { .. } => None,
    }
}

fn opencode_session(action: &Option<OpenCodeAction>) -> SessionConnect {
    match action {
        Some(OpenCodeAction::Start | OpenCodeAction::Attach) => {
            SessionConnect::Control(OPENCODE_START_TIMEOUT)
        }
        Some(
            OpenCodeAction::Stop
            | OpenCodeAction::Status
            | OpenCodeAction::Logs { .. }
            | OpenCodeAction::Desktop { .. },
        ) => SessionConnect::Control(CONTROL_RPC_TIMEOUT),
        Some(OpenCodeAction::Pair { .. }) | None => SessionConnect::Interactive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_all_spec_subcommands() {
        let cases: &[&[&str]] = &[
            &["sanpedro", "image", "build"],
            &["sanpedro", "kernel", "build"],
            &["sanpedro", "init", "acme"],
            &["sanpedro", "init", "acme", "--workspace", "/tmp/ws"],
            &["sanpedro", "list"],
            &["sanpedro", "status"],
            &["sanpedro", "status", "acme"],
            &["sanpedro", "start", "acme"],
            &["sanpedro", "start", "acme", "--foreground"],
            &["sanpedro", "stop", "acme"],
            &["sanpedro", "stop", "acme", "--force"],
            &["sanpedro", "shell", "acme"],
            &["sanpedro", "exec", "acme", "--", "ls", "-la"],
            &["sanpedro", "chrome", "acme"],
            &["sanpedro", "chrome", "acme", "https://example.com"],
            &["sanpedro", "term", "acme"],
            &["sanpedro", "ghostty", "acme", "--", "top"],
            &["sanpedro", "opencode-desktop", "acme"],
            &["sanpedro", "autostart", "acme", "list"],
            &["sanpedro", "autostart", "acme", "enable", "chromium"],
            &["sanpedro", "autostart", "acme", "enable", "ghostty"],
            &[
                "sanpedro",
                "autostart",
                "acme",
                "enable",
                "opencode-desktop",
            ],
            &["sanpedro", "autostart", "acme", "disable", "chromium"],
            &[
                "sanpedro",
                "autostart",
                "acme",
                "disable",
                "opencode-desktop",
            ],
            &["sanpedro", "desktop", "acme", "install"],
            &["sanpedro", "desktop", "acme", "remove"],
            &["sanpedro", "opencode", "acme"],
            &["sanpedro", "opencode", "acme", "start"],
            &["sanpedro", "opencode", "acme", "stop"],
            &["sanpedro", "opencode", "acme", "status"],
            &["sanpedro", "opencode", "acme", "logs"],
            &["sanpedro", "opencode", "acme", "attach"],
            &["sanpedro", "opencode", "acme", "desktop"],
            &["sanpedro", "opencode", "acme", "pair"],
            &[
                "sanpedro",
                "opencode",
                "acme",
                "pair",
                "--url",
                "https://oc.example.com",
            ],
            &["sanpedro", "opencode", "acme", "pair", "--remote", "--yes"],
            &["sanpedro", "claude", "acme", "--version"],
            &["sanpedro", "agy", "acme", "--help"],
            &["sanpedro", "gh", "acme", "auth", "status"],
            &["sanpedro", "upgrade", "acme"],
            &["sanpedro", "gc"],
            &["sanpedro", "gc", "--dry-run", "--no-podman"],
            &["sanpedro", "rm", "acme"],
            &["sanpedro", "rm", "acme", "--yes"],
            &["sanpedro", "__vm-run", "acme"],
            &["sanpedro", "__userns-exec", "--", "tar", "-xpf", "-"],
            &["sanpedro", "__userns-exec", "--", "bash", "-c", "exit 0"],
            &[
                "sanpedro",
                "__vm-krun",
                "acme",
                "--host-uid",
                "1000",
                "--host-gid",
                "1000",
            ],
            &[
                "sanpedro",
                "__vm-krun",
                "acme",
                "--foreground",
                "--fido2",
                "--host-uid",
                "1000",
                "--host-gid",
                "1000",
            ],
        ];

        for args in cases {
            Cli::try_parse_from(*args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
        }
    }

    #[test]
    fn parses_flags_trailing_args_and_hidden_vm_run() {
        let exec = Cli::try_parse_from([
            "sanpedro", "exec", "acme", "--cwd", "/tmp", "--", "ls", "-la",
        ])
        .unwrap();
        match exec.command {
            Command::Exec { name, cwd, cmd } => {
                assert_eq!(name, "acme");
                assert_eq!(cwd.as_deref(), Some("/tmp"));
                assert_eq!(cmd, ["ls", "-la"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        let logs = Cli::try_parse_from(["sanpedro", "opencode", "acme", "logs"]).unwrap();
        match logs.command {
            Command::Opencode {
                name,
                action: Some(OpenCodeAction::Logs { lines }),
            } => {
                assert_eq!(name, "acme");
                assert_eq!(lines, 100);
            }
            other => panic!("unexpected {other:?}"),
        }

        let vm = Cli::try_parse_from(["sanpedro", "__vm-run", "acme"]).unwrap();
        assert!(matches!(vm.command, Command::VmRun { name } if name == "acme"));

        let userns = Cli::try_parse_from([
            "sanpedro",
            "__userns-exec",
            "--",
            "tar",
            "-xpf",
            "-",
            "-C",
            "/tmp",
        ])
        .unwrap();
        match userns.command {
            Command::UsernsExec { args } => {
                // `userns_exec_main` accepts args with or without the leading `--`.
                let expected = ["tar", "-xpf", "-", "-C", "/tmp"];
                let args = match args.first().map(String::as_str) {
                    Some("--") => &args[1..],
                    _ => &args[..],
                };
                assert_eq!(args, expected);
            }
            other => panic!("unexpected {other:?}"),
        }

        let krun = Cli::try_parse_from([
            "sanpedro",
            "__vm-krun",
            "acme",
            "--host-uid",
            "1000",
            "--host-gid",
            "1000",
            "--foreground",
            "--fido2",
        ])
        .unwrap();
        match krun.command {
            Command::VmKrun {
                name,
                foreground,
                host_uid,
                host_gid,
                fido2,
            } => {
                assert_eq!(name, "acme");
                assert!(foreground);
                assert_eq!(host_uid, 1000);
                assert_eq!(host_gid, 1000);
                assert!(fido2);
            }
            other => panic!("unexpected {other:?}"),
        }

        let agy = Cli::try_parse_from(["sanpedro", "agy", "acme", "--help"]).unwrap();
        match agy.command {
            Command::Agy { name, args } => {
                assert_eq!(name, "acme");
                assert_eq!(args, ["--help"]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn control_rpcs_use_bounded_timeouts_and_streaming_sessions_do_not() {
        assert_eq!(
            session_connect(&parse(&["sanpedro", "status", "acme"])),
            Some(SessionConnect::Control(Duration::from_secs(2)))
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "chrome", "acme"])),
            Some(SessionConnect::Control(Duration::from_secs(2)))
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "opencode", "acme", "start"])),
            Some(SessionConnect::Control(Duration::from_secs(5)))
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "opencode", "acme", "attach"])),
            Some(SessionConnect::Control(Duration::from_secs(5)))
        );
        for action in ["stop", "status", "logs"] {
            assert_eq!(
                session_connect(&parse(&["sanpedro", "opencode", "acme", action])),
                Some(SessionConnect::Control(Duration::from_secs(2))),
                "{action}"
            );
        }
        assert_eq!(
            session_connect(&parse(&["sanpedro", "shell", "acme"])),
            Some(SessionConnect::Interactive)
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "exec", "acme", "--", "true"])),
            Some(SessionConnect::Interactive)
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "claude", "acme"])),
            Some(SessionConnect::Interactive)
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "agy", "acme"])),
            Some(SessionConnect::Interactive)
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "gh", "acme"])),
            Some(SessionConnect::Interactive)
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "opencode", "acme"])),
            Some(SessionConnect::Interactive)
        );
        assert_eq!(session_connect(&parse(&["sanpedro", "list"])), None);
        assert_eq!(
            session_connect(&parse(&["sanpedro", "start", "acme"])),
            None
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "__vm-run", "acme"])),
            None
        );
        assert_eq!(
            session_connect(&parse(&["sanpedro", "__userns-exec", "--", "true"])),
            None
        );
        assert_eq!(
            session_connect(&parse(&[
                "sanpedro",
                "__vm-krun",
                "acme",
                "--host-uid",
                "1000",
                "--host-gid",
                "1000"
            ])),
            None
        );
    }

    fn parse(args: &[&str]) -> Command {
        Cli::try_parse_from(args).unwrap().command
    }
}
