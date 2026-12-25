use crate::config::is_reserved_jail_name;
use clap::{Parser, Subcommand, ValueEnum};
use sanpedro_proto::boot::{DisplayMode, NetMode};
use std::ffi::OsString;
use std::time::Duration;

/// Bound for short control-plane RPCs (`status`, `LaunchGui`, OpenCode stop/status/logs).
const CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(2);

/// `opencode serve` can take longer than a ping to acknowledge Start.
const OPENCODE_START_TIMEOUT: Duration = Duration::from_secs(5);

/// Stopping `warp-svc` may take up to 5s on SIGTERM + 2s on SIGKILL.
const WARP_STOP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NetModeArg {
    Tsi,
    Passt,
}

impl From<NetModeArg> for NetMode {
    fn from(value: NetModeArg) -> Self {
        match value {
            NetModeArg::Tsi => NetMode::Tsi,
            NetModeArg::Passt => NetMode::Passt,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DisplayModeArg {
    CrossDomain,
    Waypipe,
    None,
}

impl From<DisplayModeArg> for DisplayMode {
    fn from(value: DisplayModeArg) -> Self {
        match value {
            DisplayModeArg::CrossDomain => DisplayMode::CrossDomain,
            DisplayModeArg::Waypipe => DisplayMode::Waypipe,
            DisplayModeArg::None => DisplayMode::None,
        }
    }
}

const GLOBAL_AFTER_HELP: &str = "\
JAIL COMMANDS (target-first):
  sanpedro <JAIL>                  Open an interactive shell inside /workspace
  sanpedro <JAIL> -- <CMD...>      Run a command inside the jail
  sanpedro <JAIL> <ACTION>         Operate on a specific jail (run `sanpedro <JAIL> --help`)

  Actions: shell, exec, ssh, proxy, warp, start, stop, restart, status, logs, chrome,
           term (ghostty), opencode, claude, agy, gh, autostart, desktop, edit, upgrade,
           rollback, rm

SHELL COMPLETIONS:
  eval \"$(sanpedro completions zsh)\"     # zsh (dynamic jail-name completion)
  eval \"$(sanpedro completions bash)\"    # bash
  sanpedro completions fish | source     # fish";

#[derive(Debug, Parser)]
#[command(
    name = "sanpedro",
    version,
    about = "Self-governing libkrun microVM jails for agents, corporate stacks, and isolated work",
    after_help = GLOBAL_AFTER_HELP
)]
pub struct GlobalCli {
    #[command(subcommand)]
    pub command: GlobalCommand,
}

#[derive(Debug, Subcommand)]
pub enum ImageCommand {
    /// Build or rebuild the immutable Arch base rootfs
    Build,
}

#[derive(Debug, Subcommand)]
pub enum KernelCommand {
    /// Build the custom microVM kernel (UHID/HIDRAW YubiKey FIDO2 + WireGuard/nftables)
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
    /// Attach host OpenCode CLI to the jail's authenticated server
    Attach,
    /// Launch OpenCode Desktop as a native Wayland window (auto-starts VM)
    Desktop {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Print a one-time pairing link mapped to the jail's OpenCode port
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
    /// List guest `.desktop` autostart entries for this jail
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
    /// Remove host launcher `.desktop` files for this jail
    Remove,
}

#[derive(Debug, Subcommand)]
pub enum SshAction {
    /// Start the supervised guest `sshd` service (auto-starts VM)
    Start,
    /// Stop the guest `sshd` service
    Stop,
    /// Show guest `sshd` status and port
    Status,
    /// Print recent `sshd` logs
    Logs {
        #[arg(long, default_value_t = 100)]
        lines: usize,
    },
    /// Print a ready-to-paste `~/.ssh/config` block for this jail
    Config,
    /// Authorize an SSH public key (`.pub` file path or raw public key string)
    #[command(name = "key-add")]
    KeyAdd { key: String },
    /// List configured SSH authorized public keys for this jail
    #[command(name = "key-list")]
    KeyList,
    /// Remove an authorized SSH public key (1-based index or matching substring)
    #[command(name = "key-rm")]
    KeyRm { target: String },
}

#[derive(Debug, Subcommand)]
pub enum ProxyAction {
    /// Show SOCKS5 proxy configuration, URL, and host listener status
    Status,
    /// Print the SOCKS5 proxy URL (`socks5h://...`)
    Url,
    /// Print shell export lines (ALL_PROXY, HTTP_PROXY, HTTPS_PROXY)
    Env,
}

#[derive(Debug, Subcommand)]
pub enum WarpAction {
    /// Start the supervised guest Cloudflare WARP daemon (`warp-svc`, auto-starts VM)
    Start,
    /// Stop the guest Cloudflare WARP daemon
    Stop,
    /// Show WARP daemon status and `warp-cli status` output
    Status,
    /// Print recent `warp-svc` logs
    Logs {
        #[arg(long, default_value_t = 100)]
        lines: usize,
    },
    /// Run `warp-cli <args...>` inside the jail
    #[command(disable_help_flag = true)]
    Cli {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum GlobalCommand {
    /// Manage the base Arch guest rootfs image
    Image {
        #[command(subcommand)]
        action: ImageCommand,
    },
    /// Manage the custom microVM kernel (UHID/HIDRAW + WireGuard/nftables)
    Kernel {
        #[command(subcommand)]
        action: KernelCommand,
    },
    /// Create a new isolated microVM jail
    #[command(alias = "new")]
    Init {
        name: String,
        /// Bind an existing host directory at /workspace
        #[arg(long)]
        workspace: Option<String>,
        /// Network backend override (`tsi` or `passt`)
        #[arg(long, value_enum)]
        net: Option<NetModeArg>,
        /// Display backend override (`cross-domain`, `waypipe`, or `none`)
        #[arg(long, value_enum)]
        display: Option<DisplayModeArg>,
        /// Number of vCPUs
        #[arg(long)]
        cpus: Option<u8>,
        /// RAM in MiB
        #[arg(long)]
        ram: Option<u32>,
        /// Extra host mount (`HOST:GUEST` or `HOST:GUEST:ro|rw`, repeatable)
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Enable opt-in guest `sshd` service on boot
        #[arg(long)]
        ssh: bool,
        /// Authorize an initial SSH public key (`.pub` file path or raw key, repeatable; implies `--ssh`)
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<String>,
        /// Enable opt-in host-to-guest SOCKS5 proxy over vsock:5003
        #[arg(long)]
        proxy: bool,
        /// Disable guest-to-host desktop notification forwarding
        #[arg(long)]
        no_notifications: bool,
        /// Enable opt-in Cloudflare WARP (defaults `--net` to `passt`)
        #[arg(long)]
        warp: bool,
    },
    /// List configured jails, running state, backends, and OpenCode port
    #[command(alias = "ls")]
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Detailed status for all jails
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify host prerequisites (KVM, libkrun, userns, btrfs, kernel, rootfs, Wayland, YubiKey)
    Doctor {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Reclaim stale rootfs.prev / staging trees and dangling Podman images
    Gc {
        /// Show what would be removed without deleting anything
        #[arg(long)]
        dry_run: bool,
        /// Skip pruning dangling Podman images
        #[arg(long)]
        no_podman: bool,
    },
    /// Print shell completion setup script for zsh, bash, or fish
    Completions {
        #[arg(value_enum)]
        shell: ShellKind,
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
    /// Internal dynamic completion helper invoked by shell completion hooks
    #[command(name = "__complete", hide = true)]
    Complete {
        #[arg(value_enum)]
        shell: ShellKind,
        cword: usize,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        words: Vec<String>,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "sanpedro <JAIL>",
    about = "Operate on a specific San Pedro microVM jail (omit subcommand to open a shell)"
)]
struct JailCli {
    #[command(subcommand)]
    action: Option<JailAction>,
}

#[derive(Debug, Subcommand)]
pub enum JailAction {
    /// Detailed status for this jail
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// View or follow host/guest logs (console, supervisor, passt, waypipe, display, dbus, notify, pipewire, opencode, ...)
    Logs {
        /// Log stream name (default: `console`)
        #[arg(default_value = "console")]
        stream: String,
        /// Number of trailing lines to show
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
        /// Follow log output as new lines are written
        #[arg(short = 'f', long)]
        follow: bool,
        /// List available log files for this jail
        #[arg(long)]
        list: bool,
    },
    /// Boot this jail (detached by default)
    Start {
        #[arg(long)]
        foreground: bool,
    },
    /// Gracefully shut down this jail
    Stop {
        #[arg(long)]
        force: bool,
    },
    /// Restart this jail (stop then start)
    Restart {
        #[arg(long)]
        force: bool,
    },
    /// Manage guest `sshd` or connect via host `ssh` (auto-starts VM & sshd)
    Ssh {
        #[command(subcommand)]
        action: Option<SshAction>,
    },
    /// Inspect or export this jail's opt-in SOCKS5 proxy URL
    Proxy {
        #[command(subcommand)]
        action: Option<ProxyAction>,
    },
    /// Manage the guest Cloudflare WARP daemon (`warp-svc`) or run `warp-cli`
    Warp {
        #[command(subcommand)]
        action: Option<WarpAction>,
    },
    /// Open an interactive PTY shell inside /workspace (auto-starts VM)
    Shell,
    /// Execute a command inside the jail (auto-starts VM)
    Exec {
        #[arg(long)]
        cwd: Option<String>,
        /// Allocate a PTY for interactive commands
        #[arg(short = 't', long)]
        tty: bool,
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },
    /// Launch Chromium as a native Wayland window (auto-starts VM)
    Chrome { url: Option<String> },
    /// Launch Ghostty terminal as a native Wayland window (auto-starts VM)
    #[command(alias = "ghostty")]
    Term {
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Manage guest XDG `.desktop` autostart entries (run on VM boot)
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Install or remove host `.desktop` launcher entries for this jail
    Desktop {
        #[command(subcommand)]
        action: DesktopAction,
    },
    /// Manage headless `opencode serve` or run interactive `opencode` in /workspace
    Opencode {
        #[command(subcommand)]
        action: Option<OpenCodeAction>,
    },
    /// Run Claude Code (`claude`) inside /workspace (auto-starts VM)
    #[command(disable_help_flag = true)]
    Claude {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run Antigravity CLI (`agy`) inside /workspace (auto-starts VM)
    #[command(disable_help_flag = true)]
    Agy {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run GitHub CLI (`gh`) inside /workspace (auto-starts VM)
    #[command(disable_help_flag = true)]
    Gh {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Open project.toml in $EDITOR and validate on save
    Edit,
    /// Replace rootfs/ with a fresh snapshot of base/, preserving home/ and workspace/
    Upgrade,
    /// Restore rootfs.prev back to rootfs/ (reversing the last upgrade)
    Rollback,
    /// Remove this jail (requires confirmation before deleting home/ and workspace/)
    Rm {
        #[arg(long)]
        yes: bool,
    },
}

/// Normalized top-level command dispatched by `commands::dispatch`.
#[derive(Debug)]
pub enum Command {
    Image {
        action: ImageCommand,
    },
    Kernel {
        action: KernelCommand,
    },
    Init {
        name: String,
        workspace: Option<String>,
        net: Option<NetMode>,
        display: Option<DisplayMode>,
        cpus: Option<u8>,
        ram_mib: Option<u32>,
        mounts: Vec<String>,
        ssh: bool,
        ssh_keys: Vec<String>,
        proxy: bool,
        no_notifications: bool,
        warp: bool,
    },
    List {
        json: bool,
    },
    Status {
        name: Option<String>,
        json: bool,
    },
    Doctor {
        json: bool,
    },
    Logs {
        name: String,
        stream: String,
        lines: usize,
        follow: bool,
        list: bool,
    },
    Edit {
        name: String,
    },
    Rollback {
        name: String,
    },
    Start {
        name: String,
        foreground: bool,
    },
    Stop {
        name: String,
        force: bool,
    },
    Restart {
        name: String,
        force: bool,
    },
    Shell {
        name: String,
    },
    Exec {
        name: String,
        cwd: Option<String>,
        tty: bool,
        cmd: Vec<String>,
    },
    Chrome {
        name: String,
        url: Option<String>,
    },
    Term {
        name: String,
        cmd: Vec<String>,
    },
    Autostart {
        name: String,
        action: AutostartAction,
    },
    Desktop {
        name: String,
        action: DesktopAction,
    },
    Opencode {
        name: String,
        action: Option<OpenCodeAction>,
    },
    Ssh {
        name: String,
        action: Option<SshAction>,
        extra_args: Vec<String>,
    },
    Proxy {
        name: String,
        action: Option<ProxyAction>,
    },
    Warp {
        name: String,
        action: Option<WarpAction>,
    },
    Claude {
        name: String,
        args: Vec<String>,
    },
    Agy {
        name: String,
        args: Vec<String>,
    },
    Gh {
        name: String,
        args: Vec<String>,
    },
    Upgrade {
        name: String,
    },
    Gc {
        dry_run: bool,
        no_podman: bool,
    },
    Rm {
        name: String,
        yes: bool,
    },
    Completions {
        shell: ShellKind,
    },
    Complete {
        shell: ShellKind,
        cword: usize,
        words: Vec<String>,
    },
    VmRun {
        name: String,
    },
    UsernsExec {
        args: Vec<String>,
    },
    VmKrun {
        name: String,
        foreground: bool,
        host_uid: u32,
        host_gid: u32,
        fido2: bool,
    },
}

fn is_global_token(token: &str) -> bool {
    is_reserved_jail_name(token)
        || matches!(
            token,
            "__vm-run" | "__userns-exec" | "__vm-krun" | "__complete"
        )
        || token.starts_with('-')
}

/// Parse CLI arguments using target-first (`sanpedro <jail> [action]`) routing
/// alongside reserved global commands (`init`, `ls`, `status`, `image`, `kernel`,
/// `gc`, `completions`).
pub fn parse_cli() -> Command {
    match try_parse_cli_from(std::env::args_os()) {
        Ok(cmd) => cmd,
        Err(err) => err.exit(),
    }
}

pub fn try_parse_cli_from<I, T>(itr: I) -> Result<Command, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = itr.into_iter().map(Into::into).collect();
    let first = args.get(1).and_then(|s| s.to_str());

    // Global commands, flags (`--help`, `--version`), empty argv, or hidden internals.
    if first.is_none_or(is_global_token) {
        let cli = GlobalCli::try_parse_from(&args)?;
        return Ok(match cli.command {
            GlobalCommand::Image { action } => Command::Image { action },
            GlobalCommand::Kernel { action } => Command::Kernel { action },
            GlobalCommand::Init {
                name,
                workspace,
                net,
                display,
                cpus,
                ram,
                mounts,
                ssh,
                ssh_keys,
                proxy,
                no_notifications,
                warp,
            } => Command::Init {
                name,
                workspace,
                net: net.map(Into::into),
                display: display.map(Into::into),
                cpus,
                ram_mib: ram,
                mounts,
                ssh,
                ssh_keys,
                proxy,
                no_notifications,
                warp,
            },
            GlobalCommand::List { json } => Command::List { json },
            GlobalCommand::Status { json } => Command::Status { name: None, json },
            GlobalCommand::Doctor { json } => Command::Doctor { json },
            GlobalCommand::Gc { dry_run, no_podman } => Command::Gc { dry_run, no_podman },
            GlobalCommand::Completions { shell } => Command::Completions { shell },
            GlobalCommand::Complete {
                shell,
                cword,
                words,
            } => Command::Complete {
                shell,
                cword,
                words,
            },
            GlobalCommand::VmRun { name } => Command::VmRun { name },
            GlobalCommand::UsernsExec { args } => Command::UsernsExec { args },
            GlobalCommand::VmKrun {
                name,
                foreground,
                host_uid,
                host_gid,
                fido2,
            } => Command::VmKrun {
                name,
                foreground,
                host_uid,
                host_gid,
                fido2,
            },
        });
    }

    let jail = args[1].to_string_lossy().into_owned();

    // Shorthand: `sanpedro <jail> -- <cmd...>` runs `exec`.
    if args.get(2).and_then(|s| s.to_str()) == Some("--") {
        let cmd: Vec<String> = args[3..]
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        if cmd.is_empty() {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::MissingRequiredArgument,
                format!("error: missing command after `--` (usage: sanpedro {jail} -- <CMD>...)\n"),
            ));
        }
        return Ok(Command::Exec {
            name: jail,
            cwd: None,
            tty: false,
            cmd,
        });
    }

    // Shorthand: `sanpedro <jail> ssh -- <extra ssh args...>` forwards flags/cmd to host `ssh`.
    if args.get(2).and_then(|s| s.to_str()) == Some("ssh")
        && args.get(3).and_then(|s| s.to_str()) == Some("--")
    {
        let extra_args: Vec<String> = args[4..]
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        return Ok(Command::Ssh {
            name: jail,
            action: None,
            extra_args,
        });
    }

    // Build synthetic argv for `JailCli`: ["sanpedro <jail>", args[2..]...]
    let mut jail_argv = Vec::with_capacity(args.len().saturating_sub(1));
    jail_argv.push(OsString::from(format!("sanpedro {jail}")));
    jail_argv.extend_from_slice(&args[2..]);
    let parsed = JailCli::try_parse_from(&jail_argv)?;

    let cmd = match parsed.action.unwrap_or(JailAction::Shell) {
        JailAction::Status { json } => Command::Status {
            name: Some(jail),
            json,
        },
        JailAction::Logs {
            stream,
            lines,
            follow,
            list,
        } => Command::Logs {
            name: jail,
            stream,
            lines,
            follow,
            list,
        },
        JailAction::Start { foreground } => Command::Start {
            name: jail,
            foreground,
        },
        JailAction::Stop { force } => Command::Stop { name: jail, force },
        JailAction::Restart { force } => Command::Restart { name: jail, force },
        JailAction::Shell => Command::Shell { name: jail },
        JailAction::Exec { cwd, tty, cmd } => Command::Exec {
            name: jail,
            cwd,
            tty,
            cmd,
        },
        JailAction::Chrome { url } => Command::Chrome { name: jail, url },
        JailAction::Term { cmd } => Command::Term { name: jail, cmd },
        JailAction::Autostart { action } => Command::Autostart { name: jail, action },
        JailAction::Desktop { action } => Command::Desktop { name: jail, action },
        JailAction::Opencode { action } => Command::Opencode { name: jail, action },
        JailAction::Ssh { action } => Command::Ssh {
            name: jail,
            action,
            extra_args: Vec::new(),
        },
        JailAction::Proxy { action } => Command::Proxy { name: jail, action },
        JailAction::Warp { action } => Command::Warp { name: jail, action },
        JailAction::Claude { args } => Command::Claude { name: jail, args },
        JailAction::Agy { args } => Command::Agy { name: jail, args },
        JailAction::Gh { args } => Command::Gh { name: jail, args },
        JailAction::Edit => Command::Edit { name: jail },
        JailAction::Upgrade => Command::Upgrade { name: jail },
        JailAction::Rollback => Command::Rollback { name: jail },
        JailAction::Rm { yes } => Command::Rm { name: jail, yes },
    };
    Ok(cmd)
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
        Command::Status { .. } | Command::Chrome { .. } | Command::Term { .. } => {
            Some(SessionConnect::Control(CONTROL_RPC_TIMEOUT))
        }
        Command::Opencode { action, .. } => Some(opencode_session(action)),
        Command::Ssh { action, .. } => ssh_session(action),
        Command::Warp { action, .. } => warp_session(action),
        Command::Shell { .. }
        | Command::Exec { .. }
        | Command::Claude { .. }
        | Command::Agy { .. }
        | Command::Gh { .. } => Some(SessionConnect::Interactive),
        Command::Image { .. }
        | Command::Kernel { .. }
        | Command::Init { .. }
        | Command::List { .. }
        | Command::Doctor { .. }
        | Command::Logs { .. }
        | Command::Edit { .. }
        | Command::Rollback { .. }
        | Command::Start { .. }
        | Command::Stop { .. }
        | Command::Restart { .. }
        | Command::Autostart { .. }
        | Command::Desktop { .. }
        | Command::Proxy { .. }
        | Command::Upgrade { .. }
        | Command::Gc { .. }
        | Command::Rm { .. }
        | Command::Completions { .. }
        | Command::Complete { .. }
        | Command::VmRun { .. }
        | Command::UsernsExec { .. }
        | Command::VmKrun { .. } => None,
    }
}

fn ssh_session(action: &Option<SshAction>) -> Option<SessionConnect> {
    match action {
        Some(SshAction::Stop | SshAction::Status | SshAction::Logs { .. }) => {
            Some(SessionConnect::Control(CONTROL_RPC_TIMEOUT))
        }
        Some(
            SshAction::Start
            | SshAction::Config
            | SshAction::KeyAdd { .. }
            | SshAction::KeyList
            | SshAction::KeyRm { .. },
        )
        | None => None,
    }
}

fn warp_session(action: &Option<WarpAction>) -> Option<SessionConnect> {
    match action {
        Some(WarpAction::Stop) => Some(SessionConnect::Control(WARP_STOP_TIMEOUT)),
        Some(WarpAction::Status | WarpAction::Logs { .. }) | None => {
            Some(SessionConnect::Control(CONTROL_RPC_TIMEOUT))
        }
        Some(WarpAction::Start) => None,
        Some(WarpAction::Cli { .. }) => Some(SessionConnect::Interactive),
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

    #[test]
    fn parses_all_global_and_target_first_subcommands() {
        let cases: &[&[&str]] = &[
            &["sanpedro", "image", "build"],
            &["sanpedro", "kernel", "build"],
            &["sanpedro", "init", "acme"],
            &["sanpedro", "init", "acme", "--proxy"],
            &["sanpedro", "init", "acme", "--no-notifications"],
            &["sanpedro", "init", "acme", "--warp"],
            &["sanpedro", "init", "acme", "--warp", "--proxy"],
            &["sanpedro", "new", "acme", "--workspace", "/tmp/ws"],
            &[
                "sanpedro",
                "init",
                "acme",
                "--net",
                "passt",
                "--display",
                "none",
                "--cpus",
                "6",
                "--ram",
                "4096",
                "--mount",
                "~/.agents/skills:/home/sanpedro/.agents/skills:ro",
            ],
            &["sanpedro", "list"],
            &["sanpedro", "ls"],
            &["sanpedro", "ls", "--json"],
            &["sanpedro", "status"],
            &["sanpedro", "status", "--json"],
            &["sanpedro", "doctor"],
            &["sanpedro", "doctor", "--json"],
            &["sanpedro", "gc"],
            &["sanpedro", "gc", "--dry-run", "--no-podman"],
            &["sanpedro", "completions", "zsh"],
            &["sanpedro", "completions", "bash"],
            &["sanpedro", "completions", "fish"],
            // Target-first jail commands
            &["sanpedro", "acme"],
            &["sanpedro", "acme", "shell"],
            &["sanpedro", "acme", "status"],
            &["sanpedro", "acme", "status", "--json"],
            &["sanpedro", "acme", "proxy"],
            &["sanpedro", "acme", "proxy", "status"],
            &["sanpedro", "acme", "proxy", "url"],
            &["sanpedro", "acme", "proxy", "env"],
            &["sanpedro", "acme", "warp"],
            &["sanpedro", "acme", "warp", "status"],
            &["sanpedro", "acme", "warp", "start"],
            &["sanpedro", "acme", "warp", "stop"],
            &["sanpedro", "acme", "warp", "logs", "--lines", "50"],
            &["sanpedro", "acme", "warp", "cli", "status"],
            &[
                "sanpedro",
                "acme",
                "warp",
                "cli",
                "--accept-tos",
                "registration",
                "new",
                "myorg",
            ],
            &["sanpedro", "acme", "warp", "cli", "--help"],
            &["sanpedro", "acme", "logs"],
            &["sanpedro", "acme", "logs", "opencode", "-n", "50", "-f"],
            &["sanpedro", "acme", "logs", "--list"],
            &["sanpedro", "acme", "edit"],
            &["sanpedro", "acme", "rollback"],
            &["sanpedro", "acme", "start"],
            &["sanpedro", "acme", "start", "--foreground"],
            &["sanpedro", "acme", "stop"],
            &["sanpedro", "acme", "stop", "--force"],
            &["sanpedro", "acme", "restart"],
            &["sanpedro", "acme", "restart", "--force"],
            &["sanpedro", "acme", "exec", "--", "ls", "-la"],
            &[
                "sanpedro", "acme", "exec", "-t", "--cwd", "/tmp", "--", "top",
            ],
            &["sanpedro", "acme", "--", "ls", "-la"],
            &["sanpedro", "acme", "chrome"],
            &["sanpedro", "acme", "chrome", "https://example.com"],
            &["sanpedro", "acme", "term"],
            &["sanpedro", "acme", "ghostty", "--", "top"],
            &["sanpedro", "acme", "autostart", "list"],
            &["sanpedro", "acme", "autostart", "enable", "chromium"],
            &["sanpedro", "acme", "autostart", "enable", "ghostty"],
            &[
                "sanpedro",
                "acme",
                "autostart",
                "enable",
                "opencode-desktop",
            ],
            &["sanpedro", "acme", "autostart", "disable", "chromium"],
            &["sanpedro", "acme", "desktop", "install"],
            &["sanpedro", "acme", "desktop", "remove"],
            &["sanpedro", "acme", "opencode"],
            &["sanpedro", "acme", "opencode", "start"],
            &["sanpedro", "acme", "opencode", "stop"],
            &["sanpedro", "acme", "opencode", "status"],
            &["sanpedro", "acme", "opencode", "logs"],
            &["sanpedro", "acme", "opencode", "attach"],
            &["sanpedro", "acme", "opencode", "desktop"],
            &["sanpedro", "acme", "opencode", "pair"],
            &[
                "sanpedro",
                "acme",
                "opencode",
                "pair",
                "--url",
                "https://oc.example.com",
            ],
            &["sanpedro", "acme", "opencode", "pair", "--remote", "--yes"],
            &[
                "sanpedro",
                "init",
                "acme",
                "--ssh",
                "--ssh-key",
                "~/.ssh/id_ed25519.pub",
            ],
            &["sanpedro", "acme", "ssh"],
            &["sanpedro", "acme", "ssh", "--", "-L", "8080:127.0.0.1:8080"],
            &["sanpedro", "acme", "ssh", "start"],
            &["sanpedro", "acme", "ssh", "stop"],
            &["sanpedro", "acme", "ssh", "status"],
            &["sanpedro", "acme", "ssh", "logs", "--lines", "50"],
            &["sanpedro", "acme", "ssh", "config"],
            &[
                "sanpedro",
                "acme",
                "ssh",
                "key-add",
                "~/.ssh/id_ed25519.pub",
            ],
            &["sanpedro", "acme", "ssh", "key-list"],
            &["sanpedro", "acme", "ssh", "key-rm", "1"],
            &["sanpedro", "acme", "claude", "--version"],
            &["sanpedro", "acme", "agy", "--help"],
            &["sanpedro", "acme", "gh", "auth", "status"],
            &["sanpedro", "acme", "upgrade"],
            &["sanpedro", "acme", "rm"],
            &["sanpedro", "acme", "rm", "--yes"],
            // Internal commands
            &["sanpedro", "__vm-run", "acme"],
            &["sanpedro", "__userns-exec", "--", "tar", "-xpf", "-"],
            &[
                "sanpedro",
                "__vm-krun",
                "acme",
                "--host-uid",
                "1000",
                "--host-gid",
                "1000",
            ],
            &["sanpedro", "__complete", "zsh", "1", "sanpedro", ""],
        ];

        for args in cases {
            try_parse_cli_from(*args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
        }
    }

    #[test]
    fn bare_jail_defaults_to_shell_and_double_dash_runs_exec() {
        assert!(matches!(
            try_parse_cli_from(["sanpedro", "acme"]).unwrap(),
            Command::Shell { name } if name == "acme"
        ));

        match try_parse_cli_from(["sanpedro", "acme", "--", "git", "status"]).unwrap() {
            Command::Exec {
                name,
                cwd,
                tty,
                cmd,
            } => {
                assert_eq!(name, "acme");
                assert_eq!(cwd, None);
                assert!(!tty);
                assert_eq!(cmd, ["git", "status"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        // Empty `--` is an error.
        assert!(try_parse_cli_from(["sanpedro", "acme", "--"]).is_err());
    }

    #[test]
    fn control_rpcs_use_bounded_timeouts_and_streaming_sessions_do_not() {
        let control_cases: &[&[&str]] = &[
            &["sanpedro", "status"],
            &["sanpedro", "acme", "status"],
            &["sanpedro", "acme", "chrome"],
            &["sanpedro", "acme", "term"],
            &["sanpedro", "acme", "opencode", "start"],
            &["sanpedro", "acme", "opencode", "stop"],
            &["sanpedro", "acme", "opencode", "status"],
            &["sanpedro", "acme", "opencode", "logs"],
            &["sanpedro", "acme", "opencode", "attach"],
            &["sanpedro", "acme", "opencode", "desktop"],
            &["sanpedro", "acme", "warp"],
            &["sanpedro", "acme", "warp", "status"],
            &["sanpedro", "acme", "warp", "stop"],
            &["sanpedro", "acme", "warp", "logs"],
        ];
        for args in control_cases {
            let cmd = try_parse_cli_from(*args).unwrap();
            assert!(
                matches!(session_connect(&cmd), Some(SessionConnect::Control(_))),
                "{args:?} must use a bounded control timeout"
            );
        }

        let interactive_cases: &[&[&str]] = &[
            &["sanpedro", "acme"],
            &["sanpedro", "acme", "shell"],
            &["sanpedro", "acme", "exec", "--", "ls"],
            &["sanpedro", "acme", "--", "ls"],
            &["sanpedro", "acme", "opencode"],
            &["sanpedro", "acme", "opencode", "pair"],
            &["sanpedro", "acme", "claude", "--version"],
            &["sanpedro", "acme", "agy", "--version"],
            &["sanpedro", "acme", "gh", "auth", "status"],
            &["sanpedro", "acme", "warp", "cli", "connect"],
        ];
        for args in interactive_cases {
            let cmd = try_parse_cli_from(*args).unwrap();
            assert_eq!(
                session_connect(&cmd),
                Some(SessionConnect::Interactive),
                "{args:?} must not apply a control timeout"
            );
        }
    }
}
