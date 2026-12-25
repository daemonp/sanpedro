use crate::cli::ShellKind;
use crate::config::{GlobalConfig, is_reserved_jail_name};
use crate::lock::is_vm_locked;
use crate::store::list_projects;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub value: String,
    pub description: String,
}

impl Candidate {
    fn new(value: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            description: description.into(),
        }
    }
}

const GLOBAL_COMMANDS: &[(&str, &str)] = &[
    ("init", "Create a new microVM jail"),
    ("ls", "List configured jails"),
    ("list", "List configured jails"),
    ("status", "Detailed status for all jails"),
    ("doctor", "Verify host prerequisites and readiness"),
    ("image", "Manage the base Arch guest rootfs image"),
    ("kernel", "Manage the custom microVM kernel"),
    ("gc", "Reclaim stale rootfs trees and Podman images"),
    ("completions", "Print shell completion setup script"),
];

const JAIL_COMMANDS: &[(&str, &str)] = &[
    ("shell", "Open an interactive PTY shell in /workspace"),
    ("exec", "Execute a command inside the jail"),
    ("ssh", "Connect via host ssh or manage guest sshd"),
    ("proxy", "Inspect or export the jail's SOCKS5 proxy"),
    ("warp", "Manage guest Cloudflare WARP daemon and warp-cli"),
    ("start", "Boot the jail (detached by default)"),
    ("stop", "Gracefully shut down the jail"),
    ("restart", "Restart a running jail"),
    ("status", "Show detailed jail status"),
    ("logs", "View or follow host/guest jail logs"),
    ("chrome", "Launch Chromium as a native Wayland window"),
    ("term", "Launch Ghostty terminal as a native Wayland window"),
    ("ghostty", "Alias for term"),
    ("opencode", "Run OpenCode or manage headless opencode serve"),
    ("claude", "Run Claude Code inside /workspace"),
    ("agy", "Run Antigravity CLI inside /workspace"),
    ("gh", "Run GitHub CLI inside /workspace"),
    ("autostart", "Manage guest XDG .desktop autostart entries"),
    ("desktop", "Install or remove host .desktop launchers"),
    ("edit", "Edit project.toml in $EDITOR and validate"),
    ("upgrade", "Replace rootfs with a fresh base snapshot"),
    ("rollback", "Restore rootfs.prev back to rootfs"),
    ("rm", "Permanently remove the jail"),
];

const LOG_STREAMS: &[(&str, &str)] = &[
    ("console", "Guest kernel & PID 1 console log (host)"),
    ("supervisor", "Detached VM supervisor log (host)"),
    ("passt", "passt networking sidecar log (host)"),
    ("waypipe", "Waypipe host sidecar log (host)"),
    ("display", "Guest sommelier/waypipe bridge log"),
    ("dbus", "Guest session D-Bus daemon log"),
    ("notify", "Guest desktop notification daemon log"),
    ("system-dbus", "Guest system D-Bus daemon log"),
    ("pipewire", "Guest PipeWire audio daemon log"),
    ("wireplumber", "Guest WirePlumber session manager log"),
    ("pipewire-pulse", "Guest PipeWire PulseAudio bridge log"),
    ("opencode", "Guest headless opencode serve log"),
    ("sshd", "Guest sshd daemon log"),
    ("warp", "Guest Cloudflare WARP daemon (warp-svc) log"),
    ("chromium", "Guest Chromium stdout/stderr log"),
    ("ghostty", "Guest Ghostty stdout/stderr log"),
    ("opencode-desktop", "Guest OpenCode Desktop log"),
];

const OPENCODE_SUBCOMMANDS: &[(&str, &str)] = &[
    ("start", "Start headless opencode serve"),
    ("stop", "Stop headless opencode serve"),
    ("status", "Show opencode serve status and URL"),
    ("logs", "Print recent opencode serve logs"),
    ("attach", "Attach host opencode CLI to this jail"),
    ("desktop", "Launch OpenCode Desktop as a Wayland window"),
    ("pair", "Print a one-time pairing link"),
];

const AUTOSTART_SUBCOMMANDS: &[(&str, &str)] = &[
    ("list", "List guest .desktop autostart entries"),
    ("enable", "Enable autostart for an app or .desktop file"),
    ("disable", "Disable a guest autostart entry"),
];

const AUTOSTART_TARGETS: &[(&str, &str)] = &[
    ("chromium", "Isolated Chromium browser"),
    ("ghostty", "Ghostty terminal"),
    ("opencode-desktop", "OpenCode Desktop app"),
];

const DESKTOP_SUBCOMMANDS: &[(&str, &str)] = &[
    (
        "install",
        "Install host ~/.local/share/applications launchers",
    ),
    ("remove", "Remove host .desktop launchers for this jail"),
];

const SSH_SUBCOMMANDS: &[(&str, &str)] = &[
    ("start", "Start the guest sshd service"),
    ("stop", "Stop the guest sshd service"),
    ("status", "Show guest sshd status and port"),
    ("logs", "Print recent sshd logs"),
    ("config", "Print a ~/.ssh/config Host block for this jail"),
    (
        "key-add",
        "Authorize an SSH public key (.pub path or raw key)",
    ),
    ("key-list", "List authorized SSH public keys"),
    ("key-rm", "Remove an authorized SSH public key"),
];

const PROXY_SUBCOMMANDS: &[(&str, &str)] = &[
    (
        "status",
        "Show SOCKS5 proxy configuration and listener status",
    ),
    ("url", "Print the SOCKS5 proxy URL (socks5h://...)"),
    (
        "env",
        "Print shell export lines for ALL_PROXY/HTTP_PROXY/HTTPS_PROXY",
    ),
];

const WARP_SUBCOMMANDS: &[(&str, &str)] = &[
    ("start", "Start the guest Cloudflare WARP daemon (warp-svc)"),
    ("stop", "Stop the guest Cloudflare WARP daemon"),
    ("status", "Show WARP daemon and warp-cli connection status"),
    ("logs", "Print recent warp-svc logs"),
    ("cli", "Run warp-cli <args...> inside the jail"),
];

/// Print the shell hook that delegates tab completion dynamically back to
/// `sanpedro __complete`.
pub fn completion_script(shell: ShellKind) -> &'static str {
    match shell {
        ShellKind::Zsh => {
            r#"#compdef sanpedro
_sanpedro() {
    local -a completions
    local line val desc
    while IFS=$'\t' read -r val desc; do
        [[ -n "$val" ]] || continue
        val="${val//:/\\:}"
        if [[ -n "$desc" ]]; then
            completions+=("${val}:${desc}")
        else
            completions+=("${val}")
        fi
    done < <(sanpedro __complete zsh "$((CURRENT - 1))" "${words[@]}" 2>/dev/null)
    if (( ${#completions[@]} > 0 )); then
        _describe 'sanpedro' completions
    else
        _files
    fi
}
compdef _sanpedro sanpedro
"#
        }
        ShellKind::Bash => {
            r#"_sanpedro_complete() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local IFS=$'\n'
    local lines
    lines="$(sanpedro __complete bash "$COMP_CWORD" "${COMP_WORDS[@]}" 2>/dev/null)" || return 0
    if [[ -n "$lines" ]]; then
        COMPREPLY=( $(compgen -W "$lines" -- "$cur") )
    fi
}
complete -o default -F _sanpedro_complete sanpedro
"#
        }
        ShellKind::Fish => {
            r#"complete -c sanpedro -e
complete -c sanpedro -f -a '(sanpedro __complete fish (count (commandline -opc)) (commandline -opc) (commandline -ct) 2>/dev/null)'
"#
        }
    }
}

fn filter_prefix(candidates: Vec<Candidate>, prefix: &str) -> Vec<Candidate> {
    candidates
        .into_iter()
        .filter(|c| c.value.starts_with(prefix))
        .collect()
}

fn pairs_to_candidates(pairs: &[(&str, &str)]) -> Vec<Candidate> {
    pairs.iter().map(|(v, d)| Candidate::new(*v, *d)).collect()
}

fn complete_flags(words: &[String], cur: &str) -> Vec<Candidate> {
    let first = words.get(1).map(String::as_str).unwrap_or("");
    let second = words.get(2).map(String::as_str).unwrap_or("");
    let third = words.get(3).map(String::as_str).unwrap_or("");

    let flags: &[(&str, &str)] = match (first, second, third) {
        ("init" | "new", _, _) => &[
            (
                "--workspace",
                "Bind an existing host directory at /workspace",
            ),
            ("--net", "Network backend (tsi or passt)"),
            ("--display", "Display backend (cross-domain, waypipe, none)"),
            ("--cpus", "Number of vCPUs"),
            ("--ram", "RAM in MiB"),
            ("--mount", "Extra mount (HOST:GUEST[:ro|rw])"),
            ("--ssh", "Enable opt-in guest sshd on boot"),
            (
                "--ssh-key",
                "Authorize an initial SSH public key (.pub path or raw key)",
            ),
            ("--proxy", "Enable opt-in host-to-guest SOCKS5 proxy"),
            (
                "--no-notifications",
                "Disable guest-to-host desktop notification forwarding",
            ),
            (
                "--warp",
                "Enable opt-in Cloudflare WARP (defaults --net to passt)",
            ),
        ],
        ("ls" | "list" | "status" | "doctor", _, _) => {
            &[("--json", "Output machine-readable JSON")]
        }
        ("gc", _, _) => &[
            ("--dry-run", "Show what would be removed without deleting"),
            ("--no-podman", "Skip pruning dangling Podman images"),
        ],
        (jail, "status", _) if !is_reserved_jail_name(jail) => {
            &[("--json", "Output machine-readable JSON")]
        }
        (jail, "logs", _) if !is_reserved_jail_name(jail) => &[
            ("--lines", "Number of trailing lines to show"),
            ("--follow", "Follow log output as new lines are written"),
            ("--list", "List available log files for this jail"),
        ],
        (jail, "start", _) if !is_reserved_jail_name(jail) => &[(
            "--foreground",
            "Keep the VM attached to the current terminal",
        )],
        (jail, "stop", _) if !is_reserved_jail_name(jail) => &[(
            "--force",
            "Force-terminate the VM if graceful shutdown times out",
        )],
        (jail, "exec", _) if !is_reserved_jail_name(jail) => &[
            ("--cwd", "Working directory inside the jail"),
            ("--tty", "Allocate a PTY for interactive commands"),
        ],
        (jail, "rm", _) if !is_reserved_jail_name(jail) => {
            &[("--yes", "Skip interactive confirmation prompt")]
        }
        (jail, "opencode", "logs") | (jail, "warp", "logs") if !is_reserved_jail_name(jail) => {
            &[("--lines", "Number of recent log lines to print")]
        }
        (jail, "opencode", "pair") if !is_reserved_jail_name(jail) => &[
            ("--url", "Use an external HTTP(S) server URL"),
            ("--remote", "Pair through OpenTunnel remote access"),
            ("--yes", "Accept enabling remote access without prompting"),
        ],
        _ => &[],
    };
    filter_prefix(pairs_to_candidates(flags), cur)
}

/// Compute dynamic completion candidates given the shell's word array and the
/// index `cword` of the word currently being completed (`words[0]` is `"sanpedro"`).
pub fn complete_words(global: &GlobalConfig, cword: usize, words: &[String]) -> Vec<Candidate> {
    let cur = words.get(cword).map(String::as_str).unwrap_or("");
    let prev = cword
        .checked_sub(1)
        .and_then(|i| words.get(i))
        .map(String::as_str)
        .unwrap_or("");

    // Complete flag values first.
    match prev {
        "--net" => {
            return filter_prefix(
                pairs_to_candidates(&[
                    ("tsi", "Transparent Socket Impersonation (default)"),
                    ("passt", "Userspace L2 networking (supports WireGuard/VPN)"),
                ]),
                cur,
            );
        }
        "--display" => {
            return filter_prefix(
                pairs_to_candidates(&[
                    (
                        "cross-domain",
                        "Virtio-GPU Wayland forwarding via sommelier",
                    ),
                    ("waypipe", "Waypipe over vsock"),
                    ("none", "Headless (no display bridge)"),
                ]),
                cur,
            );
        }
        _ => {}
    }

    if cur.starts_with('-') {
        return complete_flags(words, cur);
    }

    // Position 1: `sanpedro <TAB>` -> live jails + global commands.
    if cword <= 1 {
        let mut out = Vec::new();
        if let Ok(projects) = list_projects(global) {
            for (proj, paths) in projects {
                let state = if is_vm_locked(&paths.vm_lock) {
                    "running"
                } else {
                    "stopped"
                };
                let desc = format!(
                    "{state} · {} · port {}",
                    proj.net.as_str(),
                    proj.opencode.port
                );
                out.push(Candidate::new(proj.name, desc));
            }
        }
        out.extend(pairs_to_candidates(GLOBAL_COMMANDS));
        return filter_prefix(out, cur);
    }

    let first = words.get(1).map(String::as_str).unwrap_or("");
    match first {
        "image" | "kernel" => {
            if cword == 2 {
                return filter_prefix(pairs_to_candidates(&[("build", "Build image/kernel")]), cur);
            }
            return Vec::new();
        }
        "completions" => {
            if cword == 2 {
                return filter_prefix(
                    pairs_to_candidates(&[
                        ("zsh", "Zsh completion script"),
                        ("bash", "Bash completion script"),
                        ("fish", "Fish completion script"),
                    ]),
                    cur,
                );
            }
            return Vec::new();
        }
        "init" | "new" | "ls" | "list" | "status" | "doctor" | "gc" | "help" | "version" => {
            return Vec::new();
        }
        _ => {}
    }

    // Target-first: `sanpedro <jail> <subcommand> ...`
    if cword == 2 {
        return filter_prefix(pairs_to_candidates(JAIL_COMMANDS), cur);
    }

    let second = words.get(2).map(String::as_str).unwrap_or("");
    match (second, cword) {
        ("logs", 3) => filter_prefix(pairs_to_candidates(LOG_STREAMS), cur),
        ("opencode", 3) => filter_prefix(pairs_to_candidates(OPENCODE_SUBCOMMANDS), cur),
        ("autostart", 3) => filter_prefix(pairs_to_candidates(AUTOSTART_SUBCOMMANDS), cur),
        ("autostart", 4)
            if matches!(words.get(3).map(String::as_str), Some("enable" | "disable")) =>
        {
            filter_prefix(pairs_to_candidates(AUTOSTART_TARGETS), cur)
        }
        ("desktop", 3) => filter_prefix(pairs_to_candidates(DESKTOP_SUBCOMMANDS), cur),
        ("ssh", 3) => filter_prefix(pairs_to_candidates(SSH_SUBCOMMANDS), cur),
        ("proxy", 3) => filter_prefix(pairs_to_candidates(PROXY_SUBCOMMANDS), cur),
        ("warp", 3) => filter_prefix(pairs_to_candidates(WARP_SUBCOMMANDS), cur),
        _ => Vec::new(),
    }
}

pub fn format_candidates(shell: ShellKind, candidates: &[Candidate]) -> String {
    let mut out = String::new();
    for c in candidates {
        match shell {
            ShellKind::Zsh | ShellKind::Fish => {
                out.push_str(&c.value);
                if !c.description.is_empty() {
                    out.push('\t');
                    out.push_str(&c.description);
                }
                out.push('\n');
            }
            ShellKind::Bash => {
                out.push_str(&c.value);
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::init_project;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn completes_live_jails_and_global_commands_at_position_one() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("rootfs/base");
        fs::create_dir_all(&base).unwrap();
        let global = GlobalConfig {
            data_dir: dir.path().display().to_string(),
            ..GlobalConfig::default()
        };
        init_project(&global, "acme", None).unwrap();

        let words = vec!["sanpedro".into(), "".into()];
        let cands = complete_words(&global, 1, &words);
        assert!(
            cands
                .iter()
                .any(|c| c.value == "acme" && c.description.contains("stopped"))
        );
        assert!(cands.iter().any(|c| c.value == "init"));
        assert!(cands.iter().any(|c| c.value == "ls"));

        // Prefix filter matches only `acme`.
        let words = vec!["sanpedro".into(), "ac".into()];
        let filtered = complete_words(&global, 1, &words);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].value, "acme");
    }

    #[test]
    fn completes_jail_subcommands_nested_actions_and_flags() {
        let dir = tempdir().unwrap();
        let global = GlobalConfig {
            data_dir: dir.path().display().to_string(),
            ..GlobalConfig::default()
        };

        let words = vec!["sanpedro".into(), "acme".into(), "".into()];
        let actions = complete_words(&global, 2, &words);
        assert!(actions.iter().any(|c| c.value == "shell"));
        assert!(actions.iter().any(|c| c.value == "chrome"));
        assert!(actions.iter().any(|c| c.value == "restart"));

        let words = vec![
            "sanpedro".into(),
            "acme".into(),
            "opencode".into(),
            "p".into(),
        ];
        let oc = complete_words(&global, 3, &words);
        assert_eq!(
            oc.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            vec!["pair"]
        );

        let words = vec![
            "sanpedro".into(),
            "acme".into(),
            "autostart".into(),
            "enable".into(),
            "c".into(),
        ];
        let targets = complete_words(&global, 4, &words);
        assert_eq!(
            targets.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            vec!["chromium"]
        );

        let words = vec![
            "sanpedro".into(),
            "init".into(),
            "acme".into(),
            "--net".into(),
            "p".into(),
        ];
        let nets = complete_words(&global, 4, &words);
        assert_eq!(
            nets.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            vec!["passt"]
        );

        let words = vec!["sanpedro".into(), "acme".into(), "stop".into(), "--".into()];
        let flags = complete_words(&global, 3, &words);
        assert_eq!(
            flags.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            vec!["--force"]
        );

        let words = vec!["sanpedro".into(), "acme".into(), "proxy".into(), "".into()];
        let proxy_subs = complete_words(&global, 3, &words);
        assert_eq!(
            proxy_subs
                .iter()
                .map(|c| c.value.as_str())
                .collect::<Vec<_>>(),
            vec!["status", "url", "env"]
        );

        let words = vec![
            "sanpedro".into(),
            "init".into(),
            "acme".into(),
            "--pr".into(),
        ];
        let init_flags = complete_words(&global, 3, &words);
        assert_eq!(
            init_flags
                .iter()
                .map(|c| c.value.as_str())
                .collect::<Vec<_>>(),
            vec!["--proxy"]
        );

        let words = vec!["sanpedro".into(), "acme".into(), "warp".into(), "".into()];
        let warp_subs = complete_words(&global, 3, &words);
        assert_eq!(
            warp_subs
                .iter()
                .map(|c| c.value.as_str())
                .collect::<Vec<_>>(),
            vec!["start", "stop", "status", "logs", "cli"]
        );

        let words = vec![
            "sanpedro".into(),
            "init".into(),
            "acme".into(),
            "--no-".into(),
        ];
        let no_notify = complete_words(&global, 3, &words);
        assert_eq!(
            no_notify
                .iter()
                .map(|c| c.value.as_str())
                .collect::<Vec<_>>(),
            vec!["--no-notifications"]
        );

        let words = vec![
            "sanpedro".into(),
            "init".into(),
            "acme".into(),
            "--wa".into(),
        ];
        let init_warp = complete_words(&global, 3, &words);
        assert_eq!(
            init_warp
                .iter()
                .map(|c| c.value.as_str())
                .collect::<Vec<_>>(),
            vec!["--warp"]
        );

        let words = vec![
            "sanpedro".into(),
            "acme".into(),
            "logs".into(),
            "not".into(),
        ];
        let log_streams = complete_words(&global, 3, &words);
        assert_eq!(
            log_streams
                .iter()
                .map(|c| c.value.as_str())
                .collect::<Vec<_>>(),
            vec!["notify"]
        );

        let words = vec!["sanpedro".into(), "acme".into(), "logs".into(), "".into()];
        let log_streams = complete_words(&global, 3, &words);
        assert!(log_streams.iter().any(|c| c.value == "warp"));
        assert!(log_streams.iter().any(|c| c.value == "system-dbus"));
    }
}
