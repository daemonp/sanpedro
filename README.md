# San Pedro

An open-air prison for autonomous agents, corporate compliance stacks, and anything else you don't trust with your host.

It's named after El Penal de San Pedro in La Paz, where the guards hold the outer wall and the residents run everything inside. `sanpedro` puts each environment in its own microVM via [libkrun](https://github.com/containers/libkrun) with a real KVM boundary, copy-on-write rootfs, isolated home directory, and native Wayland windows—without mounting your host credentials.

The goal is practical separation without dual-booting or carrying a second laptop. You can give an AI agent full root inside its own cell, or hand a corporate VPN, endpoint sensor, or locked-down browser a clean Linux machine it can manage while your host stays yours.

Each jail gets its own:
- Copy-on-write btrfs rootfs snapshot (recompressed with `zstd:15` at image build time)
- Persistent, isolated `/home/sanpedro` — **no host credentials are shared**
- Persistent `/workspace` (managed directory or host bind mount)
- Dedicated OpenCode server port and random password
- Distinct Wayland app-id / window class (`sanpedro-<name>`) for compositor rules (e.g. Hyprland)
- Optional shared physical YubiKey FIDO2/WebAuthn device via virtual UHID + host CTAP2 broker

For step-by-step project setup instructions tailored for AI agents, see [.agents/skills/sanpedro-setup-project/SKILL.md](.agents/skills/sanpedro-setup-project/SKILL.md).

---

## Architecture

```text
Host (Linux / Wayland)
├── sanpedro CLI (crates/sanpedro)
│   ├── loads libkrun dynamically via libloading (krun_ffi.rs)
│   ├── spawns detached runner (`sanpedro __vm-run <name>`) with vm.lock flock
│   ├── connects to guest agent over Unix socket <-> vsock:5000 (control/PTY/RPC)
│   ├── optionally runs Waypipe sidecar on vsock:5001 (display = "waypipe")
│   ├── runs FIDO2 CTAP2 HID broker on vsock:5002 <-> host /dev/hidraw*
│   │   (serialized across all VMs via ~/.local/share/sanpedro/run/fido2.lock)
│   ├── optionally runs host SOCKS5 proxy sidecar on vsock:5003 (run/proxy.sock)
│   │   sharing the jail's network/VPN/DNS stack with the host (RFC 1929 auth on host)
│   └── runs desktop notification broker on vsock:5004 (run/notify.sock)
│       forwarding guest `org.freedesktop.Notifications` with anti-spoofing & rate limiting
│
└── libkrun microVM (per project)
    ├── Kernel: ~/.local/share/sanpedro/kernel/vmlinux (custom 6.12.115 w/ UHID+HIDRAW)
    │           or libkrunfw5 fallback when absent / yubikey.fido2 = false
    ├── Rootfs: projects/<name>/rootfs (btrfs snapshot of rootfs/base)
    ├── virtiofs mounts:
    │   ├── home      -> /home/sanpedro        (rw, isolated per project)
    │   ├── workspace -> /workspace         (rw, managed or workspace_path)
    │   ├── shared    -> ~/.config/sanpedro/shared (ro)
    │   └── custom    -> [[mounts]] entries (ro preferred; forbidden host dirs blocked)
    ├── Overlay file: /sanpedro-boot.json (BootConfig, mode 0444)
    └── /init.sanpedro (static musl crates/sanpedro-agent, PR_SET_CHILD_SUBREAPER)
        ├── mounts virtual filesystems & virtiofs tags
        ├── sets hostname, loopback, /etc/resolv.conf (`options use-vc` for TSI)
        ├── seeds default configs once (never clobbers existing files/symlinks):
        │   ├── ~/.config/opencode/opencode.json  (browse MCP + opencode-agy-auth)
        │   ├── ~/.config/opencode/service.json   (hostname=0.0.0.0, port=<assigned>)
        │   └── ~/.zshrc + ~/.oh-my-zsh -> /usr/share/oh-my-zsh
        ├── starts session dbus-daemon, notification forwarder (`__notify-daemon` -> vsock:5004)
        │   & display bridge (sommelier or waypipe)
        ├── registers virtual UHID FIDO2 device (`1050:0407`) when enabled
        ├── runs enabled XDG .desktop autostart entries when display_ready = true
        ├── optionally serves RFC 1928 SOCKS5 CONNECT proxy on vsock:5003
        └── serves framed JSON RPC on vsock:5000 (exec, PTY, launch_gui, service, shutdown)
```

### vsock Ports

| Port | Constant | Direction / Purpose |
| --- | --- | --- |
| `5000` | `CONTROL_VSOCK_PORT` | Host → guest control RPC, piped/PTY exec, GUI launch, service supervision, shutdown |
| `5001` | `WAYPIPE_VSOCK_PORT` | Optional Waypipe display forwarding (`display = "waypipe"`) |
| `5002` | `FIDO_VSOCK_PORT` | Guest `/dev/uhid` ↔ host CTAP2 HID broker (`run/fido.sock`) |
| `5003` | `PROXY_VSOCK_PORT` | Opt-in host TCP → guest RFC 1928 SOCKS5 proxy (`run/proxy.sock`), bypassing guest IP kill-switches |
| `5004` | `NOTIFY_VSOCK_PORT` | Guest `org.freedesktop.Notifications` → host sanitized desktop notification broker (`run/notify.sock`) |

---

## Repository Layout

```text
Cargo.toml                  Workspace (Rust 2024 edition, MIT)
crates/
├── sanpedro-proto/            Shared wire types & framing (no libkrun deps)
│   └── src/
│       ├── boot.rs         BootConfig, DisplayMode, NetMode, vsock port constants
│       ├── codec.rs        Length-prefixed JSON framing & base64 helpers
│       ├── fido.rs         FIDO2 HID report descriptor, CTAPHID framing & assembler
│       ├── notify.rs       Desktop notification JSON frame types & bounded 16 KiB framing
│       └── rpc.rs          ClientMessage, ServerMessage, ServiceAction, PtySize
├── sanpedro-agent/            Static musl guest init & RPC daemon (/init.sanpedro)
│   └── src/
│       ├── main.rs         Boot sequence & vsock server entrypoint
│       ├── autostart.rs    XDG .desktop parser & launcher (no shell invocation)
│       ├── boot.rs         Hostname, loopback, resolv.conf, permissions, config seeders
│       ├── display.rs      sommelier (cross-domain) and waypipe guest bridges
│       ├── exec.rs         Piped and PTY command execution
│       ├── fido.rs         /dev/uhid virtual FIDO2 device & vsock:5002 relay
│       ├── mounts.rs       Virtual FS + virtiofs/overlay mount setup
│       ├── notify.rs       Pure-Rust `org.freedesktop.Notifications` D-Bus daemon -> vsock:5004
│       ├── proxy.rs        Guest RFC 1928 SOCKS5 server over vsock:5003
│       ├── reaper.rs       Child process reaper (waitpid -1)
│       ├── server.rs       vsock:5000 listener & request dispatch
│       └── service.rs      Supervised background services & handle_launch_gui
└── sanpedro/                  Host CLI (`sanpedro`)
    └── src/
        ├── cli.rs          Target-first clap command tree & SessionConnect timeout policy
        ├── client.rs       AgentClient (connect, timeout, exec_piped, exec_pty, exec_quiet)
        ├── commands.rs     Command handlers, logs, edit, rollback, .desktop autostart & launchers
        ├── completions.rs  Dynamic zsh/bash/fish tab completion (live jail names + subcommands)
        ├── config.rs       GlobalConfig/ProjectConfig TOML parsing & forbidden mount checks
        ├── display.rs      Host display backend planning & Waypipe sidecar guard
        ├── doctor.rs       Host readiness checks (KVM, libkrun, userns, btrfs, kernel, Wayland, FIDO)
        ├── fido.rs         Host CTAP2 HID broker, shared fido2.lock, strict allowlist, notify-send
        ├── krun_ffi.rs     Dynamic libkrun bindings via libloading
        ├── lock.rs         Exclusive vm.lock flock & stale run-file cleanup
        ├── net.rs          Network backend planning (`tsi` and `passt` sidecar)
        ├── notify.rs       Host notification broker (sanitization, anti-spoofing, rate limit, ID map)
        ├── preflight.rs    Pre-boot validation (kernel, libkrun, mounts, display, passt/waypipe)
        ├── proxy.rs        Host TCP SOCKS5 sidecar (RFC 1929 auth + vsock:5003 relay)
        ├── ssh.rs          Opt-in unprivileged guest sshd config, key management & client config
        ├── store.rs        Jail CRUD, btrfs snapshots, port allocation, upgrades & rollback
        ├── userns.rs       Rootless passthrough user namespace (`newuidmap`/`newgidmap`)
        ├── vm.rs           VM launch/stop lifecycle & OpenCode service sync
        └── warp.rs         Opt-in Cloudflare WARP supervision & `warp-cli` helpers
rootfs/
├── Containerfile           Arch guest image (sommelier, Chromium, Ghostty, WireGuard, toolchains)
├── build.sh                Builds musl agent + CLI, podman image, btrfs subvolume + zstd:15
├── chromium-flags.conf     Default Chromium Wayland flags
├── opencode-default.json   Default credential-free OpenCode config (/usr/share/sanpedro/opencode.json)
├── pipewire-virtio-snd.conf PipeWire virtio-snd guest tuning
├── starship.toml           Guest Starship prompt showing jail hostname
└── zshrc                   Cleaned-up microVM zsh config (/usr/share/sanpedro/zshrc)
kernel/
├── Containerfile           Builds libkrun/linux v5.6.4-6.12.115 w/ HID/UHID + WireGuard/nftables
└── build.sh                Shallow git clone + archive fetch (cached in ~/.cache/sanpedro/kernel/)
pkg/
├── arch/PKGBUILD           Arch Linux / AUR build-from-source package (`sanpedro`)
├── arch-bin/PKGBUILD       Arch Linux / AUR pre-compiled package (`sanpedro-bin`)
└── publish-aur.sh          Generates checksums + `.SRCINFO` and publishes both AUR packages
tests/
└── e2e_smoke.sh            End-to-end multi-VM smoke test (isolation, RO mounts, opencode, Hyprland)
.agents/skills/
└── sanpedro-setup-project/    Repo-local agent skill for creating and configuring projects
```

---

## Prerequisites

- Linux x86_64 host with KVM (`/dev/kvm`), `libkrun` (+ `libkrunfw5` for fallback)
- `newuidmap` / `newgidmap` (`shadow`) with `/etc/subuid` and `/etc/subgid` configured for your user
- Rootless `podman` (for building the base rootfs and custom kernel)
- `btrfs` filesystem recommended at `~/.local/share/sanpedro` (falls back to plain directories)
- Rust toolchain with `x86_64-unknown-linux-musl` target installed
- Optional: `passt` (for `net = "passt"` / in-jail WireGuard), `waypipe` (for `display = "waypipe"`), Wayland compositor (e.g. Hyprland), `notify-send` (for guest desktop notifications & YubiKey touch prompts), `opencode` (for `attach`), `jq`/`curl`/`flock` (for `tests/e2e_smoke.sh`)

Run `sanpedro doctor` at any time to verify host prerequisites in one pass.

---

## Installing

### Arch Linux (AUR)

Install the pre-compiled package (no Rust toolchain required) or build from source:

```bash
# Pre-compiled (includes host CLI, static musl guest agent, rootfs/kernel build assets, and shell completions)
yay -S sanpedro-bin

# Or build from source
yay -S sanpedro
```

Then verify host prerequisites and build the base guest rootfs and custom kernel:

```bash
sanpedro doctor
sanpedro image build
sanpedro kernel build
```

### Building from Source

```bash
# Build host CLI (and run checks)
cargo build --release -p sanpedro
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Verify host prerequisites
./target/release/sanpedro doctor

# Build immutable base Arch guest rootfs -> ~/.local/share/sanpedro/rootfs/base
./target/release/sanpedro image build

# Build custom microVM kernel (enables YubiKey FIDO2 UHID + WireGuard/nftables)
# -> ~/.local/share/sanpedro/kernel/vmlinux
./target/release/sanpedro kernel build
```

Note: `SANPEDRO_BTRFS_COMPRESS_LEVEL` (default `15`, range `0..15`) controls `zstd` recompression in `rootfs/build.sh`. `SANPEDRO_DATA_DIR` (or `XDG_DATA_HOME`) overrides `~/.local/share/sanpedro`.

### Shell Completions

San Pedro ships dynamic shell completions that complete live jail names (annotated with running/stopped state, network backend, and port), subcommands, log streams, and flags:

```bash
# zsh (~/.zshrc)
eval "$(sanpedro completions zsh)"

# bash (~/.bashrc)
eval "$(sanpedro completions bash)"

# fish (~/.config/fish/config.fish)
sanpedro completions fish | source
```

---

## Quick Start

```bash
# 1. Create a jail (name must match ^[a-z0-9][a-z0-9-]{0,31}$)
sanpedro init acme
# Or bind a host directory, choose passt networking, and set resources upfront:
sanpedro init corp --workspace ~/src/corp --net passt --cpus 6 --ram 12288

# 2. Enter the jail (omitting a subcommand defaults to an interactive shell and auto-starts the VM)
sanpedro acme                        # opens zsh with Oh My Zsh + Starship
sanpedro acme -- uname -a            # shorthand for one-off `exec`

# 3. Launch native Wayland GUI apps
sanpedro acme chrome https://example.com
sanpedro acme term                   # Ghostty terminal (alias: `sanpedro acme ghostty`)
sanpedro acme term -- btop

# 4. Auto-launch Chromium (or Ghostty) whenever the jail boots
sanpedro acme autostart enable chromium
sanpedro acme autostart list

# 5. Optional: add host app-launcher entries (~/.local/share/applications/)
sanpedro acme desktop install

# 6. Start & pair OpenCode (bound to 0.0.0.0:<port> under TSI, or 127.0.0.1:<port> by default under passt)
sanpedro acme opencode start
sanpedro acme opencode pair

# 7. Inspect logs, edit config, or check health
sanpedro acme logs --list
sanpedro acme logs console -f
sanpedro acme edit
```

---

## CLI Reference

### Global Commands

| Command | Description |
| --- | --- |
| `sanpedro doctor [--json]` | Verify host prerequisites (KVM, libkrun, userns, btrfs, kernel, rootfs, Wayland, YubiKey) |
| `sanpedro image build` | Build/rebuild the base Arch rootfs (`~/.local/share/sanpedro/rootfs/base`) |
| `sanpedro kernel build` | Build the custom UHID + WireGuard/nftables kernel (`~/.local/share/sanpedro/kernel/vmlinux`) |
| `sanpedro init <name> [--workspace DIR] [--net MODE] [--display MODE] [--cpus N] [--ram MIB] [--mount H:G[:ro\|rw]] [--ssh] [--ssh-key KEY] [--proxy] [--warp] [--no-notifications]` | Create a new microVM jail (alias: `new`) |
| `sanpedro ls [--json]` | List jails, running state, backends, and OpenCode ports (alias: `list`) |
| `sanpedro status [--json]` | Detailed status for all jails |
| `sanpedro gc [--dry-run] [--no-podman]` | Remove stale `rootfs.prev` / staging trees and prune dangling Podman images |
| `sanpedro completions <zsh\|bash\|fish>` | Print dynamic shell completion setup script |

### Jail Commands (`sanpedro <jail> [action]`)

| Command | Description |
| --- | --- |
| `sanpedro <jail>` | Interactive PTY zsh shell in `/workspace` (shorthand for `shell`; auto-starts VM) |
| `sanpedro <jail> -- <cmd>...` | Run a one-off command inside `/workspace` (shorthand for `exec`) |
| `sanpedro <jail> shell` | Interactive PTY zsh shell in `/workspace` |
| `sanpedro <jail> exec [-t\|--tty] [--cwd DIR] -- <cmd>...` | Run a command inside the jail |
| `sanpedro <jail> ssh [start\|stop\|status\|logs\|config\|key-add\|key-list\|key-rm]` | Connect via host `ssh` (or manage opt-in pubkey-only guest `sshd`) |
| `sanpedro <jail> proxy [status\|url\|env]` | Print `socks5h://` URL, export shell proxy env vars, or check host proxy listener status |
| `sanpedro <jail> warp [status\|start\|stop\|logs\|cli <args...>]` | Manage the supervised guest Cloudflare WARP daemon (`warp-svc`) or run `warp-cli` |
| `sanpedro <jail> start [--foreground]` | Boot a jail (detached by default) |
| `sanpedro <jail> stop [--force]` | Gracefully shut down (or force-terminate) a running jail |
| `sanpedro <jail> restart [--force]` | Stop (if running) and start a jail |
| `sanpedro <jail> status [--json]` | Detailed status, uptime, services, and active jobs |
| `sanpedro <jail> logs [stream] [-n N] [-f] [--list]` | View or follow host/guest logs (`console`, `supervisor`, `passt`, `waypipe`, `display`, `dbus`, `notify`, `system-dbus`, `pipewire`, `opencode`, `sshd`, `warp`, `chromium`, ...) |
| `sanpedro <jail> chrome [url]` | Launch isolated Chromium on Wayland (`--class=sanpedro-<jail>`) |
| `sanpedro <jail> term [-- <cmd>...]` | Launch Ghostty on Wayland (alias: `ghostty`) |
| `sanpedro <jail> autostart list \| enable <target> \| disable <target>` | Manage guest XDG `.desktop` autostart entries |
| `sanpedro <jail> desktop install \| remove` | Manage host `~/.local/share/applications/sanpedro-<jail>-*.desktop` |
| `sanpedro <jail> opencode` | Run interactive `opencode` in `/workspace` |
| `sanpedro <jail> opencode start \| stop \| status \| logs [--lines N]` | Manage supervised `opencode serve --service` |
| `sanpedro <jail> opencode attach` | Attach host `opencode --server` using jail password |
| `sanpedro <jail> opencode desktop [args...]` | Launch OpenCode Desktop on Wayland |
| `sanpedro <jail> opencode pair [--url URL] [--remote] [--yes]` | Print one-time pairing link & QR code |
| `sanpedro <jail> claude [args...]` | Run `claude` in `/workspace` |
| `sanpedro <jail> agy [args...]` | Run `agy` (Antigravity CLI) in `/workspace` |
| `sanpedro <jail> gh [args...]` | Run `gh` (GitHub CLI) in `/workspace` |
| `sanpedro <jail> edit` | Open `project.toml` in `$VISUAL`/`$EDITOR` and validate on save |
| `sanpedro <jail> upgrade` | Refresh `rootfs/` from `base/` (keeps `rootfs.prev`, `home/`, `workspace/`) |
| `sanpedro <jail> rollback` | Swap `rootfs.prev` back to `rootfs/` |
| `sanpedro <jail> rm [--yes]` | Delete a jail after confirmation (preserves external `workspace_path`) |

---

## Configuration

Unknown TOML keys are rejected (`deny_unknown_fields`) so typos like `ram_mb` surface immediately instead of silently falling back to defaults.

### Global (`~/.config/sanpedro/config.toml`, optional)

```toml
data_dir = "~/.local/share/sanpedro"
shared_dir = "~/.config/sanpedro/shared"
default_cpus = 4
default_ram_mib = 8192
default_net = "tsi"
default_display = "cross-domain"
opencode_port_base = 4101
ssh_port_base = 2221
proxy_port_base = 1081

# [[mounts]]
# host = "~/.agents/skills"
# guest = "/home/sanpedro/.agents/skills"
# ro = true
```

### Per-Jail (`~/.local/share/sanpedro/projects/<name>/project.toml`)

```toml
name = "acme"
cpus = 4
ram_mib = 8192
net = "tsi"                 # "tsi" (default) or "passt" (dual-stack + WireGuard support)
display = "cross-domain"    # "cross-domain", "waypipe", or "none"
clipboard = true
pipewire = true
workspace_path = ""         # empty = managed projects/<name>/workspace

[opencode]
autostart = false
port = 4101                 # auto-allocated, unique per jail
password = "<32-hex>"       # HTTP Basic auth & service.json password

[ssh]
enabled = false             # opt-in pubkey-only guest sshd (persists host keys across upgrades)
port = 2221                 # auto-allocated from global ssh_port_base (2221)
authorized_keys = []        # managed via `sanpedro <jail> ssh key-add ~/.ssh/id_ed25519.pub`

[proxy]
enabled = false             # opt-in SOCKS5 proxy over vsock:5003 (bypasses guest VPN kill-switches)
bind = "127.0.0.1"          # host bind IP (loopback by default)
port = 1081                 # auto-allocated from global proxy_port_base (1081, >= 1024)
username = ""               # optional RFC 1929 auth username (defaults to "sanpedro" if password is set)
password = ""               # optional RFC 1929 auth password (enforced on host sidecar; never in BootConfig)

[notifications]
enabled = true              # forward guest org.freedesktop.Notifications over vsock:5004 (when display != "none")

[warp]
enabled = false             # opt-in headless Cloudflare WARP (`warp-svc`); requires `net = "passt"`
autostart = false           # start `warp-svc` automatically on VM boot (requires `enabled = true`)

[window]
class = "sanpedro-acme"
title_prefix = "[acme] "

[yubikey]
fido2 = true                # falls back gracefully if vmlinux is missing
allowed_rp_ids = []         # empty = allow all; e.g. ["github.com"]

[network]                   # optional passt networking overrides
# ipv4_addr = "10.0.2.15/24"
# ipv4_gateway = "10.0.2.2"
# ipv6 = true
# mtu = 1500
# dns = ["1.1.1.1"]
# tcp_forwards = ["127.0.0.1/4101:4101"]
# udp_forwards = []

[env]
# EDITOR = "nvim"

# Per-jail extra mounts (prefer ro = true)
# [[mounts]]
# host = "~/docs/spec.md"
# guest = "/home/sanpedro/spec.md"
# ro = true
```

### Security & Isolation Guardrails

San Pedro refuses to mount these host directories wholesale (even read-only) in `[[mounts]]` or `workspace_path`:
- `~` (host home directory)
- `~/.claude`
- `~/.config/opencode`
- `~/.gemini`, `~/.gemini/config`
- `~/.ssh`
- `~/.config/gh`
- `~/.config/chromium`

Sensitive files (`project.toml`, `fido.sock`, `fido2.lock`, `proxy.sock`, `notify.sock`, `waypipe.sock`, `passt.sock`, seeded `opencode.json` and `service.json`) use `0600` permissions inside `0700` runtime directories. The FIDO2 broker enforces a strict CTAPHID/CTAP2 allowlist (blocking legacy CTAP1/U2F, `LOCK`, `authenticatorReset`, `setPIN`/`changePIN`, `CredentialManagement`, and duplicate CBOR map keys). Optional SOCKS5 proxy credentials stay strictly on the host sidecar and are never written to `sanpedro-boot.json`. Desktop notifications never expose the host session D-Bus to the guest: only structured JSON frames traverse `vsock:5004` (`MAX_NOTIFY_FRAME_BYTES = 16 KiB`), with strict control-character stripping, icon-name allowlisting, mandatory jail identity prefixing (`[jail]`), per-jail `replaces_id` isolation, and token-bucket rate limiting on the host.

---

## Bundled Guest Environment

- **Shell & prompt:** `zsh` (default login shell), Oh My Zsh (`/usr/share/oh-my-zsh`), `zsh-autosuggestions`, `zsh-syntax-highlighting`, `zsh-completions`, `starship` (seeded `~/.config/starship.toml` showing the `sanpedro-<jail>` hostname), cleaned-up `~/.zshrc`
- **GUI & audio:** `chromium` (seeded `~/.config/chromium-flags.conf`), `ghostty`, `sommelier`, `waypipe`, `xorg-xwayland`, `mesa`, `vulkan-radeon`, `pipewire`, `pipewire-pulse`, `pipewire-alsa`, `wireplumber`, `dbus`, `noto-fonts`, `noto-fonts-emoji`, `wl-clipboard`
- **Networking & VPN:** `iproute2`, `wireguard-tools`, `tailscale`, `cloudflared`, `openconnect`, `openvpn`, Cloudflare WARP headless (`warp-svc`, `warp-cli`, `warp-diag`, `warp-dex`), `openresolv`, `nftables`, `libpcap`, `tpm2-tss`, `nss`, `dmidecode`, `sudo`
- **AI & GitHub:** `opencode` (default config enables `@anthonyhaussman/opencode-agy-auth` and `/usr/local/bin/browse mcp`; edit `rootfs/opencode-default.json` to customize), `opencode-desktop`, `claude-code`, `antigravity-cli`, `github-cli`, `browse` (installed when host Omarchy keyrings are present; optional on non-Omarchy hosts)
- **CLI utilities:** `eza` (+ `/usr/local/bin/exa` symlink), `bat`, `batdoc` (`v1.8.1`), `fzf`, `ripgrep`, `fd`, `jq`, `curl`, `git`, `tmux`, `openssh`, `libfido2` (`fido2-token`), `procps-ng` (`top`), `htop`, `btop`, `less`, `tree`, `lsof`, `strace`, `unzip`, `zip`, `vi`, `vim`
- **Toolchains:** `python`, `python-pip`, `uv`, `rust` (`rustc`, `cargo`, `rustfmt`, `clippy`), `rust-analyzer`, `llvm`, `clang`, `lld`, `gcc`, `pkgconf`, `make`, `cmake`

---

## Notes & Gotchas

1. **OpenCode `service.json` & pairing:**
   - Under `net = "tsi"`, `sanpedro <jail> opencode pair` auto-detects the host LAN IP (pass `--url http://127.0.0.1:<port>` for local-only). Under `net = "passt"`, default TCP forwards bind loopback only (`127.0.0.1:<port>`), so `pair` defaults to `127.0.0.1` unless a non-loopback `tcp_forwards` rule is configured.
   - `sync_opencode_service_config` updates `port` and `password` in `~/.config/opencode/service.json` via env vars (never in `argv`) when starting/attaching/pairing OpenCode.
2. **Custom kernel loading:** `kernel/vmlinux` is automatically loaded whenever `yubikey.fido2 = true` **or** `net = "passt"` (since WireGuard/nftables/policy-routing live in the custom kernel). Without it, San Pedro falls back to `libkrunfw5` for TSI-only VMs with FIDO2 disabled.
3. **Never clobber guest home configs:** boot seeders in `crates/sanpedro-agent/src/boot.rs` preserve existing `opencode.json`/`opencode.jsonc`, `.zshrc`, `.oh-my-zsh`, `starship.toml`, `chromium-flags.conf`, symlinks, and invalid JSON.
4. **Secrets in `sanpedro-boot.json`:** `sanpedro-boot.json` is overlay-mounted `0444`; never place secrets like `opencode.password` in `BootConfig` — send them over vsock `5000` instead.
5. **Graceful stop timeout:** if a jail hits the 8s graceful stop timeout, `sanpedro <jail> stop --force` verifies the PID matches `sanpedro` and terminates the VM process group cleanly while `vm.lock` is held.
6. **Overlay file mount limit:** single-file overlay mounts (`krun_fs_add_overlay_file`) are capped at 16 MiB (`MAX_OVERLAY_FILE_BYTES`) and must be regular read-only files outside `shared_dir`.
7. **Cloudflare WARP + SOCKS5 proxy combo:** create a jail with `sanpedro init corp --warp --proxy` (sets `net = "passt"`, `[warp] enabled = true`, `[proxy] enabled = true`), start WARP (`sanpedro corp warp start`), enroll (`sanpedro corp warp cli registration new <org>`), and connect (`sanpedro corp warp cli connect`). WARP state (`/var/lib/cloudflare-warp`) is symlinked to `/home/sanpedro/.local/state/sanpedro/warp`, so registration and device identity survive `sanpedro corp upgrade`. On the host, `eval "$(sanpedro corp proxy env)"` routes host CLI/browser traffic through the jail's WARP tunnel over `vsock:5003` — unaffected by WARP's guest routing rules or kill-switch.
8. **WARP Linux Device Posture inside `libkrun`:** Require WARP, Gateway, OS version, File, Application, and Client Certificate posture checks work natively inside the microVM. Two hardware-probing checks have expected VM limits: `disk_encryption` inspects guest `lsblk` for `crypt` devices (not present on a virtiofs root), and `serial_number` reads SMBIOS/DMI tables (`dmidecode` / `/sys/class/dmi`) which `libkrun` does not expose.

---

## Testing & Troubleshooting

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
SANPEDRO_SMOKE_SKIP_BUILD=1 ./tests/e2e_smoke.sh   # multi-VM smoke test (uses existing base image)
./tests/e2e_smoke.sh                                # rebuilds base image first, then runs smoke tests
```

Useful commands:
- Host readiness check: `sanpedro doctor`
- List all logs for a jail: `sanpedro <jail> logs --list`
- Follow boot console / display / OpenCode logs: `sanpedro <jail> logs console -f` / `display` / `opencode`
- Verify YubiKey inside guest: `sanpedro <jail> -- fido2-token -L`
- Verify host TSI/passt port binding: `ss -tlnp | grep -E '410[0-9]|krun|passt'`
