# San Pedro

An open-air prison for autonomous agents, corporate compliance stacks, and anything else you don't trust with your host.

Named after El Penal de San Pedro in La Paz — where the guards hold the outer wall and the residents govern everything inside — `sanpedro` puts each environment inside its own Arch Linux microVM powered by [`libkrun`](https://github.com/containers/libkrun). Every jail gets a real KVM boundary, a copy-on-write rootfs, an isolated home directory, and native Wayland windows, with zero host credentials mounted.

Give an autonomous coding agent full root inside its own cell. Hand an intrusive corporate VPN, endpoint sensor, or locked-down browser profile a pristine Linux host it can police to its heart's content — while your actual machine stays sovereign. Separate identities, clients, and blast radii without dual-booting, carrying a second laptop, or letting someone else's tooling colonize your host.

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
│   └── runs FIDO2 CTAP2 HID broker on vsock:5002 <-> host /dev/hidraw*
│       (serialized across all VMs via ~/.local/share/sanpedro/run/fido2.lock)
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
        ├── starts session dbus-daemon & display bridge (sommelier or waypipe)
        ├── registers virtual UHID FIDO2 device (`1050:0407`) when enabled
        ├── runs enabled XDG .desktop autostart entries when display_ready = true
        └── serves framed JSON RPC on vsock:5000 (exec, PTY, launch_gui, service, shutdown)
```

### vsock Ports

| Port | Constant | Direction / Purpose |
| --- | --- | --- |
| `5000` | `CONTROL_VSOCK_PORT` | Host → guest control RPC, piped/PTY exec, GUI launch, service supervision, shutdown |
| `5001` | `WAYPIPE_VSOCK_PORT` | Optional Waypipe display forwarding (`display = "waypipe"`) |
| `5002` | `FIDO_VSOCK_PORT` | Guest `/dev/uhid` ↔ host CTAP2 HID broker (`run/fido.sock`) |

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
│       ├── reaper.rs       Child process reaper (waitpid -1)
│       ├── server.rs       vsock:5000 listener & request dispatch
│       └── service.rs      Supervised background services & handle_launch_gui
└── sanpedro/                  Host CLI (`sanpedro`)
    └── src/
        ├── cli.rs          clap command tree & Socket/Timeout SessionConnect policy
        ├── client.rs       AgentClient (connect, timeout, exec_piped, exec_pty, exec_quiet)
        ├── commands.rs     Command handlers, argv builders, .desktop autostart & host launchers
        ├── config.rs       GlobalConfig/ProjectConfig TOML parsing & forbidden mount checks
        ├── display.rs      Host display backend planning & Waypipe sidecar guard
        ├── fido.rs         Host CTAP2 HID broker, shared fido2.lock, RP ID allowlist, notify-send
        ├── krun_ffi.rs     Dynamic libkrun bindings via libloading
        ├── lock.rs         Exclusive vm.lock flock & stale run-file cleanup
        ├── net.rs          Network backend planning (`tsi`)
        ├── preflight.rs    Pre-boot validation (kernel, libkrun, mounts, display)
        ├── store.rs        Project CRUD, btrfs snapshots, port allocation, upgrades
        └── vm.rs           VM launch/stop lifecycle & OpenCode service sync
rootfs/
├── Containerfile           Arch guest image (sommelier, Chromium, Ghostty, AI CLIs, toolchains)
├── build.sh                Builds musl agent, podman image, exports btrfs subvolume + zstd:15
├── opencode-default.json   Default credential-free OpenCode config (/usr/share/sanpedro/opencode.json)
└── zshrc                   Cleaned-up microVM zsh config (/usr/share/sanpedro/zshrc)
kernel/
├── Containerfile           Builds libkrun/linux v5.6.4-6.12.115 w/ HID/HIDRAW/UHID enabled
└── build.sh                Shallow git clone + archive fetch (cached in ~/.cache/sanpedro/kernel/)
tests/
└── e2e_smoke.sh            End-to-end multi-VM smoke test (isolation, RO mounts, opencode, Hyprland)
.agents/skills/
└── sanpedro-setup-project/    Repo-local agent skill for creating and configuring projects
```

---

## Prerequisites

- Linux x86_64 host with KVM (`/dev/kvm`), `libkrun` (+ `libkrunfw5` for fallback)
- Rootless `podman` (for building the base rootfs and custom kernel)
- `btrfs` filesystem recommended at `~/.local/share/sanpedro` (falls back to plain directories)
- Rust toolchain with `x86_64-unknown-linux-musl` target installed
- Optional: Wayland compositor (Hyprland), `notify-send` (for YubiKey touch prompts), `jq`, `curl`, `flock` (for `tests/e2e_smoke.sh`)

---

## Building

```bash
# Build host CLI (and run checks)
cargo build --release -p sanpedro
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline

# Build immutable base Arch guest rootfs -> ~/.local/share/sanpedro/rootfs/base
./target/release/sanpedro image build

# Build custom microVM kernel (enables YubiKey FIDO2/WebAuthn via UHID)
# -> ~/.local/share/sanpedro/kernel/vmlinux
./target/release/sanpedro kernel build
```

Note: `SANPEDRO_BTRFS_COMPRESS_LEVEL` (default `15`, range `0..15`) controls `zstd` recompression in `rootfs/build.sh`. `SANPEDRO_DATA_DIR` overrides `~/.local/share/sanpedro`.

---

## Quick Start

```bash
# 1. Create a workspace (name must match ^[a-z0-9][a-z0-9-]{0,31}$)
sanpedro init acme
# Or bind an existing host directory at /workspace:
sanpedro init acme --workspace ~/src/acme

# 2. Boot and enter the VM (shell/exec/chrome/term/opencode also auto-start)
sanpedro start acme
sanpedro shell acme                  # opens zsh with Oh My Zsh + Starship

# 3. Launch native Wayland GUI apps
sanpedro chrome acme https://example.com
sanpedro term acme                   # Ghostty terminal (alias: `sanpedro ghostty acme`)
sanpedro term acme -- btop

# 4. Auto-launch Chromium (or Ghostty) whenever the VM boots
sanpedro autostart acme enable chromium
sanpedro autostart acme list

# 5. Optional: add host app-launcher entries (~/.local/share/applications/)
sanpedro desktop acme install

# 6. Start & pair OpenCode (mapped to the project's dedicated port on 0.0.0.0)
sanpedro opencode acme start
sanpedro opencode acme pair
sanpedro opencode acme pair --url http://<host-lan-ip>:4101
```

---

## CLI Reference

| Command | Description |
| --- | --- |
| `sanpedro image build` | Build/rebuild the base Arch rootfs (`~/.local/share/sanpedro/rootfs/base`) |
| `sanpedro kernel build` | Build the custom UHID/HIDRAW kernel (`~/.local/share/sanpedro/kernel/vmlinux`) |
| `sanpedro init <name> [--workspace DIR]` | Create a new isolated project workspace |
| `sanpedro list` | List projects, state, backends, and OpenCode ports |
| `sanpedro status [name]` | Detailed status for one or all projects |
| `sanpedro start <name> [--foreground]` | Boot a project microVM (detached by default) |
| `sanpedro stop <name> [--force]` | Gracefully shut down (or terminate) a running VM |
| `sanpedro shell <name>` | Interactive PTY zsh shell in `/workspace` |
| `sanpedro exec <name> [--cwd DIR] -- <cmd>...` | Run a command inside the VM |
| `sanpedro chrome <name> [url]` | Launch isolated Chromium on Wayland (`--class=sanpedro-<name>`) |
| `sanpedro term <name> [-- <cmd>...]` | Launch Ghostty on Wayland (alias: `ghostty`) |
| `sanpedro opencode-desktop <name> [-- <args>...]` | Launch OpenCode Desktop on Wayland (also `sanpedro opencode <name> desktop`) |
| `sanpedro autostart <name> list` | List guest XDG `.desktop` autostart entries |
| `sanpedro autostart <name> enable <chromium\|ghostty\|opencode-desktop\|path.desktop> [args...]` | Enable guest boot autostart entry |
| `sanpedro autostart <name> disable <target>` | Disable guest boot autostart entry |
| `sanpedro desktop <name> install \| remove` | Manage host `~/.local/share/applications/sanpedro-<name>-*.desktop` |
| `sanpedro opencode <name>` | Run interactive `opencode` in `/workspace` |
| `sanpedro opencode <name> start \| stop \| status \| logs [--lines N]` | Manage supervised `opencode serve --service` |
| `sanpedro opencode <name> attach` | Attach host `opencode --server` using project password |
| `sanpedro opencode <name> desktop [args...]` | Launch OpenCode Desktop on Wayland |
| `sanpedro opencode <name> pair [--url URL] [--remote] [--yes]` | Print one-time pairing link & QR code |
| `sanpedro claude <name> [args...]` | Run `claude` in `/workspace` |
| `sanpedro agy <name> [args...]` | Run `agy` (Antigravity CLI) in `/workspace` |
| `sanpedro gh <name> [args...]` | Run `gh` (GitHub CLI) in `/workspace` |
| `sanpedro upgrade <name>` | Refresh `rootfs/` from `base/` (keeps `rootfs.prev`, `home/`, `workspace/`) |
| `sanpedro gc [--dry-run] [--no-podman]` | Remove stale `rootfs.prev` / staging trees and prune dangling Podman images |
| `sanpedro rm <name> [--yes]` | Delete a project after confirmation |

---

## Configuration

### Global (`~/.config/sanpedro/config.toml`, optional)

```toml
data_dir = "~/.local/share/sanpedro"
shared_dir = "~/.config/sanpedro/shared"
default_cpus = 4
default_ram_mib = 8192
default_net = "tsi"
default_display = "cross-domain"
opencode_port_base = 4101

# [[mounts]]
# host = "~/.agents/skills"
# guest = "/home/sanpedro/.agents/skills"
# ro = true
```

### Per-Project (`~/.local/share/sanpedro/projects/<name>/project.toml`)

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
port = 4101                 # auto-allocated, unique per project
password = "<32-hex>"       # HTTP Basic auth & service.json password

[window]
class = "sanpedro-acme"
title_prefix = "[acme] "

[yubikey]
fido2 = true                # falls back gracefully if vmlinux is missing
allowed_rp_ids = []         # empty = allow all; e.g. ["github.com"]

[env]
# EDITOR = "nvim"
```

### Security & Isolation Guardrails

San Pedro refuses to mount these host directories wholesale (even read-only) in `[[mounts]]`:
- `~` (host home directory)
- `~/.claude`
- `~/.config/opencode`
- `~/.gemini`, `~/.gemini/config`
- `~/.ssh`
- `~/.config/gh`
- `~/.config/chromium`

Config files and lock/socket files (`project.toml`, `fido.sock`, `fido2.lock`, seeded `opencode.json` and `service.json`) are created with `0600` permissions.

---

## Bundled Guest Environment

- **Shell & prompt:** `zsh` (default login shell), Oh My Zsh (`/usr/share/oh-my-zsh`), `zsh-autosuggestions`, `zsh-syntax-highlighting`, `zsh-completions`, `starship` (seeded `~/.config/starship.toml` showing the `sanpedro-<project>` hostname), cleaned-up `~/.zshrc`
- **GUI:** `chromium` (seeded `~/.config/chromium-flags.conf`), `ghostty`, `sommelier`, `waypipe`, `xorg-xwayland`, `mesa`, `vulkan-radeon`, `pipewire`, `noto-fonts`, `noto-fonts-emoji`, `wl-clipboard`
- **AI & GitHub:** `opencode` (default config enables `@anthonyhaussman/opencode-agy-auth` and `/usr/local/bin/browse mcp`; edit `rootfs/opencode-default.json` to customize), `opencode-desktop`, `claude-code`, `antigravity-cli`, `github-cli`, `browse` (MCP server at `/usr/local/bin/browse`)
- **CLI utilities:** `eza` (+ `/usr/local/bin/exa` symlink), `bat`, `batdoc` (`v1.8.1`), `fzf`, `ripgrep`, `fd`, `jq`, `curl`, `git`, `tmux`, `openssh`, `libfido2` (`fido2-token`), `procps-ng` (`top`), `htop`, `btop`, `less`, `tree`, `lsof`, `strace`, `unzip`, `zip`, `vi`, `vim`
- **Toolchains:** `python`, `python-pip`, `uv`, `rust` (`rustc`, `cargo`, `rustfmt`, `clippy`), `rust-analyzer`, `llvm`, `clang`, `lld`, `gcc`, `pkgconf`, `make`, `cmake`

---

## Notes & Gotchas for Future Agents

1. **OpenCode `service.json` & `--service` mode:**
   - OpenCode v2's `opencode pair` does not accept `--server`; it reads `~/.config/opencode/service.json` and connects to `opencode serve --service`.
   - `opencode serve --service` **ignores `OPENCODE_SERVER_PASSWORD`** and generates a random password unless `password` is already present in `service.json`. San Pedro's `sync_opencode_service_config` writes `port`, `password`, and default `hostname = "0.0.0.0"` via `AgentClient::exec_quiet` with env vars (never in `argv`).
   - Without an explicit `port` in `service.json`, guest OpenCode defaults to `49374` and collides with the host's OpenCode service over `libkrun` TSI.
   - Inside the guest, TSI reports dummy IP `203.0.113.1`. On the host, use `http://127.0.0.1:<port>`; from other devices, pass `--url http://<host-ip>:<port>`.
2. **TSI networking:**
   - `libkrun` TSI proxies TCP sockets directly on the host — a guest listening on `0.0.0.0:4101` appears in host `ss -tlnp` as `libkrun VM` on `0.0.0.0:4101` (and may not appear in guest `/proc/net/tcp`).
   - Guest `/etc/resolv.conf` uses `options use-vc` under TSI so DNS uses TCP.
3. **Never edit `rootfs/build.sh` while it is executing:** bash reads scripts incrementally by byte offset and will fail with a syntax error after `podman build` completes.
4. **Never clobber guest home configs:** boot seeders in `crates/sanpedro-agent/src/boot.rs` preserve existing `opencode.json`/`opencode.jsonc`, `.zshrc`, `.oh-my-zsh`, `starship.toml`, `chromium-flags.conf`, explicit `service.json` hostnames/passwords, symlinks, and invalid JSON.
5. **Custom kernel fetching:** `kernel/build.sh` uses shallow `git clone --depth 1` + `git archive` (cached in `~/.cache/sanpedro/kernel/`) because `codeload.github.com` throttles anonymous tarballs.
6. **XDG `.desktop` autostart:** `crates/sanpedro-agent/src/autostart.rs` parses `[Desktop Entry]` directly (no shell) and launches via `handle_launch_gui`. `Terminal=true`, `Hidden=true`, and `X-GNOME-Autostart-enabled=false` entries are skipped.
7. **Secrets in `sanpedro-boot.json`:** `sanpedro-boot.json` is overlay-mounted `0444`; do not put secrets like `opencode.password` in `BootConfig` — pass them over vsock `5000` instead.
8. **Shared YubiKey FIDO2:** requires `CONFIG_HID=y`, `CONFIG_HID_GENERIC=y`, `CONFIG_HIDRAW=y`, `CONFIG_UHID=y` (provided by `sanpedro kernel build`). Host broker dynamically discovers `/dev/hidraw*` with usage page `0xF1D0`, validates CBOR `rp.id`/`rpId` against `allowed_rp_ids` (`0x27` denial), skips `notify-send` on silent `options.up = false` probes, and serializes transactions across VMs via `fido2.lock`.
9. **Graceful stop timeout:** running VMs occasionally hit the 8s graceful stop timeout (likely waiting on guest child cleanup / open sessions); `sanpedro stop <name> --force` terminates the VM process group cleanly while `vm.lock` is held.
10. **Overlay file mount limit:** single-file overlay mounts (`krun_fs_add_overlay_file`) are capped at 16 MiB (`MAX_OVERLAY_FILE_BYTES` in `crates/sanpedro/src/preflight.rs`) and must be regular files (no FIFOs, sockets, or devices). They apply only to read-only files outside `shared_dir`. Place larger read-only files or directories in `shared_dir`, or mount them as a read-only `virtiofs` directory.
11. **Guest agent (`sanpedro-agent`) TCB scope:** growth for v1 keeps boot simple and small with one privileged process. That process handles subreaping, session D-Bus, the display bridge, FIDO2 UHID, XDG autostart, service supervision, guest networking, and audio setup. It is therefore a large trusted component inside the guest; future hardening can split privileged boot/network setup from unprivileged per-session helpers (display, audio, autostart).
12. **Cross-domain display environment isolation:** formerly `display.rs` mutated the host process environment (`DISPLAY`, `PIPEWIRE_RUNTIME_DIR`, `PIPEWIRE_REMOTE`) before starting `libkrun`. With the `__vm-krun` user-namespace child split, those overrides apply only to the child `Command` environment, so a host supervisor process never mutates its own environment — safe for concurrent VMs in one process.

---

## Testing & Troubleshooting

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline
./tests/e2e_smoke.sh                  # full multi-VM smoke test (requires base image)
```

Useful logs:
- Host / guest boot console: `~/.local/share/sanpedro/projects/<name>/run/console.log`
- Display bridge: `sanpedro exec <name> -- cat /home/sanpedro/.local/state/sanpedro/display.log`
- OpenCode server: `sanpedro opencode <name> logs`
- GUI & autostart logs: `sanpedro exec <name> -- ls /home/sanpedro/.local/state/sanpedro/` (`chromium.log`, `ghostty.log`, `autostart-*.log`, `dbus.log`)
- Verify YubiKey inside guest: `sanpedro exec <name> -- fido2-token -L`
- Verify host TSI port binding: `ss -tlnp | grep -E '410[0-9]|krun'`
