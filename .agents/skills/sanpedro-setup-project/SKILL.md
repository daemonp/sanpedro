---
name: sanpedro-setup-project
description: Use when creating, configuring, starting, upgrading, or troubleshooting an isolated San Pedro microVM jail in this repository (sanpedro init, project.toml, OpenCode server/pair, Ghostty/Chromium, .desktop autostart, host launchers, YubiKey FIDO2, or read-only mounts).
---

# Setting Up a San Pedro Jail

San Pedro runs self-governing Arch Linux microVM jails via `libkrun` — an open-air prison for autonomous agents, intrusive corporate stacks, or separate work identities. Each jail gets its own btrfs rootfs snapshot, isolated `/home/sanpedro` (no host credentials shared), workspace mount, dedicated OpenCode server port, Wayland window class, and optional shared YubiKey FIDO2/WebAuthn device.

## Prerequisites

1. Build or locate the CLI binary (`./target/release/sanpedro`, or `sanpedro` if on `PATH`).
2. Ensure the base rootfs exists (`~/.local/share/sanpedro/rootfs/base`):
   ```bash
   sanpedro image build
   ```
3. Optional — build the custom kernel (`~/.local/share/sanpedro/kernel/vmlinux`) to enable shared YubiKey FIDO2/WebAuthn over UHID:
   ```bash
   sanpedro kernel build
   ```
   Without it, San Pedro automatically falls back to `libkrunfw5` with FIDO2 disabled.

## 1. Initialize a Project

Project names must match `^[a-z0-9][a-z0-9-]{0,31}$`.

```bash
# Managed empty workspace under ~/.local/share/sanpedro/projects/<name>/workspace
sanpedro init acme

# Or mount an existing host directory at /workspace inside the VM
sanpedro init acme --workspace ~/src/acme
```

This creates `~/.local/share/sanpedro/projects/<name>/`:
- `project.toml` — per-project settings and generated OpenCode port/password
- `rootfs/` — writable snapshot of `rootfs/base`
- `home/` — persistent isolated `/home/sanpedro`
- `workspace/` — persistent `/workspace` (unless `workspace_path` points elsewhere)
- `run/` — runtime sockets, `console.log`, `vm.pid`, `vm.lock`

Verify creation:
```bash
sanpedro list
sanpedro status acme
```

## 2. Configure `project.toml` (Optional)

Edit `~/.local/share/sanpedro/projects/<name>/project.toml`:

```toml
name = "acme"
cpus = 4
ram_mib = 8192
net = "tsi"                 # "tsi" (default)
display = "cross-domain"    # "cross-domain" (default), "waypipe", or "none"
clipboard = true
pipewire = true
workspace_path = ""         # empty = managed projects/<name>/workspace

[opencode]
autostart = false           # set true to start `opencode serve --service` on boot
port = 4101                 # auto-allocated from global opencode_port_base (4101)
password = "<generated>"    # used for HTTP Basic auth and pairing

[window]
class = "sanpedro-acme"        # Wayland app-id / Hyprland window class
title_prefix = "[acme] "

[yubikey]
fido2 = true                # requires `sanpedro kernel build`
allowed_rp_ids = []         # empty = allow all; e.g. ["github.com", "acme.okta.com"]

[env]
# EDITOR = "nvim"

# Extra host mounts (prefer ro = true for reference/skills directories)
# [[mounts]]
# host = "~/.agents/skills"
# guest = "/home/sanpedro/.agents/skills"
# ro = true
```

Global defaults live in `~/.config/sanpedro/config.toml` (optional; fields: `data_dir`, `shared_dir`, `default_cpus`, `default_ram_mib`, `default_net`, `default_display`, `opencode_port_base`, `mounts`).

**Forbidden host mounts:** San Pedro refuses to mount these directories wholesale to protect host credentials: `~`, `~/.claude`, `~/.config/opencode`, `~/.gemini`, `~/.gemini/config`, `~/.ssh`, `~/.config/gh`, and `~/.config/chromium`.

## 3. Boot and Launch GUI Apps

```bash
sanpedro start acme                       # boot detached (auto-started by shell/exec/chrome/term/opencode)
sanpedro shell acme                       # interactive shell in /workspace
sanpedro exec acme -- ls -la              # run a one-off command

sanpedro chrome acme                      # launch isolated Chromium (Wayland)
sanpedro chrome acme https://example.com  # open a specific URL
sanpedro term acme                        # launch Ghostty terminal (alias: `sanpedro ghostty acme`)
sanpedro term acme -- btop                # run a command inside Ghostty
sanpedro opencode-desktop acme            # launch OpenCode Desktop (also `sanpedro opencode acme desktop`)
```

Bundled guest tools include `top`, `htop`, `btop`, `less`, `tree`, `lsof`, `strace`, `wl-clipboard`, `unzip`, `zip`, `git`, `tmux`, `ripgrep`, `fd`, `jq`, `curl`, `gh`, `fido2-token`, `python`/`uv`, `rust`/`cargo`/`rust-analyzer`, `llvm`/`clang`/`lld`, `opencode`, `claude`, `agy`, and `browse`.

## 4. Enable `.desktop` Autostart and Host Launchers

San Pedro's guest agent runs enabled XDG `.desktop` entries from `/etc/xdg/autostart/` and `~/.config/autostart/` (user overrides system by filename) once the Wayland display socket is ready.

```bash
# Auto-launch Chromium, Ghostty, or OpenCode Desktop whenever the VM boots
sanpedro autostart acme enable chromium
sanpedro autostart acme enable chromium https://app.acme.com
sanpedro autostart acme enable ghostty
sanpedro autostart acme enable opencode-desktop

# Or install a custom .desktop file into the guest's ~/.config/autostart/
sanpedro autostart acme enable ./my-app.desktop

# Inspect or disable
sanpedro autostart acme list
sanpedro autostart acme disable chromium
```

To add one-click launchers to the host app menu (`~/.local/share/applications/sanpedro-<name>-{chromium,ghostty,opencode-desktop}.desktop`):

```bash
sanpedro desktop acme install
sanpedro desktop acme remove
```

## 5. Set Up OpenCode and Other AI Tools

On first boot, San Pedro seeds `~/.config/opencode/opencode.json` (mode `0600`) with the `browse` MCP server (`/usr/local/bin/browse mcp`) and `@anthonyhaussman/opencode-agy-auth` plugin, never overwriting an existing `opencode.json`/`opencode.jsonc`. No host credentials are copied.

San Pedro also seeds `~/.config/opencode/service.json` with `hostname = "0.0.0.0"` and the project's assigned `port` so client VMs never collide on OpenCode's default port (`49374`).

```bash
# Interactive CLIs (run in /workspace inside the VM)
sanpedro opencode acme
sanpedro claude acme
sanpedro agy acme
sanpedro gh acme auth login

# Managed headless OpenCode server (mapped to project's port on 0.0.0.0)
sanpedro opencode acme start
sanpedro opencode acme status
sanpedro opencode acme logs --lines 100
sanpedro opencode acme attach             # attach host `opencode --server`
sanpedro opencode acme stop

# One-time pairing link + QR code
sanpedro opencode acme pair
sanpedro opencode acme pair --url http://<host-lan-ip>:<port>
sanpedro opencode acme pair --remote --yes
```

**TSI pairing note:** Inside the guest, TSI reports dummy IP `203.0.113.1`. On the host, use `http://127.0.0.1:<port>/...`; for another device on your LAN or tailnet, pass `--url http://<host-ip>:<port>`.

## 6. Authenticate Inside the Guest

- **YubiKey FIDO2/WebAuthn:** Enabled automatically when `yubikey.fido2 = true` and the custom kernel exists. Verify with `sanpedro exec acme -- fido2-token -L`. All VMs serialize access through `~/.local/share/sanpedro/run/fido2.lock` and show a host `notify-send` prompt when touch is required.
- **Browser pairing for `browse` MCP:** `browse` is already baked into the guest image at `/usr/local/bin/browse`. Do **not** run `curl ... | bash` or install a second copy into `~/.local/bin/browse`. Inside the project VM, install the browser extension in the isolated Chromium and run `/usr/local/bin/browse pair` (the guest MCP server also uses `/usr/local/bin/browse mcp`) to keep browser sessions isolated per client.
- **Cold plugin download:** The first `opencode` run in a new project downloads `@anthonyhaussman/opencode-agy-auth` into that client's isolated `~/.cache/opencode/npm` and may take a minute or two.

## 7. Maintain, Upgrade, and Troubleshoot

```bash
sanpedro stop acme                        # graceful shutdown
sanpedro stop acme --force                # terminate immediately if graceful times out
sanpedro upgrade acme                     # refresh rootfs/ from base/; preserves home/ and workspace/
sanpedro rm acme                          # delete project (prompts for confirmation)
```

Logs to check when something goes wrong:
- VM boot / agent: `~/.local/share/sanpedro/projects/<name>/run/console.log`
- Display bridge: `sanpedro exec <name> -- cat /home/sanpedro/.local/state/sanpedro/display.log`
- OpenCode server: `sanpedro opencode <name> logs`
- Autostart apps: `sanpedro exec <name> -- ls /home/sanpedro/.local/state/sanpedro/` (`autostart-<id>.log`)
- GUI apps: `chromium.log`, `ghostty.log` under `/home/sanpedro/.local/state/sanpedro/`
