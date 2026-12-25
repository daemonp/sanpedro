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

# Optional: enable opt-in SOCKS5 proxy sharing the jail's network/VPN stack (vsock:5003)
sanpedro init corp --net passt --proxy

# Optional: disable guest-to-host desktop notifications (enabled by default for GUI jails)
sanpedro init quiet --no-notifications

# Optional: enable Cloudflare WARP + SOCKS5 proxy (`--warp` defaults `--net` to `passt`)
sanpedro init corp --warp --proxy
```

This creates `~/.local/share/sanpedro/projects/<name>/`:
- `project.toml` — per-project settings and generated OpenCode port/password
- `rootfs/` — writable snapshot of `rootfs/base`
- `home/` — persistent isolated `/home/sanpedro`
- `workspace/` — persistent `/workspace` (unless `workspace_path` points elsewhere)
- `run/` — runtime sockets, `console.log`, `vm.pid`, `vm.lock`

Verify creation:
```bash
sanpedro ls
sanpedro acme status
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

[proxy]
enabled = false             # set true (or init with --proxy) to expose SOCKS5 over vsock:5003
bind = "127.0.0.1"          # host bind IP (loopback by default)
port = 1081                 # auto-allocated from global proxy_port_base (1081, >= 1024)
username = ""               # optional RFC 1929 auth (defaults to "sanpedro" when password is set)
password = ""               # optional RFC 1929 auth password (enforced on host sidecar only)

[notifications]
enabled = true              # forwards guest org.freedesktop.Notifications via vsock:5004 when display != "none"

[warp]
enabled = false             # opt-in Cloudflare WARP (`warp-svc`); requires `net = "passt"`
autostart = false           # start `warp-svc` automatically on VM boot (requires `enabled = true`)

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

Global defaults live in `~/.config/sanpedro/config.toml` (optional; fields: `data_dir`, `shared_dir`, `default_cpus`, `default_ram_mib`, `default_net`, `default_display`, `opencode_port_base`, `ssh_port_base`, `proxy_port_base`, `mounts`).

**Forbidden host mounts:** San Pedro refuses to mount these directories wholesale to protect host credentials: `~`, `~/.claude`, `~/.config/opencode`, `~/.gemini`, `~/.gemini/config`, `~/.ssh`, `~/.config/gh`, and `~/.config/chromium`.

## 3. Boot and Launch GUI Apps

```bash
sanpedro acme                             # interactive shell in /workspace (auto-starts VM)
sanpedro acme start                       # boot detached
sanpedro acme -- ls -la                   # shorthand for `exec`
sanpedro acme exec -t -- htop             # exec with PTY
sanpedro acme ssh key-add ~/.ssh/id_ed25519.pub
sanpedro acme ssh                         # connect via opt-in pubkey-only guest sshd
sanpedro acme ssh config                  # print ~/.ssh/config stanza (for VS Code/Zed/rsync)
sanpedro acme proxy status                # inspect opt-in SOCKS5 proxy (vsock:5003) & listener status
sanpedro acme proxy url                   # print socks5h://127.0.0.1:<port>
eval "$(sanpedro acme proxy env)"         # export ALL_PROXY / HTTP_PROXY / HTTPS_PROXY in host shell
sanpedro acme warp start                  # start guest Cloudflare WARP daemon (`warp-svc`) + system D-Bus
sanpedro acme warp status                 # show daemon status and `warp-cli status`
sanpedro acme warp cli registration new <org>  # enroll in Zero Trust org (state persists across upgrade)
sanpedro acme warp cli connect            # connect WARP tunnel
sanpedro acme warp logs --lines 100       # print recent `warp-svc` logs
sanpedro acme warp stop                   # stop guest `warp-svc`

sanpedro acme chrome                      # launch isolated Chromium (Wayland)
sanpedro acme chrome https://example.com  # open a specific URL
sanpedro acme term                        # launch Ghostty terminal (alias: `sanpedro acme ghostty`)
sanpedro acme term -- btop                # run a command inside Ghostty
sanpedro acme opencode desktop            # launch OpenCode Desktop
```

Bundled guest tools include `top`, `htop`, `btop`, `less`, `tree`, `lsof`, `strace`, `wl-clipboard`, `unzip`, `zip`, `git`, `tmux`, `ripgrep`, `fd`, `jq`, `curl`, `gh`, `fido2-token`, `tailscale`, `cloudflared`, `openconnect`, `openvpn`, `wireguard-tools`, `warp-svc`/`warp-cli`, `python`/`uv`, `rust`/`cargo`/`rust-analyzer`, `llvm`/`clang`/`lld`, `opencode`, `claude`, `agy`, and `browse`.

**WARP + SOCKS5 & Device Posture notes:** Combine `net = "passt"` with `[warp] enabled = true` and `[proxy] enabled = true` (or `sanpedro init corp --warp --proxy`) to share the jail's WARP tunnel with host tools over `vsock:5003` while keeping WARP registration persistent under `/home/sanpedro/.local/state/sanpedro/warp` across `sanpedro <jail> upgrade`. Require WARP, Gateway, OS version, File, Application, and Client Certificate posture checks work natively; `disk_encryption` (checks guest `lsblk` `crypt`) and `serial_number` (reads SMBIOS/DMI tables not exposed by `libkrun`) are not satisfied inside a libkrun microVM.

## 4. Enable `.desktop` Autostart and Host Launchers

San Pedro's guest agent runs enabled XDG `.desktop` entries from `/etc/xdg/autostart/` and `~/.config/autostart/` (user overrides system by filename) once the Wayland display socket is ready.

```bash
# Auto-launch Chromium, Ghostty, or OpenCode Desktop whenever the VM boots
sanpedro acme autostart enable chromium
sanpedro acme autostart enable chromium https://app.acme.com
sanpedro acme autostart enable ghostty
sanpedro acme autostart enable opencode-desktop

# Or install a custom .desktop file into the guest's ~/.config/autostart/
sanpedro acme autostart enable ./my-app.desktop

# Inspect or disable
sanpedro acme autostart list
sanpedro acme autostart disable chromium
```

To add one-click launchers to the host app menu (`~/.local/share/applications/sanpedro-<name>-{chromium,ghostty,opencode-desktop}.desktop`):

```bash
sanpedro acme desktop install
sanpedro acme desktop remove
```

## 5. Set Up OpenCode and Other AI Tools

On first boot, San Pedro seeds `~/.config/opencode/opencode.json` (mode `0600`) with the `browse` MCP server (`/usr/local/bin/browse mcp`) and `@anthonyhaussman/opencode-agy-auth` plugin, never overwriting an existing `opencode.json`/`opencode.jsonc`. No host credentials are copied.

San Pedro also seeds `~/.config/opencode/service.json` with `hostname = "0.0.0.0"` and the jail's assigned `port` so jails never collide on OpenCode's default port (`49374`).

```bash
# Interactive CLIs (run in /workspace inside the VM)
sanpedro acme opencode
sanpedro acme claude
sanpedro acme agy
sanpedro acme gh auth login

# Managed headless OpenCode server
sanpedro acme opencode start
sanpedro acme opencode status
sanpedro acme opencode logs --lines 100
sanpedro acme opencode attach             # attach host `opencode --server`
sanpedro acme opencode stop

# One-time pairing link + QR code
sanpedro acme opencode pair
sanpedro acme opencode pair --url http://<host-lan-ip>:<port>
sanpedro acme opencode pair --remote --yes
```

**Pairing note:** Under `net = "tsi"`, `pair` auto-detects the host LAN IP (pass `--url http://127.0.0.1:<port>` for local-only). Under `net = "passt"`, default forwards bind `127.0.0.1:<port>` only.

## 6. Authenticate Inside the Guest

- **YubiKey FIDO2/WebAuthn:** Enabled automatically when `yubikey.fido2 = true` and the custom kernel exists. Verify with `sanpedro acme -- fido2-token -L`. All VMs serialize access through `~/.local/share/sanpedro/run/fido2.lock` and show a host `notify-send` prompt when touch is required.
- **Browser pairing for `browse` MCP:** `browse` is already baked into the guest image at `/usr/local/bin/browse`. Do **not** run `curl ... | bash` or install a second copy into `~/.local/bin/browse`. Inside the jail, install the browser extension in the isolated Chromium and run `/usr/local/bin/browse pair` (the guest MCP server also uses `/usr/local/bin/browse mcp`) to keep browser sessions isolated per jail.
- **Cold plugin download:** The first `opencode` run in a new jail downloads `@anthonyhaussman/opencode-agy-auth` into that jail's isolated `~/.cache/opencode/npm` and may take a minute or two.

## 7. Maintain, Upgrade, and Troubleshoot

```bash
sanpedro doctor                           # check host prerequisites
sanpedro acme edit                        # edit project.toml in $EDITOR + validate on save
sanpedro acme stop                        # graceful shutdown
sanpedro acme stop --force                # terminate immediately if graceful times out
sanpedro acme restart                     # stop + start
sanpedro acme upgrade                     # refresh rootfs/ from base/; preserves home/ and workspace/
sanpedro acme rollback                    # restore rootfs.prev back to rootfs/
sanpedro acme rm                          # delete jail (prompts for confirmation)
```

Logs to check when something goes wrong:
```bash
sanpedro acme logs --list                 # list available host & guest logs
sanpedro acme logs console -f             # follow VM boot / PID 1 console
sanpedro acme logs display                # sommelier / waypipe display bridge
sanpedro acme logs notify                 # guest desktop notification forwarder (vsock:5004)
sanpedro acme logs opencode               # headless opencode serve
sanpedro acme logs warp                   # Cloudflare WARP daemon (warp-svc)
sanpedro acme logs system-dbus            # guest system D-Bus daemon
```
