#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
DATA_DIR="${SANPEDRO_DATA_DIR:-${HOME}/.local/share/sanpedro}"
BASE_DIR="${DATA_DIR}/rootfs/base"
STAGING_DIR="${DATA_DIR}/rootfs/.base-staging.$$"
IMAGE_TAG="localhost/sanpedro-base:latest"
HOST_UID="${SANPEDRO_UID:-$(id -u)}"
HOST_GID="${SANPEDRO_GID:-$(id -g)}"
COMPRESS_LEVEL="${SANPEDRO_BTRFS_COMPRESS_LEVEL:-15}"

if [[ "${HOST_UID}" == "0" ]]; then
    echo "error: do not run rootfs/build.sh as root (SANPEDRO_UID must be non-zero)" >&2
    exit 1
fi

if ! [[ "${COMPRESS_LEVEL}" =~ ^[0-9]+$ ]] || (( COMPRESS_LEVEL < 0 || COMPRESS_LEVEL > 15 )); then
    echo "error: SANPEDRO_BTRFS_COMPRESS_LEVEL must be an integer in 0..15 (got '${COMPRESS_LEVEL}')" >&2
    exit 1
fi

if [[ -f "${REPO_ROOT}/Cargo.toml" && -z "${SANPEDRO_AGENT_BIN:-}" ]]; then
    echo "[sanpedro-build] Building static musl sanpedro-agent and host sanpedro CLI..."
    cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" \
        --release --target x86_64-unknown-linux-musl -p sanpedro-agent
    cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" \
        --release -p sanpedro

    AGENT_BIN="${TARGET_DIR}/x86_64-unknown-linux-musl/release/sanpedro-agent"
    SANPEDRO_BIN="${SANPEDRO_BIN:-${TARGET_DIR}/release/sanpedro}"
else
    # Packaged/system-installed mode (e.g. /usr/share/sanpedro/rootfs/build.sh
    # paired with /usr/lib/sanpedro/sanpedro-agent and /usr/bin/sanpedro).
    AGENT_BIN="${SANPEDRO_AGENT_BIN:-}"
    if [[ -z "${AGENT_BIN}" ]]; then
        for cand in \
            "${SCRIPT_DIR}/../../../lib/sanpedro/sanpedro-agent" \
            "/usr/lib/sanpedro/sanpedro-agent"; do
            if [[ -x "${cand}" ]]; then
                AGENT_BIN="${cand}"
                break
            fi
        done
    fi
    SANPEDRO_BIN="${SANPEDRO_BIN:-}"
    if [[ -z "${SANPEDRO_BIN}" ]]; then
        for cand in \
            "${SCRIPT_DIR}/../../../bin/sanpedro" \
            "$(command -v sanpedro 2>/dev/null || true)" \
            "/usr/bin/sanpedro"; do
            if [[ -n "${cand}" && -x "${cand}" ]]; then
                SANPEDRO_BIN="${cand}"
                break
            fi
        done
    fi
    echo "[sanpedro-build] Using prebuilt sanpedro-agent (${AGENT_BIN:-missing}) and sanpedro (${SANPEDRO_BIN:-missing})..."
fi

if [[ -z "${AGENT_BIN}" || ! -x "${AGENT_BIN}" ]]; then
    echo "error: expected static agent at ${AGENT_BIN:-/usr/lib/sanpedro/sanpedro-agent} (set SANPEDRO_AGENT_BIN)" >&2
    exit 1
fi
if [[ -z "${SANPEDRO_BIN}" || ! -x "${SANPEDRO_BIN}" ]]; then
    echo "error: expected sanpedro binary at ${SANPEDRO_BIN:-/usr/bin/sanpedro} (set SANPEDRO_BIN)" >&2
    exit 1
fi

# Fail fast if subuid/subgid or newuidmap/newgidmap are not configured.
if ! "${SANPEDRO_BIN}" __userns-exec -- true >/dev/null 2>&1; then
    echo "error: userns preflight failed; ensure /etc/subuid, /etc/subgid, newuidmap, and newgidmap are configured" >&2
    exit 1
fi

CTX_DIR="$(mktemp -d)"
CID=""
OLD_DIR=""
BASE_SWAPPED=0

# Remove a rootfs tree/subvolume, preferring the custom user namespace when the
# sanpedro helper is available so 100000-owned files can be deleted. Falls back to
# direct deletion (e.g. in cleanup before SANPEDRO_BIN has been built).
remove_rootfs_path() {
    local target="$1"
    [[ -n "${target}" && ( -e "${target}" || -L "${target}" ) ]] || return 0
    if [[ -x "${SANPEDRO_BIN}" ]] && \
        "${SANPEDRO_BIN}" __userns-exec -- bash -c '
            for p in "$@"; do
                [[ -n "$p" ]] || continue
                if [[ -e "$p" || -L "$p" ]]; then
                    btrfs subvolume delete "$p" >/dev/null 2>&1 || rm -rf "$p"
                fi
                [[ ! -e "$p" && ! -L "$p" ]] || {
                    echo "error: failed to remove $p" >&2
                    exit 1
                }
            done
        ' bash "${target}" >/dev/null 2>&1; then
        return 0
    fi
    btrfs subvolume delete "${target}" >/dev/null 2>&1 || rm -rf "${target}" || true
}

cleanup() {
    if [[ -n "${CID}" ]]; then
        podman rm -f "${CID}" >/dev/null 2>&1 || true
    fi
    rm -rf "${CTX_DIR}"
    remove_rootfs_path "${STAGING_DIR}"
    # Previous base is only disposable after the new one is in place.
    if [[ "${BASE_SWAPPED}" -eq 1 && -n "${OLD_DIR}" && -e "${OLD_DIR}" && "${OLD_DIR}" != "${BASE_DIR}" ]]; then
        remove_rootfs_path "${OLD_DIR}"
    fi
}
trap cleanup EXIT

cp "${SCRIPT_DIR}/Containerfile" "${CTX_DIR}/Containerfile"
cp "${SCRIPT_DIR}/opencode-default.json" "${CTX_DIR}/opencode-default.json"
cp "${SCRIPT_DIR}/zshrc" "${CTX_DIR}/zshrc"
cp "${SCRIPT_DIR}/starship.toml" "${CTX_DIR}/starship.toml"
cp "${SCRIPT_DIR}/chromium-flags.conf" "${CTX_DIR}/chromium-flags.conf"
cp "${SCRIPT_DIR}/pipewire-virtio-snd.conf" "${CTX_DIR}/pipewire-virtio-snd.conf"
cp "${AGENT_BIN}" "${CTX_DIR}/sanpedro-agent"
mkdir -p "${CTX_DIR}/omarchy-keyring"
WITH_OMARCHY_REPO=1
for f in omarchy.gpg omarchy-trusted omarchy-revoked; do
    if [[ ! -f "/usr/share/pacman/keyrings/${f}" ]]; then
        WITH_OMARCHY_REPO=0
        break
    fi
done
if [[ "${WITH_OMARCHY_REPO}" == "1" ]]; then
    for f in omarchy.gpg omarchy-trusted omarchy-revoked; do
        cp "/usr/share/pacman/keyrings/${f}" "${CTX_DIR}/omarchy-keyring/${f}"
    done
else
    echo "[sanpedro-build] Note: Omarchy host keyrings not found; building without [omarchy] pacman repo (opencode/claude/agy skipped)."
fi

echo "[sanpedro-build] Building Arch guest rootfs image (${IMAGE_TAG}, uid=${HOST_UID}, gid=${HOST_GID}, omarchy=${WITH_OMARCHY_REPO})..."
podman build \
    --build-arg "SANPEDRO_UID=${HOST_UID}" \
    --build-arg "SANPEDRO_GID=${HOST_GID}" \
    --build-arg "WITH_OMARCHY_REPO=${WITH_OMARCHY_REPO}" \
    -t "${IMAGE_TAG}" \
    -f "${CTX_DIR}/Containerfile" \
    "${CTX_DIR}"

mkdir -p "${DATA_DIR}/rootfs"
IS_BTRFS=0
if btrfs subvolume create "${STAGING_DIR}" >/dev/null 2>&1; then
    IS_BTRFS=1
    echo "[sanpedro-build] Created btrfs subvolume ${STAGING_DIR}"
else
    mkdir -p "${STAGING_DIR}"
    echo "[sanpedro-build] Using standard directory ${STAGING_DIR} (non-btrfs fallback)"
fi

CID="$(podman create "${IMAGE_TAG}" /init.sanpedro)"

echo "[sanpedro-build] Exporting rootfs into ${STAGING_DIR}..."
# Extract inside San Pedro's custom userns (0 -> subuid 100000, HOST_UID -> HOST_UID)
# so /usr/bin/sudo, /etc/sudo.conf, and /etc/sudoers.d/sanpedro are owned by uid 0
# while /home/sanpedro and /workspace stay owned by HOST_UID:HOST_GID.
# Omit --no-same-owner so tar preserves uid 0 and uid 1000 from the image.
podman export "${CID}" \
    | "${SANPEDRO_BIN}" __userns-exec -- tar -xpf - -C "${STAGING_DIR}" --exclude='dev/*'

# Verify critical guest binaries, then defrag inside the same userns: Arch Linux
# ships /etc/sudoers.d as mode 0750 owned by 0:0 (100000:100000 after userns
# extraction), so host HOST_UID would get EACCES traversing it unprivileged.
BUILD_REV="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || true)"
if [[ -z "${BUILD_REV}" ]]; then
    BUILD_VER="$("${SANPEDRO_BIN}" --version 2>/dev/null | awk '{print $2}' || true)"
    BUILD_REV="${BUILD_VER:+v${BUILD_VER}}"
    BUILD_REV="${BUILD_REV:-unknown}"
fi

"${SANPEDRO_BIN}" __userns-exec -- bash -s -- \
    "${STAGING_DIR}" "${COMPRESS_LEVEL}" "${IS_BTRFS}" "${WITH_OMARCHY_REPO}" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "${BUILD_REV}" <<'VERIFY_EOF'
    set -euo pipefail
    staging="$1"
    compress_level="$2"
    is_btrfs="$3"

    # Verify critical guest binaries exist before swapping into place.
    required=(
        init.sanpedro usr/local/bin/sommelier usr/local/bin/browse usr/bin/waypipe
        usr/bin/chromium usr/bin/ghostty usr/bin/gh usr/bin/fido2-token
        usr/bin/sshd usr/bin/ssh-keygen
        usr/bin/pipewire usr/bin/pipewire-pulse usr/bin/wireplumber usr/bin/dbus-daemon
        usr/bin/Xwayland usr/bin/zsh usr/bin/ip
        usr/bin/top usr/bin/htop usr/bin/btop usr/bin/less usr/bin/tree usr/bin/lsof usr/bin/wl-copy
        usr/bin/vi usr/bin/vim etc/sudoers.d/sanpedro etc/pipewire/pipewire.conf.d/10-virtio-snd.conf
        usr/bin/wg usr/bin/wg-quick usr/bin/resolvconf usr/bin/nft
        usr/bin/tailscale usr/bin/tailscaled usr/bin/cloudflared usr/bin/openconnect usr/bin/openvpn
        usr/bin/warp-svc usr/bin/warp-cli
        usr/bin/eza usr/local/bin/exa usr/bin/starship usr/bin/bat usr/bin/batdoc usr/bin/fzf
        usr/share/oh-my-zsh/oh-my-zsh.sh usr/share/sanpedro/zshrc usr/share/sanpedro/starship.toml
        usr/share/sanpedro/chromium-flags.conf usr/share/sanpedro/opencode.json
        usr/bin/python usr/bin/uv usr/bin/rustc usr/bin/cargo usr/bin/rust-analyzer
        usr/bin/llvm-config usr/bin/clang usr/bin/lld
    )
    if [[ "${4}" == "1" ]]; then
        required+=(usr/bin/opencode usr/bin/opencode-desktop usr/bin/claude usr/bin/agy)
    fi
    for rel in "${required[@]}"; do
        if [[ ! -e "${staging}/${rel}" ]]; then
            echo "error: expected guest binary /${rel} missing from exported rootfs" >&2
            exit 1
        fi
    done

    # /usr/bin/sudo must be setuid root inside the guest.
    if [[ ! -u "${staging}/usr/bin/sudo" ]]; then
        echo "error: expected /usr/bin/sudo to be setuid" >&2
        exit 1
    fi
    sudo_owner="$(stat -c '%u:%g' "${staging}/usr/bin/sudo")"
    if [[ "${sudo_owner}" != "0:0" ]]; then
        echo "error: expected /usr/bin/sudo owned by 0:0, got ${sudo_owner}" >&2
        exit 1
    fi

    if [[ "${is_btrfs}" == "1" && "${compress_level}" -gt 0 ]]; then
        echo "[sanpedro-build] Recompressing staged rootfs with btrfs zstd:${compress_level}..."
        # Skip read-only files (e.g. /etc/sudoers) so defragment runs without
        # altering file modes or setuid bits. Must run before snapshotting
        # so project snapshots share the recompressed extents.
        (find "${staging}" -xdev -type f -perm -u+rw -size +4k -print0 2>/dev/null || true) \
            | xargs -0 -r btrfs filesystem defragment -czstd -L "${compress_level}" >/dev/null \
            || echo "[sanpedro-build] Warning: btrfs defragment reported skipped files"
    fi

    printf '{"built_at":"%s","git_sha":"%s"}\n' "${5}" "${6}" > "${staging}/.sanpedro-build.json"
    chmod 0644 "${staging}/.sanpedro-build.json"
VERIFY_EOF

OLD_DIR="${DATA_DIR}/rootfs/.base-old.$$"
if [[ -e "${BASE_DIR}" || -L "${BASE_DIR}" ]]; then
    mv "${BASE_DIR}" "${OLD_DIR}"
fi
if ! mv "${STAGING_DIR}" "${BASE_DIR}"; then
    echo "error: failed to move staged rootfs into ${BASE_DIR}" >&2
    if [[ -e "${OLD_DIR}" && ! -e "${BASE_DIR}" ]]; then
        mv "${OLD_DIR}" "${BASE_DIR}" || \
            echo "error: failed to restore previous base from ${OLD_DIR}" >&2
    fi
    exit 1
fi
BASE_SWAPPED=1
# New base is in place. Drop the previous one; a cleanup failure must not
# fail the build or remove ${BASE_DIR}. The exit trap retries if this is left over.
if [[ -e "${OLD_DIR}" && "${OLD_DIR}" != "${BASE_DIR}" ]]; then
    remove_rootfs_path "${OLD_DIR}"
fi

if [[ "${SANPEDRO_SKIP_PRUNE:-0}" != "1" ]]; then
    echo "[sanpedro-build] Pruning dangling Podman images..."
    podman image prune -f >/dev/null || echo "[sanpedro-build] Warning: podman image prune failed"
fi

echo "[sanpedro-build] Base rootfs ready at ${BASE_DIR}"
