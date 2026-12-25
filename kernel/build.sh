#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${SANPEDRO_DATA_DIR:-${HOME}/.local/share/sanpedro}"
CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/sanpedro/kernel"
KERNEL_DIR="${DATA_DIR}/kernel"
KERNEL_OUT="${KERNEL_DIR}/vmlinux"
CONFIG_OUT="${KERNEL_DIR}/vmlinux.config"
IMAGE_TAG="localhost/sanpedro-kernel:latest"
LIBKRUNFW_TAG="${SANPEDRO_LIBKRUNFW_TAG:-v5.6.4}"
KERNEL_VERSION="${SANPEDRO_KERNEL_VERSION:-6.12.115}"

REPO_URL="https://github.com/libkrun/linux.git"
KERNEL_TAG="${LIBKRUNFW_TAG}-${KERNEL_VERSION}"
CONFIG_URL="https://raw.githubusercontent.com/containers/libkrunfw/${LIBKRUNFW_TAG}/config-libkrunfw_x86_64"
TARBALL_CACHE="${CACHE_DIR}/linux-${KERNEL_TAG}.tar.gz"
CONFIG_CACHE="${CACHE_DIR}/config-libkrunfw-${LIBKRUNFW_TAG}-x86_64"

TARBALL_TMP="${TARBALL_CACHE}.tmp.$$"
CONFIG_TMP="${CONFIG_CACHE}.tmp.$$"
STAGING_KERNEL="${KERNEL_DIR}/.vmlinux.tmp.$$"
STAGING_CONFIG="${KERNEL_DIR}/.vmlinux.config.tmp.$$"
CTX_DIR="$(mktemp -d)"
CID=""

cleanup() {
    if [[ -n "${CID}" ]]; then
        podman rm -f "${CID}" >/dev/null 2>&1 || true
    fi
    rm -rf "${CTX_DIR}"
    rm -f "${STAGING_KERNEL}" "${STAGING_CONFIG}" "${TARBALL_TMP}" "${CONFIG_TMP}"
}
trap cleanup EXIT

mkdir -p "${CACHE_DIR}"
if [[ ! -s "${TARBALL_CACHE}" ]]; then
    echo "[sanpedro-kernel] Fetching Linux ${KERNEL_VERSION} (${KERNEL_TAG}) via shallow git clone..."
    git clone --depth 1 --branch "${KERNEL_TAG}" --single-branch "${REPO_URL}" "${CTX_DIR}/repo"
    git -C "${CTX_DIR}/repo" archive --format=tar.gz \
        --prefix="linux-${LIBKRUNFW_TAG#v}-${KERNEL_VERSION}/" \
        HEAD -o "${TARBALL_TMP}"
    rm -rf "${CTX_DIR}/repo"
    mv "${TARBALL_TMP}" "${TARBALL_CACHE}"
fi
if [[ ! -s "${CONFIG_CACHE}" ]]; then
    echo "[sanpedro-kernel] Downloading libkrunfw ${LIBKRUNFW_TAG} x86_64 config..."
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 "${CONFIG_URL}" -o "${CONFIG_TMP}"
    mv "${CONFIG_TMP}" "${CONFIG_CACHE}"
fi

cp "${SCRIPT_DIR}/Containerfile" "${CTX_DIR}/Containerfile"
cp "${TARBALL_CACHE}" "${CTX_DIR}/linux.tar.gz"
cp "${CONFIG_CACHE}" "${CTX_DIR}/base.config"

echo "[sanpedro-kernel] Building Linux ${KERNEL_VERSION} (libkrunfw ${LIBKRUNFW_TAG} + HID/UHID + WireGuard/nftables)..."
podman build \
    --build-arg "LIBKRUNFW_TAG=${LIBKRUNFW_TAG}" \
    --build-arg "KERNEL_VERSION=${KERNEL_VERSION}" \
    -t "${IMAGE_TAG}" \
    -f "${CTX_DIR}/Containerfile" \
    "${CTX_DIR}"

mkdir -p "${KERNEL_DIR}"
CID="$(podman create "${IMAGE_TAG}" /vmlinux)"
podman cp "${CID}:/vmlinux" "${STAGING_KERNEL}"
podman cp "${CID}:/kernel.config" "${STAGING_CONFIG}"

# Verify ELF magic (\x7fELF) and required kernel config symbols.
if [[ "$(head -c 4 "${STAGING_KERNEL}" | od -An -tx1 | tr -d ' \n')" != "7f454c46" ]]; then
    echo "error: built kernel ${STAGING_KERNEL} is not a valid ELF binary" >&2
    exit 1
fi

for sym in CONFIG_HID=y CONFIG_HID_GENERIC=y CONFIG_HIDRAW=y CONFIG_UHID=y CONFIG_TUN=y \
           CONFIG_WIREGUARD=y CONFIG_IP_ADVANCED_ROUTER=y CONFIG_IP_MULTIPLE_TABLES=y \
           CONFIG_IPV6_MULTIPLE_TABLES=y CONFIG_NF_CONNTRACK_MARK=y \
           CONFIG_NF_TABLES=y CONFIG_NF_TABLES_INET=y CONFIG_NFT_CT=y \
           CONFIG_NFT_FIB=y CONFIG_NFT_FIB_INET=y; do
    if ! grep -qx "${sym}" "${STAGING_CONFIG}"; then
        echo "error: expected ${sym} in kernel config" >&2
        exit 1
    fi
done

mv "${STAGING_KERNEL}" "${KERNEL_OUT}"
mv "${STAGING_CONFIG}" "${CONFIG_OUT}"

if [[ "${SANPEDRO_SKIP_PRUNE:-0}" != "1" ]]; then
    echo "[sanpedro-kernel] Pruning dangling Podman images..."
    podman image prune -f >/dev/null || echo "[sanpedro-kernel] Warning: podman image prune failed"
fi

SIZE_MB="$(du -h "${KERNEL_OUT}" | awk '{print $1}')"
echo "[sanpedro-kernel] Kernel ready at ${KERNEL_OUT} (${SIZE_MB})"
