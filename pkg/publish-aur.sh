#!/usr/bin/env bash
#
# Publish sanpedro and sanpedro-bin to AUR.
#
# Reads the version from Cargo.toml, downloads the GitHub release assets,
# computes checksums, generates PKGBUILDs and .SRCINFOs, and pushes to AUR.
#
# Prerequisites:
#   - A GitHub release for the version must already exist
#   - SSH keys registered with aur.archlinux.org
#   - gh CLI authenticated
#
# Usage:
#   ./pkg/publish-aur.sh                # uses version from Cargo.toml
#   ./pkg/publish-aur.sh 0.2.0          # explicit version override
#   ./pkg/publish-aur.sh --dry-run      # generate PKGBUILD/.SRCINFO without pushing

set -euo pipefail

REPO="daemonp/sanpedro"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DRY_RUN=0
VERSION=""

for arg in "$@"; do
    case "$arg" in
        --dry-run)
            DRY_RUN=1
            ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *)
            if [[ -n "$VERSION" ]]; then
                echo "ERROR: unexpected argument '$arg'" >&2
                exit 1
            fi
            VERSION="$arg"
            ;;
    esac
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------------------
# Resolve version
# ---------------------------------------------------------------------------
if [[ -z "$VERSION" ]]; then
    VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$SCRIPT_DIR/../Cargo.toml" | head -n 1)"
fi
if [[ -z "$VERSION" ]]; then
    echo "ERROR: could not determine version from Cargo.toml" >&2
    exit 1
fi
TAG="v$VERSION"

echo "==> Publishing sanpedro $VERSION ($TAG)"

# ---------------------------------------------------------------------------
# Verify the GitHub release exists
# ---------------------------------------------------------------------------
echo "--- Checking GitHub release $TAG ..."
if ! gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
    echo "ERROR: GitHub release $TAG not found." >&2
    echo "Tag and push first:  git tag $TAG && git push origin master $TAG" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Download release assets & source tarball, compute checksums
# ---------------------------------------------------------------------------
echo "--- Downloading assets ..."

curl -fsSL "https://github.com/$REPO/archive/$TAG.tar.gz" -o "$WORK/source.tar.gz"

gh release download "$TAG" --repo "$REPO" \
    --pattern "sanpedro_${VERSION}_x86_64.tar.gz" \
    --dir "$WORK"

echo "--- Computing checksums ..."

SOURCE_B2="$(b2sum "$WORK/source.tar.gz" | awk '{print $1}')"
BIN_X86_SHA256="$(sha256sum "$WORK/sanpedro_${VERSION}_x86_64.tar.gz" | awk '{print $1}')"

echo "  source b2sum:      $SOURCE_B2"
echo "  bin x86_64 sha256: $BIN_X86_SHA256"

# ---------------------------------------------------------------------------
# Helper: clone an AUR repo, apply changes, commit, push
# ---------------------------------------------------------------------------
aur_publish() {
    local pkg="$1" msg="$2"
    local aur_dir="$WORK/aur-$pkg"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "--- [dry-run] Generated $pkg/PKGBUILD and $pkg/.SRCINFO:"
        cat "$WORK/$pkg/.SRCINFO"
        return 0
    fi

    echo "--- Updating AUR: $pkg ..."

    if ! git clone "ssh://aur@aur.archlinux.org/$pkg.git" "$aur_dir" 2>/dev/null; then
        echo "  WARNING: could not clone AUR repo (missing SSH key?) — skipping $pkg"
        return 0
    fi

    cp "$WORK/$pkg/PKGBUILD" "$aur_dir/PKGBUILD"
    cp "$WORK/$pkg/.SRCINFO" "$aur_dir/.SRCINFO"

    git -C "$aur_dir" add PKGBUILD .SRCINFO
    if git -C "$aur_dir" diff --cached --quiet; then
        echo "  (no changes — skipping)"
        return 0
    fi
    git -C "$aur_dir" commit -m "$msg"
    git -C "$aur_dir" push origin master
    echo "  pushed $pkg"
}

# ---------------------------------------------------------------------------
# 1. AUR: sanpedro (build-from-source)
# ---------------------------------------------------------------------------
mkdir -p "$WORK/sanpedro"

sed -e "s/^pkgver=.*/pkgver=$VERSION/" \
    -e "s/^pkgrel=.*/pkgrel=1/" \
    -e "s/^b2sums=.*/b2sums=('$SOURCE_B2')/" \
    "$SCRIPT_DIR/arch/PKGBUILD" > "$WORK/sanpedro/PKGBUILD"

cat > "$WORK/sanpedro/.SRCINFO" << EOF
pkgbase = sanpedro
	pkgdesc = Self-governing libkrun microVM jails for agents, corporate stacks, and isolated work
	pkgver = $VERSION
	pkgrel = 1
	url = https://github.com/$REPO
	arch = x86_64
	license = MIT
	makedepends = cargo
	makedepends = rust-musl
	depends = gcc-libs
	depends = glibc
	depends = libkrun
	depends = shadow
	depends = podman
	optdepends = passt: full L3 guest networking, VPNs, WireGuard, and Cloudflare WARP
	optdepends = waypipe: fallback Wayland forwarding when cross-domain GPU display is unavailable
	optdepends = btrfs-progs: instant CoW rootfs snapshots and zstd recompression
	optdepends = libnotify: guest-to-host desktop notifications and YubiKey FIDO2 touch prompts
	optdepends = openssh: connect to jails via sanpedro <jail> ssh
	optdepends = git: build custom microVM kernel via sanpedro kernel build
	options = !lto
	options = !debug
	source = sanpedro-${VERSION}.tar.gz::https://github.com/$REPO/archive/$TAG.tar.gz
	b2sums = $SOURCE_B2

pkgname = sanpedro
EOF

aur_publish "sanpedro" "sanpedro ${VERSION}-1: update to $TAG"

# ---------------------------------------------------------------------------
# 2. AUR: sanpedro-bin (pre-compiled)
# ---------------------------------------------------------------------------
mkdir -p "$WORK/sanpedro-bin"

sed -e "s/^pkgver=.*/pkgver=$VERSION/" \
    -e "s/^pkgrel=.*/pkgrel=1/" \
    -e "s/^sha256sums_x86_64=.*/sha256sums_x86_64=('$BIN_X86_SHA256')/" \
    "$SCRIPT_DIR/arch-bin/PKGBUILD" > "$WORK/sanpedro-bin/PKGBUILD"

cat > "$WORK/sanpedro-bin/.SRCINFO" << EOF
pkgbase = sanpedro-bin
	pkgdesc = Self-governing libkrun microVM jails for agents, corporate stacks, and isolated work. Pre-compiled.
	pkgver = $VERSION
	pkgrel = 1
	url = https://github.com/$REPO
	arch = x86_64
	license = MIT
	depends = gcc-libs
	depends = glibc
	depends = libkrun
	depends = shadow
	depends = podman
	optdepends = passt: full L3 guest networking, VPNs, WireGuard, and Cloudflare WARP
	optdepends = waypipe: fallback Wayland forwarding when cross-domain GPU display is unavailable
	optdepends = btrfs-progs: instant CoW rootfs snapshots and zstd recompression
	optdepends = libnotify: guest-to-host desktop notifications and YubiKey FIDO2 touch prompts
	optdepends = openssh: connect to jails via sanpedro <jail> ssh
	optdepends = git: build custom microVM kernel via sanpedro kernel build
	provides = sanpedro
	conflicts = sanpedro
	conflicts = sanpedro-debug
	options = !debug
	source_x86_64 = https://github.com/$REPO/releases/download/$TAG/sanpedro_${VERSION}_x86_64.tar.gz
	sha256sums_x86_64 = $BIN_X86_SHA256

pkgname = sanpedro-bin
EOF

aur_publish "sanpedro-bin" "sanpedro-bin ${VERSION}-1: update to $TAG"

echo ""
echo "==> Done publishing sanpedro $VERSION"
