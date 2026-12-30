#!/usr/bin/env bash

# Install Reckless with the package manager of this system, run by `just install`.
# With Nix it builds the current commit, without it it takes the package of this version
# in release_assets/, made by `just build-all`.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

NIX="${NIX:-nix}"
NIX_FLAGS=(--extra-experimental-features "nix-command flakes")
VERSION="$(./contrib/release/version.sh)"
ARCHIVE="reckless-$VERSION-x86_64-linux-gnu.tar.gz"
DEB="reckless-$VERSION-1_amd64.deb"

die() {
    echo "$1" >&2
    exit 1
}

# The first system this one is or derives from that has a package.
system() {
    local id
    # shellcheck source=/dev/null
    for id in $(. /etc/os-release && echo "${ID:-} ${ID_LIKE:-}"); do
        case "$id" in
        arch | debian | ubuntu | nixos)
            echo "$id"
            return
            ;;
        esac
    done
    die "just install supports Arch, Debian, Ubuntu and NixOS. For another system, use the archive of docs/RELEASE.md."
}

has_nix() {
    command -v "$NIX" >/dev/null
}

# Puts the package $1 in $STAGE: built with the command that follows, or the released one.
stage_package() {
    local package="$1"
    shift
    if has_nix; then
        just build
        "$@" "$STAGE/$package"
    elif [ -f "release_assets/$package" ]; then
        cp "release_assets/$package" "$STAGE"
    else
        die "Nix is not installed and release_assets/$package is missing: install Nix, or copy the file from the computer that ran 'just build-all'."
    fi
}

install_arch() {
    stage_package "$ARCHIVE" ./contrib/release/linux/build-archive.sh result
    sed "s/VERSION_PLACEHOLDER/$VERSION/" contrib/release/arch/PKGBUILD > "$STAGE/PKGBUILD"
    cd "$STAGE"
    # The folders of the user's makepkg.conf are not used.
    PKGDEST="$STAGE" SRCDEST="$STAGE" BUILDDIR="$STAGE" makepkg --syncdeps --install
}

install_debian() {
    stage_package "$DEB" ./contrib/release/debian/build-deb.sh result "$VERSION"
    # The version of an untagged commit may sort before the installed one.
    sudo apt-get install --reinstall --allow-downgrades "$STAGE/$DEB"
}

install_nixos() {
    has_nix || die "Nix is not in PATH."
    just _nix-cache linux
    # Built before the installed one is removed.
    "$NIX" "${NIX_FLAGS[@]}" build .#reckless-nixos --no-link
    "$NIX" "${NIX_FLAGS[@]}" profile remove reckless-nixos
    "$NIX" "${NIX_FLAGS[@]}" profile install .#reckless-nixos
}

[ "$(uname -m)" = x86_64 ] || die "Reckless is built for x86_64 only on Linux."
[ "$EUID" -ne 0 ] || die "Run 'just install' as your user: it asks for sudo when it needs it."

SYSTEM="$(system)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
# apt reads the package as its own user.
chmod 755 "$STAGE"

case "$SYSTEM" in
arch) install_arch ;;
debian | ubuntu) install_debian ;;
nixos) install_nixos ;;
esac
