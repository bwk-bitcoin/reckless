#!/usr/bin/env bash

# ==============================================================================
# Build the release assets into release_assets/. To be run from the root of the
# repository. It neither tags nor publishes, see docs/RELEASE.md.
#
# Usage: ./contrib/release/release.sh
# ==============================================================================

set -exuo pipefail

NIX=(nix --extra-experimental-features "nix-command flakes")

# The packaging tools (dpkg-deb, tar, xorrisofs, dmg) come from the release dev
# shell. Re-enter it through Nix rather than require them on the host.
if [ -z "${IN_RECKLESS_RELEASE_SHELL:-}" ]; then
    export IN_RECKLESS_RELEASE_SHELL=1
    exec "${NIX[@]}" develop "$PWD#release" --command "$0" "$@"
fi

CONTRIB="$PWD/contrib/release"
VERSION="$("$CONTRIB/version.sh")"
PREFIX="reckless-$VERSION"

# The reference time used for determinism
SOURCE_DATE_EPOCH="$(git -c log.showsignature=false log --format=%at -1)"
export SOURCE_DATE_EPOCH
export TZ=UTC

# One folder for the builds output and another one for the final assets.
RELEASE_DIR="$PWD/release_assets"
BUILD_DIR="$PWD/release_build"
rm -rf "$RELEASE_DIR" "$BUILD_DIR"
mkdir "$RELEASE_DIR" "$BUILD_DIR"

"${NIX[@]}" build .#release --out-link "$BUILD_DIR/nix"
NIX_BUILD_DIR="$BUILD_DIR/nix"
LICENSE="$PWD/LICENSE"
README="$PWD/README.md"

cd "$BUILD_DIR"

# Linux archive
LINUX_DIR="$PREFIX-x86_64-linux-gnu"
mkdir "$LINUX_DIR"
install -m 755 "$NIX_BUILD_DIR/linux/bin/reckless" "$LINUX_DIR"
install -m 644 "$LICENSE" "$README" "$LINUX_DIR"
tar --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner --sort=name \
    -cf - "$LINUX_DIR" | gzip -n > "$RELEASE_DIR/$LINUX_DIR.tar.gz"

# Debian package
DEB_DIR="$PREFIX-1_amd64"
mkdir -p "$DEB_DIR/DEBIAN" "$DEB_DIR/usr/bin"
sed -e "s/VERSION_PLACEHOLDER/$VERSION/" \
    -e "s/DEPENDS_PLACEHOLDER/$(cat "$NIX_BUILD_DIR/linux/nix-support/debian-depends")/" \
    "$CONTRIB/debian/control" > "$DEB_DIR/DEBIAN/control"
install -m 755 "$NIX_BUILD_DIR/linux/bin/reckless" "$DEB_DIR/usr/bin"
cp -r "$NIX_BUILD_DIR/linux/share" "$DEB_DIR/usr/share"
install -D -m 644 "$LICENSE" "$DEB_DIR/usr/share/doc/reckless/copyright"
chmod -R u=rwX,go=rX "$DEB_DIR"
dpkg-deb -Zxz --build --root-owner-group "$DEB_DIR" "$RELEASE_DIR/$DEB_DIR.deb"

# Windows installer
install -m 644 "$NIX_BUILD_DIR/windows/reckless-setup.exe" "$RELEASE_DIR/$PREFIX-setup-noncodesigned.exe"

# macOS disk image. The bundle stays in the build folder for sign.sh.
cp -r "$NIX_BUILD_DIR/macos/Reckless.app" .
chmod -R u=rwX,go=rX Reckless.app
"$CONTRIB/macos/create-dmg.sh" Reckless.app "$RELEASE_DIR/$PREFIX-macos-noncodesigned.dmg" "Reckless $VERSION"

cd "$RELEASE_DIR"
sha256sum -- * > "$BUILD_DIR/shasums.txt"
mv "$BUILD_DIR/shasums.txt" "$PREFIX-shasums.txt"
cat "$PREFIX-shasums.txt"
