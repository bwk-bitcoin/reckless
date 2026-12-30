#!/usr/bin/env bash

# Install Reckless.app in /Applications from the disk image of this version in
# release_assets/, made by `just build-all` on Linux. Run by `just install`.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

VERSION="$(./contrib/release/version.sh)"
SIGNED="release_assets/reckless-$VERSION-macos.dmg"
UNSIGNED="release_assets/reckless-$VERSION-macos-noncodesigned.dmg"
APP="/Applications/Reckless.app"
# Beside the app, so that the last step is a rename.
NEW_APP="/Applications/.Reckless.app.new"

die() {
    echo "$1" >&2
    exit 1
}

if [ -f "$SIGNED" ]; then
    DMG="$SIGNED"
elif [ -f "$UNSIGNED" ]; then
    DMG="$UNSIGNED"
else
    die "$SIGNED or $UNSIGNED is missing: copy one from the Linux computer that ran 'just build-all'."
fi

if pgrep -x Reckless >/dev/null; then
    die "Reckless is running: close it and run 'just install' again."
fi

MOUNT="$(mktemp -d)"
cleanup() {
    if mount | grep -qF "$MOUNT"; then
        hdiutil detach -quiet "$MOUNT"
    fi
    rmdir "$MOUNT"
    rm -rf "$NEW_APP"
}
trap cleanup EXIT

hdiutil attach -quiet -nobrowse -readonly -mountpoint "$MOUNT" "$DMG"
rm -rf "$NEW_APP"
ditto "$MOUNT/Reckless.app" "$NEW_APP"
rm -rf "$APP"
mv "$NEW_APP" "$APP"

echo "Reckless $VERSION is installed in $APP."
