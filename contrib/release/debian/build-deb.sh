#!/usr/bin/env bash

# Package the Linux binary as a .deb, for release.sh and `just install`. To be run
# from the root of the repository.
#
# Usage: build-deb.sh <linux build> <version> <output.deb>

set -euo pipefail

if [ $# -ne 3 ]; then
    echo "Usage: $0 <linux build> <version> <output.deb>" >&2
    exit 1
fi

LINUX="$(realpath "$1")"
VERSION="$2"
OUT="$3"
# dpkg-deb gives this time to every file of the package.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -c log.showsignature=false log --format=%at -1)}"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin"
sed -e "s/VERSION_PLACEHOLDER/$VERSION/" \
    -e "s/DEPENDS_PLACEHOLDER/$(cat "$LINUX/nix-support/debian-depends")/" \
    contrib/release/debian/control > "$STAGE/DEBIAN/control"
install -m 755 "$LINUX/bin/reckless" "$STAGE/usr/bin"
cp -r "$LINUX/share" "$STAGE/usr/share"
install -D -m 644 LICENSE "$STAGE/usr/share/doc/reckless/copyright"
chmod -R u=rwX,go=rX "$STAGE"
dpkg-deb -Zxz --build --root-owner-group "$STAGE" "$OUT"
