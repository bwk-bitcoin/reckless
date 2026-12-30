#!/usr/bin/env bash

# Archive the Linux binary with its menu entry and icons, for release.sh and
# `just install`. The archive holds one folder, named after it. To be run from the
# root of the repository.
#
# Usage: build-archive.sh <linux build> <output.tar.gz>

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <linux build> <output.tar.gz>" >&2
    exit 1
fi

LINUX="$(realpath "$1")"
OUT="$2"
NAME="$(basename "$OUT" .tar.gz)"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -c log.showsignature=false log --format=%at -1)}"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir "$STAGE/$NAME"
install -m 755 "$LINUX/bin/reckless" "$STAGE/$NAME"
install -m 644 LICENSE README.md "$STAGE/$NAME"
cp -r "$LINUX/share" "$STAGE/$NAME/share"
chmod -R u=rwX,go=rX "$STAGE/$NAME"
tar --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner --sort=name \
    -C "$STAGE" -cf - "$NAME" | gzip -n > "$OUT"
