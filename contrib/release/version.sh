#!/usr/bin/env bash

# Print the version of the release assets: the one of the tag HEAD is at (v0.2.0 -> 0.2.0),
# or the latest tag and the commit (0.2.0-6601d205). The tag may be on another branch.

set -euo pipefail

if tag="$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null)"; then
    echo "${tag#v}"
else
    tag="$(git tag --sort=-v:refname --list 'v[0-9]*' | head -n 1)"
    tag="${tag:-v0}"
    echo "${tag#v}-$(git rev-parse --short=8 HEAD)"
fi
