#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Download a published veerd release for the mixed-version T2 cases and verify its GPG signature
# against the release key in this repository.
#
# Usage: fetch-veerd-release.sh <tag> <out-dir>     (needs gh with GH_TOKEN, gpg; x86_64 only)
set -euo pipefail

tag="${1:?usage: fetch-veerd-release.sh <tag> <out-dir>}"
out="${2:?usage: fetch-veerd-release.sh <tag> <out-dir>}"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

name="veer-${tag#v}-linux-amd64"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

gh release download "$tag" --repo "${GITHUB_REPOSITORY:?}" --dir "$tmp" \
  --pattern "${name}.tar.gz" --pattern "${name}.tar.gz.asc"

export GNUPGHOME="${tmp}/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import packaging/keys/veer-release.asc
gpg --batch --verify "${tmp}/${name}.tar.gz.asc" "${tmp}/${name}.tar.gz"

tar -C "$tmp" -xzf "${tmp}/${name}.tar.gz" "${name}/bin/veerd"
install -D -m 0755 "${tmp}/${name}/bin/veerd" "${out}/veerd"
"${out}/veerd" --version
