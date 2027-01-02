#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Unpacks the package repository of the latest GitHub Release into the Pages tree and checks it.
# A Pages deploy replaces the whole site, so any failure here has to stop the deploy.
#
# Usage: restore-pages-repo.sh <site_dir> <keys_dir>
# Env:   GITHUB_REPOSITORY, GH_TOKEN (for gh)
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <site_dir> <keys_dir>" >&2
  exit 2
fi
site="$1"
keys="$2"

die() {
  echo "ERROR: $*. Not deploying: the site would go out without a complete package repository." >&2
  exit 1
}

tmp="$(mktemp -d)"
trap 'gpgconf --homedir "$tmp/gnupg" --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

gh release download --repo "${GITHUB_REPOSITORY:?}" --pattern veer-pkg-repo.tar.gz --dir "$tmp" ||
  die "cannot download veer-pkg-repo.tar.gz from the latest release (missing asset or failed download, see the gh message above)"
mkdir -p "$site"
tar -xzf "$tmp/veer-pkg-repo.tar.gz" -C "$site" || die "veer-pkg-repo.tar.gz does not unpack"

need() {
  local pattern matches
  for pattern in "$@"; do
    matches="$(compgen -G "$site/$pattern" || true)"
    [[ -n "$matches" ]] || die "the package repository lacks $pattern"
    while IFS= read -r file; do
      [[ -s "$file" ]] || die "empty file in the package repository: ${file#"$site"/}"
    done <<<"$matches"
  done
}

need apt/dists/stable/InRelease apt/dists/stable/Release apt/dists/stable/Release.gpg 'apt/pool/main/*.deb'
for arch in amd64 arm64; do
  need "apt/dists/stable/main/binary-$arch/Packages" "apt/dists/stable/main/binary-$arch/Packages.gz"
done
for arch in x86_64 aarch64; do
  need "rpm/$arch/repodata/repomd.xml" "rpm/$arch/repodata/repomd.xml.asc" "rpm/$arch/*.rpm"
  need "apk/$arch/APKINDEX.tar.gz" "apk/$arch/*.apk"
  need "arch/$arch/veer.db" "arch/$arch/veer.db.sig" "arch/$arch/veer.files" "arch/$arch/veer.files.sig" \
    "arch/$arch/*.pkg.tar.zst" "arch/$arch/*.pkg.tar.zst.sig"
  members="$(tar -tzf "$site/apk/$arch/APKINDEX.tar.gz")" || die "apk/$arch/APKINDEX.tar.gz is not readable"
  grep -qx '\.SIGN\.RSA\.veer-release\.rsa\.pub' <<<"$members" || die "apk/$arch/APKINDEX.tar.gz is not signed"
  grep -qx 'APKINDEX' <<<"$members" || die "apk/$arch/APKINDEX.tar.gz has no index"
done
need SHA256SUMS SHA256SUMS.asc

export GNUPGHOME="$tmp/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$keys/veer-release.asc" || die "cannot import $keys/veer-release.asc"
verify() {
  gpg --batch --quiet --verify "$@" || die "bad signature: ${1#"$site"/}"
}
verify "$site/SHA256SUMS.asc" "$site/SHA256SUMS"
verify "$site/apt/dists/stable/InRelease"
verify "$site/apt/dists/stable/Release.gpg" "$site/apt/dists/stable/Release"
for arch in x86_64 aarch64; do
  verify "$site/rpm/$arch/repodata/repomd.xml.asc" "$site/rpm/$arch/repodata/repomd.xml"
  for db in veer.db veer.files; do
    verify "$site/arch/$arch/$db.sig" "$site/arch/$arch/$db"
  done
  for pkg in "$site/arch/$arch"/*.pkg.tar.zst; do
    verify "$pkg.sig" "$pkg"
  done
done
echo "Restored the signed package repository into $site"
