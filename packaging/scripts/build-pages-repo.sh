#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Builds a signed multi-distro static package repository for GitHub Pages:
#   - APT (Debian/Ubuntu):   <site>/apt/      (InRelease, Release.gpg, binary-{amd64,arm64})
#   - RPM/DNF (Rocky/Fedora): <site>/rpm/{x86_64,aarch64}/ (repomd.xml.asc)
#   - Alpine APK:            <site>/apk/{x86_64,aarch64}/ (abuild-signed APKINDEX.tar.gz)
#   - Arch Pacman:           <site>/arch/{x86_64,aarch64}/ (signed veer.db + veer.files)
#   - Package guide:         packages/index.html (copied to index.html only if WEB_SITE_DIR is unset)
#   - Root assets:           site/* (when WEB_SITE_DIR is set), .nojekyll, veer-release.asc, veer-release.rsa.pub, SHA256SUMS(.asc)
#
# Usage:
#   build-pages-repo.sh <dist_dir> <keys_dir> <site_dir> <site_url> <version>
# Required env:
#   RELEASE_GPG_PRIVATE_KEY, RELEASE_GPG_PASSPHRASE,
#   RELEASE_APK_PRIVATE_KEY, RELEASE_APK_PASSPHRASE
# Optional env:
#   PAGES_CNAME (custom domain written to <site>/CNAME when non-empty)
#   WEB_SITE_DIR (optional static website directory copied to <site>/ while preserving package repos)
set -euo pipefail

if [[ $# -ne 5 ]]; then
  echo "Usage: $0 <dist_dir> <keys_dir> <site_dir> <site_url> <version>" >&2
  exit 2
fi

DIST_DIR="$(realpath "$1")"
KEYS_DIR="$(realpath "$2")"
SITE_DIR="$(realpath -m "$3")"
SITE_URL="${4%/}"
VERSION="$5"

for v in RELEASE_GPG_PRIVATE_KEY RELEASE_GPG_PASSPHRASE RELEASE_APK_PRIVATE_KEY RELEASE_APK_PASSPHRASE; do
  if [[ -z "${!v:-}" ]]; then
    echo "ERROR: required signing env var '${v}' is missing or empty" >&2
    exit 1
  fi
done

for cmd in dpkg-scanpackages apt-ftparchive createrepo_c gpg openssl docker gzip sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool '$cmd' not found on PATH" >&2
    exit 1
  fi
done

TMP_ROOT="$(mktemp -d)"
chmod 700 "$TMP_ROOT"
export GNUPGHOME="${TMP_ROOT}/gnupg"
mkdir -p "$GNUPGHOME" "${TMP_ROOT}/apkkeys"
chmod 700 "$GNUPGHOME" "${TMP_ROOT}/apkkeys"

cleanup() {
  set +e
  gpgconf --kill gpg-agent >/dev/null 2>&1 || true
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

umask 077
printf '%s' "$RELEASE_GPG_PRIVATE_KEY" > "${TMP_ROOT}/gpg.priv"
printf '%s' "$RELEASE_GPG_PASSPHRASE" > "${TMP_ROOT}/gpg.pass"
printf '%s' "$RELEASE_APK_PRIVATE_KEY" > "${TMP_ROOT}/apk.enc"
printf '%s' "$RELEASE_APK_PASSPHRASE" > "${TMP_ROOT}/apk.pass"

gpg --batch --yes --pinentry-mode loopback --passphrase-file "${TMP_ROOT}/gpg.pass" \
  --import "${TMP_ROOT}/gpg.priv" >/dev/null 2>&1
GPG_FPR="$(gpg --list-secret-keys --with-colons | awk -F: '$1=="fpr" && !found{print $10; found=1}')"
if [[ -z "$GPG_FPR" ]]; then
  echo "ERROR: failed to determine imported GPG fingerprint" >&2
  exit 1
fi
echo "Using OpenPGP signing key: ${GPG_FPR}"

# Decrypt RSA private key into chmod-700 temp dir for non-interactive abuild-sign
openssl rsa -in "${TMP_ROOT}/apk.enc" -passin "file:${TMP_ROOT}/apk.pass" \
  -out "${TMP_ROOT}/apkkeys/veer-release.rsa" >/dev/null 2>&1
chmod 600 "${TMP_ROOT}/apkkeys/veer-release.rsa"
cp "${KEYS_DIR}/veer-release.rsa.pub" "${TMP_ROOT}/apkkeys/veer-release.rsa.pub"
umask 022

rm -rf "$SITE_DIR"
mkdir -p "$SITE_DIR"
touch "${SITE_DIR}/.nojekyll"
if [[ -n "${PAGES_CNAME:-}" ]]; then
  cname_clean="${PAGES_CNAME#https://}"
  cname_clean="${cname_clean#http://}"
  cname_clean="${cname_clean%%/*}"
  cname_clean="$(printf '%s' "$cname_clean" | tr -d '[:space:]')"
  if [[ -n "$cname_clean" ]]; then
    printf '%s\n' "$cname_clean" > "${SITE_DIR}/CNAME"
  fi
fi
cp "${KEYS_DIR}/veer-release.asc" "${SITE_DIR}/veer-release.asc"
cp "${KEYS_DIR}/veer-release.rsa.pub" "${SITE_DIR}/veer-release.rsa.pub"
if [[ -f "${DIST_DIR}/SHA256SUMS" ]]; then
  cp "${DIST_DIR}/SHA256SUMS" "${SITE_DIR}/SHA256SUMS"
fi
if [[ -f "${DIST_DIR}/SHA256SUMS.asc" ]]; then
  cp "${DIST_DIR}/SHA256SUMS.asc" "${SITE_DIR}/SHA256SUMS.asc"
fi

# ---------------------------------------------------------------------------
# 1) APT repository (Debian 12/13, Ubuntu 24.04/26.04)
# ---------------------------------------------------------------------------
echo "=== Building APT repository ==="
mkdir -p "${SITE_DIR}/apt/pool/main" \
         "${SITE_DIR}/apt/dists/stable/main/binary-amd64" \
         "${SITE_DIR}/apt/dists/stable/main/binary-arm64"
cp "${DIST_DIR}"/*.deb "${SITE_DIR}/apt/pool/main/"

(
  cd "${SITE_DIR}/apt"
  for arch in amd64 arm64; do
    dpkg-scanpackages --arch "$arch" -m pool/main \
      > "dists/stable/main/binary-${arch}/Packages"
    gzip -9nc "dists/stable/main/binary-${arch}/Packages" \
      > "dists/stable/main/binary-${arch}/Packages.gz"
  done
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="veer" \
    -o APT::FTPArchive::Release::Label="veer" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Signed veer package repository" \
    release dists/stable > dists/stable/Release

  gpg --batch --yes --pinentry-mode loopback --passphrase-file "${TMP_ROOT}/gpg.pass" \
    --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
  gpg --batch --yes --pinentry-mode loopback --passphrase-file "${TMP_ROOT}/gpg.pass" \
    --clearsign -o dists/stable/InRelease dists/stable/Release
)

# ---------------------------------------------------------------------------
# 2) RPM / DNF repository (Rocky Linux 10, Fedora 45, openSUSE Leap 16.0)
# ---------------------------------------------------------------------------
echo "=== Building RPM repository ==="
for arch in x86_64 aarch64; do
  mkdir -p "${SITE_DIR}/rpm/${arch}"
  cp "${DIST_DIR}"/*."${arch}".rpm "${SITE_DIR}/rpm/${arch}/"
  createrepo_c --quiet "${SITE_DIR}/rpm/${arch}"
  gpg --batch --yes --pinentry-mode loopback --passphrase-file "${TMP_ROOT}/gpg.pass" \
    --armor --detach-sign \
    -o "${SITE_DIR}/rpm/${arch}/repodata/repomd.xml.asc" \
    "${SITE_DIR}/rpm/${arch}/repodata/repomd.xml"
done

# ---------------------------------------------------------------------------
# 3) Alpine APK repository (abuild-signed APKINDEX.tar.gz, x86_64 & aarch64 in parallel)
# ---------------------------------------------------------------------------
echo "=== Building Alpine APK repository ==="
HOST_UID_GID="$(id -u):$(id -g)"
docker pull -q alpine:3.25 >/dev/null
apk_pids=()
for arch in x86_64 aarch64; do
  mkdir -p "${SITE_DIR}/apk/${arch}"
  cp "${DIST_DIR}"/*"${arch}"*.apk "${SITE_DIR}/apk/${arch}/"
  chmod -R a+rX "${SITE_DIR}/apk/${arch}"
  docker run --rm -i \
    -v "${SITE_DIR}/apk/${arch}:/repo" \
    -v "${TMP_ROOT}/apkkeys:/signkeys:ro" \
    -e "ARCH=${arch}" \
    -e "HOST_UID_GID=${HOST_UID_GID}" \
    alpine:3.25 sh -eu <<'EOF' &
apk add --no-cache abuild >/dev/null
cp /signkeys/veer-release.rsa.pub /etc/apk/keys/veer-release.rsa.pub
cd /repo
for f in *.apk; do
  apk index -o /tmp/one.tar.gz "$f"
  info="$(tar -xOzf /tmp/one.tar.gz APKINDEX)"
  pkgname="$(printf '%s\n' "$info" | awk -F: '$1=="P"{print $2; exit}')"
  pkgver="$(printf '%s\n' "$info" | awk -F: '$1=="V"{print $2; exit}')"
  rm -f /tmp/one.tar.gz
  if [ -z "$pkgname" ] || [ -z "$pkgver" ]; then
    echo "ERROR: failed to read pkgname/pkgver from $f" >&2
    exit 1
  fi
  target="${pkgname}-${pkgver}.apk"
  if [ "$f" != "$target" ]; then
    mv "$f" "$target"
    chown "$HOST_UID_GID" "$target"
  fi
done
apk index --rewrite-arch "$ARCH" -o APKINDEX.tar.gz *.apk
abuild-sign -k /signkeys/veer-release.rsa -p /signkeys/veer-release.rsa.pub APKINDEX.tar.gz
chown "$HOST_UID_GID" APKINDEX.tar.gz
chmod 644 *.apk APKINDEX.tar.gz
EOF
  apk_pids+=($!)
done
apk_rc=0
for pid in "${apk_pids[@]}"; do
  wait "$pid" || apk_rc=1
done
if [[ "$apk_rc" -ne 0 ]]; then
  echo "ERROR: Alpine APK repository indexing failed" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 4) Arch Linux Pacman repository (signed veer.db & veer.files; no symlinks)
# ---------------------------------------------------------------------------
echo "=== Building Arch Linux Pacman repository ==="
docker pull -q archlinux:base >/dev/null
arch_pids=()
for arch in x86_64 aarch64; do
  mkdir -p "${SITE_DIR}/arch/${arch}"
  cp "${DIST_DIR}"/*"${arch}".pkg.tar.zst "${SITE_DIR}/arch/${arch}/"
  cp "${DIST_DIR}"/*"${arch}".pkg.tar.zst.sig "${SITE_DIR}/arch/${arch}/"
  docker run --rm \
    -v "${SITE_DIR}/arch/${arch}:/repo" \
    archlinux:base sh -eu -c "
      cd /repo
      repo-add -q veer.db.tar.gz *.pkg.tar.zst
      rm -f veer.db veer.files
      cp veer.db.tar.gz veer.db
      cp veer.files.tar.gz veer.files
      chown '${HOST_UID_GID}' veer.db.tar.gz veer.files.tar.gz veer.db veer.files
      chmod 644 veer.db.tar.gz veer.files.tar.gz veer.db veer.files
    " &
  arch_pids+=($!)
done
arch_rc=0
for pid in "${arch_pids[@]}"; do
  wait "$pid" || arch_rc=1
done
if [[ "$arch_rc" -ne 0 ]]; then
  echo "ERROR: Arch Linux Pacman repository indexing failed" >&2
  exit 1
fi
for arch in x86_64 aarch64; do
  for db in veer.db.tar.gz veer.files.tar.gz; do
    gpg --batch --yes --pinentry-mode loopback --passphrase-file "${TMP_ROOT}/gpg.pass" \
      --detach-sign \
      -o "${SITE_DIR}/arch/${arch}/${db}.sig" \
      "${SITE_DIR}/arch/${arch}/${db}"
  done
  cp "${SITE_DIR}/arch/${arch}/veer.db.tar.gz.sig" "${SITE_DIR}/arch/${arch}/veer.db.sig"
  cp "${SITE_DIR}/arch/${arch}/veer.files.tar.gz.sig" "${SITE_DIR}/arch/${arch}/veer.files.sig"
done

# ---------------------------------------------------------------------------
# 5) Static repo config files, binary keyring, install.sh & /packages/index.html
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "${SCRIPT_DIR}/write-repo-helpers.sh" "${KEYS_DIR}" "${SITE_DIR}" "${SITE_URL}" "${VERSION}" "${GPG_FPR}"

if [[ -n "${WEB_SITE_DIR:-}" && -d "${WEB_SITE_DIR}" ]]; then
  echo "Overlaying website from ${WEB_SITE_DIR} into ${SITE_DIR}"
  cp -a "${WEB_SITE_DIR}/." "${SITE_DIR}/"
else
  cp "${SITE_DIR}/packages/index.html" "${SITE_DIR}/index.html"
fi

echo "=== Site built at ${SITE_DIR} ==="
find "$SITE_DIR" -maxdepth 4 -type f | sort
