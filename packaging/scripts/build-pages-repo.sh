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
GPG_FPR="$(gpg --list-secret-keys --with-colons | awk -F: '$1=="fpr"{print $10; exit}')"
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
# 1) APT repository (Debian 12/13, Ubuntu 24.04)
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
# 2) RPM / DNF repository (Rocky Linux 9, Fedora 41)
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
# 3) Alpine APK repository (abuild-signed APKINDEX.tar.gz)
# ---------------------------------------------------------------------------
echo "=== Building Alpine APK repository ==="
HOST_UID_GID="$(id -u):$(id -g)"
for arch in x86_64 aarch64; do
  mkdir -p "${SITE_DIR}/apk/${arch}"
  cp "${DIST_DIR}"/*"${arch}"*.apk "${SITE_DIR}/apk/${arch}/"
  chmod -R a+rX "${SITE_DIR}/apk/${arch}"
  docker run --rm -i \
    -v "${SITE_DIR}/apk/${arch}:/repo" \
    -v "${TMP_ROOT}/apkkeys:/signkeys:ro" \
    -e "ARCH=${arch}" \
    -e "HOST_UID_GID=${HOST_UID_GID}" \
    alpine:3.21 sh -eu <<'EOF'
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
done

# ---------------------------------------------------------------------------
# 4) Arch Linux Pacman repository (signed veer.db & veer.files; no symlinks)
# ---------------------------------------------------------------------------
echo "=== Building Arch Linux Pacman repository ==="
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
    "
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
# 5) Static landing page (index.html)
# ---------------------------------------------------------------------------
UPDATED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
mkdir -p "${SITE_DIR}/packages"
cat > "${SITE_DIR}/packages/index.html" <<HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>veer — Signed Linux Package Repository</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { max-width: 860px; margin: 2.5rem auto; padding: 0 1.25rem; line-height: 1.55; }
    h1 { margin-bottom: 0.25rem; }
    .meta { color: #667; font-size: 0.92rem; margin-bottom: 1.5rem; }
    pre { background: #161b22; color: #e6edf3; padding: 0.9rem 1rem; border-radius: 8px; overflow-x: auto; font-size: 0.86rem; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    h2 { margin-top: 1.8rem; border-bottom: 1px solid #8883; padding-bottom: 0.25rem; }
    ul { padding-left: 1.3rem; }
    .badge { display: inline-block; background: #1f6feb22; color: #1f6feb; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.82rem; font-weight: 600; }
  </style>
</head>
<body>
  <h1>veer <span class="badge">v${VERSION}</span></h1>
  <p class="meta"><a href="../">&larr; Back to veer documentation &amp; interactive simulator</a></p>
  <p class="meta">Signed multi-distro Linux package repository (<code>amd64</code> / <code>arm64</code>) &middot; Updated <code>${UPDATED_UTC}</code></p>

  <h2>Signing Keys</h2>
  <ul>
    <li>OpenPGP public key: <a href="${SITE_URL}/veer-release.asc"><code>${SITE_URL}/veer-release.asc</code></a> (fingerprint <code>${GPG_FPR}</code>)</li>
    <li>Alpine APK public key: <a href="${SITE_URL}/veer-release.rsa.pub"><code>${SITE_URL}/veer-release.rsa.pub</code></a></li>
    <li>Checksums: <a href="${SITE_URL}/SHA256SUMS"><code>SHA256SUMS</code></a> &middot; <a href="${SITE_URL}/SHA256SUMS.asc"><code>SHA256SUMS.asc</code></a></li>
  </ul>

  <h2>Debian / Ubuntu (APT)</h2>
  <pre><code>sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL ${SITE_URL}/veer-release.asc | sudo tee /etc/apt/keyrings/veer.asc &gt;/dev/null
sudo tee /etc/apt/sources.list.d/veer.sources &gt;/dev/null &lt;&lt;'EOF'
Types: deb
URIs: ${SITE_URL}/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/veer.asc
EOF
sudo apt-get update &amp;&amp; sudo apt-get install -y veer</code></pre>

  <h2>Rocky Linux / Fedora (DNF)</h2>
  <pre><code>sudo tee /etc/yum.repos.d/veer.repo &gt;/dev/null &lt;&lt;'EOF'
[veer]
name=veer signed packages
baseurl=${SITE_URL}/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${SITE_URL}/veer-release.asc
EOF
sudo dnf install -y veer</code></pre>

  <h2>Alpine Linux (APK)</h2>
  <pre><code>wget -qO /etc/apk/keys/veer-release.rsa.pub ${SITE_URL}/veer-release.rsa.pub
echo "${SITE_URL}/apk" | tee -a /etc/apk/repositories
apk update &amp;&amp; apk add veer</code></pre>

  <h2>Arch Linux (Pacman)</h2>
  <pre><code>curl -fsSL ${SITE_URL}/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc
sudo pacman-key --lsign-key ${GPG_FPR}
sudo tee -a /etc/pacman.conf &gt;/dev/null &lt;&lt;'EOF'

[veer]
SigLevel = Required DatabaseRequired
Server = ${SITE_URL}/arch/\$arch
EOF
sudo pacman -Sy --noconfirm veer/veer</code></pre>

  <p class="meta">Dual-licensed <code>MIT OR Apache-2.0</code> &middot; Packages include <code>te-agent</code>, <code>te-probe</code>, <code>te-ebpf-ctl</code>, <code>te-rca</code>, eBPF objects, systemd units, and example configs.</p>
</body>
</html>
HTML

if [[ -n "${WEB_SITE_DIR:-}" && -d "${WEB_SITE_DIR}" ]]; then
  echo "Overlaying website from ${WEB_SITE_DIR} into ${SITE_DIR}"
  cp -a "${WEB_SITE_DIR}/." "${SITE_DIR}/"
else
  cp "${SITE_DIR}/packages/index.html" "${SITE_DIR}/index.html"
fi

echo "=== Site built at ${SITE_DIR} ==="
find "$SITE_DIR" -maxdepth 4 -type f | sort
