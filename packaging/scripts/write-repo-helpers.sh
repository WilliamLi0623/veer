#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Generates static per-distro repository config files, dearmored APT keyring,
# universal install.sh, and the /packages/index.html guide inside <site_dir>.
#
# Shared by packaging/scripts/build-pages-repo.sh (release.yml) and pages.yml.
#
# Usage:
#   write-repo-helpers.sh <keys_dir> <site_dir> <site_url> <version> [gpg_fpr]
set -euo pipefail

if [[ $# -lt 4 || $# -gt 5 ]]; then
  echo "Usage: $0 <keys_dir> <site_dir> <site_url> <version> [gpg_fpr]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEYS_DIR="$(realpath "$1")"
SITE_DIR="$(realpath -m "$2")"
SITE_URL="${3%/}"
VERSION="$4"
GPG_FPR="${5:-}"

if [[ -z "$GPG_FPR" ]]; then
  GPG_FPR="$(gpg --show-keys --with-colons "${KEYS_DIR}/veer-release.asc" | awk -F: '$1=="fpr" && !found{print $10; found=1}')"
fi
if [[ -z "$GPG_FPR" ]]; then
  echo "ERROR: failed to determine OpenPGP fingerprint from ${KEYS_DIR}/veer-release.asc" >&2
  exit 1
fi

mkdir -p "${SITE_DIR}" "${SITE_DIR}/apt" "${SITE_DIR}/rpm" "${SITE_DIR}/apk" "${SITE_DIR}/arch" "${SITE_DIR}/packages"

# Ensure public keys exist at site root + dearmored binary keyring for APT.
cp "${KEYS_DIR}/veer-release.asc" "${SITE_DIR}/veer-release.asc"
cp "${KEYS_DIR}/veer-release.rsa.pub" "${SITE_DIR}/veer-release.rsa.pub"
gpg --batch --yes --dearmor -o "${SITE_DIR}/veer-archive-keyring.gpg" "${KEYS_DIR}/veer-release.asc"
chmod 644 "${SITE_DIR}/veer-archive-keyring.gpg"

# 1) Debian / Ubuntu (APT) single-line .list and modern DEB822 .sources
cat > "${SITE_DIR}/apt/veer.list" <<EOF
deb [signed-by=/usr/share/keyrings/veer-archive-keyring.gpg] ${SITE_URL}/apt stable main
EOF

cat > "${SITE_DIR}/apt/veer.sources" <<EOF
Types: deb
URIs: ${SITE_URL}/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/veer-archive-keyring.gpg
EOF

# 2) Fedora / RHEL / Rocky / AlmaLinux / openSUSE (DNF / YUM / Zypper)
cat > "${SITE_DIR}/rpm/veer.repo" <<EOF
[veer]
name=veer signed packages
baseurl=${SITE_URL}/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${SITE_URL}/veer-release.asc
EOF

# 3) Arch Linux (Pacman) drop-in repo snippet
cat > "${SITE_DIR}/arch/veer.conf" <<EOF
[veer]
SigLevel = Required DatabaseRequired
Server = ${SITE_URL}/arch/\$arch
EOF

# 4) Universal POSIX sh installer bound to this site URL & GPG fingerprint
sed \
  -e "s|^DEFAULT_REPO_URL=.*|DEFAULT_REPO_URL=\"${SITE_URL}\"|" \
  -e "s|^DEFAULT_GPG_FPR=.*|DEFAULT_GPG_FPR=\"${GPG_FPR}\"|" \
  "${SCRIPT_DIR}/install.sh" > "${SITE_DIR}/install.sh"
chmod 755 "${SITE_DIR}/install.sh"
sh -n "${SITE_DIR}/install.sh"

# 5) Static landing page (/packages/index.html)
UPDATED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "${SITE_DIR}/packages/index.html" <<HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>veer - Signed Linux Package Repository</title>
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

  <h2>One-Line Signed Install (All Supported Distros)</h2>
  <p>Auto-detects Debian, Ubuntu, Fedora, RHEL, Rocky, AlmaLinux, openSUSE, Alpine, and Arch Linux, installs the signing key and repository config, and installs <code>veer</code>. Use <code>--repo-only</code> or <code>--dry-run</code> to inspect first.</p>
  <pre><code>curl -fsSL ${SITE_URL}/install.sh | sh</code></pre>

  <h2>Signing Keys &amp; Config Files</h2>
  <ul>
    <li>OpenPGP key (ASCII): <a href="${SITE_URL}/veer-release.asc"><code>${SITE_URL}/veer-release.asc</code></a> (fingerprint <code>${GPG_FPR}</code>)</li>
    <li>APT binary keyring: <a href="${SITE_URL}/veer-archive-keyring.gpg"><code>${SITE_URL}/veer-archive-keyring.gpg</code></a></li>
    <li>Alpine APK public key: <a href="${SITE_URL}/veer-release.rsa.pub"><code>${SITE_URL}/veer-release.rsa.pub</code></a></li>
    <li>Prebuilt repo configs: <a href="${SITE_URL}/apt/veer.list"><code>apt/veer.list</code></a> &middot; <a href="${SITE_URL}/apt/veer.sources"><code>apt/veer.sources</code></a> &middot; <a href="${SITE_URL}/rpm/veer.repo"><code>rpm/veer.repo</code></a> &middot; <a href="${SITE_URL}/arch/veer.conf"><code>arch/veer.conf</code></a></li>
    <li>Checksums: <a href="${SITE_URL}/SHA256SUMS"><code>SHA256SUMS</code></a> &middot; <a href="${SITE_URL}/SHA256SUMS.asc"><code>SHA256SUMS.asc</code></a></li>
  </ul>

  <h2>Debian / Ubuntu (APT)</h2>
  <pre><code>curl -fsSL ${SITE_URL}/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg &gt;/dev/null
curl -fsSL ${SITE_URL}/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list &gt;/dev/null
sudo apt-get update &amp;&amp; sudo apt-get install -y veer</code></pre>

  <h2>Fedora / RHEL / Rocky Linux / AlmaLinux (DNF)</h2>
  <pre><code>curl -fsSL ${SITE_URL}/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo &gt;/dev/null
sudo dnf install -y veer</code></pre>

  <h2>openSUSE (Zypper)</h2>
  <pre><code>curl -fsSL ${SITE_URL}/rpm/veer.repo | sudo tee /etc/zypp/repos.d/veer.repo &gt;/dev/null
sudo zypper --gpg-auto-import-keys refresh veer &amp;&amp; sudo zypper --no-refresh install -y --from veer veer</code></pre>

  <h2>Alpine Linux (APK)</h2>
  <pre><code>wget -qO /etc/apk/keys/veer-release.rsa.pub ${SITE_URL}/veer-release.rsa.pub
grep -qxF "${SITE_URL}/apk" /etc/apk/repositories || echo "${SITE_URL}/apk" | tee -a /etc/apk/repositories
apk update &amp;&amp; apk add veer</code></pre>

  <h2>Arch Linux (Pacman)</h2>
  <pre><code>curl -fsSL ${SITE_URL}/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc &amp;&amp; sudo pacman-key --lsign-key ${GPG_FPR}
curl -fsSL ${SITE_URL}/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf &gt;/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf &gt;/dev/null
sudo pacman -Sy --noconfirm veer/veer</code></pre>

  <p class="meta">Dual-licensed <code>MIT OR Apache-2.0</code> &middot; Packages include <code>veerd</code>, <code>veerctl</code>, compatibility symlinks (<code>te-agent</code>, <code>te-probe</code>, <code>te-ebpf-ctl</code>, <code>te-rca</code>), eBPF objects, systemd units, and example configs.</p>
</body>
</html>
HTML
