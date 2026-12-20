#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Updates packaging/aur/{PKGBUILD,.SRCINFO} from a GitHub Release version and
# optionally pushes directly to ssh://aur@aur.archlinux.org/veer-bin.git.
#
# Usage:
#   ./packaging/aur/update-aur.sh [--version 0.2.3] [--sha256sums path/to/SHA256SUMS] [--verify] [--push]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VERSION=""
SHA256_FILE=""
DO_VERIFY=0
DO_PUSH=0
AUR_REMOTE="${AUR_REMOTE:-ssh://aur@aur.archlinux.org/veer-bin.git}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:?missing version}"
      shift 2
      ;;
    --sha256sums)
      SHA256_FILE="${2:?missing SHA256SUMS path}"
      shift 2
      ;;
    --verify)
      DO_VERIFY=1
      shift
      ;;
    --push)
      DO_PUSH=1
      shift
      ;;
    -h|--help)
      sed -n '2,9p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${REPO_ROOT}/Cargo.toml" | head -n 1)"
fi
VERSION="${VERSION#v}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

if [[ -z "$SHA256_FILE" ]]; then
  SHA256_FILE="${TMP_DIR}/SHA256SUMS"
  curl -fsSL "https://github.com/WilliamLi0623/veer/releases/download/v${VERSION}/SHA256SUMS" -o "$SHA256_FILE"
fi

SHA_AMD64="$(awk -v f="veer-${VERSION}-linux-amd64.tar.gz" '$2==f {print $1; exit}' "$SHA256_FILE")"
SHA_ARM64="$(awk -v f="veer-${VERSION}-linux-arm64.tar.gz" '$2==f {print $1; exit}' "$SHA256_FILE")"
if [[ -z "$SHA_AMD64" || -z "$SHA_ARM64" ]]; then
  echo "ERROR: failed to find amd64/arm64 tar.gz checksums for v${VERSION} in ${SHA256_FILE}" >&2
  exit 1
fi

sed -i.bak \
  -e "s/^pkgver=.*/pkgver=${VERSION}/" \
  -e "s/^pkgrel=.*/pkgrel=1/" \
  -e "s/^sha256sums_x86_64=.*/sha256sums_x86_64=('${SHA_AMD64}')/" \
  -e "s/^sha256sums_aarch64=.*/sha256sums_aarch64=('${SHA_ARM64}')/" \
  "${SCRIPT_DIR}/PKGBUILD"
rm -f "${SCRIPT_DIR}/PKGBUILD.bak"

if command -v makepkg >/dev/null 2>&1 && [[ "$(id -u)" -ne 0 ]]; then
  (cd "$SCRIPT_DIR" && makepkg --printsrcinfo > .SRCINFO)
elif command -v docker >/dev/null 2>&1; then
  docker run --rm -v "${SCRIPT_DIR}:/pkg" archlinux:base bash -eu -c '
    useradd -m builder
    su - builder -c "cd /pkg && makepkg --printsrcinfo" > /pkg/.SRCINFO
  '
else
  echo "ERROR: need either non-root makepkg or docker to regenerate .SRCINFO" >&2
  exit 1
fi

if [[ "$DO_VERIFY" -eq 1 ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: --verify requires docker" >&2
    exit 1
  fi
  docker run --rm -v "${SCRIPT_DIR}:/src:ro" archlinux:base bash -eu -c '
    pacman -Sy --noconfirm --needed --noprogressbar fakeroot diffutils namcap >/dev/null
    useradd -m builder
    cp -a /src/. /home/builder/
    chown -R builder:builder /home/builder
    su - builder -c "
      set -euo pipefail
      cd /home/builder
      diff -u .SRCINFO <(makepkg --printsrcinfo)
      namcap PKGBUILD
      makepkg -s --noconfirm
      namcap veer-bin-*.pkg.tar.zst
    "
    pacman -U --noconfirm /home/builder/veer-bin-*.pkg.tar.zst
    veerd --version
    veerctl --version
    te-agent --help >/dev/null
    echo "AUR_PKGBUILD_VERIFIED"
  '
fi

if [[ "$DO_PUSH" -eq 1 ]]; then
  AUR_CLONE="${TMP_DIR}/aur-repo"
  git clone "$AUR_REMOTE" "$AUR_CLONE"
  cp "${SCRIPT_DIR}/PKGBUILD" "${SCRIPT_DIR}/.SRCINFO" "${SCRIPT_DIR}/veer-bin.install" "${AUR_CLONE}/"
  (
    cd "$AUR_CLONE"
    git add PKGBUILD .SRCINFO veer-bin.install
    if git diff --cached --quiet; then
      echo "AUR repo already up to date at veer-bin ${VERSION}-1"
    else
      git commit -m "Update veer-bin to ${VERSION}-1"
      git push origin HEAD:master
      echo "Pushed veer-bin ${VERSION}-1 to ${AUR_REMOTE}"
    fi
  )
fi
