#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Universal signed-repository installer for veer (Debian, Ubuntu, Fedora, RHEL,
# Rocky Linux, AlmaLinux, openSUSE, Alpine Linux, Arch Linux; amd64 & arm64).
#
# Usage:
#   curl -fsSL https://williamli0623.github.io/veer/install.sh | sh
#   curl -fsSL https://williamli0623.github.io/veer/install.sh | sh -s -- --repo-only
#   curl -fsSL https://williamli0623.github.io/veer/install.sh | sh -s -- --dry-run
#
# Optional environment overrides:
#   VEER_REPO_URL  Override repository base URL (useful for mirrors or CI tests)
#   VEER_GPG_FPR   Override OpenPGP key fingerprint for pacman-key --lsign-key
set -eu

DEFAULT_REPO_URL="https://williamli0623.github.io/veer"
DEFAULT_GPG_FPR="84CD1E8FC84D9A738FE87774F76E50F057095219"

usage() {
  cat <<EOF
veer signed package repository installer

Usage:
  sh install.sh [OPTIONS]

Options:
  --repo-only   Configure the signed package repository and key without installing veer
  --dry-run     Print detected distro and planned actions without modifying the system
  -h, --help    Show this help message

Environment:
  VEER_REPO_URL   Base URL of the veer repository (default: ${DEFAULT_REPO_URL})
EOF
}

say() {
  printf '[veer-install] %s\n' "$*"
}

die() {
  printf '[veer-install] ERROR: %s\n' "$*" >&2
  exit 1
}

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

run_root() {
  if [ -n "$SUDO" ]; then
    run "$SUDO" "$@"
  else
    run "$@"
  fi
}

fetch() {
  src_url="$1"
  dst_file="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$src_url" -o "$dst_file"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dst_file" "$src_url"
  else
    die "neither curl nor wget is installed"
  fi
}

rewrite_repo_url() {
  cfg_file="$1"
  if [ "$REPO_URL" != "$DEFAULT_REPO_URL" ]; then
    sed "s|${DEFAULT_REPO_URL}|${REPO_URL}|g" "$cfg_file" > "${cfg_file}.rewritten"
    mv "${cfg_file}.rewritten" "$cfg_file"
  fi
}

main() {
  REPO_URL="${VEER_REPO_URL:-$DEFAULT_REPO_URL}"
  REPO_URL="${REPO_URL%/}"
  GPG_FPR="${VEER_GPG_FPR:-$DEFAULT_GPG_FPR}"

  case "$REPO_URL" in
    http://*|https://*) ;;
    *)
      die "VEER_REPO_URL must start with http:// or https://"
      ;;
  esac
  case "$REPO_URL" in
    *[\&\;\|\\]*)
      die "VEER_REPO_URL contains unsafe shell or sed characters"
      ;;
  esac

  REPO_ONLY=0
  DRY_RUN=0

  while [ $# -gt 0 ]; do
    case "$1" in
      --repo-only)
        REPO_ONLY=1
        ;;
      --dry-run)
        DRY_RUN=1
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        printf 'ERROR: unknown option: %s\n' "$1" >&2
        usage >&2
        exit 2
        ;;
    esac
    shift
  done

  if [ "$(uname -s)" != "Linux" ]; then
    die "veer packages are supported on Linux only (detected: $(uname -s))"
  fi

  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64|aarch64|arm64) ;;
    *)
      die "unsupported CPU architecture '${ARCH}' (supported: x86_64/amd64, aarch64/arm64)"
      ;;
  esac

  SUDO=""
  if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
      SUDO="sudo"
    elif command -v doas >/dev/null 2>&1; then
      SUDO="doas"
    elif [ "$DRY_RUN" -eq 0 ]; then
      die "root privileges required (run as root or install sudo/doas)"
    fi
  fi

  OS_ID=""
  OS_ID_LIKE=""
  OS_VERSION_ID=""
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-}"
    OS_ID_LIKE="${ID_LIKE:-}"
    OS_VERSION_ID="${VERSION_ID:-}"
  fi
  OS_MAJOR="$(printf '%s' "$OS_VERSION_ID" | sed 's/[^0-9].*//')"

  PKG_FAMILY=""
  case " ${OS_ID} ${OS_ID_LIKE} " in
    *" debian "*|*" ubuntu "*)
      PKG_FAMILY="apt"
      ;;
    *" fedora "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*)
      PKG_FAMILY="rpm"
      ;;
    *" suse "*|*" opensuse"*|*" sles "*)
      PKG_FAMILY="zypper"
      ;;
    *" alpine "*)
      PKG_FAMILY="apk"
      ;;
    *" arch "*|*" archlinux "*)
      PKG_FAMILY="pacman"
      ;;
  esac

  if [ -z "$PKG_FAMILY" ]; then
    if command -v apt-get >/dev/null 2>&1; then
      PKG_FAMILY="apt"
    elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
      PKG_FAMILY="rpm"
    elif command -v zypper >/dev/null 2>&1; then
      PKG_FAMILY="zypper"
    elif command -v apk >/dev/null 2>&1; then
      PKG_FAMILY="apk"
    elif command -v pacman >/dev/null 2>&1; then
      PKG_FAMILY="pacman"
    else
      die "could not detect a supported package manager (apt, dnf/yum, zypper, apk, pacman)"
    fi
  fi

  say "Detected OS='${OS_ID:-unknown}' arch='${ARCH}' package_manager='${PKG_FAMILY}'"
  say "Using signed repository: ${REPO_URL}"

  TMP_DIR="$(mktemp -d)"
  cleanup() {
    rm -rf "$TMP_DIR"
  }
  trap cleanup EXIT
  trap 'cleanup; exit 130' INT TERM

  case "$PKG_FAMILY" in
    apt)
      # Choose DEB822 (.sources) on Debian 12+/testing/sid, Ubuntu 24.04+, or derivatives
      # already using DEB822; fall back to classic one-line (.list) on older releases.
      APT_FORMAT="list"
      if [ "$OS_ID" = "debian" ]; then
        if [ -z "$OS_MAJOR" ] || [ "$OS_MAJOR" -ge 12 ]; then
          APT_FORMAT="deb822"
        fi
      elif [ "$OS_ID" = "ubuntu" ]; then
        if [ -n "$OS_MAJOR" ] && [ "$OS_MAJOR" -ge 24 ]; then
          APT_FORMAT="deb822"
        fi
      elif [ -f /etc/apt/sources.list.d/debian.sources ] || [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
        APT_FORMAT="deb822"
      fi

      if [ "$APT_FORMAT" = "deb822" ]; then
        APT_REMOTE="apt/veer.sources"
        APT_TARGET="/etc/apt/sources.list.d/veer.sources"
        APT_LEGACY="/etc/apt/sources.list.d/veer.list"
      else
        APT_REMOTE="apt/veer.list"
        APT_TARGET="/etc/apt/sources.list.d/veer.list"
        APT_LEGACY="/etc/apt/sources.list.d/veer.sources"
      fi
      say "Selected APT format='${APT_FORMAT}' (OS_VERSION_ID='${OS_VERSION_ID:-rolling}') -> ${APT_TARGET}"

      if [ "$DRY_RUN" -eq 1 ]; then
        say "Would install keyring -> /usr/share/keyrings/veer-archive-keyring.gpg"
        say "Would install APT config (${APT_REMOTE}) -> ${APT_TARGET}"
        if [ "$REPO_ONLY" -eq 0 ]; then
          say "Would run: apt-get update && apt-get install -y veer"
        fi
        exit 0
      fi
      fetch "${REPO_URL}/veer-archive-keyring.gpg" "${TMP_DIR}/veer-archive-keyring.gpg"
      fetch "${REPO_URL}/${APT_REMOTE}" "${TMP_DIR}/veer.apt"
      rewrite_repo_url "${TMP_DIR}/veer.apt"
      run_root install -d -m 0755 /usr/share/keyrings /etc/apt/sources.list.d
      run_root install -m 0644 "${TMP_DIR}/veer-archive-keyring.gpg" /usr/share/keyrings/veer-archive-keyring.gpg
      # Remove alternate format file if present to avoid duplicate APT target warnings.
      if [ -f "$APT_LEGACY" ]; then
        run_root rm -f "$APT_LEGACY"
      fi
      run_root install -m 0644 "${TMP_DIR}/veer.apt" "$APT_TARGET"
      if [ "$REPO_ONLY" -eq 0 ]; then
        run_root apt-get update
        run_root apt-get install -y veer
      fi
      ;;

    rpm)
      RPM_TOOL="dnf"
      if ! command -v dnf >/dev/null 2>&1; then
        RPM_TOOL="yum"
      fi
      if [ "$DRY_RUN" -eq 1 ]; then
        say "Would import OpenPGP key from ${REPO_URL}/veer-release.asc"
        say "Would install RPM repo -> /etc/yum.repos.d/veer.repo"
        if [ "$REPO_ONLY" -eq 0 ]; then
          say "Would run: ${RPM_TOOL} install -y veer"
        fi
        exit 0
      fi
      fetch "${REPO_URL}/veer-release.asc" "${TMP_DIR}/veer-release.asc"
      fetch "${REPO_URL}/rpm/veer.repo" "${TMP_DIR}/veer.repo"
      rewrite_repo_url "${TMP_DIR}/veer.repo"
      run_root rpm --import "${TMP_DIR}/veer-release.asc"
      run_root install -d -m 0755 /etc/yum.repos.d
      run_root install -m 0644 "${TMP_DIR}/veer.repo" /etc/yum.repos.d/veer.repo
      if [ "$REPO_ONLY" -eq 0 ]; then
        run_root "$RPM_TOOL" install -y veer
      fi
      ;;

    zypper)
      if [ "$DRY_RUN" -eq 1 ]; then
        say "Would import OpenPGP key from ${REPO_URL}/veer-release.asc"
        say "Would install Zypper repo -> /etc/zypp/repos.d/veer.repo"
        if [ "$REPO_ONLY" -eq 0 ]; then
          say "Would run: zypper --non-interactive refresh veer && zypper --non-interactive --no-refresh install --from veer veer"
        fi
        exit 0
      fi
      fetch "${REPO_URL}/veer-release.asc" "${TMP_DIR}/veer-release.asc"
      fetch "${REPO_URL}/rpm/veer.repo" "${TMP_DIR}/veer.repo"
      rewrite_repo_url "${TMP_DIR}/veer.repo"
      run_root rpm --import "${TMP_DIR}/veer-release.asc"
      run_root install -d -m 0755 /etc/zypp/repos.d
      run_root install -m 0644 "${TMP_DIR}/veer.repo" /etc/zypp/repos.d/veer.repo
      if [ "$REPO_ONLY" -eq 0 ]; then
        run_root zypper --non-interactive --gpg-auto-import-keys refresh veer
        run_root zypper --non-interactive --no-refresh install --from veer veer
      fi
      ;;

    apk)
      APK_LINE="${REPO_URL}/apk"
      if [ "$DRY_RUN" -eq 1 ]; then
        say "Would install APK key -> /etc/apk/keys/veer-release.rsa.pub"
        say "Would ensure '${APK_LINE}' is present in /etc/apk/repositories"
        if [ "$REPO_ONLY" -eq 0 ]; then
          say "Would run: apk update && apk add veer"
        fi
        exit 0
      fi
      fetch "${REPO_URL}/veer-release.rsa.pub" "${TMP_DIR}/veer-release.rsa.pub"
      run_root mkdir -p /etc/apk/keys
      run_root install -m 0644 "${TMP_DIR}/veer-release.rsa.pub" /etc/apk/keys/veer-release.rsa.pub
      if [ ! -f /etc/apk/repositories ] || ! grep -qxF "$APK_LINE" /etc/apk/repositories; then
        printf '%s\n' "$APK_LINE" | if [ -n "$SUDO" ]; then "$SUDO" tee -a /etc/apk/repositories >/dev/null; else tee -a /etc/apk/repositories >/dev/null; fi
      fi
      if [ "$REPO_ONLY" -eq 0 ]; then
        run_root apk update
        run_root apk add veer
      fi
      ;;

    pacman)
      if [ "$DRY_RUN" -eq 1 ]; then
        say "Would import and locally sign OpenPGP key ${GPG_FPR} in pacman keyring"
        say "Would install Pacman repo snippet -> /etc/pacman.d/veer.conf"
        say "Would ensure 'Include = /etc/pacman.d/veer.conf' is present in /etc/pacman.conf"
        if [ "$REPO_ONLY" -eq 0 ]; then
          say "Would run: pacman -Sy --noconfirm veer/veer"
        fi
        exit 0
      fi
      fetch "${REPO_URL}/veer-release.asc" "${TMP_DIR}/veer-release.asc"
      fetch "${REPO_URL}/arch/veer.conf" "${TMP_DIR}/veer.conf"
      rewrite_repo_url "${TMP_DIR}/veer.conf"
      if [ ! -f /etc/pacman.d/gnupg/trustdb.gpg ]; then
        run_root pacman-key --init
      fi
      run_root pacman-key --add "${TMP_DIR}/veer-release.asc"
      if ! run_root pacman-key --lsign-key "$GPG_FPR"; then
        # Minimal containers (e.g. archlinux:base) ship trustdb.gpg without a master secret key.
        run_root pacman-key --init
        run_root pacman-key --add "${TMP_DIR}/veer-release.asc"
        run_root pacman-key --lsign-key "$GPG_FPR"
      fi
      run_root install -d -m 0755 /etc/pacman.d
      run_root install -m 0644 "${TMP_DIR}/veer.conf" /etc/pacman.d/veer.conf
      if ! grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf && ! grep -q '^\[veer\]' /etc/pacman.conf; then
        printf '\nInclude = /etc/pacman.d/veer.conf\n' | if [ -n "$SUDO" ]; then "$SUDO" tee -a /etc/pacman.conf >/dev/null; else tee -a /etc/pacman.conf >/dev/null; fi
      fi
      if [ "$REPO_ONLY" -eq 0 ]; then
        run_root pacman -Sy --noconfirm veer/veer
      fi
      ;;
  esac

  if [ "$REPO_ONLY" -eq 1 ]; then
    say "Signed veer repository configured cleanly."
  else
    say "Installed veer successfully. Verify with: veerd --version && veerctl --version"
  fi
}

main "$@"
