#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Tests packaging/scripts/restore-pages-repo.sh with a made-up repository, a throwaway signing
# key and a stub `gh`. Needs bash, gpg and tar; no network.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'gpgconf --homedir "$work/gnupg" --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-gen-key 'test@example.invalid' ed25519 sign never
mkdir "$work/keys" "$work/bin"
gpg --batch --armor --export >"$work/keys/veer-release.asc"

cat >"$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
# gh release download --repo R --pattern P --dir D
if [[ -z "${STUB_ASSET:-}" ]]; then
  echo "no assets match the file pattern" >&2
  exit 1
fi
while [[ $# -gt 1 && "$1" != "--dir" ]]; do shift; done
cp "$STUB_ASSET" "$2/veer-pkg-repo.tar.gz"
STUB
chmod +x "$work/bin/gh"

sign() { gpg --batch --yes --quiet --pinentry-mode loopback --passphrase '' "$@"; }

good="$work/good"
mkdir -p "$good/apt/pool/main" "$good/apt/dists/stable/main/binary-amd64" "$good/apt/dists/stable/main/binary-arm64"
echo x >"$good/apt/pool/main/veer.deb"
for arch in amd64 arm64; do
  echo x >"$good/apt/dists/stable/main/binary-$arch/Packages"
  echo x >"$good/apt/dists/stable/main/binary-$arch/Packages.gz"
done
echo release >"$good/apt/dists/stable/Release"
sign --armor --detach-sign -o "$good/apt/dists/stable/Release.gpg" "$good/apt/dists/stable/Release"
sign --clearsign -o "$good/apt/dists/stable/InRelease" "$good/apt/dists/stable/Release"
echo x >"$work/.SIGN.RSA.veer-release.rsa.pub"
echo x >"$work/APKINDEX"
for arch in x86_64 aarch64; do
  mkdir -p "$good/rpm/$arch/repodata" "$good/apk/$arch" "$good/arch/$arch"
  echo x >"$good/rpm/$arch/veer.rpm"
  echo x >"$good/rpm/$arch/repodata/repomd.xml"
  sign --armor --detach-sign -o "$good/rpm/$arch/repodata/repomd.xml.asc" "$good/rpm/$arch/repodata/repomd.xml"
  echo x >"$good/apk/$arch/veer.apk"
  tar -C "$work" -czf "$good/apk/$arch/APKINDEX.tar.gz" .SIGN.RSA.veer-release.rsa.pub APKINDEX
  echo x >"$good/arch/$arch/veer.pkg.tar.zst"
  sign --detach-sign -o "$good/arch/$arch/veer.pkg.tar.zst.sig" "$good/arch/$arch/veer.pkg.tar.zst"
  for db in veer.db veer.files; do
    echo "$db" >"$good/arch/$arch/$db"
    sign --detach-sign -o "$good/arch/$arch/$db.sig" "$good/arch/$arch/$db"
  done
done

echo sums >"$good/SHA256SUMS"
sign --armor --detach-sign -o "$good/SHA256SUMS.asc" "$good/SHA256SUMS"

fail=0
# check <label> <expected status> <expected output> <asset or empty>
check() {
  local rc=0 out
  out="$(PATH="$work/bin:$PATH" GITHUB_REPOSITORY=example/veer STUB_ASSET="$4" \
    bash "$root/packaging/scripts/restore-pages-repo.sh" "$work/site-$RANDOM$RANDOM" "$work/keys" 2>&1)" || rc=$?
  if [[ "$rc" -ne "$2" ]] || ! grep -qF -- "$3" <<<"$out"; then
    echo "FAIL $1: rc=$rc"
    echo "$out"
    fail=1
  else
    echo "ok   $1: rc=$rc: $(grep -F -- "$3" <<<"$out" | head -n 1)"
  fi
}
# broken <label> <expected output> <command run inside a copy of the good tree>
broken() {
  rm -rf "$work/tree"
  cp -a "$good" "$work/tree"
  (cd "$work/tree" && eval "$3")
  tar -C "$work/tree" -czf "$work/broken.tar.gz" .
  check "$1" 1 "$2" "$work/broken.tar.gz"
}

tar -C "$good" -czf "$work/good.tar.gz" .
check "complete repository" 0 "Restored the signed package repository" "$work/good.tar.gz"
check "no asset or failed download" 1 "cannot download veer-pkg-repo.tar.gz" ""
echo junk >"$work/junk.tar.gz"
check "corrupt asset" 1 "does not unpack" "$work/junk.tar.gz"
for dir in apt rpm apk arch; do
  broken "without $dir/" "lacks $dir/" "rm -r $dir"
done
broken "unsigned apt metadata" "lacks apt/dists/stable/InRelease" "rm apt/dists/stable/InRelease"
broken "empty rpm signature" "empty file" ": >rpm/aarch64/repodata/repomd.xml.asc"
broken "altered rpm metadata" "bad signature: rpm/x86_64" "echo y >>rpm/x86_64/repodata/repomd.xml"
broken "altered pacman db" "bad signature: arch/aarch64/veer.db.sig" "echo y >>arch/aarch64/veer.db"
broken "unsigned apk index" "is not signed" "tar -C '$work' -czf apk/x86_64/APKINDEX.tar.gz APKINDEX"
broken "apk index without its list" "has no index" "tar -C '$work' -czf apk/x86_64/APKINDEX.tar.gz .SIGN.RSA.veer-release.rsa.pub"
broken "altered pacman package" "bad signature: arch/x86_64/veer.pkg.tar.zst.sig" "echo y >>arch/x86_64/veer.pkg.tar.zst"
broken "altered checksums" "bad signature: SHA256SUMS.asc" "echo y >>SHA256SUMS"
exit "$fail"
