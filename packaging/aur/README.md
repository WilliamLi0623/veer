# AUR Packaging (`veer-bin`)

Pre-verified Arch Linux User Repository (AUR) package files for `veer-bin`, built from the official signed GitHub Release static `musl` tarballs (`x86_64` and `aarch64`).

## Files

- `PKGBUILD`: `veer-bin` build recipe (installs `veerd`, `veerctl`, compatibility symlinks, compiled eBPF objects, systemd units, example configs, and `MIT OR Apache-2.0` licenses).
- `.SRCINFO`: generated directly by `makepkg --printsrcinfo` inside `archlinux:base`.
- `veer-bin.install`: pacman post-install / post-upgrade setup and migration notice.
- `update-aur.sh`: updates `pkgver` and `sha256sums_*` from a GitHub Release `SHA256SUMS`, regenerates `.SRCINFO`, optionally verifies with `makepkg` + `namcap` in `archlinux:base`, and pushes to AUR.

## One-time AUR setup (once AUR registration is open)

1. Register an account at `https://aur.archlinux.org/register` and create a dedicated SSH key:
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/aur -C "aur-veer"
   ```
2. Add `~/.ssh/aur.pub` to **My Account -> SSH Public Key** on `aur.archlinux.org`.
3. Configure `~/.ssh/config`:
   ```text
   Host aur.archlinux.org
     IdentityFile ~/.ssh/aur
     User aur
   ```
4. Verify and push the package in one command:
   ```bash
   ./packaging/aur/update-aur.sh --verify --push
   ```

## Optional CI automation

Once the `veer-bin` AUR repository exists, add the private key (`~/.ssh/aur`) as GitHub Actions secret `AUR_SSH_PRIVATE_KEY` and wire a `publish-aur` job into `.github/workflows/release.yml` (gated on `startsWith(github.ref, 'refs/tags/v')`) calling `./packaging/aur/update-aur.sh --version "$VERSION" --sha256sums release-dist/SHA256SUMS --push`.
