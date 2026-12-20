# Contributing to veer

Thank you for contributing to **veer** (formerly `sr-asymmetric-te`).

## License & Clean-Room Policy

- All original code in this repository is dual-licensed under **`MIT OR Apache-2.0`** ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). By submitting a contribution, you agree to license it under both terms.
- **Clean-room rule:** Concepts and protocol ideas may be inspired by AGPL-3.0 projects (such as `zebra-rs`, `cradle-rs`, and `swgp-go`), but **do not copy code** from them into this repository.
- Include `// SPDX-License-Identifier: MIT OR Apache-2.0` at the top of new Rust/C source files (`# SPDX-License-Identifier: MIT OR Apache-2.0` for scripts/Makefiles). For eBPF programs that use no GPL-only helpers, set `char _license[] SEC("license") = "MIT";`.

## Development Environment

- **Rust:** Stable toolchain (2021 edition).
- **Static musl cross-compilation (optional):**
  ```sh
  rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
  ```
  `.cargo/config.toml` preconfigures `rust-lld` and `+crt-static` for both musl targets.
- **Linux eBPF & live netns testing (optional):** Linux kernel `6.12+` / `7.0+` with `clang`, `bpftool`, and `iproute2`. Non-Linux hosts can still run the full unit test suite and `clippy` via platform stubs.

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `crates/te-common` | Core types, BLAKE3 wire authentication, TOML config and policy validation |
| `crates/te-probe` | One-way telemetry, gauge fixing, LSA flooding DB, PMTUD, `IFLA_STATS64` |
| `crates/te-cspf` | Backend-agnostic CSPF solvers (Color 10/20/30) and 2PC hysteresis |
| `crates/te-dataplane` | `trait DataplaneBackend` and direct `AF_NETLINK` implementations (`srv6-usid`, `srv6-full`, `sr-mpls`) |
| `crates/te-ebpf` | Pure-Rust `SYS_bpf` map/program control and `te-ebpf-ctl` CLI |
| `crates/te-agent` | Single-threaded `tokio` daemon, S-BFD, HTTP/metrics/geomap, shipper, `policy_guard` |
| `crates/te-rca` | Read-only telemetry correlator, heuristic/`local-claude` RCA, guardrail verifier |
| `ebpf/` | uAPI C eBPF programs (`te_tc_classifier`, `te_end_bpf`, `te_wg_obfs_proto`, `te_xdp_bench`) |
| `config/` | Sanitized example TOML configs |
| `deploy/` | Observability configs (Prometheus alerts, Grafana Geomap dashboard) |
| `systemd/` | Hardened systemd unit files |
| `scripts/` | Reproducible stage, lab, and benchmark scripts |
| `eval/` | Sanitized RCA evaluation cases |
| `docs/` | Architecture roadmap, runbook, stage reports, evidence, and reviews |

## Architectural & Operational Boundaries

See [DECISIONS.md](DECISIONS.md) (ADR-001 through ADR-005) for the full rationale:

- **Pluggable data plane:** Keep `te-probe` and `te-cspf` backend-agnostic (`AbstractPath`). Implement kernel encoding details behind `trait DataplaneBackend` in `crates/te-dataplane`.
- **Strict isolation:** Live lab/test traffic stays inside `netns: srv6-lab` (or ephemeral namespaces) using unassigned route protocol `199` (never `<= 15`, `42`, or `186..=192`), with `net.netfilter.nf_hooks_lwtunnel = 0`. Never alter `netns: prod-net`, Tailscale, or host default routes. See [docs/runbook.md](docs/runbook.md) for atomic rollback.
- **Soak-safe compatibility (ADR-004):** Do not rename existing crate/binary names (`te-agent`, `te-probe`, `te-ebpf-ctl`), BLAKE3 KDF domain strings, Prometheus `job="sr-asymmetric-te"`, or VictoriaLogs `app="sr-asymmetric-te"` until a coordinated v0.2 cutover.
- **Footprint & safety defaults:** Keep `tokio` single-threaded (`current_thread`), avoid heavy dependencies, stay under the `< 30 MB` cgroup `MemoryMax` budget for 1 GB cloud instances, and keep `agent_write_enabled = false` by default.

## Verification Checklist Before Opening a PR

1. **Unit tests:**
   ```sh
   cargo test --workspace
   ```
2. **Clippy (zero warnings):**
   ```sh
   cargo clippy --workspace --all-targets -- -D warnings
   ```
3. **Cross-builds & eBPF** (when relevant files change):
   ```sh
   cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf -p te-rca
   cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
   make -C ebpf   # on Linux host with clang
   ```
4. **RCA evaluation** (when `crates/te-rca` or `eval/` changes):
   ```sh
   cargo run --release -p te-rca -- eval-suite --dir eval/stage5-rca-cases --backend heuristic
   ```
5. **Redaction & secrets:** Never commit real public IPs, Tailscale IPs, private keys, PSKs, tokens, or personal hostnames. Keep local inventories in `local/` (gitignored).
6. **Formatting & modes:** Keep LF line endings (`.gitattributes`) and ensure shell scripts under `scripts/` are marked executable (`git update-index --chmod=+x <script>`).

## Commit & PR Conventions

- **Mandatory signing:** All commits and release tags targeting `main` / `v*` must be cryptographically signed (GPG or SSH) and verified by GitHub. Enable locally:
  ```sh
  git config --local commit.gpgsign true
  git config --local tag.gpgsign true
  git config --local user.signingkey <YOUR_KEY_ID>
  ```
- **PR-only merges:** Direct pushes, force-pushes, and branch deletions on `main` are blocked; merge via pull request after required checks (including `Commit Signature Guard`) pass.
- **Release package verification:** Release workflows mandatorily sign `.deb` (origin GPG), `.rpm` (OpenPGP), `.apk` (RSA PEM), `.pkg.tar.zst` (detached `.sig`), `.tar.gz` (detached `.asc`), and `SHA256SUMS` (`SHA256SUMS.asc`) using the dedicated keys published in `packaging/keys/`:
  - OpenPGP public key: `packaging/keys/veer-release.asc`
  - Alpine APK public key: `packaging/keys/veer-release.rsa.pub`
  ```sh
  gpg --import packaging/keys/veer-release.asc
  gpg --verify SHA256SUMS.asc SHA256SUMS
  gpg --verify veer-*.pkg.tar.zst.sig veer-*.pkg.tar.zst
  rpm --import packaging/keys/veer-release.asc && rpm --checksig veer-*.rpm
  ```
- Use Conventional Commits: `feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`, `chore(scope): ...`.
- Keep PRs focused on a single concern and include unit tests for behavioral changes or bug fixes.
- When changing architecture, wire formats, security boundaries, or benchmark methodology, add an ADR entry in [DECISIONS.md](DECISIONS.md).
- For AI-assisted coding agents working in this repo, see [AGENTS.md](AGENTS.md) (`CLAUDE.md` imports it via `@AGENTS.md`).

## Reporting Bugs & Security Issues

Include in bug reports:

- Linux kernel version and target architecture (`x86_64` / `aarch64`)
- Data-plane backend (`srv6-usid`, `srv6-full`, or `sr-mpls`)
- Sanitized `/v1/paths`, `/metrics`, or `te-agent` stderr output (with all real IPs, keys, and tokens redacted)
- Minimal steps to reproduce

Do not post real PSKs, API write tokens, or private infrastructure addresses in public issues.
