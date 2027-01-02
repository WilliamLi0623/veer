# Contributing to veer

Thank you for contributing to **veer**.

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
| `crates/veer-common` | Core types, BLAKE3 wire authentication, TOML config and policy validation |
| `crates/veer-probe` | One-way telemetry, gauge fixing, LSA flooding DB, PMTUD, `IFLA_STATS64` |
| `crates/veer-cspf` | Backend-agnostic CSPF solvers (Color 10/20/30), Flex-Algo, TI-LFA, and 2PC hysteresis |
| `crates/veer-dataplane` | `trait DataplaneBackend` and direct `AF_NETLINK` implementations (`srv6-usid`, `srv6-full`, `sr-mpls`) |
| `crates/veer-ebpf` | Pure-Rust `SYS_bpf` map/program control and `veerctl ebpf` (`te-ebpf-ctl`) CLI |
| `crates/veerd` | Single-threaded `tokio` daemon, S-BFD, HTTP/metrics/geomap, shipper, `policy_guard` |
| `crates/veerctl` | Read-only telemetry correlator, `doctor`, `init`, `estimate`, `plan`, heuristic/`local-claude` RCA, guardrail verifier |
| `ebpf/` | uAPI C eBPF programs (`te_tc_classifier`, `te_end_bpf`, `te_xdp_bench`, plus archived `experimental/te_wg_obfs_proto`) |
| `config/` | Sanitized example TOML configs |
| `deploy/` | Observability configs (Prometheus alerts, Grafana Geomap dashboard) |
| `systemd/` | Hardened systemd unit files |
| `scripts/` | Reproducible stage, lab, and benchmark scripts |
| `eval/` | Sanitized RCA evaluation cases |
| `docs/` | Architecture roadmap, runbook, stage reports, evidence, and reviews |

## Architectural & Operational Boundaries

Core repository constraints:

- **Pluggable data plane:** Keep `veer-probe` and `veer-cspf` backend-agnostic (`AbstractPath`). Implement kernel encoding details behind `trait DataplaneBackend` in `crates/veer-dataplane`.
- **Strict isolation:** Live lab/test traffic stays inside `netns: srv6-lab` (or ephemeral namespaces) using unassigned route protocol `199` (never `<= 15`, `42`, or `186..=192`), with `net.netfilter.nf_hooks_lwtunnel = 0`. Never alter existing host routing namespaces, Tailscale, or host default routes. See [docs/runbook.md](docs/runbook.md) for atomic rollback.
- **Naming & compatibility:** Workspace crates and primary binaries are `veer-*` / `veerd` / `veerctl`; release packages install multi-call compatibility symlinks (`te-agent`, `te-probe`, `te-ebpf-ctl`, `te-rca`). Keep Prometheus `te_*` metric names, `/sys/fs/bpf/te_tc`, KDF domain strings, eBPF paths, Prometheus `job="veer"`, and VictoriaLogs `app="veer"` stable.
- **Footprint & safety defaults:** Keep `tokio` single-threaded (`current_thread`), avoid heavy dependencies, stay under the `< 30 MB` cgroup `MemoryMax` budget for 1 GB cloud instances, and keep `agent_write_enabled = false` by default.

## Verification Checklist Before Opening a PR

1. **Unit tests:**
   ```sh
   cargo test --workspace
   ```
   Changes to `crates/veerd/src/pqk.rs` should also run the deep tier of the `veer-pqk/1` bounded model check (about 3 minutes; CI also runs it when a `pqk*.rs` file changes): `cargo test -p veerd pqk1_model_check_deep -- --ignored --nocapture` ([docs/pq-wireguard.md](docs/pq-wireguard.md)).
2. **Clippy (zero warnings):**
   ```sh
   cargo clippy --workspace --all-targets -- -D warnings
   ```
3. **Cross-builds & eBPF** (when relevant files change):
   ```sh
   cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
   cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
   make -C ebpf   # on Linux host with clang
   ```
   Changes to `ebpf/te_l2_pw.bpf.c` or `crates/veer-ebpf` should also run the privileged `BPF_PROG_TEST_RUN` cases (Linux, root, bpffs, `bpftool`; set `BPFTOOL` if the one on `PATH` is a kernel-version wrapper). They load and pin under `/sys/fs/bpf/veer_ci_l2_*` only and attach nothing:
   ```sh
   make -C ebpf te_l2_pw.bpf.o test-objs
   CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo env VEER_BPF_DIR=$PWD/ebpf" \
     cargo test -p veer-ebpf --test l2_pw_test_run -- --ignored --test-threads=1
   ```
4. **RCA evaluation** (when `crates/veerctl` or `eval/` changes):
   ```sh
   cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic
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
- **Publishing a release:** pushing a `v*` tag publishes the GitHub Release; a manual run of `release.yml` does so only on a tag and with `publish_release=true`, and fails at once with it on a branch. The gate requires a verified signed tag on `main` that names the commit being built, and that the newest run of every required check on that commit succeeded, including each Rust, static musl and T2 suite job behind the two aggregate checks (`scripts/ci/release_evidence.py`). If a run on that commit is still going, for example the weekly one, wait for it and re-run the gate. The release workflow deploys Pages only from the gate's `publish` output. Manual site updates use `.github/workflows/pages.yml`, which restores the package repository from the latest release and stops if it is incomplete or unsigned.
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
- Document architecture, wire-format, security-boundary, or benchmark-methodology changes in the relevant guide under `docs/`.
- For AI-assisted coding agents working in this repo, see [AGENTS.md](AGENTS.md) (`CLAUDE.md` imports it via `@AGENTS.md`).

## Reporting Bugs & Security Issues

Include in bug reports:

- Linux kernel version and target architecture (`x86_64` / `aarch64`)
- Data-plane backend (`srv6-usid`, `srv6-full`, or `sr-mpls`)
- Sanitized `/v1/paths`, `/metrics`, or `veerd` stderr output (with all real IPs, keys, and tokens redacted)
- Minimal steps to reproduce

Do not post real PSKs, API write tokens, or private infrastructure addresses in public issues.
