# veer

Pure-Rust Linux kernel asymmetric SRv6/SR-MPLS traffic-engineering daemon (`MIT OR Apache-2.0`) plus uAPI C eBPF programs.

## Commands

- Full tests (Linux & non-Linux via stubs): `cargo test --workspace`
- Synthetic clock & gauge harness: `cargo run --release --locked -p veer-clock-harness -- --assert`
- Targeted quiet test: `cargo test -p veer-cspf -q`
- Lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Static musl release builds:
  - `cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl`
  - `cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl`
- eBPF compile (Linux host with `clang` + `/usr/include/<arch>-linux-gnu`): `make -C ebpf` (clean: `make -C ebpf clean`)
- RCA eval suite:
  - `cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic`
  - `cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend local-claude`

## Setup

- Rust stable (edition 2021). Cross-builds require `rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl`; `.cargo/config.toml` preconfigures `rust-lld` and `+crt-static`.
- Live netlink/BPF execution and `ebpf/` compilation require Linux `6.12+` / `7.0+` with `clang`, `bpftool`, and `iproute2`.
- `.gitattributes` enforces LF on `.sh`, `.rs`, `.toml`, and `.md`. Keep shell scripts LF and executable (`git update-index --chmod=+x <script>`).

## Workspace Map

- `crates/veer-common`: core types, BLAKE3 wire auth, TOML config and policy validation (`AgentConfig::validate`).
- `crates/veer-probe`: one-way delay/jitter/loss telemetry, gauge fixing, LSA DB, PMTUD, netlink `IFLA_STATS64`.
- `crates/veer-cspf`: backend-agnostic CSPF (Color 10 Bellman-Ford, Color 20 two-phase widest, Color 30 Bhandari/Suurballe), Flex-Algo, asymmetric TI-LFA, and 2PC hysteresis (`AntiFlapState`).
- `crates/veer-dataplane`: `trait DataplaneBackend` and direct `AF_NETLINK` backends (`srv6-usid`, `srv6-full`, `sr-mpls`) plus kernel WireGuard Netlink.
- `crates/veer-ebpf`: direct `SYS_bpf` map/program control with ABI verification and `veerctl ebpf` (`te-ebpf-ctl`) CLI.
- `crates/veerd`: single-threaded `tokio` daemon (`current_thread`), S-BFD, HTTP/metrics/geomap, VictoriaLogs shipper, `policy_guard`.
- `crates/veerctl`: read-only telemetry correlator, `doctor` (18 checks), `init`, `estimate`, `mesh` (`keygen`/`sign-registry`/`validate`/`plan`/`render`), `plan`, heuristic/`local-claude` RCA, and bounded-write guardrail verifier.
- `tools/clock-harness`: deterministic 12-scenario synthetic clock/drift/adaptive-cadence/one-way-congestion evaluation harness (`publish = false`, CI-enforced).
- `tools/ab-probe`: ground-truth `CLOCK_MONOTONIC_RAW` UDP probe for A/B netns evaluation (`publish = false`).
- `ebpf/`: uAPI C eBPF programs (`te_tc_classifier.bpf.c`, `te_l2_pw.bpf.c`, `include/te_l2_abi_v1.h`, `te_end_bpf.bpf.c`, `te_xdp_bench.bpf.c`, plus archived prototype `experimental/te_wg_obfs_proto.bpf.c`).

## Hard Guardrails & Gotchas

- **Branch & PR workflow (MUST)**: Never commit or push directly to `main`. Always branch off `origin/main` (e.g., `feat/<topic>`, `fix/<topic>`, `docs/<topic>`), push the branch, and open a Pull Request via `gh pr create`. Merge to `main` only after all required CI checks (`Rust Test, Clippy & Static Musl`, `eBPF Bytecode`, `Linux Kernel uAPI Constant Guard`, `Secret & Leak Guard`, `Commit Signature Guard`) pass.
- **Documentation, README & Website Sync (MUST)**: Whenever a change affects user-facing behavior, CLI flags, config schema, metrics, algorithms, build profiles, binary sizes, or verification results, update `README.md`, `README.zh-CN.md`, relevant `docs/*.md`, and `site/` (`site/index.html`, `site/locales/en.js`, `site/locales/zh-CN.js`, `site/docs.html`, `site/locales/docs-*.js`, and matching strings in `zh-TW`/`ja`/`ko` locales) in the SAME PR so documentation and website never drift behind code.
- **Per-Round & Pre-Release 3-Axis Opus Audit (MUST)**: After every milestone round and before cutting any immutable `v*` GitHub Release tag or running `cargo publish --workspace`, run a read-only local Claude Opus full-repository audit (`claude -p --model opus --effort high --permission-mode plan --tools "Read,Glob,Grep"`, with `ANTHROPIC_API_KEY` unset if using subscription login) covering all three axes:
  1. **Code Quality, Correctness & Security**: edge cases, concurrency/locking/thread limits, wire/config backward compatibility, write-firewall/rollback safety, and leak/secret hygiene; resolve all P0/P1 findings before tagging.
  2. **Performance & Footprint Optimization**: binary size attribution, 24h heap/RSS aging, allocation/copy hotspots, CPU/syscall bottlenecks, and CI runtime.
  3. **Algorithmic Optimization**: gauge/clock estimation, CSPF/disjoint-pair/hysteresis, Flex-Algo/TI-LFA, flooding/relay/probing, and multi-transport selection; fold High-ROI items into the next version's plan (`docs/plans/v*.md`).
- **Namespace & route-proto isolation (MUST)**: Never touch existing host routing namespaces, Tailscale, or host default routes, and keep `net.netfilter.nf_hooks_lwtunnel = 0`. Scope runtime/lab changes to `netns: srv6-lab` (or ephemeral `srv6-lab-*` namespaces) with route protocol `199` (never `<= 15`, `42`, or `186..=192`; Debian aliases `186` as `bgp`).
- **Binary naming & compatibility boundary**: Workspace directories, crate names, and binaries are natively `veer-common`, `veer-cspf`, `veer-dataplane`, `veer-ebpf`, `veer-probe`, `veerd`, and `veerctl` (no internal `te-*` Cargo aliases; use `veerd` / `veerctl` in all user-facing docs, site, logs, and templates). Release packages continue installing multi-call compatibility symlinks (`te-agent`, `te-probe`, `te-ebpf-ctl`, `te-rca`) and compatibility systemd units. Keep Prometheus `te_*` metric names, pinned `/sys/fs/bpf/te_tc`, KDF domain strings, eBPF object paths (`/usr/lib/veer/`, `/usr/local/lib/veer/`), Prometheus `job="veer"`, and VictoriaLogs `app="veer"` stable.
- **Backend-agnostic control plane**: Keep `veer-probe` and `veer-cspf` free of SID/MPLS encoding logic; emit `AbstractPath` (`Vec<NodeId>` + `Color`) and implement kernel specifics behind `trait DataplaneBackend` in `crates/veer-dataplane`.
- **2PC & bounded-write safety**: Call `AntiFlapState::commit_install()` only after netlink `install_route()` and `verify_route()` succeed. Keep `agent_write_enabled = false` by default; reserve `tune_tx.try_reserve()` before `PolicyGuard::commit()`; keep `AgentConfig::validate()` requiring loopback `metrics_bind` and `>= 32 B` `api_write_token` when writes are enabled.
- **eBPF ABI & verifier traps**:
  - Map struct change in `ebpf/*.bpf.c` -> update matching `#[repr(C)]` types and `BPF_OBJ_GET_INFO_BY_FD` checks in `crates/veer-ebpf/src/lib.rs`.
  - LLVM 19 rejects variable-offset L4 pointer re-derivation -> read with `bpf_skb_load_bytes`.
  - `End.BPF` -> avoid `bpf_skb_pull_data`; use `SEG6_LOCAL_ACTION_END_T` returning `BPF_REDIRECT` on `rc == 0`.
  - `ip netns exec` hides host `/sys/fs/bpf` -> run `bpftool` via `nsenter --net=/run/netns/<ns>`, and update `BPF_MAP_TYPE_DEVMAP` inside the target netns.
- **MTU & uSID slot limits**: Compensate `seg6` `RTAX_MTU` explicitly (`min_underlay_mtu - real_overhead + kernel_lwtunnel_headroom`, where `real_overhead = 40 / 64 / 80 B` and `seg6_lwt_headroom = 64 / 80 / 96 B` for 1 / 2 / 3 containers). Single-container `srv6-usid` (`lblen 32 nflen 16`) fits 5 node hops (`0x0001..0xCFFF`) + 1 function (`0xD000..0xFFFF`); `usid_max_containers = 2` (up to 11 hops) defaults on starting in `v0.7.0` and activates only on Stage-0-verified kernels (`6.12` LTS / `7.0`) when all live mesh nodes advertise `CAP16_MULTI_CONTAINER` (any `v0.6.0` or unverified node keeps the mesh at `c = 1`).
- **Resource footprint**: Keep the two-binary `veerd` + `veerctl` model (no separate `veer-pqkd` split), preserve single-threaded `tokio` (`current_thread`), avoid C dependencies, stay within the `v0.7.0+` static `musl` CI gates (`veerd <= 4.00 MiB x86_64 / 3.50 MiB aarch64`, `veerctl <= 2.50 MiB`, with `bloat-summary.json` trend alarms), and stay strictly within `< 30 MB` cgroup `MemoryMax` for 1 GB cloud nodes.
- **Secrets, signing & licensing (MUST)**: All commits and release tags must be GPG/SSH signed (`commit.gpgsign = true`, `tag.gpgsign = true`) and merged to `main` via PR; never bypass `Commit Signature Guard`. Release packages are mandatorily signed in CI with dedicated release keys (`packaging/keys/` holds public keys only; private keys live exclusively in GitHub Actions Secrets). Keep real public/Tailscale IPs, keys, PSKs, and host inventories exclusively in `local/` (gitignored). Clean-room `MIT OR Apache-2.0` only: borrow concepts, never copy code from AGPL-3.0 projects (`zebra-rs`, `cradle-rs`, `swgp-go`). Add `// SPDX-License-Identifier: MIT OR Apache-2.0` to new source files (`SEC("license") = "MIT"` on eBPF programs with no GPL-only helpers).

## References

- Operations & atomic rollback: `docs/runbook.md`
- Contributor workflow: `CONTRIBUTING.md`
- Security policy: `SECURITY.md`
