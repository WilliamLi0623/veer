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

- `crates/te-common`: core types, BLAKE3 wire auth, TOML config and policy validation (`AgentConfig::validate`).
- `crates/te-probe`: one-way delay/jitter/loss telemetry, gauge fixing, LSA DB, PMTUD, netlink `IFLA_STATS64`.
- `crates/te-cspf`: backend-agnostic CSPF (Color 10 Bellman-Ford, Color 20 two-phase widest, Color 30 Bhandari/Suurballe) and 2PC hysteresis (`AntiFlapState`).
- `crates/te-dataplane`: `trait DataplaneBackend` and direct `AF_NETLINK` backends (`srv6-usid`, `srv6-full`, `sr-mpls`).
- `crates/te-ebpf`: direct `SYS_bpf` map/program control with ABI verification and `te-ebpf-ctl` CLI.
- `crates/te-agent`: single-threaded `tokio` daemon (`current_thread`), S-BFD, HTTP/metrics/geomap, VictoriaLogs shipper, `policy_guard`.
- `crates/te-rca`: read-only telemetry correlator, heuristic/`local-claude` RCA, and bounded-write guardrail verifier.
- `tools/clock-harness`: deterministic 9-scenario synthetic clock/drift evaluation harness (`publish = false`, CI-enforced).
- `ebpf/`: uAPI C eBPF programs (`te_tc_classifier.bpf.c`, `te_end_bpf.bpf.c`, `te_xdp_bench.bpf.c`, plus archived prototype `experimental/te_wg_obfs_proto.bpf.c`).

## Hard Guardrails & Gotchas

- **Branch & PR workflow (MUST)**: Never commit or push directly to `main`. Always branch off `origin/main` (e.g., `feat/<topic>`, `fix/<topic>`, `docs/<topic>`), push the branch, and open a Pull Request via `gh pr create`. Merge to `main` only after all required CI checks (`Rust Test, Clippy & Static Musl`, `eBPF Bytecode`, `Linux Kernel uAPI Constant Guard`, `Secret & Leak Guard`, `Commit Signature Guard`) pass.
- **Documentation, README & Website Sync (MUST)**: Whenever a change affects user-facing behavior, CLI flags, config schema, metrics, algorithms, build profiles, binary sizes, or verification results, update `README.md`, `README.zh-CN.md`, relevant `docs/*.md`, and `site/` (`site/index.html`, `site/locales/en.js`, `site/locales/zh-CN.js`, `site/docs.html`, `site/locales/docs-*.js`, and matching strings in `zh-TW`/`ja`/`ko` locales) in the SAME PR so documentation and website never drift behind code.
- **Pre-Release Opus Full-Repo Audit (MUST)**: Before cutting any immutable `v*` GitHub Release tag or running `cargo publish --workspace`, run a read-only local Claude Opus full-repository audit (`claude -p --model opus --effort high --permission-mode plan --tools "Read,Glob,Grep"`, with `ANTHROPIC_API_KEY` unset if using subscription login) and resolve all P0/P1 findings before publishing.
- **Namespace & route-proto isolation (MUST)**: Never touch existing host routing namespaces, Tailscale, or host default routes, and keep `net.netfilter.nf_hooks_lwtunnel = 0`. Scope runtime/lab changes to `netns: srv6-lab` (or ephemeral `srv6-lab-*` namespaces) with route protocol `199` (never `<= 15`, `42`, or `186..=192`; Debian aliases `186` as `bgp`).
- **v0.2+ binary & compatibility boundary**: Workspace publishes `veer-common`, `veer-cspf`, `veer-dataplane`, `veer-ebpf`, `veer-probe`, `veerd`, and `veerctl` (using `te-*` Cargo dependency aliases internally to preserve Rust imports). Release packages install multi-call compatibility symlinks (`te-agent`, `te-probe`, `te-ebpf-ctl`, `te-rca`). Keep KDF domain strings, eBPF object paths (`/usr/lib/veer/`, `/usr/local/lib/veer/`), Prometheus `job="veer"`, and VictoriaLogs `app="veer"` stable.
- **Backend-agnostic control plane**: Keep `te-probe` and `te-cspf` free of SID/MPLS encoding logic; emit `AbstractPath` (`Vec<NodeId>` + `Color`) and implement kernel specifics behind `trait DataplaneBackend` in `crates/te-dataplane`.
- **2PC & bounded-write safety**: Call `AntiFlapState::commit_install()` only after netlink `install_route()` and `verify_route()` succeed. Keep `agent_write_enabled = false` by default; reserve `tune_tx.try_reserve()` before `PolicyGuard::commit()`; keep `AgentConfig::validate()` requiring loopback `metrics_bind` and `>= 32 B` `api_write_token` when writes are enabled.
- **eBPF ABI & verifier traps**:
  - Map struct change in `ebpf/*.bpf.c` -> update matching `#[repr(C)]` types and `BPF_OBJ_GET_INFO_BY_FD` checks in `crates/te-ebpf/src/lib.rs`.
  - LLVM 19 rejects variable-offset L4 pointer re-derivation -> read with `bpf_skb_load_bytes`.
  - `End.BPF` -> avoid `bpf_skb_pull_data`; use `SEG6_LOCAL_ACTION_END_T` returning `BPF_REDIRECT` on `rc == 0`.
  - `ip netns exec` hides host `/sys/fs/bpf` -> run `bpftool` via `nsenter --net=/run/netns/<ns>`, and update `BPF_MAP_TYPE_DEVMAP` inside the target netns.
- **MTU & uSID slot limits**: Compensate `seg6` `RTAX_MTU` explicitly (`min_underlay_mtu - real_overhead + kernel_lwtunnel_headroom`), and keep `srv6-usid` (`lblen 32 nflen 16`) within 5 node hops (`0x0001..0xCFFF`) + 1 function (`0xD000..0xFFFF`).
- **Resource footprint**: Preserve single-threaded `tokio` (`current_thread`), avoid heavy HTTP/C dependencies, and stay within `< 30 MB` cgroup `MemoryMax` for 1 GB cloud nodes.
- **Secrets, signing & licensing (MUST)**: All commits and release tags must be GPG/SSH signed (`commit.gpgsign = true`, `tag.gpgsign = true`) and merged to `main` via PR; never bypass `Commit Signature Guard`. Release packages are mandatorily signed in CI with dedicated release keys (`packaging/keys/` holds public keys only; private keys live exclusively in GitHub Actions Secrets). Keep real public/Tailscale IPs, keys, PSKs, and host inventories exclusively in `local/` (gitignored). Clean-room `MIT OR Apache-2.0` only — borrow concepts, never copy code from AGPL-3.0 projects (`zebra-rs`, `cradle-rs`, `swgp-go`). Add `// SPDX-License-Identifier: MIT OR Apache-2.0` to new source files (`SEC("license") = "MIT"` on eBPF programs with no GPL-only helpers).

## References

- Operations & atomic rollback: `docs/runbook.md`
- Contributor workflow: `CONTRIBUTING.md`
- Security policy: `SECURITY.md`
