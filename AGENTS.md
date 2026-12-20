# veer

Pure-Rust Linux kernel asymmetric SRv6/SR-MPLS traffic-engineering daemon (`MIT OR Apache-2.0`) plus uAPI C eBPF programs.

## Commands

- Full tests (Linux & non-Linux via stubs): `cargo test --workspace`
- Targeted quiet test: `cargo test -p te-cspf -q`
- Lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Static musl release builds:
  - `cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf -p te-rca`
  - `cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf`
- eBPF compile (Linux host with `clang` + `/usr/include/<arch>-linux-gnu`): `make -C ebpf` (clean: `make -C ebpf clean`)
- RCA eval suite:
  - `cargo run --release -p te-rca -- eval-suite --dir eval/stage5-rca-cases --backend heuristic`
  - `cargo run --release -p te-rca -- eval-suite --dir eval/stage5-rca-cases --backend local-claude`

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
- `ebpf/`: uAPI C eBPF programs (`te_tc_classifier.bpf.c`, `te_end_bpf.bpf.c`, `te_wg_obfs_proto.bpf.c`, `te_xdp_bench.bpf.c`).

## Hard Guardrails & Gotchas

- **Branch & PR workflow (MUST)**: Never commit or push directly to `main`. Always branch off `origin/main` (e.g., `feat/<topic>`, `fix/<topic>`, `docs/<topic>`), push the branch, and open a Pull Request via `gh pr create`. Merge to `main` only after all required CI checks (`Rust Test, Clippy & Static Musl`, `eBPF Bytecode`, `Secret & Leak Guard`, `Commit Signature Guard`) pass.
- **Namespace & route-proto isolation (MUST)**: Never touch `netns: prod-net`, Tailscale, or host default routes, and keep `net.netfilter.nf_hooks_lwtunnel = 0`. Scope runtime/lab changes to `netns: srv6-lab` (or ephemeral `srv6-lab-*` / `bench-s5-*`) with route protocol `199` (never `<= 15`, `42`, or `186..=192`; Debian aliases `186` as `bgp`).
- **Soak-safe compatibility boundary (ADR-004)**: Keep existing crate/binary names (`te-agent`, `te-probe`, `te-ebpf-ctl`), BLAKE3 KDF strings (`"sr-asymmetric-te sbfd v1"`, `"sr-asymmetric-te/v2/node-auth-key"`), Prometheus `job="sr-asymmetric-te"`, and VictoriaLogs `app="sr-asymmetric-te"` unchanged until a coordinated v0.2 cutover.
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

- Decisions: `DECISIONS.md` (ADR-001 through ADR-005)
- Architecture & roadmap: `docs/architecture-and-roadmap.md`
- Operations & atomic rollback: `docs/runbook.md`
- Contributor workflow: `CONTRIBUTING.md`
- Independent stage reviews: `docs/reviews/`
