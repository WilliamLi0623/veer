**English** | [简体中文](../zh-CN/decisions.md) | [繁體中文](../zh-TW/decisions.md) | [日本語](../ja/decisions.md) | [한국어](../ko/decisions.md)

Back to [README](../../../README.md) | [Architecture](architecture.md) | [Quickstart](quickstart.md) | [Runbook](runbook.md)

# Architecture decisions summary

This page summarizes **ADR-001 through ADR-005**. The canonical full decision log is [`DECISIONS.md`](../../../DECISIONS.md).

## Decision index

| ADR | Date | Status | Summary |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 2026-12-19 | Accepted | Pluggable backends (`srv6-usid`, `srv6-full`, `sr-mpls`), in-band LSA flooding with headend-local CSPF, plain GRE over private cloud DRG, scoped `veth` isolation (`nf_hooks_lwtunnel = 0`), clean-room dual `MIT OR Apache-2.0`. |
| **ADR-002** | 2026-12-20 | Accepted | Direct pure-Rust `AF_NETLINK` and in-house CSPF (replacing `rtnetlink` / `petgraph`), unassigned `proto 199` (replacing `186`), explicit switching-time contract (`<= 25 s` optimization, `< 1 s` / `< 300 ms` failover), mandatory 2PC and `--rollback`. |
| **ADR-003** | 2026-12-20 | Accepted | Standard uAPI C eBPF (`clang 19`) + pure-Rust `SYS_bpf` with `BPF_OBJ_GET_INFO_BY_FD` ABI checks, experimental `End.BPF` (`END_T table=254`, `BPF_REDIRECT`), Color 30 S-BFD (`20 ms / 80 ms`), Multi-VRF, service chaining, and tenant `veth-te` drops. |
| **ADR-004** | 2026-12-20 | Accepted | Renamed project and repository from `sr-asymmetric-te` to **`veer`**, keeping v0.1 crate/binary/KDF/observability identifiers unchanged until a coordinated v0.2 cutover. |
| **ADR-005** | 2026-12-20 | Accepted | Two-tier single-core 64 B benchmark methodology (closed-loop `pktgen + veth` vs pure single-core CPU ceilings, no RFC 2544 claims), read-only LLM RCA (`crates/te-rca`), and default-off bounded-write guardrails (`policy_guard.rs`). |

## Key trade-offs

### ADR-001: Pluggable data planes and clean-room licensing

- **Backends:** `srv6-usid` (default, fixed `40 B` overhead, no SRH) avoids cloud Routing Header risks; `srv6-full` adds full 128-bit SID lists and `service_chain_sids`; `sr-mpls` supports MPLS-over-GRE where underlay allows it.
- **Underlay:** Private cloud DRG segments prefer plain GRE to preserve jumbo MTU (`8976`); public WAN links use kernel `wireguard.ko` on port range `51900+`.
- **Licensing:** Pure clean-room `MIT OR Apache-2.0`. Concepts borrow from `zebra-rs`, `cradle-rs`, and `swgp-go` with zero AGPL code copied.

### ADR-002: Minimal dependencies and switching contract

- **Footprint:** Avoiding `rtnetlink`, `petgraph`, `hyper`, and `nix` keeps static `musl` `te-agent` at `1.245 MB` (`x86_64`) / `1.057 MB` (`aarch64`) and live RSS at `1.39-1.62 MB` (target `8-15 MB`, hard cap `30 MB`).
- **Protocol ID:** Debian/Proxmox maps `186` to `bgp` in `/usr/share/iproute2/rt_protos`, so production moved to unassigned `199`.
- **Safety:** Two-phase commit ensures active routes and hold-down counters update only after netlink install and read-back verification succeed.

### ADR-003: Pure-Rust eBPF control plane and S-BFD

- **eBPF ABI:** Compiling uAPI C bytecode with system `clang` removes the `aya` nightly dependency, while `BPF_OBJ_GET_INFO_BY_FD` prevents memory corruption on map-layout drift.
- **Color 30 S-BFD:** Explicit `fast_probe_src` and `fast_probe_reflector_ip` overlay binds prevent `ENETUNREACH` inside `vrf-c10`, detecting silent end-to-end blackholes with `p95 = 280.51 ms` failover.

### ADR-004: v0.1 compatibility boundary

- **Future targets:** `veerd`, `veerctl`, `veer-net`, `veer-te`, and `veer-sr` are reserved for future releases.
- **Preserved in `0.1.x`:** `te-agent`, `te-probe`, `te-ebpf-ctl`, KDF domain strings (`"sr-asymmetric-te sbfd v1"`, `"sr-asymmetric-te/v2/node-auth-key"`), `app="sr-asymmetric-te"`, `job="sr-asymmetric-te"`, and `/usr/local/lib/sr-asymmetric-te/` remain intact for wire compatibility and metric continuity.

### ADR-005: Benchmark honesty and AI ops guardrails

- **Benchmark separation:** Without a physical 10GbE NIC on the lab server, virtual-wire `pktgen + veth` tests and pure CPU ceilings (`BPF_PROG_TEST_RUN` / VPP `26.06-release` `pg0`) are reported separately and never claimed as physical RFC 2544 NDR/PDR. VPP runs only on the isolated lab server with `vpp.service` and `dpdk_plugin.so` disabled. Reference Linux `7.0` x86_64 runs measured VPP `pg0` at `15.04 / 8.86 / 8.30 Mpps` (full vector graph) and the XDP microbenchmark at `30.93 / 17.24* / 29.57 Mpps` (`Instant` timing).
- **Read-only RCA vs bounded writes:** `te-rca` has zero write authority in its analysis path. `PolicyGuard` defaults to `agent_write_enabled = false`, enforces loopback bind and `>= 32 B` Bearer auth when enabled, restricts edits to numeric hysteresis/loss bounds, and requires a single-use BLAKE3-bound `dry_run_token` before committing.
