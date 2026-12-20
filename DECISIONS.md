# ADR-001: Core Architecture Decisions (`veer`, formerly `sr-asymmetric-te`)

- **Date:** 2026-12-19
- **Status:** Accepted

## Decisions

### 1. Data-Plane Encoding — Pluggable (`srv6-usid` + `srv6-full` + `sr-mpls`)
Users can select the data-plane backend per deployment (and optionally per policy where the underlay supports it) via a clean Rust trait abstraction (`trait DataplaneBackend`):

| Backend ID | Encoding | Notes |
| :--- | :--- | :--- |
| `srv6-usid` *(default)* | SRv6 NEXT-C-SID + `encap.red` single carrier | Fixed 40 B overhead, no SRH extension header, best cloud/DRG compatibility. |
| `srv6-full` | Full 128-bit SID + SRH (RFC 8754 / 8986) | Explicit segment list inspection; verify DRG Routing Header pass-through in Stage 0. |
| `sr-mpls` | SR-MPLS over GRE (`mpls_router` / `mpls_iptunnel`) | Works natively over DRG GRE; public WireGuard segments require GRE-over-WG because `wireguard.ko` drops non-IP EtherTypes. |

The telemetry engine, directed graph, gauge fixing, CSPF solvers, and anti-flapping state machine remain 100% backend-agnostic and emit abstract directed hop sequences (`Vec<NodeId>` + `Color`).

### 2. Control Plane — In-Band Neighbor Flooding + Headend Local CSPF
- Each node floods authenticated in-band LSAs over point-to-point adjacencies carrying its measured incoming directed edge metrics.
- Each headend computes paths locally for its own policies. Strict source routing guarantees loop freedom even during transient view divergence.
- Any out-of-band Controller is strictly limited to intent distribution (TOML policies) and observability/UI — never in the forwarding critical path.

### 3. Private Cloud Underlay — Plain GRE over OCI DRG
- Start with plain GRE over OCI private DRG links to preserve jumbo MTU (`8976`) and avoid double-encryption overhead on high-speed ARM/x86 nodes.
- Public WAN links use kernel `wireguard.ko` (one interface per neighbor, independent UDP port range `51900+`, `AllowedIPs = ::/0, 0.0.0.0/0` without auto-routes).
- Stage 0 verifies exact GRE / native IPv6 / SRH / MPLS pass-through behavior across cross-tenancy DRG RPCs and falls back cleanly (e.g., FOU/UDP or WG) if any carrier is blocked.

### 4. Service Traffic Ingress — Scoped `veth` + Specific Routes
- Only explicitly opted-in VMs, containers, or prefixes enter `netns: te0` (or `srv6-lab` in Stage 0) via a `veth` pair and narrow static routes.
- **Hard Isolation Guardrails**:
  - Zero modifications to existing `netns: prod-net` (`AS4200000000`, BIRD 2 / Babel / WG).
  - Zero modifications to Tailscale (strictly read-only out-of-band management & metrics scraping).
- Custom route/rule `proto` ID (Stage 0 PoC used `186`; note Debian/Proxmox `/usr/share/iproute2/rt_protos` aliases `186` as `bgp`, so Stage 2 production uses unassigned `199`). Atomic rollback must flush all tables, both IP families, MPLS, and policy rules:
    - `ip -n te0 route flush table all proto 199`
    - `ip -n te0 -6 route flush table all proto 199`
    - `ip -n te0 -f mpls route flush proto 199`
    - `while ip -n te0 rule del protocol 199 2>/dev/null; do :; done`
    - `while ip -n te0 -6 rule del protocol 199 2>/dev/null; do :; done`
  - Protect SID blocks from `skb->mark` hijacking during outer lookup with high-priority `ip -6 rule add pref 100 to <SID_BLOCK>/32 lookup main`.
  - Compensate `seg6` route `mtu` explicitly (`route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom`); do not rely on implicit PMTUD across `dev sr0`.
  - uSID slot allocation (`lblen 32 nflen 16`): 6 slots total = **max 5 node hops + 1 function slot**; reserve `0x0001..0xCFFF` for NodeIDs and `0xD000..0xFFFF` for functions.
  - Do not enable `net.netfilter.nf_hooks_lwtunnel`.

### 5. Licensing — Clean-Room Dual `MIT OR Apache-2.0`
- All original code is dual-licensed under `MIT OR Apache-2.0`.
- Borrow ideas and protocol concepts only from AGPL-3.0 projects (`zebra-rs`, `cradle-rs`, `swgp-go`); never copy AGPL code into this repository.

## Resource Guardrails
- Target steady-state RSS on 1 GB cloud micro instances: `8–15 MB` (`MemoryHigh=24M`, `MemoryMax=30M`). *(Measured in Stage 1: static `musl` `te-probe v2` runs at ~`1.0–1.1 MB` RSS and `0.3%–0.4%` CPU with `Threads=1`.)*
- Single-threaded `tokio` (`current_thread`), bounded channels, fixed-size probe buffers. *(Note: `MALLOC_ARENA_MAX=1` applies to `glibc`, not static `musl` builds.)*
- **Stage 1 Implementation Deviation (recorded for traceability):** Replaced `nix`, `hyper`, and `prometheus-client` with minimal direct `libc` bindings, a bounded HTTP/1.1 responder, and grouped Prometheus text exposition to keep static binaries `< 1.1 MB` and RSS `~1 MB`.

---

# ADR-002: Stage 2 Implementation Deviations & Timing Contract (2026-12-20)

- **Status:** Accepted (following Mythos Stage 2 review)

## Decisions

1. **Direct Netlink & In-House CSPF (replacing `rtnetlink` / `petgraph`):**
   - Implemented pure-Rust `AF_NETLINK` `NETLINK_ROUTE` encoding/decoding/verification (with `SO_RCVTIMEO`, `nlmsg_seq` matching, `NETLINK_GET_STRICT_CHK`-ready frame validation, and `rollback_all`) plus exact Bhandari/Suurballe node-splitting, two-phase Widest-Path, and hop-bounded Bellman-Ford directly in `te-dataplane` and `te-cspf`.
   - Result: zero heavy crate dependencies; full `te-agent` static `musl` binary is `1.18 MB` (`x86_64`) / `1.00 MB` (`aarch64`) with **`1.2–1.4 MB` steady-state RSS**.
2. **Route Protocol Ownership (`proto 199`):**
   - Replaced `186` (aliased as `bgp` in Debian/Proxmox `/usr/share/iproute2/rt_protos`) with unassigned **`199`**. `AgentConfig::validate` rejects `<= 15`, `42` (`babel`), and `186..=192`.
3. **Switching Time Contract Clarification:**
   - **Non-failure latency optimization** (EWMA `alpha=0.2` over 1s window mins + `confirm_ticks=3` + hold-down): target **≤ 25 s** after sustained one-way shift (prevents jitter-induced flapping).
   - **Failure failover** (local link down / probe timeout): bypasses hold-down, hysteresis, and negative-cycle freeze immediately; target `< 1 s` (Color 10/20) and `< 300 ms` (Color 30 with precomputed backup).
4. **Stage 2.1 Hardening:**
   - Mandatory two-phase commit (`propose()` → `install_route()` + `verify_route()` → `commit_install()`), 10 s periodic dataplane audit/self-healing, orphan route cleanup on startup reconciliation, `te-agent --rollback`, and explicit `mpls_neighbors` / `mpls_adj_labels` / `mpls_node_labels` for `sr-mpls`.

---

# ADR-003: Stage 3 eBPF Architecture & Color 30 E2E Keepalive (2026-12-20)

- **Status:** Accepted (remediated in Stage 3.1 following Mythos Stage 3 review)

## Decisions

1. **Standard uAPI C eBPF + Pure-Rust `SYS_bpf` Control Plane (replacing `aya` nightly toolchain):**
   - Stage 3 compiles BPF bytecode (`ebpf/*.bpf.c`) using Debian/Proxmox system `clang 19.1.7 -O2 -g -Wall -Werror -target bpf -c`, attaches TC classifiers via `bpftool` TCX (`tcx_ingress` / `tcx_egress`), and loads experimental `End.BPF` via `iproute2` (`seg6local action End.BPF`). *(Note: uAPI headers rather than `vmlinux.h` CO-RE relocations; `Dual MIT/GPL` license string uses the MIT branch of `MIT OR Apache-2.0`.)*
   - `crates/te-ebpf` uses direct `libc::syscall(libc::SYS_bpf, ...)` with mandatory `BPF_OBJ_GET_INFO_BY_FD` map-shape verification (`type`, `key_size`, `value_size`) before any element access.
   - `End.BPF` avoids `bpf_skb_pull_data`, uses `SEG6_LOCAL_ACTION_END_T` (`table=254`) returning `BPF_REDIRECT` on `rc == 0` (and `BPF_DROP` on error), and increments `ok` only after helper success.
2. **Color 30 E2E Keepalive & Locator Self-Healing (Stage 3.1 verified live):**
   - `te-agent` runs BLAKE3-MAC-authenticated S-BFD probes every `20 ms` (`fast_probe_timeout_ms = 80 ms`) with explicit `fast_probe_src` and `fast_probe_reflector_ip` overlay binds inside `vrf-c10` (`port 52030`), pre-derived `SbfdKey`, anti-replay/freshness checks, re-arm zeroing (`>= 3` replies), fixed `primary_slot_path` / `backup_slot_path` probe tables, `cur.hops != bk.hops` guard, and `10 s` recovery hold.
   - `link_watch_tick` clones `last_graph`, prunes `down_now` edges for immediate Color 10/20 recompute, and emits per-peer damped urgent LSAs (`UP -> DOWN` only).
   - Locator repair uses hex `{:x}` (`proto 4`), retries once on `ENODEV`, tracks `te_locator_repair_errors_total`, and runs on startup + `down -> up`.
3. **Multi-VRF, Tenant Isolation, Service Chaining & Isolated Obfuscation Prototype:**
   - Added Multi-VRF `vrf-c20` (`table 120`, `0xD020`), Service Chaining `vrf-sc` (`table 150`, `End.T 0xD050` on `SJC`), and tenant `veth-te` hardening (`seg6_enabled=0`, drops IPv6 SRH / SID-block / `52010`/`52030`, skips `flow_rules` on IPv4 fragments).
   - Optional UDP XOR obfuscation prototype (`port 51999`) is strictly isolated to a temp `veth` pair.

| Component | Implementation Status (2026-12-20, Stage 3.1) |
| :--- | :--- |
| TCX Classifier + Tenant Drops + Fragment Safety | Deployed & verified on 4 nodes |
| `BPF_OBJ_GET_INFO_BY_FD` Map-Shape Checks | Deployed & verified (`42/42` tests) |
| `End.BPF` (`END_T table=254`, `BPF_REDIRECT`) | Experimental, verified live |
| Color 30 S-BFD (`20/80 ms`, explicit binds) | Live UP (`WAT`/`KIX`), 5D `< 300 ms` |
| `service_chain_sids` MTU Recomputation | Implemented + unit tested |
| `tc clsact` Fallback | Not implemented (TCX native on `6.12`/`7.0`) |

---

# ADR-004: Project Rename to `veer` (2026-12-20)

- **Status:** Accepted

## Decisions

1. **Project & Repository Name:** Renamed from placeholder `sr-asymmetric-te` to **`veer`** (`WilliamLi0623/veer`).
2. **Future Crates & Binaries:** `veerd`, `veerctl`, `veer-net`, `veer-te`, and `veer-sr` are reserved/target names for future releases (`veer` is taken on crates.io).
3. **Soak-Safe Compatibility Boundary:** Existing Stage 1–4 Rust crate/binary names (`te-agent`, `te-probe`, `te-ebpf-ctl`), BLAKE3 KDF domain-separation strings (`"sr-asymmetric-te sbfd v1"`, `"sr-asymmetric-te/v2/node-auth-key"`), VictoriaLogs stream label (`app="sr-asymmetric-te"`), Prometheus scrape job (`job="sr-asymmetric-te"`), and `/usr/local/lib/sr-asymmetric-te/` paths are intentionally kept unchanged during the active Stage 4 7-day soak to preserve live wire compatibility and observability continuity; they can be migrated in a coordinated v0.2 cutover after soak completion.


---

# ADR-005: Stage 5 / 5.1 Benchmark Methodology & AI TE Agent Guardrails (2026-12-20)

- **Status:** Accepted (updated in Stage 5.1 after independent Mythos review)

## Decisions

1. **R430 64 B Single-Core Benchmark Methodology (No 10GbE NIC):**
   - `<NODE-A>` (Dual Intel Xeon `E5-2630 v4 @ 2.20 GHz`, Kernel `7.0.14-34-pve`) has 4× Broadcom BCM5720 1GbE NICs (`eno1/3/4` unplugged; `eno2` hosts `vmbr0`), with no physical X520/X710 10GbE NIC.
   - Stage 5 / 5.1 strictly separates TWO non-RFC-2544 measurement tiers (NUMA-0 core `10`, 3 trials per cell, target spread `(max - min) / mean < 5%`):
     1. **Tier 1 — Closed-loop `pktgen.ko` + `veth` virtual-wire harness** (`TX=8`, `DUT=10`, `RX=12`): NOT a decoupled DUT-core benchmark (per-CPU `/proc/stat` confirms native XDP runs in the peer NAPI synchronously on `CPU 8`, while kernel RPS and VPP `af_packet` engage `CPU 10`). Recorded with measured `wire_avg` bytes, `loss%`, and CPU utilization; no cross-backend ranking claim is made from Tier 1 alone.
     2. **Tier 2 — Pure single-core CPU microbenchmarks / ceilings**: XDP `xdp_tr_*` microbenchmark via `BPF_PROG_TEST_RUN` (`1,000,000` warmup, `10,000,000` timed repeats on core `10`, `Instant` wall-clock timing, `retval` & `data_out` rotation verified, no FIB lookup / no NIC driver) vs VPP `26.06-release` full vector `packet-generator` (`pg0`, `worker 0` pinned to `lcore 10`, exact `64 B` `.pcap` frames, per-node `Packet-Clocks` recorded).
   - **Isolation:** VPP `26.06-release` is installed ONLY on `<NODE-A>` (`vpp.service` disabled, `dpdk_plugin.so` disabled, zero physical NICs touched, never installed on cloud nodes). Temporary hugepages (`512 × 2 MiB = 1 GiB`) restore the pre-test `vm.nr_hugepages` value immediately after VPP runs.
2. **Read-Only LLM RCA & Mandatory 2-Step Bounded-Write Guardrails:**
   - `crates/te-rca` implements two read-only backends: `heuristic` (deterministic correlator) and `local-claude` (`claude -p`, `env_clear()` + allowlist, `--tools ""`, `--setting-sources ""`, `--strict-mcp-config`, 45 s timeout, raw anonymized telemetry with zero `case_id`/`node_name`/`policy` names). Output is strict JSON `{ root_cause_type, faulty_edges, direction, affected_node, confidence, reasoning, suggested_bounded_tune }`.
   - `crates/te-agent/src/policy_guard.rs` keeps `agent_write_enabled = false` by default so the 4-node 7-day soak remains 100% read-only. When enabled in an isolated test instance, `AgentConfig::validate()` refuses non-loopback `metrics_bind` or `api_write_token.len() < 32`; every write requires Bearer auth, strict `#[serde(deny_unknown_fields)]`, control-char-free `reason`, hard numeric bounds, `try_reserve()` before commit (no silent drop after token consumption), monotonic `Instant` TTL/rate limiting (`write_min_interval_s`), and a single-use BLAKE3-bound `dry_run_token` (`TTL = 60 s`) issued by `POST /v1/policies?dry_run=1` before `POST /v1/policies/tune`.
