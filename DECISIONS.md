# ADR-001: Core Architecture Decisions (`sr-asymmetric-te`)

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

- **Status:** Accepted

## Decisions

1. **CO-RE C eBPF + Pure-Rust `SYS_bpf` Control Plane (replacing `aya` nightly toolchain):**
   - Stage 3 compiles architecture-independent BPF bytecode (`ebpf/*.bpf.c`) using Debian/Proxmox system `clang -O2 -g -target bpf -c`, attaches TC classifiers via `bpftool` TCX (`tcx_ingress` / `tcx_egress`, with `tc clsact` fallback), and loads experimental `End.BPF` via `iproute2` (`seg6local action End.BPF`).
   - Userspace rule hot-reload and per-CPU counter reads are implemented in `crates/te-ebpf` using direct `libc::syscall(libc::SYS_bpf, ...)` (zero C library links), preserving zero-C static `musl` cross-compilation (`x86_64` + `aarch64`), `< 2 MB` steady-state RSS, and `< 1 MB` total BPF map memory on `E2.1.Micro` nodes.
   - `End.BPF` strictly avoids `bpf_skb_pull_data` to respect 2026 kernel hardening; core forwarding continues to rely on native kernel `End.DT46` / `End.T` with `count`.
2. **Color 30 E2E Keepalive & Locator Self-Healing (closing Mythos Stage 2 M3 & Stage 2.1 finding):**
   - `te-agent` opens an overlay S-BFD-style UDP reflector/probe socket bound to `vrf-c10` (`port 52030`) with BLAKE3-MAC-authenticated probes every `50 ms` (`fast_probe_interval_ms`), pre-installing Color 30 `primary_probe_table` / `backup_probe_table` routes probed via `SO_MARK`. If primary echo age exceeds `fast_probe_timeout_ms` (`180 ms`) while backup remains alive, `te-agent` immediately swaps `table 1030` via `NLM_F_REPLACE`.
   - Local link-down transitions trigger immediate LSA broadcast and Color 10/20 recomputation without waiting for `sec_tick`.
   - `te-agent` automatically restores static IPv6 neighbor locator routes (`${usid_prefix}:${peer_id}::/48`, `${full_prefix}:${peer_id}::/48`, `proto 4`) on startup, on `down -> up` transitions, and during the 10 s periodic audit so transient link flaps never leave locators wiped.
3. **Multi-VRF, Service Chaining & Isolated Obfuscation Prototype:**
   - Added Multi-VRF `vrf-c20` (`table 120`, `uDT46` `0xD020`, `full` `0xD020`) and transit Service Chaining `vrf-sc` (`table 150`, `End.T` `0xD050` on `SJC`, paired with isolated netns `srv6-sc`).
   - Optional UDP XOR obfuscation prototype (`te_wg_obfs_proto.bpf.c`, port `51999`) is strictly confined to an isolated test `veth` pair inside `netns: srv6-lab` and never attached to physical NICs or production WireGuard ports.
