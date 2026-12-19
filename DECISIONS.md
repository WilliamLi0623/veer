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
