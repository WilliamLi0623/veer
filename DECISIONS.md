# Architecture Decision Records — `veer`

All accepted architectural decisions for **veer** (`MIT OR Apache-2.0`, clean-room Rust implementation).

---

# ADR-001: Core Architecture Decisions (2026-12-19)

- **Status:** Accepted

## Decisions

### 1. Data-Plane Encoding — Pluggable (`srv6-usid` + `srv6-full` + `sr-mpls`)
Users can select the data-plane backend per deployment (and optionally per policy where the underlay supports it) via `trait DataplaneBackend`:

| Backend ID | Encoding | Notes |
| :--- | :--- | :--- |
| `srv6-usid` *(default)* | SRv6 NEXT-C-SID + `encap.red` single carrier | Fixed 40 B overhead, no SRH extension header, best cloud/DRG compatibility. |
| `srv6-full` | Full 128-bit SID + SRH (RFC 8754 / 8986) | Explicit segment list inspection and `service_chain_sids` support. |
| `sr-mpls` | SR-MPLS over GRE (`mpls_router` / `mpls_iptunnel`) | Works natively over GRE; public WireGuard segments require GRE-over-WG because `wireguard.ko` drops non-IP EtherTypes. |

The telemetry engine, directed graph, gauge fixing, CSPF solvers, and anti-flapping state machine remain 100% backend-agnostic and emit abstract directed hop sequences (`Vec<NodeId>` + `Color`).

### 2. Control Plane — In-Band Neighbor Flooding + Headend Local CSPF
- Each node floods authenticated in-band LSAs over point-to-point adjacencies carrying its measured incoming directed edge metrics.
- Each headend computes paths locally for its own policies. Strict source routing guarantees loop freedom even during transient view divergence.
- Any out-of-band controller is strictly limited to intent distribution (TOML policies) and observability/UI — never in the forwarding critical path.

### 3. Private Cloud Underlay — Plain GRE over Private Interconnects
- Prefer plain GRE over private cloud interconnects (e.g., OCI DRG) to preserve jumbo MTU (`8976`) and avoid double-encryption overhead.
- Public WAN links use kernel `wireguard.ko` (one interface per neighbor, independent UDP port range `51900+`, `AllowedIPs = ::/0, 0.0.0.0/0` without auto-routes).

### 4. Service Traffic Ingress — Scoped `veth` + Specific Routes
- Only explicitly opted-in VMs, containers, or prefixes enter the isolated namespace (`srv6-lab` / `te0`) via a `veth` pair and narrow static routes.
- **Hard Isolation Guardrails**:
  - Zero modifications to existing host routing namespaces or host default routes.
  - Zero modifications to Tailscale (strictly read-only out-of-band management and metrics scraping).
- Custom route/rule `proto` ID uses unassigned **`199`** (Debian/Ubuntu/Proxmox `/usr/share/iproute2/rt_protos` aliases `186` as `bgp`). Atomic rollback flushes all tables, both IP families, MPLS, and policy rules owned by `proto 199`.
- Protect SID blocks from `skb->mark` hijacking during outer lookup with high-priority `ip -6 rule add pref 100 to <SID_BLOCK>/32 lookup main`.
- Compensate `seg6` route `mtu` explicitly (`route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom`); do not rely on implicit PMTUD across `dev sr0`.
- uSID slot allocation (`lblen 32 nflen 16`): 6 slots total = **max 5 node hops + 1 function slot**; reserve `0x0001..0xCFFF` for NodeIDs and `0xD000..0xFFFF` for functions.
- Do not enable `net.netfilter.nf_hooks_lwtunnel`.

### 5. Licensing — Clean-Room Dual `MIT OR Apache-2.0`
- All original code is dual-licensed under `MIT OR Apache-2.0`.
- Borrow ideas and protocol concepts only from AGPL-3.0 projects (`zebra-rs`, `cradle-rs`, `swgp-go`); never copy AGPL code into this repository.

## Resource Guardrails
- Target steady-state RSS on 1 GB cloud micro instances: `8–15 MB` (`MemoryHigh=24M`, `MemoryMax=30M`). Observed static `musl` builds run at `~1.0–1.6 MB` RSS with `Threads=1`.
- Single-threaded `tokio` (`current_thread`), bounded channels, fixed-size probe buffers.
- Replaced `nix`, `hyper`, and `prometheus-client` with minimal direct `libc` bindings, a bounded HTTP/1.1 responder, and grouped Prometheus text exposition to keep static binaries compact and RSS minimal.

---

# ADR-002: Direct Netlink, In-House CSPF & Switching Contract (2026-12-20)

- **Status:** Accepted

## Decisions

1. **Direct Netlink & In-House CSPF (replacing `rtnetlink` / `petgraph`):**
   - Pure-Rust `AF_NETLINK` `NETLINK_ROUTE` encoding/decoding/verification (with `SO_RCVTIMEO`, `nlmsg_seq` matching, strict frame validation, and `rollback_all`) plus exact Bhandari/Suurballe node-splitting, two-phase Widest-Path, and hop-bounded Bellman-Ford in `te-dataplane` and `te-cspf`.
2. **Route Protocol Ownership (`proto 199`):**
   - Uses unassigned **`199`**. `AgentConfig::validate` rejects `<= 15`, `42` (`babel`), and `186..=192`.
3. **Switching Time Contract:**
   - **Non-failure latency optimization** (EWMA `alpha=0.2` over 1 s window mins + `confirm_ticks=3` + hold-down): target **≤ 25 s** after sustained one-way shift (prevents jitter-induced flapping).
   - **Failure failover** (local link down / probe timeout): bypasses hold-down, hysteresis, and negative-cycle freeze immediately; target `< 1 s` (Color 10/20) and `< 300 ms` (Color 30 with precomputed backup).
4. **Two-Phase Commit & Self-Healing:**
   - Mandatory 2PC (`propose()` → `install_route()` + `verify_route()` → `commit_install()`), 10 s periodic dataplane audit/self-healing, orphan route cleanup on startup reconciliation, `te-agent --rollback`, and explicit `mpls_neighbors` / `mpls_adj_labels` / `mpls_node_labels` for `sr-mpls`.

---

# ADR-003: eBPF Architecture & Color 30 E2E Keepalive (2026-12-20)

- **Status:** Accepted

## Decisions

1. **Standard uAPI C eBPF + Pure-Rust `SYS_bpf` Control Plane (replacing `aya` nightly toolchain):**
   - Compiles BPF bytecode (`ebpf/*.bpf.c`) with system `clang -O2 -g -Wall -Werror -target bpf -c`, attaches TC classifiers via `bpftool` TCX (`tcx_ingress` / `tcx_egress`), and loads experimental `End.BPF` via `iproute2` (`seg6local action End.BPF`).
   - `crates/te-ebpf` uses direct `libc::syscall(libc::SYS_bpf, ...)` with mandatory `BPF_OBJ_GET_INFO_BY_FD` map-shape verification (`type`, `key_size`, `value_size`) before any element access.
   - `End.BPF` avoids `bpf_skb_pull_data`, uses `SEG6_LOCAL_ACTION_END_T` (`table=254`) returning `BPF_REDIRECT` on `rc == 0` (and `BPF_DROP` on error), and increments `ok` only after helper success.
2. **Color 30 E2E Keepalive & Locator Self-Healing:**
   - `te-agent` runs BLAKE3-MAC-authenticated S-BFD probes every `20 ms` (`fast_probe_timeout_ms = 80 ms`) with explicit `fast_probe_src` and `fast_probe_reflector_ip` overlay binds inside `vrf-c10` (`port 52030`), pre-derived `SbfdKey`, anti-replay/freshness checks, re-arm zeroing (`>= 3` replies), fixed probe tables, `cur.hops != bk.hops` guard, and `10 s` recovery hold.
   - `link_watch_tick` clones `last_graph`, prunes `down_now` edges for immediate Color 10/20 recompute, and emits per-peer damped urgent LSAs (`UP -> DOWN` only).
   - Locator repair uses hex `{:x}` (`proto 4`), retries once on `ENODEV`, tracks `te_locator_repair_errors_total`, and runs on startup + `down -> up`.
3. **Multi-VRF, Tenant Isolation, Service Chaining & Isolated Obfuscation Prototype:**
   - Multi-VRF `vrf-c20` (`table 120`, `0xD020`), Service Chaining `vrf-sc` (`table 150`, `End.T 0xD050`), and tenant `veth-te` hardening (`seg6_enabled=0`, drops IPv6 SRH / SID-block / `52010`/`52030`, skips `flow_rules` on IPv4 fragments).
   - Optional UDP XOR obfuscation prototype (`port 51999`) is strictly isolated to temporary `veth` tests.

---

# ADR-004: Project Naming & v0.1 Compatibility Boundary (2026-12-20)

- **Status:** Accepted

## Decisions

1. **Project & Repository Name:** **`veer`** (`WilliamLi0623/veer`).
2. **Future Crates & Binaries:** `veerd`, `veerctl`, `veer-net`, `veer-te`, and `veer-sr` are reserved/target names for future releases.
3. **v0.1 Compatibility Boundary:** Existing Rust crate/binary names (`te-agent`, `te-probe`, `te-ebpf-ctl`, `te-rca`), BLAKE3 KDF domain-separation strings (`"sr-asymmetric-te sbfd v1"`, `"sr-asymmetric-te/v2/node-auth-key"`), VictoriaLogs stream label (`app="sr-asymmetric-te"`), Prometheus scrape job (`job="sr-asymmetric-te"`), and `/usr/lib/sr-asymmetric-te/` eBPF object paths remain unchanged in `0.1.x` for wire compatibility and observability continuity; they can be migrated in a coordinated `v0.2` cutover.

---

# ADR-005: Single-Core Benchmark Methodology & AI TE Agent Guardrails (2026-12-20)

- **Status:** Accepted

## Decisions

1. **Single-Core 64 B Benchmark Methodology (Virtual-Wire vs Pure CPU Ceilings):**
   - When no physical 10GbE NIC is present, benchmarks strictly separate TWO non-RFC-2544 measurement tiers (NUMA-0 core `10`, 3 trials per cell, target spread `(max - min) / mean < 5%`):
     1. **Tier 1 — Closed-loop `pktgen.ko` + `veth` virtual-wire harness** (`TX=8`, `DUT=10`, `RX=12`): NOT a decoupled DUT-core benchmark (native XDP runs in the peer NAPI synchronously on the TX core). Recorded with measured `wire_avg` bytes, `loss%`, and per-CPU utilization; no cross-backend ranking claim is made from Tier 1 alone.
     2. **Tier 2 — Pure single-core CPU microbenchmarks / ceilings**: XDP `xdp_tr_*` microbenchmark via `BPF_PROG_TEST_RUN` (`1,000,000` warmup, `10,000,000` timed repeats on core `10`, `Instant` wall-clock timing, `retval` & `data_out` checks, no FIB lookup / no NIC driver) vs VPP `26.06-release` full vector `packet-generator` (`pg0`, `worker 0` pinned to `lcore 10`, exact `64 B` `.pcap` frames, per-node `Packet-Clocks` recorded).
   - **Isolation:** VPP is run strictly on demand on isolated benchmark hosts (`vpp.service` disabled, `dpdk_plugin.so` disabled, zero physical NICs touched).
2. **Read-Only LLM RCA & Mandatory 2-Step Bounded-Write Guardrails:**
   - `crates/te-rca` implements two read-only backends: `heuristic` (deterministic correlator) and `local-claude` (`claude -p`, `env_clear()` + allowlist, `--tools ""`, `--setting-sources ""`, `--strict-mcp-config`, 45 s timeout, raw anonymized telemetry with zero label/node/policy leakage). Output is strict JSON `{ root_cause_type, faulty_edges, direction, affected_node, confidence, reasoning, suggested_bounded_tune }`.
   - `crates/te-agent/src/policy_guard.rs` keeps `agent_write_enabled = false` by default (100% read-only). When enabled, `AgentConfig::validate()` refuses non-loopback `metrics_bind` or `api_write_token.len() < 32`; every write requires Bearer auth, strict `#[serde(deny_unknown_fields)]`, control-char-free `reason`, hard numeric bounds, `try_reserve()` before commit, monotonic `Instant` TTL/rate limiting (`write_min_interval_s`), and a single-use BLAKE3-bound `dry_run_token` (`TTL = 60 s`) issued by `POST /v1/policies?dry_run=1` before `POST /v1/policies/tune`.
---

# ADR-006: Performance, Event-Driven Failover & Scale Engineering (2026-12-20)

- **Context:** Following the initial multi-region lab deployment, a systematic performance and scale audit identified 23 optimization opportunities across control-plane convergence latency, reactor stall immunity, netlink scalability, eBPF TC/XDP per-packet cost and map memory footprint, 100-node CSPF/Gauge algorithmic scaling, and observability.
- **Decision:** Implement these optimizations in pure Rust/C without breaking existing wire compatibility (`frag_cnt == 0 | 1` backward-compatible with v2 LSAs), default safety guards (`agent_write_enabled = false`, `nf_hooks_lwtunnel = 0`), or ADR-004 `v0.1` compatibility identifiers.
- **Key Architectural Changes:**
  1. **Sub-second multi-path convergence:** Distinct `LSA_FLAG_IFACE_DOWN` (`1 << 2`) for bidirectional pruning on admin/carrier down vs strictly one-way pruning on `LSA_FLAG_LINK_DOWN` alone; non-blocking `RTMGRP_LINK` `AsyncFd` (`register_with_interest(READABLE)`) demoting ioctl polling to `1000 ms`; sub-second `silent_deadline_ns` / `check_silent_timeout` with 3-probe recovery; exact `next_failover_deadline_ns` `sleep_until` wakeup for S-BFD with independent primary/backup timeouts (`60 ms` / `300 ms`), backup 1/5 rate, and path-generation counters.
  2. **Stall immunity, netlink safety & batched 2PC:** `SO_TIMESTAMPNS` kernel RX timestamps with non-blocking `try_recv_udp_with_kernel_ts` socket drain, reactor stall guard (`sbfd_stall_grace_until_ns`), `RTM_GETSTATS` (`IFLA_STATS_LINK_64`) with `200 ms SO_RCVTIMEO` and `RTM_GETLINK` fallback, `NETLINK_GET_STRICT_CHK` table/proto filtering, batched `install_routes_batch`/`verify_routes_batch` with `nlmsg_seq`-to-index ACK attribution, `Nice=-5` in systemd units, and `scripts/tuning/enable-rps.sh`.
  3. **eBPF/XDP memory & per-packet fast paths:** Replaced `oif_stats` `PERCPU_HASH[256]` with direct-mapped `PERCPU_ARRAY[160]` + `oif_slot_ifindex[32]` (preserving exact `ifindex >= 32`); `config_map[3]` feature bitmap short-circuit auto-synced by `te-ebpf-ctl`; direct packet access fast-path for TCP/UDP ports (`ip->ihl == 5`); persistent-FD `EbpfReader` polled every `5 s`; IPv4 `tot_len` clamping, inner `flow_lbl` hash, `u64` tail shift and `XDP_PASS` for next uSID `0` or `>= 0xD000`; strict `verify_xdp_test_run_output` and `--live` (`BPF_F_TEST_XDP_LIVE_FRAMES`).
  4. **100-node algorithmic scaling, wire efficiency & observability:** `opt-level = 3` for `te-cspf`/`te-probe`/`blake3` (workspace release profile remains `opt-level = "s"`); cached `NodeKeyCache` + zero-alloc segmented `verify_lsa_tag`; cached robust lower-envelope baseline, direct-mapped O(1) `TxHistory`, compact `BitRing` `LossWindow`; CSR `DenseGraph` + `SingleSourceCache` + hop-bounded Bhandari retry (`link_down` filtered in both `to_dense()` and `summarize_path()`); warm-start dense WLS Gauge + exact O(V·E) Bellman-Ford negative-cycle check; fragmented LSAs (`<= 256` adjacencies) with incremental flood and clamped `lsa_full_refresh_s <= lsa_ttl_s / 2` (default `4 s`); optional `te-compute` offload thread (reactor skips inline CSPF and preserves exact `Proposal::Install` reason/flags); optional `SO_MARK`-cmsg `sendmmsg` shared S-BFD TX; `prometheus_local_edges_only`; per-phase `te_sec_tick_duration_us`, `te_sec_tick_max_60s_us`, `te_reactor_max_stall_us`, and generation-keyed `LazyApiCache`.
- **Verified Outcomes (Linux `7.0.14`, isolated netns & `opt-level = 3` release benches):**
  - 100-node `SingleSourceCache` CSPF: `99/99` reachable in **`32.3 µs` (`0.3 µs/policy`)**; 100-node warm Gauge + Bellman-Ford negative-cycle: **`140.1 µs` (`1` iter)** vs `224.4 µs` cold.
  - Isolated 4-netns `te-agent`: `te_sec_tick_duration_us{phase="total"} = 197 µs`; `SIGSTOP 70 ms × 3` and `400 ms × 20` stall guards: **`0` false S-BFD failovers**; mid-link down urgent LSA failover: **`20 ms`**; local link down: **`5 ms`**; E2E S-BFD silent blackhole (`40 ms` netem, `120 ms` timeout): **`174 ms`** (`176 ms` shared socket).
  - eBPF (40 vCPU): `oif_stats` `bytes_memlock` dropped **`185,216 B -> 103,992 B` (`-43.9%`)**, total TC map memlock **`155,960 B` (`-34.1%` vs `236,616 B`)**; `te_tc_classify_eth` all-empty fast path **`82 ns` vs `104 ns` (`-21.2%`)**; `te_tc_classify_ip` **`82 ns` vs `121 ns` (`-32.2%`)**.

---

# ADR-007: RFC 9350 Flex-Algo, Asymmetric TI-LFA & Exhaustive Simulation Verifier (2026-12-20)

- **Context:** To support constraint-sliced routing and loop-free post-convergence backup paths on directed asymmetric graphs without relying on symmetric IGP assumptions, we introduced Flex-Algo (RFC 9350 semantics), Asymmetric TI-LFA Option A1, and an independent `k=1` exhaustive simulation oracle.
- **Decision & Key Architecture:**
  1. **Kernel probes first (`docs/flex-algo-tilfa.md`):** On both Linux `6.12.117` and `7.0.14-34-pve`: `End+next-csid,usd` is **unsupported** (emit explicit `End.DT6 table 255` tail SID for loopback or `vrftable <id>` for VRF, reserving `+40 B` MTU); `End.X+next-csid` (`uA`, 2 slots) is **supported**; first-hop `/48` swap must precede encap route swap; resilient 16-bit nexthop groups require explicit IPv6 `via <gw>` on leaf nexthops; 30-route IPv6 `proto 201` `ip -batch` replace took `7.07 ms` (`7.0.14`) / `18.03 ms` (`6.12.117`).
  2. **Flex-Algo (`te-common/src/flex_algo.rs`, `MsgType::FlexAlgo = 5`, `te-cspf/src/flex_algo.rs`):** Static FADs with canonical 16-byte BLAKE3 digest (hashing `algo`, excluding `priority`) flooded in compact 60 B `MsgType::FlexAlgo` packets (loop-free dedup by `(origin, algo, boot_epoch, seq)`). Election picks highest `(priority, origin)`; local FAD digest mismatch returns `None`; non-participating or mismatched-digest nodes are excluded from `participants` and the algo exposes an explicit `unreachable_block` (`fd7e:7e80::/32`, never falling back to algo 0). Strict directed cycle sum `>= cycle_epsilon_ms > 0` is checked via Johnson potentials; deterministic LSDB-derived `rtt_ms / 2.0` fallback triggers on violation (`LogLoss` floored at `cycle_epsilon_ms * 0.5` so healthy 0%-loss links do not trigger fallback).
  3. **Asymmetric TI-LFA Option A1 (`te-cspf/src/tilfa.rs`):** Node protection default with link-protection fallback when `dst == primary_nh` or disconnected; bidirectional link exclusion; post-convergence Dijkstra on Johnson-reduced non-negative `w'`; greedy segment encoding using pre-failure strict-inequality ECMP checks (`NodeSid` = 1 slot, `AdjSid` = 2 slots); flags `UnprotectedSlotBudgetExceeded` instead of truncating.
  4. **Independent Exhaustive Simulation Verifier (`te-cspf/src/verifier.rs`, `te-rca verify-k1`):** Shares **zero** SPF/Dijkstra/Johnson code with `flex_algo.rs` or `tilfa.rs`. Uses standalone Floyd-Warshall + brute-force `(node, remaining_segments)` adversarial-ECMP SID walks, invoked out-of-process from `te-rca`.
  5. **Shadow Risk Score:** Exported as `te_edge_shadow_risk_score{src,dst}` only when `shadow_risk_logging = true`; never enters SPF weights.
- **Explicit `v0.1` Runtime Scope Boundary:** In `v0.1`, the workspace ships the `te-cspf` library, `te-rca verify-k1` CLI, `flex_algos` config validation, optional `te_edge_shadow_risk_score` export, and `MsgType::FlexAlgo` flood relay in `te-agent`. Local FAD origination, advert storage, and automatic Flex-Algo / `unreachable` / PLR-hold kernel route installation are planned for a subsequent release (verified in the 6-node netns testbed via scripted `ip route`).
- **Verified Outcomes:**
  - `te-agent` static `musl`: **`1.66 MiB`** (`x86_64`) / **`1.39 MiB`** (`aarch64`), both `< 2 MB`.
  - **50/50 random asymmetric graph property tests:** `9,954 / 9,954` repairs verified, `0` simulation failures, bit-identical outputs under random node potentials.
  - **6-node isolated netns (`7.0.14` & `6.12.117`):** `te-rca verify-k1` PASS (`participants=5`, `leaks=0`, `sim_failures=[]`, `microloop_pairs=4`); non-participating node `6` dropped (`100% loss, 0 ms`); compensated `mtu 1524` exact (`1412 B` DF `3/3`, `1413 B` DF `+1 errors`); `Icmp6InTimeExcds delta = 0` during `3 s` hold timer.
