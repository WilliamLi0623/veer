# Changelog

All notable changes to `veer` are documented in this file. The project follows Semantic Versioning (`0.x` minor releases may include documented library API adjustments listed under **Public Crate API Changes**).

## [0.6.0] - 2026-12-22

### Highlights

- **Wave 1: Correctness & Hot-Path Hardening (`#64`, `#68`)**
  - **H1**: S-BFD `poll(2)` loop drains only `POLLIN | POLLERR` ready sockets (`>= 90%` fewer `recvmsg` syscalls at `S = 50`).
  - **H2**: `LsaDb::origin_caps` replaced `O(N)` linear scan with `O(log N)` `BTreeMap::range` lookup.
  - **H3**: Color 30 disjoint-pair tracer enforces strict simplicity and node/edge disjointness (`te_cspf_pair_rejected_total{reason="non_simple|not_disjoint"}`).
  - **H5**: Unified `build_cspf_graph` shared across offloaded compute thread and inline fallback paths.
  - **H6-X1**: Reuses Johnson `trial_dist` matrix instead of recomputing APSP.
  - **H7**: Urgent failover shares one lazily constructed dense graph across all impacted policies.
  - **H8**: Added exempt `LsaChangeClass::RelayHealth` origination class on upward `10%` loss crossings (`te_lsa_originations_total{kind="edge_lsa",reason="relay_health"}`).
  - **Saturated Single-Uplink Protection**: Default `probe.probe_dscp = 48` (CS6 `IP_TOS` + `SO_PRIORITY = 6`), shared-fate local uplink congestion hold, and `min(loss_long, 2 * loss_short)` transient burst recovery.
- **Wave 2: Footprint Instrumentation & Recovery (`#65`, `#66`, `#67`)**
  - **O0**: Added `cargo bloat` CI attribution, Windows/macOS cross-target `cargo check`, `aged_state_heap_budget` 24 h heap test, and `estimate_state_bytes_aged`.
  - **O1 + O2**: Replaced `toml 0.8` with `basic-toml 0.1` (`toml_differential_corpus` parity verified) and deduplicated `socket2` to `0.6`.
  - **O3 + O4**: Eliminated per-tick snapshot clones, added `Arc<String>` zero-copy `/metrics` cache with pre-sized render buffers, compacted 24 h `BaselineWindow` / `PairClockState` telemetry structures (`<= 28 KiB` per aged edge, `<= 256 B` per gauge pair), pre-allocated `/v1/graph` serialization buffers, and shared `PendingAck` wire buffers via `Arc<[u8]>`.
- **Wave 3: Algorithmic Scaling Engine (`#69`, `#70`, `#71`)**
  - **H4 + S8**: Delta-shifted reduced-weight Bellman-Ford (`+0.5 ms` shift, `O(N)` per-pass parent-walk early exit) plus exact `O(E)` bidirectional pair check and exact 3-cycle check, eliminating sub-ms intra-region noise freezes (`S8_subms_intra_region`: `0` freezes, `<= 2` BF passes).
  - **H11**: Exact 2-label non-backtracking DP for simple-path extraction under negative 2-cycles.
  - **H6-X2..X5 + H9**: `O(1)` TI-LFA avoidance predicate, batched per-failure SPTs, steady-tick Flex memoization (`40 us` hit / `4.05 ms` change at `N = 200, d = 10`), and incremental `RelayView::apply_origin` updates.
- **Wave 4: Shared 1k/L2 Contracts & Joint Stage 0 (`#72`, `#73`, `#74`, `#75`, `#76`, `#77`)**
  - **F1 + F2**: Frozen 16-bit uSID partition (`0x0001..0xCFFF` nodes, `0xD000..0xDFFF` L3 funcs, `0xE000..0xEFFF` uA, `0xF000..0xF7FF` reserved, `0xF800..0xFEFF` future `End.DX2`), `Seg6LocalSpec` (`EndDx2` / `EndB6Encaps` codecs), and batched `verify_routes_batch`.
  - **F3 + H10**: Hard per-policy `min_path_mtu` (`1280..=9000`, never soft-relaxed; emits `PolicyMtuInfeasible` / `RouteMtuBelowIpv6Min`), Flex-Algo `min_link_mtu` (conditional FAD digest), 48-byte `DenseEdge`, and branch-partitioned one-to-all Suurballe-Tarjan Color 30 (`1.72 ms` at `N = 200, P = 100`).
  - **F4 + F5 + F6**: Joint Stage 0 real-kernel verification (`S0-1..S0-9`, 9/9 PASS archived on both Linux `6.12 LTS` and `7.0.14`, measuring exact `seg6_lwt_headroom = 64 / 80 / 96 B`), frozen `v0.7` L2 carrier map ABI v1 (`ebpf/include/te_l2_abi_v1.h`, `docs/l2-abi-v1.md`), Route B L2 overlay guide (`docs/l2-route-b.md`), and `veerctl doctor` check #16 (`l2_mtu`).
- **Wave 5: Single `veer/v3` Wire Epoch, Regime A, H17 & `veerctl mesh` (`#78`, `#79`, `#80`)**
  - **O5 (`veer/v3` Identity & E3 Negotiation)**: Per-node Ed25519 signatures on flooded frames (6-step dedup-before-verify pipeline, 64/s per-origin token bucket), X25519+BLAKE3 pair MACs on point-to-point probes (`ed25519-compact`, MIT, pure Rust, zero C deps), admin-signed `registry.toml` with revocation and explicit `legacy-v2` role gating in `Enforce` mode, negotiated `wire_epoch = "auto"` (`3 * lsa_ttl_s` hold upgrade, single-refresh revert on `v0.5` rejoin), and `te_identity_verify_*` / `te_wire_epoch` metrics.
  - **Regime A (`A1..A7`)**: `probe.max_nodes` up to `1024` (with `L14`/`L15` scale checks), reliable hop-acked `StructureLsa` (`MsgType 10`, `StructureAck` `13`, ranged `Csnp` `12`) + drift-extrapolated `MetricLsa` (`MsgType 11`, dequantized `30k/5k ppm` thresholds + `OriginationLimiter`), Johnson SPT-DAG Flex-Algo (`15.08 ms`, `1.46 MiB` at `N = 1000, d = 10`; APSP fallback in mixed epochs), opt-in 2-container `srv6-usid` (`usid_max_containers = 2`, up to 11 hops on Stage-0-verified kernels), `pic_nexthops` startup probe, and `uA` slot advertisement.
  - **H17 Adaptive Probe Cadence**: Per-adjacency geometric ladder (`k in 0..=3`, `base * 2^k <= 1000 ms`, `60/120/600 s` quiet promotion, 6 pin rules plus reverse-direction `PROBE_FLAG_PIN_REQ`, receiver `expected_pps` / silent-threshold scaling and trailing 5-sample min), `S9_adaptive_cadence` clock-harness scenario (`86.7%` quiet probe savings, `0` false `link_down`), and `veerctl estimate --adaptive-quiet-frac`.
  - **`veerctl mesh`**: `keygen`, `sign-registry`, `validate`, `plan`, and `render` (writes only to `--out`, refuses to emit private keys).
- **Binary Footprint (Plan Section 4.2 Rule G-2)**:
  - Per-architecture `veerd` static `musl` CI/release gate split to `2.75 MiB` (`2,883,584 B`) on `x86_64` and `2.50 MiB` (`2,621,440 B`) on `aarch64`.
  - Measured `v0.6.0` binaries: `veerd` `2,663,472 B` (`2.540 MiB` `x86_64`, `121.8 KiB` below `O6` trigger) / `2,115,552 B` (`2.018 MiB` `aarch64`); `veerctl` `1,660,656 B` (`1.584 MiB` `x86_64`, under `1.60 MiB` soft limit) / `1,366,680 B` (`1.303 MiB` `aarch64`).

### Public Crate API Changes (Semver-Minor `0.x`, Plan Section 1.5 C4)

- **`veer-probe` (`Counters` MTU maps)**: `adj_configured_mtu`, `adj_effective_mtu`, and `adj_mtu_verified` keyed by `(NodeId, String)` (transport-scoped) / compact key layout for `O3`/`O4`.
- **`veer-probe` (`GaugeSolution`)**: Added `negative_cycles: Vec<Vec<NodeId>>` field (up to 4 disjoint negative cycles `< -1.0 ms` extracted by `H4` shifted-BF / pair pass).
- **`veer-cspf` (`DenseEdge`)**: Compact `48`-byte layout with `u16` dense vertex indices (`to: u16`) and precomputed bucketed `mtu_tier` support.
- **`veer-dataplane` (`Seg6LocalSpec`)**: Extended enum with `EndDx2` and `EndB6Encaps` variants plus `verify_routes_batch` / `probe_pic_seg6_nexthop_support` methods.
- **`veer-cspf` (`FlexAlgoTable`)**: Row-`me` `next_hops` storage under Regime A `A4` SPT-DAG (`next_hops_for_me` / `next_hops` compact representation).

### Compatibility Notes

- Every TOML configuration accepted by `v0.5.0` `AgentConfig::validate()` continues to validate on `v0.6.0` (`C1`).
- Default configuration (`identity.mode = "off"`, `wire_epoch = "v2"`) preserves byte-identical `PROTOCOL_VERSION = 2` wire framing (`C2`).
- In `identity.mode = "enforce"`, `v0.5` peers participating in a mixed-version migration must be explicitly listed in the signed `registry.toml` with `roles = ["legacy-v2"]`; revoking a `legacy-v2` peer also requires rotating the shared cluster PSK (or removing the `legacy-v2` role and completing the `veer/v3` upgrade).

## [0.5.0] - 2026-12-21

- Added unilateral `relay_mode = "demand"` (`relay_rho = 2`) cutting full-mesh LSA relay traffic from `d^2` to `d*(1+rho)` with zero wire changes (`PROTOCOL_VERSION = 2`).
- Added dequantized loss origination thresholds (`30,000 ppm` short / `5,000 ppm` long), exponential `OriginationLimiter` (`lsa_min_interval_ms = 2000`), monotonic silence-window flood DB eviction (`probe.max_nodes`, `probe.flood_evict_after_s`), 138 constant-cardinality control-plane Prometheus series, `veerctl estimate`, and archived Linux `7.0.14` multi-node scale benchmarks (`N = 4..50`).

## [0.4.1] - 2026-12-20

- Multi-transport polish, `proto 4` locator self-heal on single-transport flaps, and CI hardening.

## [0.4.0] - 2026-12-20

- Added Multi-Transport Adjacency (`[[probe.adjacencies.transports]]`, dual-stack IPv4/IPv6 & Multi-WAN, `primary-only` / `failover` / `per-direction`), reference-isolated gauge & constant-delta splicing, `MsgType 9 (EdgeTransport)`, atomic `RTM_NEWNEXTHOP` replace, and dual-kernel end-to-end tests (`scripts/test-multi-transport-netns.sh`).

## [0.3.0] - 2026-12-20

- Added staged safety modes (`--mode observe|simulate|apply`), `ShadowPlanner` (`GET /v1/plan`, `veerctl plan`), `veerctl init`, `veerctl doctor`, `veerd --check-config`, dual-kernel T1/T2 CI (Linux `6.12 LTS` KVM + `7.0`), 6 real-kernel fault-injection proofs, and reproducible A/B suite (`veer` vs `babeld` vs static).

## [0.2.0] - [0.2.3] - 2026-12-20

- Workspace rename to `veer-*` / `veerd` / `veerctl`, RTT-gated `(offset, drift)` gauge model + `veer-clock-harness`, Flex-Algo + asymmetric TI-LFA runtime integration, kernel `wireguard.ko` NAT traversal, multi-distro signed repositories (`deb`/`rpm`/`apk`/`archlinux`), and AUR `veer-bin`.

## [0.1.0] - 2026-12-19

- Initial clean-room Rust release (`MIT OR Apache-2.0`): in-band BLAKE3-authenticated directional probes, shared-PSK link-state flooding, Color 10/20/30 headend CSPF, pluggable `srv6-usid` / `srv6-full` / `sr-mpls` netlink dataplane backends, TCX eBPF classifier, S-BFD fast failover, Prometheus/Grafana/VictoriaLogs observability, and 3-node single-host demo.
