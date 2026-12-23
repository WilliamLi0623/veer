# Changelog

All notable changes to `veer` are documented in this file. The project follows Semantic Versioning (`0.x` minor releases may include documented library API adjustments listed under **Public Crate API Changes**).

## [Unreleased]

- **PQ keygen bursts spread across ticks**: `veerd` starts at most 8 new `veer-pqk/1` rotations (one ML-KEM-768 keygen each) per 1 s tick, more only above 256 initiating peer transports (count / 32, rounded up). On nodes with 32 or more PQ peer transports the first rotation of each after start is also delayed by a fixed per-(node, peer, transport) jitter of under 4 s. Deferred rotations stay queued and start well inside the 65 s commit window; M1 retransmits and M3 are unaffected. No config, wire or metric change.
- **Separate WireGuard write gates**: new optional `wg_endpoint_write_enabled` (NAT traversal endpoint writes) and `wg_psk_write_enabled` (`veer-pqk/1` PSK writes). Unset keys inherit `wg_write_enabled`, so existing configs behave as before; an explicit value overrides it. `wg_state_path` is now required only for endpoint writes, and observe/simulate still block both. Keep `wg_state_path` until `--rollback` has run if you turn endpoint writes off. No wire or metric change; `v0.7.0` rejects a config that sets either new key. Adds `AgentConfig::{wg_endpoint_writes, wg_psk_writes, block_wg_writes}` and `WgNetlinkClient::set_write_scopes`; `AgentConfig` struct literals need the two new fields.
- **Persisted `uA` bindings**: with `identity.mode != "off"`, adjacency `uA` slot assignments and the 60 s withdrawal hold now survive a restart, saved to `<identity.registry_state_path>.ua`. A missing, unreadable, corrupt or other-node file falls back to fresh allocation without failing startup, and a wall-clock step cannot extend a hold past 60 s from load. No config, wire or metric change. Adds `UaAllocator::{take_dirty, encode_state, decode_state}` and `write_state_file_atomic`.
- **TI-LFA carrier for the failed neighbor during a PLR hold**: the route to the failed neighbor was always a plain first-hop route, so a repair that needed a carrier could loop back to the PLR until the first hop reconverged. Native locator-address traffic now takes the carrier on a new `<locator>::/64`; the `/48` stays plain, so SID-addressed traffic (policies, L2 pseudowires) behaves as before and is not yet TI-LFA protected. Not installed with `flex_vrf_table`. A held neighbor reached by an ECMP tie also keeps a route instead of losing it for the hold. No config, wire or metric change.
- **PQ PSK write errors are reconciled**: a netlink PSK write the kernel had applied could still return an error (failed post-ACK read-back), leaving `veerd` with the wrong key and later latching `external_writer` against its own write, which could take the link down until restart. `veerd` now reads the PSK back after a failed write and, while that is also unavailable, holds external-writer checks and ladder writes for the peer until the state is resolved. No config, wire or metric change.
- **L2 TCX-detach audit runs in the AC's netns**: `veerd` queried TCX attachment in its own netns, so a detached AC was usually not reported, and an ifindex collision could show a healthy AC as `degraded`/`tcx_detached`. An unanswered query (and the S-BFD map-reload path) now keeps the last known verdict instead of reading as attached. A failure to spawn a netns helper thread is returned as an error instead of aborting `veerd`.
- **Backup path validation on link down**: a precomputed backup is used only if every hop is present, up and meets the required MTU, including remote edges downed by earlier urgent LSAs; previously only the first hop (or the current LSA's edges) was checked. An invalid backup falls back to CSPF on the pruned graph.
- **Revert across chained switches (H22)**: the revertive tie-break now also returns to the shorter path first departed from (for example the direct path after two successive detours), in addition to the immediately previous one.
- **S-BFD late-arm re-open**: if the backup was dead or unarmed when the primary died and revives only after the late-arm window closed, 3 new replies now open one more bounded window (once per primary-death episode). Previously no failover could happen until the primary replied or its path changed.
- **S-BFD reroutes only the path it probes**: a failover is applied only while slot 0 probes the installed active path and both probe tables are current. Previously the death of a different slot-0 path could move traffic off a healthy path held by hysteresis. In that case the primary is still marked failed (and counted), with no route change.
- **TI-LFA protection counts**: `te_flex_tilfa_repairs{status="protected"}` and `/v1/flex` `repairs_protected` now count only repairs whose carrier encodes. The rest (for example a missing `local-index` uA) are reported as the new `status="unencodable"` / `repairs_unencodable`, so the protected gauge can drop after upgrade; installed routes are unchanged (the route to a failed neighbor itself is still a plain first-hop route during a PLR hold, whatever its count). The cardinality estimate is now 8 series per Flex-Algo.
- **`doctor` L16 checks the whole-mesh diameter**: the live `/v1/graph` check now runs BFS from every node (`N <= 1024`; above that it falls back to local eccentricity) instead of only from the local node, so `scale_headroom` can newly `FAIL` on an existing mesh whose diameter exceeds `lsa_flood_ttl`. An unreachable graph endpoint is now reported as `live graph unavailable` rather than skipped silently. The live figures appear in the check detail on `PASS`, `WARN` and `FAIL`; when the view may be truncated by `lsa_flood_ttl`, its diameter is not quoted as the TTL to set.
- **Lazy base `DenseGraph` in the compute thread**: it is built on first use, so FlexAlgo-only policy sets and sets that solve entirely on the re-optimization graph no longer build it; FlexAlgo-only sets also no longer build the re-optimization graph. Route selection is unchanged.
- **No observation-map copies for Flex-Algo**: with compute offload, the tick and the compute thread now share the observation and independent-RTT maps through `Arc` instead of deep-copying both; configs without Flex-Algo still hand them over outright. No change in behaviour.
- **Chunked `/v1/geomap` and `/v1/l2`**: both are now serialized straight into the 64 KiB chunk rope used by `/metrics` and `/v1/graph`, without a contiguous output buffer or intermediate geomap edge and route-point lists. Response bytes, `Content-Length`, `HEAD` handling and the 256 KiB cache limit are unchanged.
- **Incremental registry reload**: on `SIGHUP`, the X25519 pair MAC key of a peer whose Ed25519 key is unchanged is copied from the active registry instead of being derived again; rotated, newly added, un-revoked and re-added peers are derived fresh, and revoked or removed peers keep no key. Signature, rollback and unchanged-content checks are unchanged. A `VerifiedRegistry` now also overwrites the pair keys it holds when dropped (best effort: copies handed to callers are not covered). Adds `VerifiedRegistry::build_reusing`; `build` is unchanged.

## [0.7.0] - 2026-12-22

### Highlights

- **Wave 1: Footprint Policy, `veer/v3` Hardening & S-BFD Return-Path Disjointness (`#84`, `#85`, `#86`, `#88`, `#91`, `#92`)**
  - **Relaxed Static Gates & Bloat Trend Alarms (`W5 #10`)**: Retired the `O6` reactor-rewrite trigger; `v0.7.0+` static `musl` CI/release gates are `veerd <= 4.00 MiB` (`x86_64`) / `3.50 MiB` (`aarch64`) and `veerctl <= 2.50 MiB` (both arches), paired with `bloat-summary.json` per-crate (`> +16 KiB`) and per-binary (`> +64 KiB`) trend warnings.
  - **Wire-Compatible `veer/v3` Hardening (`W5 #1, #2, #3, #5, #6`)**: Lengthen-only Rule E5 refresh hints in reserved `MetricLsa`/`StructureLsa` bytes (`0` on `v0.6.0`), per-peer `StructureDb` ack high-water marks, 16-frame oldest-first retransmit budget, targeted ranged `Csnp` `[origin, origin]` repair, H17 pin-flap backoff + 30 s sticky receiver `PROBE_FLAG_PIN_REQ` + optional `probe.adaptive_active_max_k`, per-ingress-peer Ed25519 verify damping (`te_identity_verify_total{result="ingress_damped"}`), and live `SIGHUP` registry hot-reload with atomic anti-rollback persistence (`identity.registry_state_path`) and immediate revocation/key-rotation state purging.
  - **Flex SPT-DAG & Scale Lints (`W5 #7, #9`)**: Replaced `Arc<Mutex<BTreeMap>>` on-demand SPT-DAG rows with `Rc`-shared `RefCell<RowLru>` (capacity 256, pinned `me` + neighbors), added `verify_flex_algo_k1_spt_dag` to `veerctl verify-k1 --self-test`, added `L16` hop-diameter checks (`N > 256`), `--wire-epoch v3` modeling in `veerctl estimate`, and read-only `RTM_GETQDISC` `[FQ_BDP]` warning for underlay `fq flow_limit <= 256`.
  - **S-BFD Multi-Path `SO_MARK` Reflection & Late-Arm Failover (`PR 3b`)**: Reciprocal Color 30 reflectors send up to 3 replies per `sendmmsg` (unmarked legacy FIRST per Invariant SB1, then `pri_mark` and `bk_mark`), paired with bounded late-arm failover windows, backup-slot hysteresis, fast re-arm, and dual-kernel `scripts/test-sbfd-bidir-cut-netns.sh` (`S1..S8`, incl. `S3-red`/`S3-green` discriminator, `S8-red`/`S8`, and real `v0.6.0` `S6`).
  - **No-Restart Recovery Suite (`#91`)**: Automatic probe socket re-binding on interface re-creation, backward wall-clock `boot_epoch` recovery above peer echo, `Enforce` immediate `v3` startup when no `legacy-v2` role exists, and non-primary cold-start multi-transport LSA reachability (`scripts/test-recovery-netns.sh`).
- **Wave 2: Native `veer-pqk/1` Hybrid Post-Quantum WireGuard PSK Rotation (`#93`, `#95`, `#97`, `#98`, `#103`)**
  - **PQ Stage 0 (`5/5 PASS` on `6.12 LTS` & `7.0`)**: Archived `PQ0-1..PQ0-5` under `bench/stage0/results/v0.7.0/`; `PQ0-3` confirmed responder `tv_sec` stays frozen under PSK mismatch, selecting monotonic `tv_sec_frozen_135s`.
  - **Pure-Rust `veer-pqk/1` (`ml-kem = "=0.3.7"`, zero C deps, linked only into `veerd`)**: Opt-in behind `wg_pq_psk_enabled = false` (`wg_pq_port = 52040`, magic `"VPQK"`, `<= 1,232 B` fragments) inside the WireGuard overlay with `NodeIdentity` + `VerifiedRegistry` auth, M1..M4 2PC commit, RAM-only zeroized keys, `WGPEER_A_PRESHARED_KEY` allowlist-only Netlink writes (`encode_wg_set_psk_body`, `set_peer_psk`, `verify_peer_psk`), anti-deadlock `{K_prev, K_cur, all-zero}` ladder, external-writer protection, `wg_pq_drain`, `veerctl doctor` check #17 (`wg_pq_psk`), and live interface re-creation recovery.
  - **0-Byte Hybrid PQ `veer/v3` Pair-MAC**: Upgrades p2p frame authentication via `veer/v3/pair-mac-pq` (`{k_pq_cur, k_pq_prev, k_pq_rx_pending, k_classic}` trial order with classic latch and `boot_epoch` / `degraded_zero` recovery) and automated dual-kernel T2 verification (`PQ-1..PQ-9` in `scripts/test-wg-pq-psk-netns.sh`).
- **Wave 3: eBPF 256-Slot ABI, Robust Gauge, CSPF & Off-Reactor Rendering (`#99`, `#100`, `#102`, `#105`)**
  - **eBPF (`H18` + `te_l2_pw.bpf.c`)**: Expanded `oif_stats` to 256 userspace-assigned slots (`oif_slot_by_ifindex` `BPF_F_RDONLY_PROG`, overflow slot 255 -> `iface="other"`, dual-layout backward-compatible reader with legacy 32-slot maps) and added pure-MIT `ebpf/te_l2_pw.bpf.c` (constant-length 54/78/94 B TCX ingress L2 encapsulator with QinQ rejection and GSO header parsing).
  - **Robust Gauge & CSPF (`H12, H19, H13, H14, H20, H21, H22`)**: Cauchy + Huber IRLS quiet-pair weighting (`S10_oneway_congest_4n`: `0 / 16,695` wrong route-sec vs `RTT/2` `675`, non-`A-B` error `0.19 ms`; `S10b_freq_plus_congest`: `0.18 ms`), self-load clamping isolated from failover, negative-cycle scoped freeze, confirm-set hysteresis, optional Color 10/30 `low_capacity_penalty_ms`, revertive tie-break to shorter pre-failover hops, and `recompute_fit` scratch reuse.
  - **Control-Plane Hot Paths (`H15, H16, O3 Step 2`)**: 512-entry LRU demand-relay memoization (compacted to `4 B` `(u16, RelayDecision)` tuples; `Urgent`/`NatSignal` always bypass), S-BFD reflector `recvmmsg`/`sendmmsg` batching (`<= 2` syscalls/probe), 64 KiB chunk-rope `/metrics` and `/v1/graph` rendering, immediate stale-buffer eviction on `LazyApiCache::publish`, zero-intermediate-`Vec` streaming `render_graph_json`, `Arc<GaugeSolution>` zero-copy snapshots, lazy `reopt_graph` / `DenseGraph` allocation (`build_reopt_cspf_graph_opt`, `cresp_tx(1)`), and off-reactor `PolicyGuard::dry_run`.
- **Wave 4: Route C Native SRv6 L2 E-Line Pseudowires (`#106`, `#107`, `#108`)**
  - Added `[[l2_services]]` (`l2_write_enabled = false`, up to 1,792 PWs multiplexed on `(egress, color)` policies or Flex-Algo), `End.DX2` local SID installation with startup orphan registration, follower 2PC (readback verify & fail-closed `TE_L2_FLAG_DROP` + VLAN-only untagged sentinel), hitless `Apply`-mode restart hold, `CAP16_END_DX2` bit 6 gating (3-tick clear debounce), `GET /v1/l2`, `veerctl doctor` check #18 (`l2_services`, incl. `tagged_ce_mtu<=...`), `--rollback` map cleanup, `docs/l2-eline.md`, and dual-kernel `scripts/test-l2-eline-netns.sh`.
  - Fixed live-kernel `v3` `LsaDb` out-of-order `StructureLsa` metadata patching, exempt v3-wrapped `EdgeLsa` TTL preservation, `FlexAlgoRuntime` 3x TTL, and startup MTU probe deferral.
  - Archived Joint Stage 0 re-run (`9/9 PASS` on both `6.12.117 LTS` and `7.0.14`) under `bench/stage0/results/v0.7.0/` and same-veth L2 TCX vs L3 `End.DT4` benchmark (`0.5442` vs `0.5528 Mpps`, **`98.44%`**) under `bench/l2/results/v0.7.0/dual-xeon-k7.0/`.
- **Wave 5: Scaling Defaults, `v0.6/v0.7` Interop & Release Closure (`#109`)**
  - Added opt-in sticky first-fit `FlexAlgoDef.ua_alloc = "local-index"` (hashed into FAD digest only when `Some`; requires `CAP16_FAD_SEMANTICS_2`), relaxing Flex `NodeId` and `L14` ceiling to `0xCFFF`.
  - Flipped default `usid_max_containers` from `1` to `2` (`max_hops = 11` default-on on Stage-0-verified `6.12 LTS` / `7.0` kernels under the existing mesh-wide `CAP16_MULTI_CONTAINER` gate; `veerctl mesh plan` warns when upgrading the last `c = 1` peer flips the mesh).
  - Fixed real-binary `v0.6.0`/`v0.7.0` `Enforce` startup interop caught by `MX-N10-v07` by separating `peer_verified_epoch` from `v3_seen` (preventing reactive `v3 StructureAck` from blackholing `v0.6.0` `v2` probes) and adding a bounded `(hold_s + 10 s)` silent-reject grace for unlatched `V3_READY` `v2 EdgeLsa` frames.
- **Measured `v0.7.0` Binary Footprint, Scale Archive & Constant Cardinality**
  - Static `musl` binaries: `veerd` **`3,097,776 B`** (`2.954 MiB` `x86_64`, gate `4.00 MiB`) / **`2,449,328 B`** (`2.336 MiB` `aarch64`, gate `3.50 MiB`); `veerctl` **`1,787,216 B`** (`1.704 MiB` `x86_64`, gate `2.50 MiB`) / **`1,468,504 B`** (`1.400 MiB` `aarch64`, gate `2.50 MiB`).
  - Archived 8-cell Linux `7.0.14` scale matrix (`bench/scale/results/v0.7.0/dual-xeon-k7.0/`, 8/8 PASS, `G10` clean): `S-N50-demand-L0.5-v3-enforce` **`13.22 MiB`** `VmHWM` (`7.71 MiB` `VmRSS`), **`5,035 / 18,517 us`** tick p50/max (`-16.0% / -19.3%` vs `v0.6.0`), **`1,066.2 kbps`** (`-29.0%` vs `v0.6.0`); `S-N100-d10-demand-L0.5-v3-enforce-mc` **`349.8 kbps`** (`-41.8%` vs `v0.6.0`), **`10.92 MiB`** `VmHWM` (`+39%` vs `7.87 MiB` in `v0.6.0`, well under `24 MiB` gate), tick max **`8,330 us`** (`+39%` vs `5,980 us`); `S-N32-demand-L0-adaptive` **`222.8 kbps`** (gate `<= 378 kbps`); `S-N10-wg-v3-pq` **`100.1 kbps`**, **`5.36 MiB`** `VmHWM`, `180/180` (`100%`) PQ rotations ok, `0` ladder steps, `0.0072%` KEM CPU, `0.60%` WG outer byte err; `MX-N10-v07` (real `v0.6.0` + `v0.7.0`) `0` steady-state decode rejects after warmup, `0` `bad_sig`.
  - Constant-cardinality Prometheus series: **`225`** total (`40/40` new in `v0.7.0`, N-independent).

### Public Crate API Changes (Semver-Minor `0.x`, Plan Section 1.5 C4)

- **`veer-dataplane` (`WgPeerInfo` / `wg_netlink`)**: `WgPeerInfo` gains `last_handshake_unix_s: Option<i64>`; added `PskSecret` (zeroized, non-`Debug`/`Clone`/`Serialize`), `encode_wg_set_psk_body`, `match_peer_psk_in_device_attrs`, `set_peer_psk`, `verify_peer_psk`, and `peer_psk_is_zero`.
- **`veer-common` (`AgentConfig`, `IdentityConfig`, `FlexAlgoDef`, `ProbeConfig`, `PolicyRule`, `pqk_wire`, `regime_a`)**: Added `wg_pq_psk_enabled`, `wg_pq_port`, `wg_pq_drain`, `l2_write_enabled`, `l2_pw_pin_dir`, `l2_services: Vec<L2ServiceConfig>` (`AgentConfig`, plus `L2ServiceConfig` type); `registry_state_path` (`IdentityConfig`); `ua_alloc: Option<UaAlloc>` (`FlexAlgoDef`); `adaptive_active_max_k` (`ProbeConfig`); `low_capacity_penalty_ms` (`PolicyRule`). Added `refresh_hint_30s` on `StructureLsaPacket` and `refresh_hint_2s` on `MetricLsaPacket` (struct-literal breaking in `0.x`), plus `ttl_ns` on stored `StructureLsa` entries. Also added the `pqk_wire` module, `PersistedRegistryState`, `IngressVerifyDamper`, `IdentityVerifyCounters.ingress_damped`, `UaAllocator`, and `UaTable`.
- **`veer-cspf` (`FlexAlgoTable`, `SoftCapPenalty`)**: `FlexAlgoTable` became `!Sync` (uses `RefCell<RowLru>` on-demand row cache with pinned `me` + neighbor rows); added `SoftCapPenalty` and `*_mtu_pen` solver variants.
- **`veer-dataplane` (`backends`)**: Added `encode_tilfa_repair_carrier_with_ua` for advertised local-index `uA` SIDs.
- **`veer-probe` (`GaugeSolution`, `CycleReport`, `TelemetrySnapshot`)**: `CycleReport` gains `nodes: Vec<NodeId>`; `GaugeSolution` gains `scoped_negative_cycle_nodes`, `robust_downweighted_pairs`, and `is_path_frozen_by_negative_cycle`; `TelemetrySnapshot.solution` becomes `Option<Arc<GaugeSolution>>` for zero-copy sharing.
- **`veer-ebpf` (`oif_stats` & `l2_abi`)**: `oif_stats` reader supports both legacy 32-slot and new 256-slot layouts (`oif_slot_by_ifindex`); `te_l2_abi_v1.h` / `l2_abi.rs` gain additive constants (`TE_L2_FLAG_DROP`, `TE_L2_FLAG_REDIRECT_EGRESS`, `TE_L2_OUTER_DST_MAC*`) and per-CPU `TeL2PwStatsV1` (`32 B`).

### Compatibility Notes

- **`C1`**: Every TOML configuration accepted by `v0.6.0` continues to validate on `v0.7.0`.
- **`C2`**: Default legacy profile (`identity.mode = "off"`, `wire_epoch = "v2"`) produces byte-identical wire output to `v0.6.0` / `v0.5.0`.
- **`C3`**: `v0.7.0` `veer/v3` frames stay interoperable with `v0.6.0` (verified in real-binary `MX-N10-v07` with `0` steady-state decode rejects after warmup and `0` `bad_sig`).
- **`C5`**: Single default change: `usid_max_containers` default flips `1 -> 2` while retaining the mesh-wide `CAP16_MULTI_CONTAINER` gate so any `v0.6.0` or unverified node keeps the entire mesh at `c = 1`.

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
