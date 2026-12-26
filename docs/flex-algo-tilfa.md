# Flex-Algo, Asymmetric TI-LFA & Exhaustive Simulation Verifier

This document summarizes `veer`'s **RFC 9350 Flex-Algo semantics**, **Asymmetric TI-LFA (Option A1)** repair computation, the independent **`k=1` exhaustive simulation verifier** (`veerctl verify-k1`), and the Linux `6.12` / `7.0` kernel probe matrix backing the design.

> **Naming & Runtime Scope (`v0.7.0`):** Flex-Algo implements **RFC 9350 semantics** (not full RFC conformance), and `veerctl verify-k1` performs **exhaustive simulation** (not formal verification). `veerd` integrates local FAD origination (with optional `min_link_mtu` and `ua_alloc = "local-index"` conditional FAD digest fields), `EdgeAttr` flooding, cluster-wide capability gating, live `proto 201` / `table 1601` / `unreachable` installation and stale-destination withdrawal, batched `verify_routes_batch`, steady-tick Flex memoization, Regime A Johnson SPT-DAG (`CAP16_FAD_SEMANTICS_2` gated with mixed-epoch APSP fallback), opt-in sticky first-fit local-index `uA` allocation (`StructureAdjEntry.ua_sid` + `UaTable`, scaling Flex-Algo participant `NodeId` from `0x0FFF` to `0xCFFF` while failing closed on `v0.6.0` peers), and PLR hold timers behind explicit config (`flex_algos`). End-to-end 6-node netns kernel integration (`scripts/test-flex-tilfa-netns.sh`) runs automatically in dual-kernel T2 CI on both Linux `6.12 LTS` (`virtme-ng` KVM) and hosted `ubuntu-latest` (`Linux 7.0.x`).

## 1. Architecture Summary

- **Wire & Configuration (`crates/veer-common/src/flex_algo.rs`, `crates/veer-common/src/wire.rs`):**
  - `FlexMetricKind` (`QuantizedBaselineDelay` | `LogLoss`), `FlexAlgoDef` (algo `128..=255`, canonical 16-byte BLAKE3 `digest()` hashing `algo` and excluding `priority`, isolated `route_proto` default `201`, `ula_prefix` default `fd7e:7e80`, `table_id` default `1601`).
  - `EdgeFlexMeta`, `FlexAlgoAdvert`, and shadow-only `compute_shadow_risk_score()`.
  - `MsgType::FlexAlgo = 5` (fixed 60 B packet authenticated with `verify_lsa_tag` skipping TTL byte `buf[1]`, `decrement_flex_algo_ttl_in_place`). `derive_node_key` domain string remains unchanged for `v0.1` wire compatibility.
  - `AdjConfig` adds optional `affinity_bits: u32` and `srlg_ids: Vec<u32>`. `AgentConfig` adds optional `flex_algos: Vec<FlexAlgoDef>` (default empty) and `shadow_risk_logging: bool` (default `false`), rejecting overlap with base `route_proto` or SRv6 prefixes.
- **Johnson APSP & Flex-Algo (`crates/veer-cspf/src/flex_algo.rs`):**
  - Elects the winning `(priority, origin)` FAD digest; returns `None` if the local node's FAD digest mismatches the elected digest.
  - Filters to participating nodes matching the winning digest and two-way usable edges passing affinity/SRLG constraints.
  - Enforces strict positive directed cycle weight `>= cycle_epsilon_ms > 0` via Johnson potentials (`h(u)`). On violation or negative cycle, falls back deterministically on all nodes to LSDB-derived `rtt_ms / 2.0` (`used_rtt_fallback = true`). `LogLoss` is floored at `cycle_epsilon_ms * 0.5` so healthy 0%-loss links do not trigger fallback.
  - Runs `N` Dijkstras on non-negative reduced weights `w'(u, v) = w(u, v) + h(u) - h(v)` for exact APSP distances and ECMP next-hop sets.
  - Exposes an explicit `unreachable_block` (`fd7e:7e80::/32`) so unmatched traffic drops instead of falling back to algo 0.
- **Asymmetric TI-LFA Option A1 (`crates/veer-cspf/src/tilfa.rs`):**
  - Defaults to **node protection** of `primary_nh`, falling back to **link protection** when `dst == primary_nh` or the node-protected graph disconnects `dst`.
  - Excludes both directions of failed links.
  - Computes post-convergence paths in `G \ F` using exact Dijkstra on Johnson-reduced non-negative weights `w'`.
  - Uses greedy `NodeSid` (1 slot) / `AdjSid` (2 slots) encoding validated against pre-failure `avoids_failure_all_ecmp` strict-inequality ECMP checks (`is_extended_p_node` and `is_q_node` are also exported as library helpers). Flags `UnprotectedSlotBudgetExceeded` instead of truncating.
  - In `veerd` status (`te_flex_tilfa_repairs`, `/v1/flex`), `protected` means a carrier can be encoded for the repair (or none is needed). `unencodable` counts CSPF-protected repairs whose carrier cannot be encoded, such as a missing `local-index` uA. Neither count says what is installed, or that SID-addressed traffic is encapsulated.
  - **When the repair is installed** (in versions after `v0.8.1`): on a neighbor loss this node detects itself (probe silence or interface down), or a local transport switch, Flex-Algo / TI-LFA routes and Flex-bound pseudowires are updated at once, not on the next 1 s tick, and `veerd` logs `FLEX_LOCAL_REPAIR algos_ok=<n> took_ms=<ms>`. A loss learned only from a remote LSA still waits for the tick.
  - **PLR hold routes without `flex_vrf_table`:** no Flex `/48` carries seg6 encap. A `/48` also matches SID-addressed traffic (Flex L3 policies, L2 pseudowires). Encapsulating that again ends at the egress `End.DT6 table 255`, where the inner SID has no route, so it is dropped (reproduced on Linux `6.12` and `7.0` with the encap on a destination `/48`). A destination whose primary next hop is the failed neighbor and whose repair needs a carrier therefore gets a plain `/48` via the repair's steering neighbor, plus `<locator>::/64` with the carrier. The `/64` matches native locator-address traffic only; addresses of that node elsewhere in its `/48` (non-zero fourth hextet) follow the plain `/48`.
    - **SID-addressed traffic is not TI-LFA protected** when the repair needs a carrier. It follows the plain `/48`, so until the first hop, and any later router on the post-convergence path that still routes back through the PLR or the failed node, has reconverged, it can micro-loop until its hop limit expires, or be lost at the failed node. A direct-LFA repair is already a plain route and is unaffected.
    - For the failed neighbor itself the `/64` is omitted (plain `/48` only) when the carrier cannot be encoded, when the repair starts with a local `AdjSid`, or when the first segment is itself held or its route would cross another held neighbor. A held neighbor with no repair of its own (an ECMP tie with a detour) takes its normal or converged route.
    - **Several neighbors held at once:** each hold keeps the table that was current when its neighbor failed. A destination is planned from the newest hold whose failed neighbor was its primary next hop in that table, so it keeps the repair matching the failure that actually hit its path; other destinations use the oldest hold's table. A carrier's first segment is checked against held neighbors in the table of the hold whose repair it is, which already reflects earlier failures. A repair whose first hop or steering neighbor is itself held is not used, whether it is direct-LFA or needs a carrier, including the failed neighbor's own. That destination's `/48` takes the converged next hop or is unreachable, with no `/64`. For other destinations the `/64` is also omitted (the `/48` stays plain via the steering neighbor) when the carrier's first segment is held or its route would cross a held neighbor. If the repair starts with a local `AdjSid`, the `/48` follows that adjacency, but the kernel routes the `/64`'s carrier on the PLR's own table and ignores the route's next hop.
  - **With `flex_vrf_table`** there is no `/64`: the failed neighbor gets a plain `/48`, and other destinations put the carrier on the `/48`, so SID-addressed traffic is encapsulated twice and full-size frames grow by the repair header. The held-neighbor checks above do not apply in this mode: a repair via a second held neighbor is still installed. Whether the tail `End.DT46` then delivers that traffic is **unverified**; no netns test runs VRF mode.
  - `scripts/test-flex-tilfa-netns.sh` sends SID-addressed pings (small and 1460 B) and an L2 frame into `End.DX2` to a node behind the failed neighbor during the hold, after the repair's first hop has reconverged. It checks delivery in that state, not protection before the first hop reconverges.
- **Independent Oracle & Out-of-Process Verifier (`crates/veer-cspf/src/verifier.rs`, `veerctl verify-k1`):**
  - Shares **zero** SPF/Dijkstra/Johnson code with `flex_algo.rs` or `tilfa.rs`: standalone Floyd-Warshall + recursive brute-force `(node, remaining_segments)` SID packet simulator under adversarial ECMP.
  - Reports `steady_state_ok`, `sim_failures`, `microloop_pairs` (union of pre/post next-hop graphs), and `partial_participation_leaks`.
  - Run out-of-process:
    ```bash
    cargo run --release -p veerctl -- verify-k1 --self-test
    cargo run --release -p veerctl -- verify-k1 --input <topo.json>
    ```
- **`EdgeAttr` generation (`veerd`):**
  - A node's LSAs name the generation (`attr_gen16`) of its current `EdgeAttr`. A peer uses a stored `EdgeAttr` whose generation equals that, or is ahead of it (16-bit serial arithmetic) within the same boot epoch as the LSA. Ahead happens because a node builds a tick's LSAs before it bumps the generation and sends the new `EdgeAttr`, and also when the newer LSA is lost.
  - Otherwise, including an older generation, the edge is excluded from constrained and delay-metric algos until the two agree.
  - Peers on `v0.7.0` or earlier require equality, so they exclude the node's edges for about 1 s after each bump.
- **Peer restart (`veerd`):**
  - A restarted node holds no FlexAlgo adverts or `EdgeAttr`, and needs both from every node on a path. A probe boot-epoch reset (neighbor), or an advert from a new origin or a newer boot epoch (any node), makes a peer re-originate both, plus its StructureLsa and MetricLsa, on its next tick, and the Flex frames once more 3 s later. The local node does the same when its own boot epoch moves (clock step).
  - One request per node and boot epoch. Early sends are at least 5 s apart and each one doubles the gap, up to 30 s; the gap resets only after 90 s without an early send, so a crash-looping or misbehaving node gets at most one early send (plus its repeat) per 30 s after an initial burst of four. Pending requests are deferred rather than dropped, so many simultaneous restarts share one send.
  - An adjacency with no current measurement (the gauge resets with the peer) is advertised with its last measured delay. A never-measured adjacency is omitted.
  - Peers on `v0.7.0` or earlier answer only on their periodic refresh (advert 15 s, `EdgeAttr` 30 s).
  - **Restart grace (35 s after startup):** the restarted node does not withdraw a previously installed plain unicast Flex `/48` just because it has not re-learned the destination. The route is kept only while its next hop (interface and gateway, or per-peer nexthop) belongs to a configured adjacency that is up (interface up, not silent, not reported down) and passes the algo's FAD with its configured affinity, SRLGs and MTU, and only while its destination is an active registry node (identity mode on). An algo whose FAD election a received advert shows this node has lost keeps nothing. A neighbor not heard since startup, or whose LSA still reports this node as unreachable, is tolerated only for the first long-silent timeout (`max(2 x silent threshold, 2 s)`). Carriers, encapsulated routes and SIDs are withdrawn at once, and any computed route replaces the kept one. After the grace, routes with no computed counterpart are withdrawn.
  - A kept route reflects the topology and membership before the restart. Constraints on the neighbor's side or further away are not checked, and a completed re-learn does not end retention: a destination that left the algo or died, but is still in the registry, computes no route and keeps the old one until the 35 s end. Such a route can blackhole or micro-loop (bounded by the hop limit) until a route is computed or the grace ends.
- **Shadow Risk Score (`veerd`):**
  - Exported strictly as `te_edge_shadow_risk_score{src,dst}` when `shadow_risk_logging = true`; never enters any SPF weight.

## 2. Linux Kernel Probe Matrix (`6.12` & `7.0`)

Executed inside isolated temporary network namespaces (`proto 201`, ULA `fd7e:7e6a::/32`, table `1601`) with automatic cleanup.

| # | Probe | Linux `6.12.117` (`iproute2-6.15.0`) | Linux `7.0.14-34-pve` (`iproute2-6.15.0`) | Design Impact |
| --- | --- | --- | --- | --- |
| 1a | `End` + `flavors next-csid,usd` | **Not supported** (`Unsupported Flavor operation(s)`) | **Not supported** (`Unsupported Flavor operation(s)`) | Emit explicit `End.DT6` tail SID (or `End.DT4` for IPv4 VRF) and reserve `+40 B` MTU. |
| 1b | `End.DT6` (`uDT6`) | **Supported** | **Supported** (`table 254` dropped local `lo`; **`table 255` delivered `1/1`**) | Use `End.DT6 table 255` for loopback termination, or `vrftable <id>` for VRF termination. |
| 2 | `End.X` + `flavors next-csid` (`uA`, 2 slots) | **Supported** | **Supported** | Safe to emit `AdjSid(u, v)` (`uN + uA`, costing 2 uSID slots) in asymmetric TI-LFA repairs. |
| 3 | First-hop swap order (`p` `/48` → `via N`) | **Confirmed** (`ab` → `ac` immediately) | **Confirmed** (`ab` → `ac` immediately) | PLR must swap `p`'s `/48` route to `via N` **before** swapping encap routes. |
| 4 | IPv6 leaf `nexthop` + `seg6` + `resilient` group (`buckets 64`) | **Supported** (requires explicit IPv6 `via <gw>`) | **Supported** (requires explicit IPv6 `via <gw>`) | WCMP must pass explicit IPv6 `via <gw>` on leaf nexthops so IPv6 routes accept the group. |
| 5 | `dst_cache` safety (10× install/ping/replace/delete) | `0` seg6/refcount warnings in `dmesg` | `0` seg6/refcount warnings in `dmesg` | Bind encap routes to dummy `sr0` so a SID never resolves through its own encap route. |
| 6 | 30-route IPv6 `proto 201` `ip -batch` replace | **`18.03 ms`** (`18,028 µs`) | **`7.07 ms`** (`7,073 µs`) | Control-plane netlink swap (Option A1) is well within budget; eBPF PLR rewrite is unnecessary. |

## 3. Verified Results

- **Self-test verifier (`veerctl verify-k1 --self-test`):** `132` repairs checked, `sim_failures = []`, `partial_participation_leaks = 0`.
- **Random asymmetric graph property tests (50 deterministic graphs, `N = 8..=20`, negative edges, positive cycles `>= 0.1 ms`):** `9,954` failure cases checked (`9,952` direct/protected + `2` slot-budget-flagged unprotected, `0` simulation failures), bit-identical next-hop sets and TI-LFA repair lists under random node potentials (`~1.66 s`).
- **6-node isolated netns testbed (`proto 201`, `fd7e:7e80::/48`) on `7.0.14` & `6.12.117`:**
  - `veerctl verify-k1`: `participants = 5` (node 6 excluded on FAD mismatch), `steady_state_ok = true`, `repairs_checked = 21` (`17` direct LFA, `4` protected, `0` budget exceeded), `sim_failures = []`, `microloop_pairs = 4`, `partial_participation_leaks = 0`.
  - Non-participating node `6`: `unreachable` route dropped packet immediately (`100%` loss, `0 ms`).
  - TI-LFA PLR swap (`p`'s `/48` swapped to `via l13` before encap route, `End.DT6 table 255`, compensated `mtu 1524`):
    - `1412 B` DF payload (`+48 B = 1460 B` inner, `+40 B = 1500 B` wire): `3/3` received, `0%` loss on both kernels.
    - `1413 B` DF payload (`> 1460 B` inner): `0/1` received, `+1` errors on both kernels.
    - `Icmp6InTimeExcds` delta during `3 s` hold timer: `0` on both kernels.
- **Dual-arch static `musl` binaries (`v0.6.0`, `< 2.75 MiB` `x86_64` / `< 2.50 MiB` `aarch64` `veerd` CI gates; `< 1.80 MiB` `veerctl`):**
  - `veerd`: **`2.54 MiB`** (`2,663,472 B` `x86_64`) / **`2.02 MiB`** (`2,115,552 B` `aarch64`).
  - `veerctl`: **`1.58 MiB`** (`1,660,656 B` `x86_64`) / **`1.30 MiB`** (`1,366,680 B` `aarch64`).
- **Wave 3 & Regime A (`v0.6.0`) scaling benchmarks (workspace `opt-level = "z"`):**
  - `N = 200, d = 10` Flex + TI-LFA (`flex_memoization_hits_on_steady_tick_and_invalidates_on_change_n200_d10`): **`40 us`** memo hit (`<= 100 us` gate) / **`4.05 ms`** warm change recompute (`<= 5 ms` gate).
  - `N = 1000, d = 10` Regime A SPT-DAG, a compute-only benchmark on a synthetic graph, not a supported mesh size (`spt_dag_n1000_d10_change_and_heap_budget`): **`15.08 ms`** (`<= 50 ms` gate), `FlexAlgoTable` heap **`1.46 MiB`** (`1,532,360 B <= 4 MiB` gate); verified bit-identical to APSP across 10,000 random asymmetric seeds (`spt_dag_next_hops_equal_apsp`).
