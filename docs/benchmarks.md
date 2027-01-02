# Benchmarks and Failover Breakdown

> **Important scope note:** Our test server has **4× Broadcom BCM5720 1GbE NICs and no physical 10GbE NIC**. Every throughput figure below is either a **single-host `veth` harness** or a **single-core CPU microbenchmark**. None of these numbers are physical 10GbE line-rate or RFC 2544 NDR/PDR results.
>
> **Reproducibility & raw data note:**
> - **Directly reproducible from this repository:** `cargo test --workspace --locked` (290+ unit and property tests, including 100-node CSPF, 200-node PCG gauge, 1,000-node Regime A SPT-DAG Flex, 1,000-graph demand-relay Theorem R1, RFC 8032/7748/FIPS 203 ML-KEM-768 vectors, and `aged_state_heap_budget`), `cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` (13 scenarios in versions after `v0.8.2`, 12 in `v0.8.2`, including `S8_subms_intra_region`, `S9_adaptive_cadence`, `S9c_pin_flap`, `S9d_promotion_loss`, `S9e_epoch_raise`, `S10_oneway_congest_4n`, `S10b_freq_plus_congest`, and, in versions after `v0.8.2`, `S11_carry_cadence`), `veerctl verify-k1 --self-test` (APSP & SPT-DAG), `scripts/bench-control-plane-scale.sh` + `bench/scale/analyze.py` (`v0.7.0` 8-cell Linux `7.0.14` archive under [`bench/scale/results/v0.7.0/dual-xeon-k7.0/`](../bench/scale/results/v0.7.0/dual-xeon-k7.0/) alongside the `v0.6.0` 22-cell and `v0.5.0` 17-cell archives), `scripts/lab/stage0-joint.sh` (9/9 archived for `v0.7.0` on Linux `6.12 LTS` and `7.0.14`), `scripts/lab/stage0-pq.sh` (5/5 archived on both kernels), `scripts/bench/bench-l2-tcx.sh` (`98.44%` of L3 `End.DT4` archived under [`bench/l2/results/v0.7.0/dual-xeon-k7.0/`](../bench/l2/results/v0.7.0/dual-xeon-k7.0/)), and `scripts/bench/bench-64b.sh` (requires Linux + optional VPP).
> - **Author-reported lab measurements (raw logs not archived in this repo):** Sections 2-5 Mpps tables, failover latency breakdown (`5 / 20 / 174 / 280.5 ms`), cloud throughput (`1.79 vs 1.73 Gbps`), hot eBPF update (`12 ms`), and earlier `v0.1` 4-node Prometheus series (`789`). Treat them as author-reported point-in-time lab notes, not independently verified benchmarks. Archived multi-node `VmRSS`/`VmHWM`, control-plane TX bandwidth, tick cost, PQ metrics, L2 TCX ratio, and Prometheus series across `N = 4..100` are reported in Section 6 below.

## v0.8.0 Candidate Real-Kernel Evidence

The merged v0.8.0 candidate was exercised by the hosted Linux `7.0.0-1024-azure` lane and the `virtme-ng` Linux `6.12.117+deb13-amd64` lane. These runs are the evidence for the S-BFD rule released in `v0.8.0`. They are separate from the historical `v0.7.0` scale archives below.

| Scenario | Linux 7.0.0 | Linux 6.12.117 | Guard budget |
| :--- | ---: | ---: | ---: |
| S1 outage | 355--365 ms | 360--370 ms | <= 400 ms |
| S2 outage | 440 ms | 430--440 ms | <= 500 ms |
| S4 outage | 375 ms | 370--385 ms | <= 400 ms |
| S18 shared silence | PASS | PASS | mandatory guard |
| S19 in-flight replies | PASS | PASS | mandatory guard |

The `v0.8.0` evidence window adds the backup-path RTT and a bounded grace period to real failover time. The v0.8.0 daemon does not include the experimental forward-path echo. The older `174 ms` and `280.5 ms` figures in Section 4 describe the earlier failover implementation and remain historical measurements.

## v0.8.1 Failover Decision

The static musl binaries of `v0.8.1` are `veerd` `3.12 MiB` (x86_64) and `2.47 MiB` (aarch64), and `veerctl` `1.72 MiB` and `1.41 MiB`, as built by CI on the release branch. The static musl binaries of `v0.8.2` are `veerd` `3.17 MiB` (`3,319,912 B`, x86_64) and `2.50 MiB` (`2,625,936 B`, aarch64), and `veerctl` `1.75 MiB` (`1,830,920 B`) and `1.43 MiB` (`1,501,536 B`), as built by CI on the release branch.

`v0.8.1` keeps the S18/S19 guards and changes how S-BFD decides. A failover is held until the backup probes sent during the primary's silence are answered or overdue, and dropped if all of them were lost too. While none is held, the shared worker keeps to the regular probe tick instead of waking every 5 ms. In the first CI run of this rule S1, S2 and S4 were interrupted for 235, 290 and 270 ms on hosted Linux 7.0 and 255, 295 and 275 ms on 6.12, one run each, and `S20` (a primary that passes one S-BFD probe in 12) failed over on both; the rule it replaces stayed on that path. The transport selector also keeps loss-only degradation on the damped hold/confirm/budget path while preserving immediate switching for explicit down events, startup preserves a matching veer-owned transport nexthop across restart, and a cached negative display cycle is refreshed immediately until healthy evidence clears it.

S-BFD failover events also expose optional `proof_age_ms`, `evidence_wait_ms`, and `install_ms` values. They measure the delay from the primary's timeout to the backup reply that started the failover, the wait for the remaining evidence, and route install plus verification time. Other event types omit these fields.

Round 3 evidence on `main` after `v0.8.2` additionally exposes `detection_ms` and `primary_replies_during_evidence_wait` for S-BFD failovers, plus fixed-cardinality `te_policy_switch_install_seconds` and `te_policy_switch_detection_seconds` histograms. These fields are not part of the `v0.8.1` evidence or release behavior.

`v0.8.1` also prevents the 1 s `sec_tick` audit from restoring a primary route while an S-BFD 2PC install is waiting for the main loop to acknowledge it. The audit resumes after acknowledgement.

## 1. Environment

- **Host:** Dual Intel Xeon `E5-2630 v4 @ 2.20 GHz` (40 vCPUs, NUMA-0 cores `8, 10, 12`), 62 GiB RAM
- **OS / Kernel:** Debian 13 / Proxmox `7.0.14-34-pve`, CPU governor `schedutil` (left untouched)
- **Software:** Linux Kernel `7.0.14`, native XDP (`ebpf/te_xdp_bench.bpf.c`), VPP `26.06-release` (`dpdk_plugin.so` disabled, on-demand isolated run)
- **Reproduce:** `scripts/bench/bench-64b.sh`

## 2. Single-Core CPU Microbenchmarks / Ceilings (NUMA-0 core 10)

These two engines **do not execute identical work**; read the scope column before comparing numbers:

- **Native XDP (`BPF_PROG_TEST_RUN`):** pure eBPF microbenchmark (hardcoded constants, 1-entry config map, no FIB/SID-table lookup, no NIC driver). Timed with `std::time::Instant` over `10,000,000` repeats (`1,000,000` warmup), asserting `stats_delta == 10,000,000` and `retval == XDP_DROP`.
- **VPP `26.06-release` (`pg0`):** full vector graph (`pg-input` → `ethernet-input` → L3/SR lookups → drop) on exact `64 B` `.pcap` frames with `worker 0` pinned to `lcore 10`, asserting `expected_node_vectors == pg_pkts` and zero unexpected errors.

| Engine | Workload | Mean (Mpps) | Median (Mpps) | Spread | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **XDP microbench** | IPv6 fwd (`xdp_tr_ipv6_fwd`) | 30.93 | 31.22 | 14.04%* | `34.94 / 32.03 / 30.34 ns/pkt` (`schedutil` ramp) |
| **XDP microbench** | SRv6 encap (`xdp_tr_srv6_encap`†) | 17.24 | 17.32 | 1.61% | `57.75 / 57.68 / 58.61 ns/pkt` |
| **XDP microbench** | SRv6 End (`xdp_tr_srv6_end`) | 29.57 | 29.32 | 2.98% | `33.19 / 34.19 / 34.11 ns/pkt` (exact cyclic rotation verified) |
| **VPP `26.06` (`pg0`)** | IPv6 fwd (`ip6-lookup`) | 15.04 | 15.07 | 5.83%* | `pg=44.7, eth=14.4, ip6-in=18.5, ip6-lkp=49.1` clocks |
| **VPP `26.06` (`pg0`)** | SRv6 encap (`sr-pl-rewrite-encaps-v4`) | 8.86 | 8.81 | 2.00% | `pg=45.5, eth=14.8, ip4=43.2, sr-enc=51.8, ip6-lkp=62.2` clocks |
| **VPP `26.06` (`pg0`)** | SRv6 End.uN (`sr-localsid-un-perf`) | 8.30 | 8.40 | 4.04% | `pg=45.2, eth=14.6, ip6-in=19.0, ip6-lkp=58.9, sr-uN=45.0` clocks |

- *\*Spread exceeded 5% under the host's `schedutil` governor; reported transparently without cherry-picking.*
- *†`xdp_tr_srv6_encap` runs a real `bpf_xdp_adjust_head(-40)` + outer IPv6 uSID header write followed by `adjust_head(+40)` to keep the reused `BPF_PROG_TEST_RUN` buffer valid, making `17.24 Mpps` a conservative lower bound on pure encap cost.*

## 3. Closed-Loop Virtual-Wire Harness (`pktgen.ko` + `veth`)

This tier is **not** a fair cross-backend ranking or a decoupled DUT-core test. Per-CPU `/proc/stat` sampling showed that the three backends execute on different CPUs over `veth`:

- **Linux Kernel `7.0.14`:** RPS offloaded forwarding onto `cpu10` (`cpu8 ≈ 92%`, `cpu10 ≈ 92%`).
- **Native XDP:** ran synchronously inside the transmitting peer's NAPI on `cpu8` (`cpu8 ≈ 93%`, `cpu10 = 1.4–3.4%`).
- **VPP `26.06` (`af_packet`):** bottlenecked by kernel-to-user ring copying over `veth` (and **dropped `21.2–21.8%`** on IPv4-in-IPv6 encap). VPP's real strength is DPDK on physical NICs, which this harness cannot test.

Also note that `pktgen` appends its 16 B `pktgen_hdr` to IPv6 frames (`78 B` wire frames vs `60 B` for IPv4 encap).

| Harness backend | Workload | Avg frame | Loss | Median (Mpps) | Trial-1 `cpu_busy` |
| :--- | :--- | ---: | ---: | ---: | :--- |
| Kernel `7.0.14` | IPv6 fwd | `78 B` | `0.00%` | 0.90 | `cpu8=91.8% cpu10=92.7% cpu12=5.9%` |
| Kernel `7.0.14` | SRv6 encap (`encap.red`) | `60 B` | `0.00%` | 0.79 | `cpu8=92.0% cpu10=92.4% cpu12=5.9%` |
| Kernel `7.0.14` | SRv6 End (`next-csid`) | `78 B` | `0.00%` | 0.64 | `cpu8=91.8% cpu10=92.0% cpu12=5.9%` |
| XDP (`XDP_REDIRECT`) | IPv6 fwd | `64 B`‡ | `0.00%` | 0.77§ | `cpu8=93.2% cpu10=3.1% cpu12=3.1%` |
| XDP (`XDP_REDIRECT`) | SRv6 encap | `46 B`‡ | `0.00%` | 0.78 | `cpu8=93.2% cpu10=1.4% cpu12=0.9%` |
| XDP (`XDP_REDIRECT`) | SRv6 End | `64 B`‡ | `0.00%` | 0.77 | `cpu8=92.7% cpu10=3.4% cpu12=8.7%` |
| VPP `26.06` (`af_packet`) | IPv6 fwd | `78 B` | `0.00%` | 0.38 | `cpu8=91.8% cpu10=80.0% cpu12=6.0%` |
| VPP `26.06` (`af_packet`) | SRv6 encap | `60 B` | `21.2–21.8%` | 0.51 | `cpu8=91.8% cpu10=94.4% cpu12=12.9%` |
| VPP `26.06` (`af_packet`) | SRv6 End.uN | `78 B` | `0.00%` | 0.38 | `cpu8=92.2% cpu10=80.0% cpu12=6.2%` |

- *‡`veth` `rx_bytes` omits the 14 B Ethernet header on XDP-processed frames (`78 - 14 = 64 B`, `60 - 14 = 46 B`).*
- *§Trial 1 burst to `1.23 Mpps` while trials 2 and 3 settled at `0.766 / 0.771 Mpps`.*

## 4. Color 30 Failover Breakdown

Event-driven `sleep_until` deadlines, `RTMGRP_LINK` netlink notifications, `LSA_FLAG_IFACE_DOWN` bidirectional pruning, and reactor stall guards (`SIGSTOP 70 ms × 3` and `400 ms × 20` -> `0` false failovers) yield the following verified convergence times:

| Scenario | Measured latency | Conditions |
| :--- | ---: | :--- |
| Local link down (`RTMGRP_LINK` + `LSA_FLAG_IFACE_DOWN`) | **`5 ms`** | Isolated 4-netns (`7.0.14`) |
| Mid-link down (urgent LSA flood) | **`20 ms`** | Isolated 4-netns (`14.0×` faster than `280.65 ms` polling baseline) |
| Silent E2E blackhole (S-BFD) | **`174 ms`** (`176 ms` shared socket) | Isolated 4-netns (`40 ms` netem, `120 ms` timeout) |
| Silent E2E blackhole (trans-Pacific WAN lab) | **`p95 ≈ 280.5 ms`** | 4-node inter-region lab (~170 ms RTT, `20 ms` interval / `80 ms` timeout) |

On the ~170 ms trans-Pacific path, the `p95 ≈ 280.5 ms` floor reflects physical echo-mode timing: ~160–180 ms in-flight drain, `80 ms` S-BFD timeout, `0–20 ms` tick quantization, and `< 1 ms` 2PC netlink route install + `verify_route()`.

## 5. Cloud Throughput, Control-Plane Scale & Resource Footprint

- **Cloud inter-region throughput:** With `srv6-usid` (`encap.red`, one container: `40 B` overhead, no SRH), Color 20 median throughput measured `~1.79 Gbps` vs bare GRE `~1.73 Gbps` over the same cloud DRG link. Both sit near the cloud instance's published bandwidth shaping ceiling, demonstrating low overhead rather than a CPU-bound throughput ceiling.
- **Control-plane & algorithmic scale (workspace `opt-level = "z"`; only `blake3` overridden to `opt-level = 2`; `v0.7.0+` keeps the two-binary `veerd` + `veerctl` model with relaxed static binary CI gates `veerd <= 4.00 MiB x86_64 / 3.50 MiB aarch64`, `veerctl <= 2.50 MiB`, retiring the `O6` reactor-rewrite trigger while retaining `bloat-summary.json` trend alarms and `< 30 MiB` `MemoryMax`):**
  - 100-node `SingleSourceCache` CSPF: `99/99` reachable in **`32.3 µs` (`0.3 µs/policy`)** (author-reported `v0.1` run; `50-60 µs` with 2-label non-backtracking DP in `v0.6` Wave 3-4).
  - Wave 3-4 `N = 200` release solver benchmarks (workspace `opt-level = "z"`, measured locally on Windows x86_64):
    - Flex-Algo + TI-LFA `N = 200, d = 10` (`flex_memoization_hits_on_steady_tick_and_invalidates_on_change_n200_d10`): **`40 µs`** memo hit (`<= 100 µs` gate) and **`4,045 µs`** warm change recompute (`<= 5,000 µs` gate).
    - Branch-partitioned Suurballe-Tarjan Color 30 `N = 200, P = 100` (`suurballe_tarjan_n200_p100_bench`, `100/100` disjoint pairs): **`1,718 µs`** (`1.72 ms`, `<= 2.0 ms` gate; `984 µs` at `opt-level = 3`).
  - Runtime threading model (`v0.2.2`): `current_thread` `tokio` reactor paired with dedicated blocking OS threads so slow work never stalls timers: `veer-compute` (`offload_compute_thread = true` by default; single-owner `GaugeWarmState` with exact `mono_raw_ns()` timestamps and no inline fallback on queue-full drops), `veer-nl-stats` (`AsyncNetnsLinkStats::latest_with_ts`), `veer-sbfd-refl` (`64 KiB` stack, `250 ms` read timeout), and `veer-sbfd` (`128 KiB` stack, dedicated `NetnsRouteProgrammer`, `poll(2)` on Linux).
  - 100-node/200-node Gauge Fixing (`v0.2.2`): delta-form `i128`-anchored Jacobi-preconditioned Conjugate Gradient (PCG) solver across all quiet connected components (`1 µs` tolerance, avoiding 52-day `f64` ULP stalls) plus `O(E)` exact reduced-weight Bellman-Ford precheck (`min w' >= 0`) with conditional short-cycle DFS (`pcg_converges_on_200_node_sparse_ring_and_multi_quiet_component`, `bf_precheck_matches_exact_bf_on_10000_random_graphs`, `fifty_two_day_uptime_offset_delta_form_converges_without_ulp_stall`). Earlier `140.1 µs / 1 iter` figure applied only to identical consecutive ticks under `v0.1` `opt-level = 3` `veer-probe`.
  - Synthetic clock harness, 13 scenarios in versions after `v0.8.2` and 12 in `v0.8.2` (`cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` in CI; `--release` locally): **`12 / 222,240 (0.0054%)`** wrong route-seconds vs RTT/2 **`60,158 (27.1%)`**; max steady-state reading error **`0.27-2.17 ms`**; `S8_subms_intra_region` `0` freezes with `<= 2` shifted-BF passes plus real `-5 ms` 3-cycle detection beside `-0.3 ms` noise; `S9_adaptive_cadence` **`80.8%`** quiet probe savings (`0.057 ms` vs `0.026 ms` p99, `0` false `link_down`); `S9c_pin_flap` `0` sticky/direct promos and **`87.5%`** post savings; `S10_oneway_congest_4n` **`0 / 16,695`** wrong route-seconds vs RTT/2 `675` (`0.19 ms` non-`A-B`, `0.29 ms` `A->B`, `0` freezes); `S10b_freq_plus_congest` `0.18 ms` non-`A-B`, `0` freezes; `S9d_promotion_loss` and `S9e_epoch_raise` `0` false `link_down`; in versions after `v0.8.2`, `S11_carry_cadence` `270 ms` cut detection on a data-carrying link vs `2120 ms` idle, `0` false `link_down`; plus fast-attack and oscillation gates (`24h false=0`, `clk=0`, `spk=0`, `20-headend total_sw=280 max/he=14 <= 15`) (see [`docs/measurement.md`](measurement.md)).
  - Isolated 4-netns `te_sec_tick_duration_us{phase="total"}`: **`197 µs`** (historical `v0.1` author-reported run; archived `v0.6.0` / `v0.7.0` `N = 4..100` tick timings in Section 6).
  - Flex-Algo + asymmetric TI-LFA verifier (`veerctl verify-k1`): 50/50 deterministic random asymmetric graphs (`9,954` failure cases checked: `9,952` direct/protected + `2` slot-budget-flagged unprotected, `0` simulation failures, `~1.66 s`), plus a compute-only Regime A `N = 1000, d = 10` SPT-DAG (`15.08 ms`, `1.46 MiB` `FlexAlgoTable` heap, bit-identical to APSP across 10,000 asymmetric seeds). See [`docs/flex-algo-tilfa.md`](flex-algo-tilfa.md).
- **Daemon & eBPF footprint (`v0.7.0` final release & historical `musl` ledger):**
  - **`v0.7.0` final static `musl` binaries:** `veerd` **`3,097,776 B`** (`2.954 MiB` `x86_64`, gate `4,194,304 B`) / **`2,449,328 B`** (`2.336 MiB` `aarch64`, gate `3,670,016 B`); `veerctl` **`1,787,216 B`** (`1.704 MiB` `x86_64`, gate `2,621,440 B`) / **`1,468,504 B`** (`1.400 MiB` `aarch64`, gate `2,621,440 B`).
  - `v0.6.0` baseline: `veerd` `2,663,472 B` (`x86_64`) / `2,115,552 B` (`aarch64`); `veerctl` `1,660,656 B` (`x86_64`) / `1,366,680 B` (`aarch64`).
  - `v0.5.0` baseline: `veerd` `2,463,184 B` (`x86_64`) / `1,971,024 B` (`aarch64`); `veerctl` `1,504,880 B` (`x86_64`) / `1,246,184 B` (`aarch64`).
  - `v0.6.0` Wave 1-5 `x86_64` progression: after Wave 3 (PR #70) `veerd = 2,407,496 B` / `veerctl = 1,436,584 B`; after Wave 4 Gate W4 (PR #77) `veerd = 2,434,824 B` / `veerctl = 1,444,584 B`; after PR 11 (`O5` Ed25519/X25519 identity + frozen `veer/v3` header, Plan 4.2 rule G-2 split gates to `2.75 MiB` `x86_64` / `2.50 MiB` `aarch64`) `veerd = 2,559,368 B` / `veerctl = 1,540,360 B`; after PR 12 (Regime A) `veerd = 2,640,936 B` / `veerctl = 1,558,248 B`; after PR 13 (H17 + `veerctl mesh`) `veerd = 2,647,592 B` / `veerctl = 1,659,336 B`; after Gate W5 audit & real-kernel hardening (PR 14) `veerd = 2,663,472 B` / `veerctl = 1,660,656 B`. Release Ed25519 verify CPU microbench (`identity_verify_100_per_sec_cpu_budget`): 100 verifications in `4,639 us` (`0.46%` of 1 core/s `<= 2.0%` gate).
  - Historical reference: `v0.4.1` `veerd` was `2,383,784 B` (`x86_64`) / `1,910,200 B` (`aarch64`); `v0.1` `veerd` was `~1.66 MiB` (`x86_64`) / `~1.39 MiB` (`aarch64`) before Flex-Algo/TI-LFA, kernel WireGuard NAT traversal, the RTT-gated clock/drift model, `Observe`/`Simulate` `ShadowPlanner`, `v0.4` Multi-Transport Adjacency, `v0.5` demand-relay/origination-damping telemetry, `v0.6` `veer/v3` identity/Regime A/H17, and `v0.7` `veer-pqk/1`/Route C L2 E-Line/robust gauge were integrated.
  - Archived `v0.7.0` memory footprint (`MemoryMax=30M`, `demand`): `S-N10` `4.72 MiB` `VmHWM` (`S-N10-wg-v3-pq`: `5.36 MiB`), `MX-N10-v07` `3.80 MiB`, `S-N32-demand-L0-adaptive` `10.25 MiB`, `S-N50-demand-L0.5-v3-enforce` **`13.22 MiB` `VmHWM` / `7.71 MiB` steady `VmRSS`** (down from `13.39 / 7.99 MiB` in `v0.6.0`), `S-N100-d10-demand-L0.5-v3-enforce-mc` **`10.92 MiB` `VmHWM` / `5.00 MiB` `VmRSS`**, `W-N4` `3.17 MiB`.
  - TCX BPF maps `bytes_memlock` (40 vCPU): **`152.3 KiB`** (`155,960 B`, down `-34.1%` from `231.1 KiB`); `oif_stats` `PERCPU_ARRAY`: `-43.9%` (legacy 32-slot baseline; `v0.7.0` 256-slot `oif_stats` adds `20 KiB/CPU` charged to the loader).
  - TCX all-empty feature-bitmap fast path (`config_map[3]`): `te_tc_classify_eth` **`82 ns` vs `104 ns` (`-21.2%`)**, `te_tc_classify_ip` **`82 ns` vs `121 ns` (`-32.2%`)**.
  - Hot TCX eBPF rule update: `~12 ms`, `0%` packet loss.
  - Prometheus cardinality (`v0.7.0`, archived): **`410`** series at `N = 4`, **`1,374`** at `N = 10`, **`1,126`** at `N = 32`, **`1,630`** at `N = 50`, and **`627`** at `N = 100 (d = 10)` with `prometheus_local_edges_only = true` (`+40` constant-cardinality `v0.7.0` series across every scale point: `225` total N-independent series).

## 6. Control-Plane Scale & Route C L2 TCX (`v0.7.0` & `v0.6.0`, archived)

### 6.1 `v0.7.0` 8-Cell Closure Archive (Linux `7.0.14`)

Full sanitized 8-cell dataset archived in [`bench/scale/results/v0.7.0/dual-xeon-k7.0/`](../bench/scale/results/v0.7.0/dual-xeon-k7.0/) (`manifest.json`, `summary.json`, `summary.md`, `rss.csv.zst`, `netdev.csv.zst`, and `raw/*_n1.prom.zst`).

- **Host & binaries:** Dual Xeon `E5-2630 v4 @ 2.20 GHz` (40 vCPUs), Linux `7.0.14-34-pve`, `veerd 0.7.0` (`sha256: 576b38151bdc0f19a957c7d234e55484d4cfd66ac413a3a51dd1a6a7c1f438b9`), `veerctl 0.7.0` (`sha256: 7cb03dd33e9de5cf343f4fe83a6726cd961da51c0c58d3fa88fa14f1e0c43118`), plus real release `veerd 0.6.0` for `MX-N10-v07`, `prlimit --nofile=256`.
- **Gate verdict:** **8/8 cells PASSED all gates (`G1..G11` + `v0.6.0`/`v0.7.0` `v3`/`H17`/`MX`/`PQ` gates)** (`0` RX drops, `0` capacity rejects, `0` silence evictions, `0` `bad_sig`, `0` steady-state `MX-N10-v07` decode rejects after warmup, `100%` complete graphs, `PASS (G10)` byte-identical root netns).

| Cell | N (d) | Mode | Loss | Meas inner kbps | Est inner kbps | Err % | LSA relay kbps | Orig Hz | VmHWM MiB | Tick p50 / max us | Series (n1) |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `S-N10-blind-L0.5` | 10 (9) | blind | 0.5% | 172.7 | 172.3 | 0.23% | 87.5 | 0.250 | 4.45 | 268 / 847 | 1,374 |
| `S-N10-demand-L0.5` | 10 (9) | demand | 0.5% | 107.1 | 106.6 | 0.41% | 21.9 | 0.250 | 4.72 | 273 / 809 | 1,374 |
| `W-N4` | 4 (WG) | demand | 0.0% | 29.3 | 29.1 | 0.89% | 3.0 | 0.255 | 3.17 | 162 / 385 | 410 |
| `MX-N10-v07` | 10 (5+5) | demand+v3 | 0.0% | 103.0 | n/a | n/a | 3.5 | 0.000 | 3.80 | 336 / 2,662 | 1,374 |
| `S-N10-wg-v3-pq` | 10 (WG) | demand+v3+pq | 0.0% | 100.1 | n/a | n/a | 2.6 | 0.000 | 5.36 | 887 / 10,020 | 1,374 |
| `S-N32-demand-L0-adaptive` | 32 (31) | demand+v3 | 0.0% | **222.8** | n/a | n/a | 31.7 | 0.000 | 10.25 | 2,094 / 22,647 | 1,126* |
| `S-N50-demand-L0.5-v3-enforce` | 50 (49) | demand+v3 | 0.5% | **1,066.2** | n/a | n/a | **380.1** | 0.000 | **13.22** | **5,035 / 18,517** | 1,630* |
| `S-N100-d10-demand-L0.5-v3-enforce-mc` | 100 (10) | demand+v3 | 0.5% | **349.8** | n/a | n/a | **233.2** | 0.000 | 10.92 | **1,909 / 8,330** | 627* |

- **`v0.6.0 -> v0.7.0` headline deltas (identical hardware):**
  - `S-N50-demand-L0.5-v3-enforce`: inner TX **`-29.0%`** (`1,501.1 -> 1,066.2 kbps`), LSA relay **`-50.0%`** (`759.5 -> 380.1 kbps`), peak `VmHWM` **`13.39 -> 13.22 MiB`** (steady `VmRSS` `7.99 -> 7.71 MiB`, enabled by `Arc<GaugeSolution>`, lazy `reopt_graph`/`DenseGraph`, `LazyApiCache` eviction, and 64 KiB `/v1/graph` rope), `sec_tick` p50/max **`5,991 / 22,957 -> 5,035 / 18,517 us`** (`-16.0% / -19.3%`), verify CPU `1.158%` (`bad_sig = 0`).
  - `S-N100-d10-demand-L0.5-v3-enforce-mc` (default `usid_max_containers = 2`): inner TX **`-41.8%`** (`601.3 -> 349.8 kbps`), LSA relay **`-50.0%`** (`466.6 -> 233.2 kbps`), `sec_tick` p50 **`2,313 -> 1,909 us`**, verify CPU `0.245%` (`bad_sig = 0`). Trade-off disclosed: peak `VmHWM` rose from `7.87` to **`10.92 MiB`** (`+39%`, still well under the `24 MiB` gate) and `sec_tick` max rose from `5,980` to **`8,330 us`** (`+39%`; root-cause attribution tracked in `docs/plans/v0.8.0.md`).
  - `S-N32-demand-L0-adaptive`: inner TX **`-24.4%`** (`294.9 -> 222.8 kbps <= 378 kbps` gate), LSA relay **`-69.0%`** (`102.4 -> 31.7 kbps`), `0` false `link_down`, verify CPU `0.114%`.
  - `S-N10-wg-v3-pq` (real kernel `wireguard.ko` full mesh, `apply` mode, 2 local SID routes/node): **`180/180` (`100.0%`)** PQ rotations ok, **`0`** ladder steps, `9/9` peers in `pq` state, **`0.0072%`** max KEM CPU (`<= 0.1%` gate), `pq_pair_mac_delta = 128,232`, `WG` outer byte err **`0.60%`** (`27,366,696` vs `27,202,888 B`).
  - `MX-N10-v07` (5 real `veerd 0.6.0` + 5 `veerd 0.7.0`, `enforce`/`auto`): `0` steady-state decode rejects after warmup, `0` `bad_sig`, `verify_ok_delta = 43,633`, `verify_cpu_pct_max = 0.017%`.
  - `W-N4`: `WG` outer byte err **`0.00%`** (`1,126,032` vs `1,126,080 B`).

**Measurement window and `G2` (harness as of this release line; the archives below predate it):** `G2` compares `veerd`'s TX counters, frozen at each `sec_tick` publish, with netdev TX read a few milliseconds later, so relayed LSA copies arriving between the two are seen only by netdev. Steady-state cells therefore close each node's window on the heartbeat edge a whole number of LSA refresh periods (4 ticks by default) after its `t0` edge: the multiple nearest to `measure_s` (ties up), or the next one if that edge is missed ([`bench/scale/window.py`](../bench/scale/window.py)). The burst then cancels and one limit, `<= 1.5%`, applies; cut cells keep `<= max(2%, 200/duration_s)`. The six CI cells set `mtu_interval_s = 600`, so no MTU keepalive round falls near their window. `summary.md` lists app and netdev kbps, signed `G2`, `duration_s` and the per-node window for every cell.

### 6.2 `v0.7.0` Route C L2 TCX vs L3 `End.DT4` Same-Veth Benchmark (archived)

Archived in [`bench/l2/results/v0.7.0/dual-xeon-k7.0/summary.md`](../bench/l2/results/v0.7.0/dual-xeon-k7.0/summary.md) (`scripts/bench/bench-l2-tcx.sh`, `pktgen.ko` 60 B IPv4 frames, CPUs TX=8 / DUT=10 / RX=12, 3 trials x 4 s, `root_netns_byte_identical = true`):

| Path | Runs (Mpps) | Mean (Mpps) | Median (Mpps) | Ratio vs L3 |
| :--- | :--- | ---: | ---: | ---: |
| **L3 SRv6 `encap.red` + `End.DT4`** | `[0.5519, 0.5539, 0.5528]` | 0.5529 | **0.5528** | 100.00% |
| **L2 TCX `te_l2_pw` (`c=1`) + `End.DX2`** | `[0.5372, 0.5442, 0.5488]` | 0.5434 | **0.5442** | **98.44%** (`>= 90%` gate PASS) |

### 6.3 Historical `v0.6.0` 22-Cell Control-Plane Scale Archive (Linux `7.0.14`)

Full sanitized 22-cell dataset archived in [`bench/scale/results/v0.6.0/dual-xeon-k7.0/`](../bench/scale/results/v0.6.0/dual-xeon-k7.0/) (`manifest.json`, `summary.json`, `summary.md`, `estimate.json`, compressed `rss.csv.zst`, `netdev.csv.zst`, and `raw/*_n1.prom.zst`). The prior `v0.5.0` 17-cell archive remains preserved under [`bench/scale/results/v0.5.0/dual-xeon-k7.0/`](../bench/scale/results/v0.5.0/dual-xeon-k7.0/).

- **Host & binaries:** Dual Xeon `E5-2630 v4 @ 2.20 GHz` (40 vCPUs), Linux `7.0.14-34-pve`, `veerd 0.6.0` (`git: 753745a`, `sha256: 1d97865606c2df850f18ca05488e83e1a9cad943b2314bc5dcf4b2a6812af1cf`), `veerctl 0.6.0` (`sha256: 84c6f7000da316293db899ce1d05da777505144c97114787ddada51394647747`), plus real release `veerd 0.5.0` for `MX-N10`, `execution_mode = "observe"`, `prlimit --nofile=256`.
- **Reproduce:** `sudo ./scripts/bench-control-plane-scale.sh --mode standalone --veerd-v05 <veerd-0.5.0> --veerd-v06 <veerd-0.6.0> --out /tmp/veer-scale` (or `--mode v06-scale --veerd-v05 <veerd-0.5.0>` for the 5 `v0.6.0` cells, or `--mode ci-smoke` for the fast 6-cell CI subset, which needs no old binary).
- **Provenance:** this and the other committed scale archives predate [self-proving manifests](evidence.md#bench-provenance-manifests) (two record `git_commit: "unknown"`); `bench/scale/analyze.py --dir <archive> --legacy-unverified` re-renders their tables, marked **UNVERIFIED**.
- **Gate verdict:** **22/22 cells PASSED all gates (`G1..G11` + `v0.6.0` `v3`/`H17`/`MX` gates)** (`0` RX channel drops, `0` capacity rejects, `0` silence evictions on live origins, `0` Ed25519/MAC `bad_sig` errors, `100%` complete `/v1/graph` on every node, `0` `proto 199` writes, and byte-identical host root netns before and after).

| Cell | N (d) | Mode | Loss | Meas inner kbps | Est inner kbps | Err % | LSA relay kbps | Orig Hz | VmHWM MiB | Tick p50 / max us | Series (n1) |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `S-N4-blind-L0.5` | 4 (3) | blind | 0.5% | 29.3 | 29.1 | 0.81% | 3.0 | 0.255 | 2.72 | 120 / 345 | 370 |
| `S-N4-demand-L0.5` | 4 (3) | demand | 0.5% | 29.3 | 29.1 | 0.72% | 3.0 | 0.255 | 2.72 | 127 / 330 | 370 |
| `S-N10-blind-L0.5` | 10 (9) | blind | 0.5% | 172.7 | 172.3 | 0.25% | 87.5 | 0.250 | 3.82 | 392 / 787 | 1,334 |
| `S-N10-demand-L0.5` | 10 (9) | demand | 0.5% | 107.1 | 106.6 | 0.45% | 21.9 | 0.250 | 4.11 | 353 / 818 | 1,334 |
| `S-N20-blind-L0.5` | 20 (19) | blind | 0.5% | 1,080.8 | 1,077.0 | 0.34% | 876.8 | 0.251 | 5.76 | 880 / 12,330 | 4,854 |
| `S-N20-demand-L0.5` | 20 (19) | demand | 0.5% | 300.8 | 301.2 | 0.15% | 96.9 | 0.250 | 5.82 | 1,121 / 5,659 | 4,854 |
| `S-N32-blind-L0.5` | 32 (31) | blind | 0.5% | 4,057.9 | 4,094.7 | 0.91% | 3,680.7 | 0.250 | 9.92 | 2,252 / 25,740 | 1,086* |
| `S-N32-demand-L0.5` | 32 (31) | demand | 0.5% | 624.2 | 625.8 | 0.27% | 247.0 | 0.250 | 9.54 | 2,517 / 23,507 | 1,086* |
| `S-N32-demand-L0-adaptive` | 32 (31) | demand+v3 | 0.0% | **294.9** | n/a | n/a | 102.4 | 0.000 | **9.30** | 2,364 / 23,733 | 1,086* |
| `S-N50-demand-L0` | 50 (49) | demand | 0.0% | 1,347.5 | 1,346.1 | 0.10% | 631.4 | 0.251 | **12.55** | 5,763 / 14,924 | 1,590* |
| `S-N50-demand-L0.5` | 50 (49) | demand | 0.5% | 1,355.2 | 1,347.1 | 0.60% | 635.5 | 0.254 | **13.17** | 5,746 / 17,138 | 1,590* |
| `S-N50-demand-L0.5-v3-enforce` | 50 (49) | demand+v3 | 0.5% | 1,501.1 | n/a | n/a | 759.5 | 0.000 | **13.39** | 5,991 / 22,957 | 1,590* |
| `S-N100-d10-demand-L0.5` | 100 (10) | demand | 0.5% | 1,221.0 | 1,177.8 | 3.54% | 1,124.6 | 0.252 | **10.30** | 2,273 / 5,036 | 587* |
| `S-N100-d10-demand-L0.5-v3-enforce` | 100 (10) | demand+v3 | 0.5% | **601.3** | n/a | n/a | 466.6 | 0.000 | **7.87** | 2,313 / 5,980 | 587* |
| `P-N10-T2-blind-L0.5` | 10 (T=2) | blind | 0.5% | 345.4 | 344.6 | 0.23% | 87.5 | 0.250 | 3.51 | 588 / 1,260 | 1,469 |
| `P-N10-T2-demand-L0.5` | 10 (T=2) | demand | 0.5% | 214.2 | 213.2 | 0.45% | 21.9 | 0.250 | 3.20 | 583 / 1,356 | 1,469 |
| `C-N10-blind` | 10 (cut) | blind | 0.0% | 181.6 | 172.3 | 5.11% | 98.6 | 0.252 | 2.96 | 0 / 789 | 1,334 |
| `C-N10-demand` | 10 (cut) | demand | 0.0% | 108.3 | 106.6 | 1.52% | 25.4 | 0.252 | 3.17 | 0 / 741 | 1,334 |
| `C-N20-blind` | 20 (cut) | blind | 0.0% | 1,110.1 | 1,077.0 | 2.98% | 907.2 | 0.263 | 5.30 | 0 / 9,602 | 4,854 |
| `C-N20-demand` | 20 (cut) | demand | 0.0% | 308.1 | 301.2 | 2.21% | 105.1 | 0.263 | 5.53 | 0 / 6,313 | 4,854 |
| `MX-N10` | 10 (5+5) | mx-v2/v3 | 0.0% | 75.4 | n/a | n/a | 29.2 | 0.181 | 3.54 | 0 / 2,252 | 1,339 |
| `W-N4` | 4 (WG) | demand | 0.0% | 29.1 | 29.1 | 0.24% | 2.9 | 0.255 | 2.71 | 127 / 479 | 370 |

- *\*`N >= 32` cells enable `prometheus_local_edges_only = true`. In `C-*` cut and `MX-N10` cells, the measurement loop polls `/v1/graph` / `/metrics` for convergence events rather than sampling 5 s `sec_tick` medians, so `p50` is `0` while `sec_tick_max_60s_us` is recorded at `t1`.*
- **Wave 2-5 memory & tick gains (`v0.5.0 -> v0.6.0` on identical hardware):** `S-N50-demand-L0.5` dropped from `14.12 MiB` `VmHWM` (`9.41 MiB` `VmRSS`, `6,771 / 58,138 us` tick) to **`13.17 MiB` `VmHWM` (`7.34 MiB` `VmRSS`, `5,746 / 17,138 us` tick; `-70.5%` max tick latency)**. `S-N20-demand-L0.5` dropped from `6.91 MiB` to **`5.82 MiB`**.
- **`veer/v3` identity enforce & Regime A (`S-N50-demand-L0.5-v3-enforce` & `S-N100-d10-demand-L0.5-v3-enforce`):** At `N = 50` full mesh with full Ed25519 + X25519 `enforce` mode, peak `VmHWM` stayed **`13.39 MiB`** (`<= 13.5 MiB` budget, `7.99 MiB` steady `VmRSS`, `63` FDs), max verify CPU was **`1.308%`** of 1 core (`<= 2.0%` gate), `bad_sig = 0`, and `G2 = 0.01%`. At **`N = 100` (`d = 10`, 100 live daemons in 100 real netns)**, Regime A `veer/v3 enforce` cut control-plane TX by **`50.8%`** vs `v2` (`1,221.0 -> 601.3 kbps`), cut peak `VmHWM` by **`23.6%`** (`10.30 -> 7.87 MiB`, `4.81 MiB` `VmRSS`, `24` FDs), and used only **`0.542%`** verify CPU (`bad_sig = 0`, `G2 = 0.03%`).
- **H17 adaptive probe cadence (`S-N32-demand-L0-adaptive`):** After quiet warm-up in `veer/v3 enforce`, total per-node inner TX dropped **`52.8%`** vs `S-N32-demand-L0.5` (`624.2 -> 294.9 kbps <= 378 kbps` gate) with `0` false `link_down`, `0` `bad_sig`, `0.129%` verify CPU, `G2 = 0.03%`, and `9.30 MiB` `VmHWM`.
- **Mixed-version upgrade & revert (`MX-N10`):** Five real `veerd 0.5.0` daemons paired with five `veerd 0.6.0` (`identity.mode = "enforce"`, `wire_epoch = "auto"`, `legacy-v2` roles in signed registry) stayed on `v2` with `90/90` edges in Phase 1, upgraded cleanly to `veer/v3` in `25.16 s` (`verify_ok = 1,184`, `bad_sig = 0`, `20/20` edges) when `v0.5.0` stopped, and reverted TX back to `v2` in **`1,457 ms`** with full `90/90` graph recovery on `v0.5.0` rejoin.
- **Calibration accuracy (`G1` & `W-N4`) & asymmetric cuts (`G7`):** Across all 13 `v2` full-mesh and WireGuard cells, `veerctl estimate` matched live inner TX within **`0.10%-0.91%`** (`3.54%` on bounded-degree `N = 100, d = 10`), and `W-N4` outer `wireguard.ko` bytes (`1,126,032 B`) matched `W_60` (`1,120,392 B`) within **`0.50%`**. Under 20 s unidirectional cuts on `C-N10`/`C-N20`, victim `Y` lost `0` LSAs across `381` polls and observer detection matched blind flooding (`1,898 ms` vs `1,889 ms` at `N = 10`; `1,915 ms` vs `1,917 ms` at `N = 20`).
- **Estimator changes after these archives:** later versions count S-BFD bytes per originating node and, in `veer/v3`, the `MetricLsa` term of the monthly baseline at `metric_refresh_s`, so configurations with S-BFD sessions or `veer/v3` can print different (computed, not measured) figures than the archived `estimate.json` files.
- **Disclosed full-mesh ceiling (`K_100`, `d = 99` saturation probe):** A separate unarchived probe running `N = 100` **full mesh** (`d = 99`, `9,900` directed edges, `151,000 pps`, `462 Mbps` aggregate in `v2`) saturated the single-host 40-vCPU `br0` software bridge (`G4` `host_saturated`), consistent with the `v0.5.0` `S-N50-blind-L0.5` (`120k pps`) bridge saturation limit. Full-mesh (`d = N - 1`) deployments should remain capped at `N <= 50`; meshes above `N = 50` should use bounded degree (`d <= 32`) with Regime A (`veer/v3`), as demonstrated cleanly by `S-N100-d10-demand-L0.5-v3-enforce`.
