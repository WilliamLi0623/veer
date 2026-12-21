# Benchmarks and Failover Breakdown

> **Important scope note:** Our test server has **4× Broadcom BCM5720 1GbE NICs and no physical 10GbE NIC**. Every throughput figure below is either a **single-host `veth` harness** or a **single-core CPU microbenchmark**. None of these numbers are physical 10GbE line-rate or RFC 2544 NDR/PDR results.
>
> **Reproducibility & raw data note:**
> - **Directly reproducible from this repository:** `cargo test --workspace --locked` (199+ unit tests, including 100-node CSPF, 200-node PCG gauge, and 1,000-graph demand-relay Theorem R1 tests), `cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` (or `--release` locally), `veerctl verify-k1 --self-test`, `scripts/bench-control-plane-scale.sh` + `bench/scale/analyze.py` (with full `v0.5.0` Linux `7.0.14` dataset archived under [`bench/scale/results/v0.5.0/dual-xeon-k7.0/`](../bench/scale/results/v0.5.0/dual-xeon-k7.0/)), and `scripts/bench/bench-64b.sh` (requires Linux + optional VPP).
> - **Author-reported lab measurements (raw logs not archived in this repo):** Sections 2-5 Mpps tables, failover latency breakdown (`5 / 20 / 174 / 280.5 ms`), cloud throughput (`1.79 vs 1.73 Gbps`), hot eBPF update (`12 ms`), and earlier `v0.1` 4-node Prometheus series (`789`). Treat them as author-reported point-in-time lab notes, not independently verified benchmarks. Archived multi-node `VmRSS`/`VmHWM`, control-plane TX bandwidth, tick cost, and Prometheus series across `N = 4..50` are reported in Section 6 below.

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

- **Cloud inter-region throughput:** With `srv6-usid` (`encap.red`, fixed `40 B` overhead, no SRH), Color 20 median throughput measured `~1.79 Gbps` vs bare GRE `~1.73 Gbps` over the same cloud DRG link. Both sit near the cloud instance's published bandwidth shaping ceiling, demonstrating low overhead rather than a CPU-bound throughput ceiling.
- **Control-plane & algorithmic scale (workspace `opt-level = "z"`; only `blake3` overridden to `opt-level = 2`; `v0.6.0` Wave 5 splits the `veerd` static binary CI gate per architecture under Plan section 4.2 rule G-2 to `2.75 MiB` `x86_64` / `2.5 MiB` `aarch64`):**
  - 100-node `SingleSourceCache` CSPF: `99/99` reachable in **`32.3 µs` (`0.3 µs/policy`)** (author-reported `v0.1` run; `50-60 µs` with 2-label non-backtracking DP in `v0.6` Wave 3-4).
  - Wave 3-4 `N = 200` release solver benchmarks (workspace `opt-level = "z"`, measured locally on Windows x86_64):
    - Flex-Algo + TI-LFA `N = 200, d = 10` (`flex_memoization_hits_on_steady_tick_and_invalidates_on_change_n200_d10`): **`40 µs`** memo hit (`<= 100 µs` gate) and **`4,045 µs`** warm change recompute (`<= 5,000 µs` gate).
    - Branch-partitioned Suurballe-Tarjan Color 30 `N = 200, P = 100` (`suurballe_tarjan_n200_p100_bench`, `100/100` disjoint pairs): **`1,718 µs`** (`1.72 ms`, `<= 2.0 ms` gate; `984 µs` at `opt-level = 3`).
  - Runtime threading model (`v0.2.2`): `current_thread` `tokio` reactor paired with dedicated blocking OS threads so slow work never stalls timers: `veer-compute` (`offload_compute_thread = true` by default; single-owner `GaugeWarmState` with exact `mono_raw_ns()` timestamps and no inline fallback on queue-full drops), `veer-nl-stats` (`AsyncNetnsLinkStats::latest_with_ts`), `veer-sbfd-refl` (`64 KiB` stack, `250 ms` read timeout), and `veer-sbfd` (`128 KiB` stack, dedicated `NetnsRouteProgrammer`, `poll(2)` on Linux).
  - 100-node/200-node Gauge Fixing (`v0.2.2`): delta-form `i128`-anchored Jacobi-preconditioned Conjugate Gradient (PCG) solver across all quiet connected components (`1 µs` tolerance, avoiding 52-day `f64` ULP stalls) plus `O(E)` exact reduced-weight Bellman-Ford precheck (`min w' >= 0`) with conditional short-cycle DFS (`pcg_converges_on_200_node_sparse_ring_and_multi_quiet_component`, `bf_precheck_matches_exact_bf_on_10000_random_graphs`, `fifty_two_day_uptime_offset_delta_form_converges_without_ulp_stall`). Earlier `140.1 µs / 1 iter` figure applied only to identical consecutive ticks under `v0.1` `opt-level = 3` `veer-probe`.
  - Synthetic 10-scenario clock harness (`cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` in CI; `--release` locally): **`12 / 222,240 (0.0054%)`** wrong route-seconds vs RTT/2 **`60,158 (27.1%)`**; max steady-state reading error **`0.27-2.17 ms`**; `S8_subms_intra_region` `0` freezes with `<= 3` shifted-BF passes plus real `-5 ms` 3-cycle detection beside `-0.3 ms` noise; plus fast-attack and oscillation gates (`24h false=0`, `clk=0`, `spk=0`, `20-headend total_sw=280 max/he=14 <= 15`) (see [`docs/measurement.md`](measurement.md)).
  - Isolated 4-netns `te_sec_tick_duration_us{phase="total"}`: **`197 µs`** (historical `v0.1` author-reported run; archived `v0.5.0` `N = 4..50` tick timings in Section 6).
  - Flex-Algo + asymmetric TI-LFA verifier (`veerctl verify-k1`): 50/50 deterministic random asymmetric graphs (`9,954` failure cases checked: `9,952` direct/protected + `2` slot-budget-flagged unprotected, `0` simulation failures, `~1.66 s`). See [`docs/flex-algo-tilfa.md`](flex-algo-tilfa.md).
- **Daemon & eBPF footprint (`v0.5.0` baseline & `v0.6.0` Wave 1-5 `x86_64` static `musl` CI ledger):**
  - `v0.5.0` baseline: `veerd` **`2,463,184 B`** (`~2.35 MiB` `x86_64` / `1,971,024 B` `aarch64`), `veerctl` **`1,504,880 B`** (`~1.44 MiB` `x86_64` / `1,246,184 B` `aarch64`).
  - `v0.6.0` Wave 1-5 CI `SIZE_X86_64` progression: after Wave 3 (PR #70) `veerd = 2,407,496 B` / `veerctl = 1,436,584 B`; after PR 9 (F3 + H10, `veer-cspf` at `opt-level = 3`) `veerd = 2,462,024 B` / `veerctl = 1,446,888 B`; after PR 9b (`F6` doctor #16 `l2_mtu`) `veerd = 2,462,024 B` (`+0 B`) / `veerctl = 1,454,632 B` (`+7,744 B <= 8 KiB` budget); after PR 10 (`F4`, `veer-cspf` moved to workspace `opt-level = "z"`) `veerd = 2,436,616 B` / `veerctl = 1,444,776 B`; after Gate W4 audit fixes (PR #77) `veerd = 2,434,824 B` / `veerctl = 1,444,584 B`; after Wave 5 PR 11 (`O5` Ed25519/X25519 identity + frozen `veer/v3` header + E3 epoch negotiation, `ed25519-compact` `opt_size`): `veerd = 2,559,368 B` (`2.441 MiB`, `+124,544 B <= 160 KiB` sub-budget) and `veerctl = 1,540,360 B` (`1.469 MiB`, `<= 1.60 MiB` soft limit). Evaluating Plan section 4.2 rule (`P = M11 + 147,456 = 2,706,824 B`, within `G-2` band `2,588,672..=2,785,280 B`), PR 11 split the `veerd` CI/release gate per architecture to `2,883,584 B` (`2.75 MiB`) on `x86_64` while keeping `2,621,440 B` (`2.5 MiB`) on `aarch64`. Release verify CPU benchmark (`identity_verify_100_per_sec_cpu_budget`): 100 Ed25519 verifications in `4,142 us` (`0.41%` of 1 core/s, `<= 2.0%` gate).
  - Historical reference: `v0.4.1` `veerd` was `2,383,784 B` (`x86_64`) / `1,910,200 B` (`aarch64`); `v0.1` `veerd` was `~1.66 MiB` (`x86_64`) / `~1.39 MiB` (`aarch64`) before Flex-Algo/TI-LFA, kernel WireGuard NAT traversal, the RTT-gated clock/drift model, `Observe`/`Simulate` `ShadowPlanner`, `v0.4` Multi-Transport Adjacency, and `v0.5` demand-relay / origination-damping / flood-eviction telemetry were integrated.
  - Archived `v0.5.0` memory footprint (`MemoryMax=30M`, full-mesh `demand` at `0.5%` loss): `N = 4` `2.55 MiB` `VmHWM`, `N = 10` `3.23 MiB` (`T = 2`: `3.23 MiB`), `N = 20` `6.91 MiB`, `N = 32` `10.29 MiB` (`5.41 MiB` steady `VmRSS`), `N = 50` `14.12 MiB` `VmHWM` (`9.41 MiB` steady `VmRSS`).
  - TCX BPF maps `bytes_memlock` (40 vCPU): **`152.3 KiB`** (`155,960 B`, down `-34.1%` from `231.1 KiB`); `oif_stats` `PERCPU_ARRAY`: `-43.9%`.
  - TCX all-empty feature-bitmap fast path (`config_map[3]`): `te_tc_classify_eth` **`82 ns` vs `104 ns` (`-21.2%`)**, `te_tc_classify_ip` **`82 ns` vs `121 ns` (`-32.2%`)**.
  - Hot TCX eBPF rule update: `~12 ms`, `0%` packet loss.
  - Prometheus cardinality (`v0.5.0`, archived): `359` series at `N = 4`, `1,323` at `N = 10`, `4,843` at `N = 20` (all edges exported), dropping to `1,075` at `N = 32` and `1,579` at `N = 50` with `prometheus_local_edges_only = true` (including all 138 constant-cardinality `v0.5.0` control-plane/flood/relay series).

## 6. Control-Plane Scale (`v0.5.0`, archived)

Full sanitized dataset archived in [`bench/scale/results/v0.5.0/dual-xeon-k7.0/`](../bench/scale/results/v0.5.0/dual-xeon-k7.0/) (`manifest.json`, `summary.json`, `summary.md`, `estimate.json`, compressed `rss.csv.zst`, `netdev.csv.zst`, and `raw/*_n1.prom.zst`).

- **Host & binaries:** Dual Xeon `E5-2630 v4 @ 2.20 GHz` (40 vCPUs), Linux `7.0.14-34-pve`, `veerd 0.5.0` (`sha256: 11fc86927c2661d1aa3ad74d1bf139f7ab0f831a50a6186b344ea69f64f7169b`), `veerctl 0.5.0` (`sha256: 359219153865f2596a1db8b1438e52ea89ebc384d521b02b93649281fd29bfeb`), `execution_mode = "observe"`, `prlimit --nofile=256`.
- **Reproduce:** `sudo ./scripts/bench-control-plane-scale.sh --mode standalone --out /tmp/veer-scale` (or `--mode ci-smoke --out /tmp/veer-scale-ci` for the fast 6-cell CI subset).
- **Gate verdict:** **17/17 cells PASSED all gates `G1..G11`** (`0` RX channel drops, `0` capacity rejects, `0` silence evictions on live origins, `100%` complete `/v1/graph` on every node, `0` `proto 199` writes, and byte-identical host root netns before and after).

| Cell | N | Mode | Loss | Meas inner kbps | Est inner kbps | Err % | LSA relay kbps | Orig Hz | VmHWM MiB | Tick p50 / max us | Series (n1) |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `S-N4-blind-L0.5` | 4 | blind | 0.5% | 29.0 | 29.1 | 0.19% | 2.9 | 0.246 | 2.61 | 161 / 374 | 359 |
| `S-N4-demand-L0.5` | 4 | demand | 0.5% | 28.9 | 29.1 | 0.61% | 2.8 | 0.247 | 2.55 | 158 / 402 | 359 |
| `S-N10-blind-L0.5` | 10 | blind | 0.5% | 172.6 | 172.3 | 0.18% | 87.2 | 0.249 | 2.88 | 375 / 806 | 1,323 |
| `S-N10-demand-L0.5` | 10 | demand | 0.5% | 107.3 | 106.6 | 0.59% | 21.8 | 0.249 | 3.23 | 342 / 779 | 1,323 |
| `S-N20-blind-L0.5` | 20 | blind | 0.5% | 1,080.5 | 1,077.0 | 0.32% | 875.5 | 0.252 | 7.19 | 1,071 / 15,848 | 4,843 |
| `S-N20-demand-L0.5` | 20 | demand | 0.5% | 302.7 | 301.2 | 0.49% | 97.7 | 0.252 | 6.91 | 1,133 / 8,206 | 4,843 |
| `S-N32-blind-L0.5` | 32 | blind | 0.5% | 4,102.1 | 4,094.7 | 0.18% | 3,723.5 | 0.249 | 9.66 | 2,340 / 23,585 | 1,075* |
| `S-N32-demand-L0.5` | 32 | demand | 0.5% | 629.6 | 625.8 | 0.59% | 249.6 | 0.252 | 10.29 | 2,645 / 23,485 | 1,075* |
| `S-N50-demand-L0` | 50 | demand | 0.0% | 1,359.2 | 1,346.1 | 0.96% | 637.4 | 0.252 | 14.15 | 6,978 / 65,367 | 1,579* |
| `S-N50-demand-L0.5` | 50 | demand | 0.5% | 1,362.3 | 1,347.1 | 1.11% | 641.5 | 0.252 | 14.12 | 6,771 / 58,138 | 1,579* |
| `P-N10-T2-blind-L0.5` | 10 (T=2) | blind | 0.5% | 344.8 | 344.6 | 0.06% | 87.0 | 0.248 | 3.22 | 613 / 1,418 | 1,458 |
| `P-N10-T2-demand-L0.5` | 10 (T=2) | demand | 0.5% | 214.3 | 213.2 | 0.50% | 21.8 | 0.248 | 3.23 | 594 / 1,625 | 1,458 |
| `C-N10-blind` | 10 (cut) | blind | 0.0% | 173.6 | 172.3 | 0.78% | 88.9 | 0.283 | 2.82 | 0 / 706 | 1,323 |
| `C-N10-demand` | 10 (cut) | demand | 0.0% | 108.9 | 106.6 | 2.11% | 24.0 | 0.282 | 3.21 | 0 / 711 | 1,323 |
| `C-N20-blind` | 20 (cut) | blind | 0.0% | 1,093.5 | 1,077.0 | 1.51% | 888.2 | 0.267 | 5.23 | 0 / 8,621 | 4,843 |
| `C-N20-demand` | 20 (cut) | demand | 0.0% | 307.4 | 301.2 | 2.01% | 103.5 | 0.260 | 5.75 | 0 / 3,968 | 4,843 |
| `W-N4` | 4 (WG) | demand | 0.0% | 29.4 | 29.1 | 0.97% | 3.0 | 0.250 | 2.55 | 169 / 320 | 359 |

- *\*`N >= 32` cells enable `prometheus_local_edges_only = true`, reducing Prometheus cardinality from `~27,000` (full export at `N = 50`) to `1,579` series. In `C-*` cut cells, the 20 s measurement loop polls `/v1/graph` at 100 ms rather than sampling periodic 5 s `sec_tick` medians, so `p50` is reported as `0` (not sampled) while `sec_tick_max_60s_us` is captured at `t1`.*
- **Calibration accuracy (`G1` & `W-N4`):** `veerctl estimate` matches live inner TX across all 13 steady-state and WireGuard cells within **`0.06%-1.11%`** (against the `10%` gate). On `W-N4` with real kernel `wireguard.ko` devices, measured outer underlay bytes (`1,122,672 B`) matched the `W_60` analytic WireGuard formula (`1,125,648 B`) within **`0.27%`**.
- **Demand-relay savings (`G5`):** With default `relay_mode = "demand"` (`relay_rho = 2`), relayed LSA traffic drops **`4.00x`** at `N = 10` (`87.2 -> 21.8 kbps`), **`3.99x`** at `N = 10, T = 2`, **`8.96x`** at `N = 20` (`875.5 -> 97.7 kbps`), and **`14.92x`** at `N = 32` (`3,723.5 -> 249.6 kbps`). In a separate pre-archive saturation probe (not included in the passing 17-cell archive because Gate `G4` fails as `host_saturated`), `S-N50-blind-L0.5` (~`120k` frames/s, `~20 Mbps/node`) saturated the single software bridge with RX drops, whereas archived `S-N50-demand-L0.5` completes cleanly with **`0` RX drops**, `1,362.3 kbps/node`, `14.12 MiB` peak `VmHWM` (`9.41 MiB` steady `VmRSS`), `63` open FDs, and `6.77 ms` p50 / `58.1 ms` max `sec_tick`.
- **Asymmetric cut safety (`G7`):** Under a 20 s unidirectional `O -> Y` drop on `C-N10` and `C-N20`, victim `Y` never lost `O`'s LSA across `195 + 186 = 381` polls, and remote observer `link_down` detection under `demand` matched `blind` (`2,107 ms` vs `2,121 ms` at `N = 10`; `2,042 ms` vs `2,043 ms` at `N = 20`).
- **Quota observation (`v0.6.0` input):** Under `demand` at `N = 32`, probes (`~379 kbps` inner, `~427 kbps` WireGuard outer) account for `~60%` of total per-node TX (`629.6 kbps` inner), crossing Section 5.2 trigger 9 (`>= 60%`) and motivating adaptive probing as a `v0.6.0` work item.
