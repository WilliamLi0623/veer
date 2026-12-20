# Benchmarks and Failover Breakdown

> **Important scope note:** Our test server has **4× Broadcom BCM5720 1GbE NICs and no physical 10GbE NIC**. Every throughput figure below is either a **single-host `veth` harness** or a **single-core CPU microbenchmark**. None of these numbers are physical 10GbE line-rate or RFC 2544 NDR/PDR results.
>
> **Reproducibility & raw data note:**
> - **Directly reproducible from this repository:** `cargo test --workspace --locked` (103 unit tests, including 100-node CSPF & gauge micro-timings), `cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` (or `--release` locally), `veerctl verify-k1 --self-test`, and the `scripts/bench/bench-64b.sh` harness (requires Linux + optional VPP).
> - **Author-reported lab measurements (raw logs not archived in this repo):** Sections 2-5 Mpps tables, failover latency breakdown (`5 / 20 / 174 / 280.5 ms`), cloud throughput (`1.79 vs 1.73 Gbps`), hot eBPF update (`12 ms`), Prometheus cardinality (`789` series), and live RSS. Treat them as author-reported point-in-time lab notes, not independently verified benchmarks.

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
- **Control-plane & algorithmic scale (workspace `opt-level = "z"`; only `veer-cspf` and `blake3` overridden to `opt-level = 3`, keeping `veer-probe` at `"z"` to stay under the `2.0 MiB` `x86_64` `veerd` gate):**
  - 100-node `SingleSourceCache` CSPF: `99/99` reachable in **`32.3 µs` (`0.3 µs/policy`)** (author-reported `v0.1` run).
  - 100-node Gauge Fixing (`v0.2.2`): unpinning anchor node `0` inside the WLS relaxation loop and shifting connected nodes post-convergence reduces noisy 100-node mesh convergence from hitting the `400`-iteration cap to `~68` iterations on the sparse degree-8 mesh (`<= 100` iters and `<= 0.5 ms` potential accuracy asserted in unit test `unpinned_anchor_converges_fast_on_noisy_100_node_mesh`; `~12` iterations on a complete `K_100` mesh). Earlier `140.1 µs / 1 iter` figure applied only to identical consecutive ticks under `v0.1` `opt-level = 3` `te-probe`.
  - Synthetic 9-scenario clock harness (`cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` in CI; `--release` locally): **`12 / 222,240 (0.0054%)`** wrong route-seconds vs RTT/2 **`60,158 (27.1%)`**; max steady-state reading error **`0.27-2.17 ms`** (see [`docs/measurement.md`](measurement.md)).
  - Isolated 4-netns `te_sec_tick_duration_us{phase="total"}`: **`197 µs`** (author-reported `v0.1` run).
  - Flex-Algo + asymmetric TI-LFA verifier (`veerctl verify-k1`): 50/50 deterministic random asymmetric graphs (`9,954` failure cases checked: `9,952` direct/protected + `2` slot-budget-flagged unprotected, `0` simulation failures, `~1.66 s`). See [`docs/flex-algo-tilfa.md`](flex-algo-tilfa.md).
- **Daemon & eBPF footprint (`v0.2.2`, static `musl`):**
  - `veerd`: **`~1.98 MiB`** (`x86_64`, `2,073,968 B` / CI gate `<= 2,097,152 B`) / **`~1.57 MiB`** (`aarch64`). Earlier `v0.1` `te-agent` was `~1.66 MiB` (`x86_64`) / `~1.39 MiB` (`aarch64`) before Flex-Algo/TI-LFA, kernel WireGuard NAT traversal, and the RTT-gated clock/drift model were integrated.
  - `veerctl`: **`~0.85 MiB`** (`x86_64`, `895,824 B` / CI gate `<= 1,258,291 B`) / **`~0.74 MiB`** (`aarch64`).
  - Live RSS (author-reported `v0.1` lab measurement): `~1.4-1.6 MB` (`MemoryMax=30M`).
  - TCX BPF maps `bytes_memlock` (40 vCPU): **`152.3 KiB`** (`155,960 B`, down `-34.1%` from `231.1 KiB`); `oif_stats` `PERCPU_ARRAY`: `-43.9%`.
  - TCX all-empty feature-bitmap fast path (`config_map[3]`): `te_tc_classify_eth` **`82 ns` vs `104 ns` (`-21.2%`)**, `te_tc_classify_ip` **`82 ns` vs `121 ns` (`-32.2%`)**.
  - Hot TCX eBPF rule update: `~12 ms`, `0%` packet loss.
  - Prometheus cardinality (4 nodes, all edges exported): `789` series, `~30 kbps` at 15 s scrape interval.
