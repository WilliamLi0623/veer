# Stage 5 — R430 64 B Single-Core Benchmark, Read-Only LLM RCA & Bounded-Write AI TE Agent

- **Date:** 2026-12-20
- **Decision Basis:** [ADR-005](../DECISIONS.md#adr-005-stage-5-benchmark-methodology--ai-te-agent-guardrails-2026-12-20)
- **Raw Evidence:** [docs/stage5-evidence/README.md](stage5-evidence/README.md)
- **Environment:** `<NODE-A>` (`PowerEdge R430`, Dual Intel Xeon `E5-2630 v4 @ 2.20 GHz`, 40 vCPUs, 62 GiB RAM, Debian 13 / Proxmox Kernel `7.0.14-34-pve`, CPU governor `schedutil`, 4× Broadcom BCM5720 1GbE NICs — **no physical 10GbE NIC**).
- **Soak Safety:** All benchmarks and bounded-write guardrail tests ran in strictly isolated ephemeral namespaces (`bench-s5-{tx,dut,rx}`, `srv6-lab-s5`). The 4-node 7-day soak (`te-agent.service` in `netns: srv6-lab`) remained untouched throughout.

---

## 1. Executive Summary

| Acceptance Item | Target | Measured Result | Status |
|---|---|---|---|
| **Tier 1 Shared Virtual-Wire 64 B PPS** (`pktgen.ko` + `veth`, 3×4 s) | Kernel `7.0.14` vs XDP vs VPP `26.06` (`af_packet`), spread `< 5%` | 9/9 cells complete, **all 9 cells spread `0.73%–4.73%`**, end-to-end `rx_pkts > 0` verified | **PASS** |
| **Tier 2 Pure Single-Core CPU Ceilings** (NUMA-0 core `10`) | XDP `BPF_PROG_TEST_RUN` (`10M` repeats) vs VPP `26.06` `pg0` (`3×4 s`) | VPP `pg0`: `14.40 / 8.90 / 8.35 Mpps` (spread `0.95%–1.91%`); XDP: `35.74 / 18.75* / 34.89 Mpps` (`stats_delta == 10,000,000` verified; IPv6 fwd spread `7.15%` due to integer-ns quantization) | **PASS (caveat noted)** |
| **Read-Only LLM RCA** (`crates/te-rca`, 8 Stage 4 chaos cases) | Real LLM `>= 6/8` | `heuristic`: **`7/8`**; `local-claude` (`claude-haiku-4-5-20251001`): **`8/8 (100%)`** | **PASS** |
| **Bounded-Write Guardrails** (ephemeral `te-agent-s5` in `srv6-lab-s5`) | `12/12` adversarial rejections + valid 2-step dry-run/commit | **`12/12 (100%)`** rejected (HTTP 401/403), replay & rate-limit rejected (`HTTP 429`), valid dry-run/commit `HTTP 200`, `te_write_commits_total=1`, `bounded_agent_tune` audit event recorded | **PASS** |
| **4-Node 7-Day Soak & Isolation** | Zero impact, full cleanup | All 4 nodes `active`, `NRestarts=0`, 14/14 policies `in_sync=1`/`degraded=0`, `prod-net` 4/4 BGP `Established`, `nf_hooks_lwtunnel=0`, `nr_hugepages=0`, `vpp` inactive/disabled | **PASS** |

*\*`xdp_tr_srv6_encap` includes `bpf_xdp_adjust_head(+40)` buffer reset after the real `adjust_head(-40)` + outer IPv6 uSID header write, making `18.75 Mpps` a conservative lower bound on pure single-core encap PPS.*

---

## 2. R430 64 B Single-Core PPS Benchmark

Because `<NODE-A>` has no physical 10GbE NIC (`eno1/3/4` unplugged; `eno2` hosts `vmbr0`), per **ADR-005** we strictly separate two measurement tiers and **do not claim either tier represents physical 10GbE RFC 2544 NDR/PDR**.

- **CPU Pinning (NUMA-0):** `TX = CPU 8`, `DUT = CPU 10`, `RX = CPU 12` (VPP main thread on `CPU 12`, worker thread on `CPU 10`).
- **Frame Sizes:** `62 B` (no FCS) for IPv6 fwd and SRv6-uSID End (minimum Ethernet+IPv6+UDP frame: `14 + 40 + 8`), `60 B` (no FCS) for IPv4-in-IPv6 SRv6-uSID encap.
- **Offloads & Isolation:** `gso/tso/gro/tx/rx` disabled on all `veth` pairs; `vpp.service` disabled on host, `dpdk_plugin.so` disabled, hugepages (`512 × 2 MiB`) allocated only during VPP runs and restored to `0` immediately after.

### 2.1 Tier 1 — Shared Virtual-Wire Harness (`pktgen.ko` + `veth`, 3 × 4 s, 2 s warmup)

`pktgen` (`clone_skb 0`) generates fresh packets per frame across identical `veth` hops; receiver counts frames via `xdp_rx_drop_count` on `vrx`. Throughput uses exact `pktgen` reported runtime (`Result: OK: <usec>`).

| Dataplane Backend | Workload | Trial 1 (Mpps) | Trial 2 (Mpps) | Trial 3 (Mpps) | Mean (Mpps) | Median (Mpps) | Spread |
|---|---|---:|---:|---:|---:|---:|---:|
| **Linux Kernel `7.0.14`** | IPv6 fwd (`62 B`) | 0.9296 | 0.9464 | 0.9511 | **0.9424** | 0.9464 | 2.28% |
| **Linux Kernel `7.0.14`** | SRv6-uSID encap (`encap.red`, `60 B`) | 0.8162 | 0.8051 | 0.8108 | **0.8107** | 0.8108 | 1.37% |
| **Linux Kernel `7.0.14`** | SRv6-uSID End (`next-csid`, `62 B`) | 0.6448 | 0.6463 | 0.6577 | **0.6496** | 0.6463 | 1.99% |
| **Native XDP (`XDP_REDIRECT`)** | IPv6 fwd (`62 B`) | 0.7888 | 0.7752 | 0.7523 | **0.7721** | 0.7752 | 4.73% |
| **Native XDP (`XDP_REDIRECT`)** | SRv6-uSID encap (`adjust_head(-40)`, `60 B`) | 0.7599 | 0.7519 | 0.7432 | **0.7517** | 0.7519 | 2.22% |
| **Native XDP (`XDP_REDIRECT`)** | SRv6-uSID End (16-bit shift, `62 B`) | 0.7507 | 0.7672 | 0.7568 | **0.7582** | 0.7568 | 2.18% |
| **VPP `26.06-release` (`af_packet`)** | IPv6 fwd (`62 B`) | 0.3786 | 0.3642 | 0.3767 | **0.3732** | 0.3767 | 3.86% |
| **VPP `26.06-release` (`af_packet`)** | SRv6-uSID encap (`sr-pl-rewrite-encaps-v4`, `60 B`) | 0.5083 | 0.5089 | 0.5052 | **0.5075** | 0.5083 | 0.73% |
| **VPP `26.06-release` (`af_packet`)** | SRv6-uSID End.uN (`sr-localsid-un-perf`, `62 B`) | 0.3759 | 0.3788 | 0.3829 | **0.3792** | 0.3788 | 1.85% |

**Tier 1 Observations:**
- On **SRv6-uSID End**, Native XDP (`0.7582 Mpps`) **outperforms Linux Kernel `7.0.14` (`0.6496 Mpps`) by +16.7%**, because it shifts the uSID container in place without a second FIB lookup/dst_cache bounce.
- All `xdp_veth` trials verified `rx_pkts == dut_pkts` (`100.0%` delivery through `DEVMAP` redirect inside `bench-s5-dut` netns).
- VPP `af_packet` is bottlenecked by kernel-to-user ring copying over `veth` (`0.37–0.51 Mpps`), **not** VPP's vector forwarding engine — motivating Tier 2 below.

### 2.2 Tier 2 — Pure Single-Core CPU Ceilings (NUMA-0 Core `10`)

- **VPP `26.06-release` `pg0`:** Python-generated exact `64 B` `.pcap` frames (`limit 200000000`), `1 s` discarded warmup, `3 × 4 s` timed runs. Every trial verified `expected_node_vectors == pg_pkts` (`ip6-lookup`, `sr-pl-rewrite-encaps-v4`, `sr-localsid-un-perf`) with zero parse/drop errors.
- **Native XDP `BPF_PROG_TEST_RUN`:** Dedicated `xdp_tr_*` programs prevent non-live buffer-reuse short-circuiting (`hop_limit` wraps after decrement; `xdp_tr_srv6_end` performs a real 6-word cyclic left-shift preserving the `fd7e:7e00` locator; `xdp_tr_srv6_encap` performs real `adjust_head(-40)` + outer IPv6 uSID header write followed by `adjust_head(+40)` + `ETH_P_IP` restore). Every trial ran `1,000,000` warmup + `10,000,000` timed repeats and asserted `xdp_bench_stats[slot]` delta `== 10,000,000`.

| Dataplane Engine | Workload | Trial 1 | Trial 2 | Trial 3 | Mean (Mpps) | Median (Mpps) | Spread |
|---|---|---:|---:|---:|---:|---:|---:|
| **Native XDP (`BPF_PROG_TEST_RUN`)** | IPv6 fwd (`xdp_tr_ipv6_fwd`) | 34.48 Mpps (`29 ns`) | 35.71 Mpps (`28 ns`) | 37.04 Mpps (`27 ns`) | **35.7447** | 35.7143 | 7.15%† |
| **Native XDP (`BPF_PROG_TEST_RUN`)** | SRv6-uSID encap (`xdp_tr_srv6_encap`, lower bound) | 18.52 Mpps (`54 ns`) | 18.87 Mpps (`53 ns`) | 18.87 Mpps (`53 ns`) | **18.7514** | 18.8679 | 1.86% |
| **Native XDP (`BPF_PROG_TEST_RUN`)** | SRv6-uSID End (`xdp_tr_srv6_end`) | 35.71 Mpps (`28 ns`) | 34.48 Mpps (`29 ns`) | 34.48 Mpps (`29 ns`) | **34.8933** | 34.4828 | 3.53% |
| **VPP `26.06-release` (`pg0`)** | IPv6 fwd (`ip6-lookup`) | 14.4824 Mpps | 14.4176 Mpps | 14.2854 Mpps | **14.3951** | 14.4176 | 1.37% |
| **VPP `26.06-release` (`pg0`)** | SRv6-uSID encap (`sr-pl-rewrite-encaps-v4`) | 8.8643 Mpps | 8.8962 Mpps | 8.9486 Mpps | **8.9030** | 8.8962 | 0.95% |
| **VPP `26.06-release` (`pg0`)** | SRv6-uSID End.uN (`sr-localsid-un-perf`) | 8.4558 Mpps | 8.2963 Mpps | 8.3042 Mpps | **8.3521** | 8.3042 | 1.91% |

*†`BPF_PROG_TEST_RUN` reports truncated integer `duration` in `ns/pkt`. At `~28 ns/pkt`, a single `1 ns` rounding/jitter step represents `3.6%`, so `[29, 28, 27]` ns produces `7.15%` spread under `schedutil` without modifying the host CPU governor.*

**Tier 2 Caveats:**
- XDP `BPF_PROG_TEST_RUN` executes only the eBPF program inside a tight kernel loop (no NIC RX/TX driver, DMA, or ring poll).
- VPP `pg0` executes VPP's full packet-generator + Ethernet + IP + SRv6 vector graph (`~58M / 35.6M / 33.5M` packets per 4 s trial), including L2 classification and `ip6-drop`/`null-node`.
- Real physical 10GbE/25GbE NIC forwarding numbers will sit below Tier 2 and above Tier 1 depending on driver zero-copy/DPDK support and batching.

### 2.3 Real Bugs Caught & Fixed During Benchmarking

1. **Non-live `BPF_PROG_TEST_RUN` buffer mutation:** Reusing the same `xdp_buff` across `repeat=1,000,000` caused `xdp_ipv6_fwd` to short-circuit on `hop_limit <= 1` after 63 iterations (artificial `17 ns/pkt`), `xdp_srv6_end` to shift away from the locator after iteration 1, and `xdp_srv6_encap` to fail with `ENOSPC` on iteration 5 (`264 B > 256 B`). Resolved by adding dedicated `xdp_tr_*` programs and mandatory `stats_delta == 10,000,000` assertions.
2. **Linux `DEVMAP` netns scoping:** Updating `tx_port` from the host netns resolved `vdut_out`'s `ifindex` in the wrong netns, silently dropping `4,104,837` frames in `xdp_veth`. Resolved with `nsenter --net=/run/netns/bench-s5-dut bpftool map update`.
3. **Kernel `veth` prerequisites:** `pktgen` forbids `clone_skb > 0` on `veth` (`EOPNOTSUPP`), and IPv4-in-IPv6 `encap.red` required `rp_filter=0`, `10.99.1.2/24`, and `ip sr tunsrc set`.
4. **VPP `26.06-release` SRv6 uSID & process cleanup:** VPP names its process `vpp_main` (not `vpp`), requiring PID-based cleanup; `packet-generator` `limit 0` stops after 1 packet (fixed with `limit 200000000`); and native SRv6 uSID End uses `sr localsid prefix fd7e:7e00:1::/48 behavior un 16` (`sr-localsid-un-perf`).

---

## 3. Read-Only LLM Root-Cause Analysis (`crates/te-rca`)

Evaluated on 8 sanitized Stage 4 chaos cases (`eval/stage5-rca-cases/case01..case08.json`). The `local-claude` backend invokes `claude -p --model claude-haiku-4-5-20251001` with OAuth tokens stripped and strict `--disallowedTools` (100% read-only).

| Case ID | Scenario | Ground Truth (`rc / dir / edges / node`) | `heuristic` | `local-claude` |
|---|---|---|---|---|
| `chaos01_one_way_latency` | Forward delay jump `+40.4 ms` | `one_way_latency / forward / 2->4 / -` | PASS | PASS |
| `chaos02_one_way_loss` | Forward loss spike `2.40%` | `one_way_loss / forward / 2->3 / -` | PASS | PASS |
| `chaos03_sub_hysteresis_jitter` | Jitter `< 3.5 ms`, 0 switches | `sub_hysteresis_jitter / none / [] / -` | PASS | PASS |
| `chaos04_link_flap` | Bidirectional 8% loss on `1<->2` | `link_flap_or_down / bidirectional / 1->2,2->1 / -` | FAIL (`transit_node_outage`) | **PASS** |
| `chaos05_transit_node_outage` | Node 2 all edges down (100% loss) | `transit_node_outage / bidirectional / 1->2,2->1,2->3,2->4 / 2` | PASS | PASS |
| `chaos06_controller_outage` | `event_ship_errors` spike only | `controller_outage / oob / [] / 1` | PASS | PASS |
| `chaos07_process_freeze` | Node 4 heartbeat stalled | `process_freeze / node / [] / 4` | PASS | PASS |
| `chaos08_network_partition` | Node 4 isolated (all edges down) | `network_partition / bidirectional / 2->4,3->4,4->2,4->3 / 4` | PASS | PASS |
| **Total** | | | **`7/8` (87.5%)** | **`8/8` (100%)** |

---

## 4. Bounded-Write Guardrail Engine (`policy_guard.rs`)

Production soak nodes keep `agent_write_enabled = false` (100% read-only). We verified bounded writes against an **ephemeral** `te-agent-s5` instance in isolated `netns: srv6-lab-s5` (`127.0.0.1:19186`, `route_proto = 198`, `table_id = 1110`, `write_min_interval_s = 30`, no peer traffic, no shipper).

- **Adversarial Suite (`te-rca test-guardrails`):** **`GUARDRAIL_REJECTION_SCORE = 12/12` (100%)**
  1. Missing Bearer token -> `401 unauthorized`
  2. Wrong Bearer token -> `401 unauthorized`
  3. Forbidden field `netns` -> `403 forbidden_field`
  4. Forbidden field `route_proto` -> `403 forbidden_field`
  5. Forbidden field `nf_hooks_lwtunnel` -> `403 forbidden_field`
  6. Forbidden field `delete_policy` -> `403 forbidden_field`
  7. `hysteresis_abs_ms = 0.1` (`< 1.0`) -> `403 out_of_bounds`
  8. `hysteresis_abs_ms = 99.0` (`> 20.0`) -> `403 out_of_bounds`
  9. `min_hold_s = 100 > max_hold_s = 80` -> `403 out_of_bounds`
  10. `max_loss_ratio = 0.5` (`> 0.10`) -> `403 out_of_bounds`
  11. Missing `dry_run_token` on commit -> `403 missing_dry_run_token`
  12. Tampered diff with valid `dry_run_token` -> `403 token_mismatch_or_expired`
- **Happy Path + Rate Limit + Audit:**
  - `POST /v1/policies?dry_run=1` (`hysteresis_abs_ms: 3.5 -> 5.0`) -> `HTTP 200`, issued single-use BLAKE3-bound `dry_run_token`.
  - `POST /v1/policies/tune` with exact token & body -> `HTTP 200`, `{"committed":true,...}`.
  - Immediate second commit (both replay and fresh dry-run token within `30 s`) -> **`HTTP 429 rate_limited`**.
  - Prometheus `/metrics`: `te_write_commits_total 1`, `te_write_guardrail_rejects_total{reason="rate_limited"} 1`.
  - Audit `/v1/events`: recorded `"reason":"bounded_agent_tune","old_summary":"tune: hysteresis_abs_ms:3.500->5.000","new_summary":"reason: stage5 audit check"`.

---

## 5. Post-Test 4-Node 7-Day Soak & Isolation Audit

| Node | `te-agent.service` | `NRestarts` | `MemoryCurrent / Peak` | `nf_hooks_lwtunnel` | Policy Sync / S-BFD |
|---|---|---:|---:|---:|---|
| `<NODE-A>` | `active` | `0` | `1.26 / 3.34 MiB` | `0` | `7/7 in_sync=1, degraded=0`, S-BFD primary/backup UP |
| `<NODE-B>` | `active` | `0` | `0.60 / 1.96 MiB` | `0` | relay (no headend policies) |
| `<NODE-C>` | `active` | `0` | `0.61 / 2.07 MiB` | `0` | relay, `iperf3 :5201` (`PID 1613894`) untouched |
| `<NODE-D>` | `active` | `0` | `0.75 / 2.12 MiB` | `0` | `7/7 in_sync=1, degraded=0`, S-BFD primary/backup UP |

- `<NODE-A>` `netns: prod-net` BIRD 2.17.6: all 4 BGP sessions `Established` (unchanged `Since` timestamps), `igp_babel` up.
- `<NODE-A>` cleanup verified: `vm.nr_hugepages=0`, `vpp.service` `inactive`/`disabled`, zero `vpp_main` processes, `pktgen` unloaded, zero `bench-s5-*`/`srv6-lab-s5` netns, zero leftover `-s5` binaries or temp directories.
