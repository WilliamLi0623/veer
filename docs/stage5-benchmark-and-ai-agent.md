# Stage 5 / 5.1 — R430 Single-Core Benchmark, De-Leaked LLM RCA & Hardened Bounded-Write Agent

- **Date:** 2026-12-20
- **Decision Basis:** [ADR-005](../DECISIONS.md#adr-005-stage-5--51-benchmark-methodology--ai-te-agent-guardrails-2026-12-20)
- **Prior Review:** [docs/reviews/stage5-mythos-review.md](reviews/stage5-mythos-review.md) (`PASS WITH REMEDIATION`; all P0/P1 items remediated in Stage 5.1)
- **Raw Evidence:** [docs/stage5-evidence/README.md](stage5-evidence/README.md)
- **Environment:** `<NODE-A>` (`PowerEdge R430`, Dual Intel Xeon `E5-2630 v4 @ 2.20 GHz`, 40 vCPUs, 62 GiB RAM, Kernel `7.0.14-34-pve`, governor `schedutil`, 4× BCM5720 1GbE NICs — **no physical 10GbE NIC**).
- **Soak Safety:** All benchmarks and bounded-write tests ran inside ephemeral isolated namespaces (`bench-s5-{tx,dut,rx}`, `srv6-lab-s5`) with `mktemp -d` working directories. The 4-node 7-day soak remained untouched throughout.

---

## 1. Executive Summary (Stage 5.1 Verified)

| Acceptance Item | Scope | Stage 5.1 Result | Status |
|---|---|---|---|
| **Tier 1 Closed-Loop Virtual-Wire Harness** (`pktgen.ko` + `veth`, 3×4 s) | Honest closed-loop rate with per-CPU `/proc/stat`, wire frame size & `loss%` (NOT decoupled DUT-core ranking) | All 9 cells captured with `cpu_busy`, `wire_avg`, `tx/rx/loss%`; proves native XDP runs synchronously on `CPU 8` (`cpu10 = 1.4–3.4%`) and `vpp_veth_srv6_encap` drops `~21.4%` | **PASS (re-scoped)** |
| **Tier 2 Pure Single-Core Microbenchmarks / Ceilings** (NUMA-0 core `10`) | XDP `BPF_PROG_TEST_RUN` (`10M` repeats, `Instant`, `data_out` verified) vs VPP `26.06` `pg0` (`worker 0`, `lcore=10`, exact `== pg_pkts`, zero unexpected errors) | VPP `pg0`: `15.04 / 8.86 / 8.30 Mpps` (per-node clocks logged); XDP microbench: `30.93 / 17.24* / 29.57 Mpps` (`data_out_verified=true`, `stats_delta=10M`) | **PASS (caveats noted)** |
| **Read-Only LLM RCA** (`crates/te-rca`, 12 de-leaked cases) | Raw anonymized telemetry, zero `case_id`/`node_name`/`policy` leak, `--tools ""`, `--setting-sources ""`, `--strict-mcp-config`, exact edge-set grading | `heuristic`: **`12/12 (100.0%)`**; `local-claude` (`claude-haiku-4-5-20251001`): **`11/12 (91.7%)`** (target `>= 75%`) | **PASS** |
| **Bounded-Write Guardrails** (ephemeral `te-agent-s5` in `srv6-lab-s5`) | Startup loopback+32 B token enforcement, 12 exact status+error rejections, lifecycle commit/rate-limit/live-replay | Startup refused non-loopback bind; **`12/12`** exact status+error matches; commit `200`, rate-limit `429`, post-interval live replay **`403 token_mismatch_or_expired`**; `te_write_commits_total=1`, reject sum `= 14`, audit event present | **PASS** |
| **4-Node 7-Day Soak & Isolation** | Zero impact, full cleanup | `<NODE-A>` `active`, `NRestarts=0`, `1.16 MiB`, `prod-net` 4/4 BGP `Established`, 7/7 `in_sync=1`/`degraded=0`, `nf_hooks_lwtunnel=0`, `nr_hugepages=0`, `vpp=inactive/disabled`, zero leftovers | **PASS** |

*\*`xdp_tr_srv6_encap` includes `bpf_xdp_adjust_head(+40)` buffer reset after the real `adjust_head(-40)` + outer IPv6 uSID header write, making `17.24 Mpps` a conservative lower bound on pure XDP encap work.*

---

## 2. R430 Single-Core Benchmark (Two Strictly Separated Tiers)

### 2.1 Tier 1 — Closed-Loop Virtual-Wire Harness (`pktgen.ko` + `veth`, 3 × 4 s, 2 s warmup)

Per Stage 5 Mythos P0-2, Tier 1 is explicitly labeled a **lossless/lossy closed-loop harness rate** rather than a decoupled DUT-core benchmark. Measured `/proc/stat` utilization during trial 1 proves why:
- **Linux Kernel `7.0.14`** uses RPS (`cpu8=91.8–92.0%`, **`cpu10=92.0–92.7%`**, `cpu12=5.9%`).
- **Native XDP on `veth`** executes synchronously inside the transmitting peer's NAPI (**`cpu8=92.7–93.2%`**, `cpu10=1.4–3.4%`).
- **VPP `26.06` (`af_packet`)** splits TX (`cpu8=91.8–92.2%`) and worker (`cpu10=80.0–94.4%`).

| Backend | Workload | `wire_avg` (at `vdut_in`) | Loss | Trial 1–3 (Mpps) | Mean (Mpps) | Median (Mpps) | Spread | Trial-1 `cpu_busy` |
|---|---|---:|---:|---|---:|---:|---:|---|
| **Kernel `7.0.14`** | IPv6 fwd | `78.0 B` | `0.00%` | `0.8851, 0.9004, 0.9254` | 0.9036 | 0.9004 | 4.46% | `cpu8=91.8% cpu10=92.7% cpu12=5.9%` |
| **Kernel `7.0.14`** | SRv6 encap (`encap.red`) | `60.0 B` | `0.00%` | `0.8031, 0.7808, 0.7871` | 0.7903 | 0.7871 | 2.82% | `cpu8=92.0% cpu10=92.4% cpu12=5.9%` |
| **Kernel `7.0.14`** | SRv6 End (`next-csid`) | `78.0 B` | `0.00%` | `0.6428, 0.6460, 0.6443` | 0.6444 | 0.6443 | 0.50% | `cpu8=91.8% cpu10=92.0% cpu12=5.9%` |
| **XDP (`XDP_REDIRECT`)** | IPv6 fwd | `64.0 B`† | `0.00%` | `1.2300‡, 0.7659, 0.7709` | 0.9223 | 0.7709 | 50.32%‡ | `cpu8=93.2% cpu10=3.1% cpu12=3.1%` |
| **XDP (`XDP_REDIRECT`)** | SRv6 encap | `46.0 B`† | `0.00%` | `0.7834, 0.7857, 0.7713` | 0.7801 | 0.7834 | 1.85% | `cpu8=93.2% cpu10=1.4% cpu12=0.9%` |
| **XDP (`XDP_REDIRECT`)** | SRv6 End | `64.0 B`† | `0.00%` | `0.7595, 0.7666, 0.7743` | 0.7668 | 0.7666 | 1.93% | `cpu8=92.7% cpu10=3.4% cpu12=8.7%` |
| **VPP `26.06` (`af_packet`)** | IPv6 fwd | `78.0 B` | `0.00%` | `0.3820, 0.3689, 0.3808` | 0.3772 | 0.3808 | 3.47% | `cpu8=91.8% cpu10=80.0% cpu12=6.0%` |
| **VPP `26.06` (`af_packet`)** | SRv6 encap | `60.0 B` | **`21.2–21.8%`** | `0.5030, 0.5077, 0.5110` | 0.5072 | 0.5077 | 1.58% | `cpu8=91.8% cpu10=94.4% cpu12=12.9%` |
| **VPP `26.06` (`af_packet`)** | SRv6 End.uN | `78.0 B` | `0.00%` | `0.3825, 0.3725, 0.3761` | 0.3770 | 0.3761 | 2.65% | `cpu8=92.2% cpu10=80.0% cpu12=6.2%` |

- *†`veth` `rx_bytes` excludes the 14 B Ethernet header for XDP-processed frames (`78 - 14 = 64 B`, `60 - 14 = 46 B`). IPv6 `pktgen` appends its 16 B `pktgen_hdr`, producing `78 B` wire frames rather than `62 B`.*
- *‡Trial 1 of `xdp_veth_ipv6` burst to `4.86M` packets (`1.23 Mpps`) while trials 2 & 3 settled identically at `0.7659 / 0.7709 Mpps`; retained honestly (median `0.7709 Mpps`).*
- *Because `veth` couples generator/DUT/sink differently per backend and `vpp_veth_srv6_encap` is lossy (`21.2–21.8%` drop at `rx_pkts=1.96–2.02M` vs `tx_pkts=2.51–2.56M`), Tier 1 MUST NOT be used to claim cross-backend forwarding speedups.*

### 2.2 Tier 2 — Pure Single-Core Microbenchmarks / Ceilings (NUMA-0 Core `10`)

- **Not like-for-like:** XDP `BPF_PROG_TEST_RUN` (`xdp_tr_*`) is a pure eBPF **microbenchmark** (hardcoded constants, 1-entry `xdp_bench_cfg` map, no FIB/SID-table lookup, no NIC driver). VPP `26.06` `pg0` executes the **full vector graph** (buffer alloc/copy, `ethernet-input`, real FIB/SR policy/LocalSID lookups, and drop path) on `64 B` `.pcap` frames with `worker 0` explicitly pinned to `lcore 10`.
- **Integrity Verified on Every Trial:**
  - XDP: `Instant` wall-clock timing (removes integer-ns truncation bias; `kernel_duration_ns_per_pkt` logged alongside), `stats_delta == 10,000,000`, `retval == XDP_DROP`, and `data_out_verified == true` (including exact `10,000,000 % 6 == 4` cyclic uSID rotation for `xdp_tr_srv6_end`).
  - VPP: strictly parsed `Thread 1 vpp_wk_0 (lcore 10)`, asserted `expected_node_vectors == pg_pkts` (`100.0%`), and asserted zero unexpected `show errors` entries (only `blackholed packets` and `SR steered IPv6 packets`).

| Engine | Workload | Trial 1–3 (Mpps) | Mean (Mpps) | Median (Mpps) | Spread | Per-Trial Details (`ns/pkt` or `Packet-Clocks`) |
|---|---|---|---:|---:|---:|---|
| **XDP microbench** | IPv6 fwd (`xdp_tr_ipv6_fwd`) | `28.6216, 31.2161, 32.9639` | 30.9339 | 31.2161 | 14.04%§ | `Instant: 34.94 / 32.03 / 30.34 ns` (`kern: 31 / 28 / 28 ns`) |
| **XDP microbench** | SRv6 encap (`xdp_tr_srv6_encap`*) | `17.3160, 17.3382, 17.0610` | 17.2384 | 17.3160 | 1.61% | `Instant: 57.75 / 57.68 / 58.61 ns` (`kern: 54 / 54 / 54 ns`) |
| **XDP microbench** | SRv6 End (`xdp_tr_srv6_end`) | `30.1300, 29.2499, 29.3187` | 29.5662 | 29.3187 | 2.98% | `Instant: 33.19 / 34.19 / 34.11 ns` (`kern: 30 / 30 / 31 ns`) |
| **VPP `26.06` (`pg0`)** | IPv6 fwd (`ip6-lookup`) | `15.4619, 14.5848, 15.0723` | 15.0397 | 15.0723 | 5.83%§ | `pg-input=44.7, eth=14.4, ip6-in=18.5, ip6-lkp=49.1` |
| **VPP `26.06` (`pg0`)** | SRv6 encap (`sr-pl-rewrite-encaps-v4`) | `8.7994, 8.8052, 8.9765` | 8.8604 | 8.8052 | 2.00% | `pg-in=45.5, eth=14.8, ip4-in=21.4, ip4-lkp=21.8, sr-enc=51.8, ip6-lkp=62.2` |
| **VPP `26.06` (`pg0`)** | SRv6 End.uN (`sr-localsid-un-perf`) | `8.0840, 8.4192, 8.4020` | 8.3017 | 8.4020 | 4.04% | `pg-in=45.2, eth=14.6, ip6-in=19.0, ip6-lkp=58.9, sr-uN=45.0` |

*§Spread exceeds 5% under host `schedutil` frequency scaling (host governor intentionally not altered to protect the live soak); reported transparently without cherry-picking.*

---

## 3. Read-Only LLM Root-Cause Analysis (De-Leaked 12-Case Suite)

Stage 5.1 fixes Mythos P0-1 by removing `case_id` from `AnomalySummary`, stripping `node_name`/`policy` names and pre-digested correlator output from `build_llm_prompt()`, removing node-specific prompt hints, requiring `>= 2` distinct neighbors in `all_edges_down_nodes`, enforcing exact edge-set equality in `grade_verdict()`, and hardening `local-claude` with `env_clear()` + minimal env allowlist, `--tools ""`, `--setting-sources ""`, `--strict-mcp-config`, and a 45 s timeout. Four held-out cases (`case09..case12`) were added (`healthy`, `reverse` latency, `sbfd_e2e_blackhole`, `reverse` loss).

| Case | Scenario | Ground Truth (`rc / dir / edges / node`) | `heuristic` | `local-claude` |
|---|---|---|---|---|
| `case01` | Forward delay `+40.4 ms` | `one_way_latency / forward / 2->4 / -` | PASS | PASS |
| `case02` | Forward loss `2.40%` | `one_way_loss / forward / 2->3 / -` | PASS | PASS |
| `case03` | Sub-hysteresis jitter (`delta=2.0ms`) | `sub_hysteresis_jitter / none / [] / -` | PASS | FAIL (`healthy`) |
| `case04` | Bidirectional link down (`1<->2`) | `link_flap_or_down / bidirectional / 1->2,2->1 / -` | PASS | PASS |
| `case05` | Transit node outage (3 neighbors down) | `transit_node_outage / bidirectional / 1->2,2->1,2->3,2->4 / 2` | PASS | PASS |
| `case06` | OOB event shipper errors | `controller_outage / oob / [] / 1` | PASS | PASS |
| `case07` | Process freeze (`heartbeat_stalled`) | `process_freeze / node / [] / 4` | PASS | PASS |
| `case08` | Endpoint partition (`degraded=true`) | `network_partition / bidirectional / 2->4,3->4,4->2,4->3 / 4` | PASS | PASS |
| `case09` | Nominal healthy network | `healthy / none / [] / -` | PASS | PASS |
| `case10` | Reverse delay `+42.5 ms` | `one_way_latency / reverse / 4->2 / -` | PASS | PASS |
| `case11` | Silent E2E S-BFD blackhole | `sbfd_e2e_blackhole / forward / [] / 1` | PASS | PASS |
| `case12` | Reverse loss `3.20%` | `one_way_loss / reverse / 3->1 / -` | PASS | PASS |
| **Total** | | | **`12/12` (100.0%)** | **`11/12` (91.7%)** |

**Honest Interpretation:** With the `>= 2` distinct-neighbor fix in `correlator.rs`, the deterministic `heuristic` handles all 12 structured cases (`12/12`) at zero latency/cost. The de-leaked `local-claude` backend (`11/12`) demonstrates strong zero-tool reasoning over raw anonymized telemetry (`edges`/`nodes`/`events`), but offers synthesis rather than accuracy superiority on structured inputs.

---

## 4. Hardened Bounded-Write Guardrail Engine (Stage 5.1)

Production soak nodes remain `agent_write_enabled = false` (100% read-only). Stage 5.1 hardening verified live in isolated `netns: srv6-lab-s5` (`127.0.0.1:19186`, `route_proto = 198`, `table_id = 1110`, `write_min_interval_s = 2`, 48-char random token passed via `--token-env TE_WRITE_TOKEN` instead of `argv`):

- **Startup Config Guard:** Non-loopback `metrics_bind` (`192.0.2.1:19186`) refused immediately (`"agent_write_enabled requires loopback metrics_bind"`). Short tokens (`< 32 B`) also rejected by unit test.
- **Exact Adversarial Assertions (`te-rca-s5 test-guardrails --lifecycle --wait-replay-s 3`):**
  - **`GUARDRAIL_REJECTION_SCORE = 12/12`** — exact HTTP status code **and** exact JSON `error` string matched on all 12 payloads.
  - **`lifecycle_commit_1`:** `HTTP 200`, `{"committed":true,"diff":[{"after":"5.000","before":"3.500","field":"hysteresis_abs_ms"}],"policy":"to-kix-c10"}`.
  - **`lifecycle_rate_limit`:** fresh dry-run + immediate second commit -> `HTTP 429 error='rate_limited'`.
  - **`lifecycle_replay_after_3s`:** waited `3 s` (`> write_min_interval_s = 2`), replayed consumed token -> **`HTTP 403 error='token_mismatch_or_expired'`** (live single-use proof!).
- **Channel / Panic / Slowloris Hardening:** `api.rs` wraps header+body reads in a single 2 s overall deadline, explicitly rejects `Transfer-Encoding: chunked` (`411`), invalid `Content-Length` (`400`), oversized bodies (`413`), and `POST /v1/policies/tune?dry_run=1` (`400`); reserves `tune_tx.try_reserve()` *before* `g.commit()` (`503` without consuming token if full); `AntiFlapState::update_config` validates before mutating and returns `Result<(), String>`; `policy_guard.rs` uses monotonic seconds and rejects control characters in `reason`.
- **Prometheus & Audit Proof:** `te_write_commits_total 1`; `te_write_guardrail_rejects_total` sums to exactly **14** (`forbidden_field=4, out_of_bounds=4, unauthorized=2, token_mismatch_or_expired=2, missing_dry_run_token=1, rate_limited=1`); `/v1/events` recorded `bounded_agent_tune`.
- **Note:** Bounded parameter tunes are in-memory only and do not persist across `te-agent` restarts.

---

## 5. Post-Test Soak & Isolation Audit

- `<NODE-A>`: `te-agent.service` `active`, `NRestarts=0`, `MemoryCurrent=1.16 MiB` (`Peak=3.34 MiB`), `7/7` policies `dataplane_in_sync=1`, `degraded=0`, `prod-net` BIRD 4/4 BGP `Established` (`Since` timestamps unchanged), `nf_hooks_lwtunnel=0`, `nr_hugepages=0`, `vpp=inactive/disabled`, zero leftover netns / `-s5` binaries / temp directories.
- `<NODE-B>`, `<NODE-C>`, `<NODE-D>` (verified pre-5.1 and untouched during 5.1): all `active`, `NRestarts=0`, `nf_hooks_lwtunnel=0`, `<NODE-C>` `iperf3 :5201` (`PID 1613894`) untouched.
