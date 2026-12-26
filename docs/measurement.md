# What veer measures (and what it doesn't)

## The fundamental constraint

Without synchronized clocks (PTP or GPS-disciplined oscillators), **absolute one-way delay is mathematically unidentifiable**.

Suppose node `u` sends a probe at local time $t_1$ and node `v` receives it at local time $t_2$. With a clock offset $\theta = \text{clock}_v - \text{clock}_u$, the raw measurement is:

$$m_{u \to v} = t_2 - t_1 = d_{u \to v} + \theta$$

In the reverse direction:

$$m_{v \to u} = d_{v \to u} - \theta$$

Adding the two eliminates $\theta$ and yields round-trip time:

$$m_{u \to v} + m_{v \to u} = d_{u \to v} + d_{v \to u} = \text{RTT}$$

Subtracting the two mixes clock offset and static path asymmetry into a single inseparable degree of freedom:

$$\frac{m_{u \to v} - m_{v \to u}}{2} = \frac{d_{u \to v} - d_{v \to u}}{2} + \theta$$

No software algorithm can separate $\theta$ from a **permanent** static asymmetry $(d_{u \to v} - d_{v \to u}) / 2$ without an external time reference. Any tool that claims to measure "true absolute one-way delay with unsynchronized clocks" is making an implicit assumption.

## veer's model: Baseline-Anchored Gauge Fixing

`veer` states its assumption explicitly and builds its routing math around quantities that remain invariant:

1. **Per-node rolling lower-envelope baseline (`BaselineWindow`):**
   - Each directed incoming edge records the minimum raw offset `rx_mono_raw_ns - tx_mono_raw_ns` together with its **exact sample timestamp** in 60-second buckets over a 24-hour rolling window (1440 buckets), eliminating the `30 s * relative_drift` bucket-quantization bias.
   - Once at least 4 buckets exist, a two-stage robust linear regression on the lower half of residuals estimates crystal frequency skew (clamped to `+-500 ppm`). A `3 ms` excursion gate holds sustained upward path steps out of the quiet fit; buckets older than 24 h are always evicted on every update, and an excursion persisting for the full 24 h horizon re-anchors cleanly so permanent shifts eventually converge.
   - Isolated single-sample downward glitches (`> 50 ms` below the envelope) are rejected unless confirmed by 3 consecutive samples.
2. **Stated baseline assumption:**
   - For each bidirectional live adjacency `(a, b)`, the quiet-period baseline is assumed symmetric, giving the relative clock-offset target:
     $$\Delta\hat{\theta}_{ab} = \frac{m_{a \to b} - m_{b \to a}}{2}$$
3. **RTT-gated `(offset, drift)` cluster gauge potentials (`solve_gauge_warm_at`):**
   - Each pair tracks a 24-hour rolling RTT floor (hourly minimum buckets seeded with the quiet baseline lower envelope) and minute-level smoothed jitter weight (`1 / smooth_jitter_ms^2`). Pairs within `3.0 ms` of their RTT floor and `<= 10%` short loss form the quiet subgraph.
   - Nodes connected to the anchor (`nodes[0]`) through quiet pairs are solved with a delta-form `i128`-anchored Jacobi-preconditioned Conjugate Gradient (PCG) solver (`1 µs` tolerance, avoiding 52-day `f64` ULP stalls) across all quiet connected components (shifting the anchor component to `0` and centering non-anchor quiet components around zero mean delta). Solved nodes update a per-node `(offset, drift)` history (60-minute window, clamped to `+-500 ppm`). Nodes temporarily disconnected from the quiet anchor (such as a 2-node link under sustained congestion) hold their drift-extrapolated potential instead of letting congested edges distort the clock fit. Existing node models and pair RTT floors are preserved across topology churn (and reset on detected clock steps).
   - Cycle consistency uses an `O(E)` reduced-weight Bellman-Ford precheck (`min w' >= 0`) with conditional short-cycle DFS fallback, and both the worker thread and inline fallback pass exact `mono_raw_ns()` timestamps to `solve_gauge_warm_at`.
   - Upward-only RTT-gated fast attack inspects the last 8 probes and snaps the EWMA upward only when both OWD and 4-timestamp RTT shift together (`>= 20 ms` and `>= 0.8 * theta`), triggering a rate-limited (`250 ms`) sub-second EdgeLSA and off-thread compute request without incrementing `stats_tick_gen` or calling `tick_1s()` early.
   - Every edge exposes `attribution_valid` (false if disconnected from the quiet anchor for `> 3600 s`, if `gauge_inconsistency_ms > 2.0 ms`, or if a negative cycle is active) and `attribution_age_s`.
4. **Non-tautological RTT closure cross-check:**
   - Every probe echoes the peer's latest `(boot_epoch, seq, dwell_ns)`. Each node independently computes 4-timestamp RTT strictly in its own `CLOCK_MONOTONIC_RAW` domain, completely independent of the baseline anchor or the peer's clock rate.
   - For every directed cycle, `veer` reports closure error:
     $$\varepsilon = \left| \left(\sum m_{\text{fwd}} + \sum m_{\text{rev}}\right) - \sum \text{RTT}_{4\text{-TS}} \right|$$
   - Clock steps detected across both incoming (`+δ`) and outgoing (`-δ`) edges automatically bump `boot_epoch` and reset filters.

## What you can trust (and what you shouldn't)

| Quantity | How it's obtained | Trust it for |
| :--- | :--- | :--- |
| **Same-src / same-dst path differences** | Gauge potentials telescope and cancel out | Yes: comparing candidate SR paths for Color 10 CSPF (strictly clock-independent, even under permanent static asymmetry) |
| **Directed cycle sums** | Gauge potentials cancel around any closed cycle | Yes: consistency checking and negative-cycle detection |
| **Displayed `A->B` vs `B->A` delay change** | RTT-gated `(offset, drift)` gauge model + 24-hour exact-timestamp baseline | Yes within the quiet-anchor validity horizon (`<= 3600 s` when disconnected; `<= 2.2 ms` max steady error in `veer-clock-harness`). Check `attribution_valid` and `gauge_inconsistency_ms` before trusting per-direction readouts. |
| **Absolute one-way delay** | Baseline-anchored estimate | Only as accurate as the symmetric-baseline assumption |
| **RTT** | Independent 4-timestamp measurement | Yes: cross-check of the gauge solution |
| **Per-direction loss & jitter** | Sequence-tracked 100/1000-pkt windows, RFC 3550 jitter | Yes: directly observed |
| **Residual bandwidth** | Configured capacity minus netlink `IFLA_STATS64` RX rate | Estimate: reflects total interface RX (disabled by default in Color 20 to avoid self-oscillation) |

## Synthetic clock harness (CI-enforced)

Reproduce locally with `cargo run --release --locked -p veer-clock-harness -- --assert` (runs in CI on every PR):

| Scenario | Route-sec | veer wrong | RTT/2 wrong | Max read err (ms) | Max path-diff err (ms) | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| S0_control | 28680 | 0 | 0 | 0.27 | 0.36 | ok |
| S1_step80_30m | 28680 | 0 | 12600 | 2.10 | 2.31 | min C->A=15.0 ms |
| S1_2n_step80 | 0 | 0 | 0 | 2.09 | 0.00 | attr_valid=false after 1h |
| S1L_step80_2h30m | 28680 | 0 | 5400 | 2.12 | 2.35 | min C->A=15.0 ms |
| S3_ramp80_2h | 28680 | 5 | 11631 | 0.51 | 0.42 | ok |
| S4_static_10_50 | 14280 | 0 | 7122 | n/a | 0.36 | unidentifiable abs OWD |
| S5_freq_5ppm | 28680 | 0 | 0 | 0.30 | 0.45 | ok |
| S6_4node_step80 | 28680 | 0 | 12600 | 2.17 | 2.34 | min C->A=15.0 ms |
| S7_step40_recov | 35880 | 7 | 10805 | 1.02 | 1.21 | ok |
| **Total** | **222240** | **12 (0.0054%)** | **60158 (27.1%)** | - | - | - |

*Compared to the pre-fix 2-hour rolling baseline (which drifted to `20.9-41.1 ms` error on `S1`/`S1L`/`S3`/`S6`/`S7`, `5.9 ms` on `S5`, and dipped `C->A` to `-18.1 ms`), the RTT-gated `(offset, drift)` model with H12/H19 Cauchy + Huber IRLS robust weighting keeps steady-state error at `0.27-2.17 ms` and flags `attribution_valid=false` after `3600 s` on disconnected 2-node graphs. Scenario 10 (`S8_subms_intra_region`) verifies 6-node intra-region sub-ms pair noise (`[-0.8, +0.1] ms`) produces `0` false freezes with `<= 3` delta-shifted Bellman-Ford passes while still detecting a real `-5 ms` 3-cycle beside a `-0.3 ms` noise pair. Scenario 11 (`S9_adaptive_cadence`) verifies the H17 adaptive probe cadence ladder (`k in 0..=3`, `100 -> 200 -> 400 -> 800 ms`, trailing 5-sample min, scaled silent threshold) cuts quiet-link probe traffic by `>= 80%` (`80.8%` / `87.5%` post-flap measured) with `0` false `link_down`s and keeps p99 reading error within `+0.1 ms` of the fixed-100ms baseline (`0.057 ms` vs `0.026 ms`). Its sub-check `S9d_promotion_loss` drops probes while the cadence is stretching (3 and 6 dropped) with `0` false `link_down`s, reaching `k = 3`. `S9e_epoch_raise` raises the sender's boot epoch at `k = 3` toward a receiver that behaves like `v0.8.0`: `0` false `link_down`s, against `1` without the return to the base cadence. Scenario 12 (`S10_oneway_congest_4n`) verifies a 4-node full mesh where `A->B` runs a 2-hour sub-threshold one-way sawtooth (`0..2.8 ms` below `QUIET_RTT_EXCESS_NS = 3.0 ms`) followed by 30 min of `0..25 ms` one-way bursts: H12/H19 Cauchy + Huber IRLS downweighting holds non-`A-B` edge error to `0.19 ms` (`<= 0.5 ms`), tracks `A->B` within `0.29 ms` (`<= 1.0 ms`), triggers `0` false freezes, and incurs `0` wrong route-seconds vs RTT/2 `675`. Additional CI assertions enforce `0` false fast-attacks over 24 h idle, `0` triggers on a `+40 ms` clock step, `0` triggers on a 3-sample `300 ms` spike, `20`-headend anti-oscillation (`total_sw=280`, `max/he=14 <= 15`), and dual-transport 30 ppm drift & reference splicing. In versions after `v0.8.1`, the harness has 13 scenarios (12 in `v0.8.1`): Scenario 13 (`S11_carry_cadence`) runs two nodes with the daemon's carry hold: with data both ends are back at `k = 0` 3 s after it starts and a cut is declared in `270 ms`, against `2120 ms` for the same cut on an idle link probing at `1.24` probes/s; after the data stops, `k = 1` returns `89.9 s` later and `k = 3` at `1730 s` into the run (data stopped at `920 s`) with `0` flaps; an idle link with S-BFD-like load and flooding bursts is never taken for carrying (`5706` probes with or without the hold); `0` false `link_down`s. Note: this harness uses synthetic exponential queuing noise + 2% spikes and does not replace multi-week real-WAN evaluation.*

## Known failure modes

- **Extended quiet-anchor disconnection (`> 1 h`):** On a 2-node topology (or when all quiet paths to the anchor are congested simultaneously), drift extrapolation accumulates uncertainty (~`3.6 ms/h` per `1 ppm` crystal walk). `veer` marks `attribution_valid = false` after `3600 s` (`te_edge_attribution_valid = 0`) so external monitoring and RCA consumers fall back to `RTT` rather than trusting stale per-direction readouts (`veer`'s own Color 10 CSPF remains clock-independent and unaffected).
- **Quiet-subgraph cycle inconsistency:** If `gauge_inconsistency_ms > 2.0 ms`, `te_gauge_inconsistent` flips to `1` and `attribution_valid` is cleared rather than silently spreading error across clean edges.
- **Permanently asymmetric quiet-period baseline:** If `A->B` is *always* 10 ms and `B->A` is *always* 50 ms even when completely idle, gauge fixing absorbs the 20 ms half-difference into node potentials, making the idle displayed readings look symmetric (~30 ms each way). **Path comparison still picks the true faster path; only the displayed per-direction readings absorb the static asymmetry.**
- **Simultaneous unconfirmed step changes:** If a hypervisor pauses or steps `CLOCK_MONOTONIC_RAW`, `boot_epoch` resets protect against stale offsets, though transient samples during the step may cause brief conservatism until re-baselining completes.
- **Negative-cycle freeze & sub-ms noise immunity:** An exact `O(E)` pair pass checks all bidirectional pairs first (`< 0 ms` increments `te_cycle_inconsistency_raw_total`; `< -1.0 ms` freezes immediately), followed by delta-shifted reduced-weight Bellman-Ford (`w'' = w - (pi_v - pi_u) + 0.5 ms`) with `O(N)` per-pass parent-walk early exit extracting up to 4 disjoint negative cycles (`< -1.0 ms`). Sub-ms intra-region noise pairs (`[-0.8, 0) ms`) converge in `<= 3` BF passes without freezing or masking real negative cycles; `te_cycle_inconsistency_raw_total` counts ticks with either a raw negative 2-cycle (`< 0 ms`) or any negative cycle `< -1.0 ms`. When a real cycle `< -1.0 ms` triggers a freeze, failure failover (link down / S-BFD) bypasses the freeze so traffic is never blackholed. When the gauge can name the complete set of cycle nodes, recomputed failover paths first use the real one-way delays with those nodes removed. The unpruned graph, where every hop costs 1, is then used only if the pruned one has no path or gives weaker backup protection, node-disjointness, loss-limit or `min_capacity_mbps` compliance, or (Color 20) bottleneck bandwidth. The set is incomplete when 4 or more cycles are found or the search truncates, when only the display-cycle check sees the negative cycle, or when that check finds a cycle with nodes outside the set. In those cases every policy is frozen and failover solves on the unpruned graph only. Outside failover, a Color 30 policy that is not frozen (and, on first install, whose endpoints are outside the cycle) takes its primary from the pruned graph and fills a backup from the unpruned graph, excluding the primary's links in both directions, only when the pruned one is missing or over `max_loss_ratio`; a within-loss backup that merely shares a node is kept. A filled backup does not displace a still-valid previous backup on cost alone, and a previous backup that crosses the cycle nodes gives way to any pruned-graph backup that needs no fill. A filled backup may cross the cycle nodes and is chosen by hop count, not latency: after an S-BFD failover onto one, the policy stays frozen there, even once the primary has recovered, until the cycle clears.

## Control-plane origination damping & dequantized thresholds (`v0.5.0`)

To prevent routine single-probe loss or minor jitter from causing cluster-wide 1 Hz flooding storms on dense meshes:

- **Dequantized loss thresholds (`te_common::limits`):** Both `EdgeLsa` and `MsgType 9 (EdgeTransport)` require `>= 30,000 ppm` change on the 100-packet short loss window (3 sample steps) and `>= 5,000 ppm` change on the 1000-packet long window (5 sample steps) before triggering a delta origination. Single-packet drops (`10,000 ppm`) and their 10 s window slide-outs never trigger full LSA re-flooding, while a silent 1 s outage tick (`100,000 ppm` at 10 pps) always triggers.
- **Relative jitter deadband:** `EdgeLsa` delta triggers require `jitter_us` change `>= max(500 us, prev_jitter_us / 4)`.
- **Origination rate limiter (`lsa_min_interval_ms = 2000` default; `0` disables):** Routine telemetry deltas are paced to at least `lsa_min_interval_ms` and back off exponentially up to the effective periodic refresh interval `min(lsa_full_refresh_s, lsa_ttl_s / 2)` (`4 s` default), bounding steady-state origination rate to `[0.25, 0.5] Hz`. Urgent events (`LSA_FLAG_LINK_DOWN`, `LSA_FLAG_IFACE_DOWN`, `>= 20 ms` delay excursion jump, `EDGE_TX_FLAG_DOWN`, topology peer changes, Flex-Algo `attr_gen16` bumps, MTU decreases, and periodic soft-state refreshes) always bypass the limiter.

## Why not STAMP / TWAMP?

RFC 8762 (STAMP) and RFC 5357 (TWAMP) are excellent standards for **measuring** paths, and `veer`'s 4-timestamp echo borrows directly from the same intuition. However, `veer` needed:

- tightly coupled per-node BLAKE3 authentication with monotonic `boot_epoch` anti-replay,
- piggybacked path-MTU discovery and in-band link-state flooding over the same point-to-point socket, and
- direct integration into the headend CSPF and 2PC kernel routing loop without deploying a separate reflector/collector stack on 1 GB instances.

If you only need read-only monitoring across vendor routers, use STAMP/TWAMP instead.
