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
   - Each directed incoming edge records the minimum raw offset `rx_mono_raw_ns - tx_mono_raw_ns` in 60-second buckets over a 2-hour rolling window (120 buckets).
   - Once at least 4 buckets exist, a two-stage robust linear regression on the lower half of residuals estimates crystal frequency skew (clamped to `±500 ppm`) and anchors a lower-envelope baseline without letting sustained congestion pull the baseline upward.
   - Isolated single-sample downward glitches (`> 50 ms` below the envelope) are rejected unless confirmed by 3 consecutive samples.
2. **Stated baseline assumption:**
   - For each bidirectional live adjacency `(a, b)`, the quiet-period baseline is assumed symmetric, giving the relative clock-offset target:
     $$\Delta\hat{\theta}_{ab} = \frac{b_{a \to b} - b_{b \to a}}{2}$$
3. **Cluster-wide gauge potentials (`solve_gauge`):**
   - `veer` computes node potentials $\phi_i$ (anchored to the smallest `NodeId` so every headend shares one canonical gauge) using a spanning-tree initialization followed by inverse-jitter weighted least squares (stable links carry higher weight than jittery links).
   - Subtracting $\phi_v - \phi_u$ from every directed edge produces consistent directed delays across the whole graph.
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
| **Displayed `A->B` vs `B->A` delay change** | Measured against the 2-hour rolling lower-envelope baseline | Short term only: reliable shortly after a shift, but a sustained step lasting 10-40+ minutes is gradually absorbed into the rolling baseline fit (distorting displayed per-direction numbers and potentially causing cycle inconsistency) |
| **Absolute one-way delay** | Baseline-anchored estimate | Only as accurate as the symmetric-baseline assumption |
| **RTT** | Independent 4-timestamp measurement | Yes: cross-check of the gauge solution |
| **Per-direction loss & jitter** | Sequence-tracked 100/1000-pkt windows, RFC 3550 jitter | Yes: directly observed |
| **Residual bandwidth** | Configured capacity minus netlink `IFLA_STATS64` RX rate | Estimate: reflects total interface RX (disabled by default in Color 20 to avoid self-oscillation) |

## Known failure modes

- **Sustained step absorbed by rolling baseline (10-40+ min):** Because `BaselineWindow` stores 120 one-minute minimum buckets and fits a line over the lower half of residuals, a sustained one-way step approaching half the active window gets absorbed as apparent clock skew. Once absorbed, displayed per-direction readings drift toward `RTT/2` (and on triangles, instantaneous inverse-jitter WLS weights can redistribute cycle inconsistency across unaffected edges). **Same-endpoint path comparison remains clock-independent**, so routing still picks the faster path.
- **Permanently asymmetric quiet-period baseline:** If `A->B` is *always* 10 ms and `B->A` is *always* 50 ms even when completely idle, gauge fixing absorbs the 20 ms half-difference into node potentials, making the idle displayed readings look symmetric (~30 ms each way). **Path comparison still picks the true faster path; only the displayed per-direction readings absorb the static asymmetry.**
- **Simultaneous unconfirmed step changes:** If a hypervisor pauses or steps `CLOCK_MONOTONIC_RAW`, `boot_epoch` resets protect against stale offsets, though transient samples during the step may cause brief conservatism until re-baselining completes.
- **Negative-cycle freeze:** When a transient artifact creates a directed cycle sum `< -1.0 ms`, normal latency re-optimization freezes while failure failover (link down / S-BFD) bypasses the freeze so traffic is never blackholed.

## Why not STAMP / TWAMP?

RFC 8762 (STAMP) and RFC 5357 (TWAMP) are excellent standards for **measuring** paths, and `veer`'s 4-timestamp echo borrows directly from the same intuition. However, `veer` needed:

- tightly coupled per-node BLAKE3 authentication with monotonic `boot_epoch` anti-replay,
- piggybacked path-MTU discovery and in-band link-state flooding over the same point-to-point socket, and
- direct integration into the headend CSPF and 2PC kernel routing loop without deploying a separate reflector/collector stack on 1 GB instances.

If you only need read-only monitoring across vendor routers, use STAMP/TWAMP instead.
