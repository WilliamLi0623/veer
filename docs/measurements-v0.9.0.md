# Early measurements for `v0.9.0`

Two measurements that could force code changes (`docs/plans/v0.9.0.md`, round 2). No product code was changed.

| Question | Verdict |
| --- | --- |
| Carry thresholds (16 KiB/s beyond 256 B per packet, or 256 KiB/s total) | **Keep** |
| `MetricLsa` re-send rate | **Change** the residual field; keep the limiter and the other thresholds |

## Setup

- Linux 6.18 (WSL2, 32 CPUs), one machine, all nodes in network namespaces `srv6-lab-r2m-*`.
- Real `veerd` on `veer/v3` with identity keys, over real kernel WireGuard devices (one per adjacency) on veth underlays. `ci-fast` musl builds.
- This kernel has no `CONFIG_LWTUNNEL`, so no SRv6 route can be installed. S-BFD ran over plain IPv4 routes in the VRF, with both slots on the direct link. SRv6 packet sizes below are computed, not captured.
- Load average: 0.4 to 4 in the carry runs. The first `MetricLsa` batch ran ten labs at once and reached 19; idle, one burst case and the slow link were repeated alone (load 2 to 7). Where the two differ, the quiet run is the one to read.

Reproduce, as root, from the repository. The runs with `--policies` need a kernel without seg6 routes, as above, and refuse to start on another one:

```bash
python3 scripts/bench/measure-carry.py framing --veerd "$VEERD" --veerctl "$VEERCTL" --out out --tag fr
python3 scripts/bench/measure-carry.py control --policies 20 --restart 0 --veerd "$VEERD" --veerctl "$VEERCTL" --out out --tag p20
python3 scripts/bench/measure-carry.py control --mesh 8 --veerd "$VEERD" --veerctl "$VEERCTL" --out out --tag m8
python3 scripts/bench/measure-carry.py light --seconds 20 --veerd "$VEERD" --veerctl "$VEERCTL" --out out --tag lt

git apply scripts/bench/metric-lsa-samples.patch   # made for 36388d7; build veerd as $VEERD_SAMPLES, then `git apply -R`
python3 scripts/bench/measure-metric-lsa.py run --seconds 180 --veerd "$VEERD_SAMPLES" --veerctl "$VEERCTL" --out ml
python3 scripts/bench/measure-metric-lsa.py analyze ml
```

## 1. Carry thresholds

### Counter framing

A WireGuard device's `rx_bytes` and `tx_bytes` count neither the inner packet nor the underlay frame. Per packet, both directions, they count the inner packet padded to 16 B plus 32 B.

| UDP payload | Inner IPv4 packet | wg device | underlay veth |
| ---: | ---: | ---: | ---: |
| 48 | 76 | 112 | 154 |
| 160 | 188 | 224 | 266 |
| 1000 | 1028 | 1072 | 1114 |
| 1372 | 1400 | 1440 | 1482 |

So the 256 B that are not counted as data hold an inner packet of up to 224 B. The code comment holds: a probe counts 176 B, an S-BFD packet 112 B here and 160 B (computed) with one SRv6 header, 192 B with two more containers.

### Control traffic only

Node 1, link to node 2, per direction, 60 s steady. "Excess" is the bytes beyond 256 B per packet in the worst second.

| Case | bytes/s | packets/s | peak excess/s | peak bytes/s | bulk seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| diamond, no policy | 1890 | 10 | 204 | 3532 | 0 |
| full mesh of 4 | 1873 | 10 | 204 | 3531 | 0 |
| full mesh of 8, steady | 1986 | 10 | 908 | 4747 | 0 |
| full mesh of 8, start | 2376 | 12 | 2492 | 11194 | 0 |
| 1 Color 30 policy each way | 17163 | 147 | 0 | 18558 | 0 |
| 4 each way | 58426 | 515 | 0 | 61561 | 0 |
| 8 each way | 110446 | 980 | 0 | 116656 | 0 |
| 17 each way (two runs) | 228011 / 227581 | 2029 | 0 | 244035 | 0 |
| 20 each way | 266786 | 2376 | 0 | 270752 | **58 of 60** |
| 25 each way | 331905 | 2957 | 0 | 337137 | **60 of 60** |

A restart of node 2 (8 s down, then 30 s) added no excess above 1.3 KB/s in any case.

- **Excess threshold: control traffic did not reach it.** The largest value was 2.5 KB/s, 6.6 times below 16 KiB/s.
- **Total threshold: control traffic alone reaches it.** One policy each way costs about 13 to 15 KB/s per direction, and the link counts as carrying from about 20 policies each way (40 sessions) at the default 20 ms interval. With an SRv6 header the same packets are 160 B instead of 112 B, which puts it at about 14 each way (computed). A real backup slot takes another link, so a real link needs somewhat more sessions than that.

Extrapolated excess on larger meshes, from the frame size and the re-send rates of section 2 (computed): 50 nodes of degree 10 send `MetricLsa` frames of 752 B, so 3.7 KB/s of excess per interface at 10 originations per node per minute and 5.4 KB/s at 14.5. That is 3 times below the threshold. It is proportional to the node count, so about 150 nodes would reach it at 14.5 per minute (220 at 10). Database sync after a restart at that size, Flex-Algo frames and `v2` meshes were not measured.

### Light real traffic

Two nodes, one class at a time, 20 s each, sender side.

| Traffic | bytes/s | packets/s | excess/s | counts as carrying |
| --- | ---: | ---: | ---: | --- |
| none | 1760 | 10 | 0 | no |
| interactive shell (10 x 64 B each way) | 3051 | 20 | 0 | no |
| voice, 50 pps x 160 B each way | 12977 | 60 | 0 | no |
| 1 Mbit/s in 200 B payloads | 171874 | 635 | 9791 | no |
| 1 Mbit/s in 1200 B payloads | 133219 | 114 | 104024 | yes |
| 2 Mbit/s in 200 B payloads | 341871 | 1260 | 20154 | yes |
| 20 Mbit/s in 1372 B payloads | 2625478 | 1832 | 2157440 | yes |

A voice call never counts by excess and needs about 24 calls on one link to count by total. Payloads up to 196 B add no excess at all.

### Verdict: keep

The false pin is real but cheap. It only holds probes at the base cadence: at most 8.75 more probes a second (about 1.8 KB/s) on a link that already carries more than 256 KiB/s, under 1 %. Raising the total threshold would leave small-packet data flows of that rate on a stretched ladder, which is the failure the rule exists to prevent. Traffic below the thresholds keeps the 2 to 2.8 s detection that `docs/plans/v0.9.0.md` 5.14 records.

This would change if anything beyond the probe cadence came to depend on "carrying", if probe or S-BFD packets grew past 256 B on the counter (link-state frames already do, and are the excess measured above), or if a much shorter `fast_probe_interval_ms` became the default.

## 2. `MetricLsa` re-send rate

Full mesh of 4, each link netem `rate 50mbit limit 100 delay 0.2ms`, `capacity_mbps = 50`, loads in a ring so that each node has one loaded incoming link. 180 s after 60 s of warm-up. The script replays the daemon's rule and origination limiter over what every 1 s tick offered; the replay of the current rule matched what was sent on every tick of every run.

Originations per node per minute (the 30 s refresh alone is 2):

| Load | run | current | which fields triggered (deltas) |
| --- | --- | ---: | --- |
| idle | quiet | 3.0 | long-window loss 19 of 19 (start-up loss leaving the 100 s window) |
| idle | loaded | 5.4 | p95 46, jitter 44 of 54 (CPU contention) |
| idle, netem 3 ms +- 2 ms | loaded | 9.6 | long loss 66, jitter 50, p95 47 of 110 |
| 30 of 50 Mbit/s, steady | loaded | 7.0 | jitter 60, p95 59 of 78 |
| 45 Mbit/s, 1 s on, 3 s off | quiet | 10.0 | **residual 118 of 120** |
| 45 Mbit/s, 1 on 3 off | loaded | 12.2 | residual 99, jitter 44, p95 34 of 146 |
| 45 Mbit/s, 1 on 1 off | loaded | 12.7 | residual 109 of 152 |
| 45 Mbit/s, 1 on 9 off | loaded | 11.7 | residual 94 of 141 |
| 45 Mbit/s, 5 on 5 off | loaded | 14.5 | residual 174 of 174 |
| 70 Mbit/s (overload), 1 on 3 off | loaded | 11.3 | p95 83, residual 63, short loss 51 of 136 |
| 45 Mbit/s 1 on 3 off, netem jitter | loaded | 11.2 | residual 100 of 134 |
| 8 Mbit/s link, 7 Mbit/s 1 on 3 off | quiet | 3.9 | long loss 29; **residual never** |

So "the whole `MetricLsa` about every 4 s" is confirmed as the ceiling (14.5 per minute). It is the limiter's ceiling: the interval goes from 2 s to 4 s and stays there until a delta comes 8 s or more after the last send. The usual driver is the residual bandwidth, not the 5 ms delay thresholds, and on a link below 10 Mbit/s the residual threshold cannot fire at all (it swung between 0.2 and 8 Mbit/s without a re-send).

### Cost

Measured on the 4 nodes (burst 1 on 3 off, quiet): 25.5 KB of UDP payload per node per minute for all link-state frames at 10 originations, against 177 KB of probes. Each origination was sent 9 times across the mesh, which is `d * (1 + rho)` and also `d^2` at this size.

Extrapolated (computed, bytes with the IPv4 underlay):

| Mesh | 2 /min | 2.4 /min | 10 /min | 14.5 /min | probes | one S-BFD session, probes and replies |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 12 nodes, full mesh (`3d` copies) | 0.9 KB/s | 1.1 KB/s | 4.6 KB/s | 6.7 KB/s | 22 KB/s | 26 KB/s |
| 50 nodes, degree 10 (`d + (N-1)(d-1)` copies, upper bound) | 11.7 KB/s | 14.1 KB/s | 58.6 KB/s | 85 KB/s | 20 KB/s | 26 KB/s |

The 50 node row assumes that demand relay prunes nothing on a sparse mesh, because an origin has no direct link to most targets. At 50 nodes a bursty mesh would spend about 3 to 4 times its probe bytes on `MetricLsa`.

### Verdict: change

Candidates replayed over the same samples (originations per node per minute; "loss wait" is the longest time a significant loss change waited to be sent):

| Rule | burst 1/3 quiet | burst 1/3 | 5/5 | 1/9 | overload | slow link quiet | loss wait, worst |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| current | 10.0 | 12.2 | 14.5 | 11.7 | 11.3 | 3.9 | 4 s |
| delta limiter backing off to 30 s (today's reset rule) | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | **29 s** |
| delta limiter backing off to 8 s | 6.1 | 6.8 | 6.7 | 6.0 | 5.3 | 3.2 | 8 s |
| jitter +50 % and relative residual threshold only | 11.4 | 12.2 | 14.5 | 12.0 | 11.6 | 10.4 | 4 s |
| residual = lowest of the last 5 s | 2.4 | 7.2 | 12.2 | 14.2 | 11.5 | 3.9 | 4 s |
| residual = lowest of the last 10 s | 2.4 | 7.1 | 8.6 | 6.8 | 11.3 | 3.9 | 4 s |
| **lowest of 10 s, threshold a tenth of capacity** | **2.4** | **7.1** | **8.6** | **6.8** | **11.3** | **3.9** | **4 s** |

Proposed rule for round 4, in the originator only (no wire change):

1. Advertise `residual_mbps_x10` per adjacency as the **lowest of the last 10 one-second samples**, taken where the `EdgeLsaEntry` is built (the 1 s tick and `build_snapshot_maps`), not in `maybe_build_metric_lsa`. The `MetricLsa`, the exempt urgent `EdgeLsa` and the anchor recorded after it then carry one value. With the minimum in the `MetricLsa` alone, an urgent `EdgeLsa` would give the peers the momentary residual while the originator takes the minimum as sent, and an overstated residual could stay with the peers until the next refresh (30 s).
2. Make the residual threshold `clamp(capacity / 10, 1 Mbit/s, 10 Mbit/s)` instead of 10 Mbit/s. Only together with rule 1: alone it raised the slow link from 3.9 to 10.4.
3. Leave the delay, loss and jitter thresholds and the 2 to 4 s limiter as they are. A limiter that backs off to `metric_refresh_s` hides loss changes for up to 29 s.

Effect on the recorded data: on bursts with a period up to 10 s the residual stops changing, and the advertised value was more than a tenth of capacity above the measured one in at most 0.6 % of edge-seconds (current rule: up to 10 %). The replay puts the minimum into the urgent `EdgeLsa` frames too. The price is that a bursting link is advertised at its burst residual all the time, and recovers 10 s after the last burst. The receiving node has to use the same minimum for its own incoming edge, or its metrics and topology API show another residual than the rest of the mesh.

On `veer/v2`, the default, the residual travels in the `EdgeLsa`, where a change of 5 Mbit/s counts as a delta (`classify_lsa_change`). Building the minimum into the entry covers that too; the `v2` rate was not measured, and its threshold is not part of this proposal. What is left in the 7 to 11 per minute figures is jitter, p95 and loss (the loaded batch and overload), which this rule does not touch.

This would change if residual-based path choice needed the momentary value, if bursts further apart than 10 s turned out to be common (they cost at most two re-sends per period; not measured), or if a real mesh showed delay or jitter thresholds to be the main trigger.

### Seen on the way, not investigated

With netem delay jitter the loss windows showed loss (long window up to 22 %) on links that drop nothing. Reordering by netem is the likely cause; it was not checked.
