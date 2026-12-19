# Stage 4 Raw Sanitized Evidence Pack

> Management/Tailscale IPs, public IPs, emails, and PSK are redacted.

## 1. `/v1/geomap` & Local Event Log Verification (`WAT`)

```text
nodes= 3 edges= 10 active_routes= 7
sample_node= {'id': 1, 'name': 'wat', 'lat': 43.46, 'lon': -80.52}
sample_edge= {'src': 1, 'dst': 2, 'src_lat': 43.46, 'src_lon': -80.52, 'dst_lat': 37.34, 'dst_lon': -121.89, 'delay_ms': 27.986159, 'jitter_ms': 0.081, 'loss_long': 0.0, 'capacity_mbps': 600.0, 'residual_mbps': 599.8, 'link_down': False}
sample_route= {'policy': 'to-kix-c10', 'color': 10, 'hops': [1, 2, 4], 'sid_stack': 'srv6-usid encap.red [fd7e:7e00:2:4:d010::] mtu=1444 (inner=1380)', 'cost_ms': 109.49206600000001, 'using_backup': False}

/var/lib/srv6-lab/events.jsonl:
{"_time":"1797710163.089","_msg":"policy=to-kix-cli-c30 color=30 reason=initial [] -> [1, 2, 4] ( -> srv6-usid encap.red [fd7e:7e00:2:4:d010::] mtu=1444 (inner=1380))","app":"sr-asymmetric-te","ts_unix_ms":1797710163089,"node":"wat","policy":"to-kix-cli-c30","color":30,"backend":"srv6-usid","reason":"initial","old_hops":[],"new_hops":[1,2,4],"old_sid_stack":"","new_sid_stack":"srv6-usid encap.red [fd7e:7e00:2:4:d010::] mtu=1444 (inner=1380)","old_cost_ms":null,"new_cost_ms":79.855087}
```

## 2. VictoriaLogs `< 5 s` Annotation & Out-of-Band Controller Outage (Chaos #6)

```text
--- MOCK VICTORIALOGS (127.0.0.1:9428) ---
received_count= 7
  policy= to-kix-c10 reason= initial ingest_ms= 5 has_sid_stacks= True
  policy= to-kix-c20 reason= initial ingest_ms= 5 has_sid_stacks= True
  policy= to-kix-c30 reason= initial ingest_ms= 5 has_sid_stacks= True

--- CHAOS 6: MOCK VICTORIALOGS STOPPED ---
15 packets transmitted, 15 received, 0% packet loss, time 2805ms
rtt min/avg/max/mdev = 167.071/167.943/173.946/1.712 ms
te_dataplane_verify_errors_total 0
te_event_ship_ok_total 0
te_event_ship_errors_total 7
te_event_ship_drops_total 0
te_sbfd_primary_up{policy="to-kix-c30"} 1
```

## 3. QoS Priority Queue Test (`apply-qos-prio.sh wat apply`)

```text
Applied 3-band prio+fq_codel QoS on srv6-lab:wg-sjc
Applied 3-band prio+fq_codel QoS on srv6-lab:wg-tyo
100 packets transmitted, 85 received, 15% packet loss, time 5017ms
rtt min/avg/max/mdev = 167.026/174.489/232.578/16.533 ms, pipe 5
[SUM]   0.00-8.00   sec   102 MBytes   107 Mbits/sec  14920  sender
[SUM]   0.00-8.20   sec  74.6 MBytes  76.3 Mbits/sec         receiver
Cleared QoS qdisc on srv6-lab:wg-sjc / wg-tyo
KIX_5211_CLEAN
```

*(Note: bottleneck sits on physical ISP uplink outside `srv6-lab`, so queue prioritization on `wg-sjc` alone without shaping below physical uplink rate cannot prevent upstream drops.)*

## 4. 8-Scenario Chaos Suite Results (`scripts/stage4/chaos-suite.py`)

```json
{
  "chaos1_latency": {
    "fwd_before": [1, 2, 4], "fwd_after": [1, 2, 3, 4],
    "ret_before": [4, 3, 1], "ret_after": [4, 3, 1],
    "elapsed_s": 23.84, "pass": true
  },
  "chaos2_loss_active_edge_SJC_gre_tyo_3pct": {
    "init_fwd": [1, 2, 3, 4],
    "loss23_at_t0": 0.013,
    "switched_at_s": 21.2,
    "post_fwd": [1, 2, 4],
    "loss23_post_snapshot": 0.018,
    "qdisc_restored": "noqueue",
    "pass": true
  },
  "chaos3_jitter": {
    "switches_before": 1, "switches_after": 1,
    "hops_before": [1, 2, 3, 4], "hops_after": [1, 2, 3, 4],
    "pass": true
  },
  "chaos4_flap_10hz": {
    "state": "active", "locators_restored": 2,
    "verify_errors": 0.0, "rss_mb": 1.53,
    "pass": true
  },
  "chaos5_node_down": {
    "hops_during_outage": [1, 3, 4],
    "ping_tail": "5 packets transmitted, 5 received, 0% packet loss, rtt avg 187.953 ms",
    "pass": true
  },
  "chaos6_controller_down": {
    "ping": "15/15 0% loss", "event_ship_errors": 7,
    "event_ship_drops": 0, "sbfd_primary_up": 1, "pass": true
  },
  "chaos7_clock_stop": {
    "switches_before": 1, "switches_after": 1,
    "cycle_delta": 0.0, "in_sync": true,
    "pass": true
  },
  "chaos8_partition": {
    "kept_route_during_partition": true, "mid_hops": [1, 2, 3, 4],
    "end_in_sync": true, "end_degraded": true,
    "ping_tail": "5 packets transmitted, 5 received, 0% packet loss, rtt avg 169.179 ms",
    "pass": true
  }
}
```

## 5. Active Series, Scrape Bandwidth & RSS Audit

```text
wat: series=219 bytes=15690 rss_B=1667072 verify_err=0 apply_err=0
sjc: series=177 bytes=12621 rss_B=1454080 verify_err=0 apply_err=0
tyo: series=175 bytes=12365 rss_B=1454080 verify_err=0 apply_err=0
kix: series=218 bytes=15692 rss_B=1695744 verify_err=0 apply_err=0
TOTAL_SERIES=789 (< 2000 budget)
TOTAL_BYTES=56368 B per 15 s scrape = 30.06 kbps (< 100 kbps budget)
```

## 6. `SJC <-> TYO` Color 20 SRv6-uSID vs Bare DRG GRE Throughput (`>= 90%`)

```text
BARE_DRG_GRE run1..5: 1733.78, 1801.62, 1713.72, 1728.09, 1815.74 Mbps  MEDIAN=1733.78 Mbps
SRV6_USID_C20 run1..5: 1758.78, 1758.55, 1802.65, 1789.38, 1794.14 Mbps MEDIAN=1789.38 Mbps
RATIO_SRV6_USID_VS_BARE_DRG = 103.21% (target >= 90%)
TYO_5211_5212_CLEAN (TYO:5201 PID 1613894 untouched)
```

## 7. Final Isolation Guardrails (Post-Stage 4)

```text
WAT prod-net BIRD (unchanged Since timestamps vs Stage 0/1/2/3 baselines):
  igp_babel         Babel  up  2026-12-17
  ibgp_sjc          BGP    up  06:50:51.486  Established
  ibgp_tyo          BGP    up  06:50:54.499  Established
  ibgp_kix          BGP    up  06:50:56.326  Established
  peer_sidereal_tor BGP    up  22:00:01.755  Established
All 4 nodes: net.netfilter.nf_hooks_lwtunnel=0, NO_STRAY_QDISC, NO_STRAY_BH, NO_STRAY_IPERF3
TYO:5201 iperf3 PID 1613894 untouched
```

---

## 8. Stage 4.1 Remediation Evidence & Formal 7-Day Soak `t0` Snapshot (2026-12-20)

### 8.1 L2 — `/v1/geomap` (All 4 Nodes, `source`/`target`, `route_points`)
```text
nodes= 4 edges= 10 route_points= 21
node_ids= [(1, 'wat', 43.46, -80.52), (2, 'sjc', 37.34, -121.89), (3, 'tyo', 35.68, 139.65), (4, 'node-4', 34.69, 135.5)]
sample_edge= {'source': 1, 'target': 2, 'delay_ms': 25.800723}
sample_rp[0..2]= to-kix-c10 seq 0->1->2 (node_id 1->2->4 with lat/lon & sid_stack)
```

### 8.2 L1 — Real Path Switch -> VictoriaLogs Verifier (`_stream_fields=app,node`, `_time_field=ts_unix_ms`)
```text
bad_queries= 0 total_events= 12 valid_real_switches= 5
  policy= to-kix-c10 reason= hysteresis_confirmed ingest_ms= 3 query_ok= True
    old= srv6-usid encap.red [fd7e:7e00:2:4:d010::] mtu=1444 (inner=1380)
    new= srv6-usid encap.red [fd7e:7e00:2:3:4:d010::] mtu=1444 (inner=1380)
  policy= to-kix-c20 reason= hysteresis_confirmed ingest_ms= 4 query_ok= True
    old= srv6-usid encap.red [fd7e:7e00:2:4:d010::] mtu=1444 (inner=1380)
    new= srv6-usid encap.red [fd7e:7e00:2:3:4:d010::] mtu=1444 (inner=1380)
  policy= to-kix-cli-c10 reason= hysteresis_confirmed ingest_ms= 5 query_ok= True
    old= srv6-usid encap.red [fd7e:7e00:2:4:d010::] mtu=1444 (inner=1380)
    new= srv6-usid encap.red [fd7e:7e00:2:3:4:d010::] mtu=1444 (inner=1380)
L1B_CLEAN
```

### 8.3 L3 — Real `SJC` Transit Forwarding Outage (Chaos #5) & `KIX SIGSTOP` (Chaos #7)
```json
{
  "chaos5_transit_outage": {
    "hops_during_outage": [1, 3, 4],
    "ping_tail": "5 packets transmitted, 5 received, 0% packet loss, rtt min/avg/max/mdev = 187.825/187.916/188.031/0.071 ms",
    "pass": true
  },
  "chaos7_freeze": {
    "in_sync": true,
    "heartbeat_advanced": true,
    "clock_pot_before": 0.0,
    "clock_pot_after": 0.0,
    "wat_c30_in_sync": true,
    "pass": true
  }
}
```

### 8.4 L4 — Formal 7-Day Soak `t0` Freeze Snapshot (Server UTC `2026-12-19T20:23:33Z`)
```text
WAT:
  sha256 te-agent=1c18e28199d613b2  agent.toml=11c20e3f1f05c4fa
  NRestarts=0  MemoryCurrent=1769472 B  MemoryPeak=3260416 B  oom=0  oom_kill=0
  verify_err=0  apply_err=0  event_log_errors=0  security_drops=0  nf_hooks_lwtunnel=0
  sbfd primary_up=1 backup_up=1  policies(7): all in_sync=1, degraded=0, runtime_switch=0
SJC:
  sha256 te-agent=d6886cf2ee8409fd  agent.toml=bdabbef06fd13e6d
  NRestarts=0  MemoryCurrent=634880 B   MemoryPeak=2060288 B  oom=0  oom_kill=0
  verify_err=0  apply_err=0  event_log_errors=0  security_drops=0  nf_hooks_lwtunnel=0
TYO:
  sha256 te-agent=d6886cf2ee8409fd  agent.toml=e71bbd3a43cc490a
  NRestarts=0  MemoryCurrent=634880 B   MemoryPeak=2174976 B  oom=0  oom_kill=0
  verify_err=0  apply_err=0  event_log_errors=0  security_drops=0  nf_hooks_lwtunnel=0
  TYO:5201 iperf3 PID 1613894 untouched
KIX:
  sha256 te-agent=1c18e28199d613b2  agent.toml=a54fe7a4243d5c9a
  NRestarts=0  MemoryCurrent=761856 B   MemoryPeak=2224128 B  oom=0  oom_kill=0
  verify_err=0  apply_err=0  event_log_errors=0  security_drops=0  nf_hooks_lwtunnel=0
  sbfd primary_up=1 backup_up=1  policies(7): all in_sync=1, degraded=0 (c20 runtime_switch=2 at boot convergence)

BIRD check:
  WAT prod-net: igp_babel up 2026-12-17; ibgp_sjc/tyo/kix Established 06:50:51/54/56; peer_sidereal_tor Established 22:00:01
  SJC/TYO/KIX: NO_BIRD_external BGP
```
