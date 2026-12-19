# Stage 3 Raw Sanitized Evidence Pack

> Management/Tailscale IPs, public IPs, unrelated peer hostnames, emails, and PSK are redacted.

## 1. Static `musl` Binary Sizes & eBPF Object Sizes

```text
te-agent     x86_64-unknown-linux-musl   1.245 MB
te-ebpf-ctl  x86_64-unknown-linux-musl   0.401 MB
te-agent     aarch64-unknown-linux-musl  1.057 MB
te-ebpf-ctl  aarch64-unknown-linux-musl  0.358 MB

clang -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c ...
te_end_bpf.bpf.o         14K
te_tc_classifier.bpf.o   29K
te_wg_obfs_proto.bpf.o   17K
```

## 2. Live Health, RSS & BPF Map Memory Audit (`KIX-x86-2`)

```text
WAT: active  VmRSS: 1468 kB  Threads: 1  verify_errors=0  apply_errors=0
SJC: active  VmRSS: 1292 kB  Threads: 1  verify_errors=0  apply_errors=0
TYO: active  VmRSS: 1300 kB  Threads: 1  verify_errors=0  apply_errors=0
KIX: active  VmRSS: 1476 kB  Threads: 1  verify_errors=0  apply_errors=0

=== KIX BPF MAP MEMORY AUDIT ===
  786 array          dscp_map         max=64   memlock=776 B
  787 hash           flow_rules       max=512  memlock=42064 B
  788 lpm_trie       lpm_rules_v4     max=512  memlock=0 B
  789 array          config_map       max=4    memlock=296 B
  790 percpu_array   color_stats      max=8    memlock=584 B
  791 percpu_hash    oif_stats        max=256  memlock=29632 B
TOTAL_STAGE3_BPF_MEMLOCK=73352 B (71.6 KiB)
```

## 3. Test 1 — Concurrent DSCP EF + 10-Stream `iperf3` Split & Real 50M Edge Avoidance

Setup on `SJC`/`KIX`: `gre-kix` shaped with `tbf rate 50mbit burst 64kbit latency 50ms` and `capacity_mbps = 50.0`.
Active paths on `WAT`:
```text
to-kix-cli-c10 hops= [1, 2, 4] backup= [] cost= 78.68 degraded= False
to-kix-cli-c20 hops= [1, 2, 3, 4] backup= [] cost= 79.4 degraded= False
to-kix-cli-c30 hops= [1, 2, 4] backup= [1, 3, 4] cost= 78.68 degraded= False
```

PMTU diagnosis prior to capping `srv6-client` route MTU to `1380`:
```text
--- PING 1352 (1380 total) ---
3 packets transmitted, 3 received, 0% packet loss, time 2000ms
--- PING 1400 (1428 total, expects Frag Needed!) ---
3 packets transmitted, 0 received, 100% packet loss, time 2082ms
```

Concurrent test run (with client route `mtu 1380`):
```text
--- WAT BEFORE (2026-12-19T18:27:49.441Z) ---
color10: packets=200 bytes=19600
color20: packets=199 bytes=294518
oif[33(wg-sjc), 0]:  packets=3166 bytes=401616
oif[33(wg-sjc), 10]: packets=200  bytes=24800
oif[33(wg-sjc), 20]: packets=58   bytes=10162
oif[33(wg-sjc), 99]: packets=4836 bytes=560988
oif[34(wg-tyo), 0]:  packets=2921 bytes=355552
oif[34(wg-tyo), 99]: packets=4836 bytes=560988

--- SJC BEFORE ---
13: gre-kix TX: 291701962 bytes  154162 packets  (qdisc tbf 50mbit)
12: gre-tyo TX: 8843958390 bytes 887410 packets  (qdisc noqueue)

--- CONCURRENT RESULTS ---
RC_PING=0 RC_IPERF=0
100 packets transmitted, 93 received, 7% packet loss, time 5013ms
rtt min/avg/max/mdev = 166.930/172.382/231.750/13.029 ms, pipe 5
[SUM]   0.00-8.00   sec   107 MBytes   112 Mbits/sec  11605  sender
[SUM]   0.00-8.17   sec  77.4 MBytes  79.4 Mbits/sec         receiver

--- WAT AFTER (2026-12-19T18:28:04.734Z) ---
color10: packets=300   bytes=29400      (delta: +100 pkts / +9800 B)
color20: packets=38876 bytes=106656617  (delta: +38677 pkts / +106362099 B)
oif[33(wg-sjc), 0]:  packets=3365  bytes=426464
oif[33(wg-sjc), 10]: packets=300   bytes=37200      (delta: +100 pkts, 100.00%)
oif[33(wg-sjc), 20]: packets=38735 bytes=107377863  (delta: +38677 pkts, 100.00%)
oif[33(wg-sjc), 99]: packets=5142  bytes=596484
oif[34(wg-tyo), 0]:  packets=3107  bytes=377900
oif[34(wg-tyo), 99]: packets=5142  bytes=596484

--- SJC AFTER ---
13: gre-kix TX: 291784006 bytes  154836 packets  (delta: +82,044 B / +674 pkts)
12: gre-tyo TX: 8953604343 bytes 965835 packets  (delta: +109,645,953 B / +78,425 pkts)
```

## 4. Test 2 — Hot BPF LPM Rule Update (`Color 10 -> Color 20`)

```text
ok: lpm 10.97.4.2/32 -> color 10 (rule_id=42)
ok: lpm 10.97.4.2/32 -> color 20 (rule_id=42)
ok: lpm 10.97.4.2/32 deleted
T_CMD_START=1797704904.225571990
T_CMD_END=1797704904.229085949
400 packets transmitted, 400 received, 0% packet loss, time 4582ms
rtt min/avg/max/mdev = 169.653/171.661/241.228/6.311 ms, pipe 22
c10_pkts=244 c20_pkts=266
cmd_exec_ms=3.514
first_c20_rel_ms=12.067
```

*(Note: `last_c10_rel_ms` was polluted by concurrent S-BFD probe packets sharing `fd7e:7e00:2:4:d010::` on `wg-sjc`; `first_c20_rel_ms=12.067 ms` measures the exact first packet hitting the new Color 20 uSID carrier `fd7e:7e00:2:3:4:d010::` after `T_CMD_START`.)*

50M edge restored cleanly (`qdisc noqueue 0: root`, `te-agent active` on `SJC` and `KIX`).

## 5. Test 3 — `SJC-ARM` TCX eBPF Throughput Overhead (5×5s `iperf3 -P 4`, `gre-tyo :5211`)

```text
without_tcx run1: send=2344.68 Mbps  recv=1796.92 Mbps
without_tcx run2: send=2261.65 Mbps  recv=1730.89 Mbps
without_tcx run3: send=2403.02 Mbps  recv=1815.23 Mbps
without_tcx run4: send=2404.92 Mbps  recv=1815.22 Mbps
without_tcx run5: send=2263.89 Mbps  recv=1672.42 Mbps
without_tcx MEDIAN: send=2344.68 Mbps  recv=1796.92 Mbps

with_tcx run1: send=2437.66 Mbps  recv=1729.63 Mbps
with_tcx run2: send=2476.92 Mbps  recv=1811.27 Mbps
with_tcx run3: send=2363.58 Mbps  recv=1783.79 Mbps
with_tcx run4: send=2495.80 Mbps  recv=1718.76 Mbps
with_tcx run5: send=2369.18 Mbps  recv=1640.34 Mbps
with_tcx MEDIAN: send=2437.66 Mbps  recv=1729.63 Mbps

OVERHEAD DELTA: send=+3.97%  recv=-3.74%
oif_stats[gre-tyo(12), 99]: 121255 -> 269523 pkts (2840461330 -> 9500990633 B)
PORT_5211_CLEAN
```

## 6. Test 4 — Multi-VRF, Service Chaining, `End.BPF` & Optional WG-Obfs Prototype

### 4A. Multi-VRF (`vrf-c20`, `0xD020`)
```text
BEFORE: fd7e:7e00:4:d020::/64 End.DT46 vrftable 120 packets 0 bytes 0 errors 0
PING:   5 packets transmitted, 5 received, 0% packet loss, rtt avg 167.457 ms
AFTER:  fd7e:7e00:4:d020::/64 End.DT46 vrftable 120 packets 5 bytes 620 errors 0
```

### 4B. Service Chaining (`WAT -> SJC vrf-sc table 150 -> srv6-sc -> KIX`)
```text
BEFORE:
  fd7e:7e0f:2::d050 End.T table 150 packets 5 bytes 820 errors 0
  veth-sc-b RX: 18 packets (2352 bytes)

WITH d050 ([fd7e:7e0f:2::d050, fd7e:7e0f:4::d010]):
  PING: 5 packets transmitted, 5 received, 0% packet loss, rtt avg 167.317 ms
  fd7e:7e0f:2::d050 End.T table 150 packets 10 bytes 1640 errors 0
  veth-sc-b RX: 23 packets (3242 bytes)

BYPASS ([fd7e:7e0f:2::1, fd7e:7e0f:4::d010]):
  PING: 5 packets transmitted, 5 received, 0% packet loss, rtt avg 167.050 ms
  fd7e:7e0f:2::d050 End.T table 150 packets 10 bytes 1640 errors 0
```

### 4C. Experimental `End.BPF` (`fd7e:7e0f:2::b0f0` on `SJC`, zero `bpf_skb_pull_data`)
```text
Initial attempt with SEG6_LOCAL_ACTION_END:
  fd7e:7e0f:2::b0f0 packets 0 bytes 0 errors 5  (kernel rejected END with -EINVAL)

Switched to SEG6_LOCAL_ACTION_END_T (table=254 main):
  BEFORE: fd7e:7e0f:2::b0f0 packets 0 bytes 0 errors 0
  PING:   5 packets transmitted, 5 received, 0% packet loss, rtt avg 167.715 ms
  AFTER:  fd7e:7e0f:2::b0f0 packets 5 bytes 820 errors 0
  end_bpf_stats (map id=2591 pinned to /sys/fs/bpf/tc/globals/end_bpf_stats):
    ok:  { packets: 5, bytes: 820, last_hoplimit: 64 }
    err: { packets: 0, bytes: 0,   last_hoplimit: 0 }
  /metrics:
    te_end_bpf_packets_total{result="ok"} 5
    te_end_bpf_packets_total{result="err"} 0
```

### 4D. Optional WG-Obfs XOR Prototype (Isolated Temp `veth` on `WAT`, UDP `51999`)
```text
SENT_PLAIN= 0100000048454c4c4f b'HELLO'
RECEIVED_UNMASKED= 0100000048454c4c4f b'HELLO'
tcpdump -xx on veth-obfs-b:
  0x0020: 0002 910f cb1f 0011 66db 169e 3c5a 4845
  0x0030: 4c4c 4f
obfs_pkts (CPU 14): 2
OBFS_TEMP_CLEAN
```

## 7. Test 5 — Color 30 Failover Across 3 Failure Modes (`ping -i 0.005 -c 800`) + Locator Auto-Recovery

### 5A. Local Link Down (`WAT wg-sjc down`)
```text
LOCATORS_WIPED_BY_KERNEL (immediately after down)
T_DOWN=1797705213.366917412
800 packets transmitted, 768 received, 4% packet loss, time 7912ms
received=768 lost=32 max_gap_pkts=32 est_outage_ms=160 gaps=[(100, 133, 32)]
event: {"ts_unix_ms":1797705213403,"policy":"to-kix-c30","reason":"fast_link_down_failover","old_hops":[1,2,4],"new_hops":[1,3,4]}
After wg-sjc up (+2s):
  fd7e:7e00:2::/48 dev wg-sjc proto static metric 1024 pref medium
  fd7e:7e0f:2::/48 dev wg-sjc proto static metric 1024 pref medium
```

### 5B. Remote Peer Link Down (`SJC wg-wat down`)
```text
SJC_T_DOWN_5B=1797705252.016194049
800 packets transmitted, 767 received, 4.125% packet loss, time 7891ms
5B received=767 lost=33 max_gap_pkts=33 est_outage_ms=165 gaps=[(305, 339, 33)]
event: {"ts_unix_ms":1797705252317,"policy":"to-kix-c30","reason":"failover","old_hops":[1,2,4],"new_hops":[1,3,4]}
After wg-wat up (+2s):
  fd7e:7e00:1::/48 dev wg-wat proto static metric 1024 pref medium
  fd7e:7e0f:1::/48 dev wg-wat proto static metric 1024 pref medium
```

### 5C. Intermediate Hop Link Down (`SJC gre-kix down`)
```text
SJC_T_DOWN_5C=1797705293.842061167
800 packets transmitted, 757 received, 5.375% packet loss, time 7547ms
5C received=757 lost=43 max_gap_pkts=41 est_outage_ms=205 gaps=[(312, 354, 41), (546, 548, 1), (560, 562, 1)]
event: {"ts_unix_ms":1797705294227,"policy":"to-kix-c30","reason":"failover","old_hops":[1,2,4],"new_hops":[1,2,3,4]}
After gre-kix up (+2s):
  fd7e:7e00:4::/48 dev gre-kix proto static metric 1024 pref medium
  fd7e:7e0f:4::/48 dev gre-kix proto static metric 1024 pref medium
```

## 8. Test 6 — Clean Teardown & Full Isolation Guardrails

```text
All 4 nodes: teardown-ebpf.sh -> bpftool net show empty, PIN_ROOT_REMOVED=OK
WAT post-teardown Stage 2 check:
  5 packets transmitted, 5 received, 0% packet loss, rtt avg 168.218 ms
  VmRSS: 1516 kB  Threads: 1
  te_dataplane_verify_errors_total 0
  te_dataplane_apply_errors_total 0

WAT prod-net BIRD (unchanged Since timestamps vs pre-Stage-3 baseline):
  igp_babel         Babel  up  2026-12-17
  ibgp_sjc          BGP    up  06:50:51.486  Established
  ibgp_tyo          BGP    up  06:50:54.499  Established
  ibgp_kix          BGP    up  06:50:56.326  Established
  peer_sidereal_tor BGP    up  22:00:01.755  Established

All 4 nodes:
  net.netfilter.nf_hooks_lwtunnel = 0
  NO_STRAY_QDISC (no netem/tbf left on srv6-lab)
  TYO:5201 iperf3 PID 1613894 untouched
  KIX temp iperf3 PID 158843 killed after guardrail check (KIX_NO_IPERF3, KIX_PORT_5211_CLEAN)
  Tailscale online (<REDACTED_MGMT_IP>, <REDACTED_ACCOUNT>)
```

---

## 9. Stage 3.1 Remediation Evidence (2026-12-20, Closing Mythos Stage 3 Review)

### 9.1 `WAT` (40 vCPU) & `KIX` (2 vCPU) BPF Map Memory Audit (E6)
```text
KIX (2 vCPU):
  840 array          dscp_map         max=64   memlock=776 B
  841 hash           flow_rules       max=512  memlock=42064 B
  842 lpm_trie       lpm_rules_v4     max=512  memlock=0 B
  843 array          config_map       max=4    memlock=296 B
  844 percpu_array   color_stats      max=8    memlock=584 B
  845 percpu_hash    oif_stats        max=256  memlock=29632 B
KIX_TOTAL=73352 B (71.6 KiB)

WAT (40 vCPU):
33923 array          dscp_map         max=64   memlock=824 B
33924 hash           flow_rules       max=512  memlock=44736 B
33925 lpm_trie       lpm_rules_v4     max=512  memlock=0 B
33926 array          config_map       max=4    memlock=344 B
33927 percpu_array   color_stats      max=8    memlock=5496 B
33928 percpu_hash    oif_stats        max=256  memlock=185216 B
33929 percpu_array   end_bpf_stats    max=2    memlock=2248 B
WAT_TOTAL=238864 B (233.3 KiB)
```

### 9.2 Chrony / Clock Sync Status
```text
WAT: System time: 0.000028850 s fast of NTP, Last offset: +0.000051323 s, RMS offset: 0.000043374 s
SJC: System clock synchronized: yes
KIX: System clock synchronized: yes
```

### 9.3 Live Bidirectional S-BFD Sessions (`20/80 ms`, Explicit Overlay Binds)
```text
WAT:
  te_sbfd_enabled{policy="to-kix-c30"} 1
  te_sbfd_primary_up{policy="to-kix-c30"} 1
  te_sbfd_backup_up{policy="to-kix-c30"} 1
  te_sbfd_rtt_ms{policy="to-kix-c30",slot="primary"} 167.623
  te_sbfd_rtt_ms{policy="to-kix-c30",slot="backup"} 187.972
  te_sbfd_replay_drops_total{policy="to-kix-c30"} 0
  te_sbfd_stale_drops_total{policy="to-kix-c30"} 0
KIX:
  te_sbfd_enabled{policy="to-wat-c30"} 1
  te_sbfd_primary_up{policy="to-wat-c30"} 1
  te_sbfd_backup_up{policy="to-wat-c30"} 1
  te_sbfd_rtt_ms{policy="to-wat-c30",slot="primary"} 166.949
  te_sbfd_rtt_ms{policy="to-wat-c30",slot="backup"} 169.113
```

### 9.4 V1 — C3 Negative Tenant Isolation Tests (`WAT srv6-client`)
```text
veth-te seg6_enabled: net.ipv6.conf.veth-te.seg6_enabled = 0
V1a (vrf-c10 -> 10.96.4.1 vrf-c20): 3 transmitted, 0 received, 100% packet loss (Destination Net Unreachable)
V1c (tenant UDP -> 10.97.1.1:52010 / 52030): te_ebpf_security_drops_total 0 -> 2 (+2)
V1b (tenant IPv6 -> d020 / d050 / b0f0 via temp veth-cli v6 addr): te_ebpf_security_drops_total 2 -> 5 (+3)
KIX fd7e:7e00:4:d020::/64 packets: 0 -> 0
SJC fd7e:7e0f:2::d050 packets:     0 -> 0
```

### 9.5 V3 — M8 `End.BPF` `BPF_REDIRECT` (`SJC fd7e:7e0f:2::b0f0`, zero `bpf_skb_pull_data`)
```text
BEFORE: fd7e:7e0f:2::b0f0 packets 0 bytes 0 errors 0
        te_end_bpf_packets_total{result="ok"} 0  err 0
PING:   5 packets transmitted, 5 received, 0% packet loss, rtt avg 166.965 ms
AFTER:  fd7e:7e0f:2::b0f0 packets 5 bytes 820 errors 0
        te_end_bpf_packets_total{result="ok"} 5  err 0
```

### 9.6 V4 — E2 `SJC-ARM` 10-Pair ABAB Through `veth-te` + `gre-tyo` (GSO/TSO/GRO Disabled)
```text
pair  1: without=1163.19 Mbps  with=1130.81 Mbps  delta=-2.78%
pair  2: without=923.19 Mbps   with=1274.95 Mbps  delta=+38.10%
pair  3: without=1327.98 Mbps  with=1311.43 Mbps  delta=-1.25%
pair  4: without=1185.25 Mbps  with=1056.59 Mbps  delta=-10.86%
pair  5: without=1252.70 Mbps  with=1376.53 Mbps  delta=+9.89%
pair  6: without=1237.45 Mbps  with=1249.37 Mbps  delta=+0.96%
pair  7: without=1220.90 Mbps  with=1217.49 Mbps  delta=-0.28%
pair  8: without=1387.02 Mbps  with=1357.52 Mbps  delta=-2.13%
pair  9: without=1122.47 Mbps  with=964.07 Mbps   delta=-14.11%
pair 10: without=1172.80 Mbps  with=1154.20 Mbps  delta=-1.59%

WITHOUT_MEDIAN=1203.08 Mbps
WITH_MEDIAN=1233.43 Mbps
PAIRED_DELTA_MEAN=+1.60%  95%_CI=[-8.68%, +11.87%]  MEDIAN_PCT=-1.42%
BPF COUNTERS:
  color20    = { packets: 156310, bytes: 6272973599 }
  gre_tyo_20 = { packets: 156310, bytes: 6270785259 }  (exact diff = 156310 * 14 B L2 header)
TYO_5211_CLEAN (TYO:5201 PID 1613894 untouched)
```

### 9.7 V2 — True One-Way `2.0 ms` UDP Outage Sweep (`measure-oneway-outage.py`, Receiver `time.monotonic()`)
*(Note: `min_hold_s=1, confirm_ticks=1` was set temporarily during the multi-run sweep and restored to `min_hold_s=30, confirm_ticks=3` immediately afterward.)*

```text
5B_REMOTE_DOWN (SJC wg-wat down, FWD --mark 30, n=5):
  run 1: 194.27 ms (86 lost)   urgent_lsa_failover
  run 2: 221.22 ms (101 lost)  urgent_lsa_failover
  run 3: 228.39 ms (106 lost)  urgent_lsa_failover
  run 4: 198.46 ms (88 lost)   urgent_lsa_failover
  run 5: 225.17 ms (101 lost)  urgent_lsa_failover
  SUMMARY: p50=221.22 ms  p95=228.39 ms  max=228.39 ms

5C_INTERMED_DOWN (SJC gre-kix down, FWD --mark 30, n=5):
  run 1: 262.59 ms (120 lost)  failover
  run 2: 276.69 ms (127 lost)  failover
  run 3: 259.00 ms (124 lost)  failover
  run 4: 280.65 ms (123 lost)  failover
  run 5: 276.90 ms (127 lost)  hysteresis_confirmed
  SUMMARY: p50=276.69 ms  p95=280.65 ms  max=280.65 ms

5D_SILENT_BLACKHOLE (SJC blackhole fd7e:7e00:4:d010::/64, FWD --mark 30, n=5):
  run 1: 264.54 ms (120 lost)  fast_e2e_sbfd_failover
  run 2: 264.83 ms (121 lost)  fast_e2e_sbfd_failover
  run 3: 280.51 ms (129 lost)  fast_e2e_sbfd_failover
  run 4: 268.59 ms (122 lost)  fast_e2e_sbfd_failover
  run 5: 269.51 ms (123 lost)  fast_e2e_sbfd_failover
  SUMMARY: p50=268.59 ms  p95=280.51 ms  max=280.51 ms
  (Verified separate 15s hold -> 0 oscillation, primary_failed=1; blackhole removed + 10s hold -> primary_up=1, primary_failed=0.)

5A_LOCAL_DOWN (WAT wg-sjc down, FWD --mark 30, post-OSError-fix n=1):
  recv=1489 seq_span=1500 lost=11 max_gap_ms=44.28 ms  fast_link_down_failover

5E_RETURN_DIR (KIX gre-tyo down, RET --mark 30, post-OSError-fix n=1):
  recv=1085 seq_span=1091 lost=6  max_gap_ms=16.75 ms  fast_link_down_failover

M5_COLOR10_LOCAL_DOWN (WAT wg-sjc down, FWD --mark 10, valid n=1):
  recv=1583 seq_span=1600 lost=17 max_gap_ms=156.33 ms fast_link_down_failover
```

### 9.8 Final Teardown Verification & Isolation Guardrails (Post-Stage 3.1)
```text
WAT teardown-ebpf.sh: "Stage 3 eBPF detached and verified clean on wat" (exit 0)
WAT attach-ebpf.sh:   re-attached cleanly, /sys/fs/bpf/tc/globals/end_bpf_stats pinned by exact prog map_ids
WAT prod-net BIRD:
  igp_babel         Babel  up  2026-12-17
  ibgp_sjc          BGP    up  06:50:51.486  Established
  ibgp_tyo          BGP    up  06:50:54.499  Established
  ibgp_kix          BGP    up  06:50:56.326  Established
  peer_sidereal_tor BGP    up  22:00:01.755  Established
All 4 nodes: nf_hooks_lwtunnel=0, NO_STRAY_QDISC, NO_STRAY_BH, NO_STRAY_IPERF3
TYO:5201 iperf3 PID 1613894 untouched
WAT & KIX configs confirmed restored: confirm_ticks=3, min_hold_s=30
```
