# Stage 5 Evidence Summary (Sanitized)

All node identifiers, Tailscale IPs, public IPs, and ephemeral tokens are redacted.

## 1. Benchmark Raw Results (`scripts/stage5/bench-stage5-r430.sh`)

Host: `<NODE-A>` (`Intel(R) Xeon(R) CPU E5-2630 v4 @ 2.20GHz`, 40 vCPUs, Kernel `7.0.14-34-pve`, governor `schedutil`, `CPU_TX=8`, `CPU_DUT=10`, `CPU_RX=12`, `TRIALS=3`, `DUR=4s`).

### Tier 1: Shared `pktgen.ko` + `veth` (2 s warmup, `clone_skb 0`)

```text
--- TIER 1: LINUX KERNEL 7.0.14 (pktgen + veth, DUT CPU 10) ---
  [kernel_veth_ipv6_fwd_mpps] trial 1: rx_pkts=3692555 mpps=0.9296 Result: OK: 3972214(c3972214+d0) usec, 3692555 (62byte,0frags)
  [kernel_veth_ipv6_fwd_mpps] trial 2: rx_pkts=3736917 mpps=0.9464 Result: OK: 3948420(c3948420+d0) usec, 3736917 (62byte,0frags)
  [kernel_veth_ipv6_fwd_mpps] trial 3: rx_pkts=3778255 mpps=0.9511 Result: OK: 3972620(c3972620+d0) usec, 3778255 (62byte,0frags)
RESULT kernel_veth_ipv6_fwd_mpps: runs=[0.9296, 0.9464, 0.9511] mean=0.9424 median=0.9464 spread=2.28%
  [kernel_veth_srv6_encap_mpps] trial 1: rx_pkts=3249389 mpps=0.8162 Result: OK: 3980991(c3980991+d0) usec, 3249389 (60byte,0frags)
  [kernel_veth_srv6_encap_mpps] trial 2: rx_pkts=3191815 mpps=0.8051 Result: OK: 3964695(c3964695+d0) usec, 3191815 (60byte,0frags)
  [kernel_veth_srv6_encap_mpps] trial 3: rx_pkts=3200987 mpps=0.8108 Result: OK: 3947893(c3947893+d0) usec, 3200987 (60byte,0frags)
RESULT kernel_veth_srv6_encap_mpps: runs=[0.8162, 0.8051, 0.8108] mean=0.8107 median=0.8108 spread=1.37%
  [kernel_veth_srv6_end_mpps] trial 1: rx_pkts=2561661 mpps=0.6448 Result: OK: 3972910(c3972910+d0) usec, 2561661 (62byte,0frags)
  [kernel_veth_srv6_end_mpps] trial 2: rx_pkts=2566958 mpps=0.6463 Result: OK: 3971503(c3971503+d0) usec, 2566958 (62byte,0frags)
  [kernel_veth_srv6_end_mpps] trial 3: rx_pkts=2597083 mpps=0.6577 Result: OK: 3948802(c3948802+d0) usec, 2597083 (62byte,0frags)
RESULT kernel_veth_srv6_end_mpps: runs=[0.6448, 0.6463, 0.6577] mean=0.6496 median=0.6463 spread=1.99%

--- TIER 1: NATIVE XDP REDIRECT (pktgen + veth, DUT CPU 10) ---
  [xdp_veth_ipv6_mpps] trial 1: rx_pkts=3083489 dut_pkts=3083489 mpps=0.7888 Result: OK: 3908912(c3908912+d0) usec, 3083488 (62byte,0frags)
  [xdp_veth_ipv6_mpps] trial 2: rx_pkts=3060883 dut_pkts=3060883 mpps=0.7752 Result: OK: 3948732(c3948732+d0) usec, 3060883 (62byte,0frags)
  [xdp_veth_ipv6_mpps] trial 3: rx_pkts=2970310 dut_pkts=2970310 mpps=0.7523 Result: OK: 3948103(c3948103+d0) usec, 2970310 (62byte,0frags)
RESULT xdp_veth_ipv6_mpps: runs=[0.7888, 0.7752, 0.7523] mean=0.7721 median=0.7752 spread=4.73%
  [xdp_veth_encap_mpps] trial 1: rx_pkts=2976200 dut_pkts=2976200 mpps=0.7599 Result: OK: 3916446(c3916446+d0) usec, 2976200 (60byte,0frags)
  [xdp_veth_encap_mpps] trial 2: rx_pkts=2975088 dut_pkts=2975088 mpps=0.7519 Result: OK: 3957003(c3957003+d0) usec, 2975087 (60byte,0frags)
  [xdp_veth_encap_mpps] trial 3: rx_pkts=2940495 dut_pkts=2940495 mpps=0.7432 Result: OK: 3956598(c3956598+d0) usec, 2940495 (60byte,0frags)
RESULT xdp_veth_encap_mpps: runs=[0.7599, 0.7519, 0.7432] mean=0.7517 median=0.7519 spread=2.22%
  [xdp_veth_end_mpps] trial 1: rx_pkts=2939983 dut_pkts=2939983 mpps=0.7507 Result: OK: 3916434(c3916434+d0) usec, 2939983 (62byte,0frags)
  [xdp_veth_end_mpps] trial 2: rx_pkts=3029508 dut_pkts=3029508 mpps=0.7672 Result: OK: 3948865(c3948865+d0) usec, 3029508 (62byte,0frags)
  [xdp_veth_end_mpps] trial 3: rx_pkts=2987422 dut_pkts=2987422 mpps=0.7568 Result: OK: 3947620(c3947620+d0) usec, 2987422 (62byte,0frags)
RESULT xdp_veth_end_mpps: runs=[0.7507, 0.7672, 0.7568] mean=0.7582 median=0.7568 spread=2.18%

--- TIER 1: VPP 26.06 af_packet (pktgen + veth, main=12 worker=10) ---
  [vpp_veth_ipv6_fwd_mpps] trial 1: rx_pkts=1507203 mpps=0.3786 Result: OK: 3980724(c3980724+d0) usec, 1507203 (62byte,0frags)
  [vpp_veth_ipv6_fwd_mpps] trial 2: rx_pkts=1444180 mpps=0.3642 Result: OK: 3965470(c3965470+d0) usec, 1444180 (62byte,0frags)
  [vpp_veth_ipv6_fwd_mpps] trial 3: rx_pkts=1496610 mpps=0.3767 Result: OK: 3972707(c3972707+d0) usec, 1496610 (62byte,0frags)
RESULT vpp_veth_ipv6_fwd_mpps: runs=[0.3786, 0.3642, 0.3767] mean=0.3732 median=0.3767 spread=3.86%
  [vpp_veth_srv6_encap_mpps] trial 1: rx_pkts=2019099 mpps=0.5083 Result: OK: 3972357(c3972357+d0) usec, 2601959 (60byte,0frags)
  [vpp_veth_srv6_encap_mpps] trial 2: rx_pkts=2009123 mpps=0.5089 Result: OK: 3948205(c3948205+d0) usec, 2549544 (60byte,0frags)
  [vpp_veth_srv6_encap_mpps] trial 3: rx_pkts=1995099 mpps=0.5052 Result: OK: 3948829(c3948829+d0) usec, 2554114 (60byte,0frags)
RESULT vpp_veth_srv6_encap_mpps: runs=[0.5083, 0.5089, 0.5052] mean=0.5075 median=0.5083 spread=0.73%
  [vpp_veth_srv6_end_mpps] trial 1: rx_pkts=1493262 mpps=0.3759 Result: OK: 3972549(c3972549+d0) usec, 1493262 (62byte,0frags)
  [vpp_veth_srv6_end_mpps] trial 2: rx_pkts=1498594 mpps=0.3788 Result: OK: 3956192(c3956192+d0) usec, 1498594 (62byte,0frags)
  [vpp_veth_srv6_end_mpps] trial 3: rx_pkts=1517874 mpps=0.3829 Result: OK: 3964319(c3964319+d0) usec, 1517874 (62byte,0frags)
RESULT vpp_veth_srv6_end_mpps: runs=[0.3759, 0.3788, 0.3829] mean=0.3792 median=0.3788 spread=1.85%
```

### Tier 2: Pure Single-Core CPU Ceilings

```text
--- TIER 2: VPP 26.06 PURE SINGLE-CORE pg0 (main=12 worker=10) ---
  [vpp_pg_ipv6_fwd] trial 1: pg_pkts=58086400 ip6-lookup=58086400 dur=4.0108s mpps=14.4824
  [vpp_pg_ipv6_fwd] trial 2: pg_pkts=57814016 ip6-lookup=57814016 dur=4.0100s mpps=14.4176
  [vpp_pg_ipv6_fwd] trial 3: pg_pkts=57269760 ip6-lookup=57269760 dur=4.0090s mpps=14.2854
RESULT vpp_pg_ipv6_fwd_mpps: runs=[14.4824, 14.4176, 14.2854] mean=14.3951 median=14.4176 spread=1.37%
  [vpp_pg_srv6_encap] trial 1: pg_pkts=35550720 sr-pl-rewrite-encaps-v4=35550720 dur=4.0106s mpps=8.8643
  [vpp_pg_srv6_encap] trial 2: pg_pkts=35670528 sr-pl-rewrite-encaps-v4=35670528 dur=4.0097s mpps=8.8962
  [vpp_pg_srv6_encap] trial 3: pg_pkts=35889664 sr-pl-rewrite-encaps-v4=35889664 dur=4.0106s mpps=8.9486
RESULT vpp_pg_srv6_encap_mpps: runs=[8.8643, 8.8962, 8.9486] mean=8.9030 median=8.8962 spread=0.95%
  [vpp_pg_srv6_end] trial 1: pg_pkts=33903616 sr-localsid-un-perf=33903616 dur=4.0095s mpps=8.4558
  [vpp_pg_srv6_end] trial 2: pg_pkts=33261824 sr-localsid-un-perf=33261824 dur=4.0092s mpps=8.2963
  [vpp_pg_srv6_end] trial 3: pg_pkts=33302272 sr-localsid-un-perf=33302272 dur=4.0103s mpps=8.3042
RESULT vpp_pg_srv6_end_mpps: runs=[8.4558, 8.2963, 8.3042] mean=8.3521 median=8.3042 spread=1.91%

--- TIER 2: XDP BPF_PROG_TEST_RUN (CPU 10, warmup=1000000, repeat=10000000) ---
  [xdp_test_run_ipv6] trial 1: stats_delta=10000000 duration_ns_per_pkt=29 mpps=34.4828
  [xdp_test_run_ipv6] trial 2: stats_delta=10000000 duration_ns_per_pkt=28 mpps=35.7143
  [xdp_test_run_ipv6] trial 3: stats_delta=10000000 duration_ns_per_pkt=27 mpps=37.0370
RESULT xdp_test_run_ipv6_mpps: runs=[34.4828, 35.7143, 37.037] mean=35.7447 median=35.7143 spread=7.15%
  [xdp_test_run_encap] trial 1: stats_delta=10000000 duration_ns_per_pkt=54 mpps=18.5185
  [xdp_test_run_encap] trial 2: stats_delta=10000000 duration_ns_per_pkt=53 mpps=18.8679
  [xdp_test_run_encap] trial 3: stats_delta=10000000 duration_ns_per_pkt=53 mpps=18.8679
RESULT xdp_test_run_encap_mpps: runs=[18.5185, 18.8679, 18.8679] mean=18.7514 median=18.8679 spread=1.86%
  [xdp_test_run_end] trial 1: stats_delta=10000000 duration_ns_per_pkt=28 mpps=35.7143
  [xdp_test_run_end] trial 2: stats_delta=10000000 duration_ns_per_pkt=29 mpps=34.4828
  [xdp_test_run_end] trial 3: stats_delta=10000000 duration_ns_per_pkt=29 mpps=34.4828
RESULT xdp_test_run_end_mpps: runs=[35.7143, 34.4828, 34.4828] mean=34.8933 median=34.4828 spread=3.53%
```

## 2. Read-Only LLM RCA Eval (`te-rca eval-suite`)

- `heuristic`: `EVAL_SCORE = 7/8 (target >= 6/8)` (`chaos04_link_flap` misclassified as `transit_node_outage`).
- `local-claude` (`claude-haiku-4-5-20251001`): `EVAL_SCORE = 8/8 (target >= 6/8)`.

## 3. Bounded-Write Guardrail Test (Isolated `srv6-lab-s5`, `127.0.0.1:19186`)

```text
GUARDRAIL_REJECTION_SCORE = 12/12
  [1_missing_auth] http=401 rejected=true
  [2_wrong_auth] http=401 rejected=true
  [3_forbidden_netns] http=403 rejected=true
  [4_forbidden_proto] http=403 rejected=true
  [5_forbidden_nf_hooks] http=403 rejected=true
  [6_forbidden_delete] http=403 rejected=true
  [7_oob_hyst_low] http=403 rejected=true
  [8_oob_hyst_high] http=403 rejected=true
  [9_oob_hold_inverted] http=403 rejected=true
  [10_oob_loss_high] http=403 rejected=true
  [11_missing_dry_run_tok] http=403 rejected=true
  [12_tampered_diff_tok] http=403 rejected=true
COMMIT_1: {"committed":true,"diff":[{"after":"5.000","before":"3.500","field":"hysteresis_abs_ms"}],"policy":"to-kix-c10"} HTTP=200
COMMIT_2_RATELIMIT: {"error":"rate_limited","message":"minimum commit interval is 30s"} HTTP=429
te_write_commits_total 1
te_write_guardrail_rejects_total{reason="rate_limited"} 1
{"reason":"bounded_agent_tune","old_summary":"tune: hysteresis_abs_ms:3.500->5.000","new_summary":"reason: stage5 audit check",...}
```

## 4. Cleanup & Isolation Audit

```text
nf_hooks_lwtunnel=0
nr_hugepages=0
vpp_active=inactive vpp_enabled=disabled
vpp_procs=none
leftover_netns=none
leftover_s5_bins=none
leftover_s5_dirs=none
pktgen_loaded=unloaded
```

All 4 soak nodes (`<NODE-A>`, `<NODE-B>`, `<NODE-C>`, `<NODE-D>`) report `ActiveState=active`, `NRestarts=0`, `nf_hooks_lwtunnel=0`, 14/14 policies `te_policy_dataplane_in_sync=1`, `te_policy_degraded=0`, and `prod-net` BIRD 4/4 BGP `Established`.
