# Stage 5 / 5.1 Evidence Summary (Sanitized)

All node identifiers, Tailscale IPs, public IPs, and ephemeral tokens are redacted.

## 1. Stage 5.1 Benchmark Raw Output (`scripts/stage5/bench-stage5-r430.sh`)

```text
CPU(s): 40 | Model name: Intel(R) Xeon(R) CPU E5-2630 v4 @ 2.20GHz | governor: schedutil
NUMA-0 CPUs: 0,2,4,6,8,10,12,14,16,18,20 (TX=8, DUT=10, RX=12)

--- TIER 2: XDP MICROBENCHMARK (BPF_PROG_TEST_RUN, CPU 10, warmup=1000000, repeat=10000000, Instant timing) ---
  [xdp_test_run_ipv6]  trial 1: stats_delta=10000000 retval=1 kern=31ns elapsed=349.39ms ns=34.94 mpps=28.6216 data_out_verified=true
  [xdp_test_run_ipv6]  trial 2: stats_delta=10000000 retval=1 kern=28ns elapsed=320.35ms ns=32.03 mpps=31.2161 data_out_verified=true
  [xdp_test_run_ipv6]  trial 3: stats_delta=10000000 retval=1 kern=28ns elapsed=303.36ms ns=30.34 mpps=32.9639 data_out_verified=true
RESULT xdp_test_run_ipv6_mpps: runs=[28.6216, 31.2161, 32.9639] mean=30.9339 median=31.2161 spread=14.04%
  [xdp_test_run_encap] trial 1: stats_delta=10000000 retval=1 kern=54ns elapsed=577.50ms ns=57.75 mpps=17.3160 data_out_verified=true
  [xdp_test_run_encap] trial 2: stats_delta=10000000 retval=1 kern=54ns elapsed=576.76ms ns=57.68 mpps=17.3382 data_out_verified=true
  [xdp_test_run_encap] trial 3: stats_delta=10000000 retval=1 kern=54ns elapsed=586.13ms ns=58.61 mpps=17.0610 data_out_verified=true
RESULT xdp_test_run_encap_mpps: runs=[17.316, 17.3382, 17.061] mean=17.2384 median=17.3160 spread=1.61%
  [xdp_test_run_end]   trial 1: stats_delta=10000000 retval=1 kern=30ns elapsed=331.90ms ns=33.19 mpps=30.1300 data_out_verified=true
  [xdp_test_run_end]   trial 2: stats_delta=10000000 retval=1 kern=30ns elapsed=341.88ms ns=34.19 mpps=29.2499 data_out_verified=true
  [xdp_test_run_end]   trial 3: stats_delta=10000000 retval=1 kern=31ns elapsed=341.08ms ns=34.11 mpps=29.3187 data_out_verified=true
RESULT xdp_test_run_end_mpps: runs=[30.13, 29.2499, 29.3187] mean=29.5662 median=29.3187 spread=2.98%

--- TIER 1: CLOSED-LOOP VIRTUAL-WIRE HARNESS (pktgen + veth; NOT decoupled DUT core) ---
  [kernel_veth_ipv6_fwd_mpps]   runs=[0.8851, 0.9004, 0.9254] mean=0.9036 median=0.9004 spread=4.46% loss=0.00% wire=78.0B cpu_busy=[cpu8=91.8% cpu10=92.7% cpu12=5.9%]
  [kernel_veth_srv6_encap_mpps] runs=[0.8031, 0.7808, 0.7871] mean=0.7903 median=0.7871 spread=2.82% loss=0.00% wire=60.0B cpu_busy=[cpu8=92.0% cpu10=92.4% cpu12=5.9%]
  [kernel_veth_srv6_end_mpps]   runs=[0.6428, 0.6460, 0.6443] mean=0.6444 median=0.6443 spread=0.50% loss=0.00% wire=78.0B cpu_busy=[cpu8=91.8% cpu10=92.0% cpu12=5.9%]
  [xdp_veth_ipv6_mpps]          runs=[1.2300, 0.7659, 0.7709] mean=0.9223 median=0.7709 spread=50.32% loss=0.00% wire=64.0B dut=rx cpu_busy=[cpu8=93.2% cpu10=3.1% cpu12=3.1%]
  [xdp_veth_encap_mpps]         runs=[0.7834, 0.7857, 0.7713] mean=0.7801 median=0.7834 spread=1.85% loss=0.00% wire=46.0B dut=rx cpu_busy=[cpu8=93.2% cpu10=1.4% cpu12=0.9%]
  [xdp_veth_end_mpps]           runs=[0.7595, 0.7666, 0.7743] mean=0.7668 median=0.7666 spread=1.93% loss=0.00% wire=64.0B dut=rx cpu_busy=[cpu8=92.7% cpu10=3.4% cpu12=8.7%]
  [vpp_veth_ipv6_fwd_mpps]      runs=[0.3820, 0.3689, 0.3808] mean=0.3772 median=0.3808 spread=3.47% loss=0.00% wire=78.0B cpu_busy=[cpu8=91.8% cpu10=80.0% cpu12=6.0%]
  [vpp_veth_srv6_encap_mpps]    runs=[0.5030, 0.5077, 0.5110] mean=0.5072 median=0.5077 spread=1.58% loss=21.22-21.76% wire=60.0B cpu_busy=[cpu8=91.8% cpu10=94.4% cpu12=12.9%]
  [vpp_veth_srv6_end_mpps]      runs=[0.3825, 0.3725, 0.3761] mean=0.3770 median=0.3761 spread=2.65% loss=0.00% wire=78.0B cpu_busy=[cpu8=92.2% cpu10=80.0% cpu12=6.2%]

--- TIER 2: VPP 26.06 PURE SINGLE-CORE pg0 (worker 0, lcore 10, exact == pg_pkts, zero unexpected errors) ---
  [vpp_pg_ipv6_fwd]    runs=[15.4619, 14.5848, 15.0723] mean=15.0397 median=15.0723 spread=5.83% clocks=[pg-input=4.47e1,ethernet-input=1.44e1,ip6-input=1.85e1,ip6-lookup=4.91e1]
  [vpp_pg_srv6_encap]  runs=[8.7994, 8.8052, 8.9765]    mean=8.8604  median=8.8052  spread=2.00% clocks=[pg-input=4.55e1,ethernet-input=1.48e1,ip4-input=2.14e1,ip4-lookup=2.18e1,ip6-lookup=6.22e1,sr-pl-rewrite-encaps-v4=5.18e1]
  [vpp_pg_srv6_end]    runs=[8.0840, 8.4192, 8.4020]    mean=8.3017  median=8.4020  spread=4.04% clocks=[pg-input=4.52e1,ethernet-input=1.46e1,ip6-input=1.90e1,ip6-lookup=5.89e1,sr-localsid-un-perf=4.50e1]

nr_hugepages=0 | nf_hooks_lwtunnel=0 | vpp_active=inactive | vpp_enabled=disabled | vpp_procs=none | bench_netns=none | pktgen_loaded=unloaded | leftover_tmp_dirs=none
```

## 2. De-Leaked 12-Case RCA Eval (`te-rca eval-suite`)

- `heuristic`: `EVAL_SCORE = 12/12 (100.0%, target >= 75%)`
- `local-claude` (`claude-haiku-4-5-20251001`, zero `case_id`/`node_name`/`policy`, `--tools ""`, `--setting-sources ""`, `--strict-mcp-config`, `env_clear`): `EVAL_SCORE = 11/12 (91.7%, target >= 75%)` (only `chaos03_sub_hysteresis_jitter` predicted `healthy`).

## 3. Hardened Bounded-Write Guardrail Live Check (`srv6-lab-s5`, `127.0.0.1:19186`, `TE_WRITE_TOKEN`)

```text
Error: "agent_write_enabled requires loopback metrics_bind (got '192.0.2.1:19186')"
GUARDRAIL_REJECTION_SCORE = 12/12  (all exact HTTP status + JSON error strings matched)
  [lifecycle_commit_1] http=200 body={"committed":true,"diff":[{"after":"5.000","before":"3.500","field":"hysteresis_abs_ms"}],"policy":"to-kix-c10"}
  [lifecycle_rate_limit] http=429(exp=429) error='rate_limited'(exp='rate_limited')
  [lifecycle_replay_after_3s] http=403(exp=403) error='token_mismatch_or_expired'(exp='token_mismatch_or_expired')
GUARDRAIL_LIFECYCLE = PASS
te_write_commits_total 1
te_write_guardrail_rejects_total{reason="forbidden_field"} 4
te_write_guardrail_rejects_total{reason="missing_dry_run_token"} 1
te_write_guardrail_rejects_total{reason="out_of_bounds"} 4
te_write_guardrail_rejects_total{reason="rate_limited"} 1
te_write_guardrail_rejects_total{reason="token_mismatch_or_expired"} 2
te_write_guardrail_rejects_total{reason="unauthorized"} 2
{"reason":"bounded_agent_tune","old_summary":"tune: hysteresis_abs_ms:3.500->5.000","new_summary":"reason: test valid tune",...}
```

## 4. Post-5.1 `<NODE-A>` Soak & Cleanup Audit

```text
ActiveState=active NRestarts=0 MemoryCurrent=1220608 MemoryPeak=3497984
nf_hooks_lwtunnel=0 nr_hugepages=0 vpp=inactive/disabled leftover=none/none/none
prod-net BIRD: igp_babel up, 4/4 BGP Established
te_policy_dataplane_in_sync: 7/7 = 1 | te_policy_degraded: 7/7 = 0
```
