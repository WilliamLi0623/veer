# Stage 5.1 re-review — veer @ 89d1e14

**Verdict: PASS WITH MINOR NOTES.** Both P0s are closed and every P1 that affected a headline claim is fixed or honestly re-scoped. I found no soak-safety bug in the diff; the remaining gaps are one overclaim, one latent script bug and missing test coverage.

This is a review of the inlined text only: I had no file or shell tools, so nothing was compiled or run. Code outside the hunks (the `sbfd_blackhole_nodes` and `jitter_edges` computation, the `else` of the main loop's `find()`, the XDP trial loop in the script) was not visible.

## Closure checklist

| Item | Status | Basis |
|---|---|---|
| **P0-1** label leak | **Closed** | `case_id` is removed from `AnomalySummary`; `build_llm_prompt` sends only raw edges and anonymized nodes/events; a unit test asserts no id, node or policy names. The doc now says the LLM has no accuracy advantage (11/12 vs 12/12). |
| **P0-2** Tier 1 attribution | **Closed (re-scoped)** | Relabelled as a closed-loop harness with no cross-backend ranking. The per-CPU data confirms the mechanism: XDP cells show cpu10 at 1.4–3.4%. The "+16.7%" claim is gone. |
| P1 truncated `duration` | Closed | `Instant` timing over `repeat`; the kernel figure is logged alongside. |
| P1 `retval` / `data_out` | **Partial** | Strong for `end`; vacuous for `encap` and weak for `ipv6` (gap 1). |
| P1 XDP vs VPP like-for-like | Closed | "Microbenchmark" wording plus per-node clocks, which are consistent with the end-to-end rates. |
| P1 VPP thread unverified | Closed | `worker 0` on the stream; the parser requires the `Thread 1 vpp_wk_0 (lcore 10)` section. |
| P1 script asserts vs doc | Mostly closed | Exact `ev == pg` and an error allowlist are now enforced. `t1 - t0` still includes `vppctl` start-up (small underestimate, not disclosed). |
| P1 frame sizes / loss | Closed | `wire_avg`, tx/rx and loss% per trial; 78 B and the 21% loss cell are disclosed. |
| P1 VPP fwd slower than encap | **Open (mitigated)** | Still unexplained (0.377 vs 0.507 Mpps); only the no-ranking disclaimer covers it. |
| P1 ADR drift / unsupported sentence | Closed | ADR says 10M; the physical-NIC sentence is removed. |
| P1 prompt overfit / raw edges | Closed with note | Node-specific hints are gone and the LLM sees raw edges. "Held-out" is a misnomer (note 6). |
| P1 correlator artifact | Closed | At least two distinct neighbours required, with a unit test. |
| P1 eval design | Mostly closed | Exact edge-set grading, non-zero exit below 75%, healthy and reverse cases added. Still one run, one case per class; `expected_node: None` accepts any node. |
| P1 CLI hardening | Mostly closed | `env_clear` plus allowlist, `--tools ""`, `--setting-sources ""`, `--strict-mcp-config`, timeout. Binary is still found via `PATH`; timeout has a flaw (gap 5). |
| P1 commit acked before applied | Closed | `try_reserve()` before `commit()`, 503 without consuming the token. Residual in gap 4. |
| P1 `update_config` panic | Closed | Validates before mutating, returns `Result`, with a unit test. |
| P1 slowloris | Closed | One 2 s deadline around header and body. |
| P1 loopback + 32-byte token | Closed | `AgentConfig::validate()` plus unit test and live refusal. |
| P1 lenient `test-guardrails` / unscripted lifecycle | Closed | Exact status and error; commit, rate-limit and post-interval replay are scripted. The live 403 on replay is a real single-use proof. |
| P1 metric inconsistency | Closed | 4+4+2+2+1+1 = 14 = 12 cases + 2 lifecycle rejects; commits = 1. |
| P2 monotonic clock, `expect`, 400/411/413, status consistency, `?dry_run=1` on tune, newline in `reason`, `--token-env`, persistence note | Closed | All visible in the diff. |
| P2 hugepages restore, mktemp, `lscpu -e` | Closed with one bug | See gap 2. |
| P2 BPF license, SPDX, `openai-compat`, dead code | Closed | `"MIT"`; headers added; ADR and docstring corrected; both summary fields now used. |
| P2 test gaps | Partial | `update_config`, correlator, `extract_json_object`, eviction and non-finite are added. HTTP parser tests are not (gap 3). |
| P2 redaction | Partial | See gap 7. |
| P2 not addressed | Open (acceptable) | Unkeyed token, no state-version binding, `ct_eq` length leak, no auth throttle, no per-reject or peer audit, no-op tunes spend the budget, unlimited dry-runs evict the token queue. None is a safety issue with writes default-off on loopback. |

## Remaining gaps

1. **`data_out_verified=true` overclaims for two of three workloads** (`verify_xdp_test_run_output`).
   - **`encap`:** the check is length 64 and ethertype `0x0800`, which the untouched input packet satisfies. Your own unit test passes a pristine `build_xdp_bench_packet("encap")`.
   - **`ipv6`:** hop_limit in `[3,64]` also accepts the initial value 64.
   - **Fix:** assert the exact expected hop_limit for `repeat`, and for encap the clobbered MAC bytes left by the outer `daddr`. Otherwise word the doc as "retval verified; rotation verified for End only".

2. **Hugepages can still shrink a live pool** (`bench-stage5-r430.sh`). The script sets `vm.nr_hugepages=512` unconditionally, so a host that already has more than 512 loses pages during the run. It was harmless here because the original value was 0. Set `ORIG + 512` instead.

3. **New HTTP framing paths have no test and no live evidence.** The doc claims 411, 400, 413, `invalid_query` and 503 `queue_full`, plus the 2 s deadline. None is in the 12 cases or a unit test. The code reads correctly, but the claim rests on reading alone.

4. **Apply-side failure is still silent to the client.** If `update_config` returns `Err`, the 200 has already been sent, the shadow snapshot and commit counter are already updated, and the only trace is an `eprintln!`. The `find()`-miss case from the original finding is not visibly handled. This is now unreachable in practice, but an audit event or shadow rollback there would finish it.

5. **`run_local_claude` timeout does not drain pipes.** Stdout and stderr are read only after exit. A child that fills a pipe blocks and is reported as a 45 s timeout. It fails closed and the output here is small. `kill()` also reaches only the direct child.

6. **RCA wording.**
   - **"Held-out":** cases 09–12 were written in the same commit as the prompt rules that describe them. They add coverage but are not held out.
   - **"Strong zero-tool reasoning":** the prompt now contains the heuristic's full decision table with thresholds, so 11/12 measures rule-following.
   - **Verify:** the new `sbfd_blackhole_nodes` branch runs before the down-edge branches. Confirm the correlator only sets it when no edges are down.

7. **Redaction claim is still not strictly true.** The evidence README says all node identifiers are redacted, but `to-kix-c10` appears in the evidence, the doc and `te-rca/src/main.rs`. The review file and git history retain `Proxmox-WAT`. Soften the claim or rename the policy.

8. **Small doc and script nits.**
   - **"64 B" titles:** the ADR and script header still say 64 B, while Tier 1 frames are 78 and 60 B.
   - **Spread:** `xdp_tr_ipv6_fwd` rises monotonically across trials (28.6, 31.2, 33.0; 14% spread). That is a warm-up ramp; a longer warm-up fixes it without touching the governor. Quote the median until then.
   - **Outlier:** the 1.23 Mpps trial in `xdp_veth_ipv6` is disclosed but unexplained.
   - **Loss parser:** it silently reports 0% loss if the pktgen `Result:` regex ever fails to match. Make that an error.
   - **Temp dir:** the early `nf_hooks_lwtunnel` exit runs before the `trap`, so it leaves the `mktemp` directory behind.

None of these blocks Stage 5 closure. Gaps 1 and 2 are the ones I would fix before citing the Tier 2 XDP numbers or running the script on a host with hugepages in use.