# Stage 5 review — veer

**Verdict: PASS WITH REMEDIATION.** Two of the five "PASS" rows in the executive summary do not hold as worded: the local-claude 8/8 and the Tier 1 "DUT = CPU 10" attribution. The guardrail core is sound and default-off, so soak safety is not at risk.

I had no file or shell tools in this session, so this is a review of the inlined text only. References are by file and symbol rather than line number. `api.rs` outside the diff, the middle of `te-ebpf/src/lib.rs`, and all of `hysteresis.rs` except the hunk were not visible. Kernel and VPP behaviour claims are from reasoning and memory, not from running anything; those are marked "verify".

| Axis | Result | Summary |
|---|---|---|
| 1. Benchmark | Tier 2: pass with caveats. Tier 1: fail as stated | Arithmetic checks out, but Tier 1 measures the harness, not a DUT core. |
| 2. LLM RCA | Fail as evidence | The answer label is in the prompt. |
| 3. Guardrails | Pass with remediation | Allowlist, bounds, token binding and single-use are correct; the commit hand-off and HTTP loop need work. |
| 4. Quality / license | Pass with remediation | Good guard unit tests; gaps elsewhere; BPF license string contradicts SPDX. |
| 5. Soak safety | Pass | Default `false`, fail-closed without a token, isolated netns. |

## P0 — invalidates a headline claim

**P0-1. Ground-truth leak into the LLM prompt** (`correlator.rs` `AnomalySummary.case_id`, `llm.rs` `run_local_claude`).
- `AnomalySummary` serializes `case_id`, and the whole summary is pasted in as `EVIDENCE`.
- The IDs are `chaos01_one_way_latency`, `chaos04_link_flap`, `chaos05_transit_node_outage`, and so on, a 1:1 map to the `root_cause_type` enum.
- The only case where the LLM beats the heuristic (case04) is one where the label is in the ID.
- Fix: mark `case_id` `#[serde(skip)]` or replace it with an opaque hash, then rerun.

**P0-2. Tier 1 does not measure a DUT pinned to CPU 10** (`bench-stage5-r430.sh` `run_veth_series`, doc §2.1). Your own evidence shows this:
- **Zero loss:** `rx_pkts` equals pktgen's sent count (±1) in all 24 trials except VPP encap, yet the rate varies 0.38–0.95 Mpps by backend. A saturated DUT on a separate core would drop, so the DUT work is running synchronously in the generator's send path.
- **Flat XDP:** Tier 1 XDP is 0.75–0.77 Mpps for all three workloads, for programs that Tier 2 measures at 19–36 Mpps. About 98% of the cost is harness.
- **Mechanism (verify):** native XDP on veth runs in the peer's NAPI, scheduled on the transmitting CPU. So `xdp_veth_*` most likely runs generator, DUT and sink all on CPU 8, and RPS is irrelevant. The `vrx` sink likewise runs on whichever CPU transmitted into it, not CPU 12.
- **Consequence:** the "+16.7% XDP vs kernel because no second FIB lookup" claim is unsupported. Kernel IPv6 forwarding beating XDP (0.94 vs 0.77) points the same way.
- Fix: record `mpstat -P 8,10,12` and `/proc/net/softnet_stat` per trial. Decouple with threaded NAPI pinned to CPU 10, or a `cpumap` redirect. Assert offered load exceeds delivered, or relabel Tier 1 as a lossless closed-loop harness rate with no cross-backend ranking.

## P1 — fix in Stage 5.1

### Benchmark

- **Truncated `duration`** (`lib.rs` `run_xdp_test_run`): the kernel returns integer ns per packet, truncated, so `1000/ns` is biased up by as much as 3.6%. The 7.15% spread also breaks ADR-005's own <5% criterion and was waived rather than fixed. Time the syscall with `Instant` and divide by `repeat`.
- **`retval` and `data_out` unchecked**: `stats_delta` does not prove the uSID shift ran in `xdp_tr_srv6_end`, because the stat is bumped even when the locator test fails. Assert `retval == XDP_DROP` and compare `data_out` to the expected state (10M mod 6 = 4 rotations; hop_limit is equally predictable).
- **The `xdp_tr_*` programs themselves are fine**: I traced the encap restore. The original Ethernet header is clobbered by `daddr[2..16]`, but `h_proto` is restored and the IPv4 header is untouched, so the buffer stays valid across repeats.
- **XDP vs VPP is not like-for-like**:
  - The XDP programs do no FIB or SID-table lookup (hardcoded constants, MACs from a one-entry array).
  - VPP `pg0` pays for `pg-input` buffer allocation and copy, `ethernet-input`, a real `ip6-lookup` and the drop path.
  - Report per-node clocks per packet from `show runtime` alongside the end-to-end figure, and say "XDP microbenchmark" rather than "IPv6 fwd".
- **VPP thread unverified**: the stream has no `worker` argument, and the parser's `re.search` takes the first thread section. Whether `pg-input` ran on core 10 or the main core 12 is not in evidence; assert it.
- **Script asserts less than the doc claims**:
  - "Verified `expected_node_vectors == pg_pkts`" is actually `> 100000` on each.
  - "Zero parse/drop errors" is never checked; `show errors` only runs on failure.
  - `t1 - t0` includes `vppctl` start-up, a small underestimate.
- **Frame sizes are not 64 B (verify)**: pktgen always appends its 16-byte `pktgen_hdr`. For IPv6, `pkt_size 62` leaves zero payload, so I believe `fill_packet_ipv6` raises it and the wire frame is 78 B. The `(62byte` in `Result:` is the configured size. Confirm with `ip -s link` bytes/packets. Actual sizes are then roughly 78 / 60 / 64 B across the tiers.
- **Undisclosed loss**: `vpp_veth_srv6_encap` delivers 2.0M of 2.55–2.60M sent (about 22% loss). It is the only lossy cell, so the table mixes lossless and lossy semantics.
- **Unexplained anomaly**: VPP forwarding (0.37) is slower than VPP encap (0.51), and pktgen's own offered rate differs 1.7× between those cells.
- **ADR-005 drift**: it says `1,000,000` repeats; the script uses 10M.
- **Unsupported sentence**: "physical NIC numbers will sit below Tier 2 and above Tier 1" has no evidence behind it. Delete it.

### RCA

- **Prompt overfit to the test set** (`llm.rs`): the rules cite "transit node (e.g. node 2)" and "endpoint (e.g. node 4)", which are the case05 and case08 answers. There is no held-out set.
- **The heuristic's one failure is a correlator artifact**: case04 omits node 2's other edges, so `all_edges_down_nodes` fires on one bidirectional link (`tot >= 2` counts both directions). Requiring at least two distinct neighbours likely makes the heuristic 8/8, leaving no measured LLM advantage.
- **The LLM never sees raw edges**: localization is done by the correlator, so the result is not attributable to the model.
- **Weak eval design**:
  - n=8, one case per class, single non-deterministic run.
  - No healthy, multi-fault or `reverse` case.
  - Inputs are pre-digested booleans such as `heartbeat_stalled`.
  - `grade_verdict` accepts any superset of the expected edges.
  - `eval-suite` exits 0 below target.
  - The heuristic's fallthrough labels a healthy network `sub_hysteresis_jitter`.
- **CLI hardening** (`run_local_claude`):
  - `--disallowedTools` is a denylist; MCP servers, hooks, plugins, user/project settings and CLAUDE.md in the working directory all still load. Prefer an empty tool allowlist and isolated config, checked against `claude --help` for your version.
  - Only three variables are removed; use `env_clear()` plus an allowlist and an absolute binary path.
  - "OAuth tokens stripped" is inaccurate: the CLI falls back to the stored login.
  - `wait_with_output` has no timeout.
- **What is right**: the LLM output is never wired to `propose-tune`. Keep it that way.

### Guardrails

- **Commit is acknowledged before it is applied** (`api.rs`, `let _ = tx.try_send(cmd)`). By then `commit()` has consumed the token, mutated the shadow snapshot, set the rate-limit clock, bumped `te_write_commits_total` and built the 200 response. A full or closed channel then drops the change with no audit event. The same happens if the main loop's `find()` misses the policy.
  - Fix: `try_reserve()` a permit before `commit()` and return 503 on failure, or wait for a oneshot ack from the main loop.
- **That divergence can panic the daemon** (`hysteresis.rs` `update_config`). `clamp(min, max)` panics if min > max, and only the shadow state is validated. Example: `min_hold_s=120` applied, `min_hold_s=10` dropped, then `max_hold_s=60` passes the guard but hits a real state of min 120 / max 60. Make `update_config` validate and return `Result`.
- **Slowloris regression** (`serve_agent_http`): the 500 ms timeout is per read, with no overall deadline. One byte every 400 ms holds a slot for nearly an hour, and 8 connections starve `/metrics` and `/healthz`. This code runs with writes disabled too. Wrap header and body reading in a single 2-second timeout.
- **Write API shares the metrics listener over plain HTTP**: nothing stops `agent_write_enabled = true` with a non-loopback `metrics_bind` or a one-character token. Refuse to start unless the bind is loopback and the token is at least 32 bytes.
- **`test-guardrails` is too lenient** (`te-rca/src/main.rs`): it accepts any 4xx, so a 404 or the wrong reason passes. Assert exact status and `error`.
- **Happy path, replay and rate-limit are not scripted**: they were manual steps. The live "replay" returned 429 from the rate limiter, so single-use was shown only in the unit test.
- **Evidence inconsistency**: the doc says two 429s (replay and fresh token), but the metric shows `rate_limited 1`.

## P2

### Guardrails

- **Token is unkeyed**: BLAKE3 over request hash, wall-clock second and a counter, so any bearer holder can predict it. It guarantees "commit equals previewed diff", not separation of duties. Use random bytes if roles are ever split.
- **Token not bound to state version**: the reviewed "before" can go stale between dry-run and commit. The min/max invariant is re-checked, so this is not a safety issue.
- **Wall clock for TTL and rate limit**: a forward step bypasses the interval. Use `Instant`.
- **`ct_eq` leaks length**; there is no auth-failure throttle.
- **`canonical_diff_hash` uses `unwrap_or_default()`**: a latent collision on serialization failure. Use `expect`.
- **Header handling**: a bad or oversized `Content-Length` is silently coerced; chunked bodies are treated as empty. Both fail closed, but should return 400/411/413.
- **Status inconsistencies**: `dry_run` returns 403 for malformed JSON where `commit` returns 400.
- **`POST /v1/policies/tune?dry_run=1` commits**: the query is ignored on that path.
- **Audit gaps**:
  - No peer address, token ID, dry-run issuance or per-reject record.
  - `reason` may contain newlines, which forges `AUDIT` lines via `eprintln!`.
  - The event sits in a 64-entry ring with best-effort shipping.
  - Tunes are not persisted across restart, which is undocumented.
- **No-op tunes and unlimited dry-runs**: a same-value tune spends the rate-limit budget, and dry-runs can evict the 16-token queue.
- **`te-rca --token` is on argv**, visible in the process list and shell history.
- **Confirmed fine**:
  - NaN/Inf is rejected by `is_finite()` and cannot be expressed in JSON anyway.
  - Duplicate keys, negative and overflowing integers are rejected by serde.
  - The policy-existence check runs on both steps.
  - Rate-limit-before-token ordering does not burn the token.

### Benchmark script

- **Hugepages**: `cleanup` sets `vm.nr_hugepages=0` unconditionally, even in `xdp-test-run` mode, and never saves the prior value. That is risky on a Proxmox host whose VMs use hugepages.
- **Predictable root-owned `/tmp` paths.**
- **NUMA and SMT unrecorded**: CPUs 8/10/12 are hardcoded; record `lscpu -e`.
- **n=3 × 4 s with drift**: `xdp_veth_ipv6` declines monotonically across trials.

### License and hygiene

- **BPF license mismatch** (`te_xdp_bench.bpf.c`): SPDX says `MIT OR Apache-2.0`, but `_license` is `"Dual MIT/GPL"`. No GPL-only helper is used, so either declare `"MIT"` or change the SPDX line.
- **Missing SPDX headers**: `te-agent/src/api.rs` and `te-agent/src/main.rs` start with `use` / `mod`.
- **Clean-room**: nothing in the visible code looks derived from other projects; VPP is used only as an external binary.
- **Redaction claims**:
  - The evidence README says identifiers are redacted, but ADR-005 and code comments name `Proxmox-WAT`.
  - The prompt says "anonymized", but it sends `wat/sjc/kix/tyo` and policy names.
- **ADR-005 lists an `openai-compat` backend** that does not exist in `RcaBackend`.
- **Test gaps**:
  - HTTP parser: split reads, `Content-Length` edge cases, overall deadline.
  - `update_config`.
  - Correlator and `extract_json_object`.
  - Token eviction and the non-finite path.
- **Dead code**: `jitter_edges` and `sbfd_blackhole_nodes` are computed but never used by the heuristic.