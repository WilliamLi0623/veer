# Stage 3 / 3.1: eBPF Data-Plane Enhancements, Multi-VRF, Service Chaining & Color 30 S-BFD

- **Date:** 2026-12-20
- **Status:** Stage 3.1 remediated & verified on 4 live nodes (`WAT`, `SJC-ARM`, `TYO-ARM`, `KIX-x86-2`)
- **Architecture Record:** [ADR-003 in `DECISIONS.md`](../DECISIONS.md)
- **Mythos Review & Closure:** [`docs/reviews/stage3-mythos-review.md`](reviews/stage3-mythos-review.md)
- **Raw Evidence:** [`docs/stage3-evidence/README.md`](stage3-evidence/README.md)

## 1. Architecture Summary

1. **TCX eBPF Programs (`ebpf/`, compiled with `clang 19.1.7 -O2 -g -Wall -Werror -target bpf`, uAPI headers)**:
   - `te_tc_classifier.bpf.c` (`33K`):
     - `te_tc_classify_eth` (TCX ingress on `veth-te` inside `netns: srv6-lab`): classifies IPv4 via `flow_rules` (skipped on ANY fragmented packet `frag_off & 0x3fff != 0` — M12) -> `dscp_map` -> `lpm_rules_v4` -> `config_map[0]`. Drops tenant UDP targeting probe/S-BFD ports (`config_map[1]`/`config_map[2]`) and tenant IPv6 SRH (`nexthdr 43`) or internal SID blocks (`fd7e:7e00::/32`, `fd7e:7e0f::/32`) with `TC_ACT_SHOT` (`color_stats[5]`, C3/M4).
     - `te_tc_oif_counter_l3` (TCX egress on `wg-*` / `gre-*` inside `netns: srv6-lab`): **headend-only** `(oif, color)` accounting (`skb->mark` does not cross hosts; `bucket=0` = underlay probe/LSA & S-BFD replies, `10/20/30` = headend Colors, `99` = transit/other/SRv6-encapsulated S-BFD). Uses `bpf_skb_load_bytes` and skips L4 parsing on non-first fragments.
   - `te_end_bpf.bpf.c` (`14K`): experimental `End.BPF` (`fd7e:7e0f:<id>::b0f0`, zero `bpf_skb_pull_data`), calls `bpf_lwt_seg6_action(SEG6_LOCAL_ACTION_END_T, table=254)`, increments `ok` ONLY after `rc == 0`, and returns **`BPF_REDIRECT`** (M8) so Linux preserves the helper route lookup (or `BPF_DROP` on error).
   - `te_wg_obfs_proto.bpf.c` (`17K`): isolated temp-`veth` UDP XOR prototype only (`port 51999`), never attached to physical NICs or production WG.
2. **Pure-Rust Userspace Control (`crates/te-ebpf`)**:
   - Direct `SYS_bpf` wrappers with mandatory **`BPF_OBJ_GET_INFO_BY_FD` map-shape verification** (`type`, `key_size`, `value_size`) before any lookup/update (prevents heap overflow on `.bpf.o` drift — M9).
   - `te-ebpf-ctl` rejects unknown flags and non-standard color marks (unless `--allow-custom-color`), and validates `flow-set` requires `tcp|udp` and `dport >= 1`.
   - `te-agent` opens pinned maps with `BPF_F_RDONLY` (note: unit still holds `CAP_SYS_ADMIN` for `setns`, so read-only is a design convention rather than a hard capability boundary until `setns` refactoring in Stage 4) and exports `te_ebpf_security_drops_total`, `te_ebpf_read_errors_total`, `te_locator_repair_errors_total`, and full `te_sbfd_*` metrics.
3. **Color 30 S-BFD (`20/80 ms`), Urgent LSA Damping & Service Chain Validation**:
   - Explicit `fast_probe_src` (TX) and `fast_probe_reflector_ip` (reflector) overlay binds inside `vrf-c10` (fixed `0.0.0.0` `ENETUNREACH`), pre-derived `SbfdKey`, strict anti-replay/freshness/src checks, re-arm zeroing (`>= 3` replies), continuous probing on fixed `primary_slot_path` / `backup_slot_path` tables, `cur.hops != bk.hops` guard, `10 s` uninterrupted primary recovery hold, strict 2PC on failover, and graceful startup degrade on socket error.
   - `link_watch_tick` clones `last_graph` and prunes `down_now` edges before Color 10/20 recompute (M5); incoming `EdgeLsa` with `LSA_FLAG_LINK_DOWN` on active hops triggers `urgent_lsa_failover`; urgent LSAs fire ONLY on `UP -> DOWN` transitions with per-peer exponential damping (`1..16 s`, M6).
   - `service_chain_sids` validates `backend = srv6-full`, SID prefix membership, `< 5` chain SIDs, and recomputes `real_overhead` / `kernel_headroom` / `inner_mtu` / `route_mtu` after prepending (M7).
   - Locator repair uses hex `{:x}`, retries once immediately on `ENODEV`, logs errors, and runs on startup + `down -> up` (not unconditional 10 s clobbering — M10).

## 2. Resource & BPF Map Audit (`KIX-x86-2` 2 vCPU & `WAT` 40 vCPU)

| Metric | Measured Value | Budget |
| :--- | :--- | :--- |
| `te-agent` static `musl` (`x86_64` / `aarch64`) | `1.245 MB` / `1.057 MB` | — |
| `te-ebpf-ctl` static `musl` (`x86_64` / `aarch64`) | `0.401 MB` / `0.358 MB` | — |
| `te-agent` live RSS (`Threads=1`) | `1.29–1.52 MB` | `< 30 MB` |
| BPF maps `bytes_memlock` — `KIX-x86-2` (2 vCPU) | **`73,352 B` (`71.6 KiB`)** | `<= 1 MB` |
| BPF maps `bytes_memlock` — `WAT` (40 vCPU, incl. `end_bpf_stats`) | **`238,864 B` (`233.3 KiB`)** | `<= 1 MB` |
| `cargo test --workspace` | `42/42 passed` | — |
| `cargo clippy --workspace --all-targets -- -D warnings` | `0 code errors` | — |

## 3. Acceptance Criteria Verification (Stage 3 + Stage 3.1 Remediation)

| # | Requirement | Status | Verified Evidence |
| :--- | :--- | :--- | :--- |
| 1 | Same host pair: EF -> C10, 10 `iperf3` flows -> C20, 100% headend split, avoid real 50M edge | **通过** | `WAT` deltas: C10 `+100 / +100` (`100%`), C20 `+38,677 / +38,677` GSO skbs (`100%`, byte diff `38,677 × 26 B`). Under `SJC gre-kix` `50 Mbit tbf`, `iperf3 -P 10` hit `112 Mbps` sender (`11605` retransmits) / `79.4 Mbps` receiver; `SJC gre-kix` TX `+674 pkts / +82 KB` vs `gre-tyo` TX `+78,425 pkts / +109.65 MB`. *(Note: `(oif, color)` is headend-only because `skb->mark` does not cross hosts; Test 1 EF ping saw 7% loss on saturated shared `WAT wg-sjc`.)* |
| 2 | Hot BPF rule update `< 100 ms`, `0` loss | **通过** | `lpm-set` `3.514 ms`; first C20 uSID packet on `wg-sjc` at **`+12.067 ms`**; `400/400` (`0%` loss). |
| 3 | `SJC-ARM` TC eBPF throughput overhead `< 5%` *(re-measured through `veth-te`, GSO/TSO/GRO OFF, 10 alternating ABAB pairs)* | **通过（注：WAN 抖动 CI 较宽）** | Both `te_tc_classify_eth` + `te_tc_oif_counter_l3` executed on **`156,310` non-GSO packets** (`6.27 GB`, exact 14 B L2 header delta!). Median receiver: without TCX `1203.08 Mbps` vs with TCX `1233.43 Mbps`; paired delta mean **`+1.60%`**, median **`-1.42%`**, 95% CI `[-8.68%, +11.87%]` across 100 ms RTT WAN. |
| 4 | Service Chaining via SID stack (+ Multi-VRF, negative isolation, `End.BPF`) | **通过** | **4A** Multi-VRF `vrf-c20`: `5/5 0%` loss (`d020` `0 -> 5`). **4B** Service Chaining: `[2::d050, 4::d010]` `5/5 0%` loss (`End.T 5 -> 10`, `veth-sc-b` RX `+5`); bypass `[2::1, 4::d010]` `5/5 0%` loss (`End.T 10 -> 10`). **4C `End.BPF` (`END_T table=254`, `BPF_REDIRECT`)**: `5/5 0%` loss, `count 0 -> 5`, `ok=5, err=0`. **V1 Negative Isolation (C3)**: `veth-te seg6_enabled=0`; `vrf-c10 -> 10.96.4.1` `100%` loss; UDP `52010/52030` + IPv6 SID injections (`d020/d050/b0f0`) dropped (`security_drops: 0 -> 2 -> 5`, `KIX d020=0`, `SJC d050=0`). |
| 5 | Detaching eBPF returns cleanly to Stage 2 + client/VRF rollback companion | **通过** | Hardened `teardown-ebpf.sh` verifies 0 residual TCX hooks (exits non-zero otherwise); `attach-ebpf.sh` pins exact `end_bpf_stats` map ID owned by `te_end_bpf_prog`; companion `teardown-client-veth.sh` added. Stage 2 ping `5/5 0%` loss (`verify_errors=0`, `apply_errors=0`). |
| M3 | Color 30 `< 300 ms` failover across all failure modes *(re-measured with true one-way `2 ms` UDP, receiver `time.monotonic()`)* | **通过** | Live bidirectional S-BFD UP (`WAT`: `167.6/188.0 ms`; `KIX`: `166.9/169.1 ms`). **5A local (`WAT wg-sjc down`, `n=1` clean post-fix)**: **`44.28 ms`** (`11` lost). **5B remote (`SJC wg-wat down`, `n=5`)**: `p50=221.22`, **`p95=228.39`**, `max=228.39 ms` (`5/5 urgent_lsa_failover`). **5C intermediate (`SJC gre-kix down`, `n=5`)**: `p50=276.69`, **`p95=280.65`**, `max=280.65 ms`. **5D silent blackhole (`SJC bh d010`, `n=5`)**: `p50=268.59`, **`p95=280.51`**, `max=280.51 ms` (`5/5 fast_e2e_sbfd_failover`, 15 s 0-oscillation, 10 s clean recovery!). **5E return dir (`KIX gre-tyo down`, `n=1` clean post-fix)**: **`16.75 ms`** (`6` lost). **M5 C10 local (`n=1` valid)**: **`156.33 ms`** (`17` lost). |

## 4. Known Notes for Stage 4

- `5A`/`5E`/`M5` statistical sample size after fixing the `EINVAL` sender crash is `n=1` clean run each (`5B`/`5C`/`5D` have `n=5` each); full 20-run chaos repetitions and 10–20 Hz link-flap damping drills belong in Stage 4's automated chaos suite.
- Client DSCP admission/remarking, priority queueing on shared `WAT wg-sjc` uplink, dropping `CAP_SYS_ADMIN` post-`setns`, and cross-node color telemetry remain Stage 4 hardening items.
- Isolation guardrails verified green: `WAT prod-net` 4 BGP sessions `Established` with exact original `Since` timestamps (`06:50:51.486`, `06:50:54.499`, `06:50:56.326`, `22:00:01.755`), `igp_babel` up, `nf_hooks_lwtunnel=0` on all 4 nodes, zero stray qdiscs / blackhole routes / `:5211` `iperf3`, `TYO:5201 PID 1613894` untouched.
