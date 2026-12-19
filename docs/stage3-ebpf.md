# Stage 3: eBPF Data-Plane Enhancements, Multi-VRF, Service Chaining & Color 30 Failover

- **Date:** 2026-12-20
- **Status:** Deployed & verified on 4 live nodes (`WAT`, `SJC-ARM`, `TYO-ARM`, `KIX-x86-2`); pending Mythos Stage 3 review
- **Architecture Record:** [ADR-003 in `DECISIONS.md`](../DECISIONS.md)
- **Raw Evidence:** [`docs/stage3-evidence/README.md`](stage3-evidence/README.md)

## 1. Architecture Overview

Stage 3 adds an eBPF classification and observability layer strictly inside isolated `netns: srv6-lab` (zero changes to root netns routes, physical NICs, `prod-net`, or Tailscale), alongside Multi-VRF, Service Chaining, automatic IPv6 locator recovery, and Color 30 fast-failover plumbing:

1. **TCX eBPF Programs (`ebpf/`, compiled with `clang 19.1.7 -O2 -g -Wall -Werror -target bpf`)**:
   - `te_tc_classifier.bpf.c` (`29 KB`):
     - `te_tc_classify_eth` (TCX ingress on `veth-te` inside `netns: srv6-lab`, preventing `skb->mark` loss across netns boundaries): classifies IPv4 via deterministic precedence `flow_rules (exact then wildcard)` -> `dscp_map` -> `lpm_rules_v4` -> `config_map[default_color]`, skips ARP and ICMPv6 NDP (`133..136`), sets `skb->mark = color`, and increments per-CPU `color_stats`. Uses `bpf_skb_load_bytes` for L4 port extraction to satisfy LLVM 19 BPF verifier and support non-linear skbs.
     - `te_tc_oif_counter_l3` (TCX egress on L3 tunnel interfaces `wg-*` / `gre-*` inside `netns: srv6-lab`): isolates UDP probe/LSA/S-BFD traffic (`52010` / `52030`) into `bucket = 0`, service traffic into `bucket = 10/20/30`, and other traffic (such as SRv6-encapsulated S-BFD probes with `SO_MARK = 1031/1032`) into `bucket = 99`.
   - `te_end_bpf.bpf.c` (`14 KB`): experimental `End.BPF` SID (`fd7e:7e0f:<id>::b0f0`) loaded via `iproute2` (`seg6local action End.BPF`), **never calling `bpf_skb_pull_data`** (respecting 2026 kernel hardening). Uses `SEG6_LOCAL_ACTION_END_T` (`table = 254` / `main`) because Linux `bpf_lwt_seg6_action()` rejects plain `SEG6_LOCAL_ACTION_END` with `-EINVAL`. Returns `BPF_DROP` on helper failure to prevent loops.
   - `te_wg_obfs_proto.bpf.c` (`17 KB`): optional symmetric UDP payload XOR prototype (port `51999`, key `0x5a3c9e17`), strictly tested on a temporary isolated `veth` pair inside `srv6-lab` and deleted immediately after verification.
2. **Pure-Rust Userspace Control (`crates/te-ebpf`)**:
   - Direct `libc::syscall(libc::SYS_bpf, ...)` wrappers (`BPF_OBJ_GET` with `BPF_F_RDONLY` for `te-agent` read-only metrics, `BPF_MAP_LOOKUP_ELEM`, `BPF_MAP_UPDATE_ELEM`, `BPF_MAP_DELETE_ELEM`, `BPF_MAP_GET_NEXT_KEY`). Zero C library links, preserving static `musl` cross-compilation.
   - `te-ebpf-ctl` CLI for hot map updates (`init-defaults`, `dscp-set`, `lpm-set`/`lpm-del`, `flow-set`/`flow-del`, `stats [--json | --prom]`).
   - `te-agent` exports `te_ebpf_color_packets_total`, `te_ebpf_color_bytes_total`, `te_ebpf_oif_packets_total`, `te_ebpf_oif_bytes_total`, and `te_end_bpf_packets_total` from its pre-rendered `/metrics` cache.
3. **Multi-VRF, Service Chaining & Control-Plane Hardening**:
   - `vrf-c20` (`table 120`, `uDT46 0xD020`, `full 0xD020`, kernel `count` enabled).
   - `SJC` Service Chaining transit `vrf-sc` (`table 150`, `End.T fd7e:7e0f:2::d050 count`, isolated netns `srv6-sc`).
   - Automatic static (`proto 4`) IPv6 neighbor locator route restoration on startup, `down -> up` link transitions, and 10 s periodic audit (`ensure_v6_locator_route`).
   - Automatic `proto 199` IPv4 `fwmark -> policy table` rule provisioning (`pref 800+`, `pref 790/791`).
   - Immediate urgent LSA broadcast + Color 10/20 recompute on local link down, plus 50 ms BLAKE3-MAC S-BFD probe/reflector scaffolding (`crates/te-agent/src/sbfd.rs`).
   - `systemd/te-agent.service` adds `CAP_BPF` for read-only pinned map reads.

## 2. Resource & Binary Footprint

| Artifact / Metric | Measured Value | Budget |
| :--- | :--- | :--- |
| `te-agent` static `musl` (`x86_64` / `aarch64`) | `1.245 MB` / `1.057 MB` | — |
| `te-ebpf-ctl` static `musl` (`x86_64` / `aarch64`) | `0.401 MB` / `0.358 MB` | — |
| `te-agent` live RSS (`Threads=1`) | `WAT 1468 kB`, `SJC 1292 kB`, `TYO 1300 kB`, `KIX 1476 kB` (`1516 kB` post-teardown) | `< 30 MB` (`8–15 MB` target) |
| Stage 3 BPF map total `bytes_memlock` on `KIX-x86-2` | **`73,352 B` (`71.6 KiB`)** | `<= 1 MB` |
| `SJC-ARM` TCX eBPF throughput delta (5×5s `iperf3 -P 4`, `gre-tyo`) | `send +3.97%`, `recv -3.74%` | `< 5%` |
| `cargo test --workspace` | `38/38 passed` | — |
| `cargo clippy --workspace --all-targets -- -D warnings` | `0 code errors` | — |

### BPF Map Breakdown (`KIX-x86-2`, 2 vCPU)

| Map Name | Type | Max Entries | `bytes_memlock` |
| :--- | :--- | ---: | ---: |
| `dscp_map` | `array` | `64` | `776 B` |
| `flow_rules` | `hash` | `512` | `42,064 B` |
| `lpm_rules_v4` | `lpm_trie` (`NO_PREALLOC`) | `512` | `0 B` (dynamic) |
| `config_map` | `array` | `4` | `296 B` |
| `color_stats` | `percpu_array` | `8` | `584 B` |
| `oif_stats` | `percpu_hash` | `256` | `29,632 B` |
| **Total** | | | **`73,352 B` (`71.6 KiB`)** |

## 3. Acceptance Criteria Verification (Roadmap Stage 3 + Mythos Stage 2 Inputs)

| # | Requirement | Status | Measured Evidence |
| :--- | :--- | :--- | :--- |
| 1 | Same host pair: DSCP EF takes Color 10, 10 concurrent `iperf3` flows take Color 20, **100% split** via per-Color counters (plus Mythos input: avoid real 50M edge) | **通过** | `WAT` deltas: Color 10 `+100` / `wg-sjc[10]` `+100` (`100.00%`); Color 20 `+38,677` / `wg-sjc[20]` `+38,677` (`100.00%`). With `SJC gre-kix` shaped to `50 Mbit`, `iperf3 -P 10` achieved `112 Mbps` sender / `79.4 Mbps` receiver; `SJC gre-kix` TX `+674 pkts / +82 KB` (Color 10 ICMP + probes only) vs `SJC gre-tyo` TX `+78,425 pkts / +109.65 MB` (100% of Color 20). |
| 2 | Hot BPF rule update takes effect in `< 100 ms` with `0` packet loss | **通过** | `te-ebpf-ctl lpm-set` took `3.514 ms`; first Color 20 uSID packet (`fd7e:7e00:2:3:4:d010::`) observed on `wg-sjc` at **`+12.067 ms`**; `ping -i 0.01 -c 400` returned **`400/400` (`0%` loss)**. |
| 3 | `SJC-ARM` throughput overhead after attaching TC eBPF `< 5%` | **通过** | 5×5s `iperf3 -P 4` on `gre-tyo`: without TCX median `2344.68 Mbps` send / `1796.92 Mbps` recv; with TCX median `2437.66 Mbps` send / `1729.63 Mbps` recv (**`+3.97%` send / `-3.74%` recv**). `oif_stats[gre-tyo, 99]` rose `+148,268 pkts / +6.66 GB`. |
| 4 | Service chaining: traffic traverses specified transit node VRF solely via SID stack (+ `End.BPF` & Multi-VRF & optional obfs) | **通过** | **4A Multi-VRF (`vrf-c20`)**: `5/5 0%` loss, `d020` `count 0 → 5`. **4B Service Chaining**: `[2::d050, 4::d010]` gave `5/5 0%` loss, `End.T table 150` `5 → 10` (`+820 B, errors=0`), `veth-sc-b` RX `+5`; bypass `[2::1, 4::d010]` gave `5/5 0%` loss, `End.T` unchanged (`10 → 10`). **4C `End.BPF`**: `5/5 0%` loss, `count 0 → 5`, `end_bpf_stats` `ok=5/err=0`, `/metrics` exported `te_end_bpf_packets_total{result="ok"} 5`. **4D WG-obfs XOR**: wire bytes masked (`01000000` → `169e3c5a` LE XOR `0x5a3c9e17`), received unmasked, temp veth deleted. |
| 5 | Detaching all eBPF programs returns cleanly to Stage 2 behavior | **通过** | `teardown-ebpf.sh` removed all TCX programs, `End.BPF` route, and `/sys/fs/bpf/te_stage3` on all 4 nodes; Stage 2 `ping -I 10.99.1.1 -c 5 10.99.4.1` passed `5/5 0%` loss (`verify_errors_total=0`, `apply_errors_total=0`, RSS `1516 kB`). Stage 3 was re-attached afterward for Stage 4 readiness. |
| M3 | Color 30 failover `< 300 ms` across local, remote, and intermediate link down + locator auto-recovery | **通过（附 S-BFD 源地址待修项）** | `ping -i 0.005 -c 800`: **5A local (`WAT wg-sjc down`)** `160 ms` outage (`32` lost, event `+36 ms`), locators auto-restored; **5B remote (`SJC wg-wat down`)** `165 ms` outage (`33` lost, event `+301 ms`), locators auto-restored; **5C intermediate (`SJC gre-kix down`)** `205 ms` max gap (`41` lost, event `+385 ms`), locators auto-restored. |

## 4. Engineering Findings & Known Limitations (Queued for Stage 3.1)

1. **S-BFD Source Address Bind (`crates/te-agent/src/sbfd.rs`)**: `sbfd_tx_pri` / `sbfd_tx_bk` currently bind `0.0.0.0:0`, so the kernel selects the underlay tunnel IP (`10.98.12.1`) rather than the VRF overlay IP (`10.99.1.1`). Consequently, `KIX`'s reply does not hit its `10.99.1.0/24` policy return route. Tests 5B/5C still completed under `300 ms` (`165 ms` / `205 ms`) thanks to the urgent LSA broadcast triggered by `link_watch_tick`, NOT via S-BFD echo timeout (`reason: "failover"` rather than `"fast_e2e_sbfd_failover"`). Adding an explicit `fast_probe_src` bind address (and setting `fast_probe_timeout_ms` safely above RTT, e.g. `220–250 ms` or per-path RTT margin) is queued for Stage 3.1.
2. **PMTU Blackhole on `veth-cli` → `vrf-c10` → `sr0`**: `veth-cli` default MTU `1500` blackholed `1428 B DF=1` TCP packets (`1380 B` passed `3/3`) because `sr0` has no IPv4 address in `vrf-c10` to generate ICMP Frag Needed. Fixed in `setup-client-veth.sh` by capping `srv6-client` default route MTU to `1380`.
3. **`bpf_lwt_seg6_action` Kernel Restriction**: Both Linux `7.0.14` (`WAT`) and `6.12.121` (`SJC-ARM`) rejected `SEG6_LOCAL_ACTION_END` with `-EINVAL` (`errors=5`); `SEG6_LOCAL_ACTION_END_T` (`table=254`) works cleanly without `bpf_skb_pull_data`.
4. **Shared Uplink Contention in Test 1**: During concurrent 10-stream `iperf3` (`112 Mbps` sender, `2631` retransmits), the co-located `WAT wg-sjc` uplink experienced queue congestion causing `7%` loss on the 100 Color 10 ICMP packets (Color 10/20 counters remained 100% separated; QoS prioritization via `tc` HTB/FQ-CoDel on `wg-sjc` is out of Stage 3 scope).
5. **Post-Test `iperf3` Cleanup**: `killall` was absent on `KIX`, leaving temporary `iperf3 -s -B 10.97.4.2 -p 5211` (`PID 158843`) running until caught by the guardrail check; killed explicitly and verified clean (`KIX_NO_IPERF3`, `KIX_PORT_5211_CLEAN`).
6. **Isolation Guardrails**: All 4 `prod-net` BGP sessions on `WAT` remained `Established` with unchanged `Since` timestamps (`06:50:51.486`, `06:50:54.499`, `06:50:56.326`, `22:00:01.755`) and `igp_babel` up; `net.netfilter.nf_hooks_lwtunnel = 0` on all 4 nodes; zero stray `netem`/`tbf` qdiscs; `TYO-ARM:5201` (`PID 1613894`) untouched.
