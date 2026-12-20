# Veer Verification & Benchmark Evidence (`v0.4.0`)

This document separates what is **automatically verified on every pull request in real Linux kernels** from what requires **operator-executed A/B or multi-week soak runs**, and states every methodological limitation up front.

## 1. Automated CI Verification Matrix (Reproducible on Every PR)

| Layer | Workflow / Command | Kernel / Environment | What It Proves |
| :--- | :--- | :--- | :--- |
| **Unit & Property Tests** | `cargo test --workspace --locked` (+ `--features fault-inject`) | Ubuntu Linux + Rust stable | 150+ unit tests across wire framing, BLAKE3 auth, gauge solver, CSPF (Color 10/20/30), Flex-Algo / TI-LFA 50-graph oracle, multi-transport selector/splicing/control-plane routing, netlink encoding/write-firewall/fault-inject, `veerctl init`, `veerctl doctor`, `ShadowPlanner`, and `veer-ab-probe` |
| **Synthetic Clock & Anti-Oscillation** | `cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` | Deterministic offline harness | 9 synthetic clock/drift/asymmetry scenarios (`12 / 222,240` wrong route-sec vs `RTT/2` `60,158`), fast-attack step latency, 20-headend anti-oscillation, plus 30 ppm 1 h dual-transport drift & reference-splice continuity (`delta_err=0.02 ms`, `div_err=0.21 ms`, `post_err=0.03 ms`) |
| **k=1 TI-LFA Exhaustive Verifier** | `veerctl verify-k1 --self-test` | Deterministic offline harness | Exhaustive single-link failure SID forwarding simulation on 12-node asymmetric topology (`0` loops, `0` blackholes) |
| **uAPI ABI Guard** | `ci.yml` (`uapi-verify`) | Linux `/usr/include/linux/*.h` | Compiles C against real kernel headers and checks 23 Rust netlink/BPF/WireGuard uAPI constants for exact numeric equality |
| **T1 Hosted Kernel & eBPF Verifier** | `ci.yml` (`kernel-t1`) | GitHub `ubuntu-latest` (currently Linux `7.0.x`) | Unprivileged & privileged `veerctl doctor --json` (13 checks), bind-mount root-netns spoof hard rejection, `bpftool prog loadall` across all 4 `.bpf.o` objects (all 11 programs) + 7/7 live `pinned_bpf_abi`, live `Observe` / `Simulate` zero-write proof, live `veerctl init` `0600` + `wg-*` / `wg-<peer>-<tx>` multi-transport auto-grouping |
| **T2 Real Kernel (Hosted Latest)** | `kernel-t2.yml` (`t2-hosted-latest`; runs on code/script/bench PRs, `main`, and weekly) | GitHub `ubuntu-latest` (asserted `>= 6.12`, currently Linux `7.0.x`) | `veerctl doctor` pass gate, `demo/run.sh`, 6-node Flex-Algo + 40 B SRv6 `encap.red` TI-LFA (`scripts/test-flex-tilfa-netns.sh`), WireGuard cone + symmetric NAT (`scripts/test-wg-nat-netns.sh`), 6-scenario fault-injection suite (`scripts/ci/test-fault-injection.sh`), `RTM_NEWNEXTHOP` replace atomicity & SRv6 `dst_cache` refresh (`scripts/ci/test-nexthop-replace-atomicity.sh`), end-to-end dual-stack IPv4+IPv6 WireGuard multi-transport test (`scripts/test-multi-transport-netns.sh`, cells `F11`/`F12`, including 13 s silent primary blackhole `> lsa_ttl_s`, primary recovery/unsplice, and `wg-t1` flap `proto 4` self-heal), `bench/ab/run.sh --smoke` (`F0`/`F1`), and `F6`/`F7` repeat-restoration check |
| **T2 Real Kernel (Linux 6.12 LTS)** | `kernel-t2.yml` (`t2-virtme-612-lts`; runs on code/script/bench PRs, `main`, and weekly) | Debian 13 `linux-image-6.12.*-amd64` in `virtme-ng` (KVM) | Same real-kernel suite booted inside Linux `6.12.y` LTS (`uname -r` asserted `6.12.*`, `veerctl doctor`, `demo/run.sh`, `test-flex-tilfa-netns.sh`, `test-wg-nat-netns.sh cone`, all 6 fault-injection tests, `test-nexthop-replace-atomicity.sh`, `test-multi-transport-netns.sh`, and verified `ALL_T2_612_LTS_CHECKS_PASSED` marker) |
| **Release Binary Hygiene** | `ci.yml` & `release.yml` | `x86_64` & `aarch64` `musl` | Static linking check on both architectures, `x86_64` size gates (`veerd <= 2.5 MiB`, `veerctl <= 1.8 MiB`), and zero `VEER_FI` fault-injection strings in all release binaries |

## 2. The 6 Real-Kernel Fault-Injection Proofs (`scripts/ci/test-fault-injection.sh`)

Every T2 run executes all 6 failure and safety scenarios against live Linux `6.12 LTS` and `7.0` kernels:

1. **`SIGKILL` crash & restart + startup orphan cleanup**: `veerd` is killed with `SIGKILL`; data-plane VRF SRv6 forwarding continues uninterrupted; four injected `proto 199` orphans (IPv4 route, IPv6 blackhole route, IPv4 policy rule, and nexthop object) are injected while down and automatically removed post-convergence on restart.
2. **Netlink failure injection (`VEER_FI_NETLINK`) + live kernel `ENODEV`**: a separate `--features fault-inject` build injects `ENOBUFS` on the first two IPv4 `RTM_NEWROUTE` attempts, proving 2PC refuses to commit (`active_hops == []`, `te_policy_dataplane_in_sync == 0`, `te_dataplane_apply_errors_total >= 1`) and self-heals on the next tick; then `sr0` is deleted and recreated (changing its kernel `ifindex`), proving live `ENODEV` cache invalidation and self-healing.
3. **Unidirectional network partition & LSA expiry**: `nftables` drops outbound UDP `52010` on relay `C` for longer than `lsa_ttl_s`; node `A` expires all `C`-originated edges while keeping direct `A <-> B` traffic alive, then repopulates cleanly after removing the filter.
4. **Scoped `--rollback` cleanliness**: asserts zero residual `proto 199` IPv4/IPv6 routes, IPv4/IPv6 rules, and nexthops while explicitly preserving `RTPROT_STATIC` (`proto 4`) IPv6 neighbor locator routes.
5. **Host root netns zero-contamination invariant**: snapshots host `ip route show table all`, `ip -6 route show table all`, `ip rule show`, `ip -6 rule show`, `nft list ruleset`, and `sysctl net.netfilter.nf_hooks_lwtunnel` before and after the entire suite and diffs them byte-for-byte.
6. **`Observe` and `Simulate` zero-write invariant**: runs `veerd --mode observe` and `veerd --mode simulate` under `+80 ms` unidirectional `B -> A` delay; proves `te_write_blocked_total == 0`, byte-identical kernel route/rule tables, and `/v1/plan` switching `planned_hops` from `[2, 1]` to `[2, 3, 1]` with `planned_switches_total >= 1`.

## 3. Reproducible A/B Benchmark Suite (`veer` vs. `babeld` Babel-RTT vs. Static)

The repository includes the full pre-registered 11-cell A/B testbed:

- **Pre-registered matrix**: [`eval/ab/matrix.toml`](../eval/ab/matrix.toml) (`F0..F10` single-transport cells plus `F11..F12` dual-stack multi-transport cells executed in T2 CI via `scripts/test-multi-transport-netns.sh`).
- **Frozen competitor profiles**:
  - `static`: direct shortest-hop static IPv4 route.
  - `veer`: `v0.3.0` SRv6 uSID Color 10 defaults (`probe_interval_ms = 50`, `confirm_ticks = 2`, `min_hold_s = 5`, `max_loss_ratio = 0.05`).
  - `babel-rtt-default`: upstream `babeld` with RFC 9616 defaults (`hello-interval 4`, `rtt-min 10`, `rtt-max 120`, `max-rtt-penalty 96`, `rtt-decay 42`). Note: with `max-rtt-penalty 96` on wired hop cost `96`, a single degraded hop caps at metric `192` vs `~227` for a 2-hop 30 ms relay, so default Babel-RTT cannot reroute around 1-hop delay faults; `babel-rtt-matched` is included specifically for reroute-capable comparison.
  - `babel-rtt-matched`: upstream `babeld` tuned for active RTT rerouting (`hello-interval 0.5`, `max-rtt-penalty 200`, `rtt-decay 64`) so a degraded 1-hop direct link (`96 + 200 = 296`) exceeds a healthy 2-hop relay (`~265`), enabling Babel-RTT to actively steer on symmetric (`F3`) and asymmetric delay faults.
- **6-namespace topology**: `srv6-lab-ab-{a,b,c,d,ha,hb}` with traffic sourced from isolated edge hosts `HA` (`10.99.1.2`) and `HB` (`10.99.2.2`) behind `A` and `B`, `tso/gso/gro` disabled, systems strictly run one at a time in seeded randomized trial order.
- **Ground-truth probe**: [`tools/ab-probe`](../tools/ab-probe/src/main.rs) (`veer-ab-probe`, `publish = false`) stamps kernel `CLOCK_MONOTONIC_RAW` across namespaces and writes raw per-packet `sent_*.csv` and `recv_*.csv`.
- **Statistical analyzer**: [`bench/ab/analyze.py`](../bench/ab/analyze.py) computes per-direction p50/p95/p99/p99.9 OWD, loss %, max continuous outage ms, time-to-steer ms, total & non-degraded-direction switches, wrong route-seconds, cumulative regret (`ms*s`), and 1000-resample bootstrap 95% CIs, publishing **all cells unconditionally** (including ties and losses such as `F3` and `F4` 3% loss).

### Running the A/B Suite Yourself

```bash
# Build release binaries + ground-truth probe
cargo build --release --locked -p veerd -p veerctl -p veer-ab-probe

# Quick smoke check (F0 + F1, 1 repeat, ~60 s)
sudo ./bench/ab/run.sh --smoke --out /tmp/veer-ab-smoke

# Full pre-registered 11-cell x 5-repeat benchmark (install babeld first for all 4 profiles)
sudo apt-get install -y babeld ethtool
sudo ./bench/ab/run.sh --repeats 5 --out ./ab-results-full
python3 ./bench/ab/analyze.py --dir ./ab-results-full
```

The automated T2 CI job runs `--smoke` on every PR to guarantee the harness, `veer-ab-probe`, `babeld` integration, and `analyze.py` stay executable and regression-free. Full 5-repeat `F0..F10` datasets are intentionally not fabricated or checked in as synthetic numbers; run the command above on your target Linux >= 6.12 machine and attach `manifest.json`, `summary.json`, `summary.md`, and compressed raw CSVs.

## 4. Disclosed Methodological Limitations

1. **Shared host clock in netns A/B tests**: Single-host namespaces share one `CLOCK_MONOTONIC_RAW`, so `bench/ab/run.sh` tests directional forwarding, convergence, and routing protocol behavior under zero oscillator drift. Independent crystal skew, step jumps, and anchor exit are evaluated separately by `veer-clock-harness` and still require multi-host WAN soak runs for real-world validation.
2. **No physical 10GbE line-rate test**: All single-host `veth` tests measure software forwarding and control-plane steering, not physical NIC line-rate or RFC 2544 NDR/PDR.
3. **Static baseline asymmetry**: As documented in [`docs/measurement.md`](measurement.md), Veer's same-source/same-destination path comparison is strictly clock-independent even under permanent static asymmetry, whereas displayed per-link absolute one-way delay relies on the symmetric idle baseline assumption.
4. **Long-duration production soak**: Automated CI proves functional correctness and crash recovery over minutes, not 7-to-30-day multi-region soak stability. Follow [`docs/soak-methodology.md`](soak-methodology.md) before promoting to critical production traffic.
