# Veer Verification & Benchmark Evidence (`v0.7.0`)

This document separates what is **automatically verified on every pull request in real Linux kernels** from what requires **operator-executed A/B or multi-week soak runs**, and states every methodological limitation up front.

## 1. Automated CI Verification Matrix (Reproducible on Every PR)

| Layer | Workflow / Command | Kernel / Environment | What It Proves |
| :--- | :--- | :--- | :--- |
| **Unit & Property Tests** | `cargo test --workspace --locked` (+ `--features fault-inject`, plus release `N = 1000` Flex & verify CPU gates) | Ubuntu Linux + Rust stable | 290+ unit and property tests across `v2` and `veer/v3` wire framing, RFC 8032/7748 Ed25519/X25519 & FIPS 203 ML-KEM-768 vectors, `veer-pqk/1` ladder/zeroize/allowlist and bounded model check (`F = 1, H = 14`; bounded testing, not a proof), dedup-before-verify & ingress damping, `SIGHUP` anti-rollback reload, monotonic silence-window flood DB eviction, origination damping, demand relay (1,000-graph Theorem R1 + memoization), robust Cauchy/Huber gauge & H14 scoped freeze, confirm-set/H21/H22 hysteresis, delta-shifted BF & 2-label non-backtracking DP, Suurballe-Tarjan Color 30, hard `min_path_mtu` / `min_link_mtu`, Flex-Algo SPT-DAG (10,000-seed bit-identity + sticky local-index `uA` + `N = 1000, d = 10` release `<= 50 ms` / `<= 4 MiB`), Route C `[[l2_services]]` follower 2PC / `CAP16_END_DX2` / rollback, multi-transport selector/splicing, netlink write-firewall/batch-verify/fault-inject, `aged_state_heap_budget` (24 h aged heap), `veerctl` (`init`, 18-check `doctor`, `estimate`, `mesh`, `plan`), and `veer-ab-probe` |
| **Synthetic Clock & Adaptive Cadence** | `cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` | Deterministic offline harness | 13 synthetic scenarios in versions after `v0.8.2`, 12 in `v0.8.2`: `S0..S7` (`12 / 222,240` wrong route-sec vs `RTT/2` `60,158`), `S8_subms_intra_region` (`0` freezes, `<= 2` BF passes), `S9_adaptive_cadence` (`80.8%` quiet probe savings, `0.057 ms` vs `0.026 ms` p99, `0` false `link_down`), `S9c_pin_flap` (`0` promos, `87.5%` post savings), `S9d_promotion_loss` (`0` false `link_down`), `S9e_epoch_raise` (`0` false `link_down` at a `v0.8.0`-like receiver), `S10_oneway_congest_4n` (`0 / 16,695` wrong vs `RTT/2` `675`, `0.19 ms` non-`A-B`, `0` freezes), `S10b_freq_plus_congest` (`0.18 ms`, `0` freezes), `S11_carry_cadence` (in versions after `v0.8.2`: `270 ms` detection on a data-carrying link vs `2120 ms` idle, `0` false `link_down`), fast-attack step latency, 20-headend anti-oscillation, plus 30 ppm 1 h dual-transport drift & reference-splice continuity |
| **k=1 TI-LFA Exhaustive Verifier** | `veerctl verify-k1 --self-test` | Deterministic offline harness | Exhaustive single-link failure SID forwarding simulation on 12-node asymmetric topology for both APSP and SPT-DAG (`132` checks each, `0` loops, `0` blackholes) |
| **uAPI ABI Guard** | `ci.yml` (`uapi-verify`) | Linux `/usr/include/linux/*.h` | Compiles C against real kernel headers and checks Rust netlink/BPF/WireGuard/`Seg6Local` (`END_DX2`, `END_B6_ENCAPS`) uAPI constants for exact numeric equality |
| **T1 Hosted Kernel & eBPF Verifier** | `ci.yml` (`kernel-t1`) | GitHub `ubuntu-latest` (currently Linux `7.0.x`) | Unprivileged & privileged `veerctl doctor --json` (18 checks including `scale_headroom`, `sid_partition`, Route B `l2_mtu`, `wg_pq_psk`, and Route C `l2_services`), `--check-config --json` `scale` report, bind-mount root-netns spoof hard rejection, `bpftool prog loadall` across all 5 `.bpf.o` objects (incl. `te_l2_pw.bpf.o` & 256-slot `te_tc_classifier.bpf.o`) + live `pinned_bpf_abi`, byte-exact `BPF_PROG_TEST_RUN` cases for the production `te_l2_pw.bpf.o` (`crates/veer-ebpf/tests/l2_pw_test_run.rs`: untagged, 802.1Q / 802.1ad, QinQ, synthetic TCP/UDP GSO, `max_frame` boundaries; also run on Linux 6.12 in the `kernel-t2` `l2-eline` shard; redirect target and real GSO are not observable this way), live `Observe` / `Simulate` zero-write proof, live `veerctl init`, and live 4-node `MX-N4` mixed-epoch test (`scripts/test-v3-epoch-netns.sh`) |
| **T2 Real Kernel (Hosted Latest)** | `kernel-t2.yml` (`t2-hosted-latest`, sharded into `functional-core` / `functional-failover` / `l2-eline` / `pq-1-7` / `pq-8-9` / `ab-smoke` / `ab-restore` runners; runs on code/script/bench PRs, `main` pushes that change more than docs, and weekly) | GitHub `ubuntu-latest` (asserted `>= 6.12`, currently Linux `7.0.x`) | `veerctl doctor` pass gate, `demo/run.sh`, 6-node Flex-Algo + 40 B SRv6 `encap.red` TI-LFA (`scripts/test-flex-tilfa-netns.sh`), WireGuard cone + symmetric NAT (`scripts/test-wg-nat-netns.sh`), 6-scenario fault-injection suite (`scripts/ci/test-fault-injection.sh`), `RTM_NEWNEXTHOP` replace atomicity & SRv6 `dst_cache` refresh (`scripts/ci/test-nexthop-replace-atomicity.sh`), S-BFD multi-path bidir-cut (`scripts/test-sbfd-bidir-cut-netns.sh`, `S1..S8`), native PQ WireGuard PSK rotation (`scripts/test-wg-pq-psk-netns.sh`, `PQ-1..PQ-9`), Route C L2 E-Line (`scripts/test-l2-eline-netns.sh`, `c = 1` / `c = 2` / Flex and fault matrix `L2-M1..L2-M5`), dual-stack multi-transport (`scripts/test-multi-transport-netns.sh`, `F11`/`F12`), mixed-transport relay (`scripts/test-mixed-transport-relay-netns.sh`, `F13`), no-restart recovery (`scripts/test-recovery-netns.sh`), `bench/ab/run.sh --smoke` (`F0`/`F1`), and `F6`/`F7` repeat-restoration check |
| **T2 Control-Plane Scale Smoke** | `kernel-t2.yml` (`t2-scale-smoke`, one runner per blind/demand pair; on the same triggers) | GitHub `ubuntu-latest` (Linux `>= 6.12`) | Executes `scripts/bench-control-plane-scale.sh --mode ci-smoke --out /tmp/veer-scale-ci` (`S-N4-{blind,demand}-L0.5`, `S-N10-{blind,demand}-L0.5`, `C-N10-{blind,demand}`) and enforces all Gates `G1..G11`; `scripts/ci/scale-shard-cells.py` fails the run if a `ci-smoke` cell is unassigned or a blind/demand pair is split |
| **T2 Real Kernel (Linux 6.12 LTS)** | `kernel-t2.yml` (`t2-virtme-612-lts`, sharded into `functional-core` / `functional-failover` / `l2-eline` / `pq-1-7` / `pq-8-9` / `scale` guests; runs on code/script/bench PRs, `main` pushes that change more than docs, and weekly) | Debian 13 `linux-image-6.12.*-amd64` in `virtme-ng` (KVM) | Same real-kernel suite booted inside Linux `6.12.y` LTS (`uname -r` asserted `6.12.*`, `veerctl doctor`, `demo/run.sh`, `test-flex-tilfa-netns.sh`, `test-wg-nat-netns.sh cone`, all 6 fault-injection tests, `test-sbfd-bidir-cut-netns.sh`, `test-wg-pq-psk-netns.sh`, `test-l2-eline-netns.sh`, `test-nexthop-replace-atomicity.sh`, `test-multi-transport-netns.sh`, `test-mixed-transport-relay-netns.sh`, `test-recovery-netns.sh`, `[6.12 T2-7]` `S-N4-{blind,demand}-L0.5` scale smoke, and verified `ALL_T2_612_LTS_CHECKS_PASSED` marker) |
| **Release Binary Hygiene** | `ci.yml` & `release.yml` | `x86_64` & `aarch64` `musl` | Static linking check on both architectures, `v0.7.0+` static size gates (`veerd`: `x86_64 <= 4.00 MiB`, `aarch64 <= 3.50 MiB`; `veerctl <= 2.50 MiB`), `bloat-summary.json` per-crate trend alarms, and zero `VEER_FI` fault-injection strings in all release binaries. `release.yml` installs and removes the `.deb`, `.rpm`, `.apk` and Arch packages on amd64, and the `.deb`, `.rpm` and `.apk` packages on native arm64 runners; for the arm64 Arch package (no official image) it checks the signature and runs the binaries |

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

- **Pre-registered matrix**: [`eval/ab/matrix.toml`](../eval/ab/matrix.toml) (`F0..F10` single-transport cells plus `F11..F12` dual-stack multi-transport cells executed in T2 CI via `scripts/test-multi-transport-netns.sh`, and `F13`, a 3-node path whose segments use different underlay protocols, via `scripts/test-mixed-transport-relay-netns.sh`).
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

Each run needs a fresh `--out` directory. Outside a git checkout (for example an `rsync`ed tree) pass `--git-commit <40 hex>`; `sudo` may drop `BENCH_GIT_COMMIT`.

The automated T2 CI job runs `--smoke` on every PR to guarantee the harness, `veer-ab-probe`, `babeld` integration, and `analyze.py` stay executable and regression-free. Full 5-repeat `F0..F10` datasets are intentionally not fabricated or checked in as synthetic numbers; run the command above on your target Linux >= 6.12 machine and attach `manifest.json`, `summary.json`, `summary.md`, and compressed raw CSVs.

### Bench Provenance Manifests

`bench/ab/run.sh`, `scripts/bench-control-plane-scale.sh` and `scripts/bench/bench-l2-tcx.sh` record the full git commit (and whether tracked files were modified) plus a SHA-256 and version string for each binary under test ([`bench/manifest.py`](../bench/manifest.py), `manifest.json` `schema_version` 2; the L2 bench writes the same fields into `summary.json`). The A/B suite includes `babeld` when a `babel-*` system is selected; the L2 bench records `bpftool` and the BPF object (hash only, an object file has no version). A run fails before creating any namespace if something cannot be identified, and fails afterwards if a binary changed while it ran. Only that final check sets `binaries_verified`, so an aborted or failed run stays unverified. Both `analyze.py` scripts refuse results whose manifest is incomplete or unverified, and the scale analyzer also refuses a `--veerctl` other than the recorded one.

The manifest shows which bytes ran and which tree the harness ran from. It does not prove the binaries were built from that commit; a dirty tree is reported, not rejected.

Results recorded before these fields existed are read with `--legacy-unverified`, which marks them **UNVERIFIED** and writes nothing:

```bash
python3 ./bench/scale/analyze.py --dir bench/scale/results/v0.7.0/dual-xeon-k7.0 --legacy-unverified
```

The committed archives hold `summary.json` but not the per-cell inputs, so this re-renders the stored results and gate verdicts; it does not recompute them.

## 4. Control-Plane Scale Benchmark (`scripts/bench-control-plane-scale.sh`)

`v0.6.0` expands the pre-registered, reproducible multi-node control-plane scale benchmark suite to **22 cells** covering `N = 4..50` full meshes, `N = 100 (d = 10)` bounded-degree meshes, `veer/v3` Ed25519/X25519 `enforce` mode, H17 adaptive probing, and live mixed-version `v0.5.0` + `v0.6.0` epoch transitions:

- **Pre-registered matrix**: [`bench/scale/matrix.toml`](../bench/scale/matrix.toml) (`ci-smoke`, `612-smoke`, `v06-scale`, and `standalone` profiles covering `S-N{4,10,20,32,50}-{blind,demand}`, `S-N50-demand-L0.5-v3-enforce`, `S-N32-demand-L0-adaptive`, `S-N100-d10-demand-L0.5{,-v3-enforce}`, `C-N{10,20}-{blind,demand}`, `P-N10-T2-{blind,demand}-L0.5`, `MX-N10`, and `W-N4`).
- **Isolated driver**: [`scripts/bench-control-plane-scale.sh`](../scripts/bench-control-plane-scale.sh) creates all veth links inside ephemeral `srv6-lab-sc-*` namespaces (never touching root netns, checked byte-for-byte by Gate `G10`), runs every `veerd` in `execution_mode = "observe"` under `prlimit --nofile=256` (zero `proto 199` writes, Gate `G11`), and injects `tc netem` loss on hub egress so node TX counters represent pre-loss ground truth. `MX-N10` runs five real `veerd 0.5.0` binaries alongside five candidate (`enforce`/`auto`) daemons (`veerd 0.6.0` in the archive). A selected cell that needs an older release fails the preflight without `--veerd-v05` (`MX-N10`) or `--veerd-v06` (`MX-N10-v07`); the current binary is never substituted.
- **Calibration & gate verifier**: [`bench/scale/analyze.py`](../bench/scale/analyze.py) cross-checks application counters against netdev bytes (`G2`, `<= 1.5%` over a window of whole LSA refresh periods; `C-*` cut cells `<= max(2%, 200/duration_s)`), calibrates against `veerctl estimate --json` (`G1`), validates graph completeness and zero capacity rejects (`G3`), checks zero RX drops (`G4`), verifies `demand` relay reduction (`G5`), origination rate bounds (`G6`), asymmetric cut delivery & observer convergence (`G7`), RSS/tick budgets (`G8`/`G9`), real `wireguard.ko` outer byte overhead (`W-N4`), plus `v0.6.0` `v3` verify CPU `<= 2%`, `bad_sig == 0`, H17 `<= 378 kbps` / `0` false `link_down`, and `MX-N10` 3-phase upgrade/revert assertions.
- **Archived Linux `7.0.14` evidence**: full sanitized 8-cell `v0.7.0` closure archive (8/8 PASS, covering `S-N10-{blind,demand}-L0.5`, `W-N4`, real-`v0.6.0` `MX-N10-v07`, kernel-WG `S-N10-wg-v3-pq`, `S-N32-demand-L0-adaptive`, `S-N50-demand-L0.5-v3-enforce`, and `S-N100-d10-demand-L0.5-v3-enforce-mc`) is committed under [`bench/scale/results/v0.7.0/dual-xeon-k7.0/`](../bench/scale/results/v0.7.0/dual-xeon-k7.0/), alongside the 22-cell `v0.6.0` archive ([`bench/scale/results/v0.6.0/dual-xeon-k7.0/`](../bench/scale/results/v0.6.0/dual-xeon-k7.0/)) and historical `v0.5.0` archive, and summarized in [`docs/benchmarks.md`](benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived).

- **v0.8.0 S-BFD evidence-window**: the v0.8.0 candidate passed mandatory S18 and S19 guards on hosted Linux `7.0.0-1024-azure` and `virtme-ng` Linux `6.12.117+deb13-amd64`. S1 measured `355--365 ms` and `360--370 ms`, S2 measured `440 ms` and `430--440 ms`, and S4 measured `375 ms` and `370--385 ms` on the two lanes respectively. The v0.8.0 candidate removed the experimental forward-path echo, so there is no forward-echo kernel evidence to report.

## 5. Joint Stage 0 Kernel Verification (`S0-1..S0-9`, `v0.6.0` & `v0.7.0` Re-Run)

Before enabling multi-container SRv6 uSID carriers (`A6`), freezing the L2 carrier map ABI v1 (`F4`), or shipping `v0.7.0` Route C L2 forwarding with default `usid_max_containers = 2`, [`scripts/lab/stage0-joint.sh`](../scripts/lab/stage0-joint.sh) executes the 9 pre-registered kernel cases in [`bench/stage0/matrix.toml`](../bench/stage0/matrix.toml) inside ephemeral `srv6-lab-l2-*` namespaces (`proto 199`) with byte-identical before/after verification of host root-netns IPv4/IPv6 routes, policy rules, `nftables` ruleset, and `net.netfilter.nf_hooks_lwtunnel` (`expires <N>sec` SLAAC RA countdown normalized; kernel tunnel modules are preloaded before taking the baseline snapshot).

Both `v0.6.0` and `v0.7.0` re-runs passed **9/9** (`root_netns_byte_identical = true`):
- `v0.7.0` Linux `7.0.14-34-pve` (`x86_64`): [`bench/stage0/results/v0.7.0/dual-xeon-k7.0/stage0-joint-summary.md`](../bench/stage0/results/v0.7.0/dual-xeon-k7.0/stage0-joint-summary.md) (and `v0.6.0`: [`bench/stage0/results/v0.6.0/dual-xeon-k7.0/summary.md`](../bench/stage0/results/v0.6.0/dual-xeon-k7.0/summary.md))
- `v0.7.0` Linux `6.12.117+deb13-cloud-amd64` (`x86_64`): [`bench/stage0/results/v0.7.0/cloud-x86-k6.12/stage0-joint-summary.md`](../bench/stage0/results/v0.7.0/cloud-x86-k6.12/stage0-joint-summary.md) (and `v0.6.0`: [`bench/stage0/results/v0.6.0/cloud-x86-k6.12/summary.md`](../bench/stage0/results/v0.6.0/cloud-x86-k6.12/summary.md))

| Case | Result (`6.12 LTS` & `7.0`) | Verified Kernel Measurement |
| :--- | :--- | :--- |
| **`S0-1`** | **PASS** | Transit `End` next-csid + egress `End.DX2` decapsulates to `oif` with bidirectional L2 Ethernet delivery |
| **`S0-2`** | **PASS** | TCX ingress `bpf_skb_change_head` + constant-length `bpf_skb_store_bytes` (`54 B` / `78 B` / `94 B`) into `sr0` passes verifier and delivers live `End.DX2` frames |
| **`S0-3`** | **PASS** | 256 KiB TCP stream over `veth` with GSO/GRO enabled (`200+` GSO super-packets) completes across TCX L2 encap + `End.DX2` with exact SHA-256 match (hardware NIC TSO segmentation remains for `v0.7` Route C) |
| **`S0-4`** | **PASS** | In-program `max_frame = 1380 B` passes 1342 B frames and drops 1422 B frames (`TC_ACT_SHOT`, counter verified) |
| **`S0-5`** | **PASS** | Route B over SRv6 uSID (`U=1420, S=40 -> L3=1380`): `DF=1` max payload matches `GRETAP = 1342 B` (`L=38`), `VXLAN = 1330 B` (`L=50`), `L2TPv3-IP (l2spec none) = 1342 B` (`L=38`) |
| **`S0-6`** | **PASS** | 2-container `encap.red` + `End` next-csid SRH container shift succeeds for both L3 (`End.DT4`) and L2 (`End.DX2` with SRH `segments_left == 0`), unlocking PR 12 `A6` |
| **`S0-7`** | **PASS** | `End.B6.Encaps` rejects plain IPv6 without inbound SRH and adds `64 B` (`40 B` IPv6 + `24 B` full SRH; `128 B` combined L2 encap + B6 overhead), confirming L2 rejection |
| **`S0-8`** | **PASS** | Nested TI-LFA outer SRv6 (`nh=41`) decapsulates via `End.DT6` into Flex table `1601` and hits `End.DX2`. This is a kernel capability probe: `veerd` ends repair carriers in `End.DT6 table 255` outside VRF mode, where the nested lookup finds no SID, so it keeps SID-addressed traffic out of repair carriers instead (`docs/flex-algo-tilfa.md`) |
| **`S0-9`** | **PASS** | Measured exact `seg6_lwt_headroom(n=1,2,3) = 64 / 80 / 96 B` (`40 + 8 + 16*n`, correcting an earlier `88/104 B` arithmetic prose typo in the pre-run plan) and wire `real_overhead(n=1,2,3) = 40 / 64 / 80 B` on both kernels |

### 5.1 PQ Stage 0 Kernel Verification (`PQ0-1..PQ0-5`, `v0.7.0`)

Before building `veer-pqk/1`, [`scripts/lab/stage0-pq.sh`](../scripts/lab/stage0-pq.sh) verified all 5 kernel `wireguard` PSK behaviors (`PQ0-1..PQ0-5`) inside ephemeral `srv6-lab-pq-*` namespaces on both Linux `6.12 LTS` and `7.0` (`5/5 PASS`, `root_netns_byte_identical = true`):

- Linux `7.0.14-34-pve` (`x86_64`): [`bench/stage0/results/v0.7.0/dual-xeon-k7.0/summary.md`](../bench/stage0/results/v0.7.0/dual-xeon-k7.0/summary.md)
- Linux `6.12.117+deb13-cloud-amd64` (`x86_64`): [`bench/stage0/results/v0.7.0/cloud-x86-k6.12/summary.md`](../bench/stage0/results/v0.7.0/cloud-x86-k6.12/summary.md)
- Binding outcome (`PQ0-3`): responder `WGPEER_A_LAST_HANDSHAKE_TIME` (`tv_sec`) stays frozen under PSK mismatch on both kernels, selecting the monotonic `tv_sec_frozen_135s` stall detector for PR 5 (details in [`docs/pq-wireguard.md`](pq-wireguard.md#21-pq-stage-0-real-kernel-verification-pq0-1--pq0-5)).

### 5.2 Route C L2 TCX vs L3 `End.DT4` Same-Veth Benchmark (`v0.7.0`)

Using [`scripts/bench/bench-l2-tcx.sh`](../scripts/bench/bench-l2-tcx.sh) on Linux `7.0.14-34-pve` (`pktgen.ko` 60 B IPv4 frames, CPUs TX=8 / DUT=10 / RX=12, 3 trials x 4 s, `root_netns_byte_identical = true`), production `te_l2_pw.bpf.o` (`c = 1`) + `End.DX2` reached **`0.5442 Mpps`** median vs **`0.5528 Mpps`** for L3 `encap.red` + `End.DT4` (**`98.44%`**, passing the `>= 90%` gate). Archive: [`bench/l2/results/v0.7.0/dual-xeon-k7.0/summary.md`](../bench/l2/results/v0.7.0/dual-xeon-k7.0/summary.md).

## 6. Disclosed Methodological Limitations

1. **Shared host clock & CPU in single-host netns tests**: Single-host namespaces share one `CLOCK_MONOTONIC_RAW` and compete for host CPU cores. Both `bench/ab/run.sh` and `scripts/bench-control-plane-scale.sh` test protocol behavior, flooding overhead, and kernel interaction under zero oscillator drift; independent crystal skew, step jumps, and anchor exit are evaluated separately by `veer-clock-harness`, and multi-host WAN soak runs remain necessary for long-duration production validation.
2. **Shared-bridge inner bytes & WireGuard outer calibration scope**: Scale cells `S-*`, `C-*`, and `P-*` measure inner L3 control-plane bytes over a shared Linux software bridge (`lab0`) and validate outer WireGuard framing (`W_U(L)`) with real `wireguard.ko` devices at `N = 4` (`W-N4`) only; `N >= 10` outer WireGuard totals are derived by applying the validated analytic `W_U(L)` formula rather than instantiating 2,450 software WireGuard devices on one host.
3. **Uncalibrated S-BFD & model-only `N = 50, T = 2`**: The scale harness runs `execution_mode = "observe"` with `policies = []`, so S-BFD traffic (`W_sbfd`) is modeled analytically in `veerctl estimate` and not calibrated by the scale harness. Likewise, `N = 50, T = 2` per-pair (2,450 veth pairs / 4,900 netdevs on a single host) is model-only and explicitly unmeasured.
4. **No physical 10GbE line-rate test**: All single-host `veth` tests measure software forwarding and control-plane steering, not physical NIC line-rate or RFC 2544 NDR/PDR.
5. **Static baseline asymmetry**: As documented in [`docs/measurement.md`](measurement.md), Veer's same-source/same-destination path comparison is strictly clock-independent even under permanent static asymmetry, whereas displayed per-link absolute one-way delay relies on the symmetric idle baseline assumption.
6. **Long-duration production soak**: Automated CI proves functional correctness and crash recovery over minutes, not 7-to-30-day multi-region soak stability. Follow [`docs/soak-methodology.md`](soak-methodology.md) before promoting to critical production traffic.
