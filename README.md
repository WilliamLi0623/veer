**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

<p align="center">
  <img src="docs/assets/veer-banner.svg" alt="veer" width="680">
</p>

<p align="center">
  <b>Find out which direction degraded, and route around it per direction.</b>
</p>

<p align="center">
  <a href="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml"><img src="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/WilliamLi0623/veer/releases"><img src="https://img.shields.io/github/v/release/WilliamLi0623/veer" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/linux-%E2%89%A5%206.12-informational" alt="Linux">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-lightgrey" alt="Arch">
</p>

**veer** is a small Linux daemon written in pure Rust. It measures how latency, loss, and available bandwidth change **in each direction** between your nodes, computes paths locally at each headend, and installs them into the Linux kernel's native Segment Routing data plane (SRv6 or SR-MPLS).

No PTP or GPS clocks. No SDN controller. No DPDK. Ships as two static `musl` binaries: `veerd` (`~3.17 MiB` `x86_64` / `~2.50 MiB` `aarch64`) and `veerctl` (`~1.75 MiB` `x86_64` / `~1.43 MiB` `aarch64`), with compatibility symlinks (`te-agent`, `te-probe`, `te-ebpf-ctl`, `te-rca`).

## Why

`ping` measures a round trip. When it jumps from `40 ms` to `120 ms`, you can't tell whether `A -> B` or `B -> A` degraded. Symmetric RTT metrics (such as Babel-RTT / RFC 9616, or default two-way SR-PM dividing RTT by 2 without PTP) also collapse both directions into a single value. RFC 8570 can carry unidirectional delay in IS-IS/OSPF, though measuring it on vendor routers generally requires PTP or hardware timestamps.

On long-haul and multi-cloud links, the two directions often take different paths and degrade independently. **veer** separates path comparison per direction:

```text
            before        after (+80 ms on B -> A only)
A -> B      20 ms         20 ms     keep direct path
B -> A      20 ms        100 ms     steer B -> A via relay C (~30 ms)
underlay    40 ms        120 ms     what ping sees
VRF SRv6    40 ms         50 ms     after reroute (20 + 30)
```

## Try it in 60 seconds (one machine, no cloud)

```bash
git clone https://github.com/WilliamLi0623/veer && cd veer
cargo build --release -p veerd
sudo ./demo/run.sh        # 3 ephemeral netns, adds +80 ms to B -> A only
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="Real terminal output from sudo ./demo/run.sh on Linux 7.0">
</p>

Requires **Linux `>= 6.12`** with SRv6 `next-csid` enabled (**Debian 13**, **Ubuntu 26.04 LTS**, **Rocky Linux 10**, **Fedora 45**, **openSUSE Leap 16.0**, and **Arch Linux** work out of the box; older **Ubuntu 24.04** ships kernel `6.8` by default and needs `linux-generic-hwe-24.04`). On macOS or Windows, use [`demo/lima.yaml`](demo/lima.yaml). See [`demo/README.md`](demo/README.md) for details.

## How it works

```mermaid
flowchart LR
  subgraph A["node A - veer"]
    P["in-band probes<br/>(BLAKE3 PSK MAC)"] --> E["per-direction<br/>delay, jitter, loss, bw"]
    E --> F["shared-PSK MAC<br/>link-state flooding"]
    F --> C["headend CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid, srv6-full, sr-mpls"| K[("Linux kernel<br/>seg6 / mpls routes<br/>+ TCX eBPF classifier")]
  A <-. probes .-> B["node B - veer"]
  A <-. probes .-> R["relay C - veer"]
```

1. **Measure.** Nodes exchange BLAKE3-MAC-authenticated UDP probes in-band and track per-direction delay, jitter, loss, path MTU, and interface RX rate.
2. **Share.** Directed link metrics are flooded as shared-PSK MAC-authenticated link-state updates (LSAs) over point-to-point adjacencies. Any node holding the cluster PSK can originate LSAs; per-node BLAKE3-derived keys and `boot_epoch` prevent replay.
3. **Compute.** Each headend runs local CSPF for three policies ("Colors"):
   - **10 `min-latency`:** directed Bellman-Ford on one-way delay with soft loss/negative-cycle fallback
   - **20 `widest-path`:** two-phase widest path (maximize bottleneck bandwidth, tie-break by delay)
   - **30 `disjoint-pair`:** Bhandari/Suurballe node-disjoint primary + backup, backed by `20 ms` BLAKE3-MAC S-BFD
4. **Program.** Paths are installed via `AF_NETLINK` using `propose -> netlink install -> netlink readback verify -> in-memory commit` (with periodic 10 s kernel audit reconciliation). `scripts/ebpf/attach-ebpf.sh` loads and attaches the TCX eBPF classifier via `bpftool`; `veerd` and `veerctl` use pure-Rust `SYS_bpf` for `BPF_OBJ_GET_INFO_BY_FD` ABI checks, hot map rule updates (`5-tuple -> DSCP -> prefix -> default`), configuration-driven IPv6 SID-prefix filtering (in versions after `v0.8.1`; in `v0.8.1` the destination-address filter covers only the two default SID blocks `fd7e:7e00::/32` and `fd7e:7e0f::/32`), and per-CPU counter reads.

## What veer measures (and what it doesn't)

Without synchronized clocks, **absolute** one-way delay is mathematically unidentifiable: a clock offset and a static path asymmetry produce identical timestamps. **veer** separates what is strictly clock-independent from what relies on its rolling lower-envelope baseline:

| Quantity | How it's obtained | Trust it for |
| :--- | :--- | :--- |
| **Same-src / same-dst path differences** | Gauge potentials telescope and cancel out | Path selection (strictly clock-independent, even under permanent static asymmetry) |
| **Directed cycle sums** | Gauge potentials cancel around any closed cycle | Consistency checks and negative-cycle detection |
| **Displayed `A->B` vs `B->A` change** | RTT-gated `(offset, drift)` gauge model + 24-hour exact-timestamp baseline | Accurate across sustained steps in synthetic clock tests (`<= 2.2 ms` max steady error); carries an explicit `attribution_valid` horizon (`1 h` when disconnected from quiet anchor) and `gauge_inconsistency_ms` alert (`cargo run --release -p veer-clock-harness -- --assert`) |
| **Absolute one-way delay** | Baseline-anchored gauge estimate | Only as accurate as the symmetric-baseline assumption |
| **RTT** | Independent 4-timestamp echo | Non-tautological cross-check of the gauge solution |
| **Loss & jitter** | Per direction, directly | Directly observed |
| **Residual bandwidth** | Configured capacity minus netlink `IFLA_STATS64` RX | Estimate (disabled by default in Color 20) |

Full derivation, failure modes, and *"Why not STAMP / TWAMP?"*: **[docs/measurement.md](docs/measurement.md)**.

## Prior art & contribution

The clock-offset cancellation insight itself is not new: it appears in [`KusakabeShi/EtherGuard-VPN`](https://github.com/KusakabeShi/EtherGuard-VPN) (MIT) and Tango (HotNets 2022 / NSDI 2024), and lower-envelope skew removal builds on Moon, Skelly, and Towsley (1998). **veer** wires that known property into controller-less shared-PSK link-state flooding, headend per-direction CSPF, and Linux-native SRv6/SR-MPLS dataplanes.

## Operational prerequisites

- **Netns allowlist & identity guard:** Config validation requires `probe.netns` to match `srv6-lab*`, `te<digits>`, or an explicit non-reserved `allowed_custom_netns` entry (always refusing `default`/`host`/`root`/`init`/`prod*`), and verifies `NSFS_MAGIC` + `(st_dev, st_ino)` against `/proc/1/ns/net` and `/proc/self/ns/net` to block bind-mount spoofing.
- **Pre-provisioned underlay:** `veerd` programs headend TE routes/rules (and optional WireGuard peer endpoints). Underlay tunnels (`wg-*` / `gre`), `sr0`, VRF devices, and local SID endpoints must be provisioned beforehand. `scripts/lab/setup-node.sh` is an illustrative 4-node reference script, not a generic cluster installer.

## How veer relates to tools you already use

**veer** is a **directional TE layer**, not a full routing suite. It runs isolated in its own network namespace alongside your existing stack.

| Tool | Primary purpose | Direction-aware delay? | Relation to veer |
| :--- | :--- | :--- | :--- |
| **FRR** (`pathd` / PCEP) | Full routing suite; SR-TE typically with a PCE | Uses IGP/TE metrics | Keep it for BGP/IGP; veer adds measured per-direction steering |
| **BIRD** | BGP / OSPF / Babel daemon | No | Coexists; veer installs routes under its own protocol ID |
| **babeld** (Babel-RTT) | Mesh routing with RTT metrics | Round-trip only | Closest in spirit; veer splits RTT into directions and uses SR |
| **VPP** | Userspace DPDK vector data plane | n/a (data plane) | veer uses the stock Linux kernel; no dedicated cores or DPDK |
| **Cilium** | Kubernetes networking & eBPF policy | n/a | Different scope (in-cluster vs. inter-site WAN/overlay) |
| **Tailscale / WireGuard** | Encrypted connectivity & mesh | Picks reachable paths | Complementary; tested coexisting on the same hosts |

## Features

- **3 pluggable kernel backends** behind `trait DataplaneBackend`:
  - `srv6-usid` *(default)*: NEXT-C-SID + `encap.red`; `40 B` overhead and no SRH for up to 5 node hops; 6 to 11 hops use two containers plus a reduced SRH (`64 B`), only when every live node runs `veer/v3` on Linux `6.12` LTS or `7.0` with `usid_max_containers = 2` (the default); best cloud/DRG compatibility
  - `srv6-full`: 128-bit SIDs + SRH (RFC 8754 / 8986), service chaining, automatic MTU recomputation
  - `sr-mpls`: SR-MPLS over GRE with explicit neighbor & label validation
- **No public or tenant IPv6 required:** `srv6-usid` encapsulates private ULA SIDs inside pure-IPv4 WireGuard/GRE tunnels; hosts booted with `ipv6.disable=1` can select `sr-mpls` (see [IPv4-only environments](docs/i18n/en/quickstart.md#ipv4-only-environments))
- **Flex-Algo (RFC 9350 semantics), Asymmetric TI-LFA (Option A1), and kernel `wireguard.ko` NAT traversal:** integrated into `veerd` behind explicit config and capability gates, with automatic stale-destination Flex-Algo IPv6 route withdrawal and automated real-kernel T2 CI on Linux `6.12 LTS` and `7.0` (see [`docs/flex-algo-tilfa.md`](docs/flex-algo-tilfa.md)). TI-LFA does not protect SID-addressed traffic (Flex L3 policies and Flex L2 pseudowires) when a repair needs a carrier (unverified with `flex_vrf_table`); direct-LFA repairs are unaffected
- **3 TE Colors & damping:** event-driven `RTMGRP_LINK`, urgent LSAs, and `20 ms` S-BFD keepalives with multi-path `SO_MARK` reply reflection (with a Color 30 failover that waits for the backup probes sent during the silence, across bidirectional direct-link cuts without breaking `v0.6.0` peers), optional S-BFD event timing fields (`proof_age_ms`, `evidence_wait_ms`, `install_ms`, `detection_ms`, and `primary_replies_during_evidence_wait`), fixed-cardinality `te_policy_switch_install_seconds` and `te_policy_switch_detection_seconds` histograms, a log line when a silent peer is heard again, audit deferral while a failover 2PC notice is pending, bounded late-arm failover, backup-slot hysteresis, optional headend-local soft capacity penalty (`low_capacity_penalty_ms` on Color 10/30 to keep traffic off low-capacity relays nominally while detouring degraded directions), confirm-set hysteresis (H20), and revertive tie-break to shorter pre-failover hops (H22), and a rate-limited hold-down escape for a path far over its loss bound (`loss_constraint_escape`, in versions after `v0.8.2`) (author-reported lab failover figures in [`docs/benchmarks.md`](docs/benchmarks.md#4-color-30-failover-breakdown); raw logs are not archived in-repo)
- **eBPF/TCX classifier & Route C L2 encapsulator:** loaded/attached via `scripts/ebpf/attach-ebpf.sh` and `scripts/ebpf/attach-l2pw.sh` (`bpftool`); `te_tc_classifier.bpf.o` supports 256 userspace-assigned OIF counter slots (`oif_slot_by_ifindex` `BPF_F_RDONLY_PROG`, overflow slot 255 exported as `iface="other"`, backward-compatible with legacy 32-slot maps); pure-MIT `te_l2_pw.bpf.o` implements constant-length 54 B / 78 B TCX ingress L2 pseudowire encapsulation; `veerd` / `veerctl` perform pure-Rust `SYS_bpf` `BPF_OBJ_GET_INFO_BY_FD` ABI checks, hot rule map updates, and per-CPU counter reads
- **Tiny static footprint:** `veerd` `~3.17 MiB` (`x86_64`) / `~2.50 MiB` (`aarch64`), `veerctl` `~1.75 MiB` (`x86_64`) / `~1.43 MiB` (`aarch64`), `current_thread` `tokio` reactor + dedicated blocking OS threads (`veer-sbfd`, `veer-sbfd-refl`, `veer-nl-stats`, `veer-compute`, plus off-reactor HTTP rendering), zero C dependencies in userspace (`ebpf/*.bpf.c` are uAPI C)
- **`veer/v3` Node Identity, Regime A Engine & Adaptive Probing (`v0.6.0+`):** per-node Ed25519 flooded signatures (dedup-before-verify + per-ingress-peer verify damping + 64/s per-origin token bucket) and X25519+BLAKE3 pair MACs via pure-Rust `ed25519-compact`, admin-signed `registry.toml` with live `SIGHUP` hot-reload, atomic anti-rollback generation floor, instant revocation purge & `legacy-v2` role gating, zero-downtime E3 epoch negotiation (`wire_epoch = "auto"`, verified with 5 real `v0.5.0` + 5 `v0.6.0` daemons in `MX-N10`), reliable `StructureLsa`/`MetricLsa` split (lengthen-only Rule E5 refresh hints, per-peer ack watermarks, 16-frame retransmit budget, targeted CSNP repair), a `256` remote-origin link-state limit (`probe.max_nodes` is `2..=256`; values up to `1024` still load with `veer/v3` identity but are deprecated and add no LSA capacity), Johnson SPT-DAG Flex-Algo (`15.08 ms` / `1.46 MiB` at `N = 1000, d = 10` in a compute-only benchmark on a synthetic graph, not a supported mesh size; plus opt-in sticky first-fit `ua_alloc = "local-index"` scaling Flex participant `NodeId` to `0xCFFF`), default-on 2-container 11-hop `srv6-usid` (`usid_max_containers = 2` default, mesh-wide `CAP16_MULTI_CONTAINER` gated, Joint Stage 0 9/9 PASS on `6.12 LTS` & `7.0`), H17 geometric adaptive probe cadence (`-52.8%` live inner TX at `N = 32`, `86.7%` quiet probe savings in harness, pin-flap backoff & sticky 30 s receiver pin request, optional `probe.adaptive_active_max_k`), with links that carry bulk data on their own tunnel interfaces held at the base cadence (in versions after `v0.8.2`), and same-tick invalidation of stale negative display cycles so scoped freezes do not linger)
- **Hard MTU pruning, Route B L2 overlays & Route C Native L2 E-Line (`v0.6.0+`):** optional per-policy `min_path_mtu` (`1280..=9000`, never soft-relaxed; emits `PolicyMtuInfeasible` / `RouteMtuBelowIpv6Min`) and Flex-Algo `min_link_mtu` (conditional FAD digest), paired with branch-partitioned Suurballe-Tarjan Color 30 (`1.72 ms` at `N = 200, P = 100`), delta-shifted BF + 2-label non-backtracking DP, Route B L2-over-L3 guidance ([`docs/l2-route-b.md`](docs/l2-route-b.md)), frozen L2 carrier map ABI v1 ([`docs/l2-abi-v1.md`](docs/l2-abi-v1.md)), and opt-in Route C native SRv6 L2 E-Line (`[[l2_services]]`, `End.DX2`, follower 2PC, `CAP16_END_DX2` bit 6 gating, `GET /v1/l2`, dual-kernel T2 `scripts/test-l2-eline-netns.sh`; [`docs/l2-eline.md`](docs/l2-eline.md))
- **Control-Plane Scalability, Demand Relay & Budget Estimator (`v0.5.0+`):** `relay_mode = "demand"` (default, `relay_rho = 2`) cuts full-mesh LSA relay traffic from `d^2` to `d*(1+rho)` unilaterally (`PROTOCOL_VERSION = 2` compatible; instant rollback via `relay_mode = "blind"`), paired with dequantized loss thresholds + exponential origination damping (`lsa_min_interval_ms = 2000`), monotonic silence-window flood DB eviction, 255 constant-cardinality control-plane/identity/S-BFD/PQ/eBPF/gauge/L2 Prometheus series, `veerctl estimate [--adaptive-quiet-frac q]`, and archived Linux `7.0.14` scale benchmarks (`v0.7.0` 8/8 PASS: `S-N50-demand-L0.5-v3-enforce` **`13.22 MiB`** `VmHWM` / **`1,066.2 kbps`** `-29.0%` vs `v0.6.0`, `S-N100-d10-...-mc` **`349.8 kbps`** `-41.8%` / `10.92 MiB`, `S-N32-demand-L0-adaptive` **`222.8 kbps`**, `S-N10-wg-v3-pq` `100.1 kbps` / `5.36 MiB` / `100%` PQ rotations ok, `MX-N10-v07` `0` steady-state rejects / `0` `bad_sig`; plus 22/22 `v0.6.0` archive; [`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived))
- **Native Post-Quantum WireGuard PSK Rotation & 0-Byte PQ Pair-MAC (`v0.7.0` opt-in):** Pure-Rust hybrid `ML-KEM-768 + X25519` (`ml-kem = "=0.3.7"`, zero C dependencies, linked only into `veerd`) over isolated UDP `wg_pq_port = 52040` (`"VPQK"`, `<= 1,232 B` fragments), authenticated by `NodeIdentity` + `VerifiedRegistry` with M1..M4 2PC commit, monotonic `tv_sec_frozen_135s` anti-deadlock ladder, external-writer protection, `wg_pq_drain` decommission, RAM-only zeroized keys, 0-byte `veer/v3/pair-mac-pq` P2P authentication upgrade (classic latch with `boot_epoch` / `degraded_zero` recovery), and automated dual-kernel T2 verification (`PQ-1..PQ-9` incl. live interface re-creation, two-transport resilience, and natural 120 s WireGuard rekey in `scripts/test-wg-pq-psk-netns.sh`; see [`docs/pq-wireguard.md`](docs/pq-wireguard.md)) Included in `v0.8.0`: optional `wg_endpoint_write_enabled` and `wg_psk_write_enabled` gate NAT endpoint writes and PSK writes separately; unset keys inherit `wg_write_enabled` ([`docs/pq-wireguard.md`](docs/pq-wireguard.md)).
- **Multi-Transport Adjacency: Dual-Stack IPv4/IPv6 & Multi-WAN (`v0.4.0`):** attach up to 4 pre-provisioned WireGuard transports per peer (`[[probe.adjacencies.transports]]`, `transport_mode = "primary-only" | "failover" | "per-direction"`, where `failover` switches immediately on an explicit down event, behind damping on heavy loss, and adds damped return to primary after recovery). Loss-only changes use hold-down, confirm ticks, and the hourly switch budget so lossy transports cannot flap indefinitely. A restart preserves a matching veer-owned transport nexthop when its interface and gateway are still configured. Uses exact clock-free per-direction deltas `r_ab^k - r_ab^ref` with reference-isolated gauge + constant-delta reference splicing, silent-blackhole-resilient control-plane transport selection, capability-gated `MsgType 9 (EdgeTransport)` (`PROTOCOL_VERSION = 2` compatible), monotonic min-MTU, atomic `RTM_NEWNEXTHOP` replace (`metric 512` `/48` overrides preserving `proto 4` fallbacks with single-transport flap self-heal), and Prometheus/API telemetry (`te_transport_*`, `/v1/graph.transports`, `/v1/plan.planned_transport_switches`), verified end-to-end on Linux `6.12 LTS` and `7.0` (`scripts/test-multi-transport-netns.sh`, `scripts/test-mixed-transport-relay-netns.sh`)
- **Staged safety execution modes (`v0.3.0`):** `veerd --mode observe|simulate|apply` (or `execution_mode` in `veerd.toml`; CLI can only downgrade privilege, immutable per process, zero API privilege escalation). `Observe` keeps probing, LSA flooding, gauge solving, and S-BFD reflector active with zero netlink or WireGuard writes; `Simulate` runs full CSPF + type-isolated `ShadowPlanner` diffing via `GET /v1/plan` / `veerctl plan` behind a netlink + WireGuard write-firewall (`te_write_blocked_total == 0` invariant, `te_execution_mode` gauge). In versions after `v0.8.1`, Observe and Simulate also skip eBPF SID-map writes, so preseed a pinned SID map explicitly when using them.
- **Pre-flight diagnostics, starter config, budget estimation & config validation (`v0.3.0+`):** `veerctl init --out <path> [--netns <ns>]` generates a `0600` starter config defaulting to `execution_mode = "observe"` with an OS CSPRNG 32-byte PSK, overwrite refusal, and live `wg-*` / `wg-<peer>-<tx>` multi-transport auto-grouping; `veerctl doctor [--config <path>] [--netns <ns>] [--no-functional] [--json]` runs 18 read-only / ephemeral anonymous-netns checks (including IPv6 rpfilter, WireGuard `AllowedIPs`, endpoint family, `scale_headroom` / live hop-diameter `L16` & underlay `fq flow_limit <= 256` BDP warnings, `sid_partition` 16-bit SID space audit, Route B `l2_mtu`, `wg_pq_psk` native PQ rotation, and Route C `l2_services` ABI/TCX/MTU/AC hygiene checks; exit `0` PASS / `2` WARN / `1` FAIL; redacted by default); `veerctl estimate [--config <path> | --nodes N ...] [--wire-epoch v2|v3]` models WireGuard-encapsulated control-plane bandwidth, monthly quota, Prometheus series, state memory, and hard-limit headroom; `veerd --check-config [--json]` validates configs natively for `systemd` `ExecStartPre`
- **Real-kernel T1/T2 CI & 6 fault-injection proofs (`v0.3.0+`):** automated GitHub Actions T1 (`doctor` 18 checks + `bpftool prog loadall` across all 5 eBPF objects + live `MX-N4` mixed-epoch test) and dual-kernel T2 (`Linux 7.0` hosted + `Linux 6.12 LTS` via `virtme-ng` KVM) running `demo/run.sh`, Flex-Algo TI-LFA, WireGuard cone+symmetric NAT, 6 fault-injection tests (`SIGKILL` + v4/v6/rule/nexthop orphan cleanup, `VEER_FI_NETLINK` `ENOBUFS` 2PC + live `ENODEV`, `nft` UDP 52010 partition, `--rollback`, host root-netns zero-contamination, `Observe`/`Simulate` zero-write), and an A/B smoke suite (`static` vs `veer` vs `babeld`)
- **Scoped rollback:** `veerd --rollback` removes policy routes and rules tagged with `veer`'s configured `route_proto` (and Flex-Algo protos, including S-BFD probe rules in `500..=798` and Color rules at `800+`), intentionally preserving `RTPROT_STATIC` neighbor locator routes and underlay interfaces (run `--rollback` once before upgrading from `<= v0.2.2` when `manage_fwmark_rules = true`)
- **Observability:** Prometheus metrics, 3 alerting rules, Grafana Geomap dashboard, and VictoriaLogs event shipper
- **Packaging:** signed `deb` / `rpm` / `apk` / `archlinux` (`amd64` & `arm64`) with SELinux guidance

## Install

```bash
# One-line signed install (auto-detects Debian/Ubuntu, Fedora/RHEL/Rocky/Alma, openSUSE, Alpine, Arch; supports --repo-only / --dry-run)
curl -fsSL https://williamli0623.github.io/veer/install.sh | sh

# Or add the signed repository manually (2-line curl):
# Debian / Ubuntu (APT)
curl -fsSL https://williamli0623.github.io/veer/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg >/dev/null
curl -fsSL https://williamli0623.github.io/veer/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# Fedora / RHEL / AlmaLinux / Rocky (DNF)
curl -fsSL https://williamli0623.github.io/veer/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo >/dev/null
sudo dnf install -y veer

# Alpine Linux (APK)
wget -qO /etc/apk/keys/veer-release.rsa.pub https://williamli0623.github.io/veer/veer-release.rsa.pub
grep -qxF "https://williamli0623.github.io/veer/apk" /etc/apk/repositories || echo "https://williamli0623.github.io/veer/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add veer

# Arch Linux (Pacman)
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc && sudo pacman-key --lsign-key 84CD1E8FC84D9A738FE87774F76E50F057095219
curl -fsSL https://williamli0623.github.io/veer/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf >/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Sy --noconfirm veer/veer

# Or build static musl binaries from source
cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
make -C ebpf   # on Linux with clang + libbpf-dev
```

Multi-node setup: **[docs/i18n/en/quickstart.md](docs/i18n/en/quickstart.md)** · Atomic rollback & operations: **[docs/runbook.md](docs/runbook.md)**.

## Benchmarks

Our lab server has **no physical 10GbE NICs**. All published throughput numbers are from either a closed-loop single-host `veth` harness or single-core CPU microbenchmarks, **not** physical line-rate or RFC 2544 results. Directly repo-reproducible checks are `cargo test --workspace --locked` (290+ unit/property tests), `cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert` (13 synthetic scenarios in versions after `v0.8.2`, 12 in `v0.8.2`: `12 / 222,240` wrong route-sec vs RTT/2 `60,158`, `S8` sub-ms noise `0` freezes, `S9` adaptive probing `80.8%` / `87.5%` quiet savings, `S10` 4-node one-way sawtooth + bursts `0.19 ms` non-`A-B` err / `0` wrong vs RTT/2 `675`, plus fast-attack and 20-headend anti-oscillation gates; in versions after `v0.8.2`, also `S11` cut detected in `270 ms` on a data-carrying link vs `2120 ms` idle), `veerctl verify-k1 --self-test`, dual-kernel T2 CI (`Linux 6.12 LTS` + hosted `ubuntu-latest`, including `t2-scale-smoke` and `MX-N4`), `scripts/bench-control-plane-scale.sh` (8/8 PASS `v0.7.0` archive in `bench/scale/results/v0.7.0/` alongside 22/22 `v0.6.0` archive in `bench/scale/results/v0.6.0/`), `scripts/lab/stage0-joint.sh` (9/9 PASS archived for `v0.7.0` on `6.12 LTS` & `7.0.14`), `scripts/bench/bench-l2-tcx.sh` (`98.44%` of L3 `End.DT4`), `bench/ab/run.sh`, and `scripts/bench/bench-64b.sh` (Linux + optional VPP). Earlier single-run lab figures (`5/20/174/280.5 ms` failover, `1.79 Gbps` cloud throughput, XDP/VPP Mpps, `12 ms` eBPF update, `789` Prometheus series) are author-reported measurements whose raw logs are not archived in this repository. Details: **[docs/benchmarks.md](docs/benchmarks.md)** and **[docs/evidence.md](docs/evidence.md)**.

## Documentation

- [Interactive website & simulator](https://williamli0623.github.io/veer/) · [Signed package repository](https://williamli0623.github.io/veer/packages/) · [Changelog (`v0.8.2`)](CHANGELOG.md)
- [Verification & A/B evidence ledger (`v0.7.0`)](docs/evidence.md) · [Multi-node soak methodology](docs/soak-methodology.md)
- [Measurement model & gauge fixing](docs/measurement.md)
- [Flex-Algo (RFC 9350 semantics) & asymmetric TI-LFA](docs/flex-algo-tilfa.md)
- [Benchmarks & failover breakdown](docs/benchmarks.md) · [A/B fault matrix (`eval/ab/matrix.toml`)](eval/ab/matrix.toml)
- [Architecture](docs/i18n/en/architecture.md) · [Quickstart & config](docs/i18n/en/quickstart.md) · [Runbook](docs/runbook.md) · [Post-Quantum WireGuard (`docs/pq-wireguard.md`)](docs/pq-wireguard.md)
- [Packaging (`packaging/nfpm.yaml`)](packaging/nfpm.yaml) · [SELinux](packaging/selinux/README.md) · [Grafana Geomap](deploy/grafana/veer-geomap.json) · [Prometheus alerts & recording rules](deploy/observability/te-recording-rules.yml)
- Optional, off by default: [read-only RCA helper (`veerctl` / `te-rca`)](docs/optional/te-rca.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## How this project is built

Implementation, architecture review, test design, and code audits in this repository heavily used LLM and coding-agent assistance. Repo-reproducible checks (`cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `veerctl verify-k1 --self-test`, and static `musl` CI builds) are separated from author-reported lab measurements without archived raw logs in [`docs/benchmarks.md`](docs/benchmarks.md).

## License

Dual-licensed under **`MIT OR Apache-2.0`**, at your option. Clean-room implementation inspired by concepts from [`KusakabeShi/EtherGuard-VPN`](https://github.com/KusakabeShi/EtherGuard-VPN) (MIT), Tango (NSDI 2024), `zebra-rs`, `cradle-rs`, and `swgp-go` (zero AGPL code copied).
