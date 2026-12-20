**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

<p align="center">
  <img src="docs/assets/veer-banner.svg" alt="veer" width="680">
</p>

<p align="center">
  <b>Find out which direction is slow — and route around it, per direction.</b>
</p>

<p align="center">
  <a href="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml"><img src="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/WilliamLi0623/veer/releases"><img src="https://img.shields.io/github/v/release/WilliamLi0623/veer" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/linux-%E2%89%A5%206.12-informational" alt="Linux">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-lightgrey" alt="Arch">
</p>

**veer** is a small Linux daemon written in pure Rust. It measures how latency, loss, and available bandwidth change **in each direction** between your nodes, computes paths locally at each headend, and installs them into the Linux kernel's native Segment Routing data plane (SRv6 or SR-MPLS).

No PTP or GPS clocks. No SDN controller. No DPDK. One `~1.66 MiB` (`x86_64`) / `~1.39 MiB` (`aarch64`) static binary using `~1.5 MB` of RAM.

> **Status: early (`v0.1`).** Validated on a 4-node lab across 3 cloud regions (7-day soak + 8 chaos scenarios). Nobody runs it in production yet, including us. Config and CLI may change before `1.0`. Binaries are currently named `te-agent` / `te-ebpf-ctl` and are planned to rename to `veerd` / `veerctl` in a coordinated `v0.2` cutover ([ADR-004](DECISIONS.md)).

## Why

`ping` measures a round trip. When it jumps from `40 ms` to `120 ms`, you can't tell whether `A → B` or `B → A` degraded — and OSPF, IS-IS, and RTT-based routing metrics can't either, because they collapse each link into a single number.

On long-haul and multi-cloud links, the two directions often take different paths and degrade independently. **veer** splits the number:

```text
            before        after (+80 ms on B → A only)
A → B       20 ms         20 ms     ✓ keep direct path
B → A       20 ms        100 ms     ✗ steer B → A via relay C (~30 ms)
ping RTT    40 ms        120 ms     ← all you'd normally see
```

## Try it in 60 seconds (one machine, no cloud)

```bash
git clone https://github.com/WilliamLi0623/veer && cd veer
cargo build --release -p te-agent
sudo ./demo/run.sh        # 3 ephemeral netns, adds +80 ms to B → A only
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="Real terminal output from sudo ./demo/run.sh">
</p>

Requires **Linux `>= 6.12`** with SRv6 `next-csid` enabled (**Debian 13**, **Fedora 41+**, and **Arch Linux** work out of the box; **Ubuntu 24.04** ships kernel `6.8` by default and needs `linux-generic-hwe-24.04`). On macOS or Windows, use [`demo/lima.yaml`](demo/lima.yaml). See [`demo/README.md`](demo/README.md) for details.

## How it works

```mermaid
flowchart LR
  subgraph A["node A — veer"]
    P["in-band probes<br/>(BLAKE3-authenticated)"] --> E["per-direction<br/>delay · jitter · loss · bw"]
    E --> F["signed link-state<br/>flooding"]
    F --> C["headend CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid · srv6-full · sr-mpls"| K[("Linux kernel<br/>seg6 / mpls routes<br/>+ TCX eBPF classifier")]
  A <-. probes .-> B["node B — veer"]
  A <-. probes .-> R["relay C — veer"]
```

1. **Measure.** Nodes exchange authenticated UDP probes in-band and track per-direction delay, jitter, loss, path MTU, and interface RX rate.
2. **Share.** Directed link metrics are flooded as signed link-state updates (LSAs) over point-to-point adjacencies.
3. **Compute.** Each headend runs local CSPF for three policies ("Colors"):
   - **10 · `min-latency`** — directed Bellman-Ford on one-way delay with soft loss/negative-cycle fallback
   - **20 · `widest-path`** — two-phase widest path (maximize bottleneck bandwidth, tie-break by delay)
   - **30 · `disjoint-pair`** — Bhandari/Suurballe node-disjoint primary + backup, backed by `20 ms` BLAKE3-MAC S-BFD
4. **Program.** Paths are installed via `AF_NETLINK` using two-phase commit (`propose → install → verify → commit`). A TCX eBPF classifier assigns Colors (`5-tuple → DSCP → prefix → default`) with zero-loss hot updates.

## What veer measures — and what it doesn't

Without synchronized clocks, **absolute** one-way delay is mathematically unidentifiable: a clock offset and a static path asymmetry produce identical timestamps. **veer** anchors to a rolling lower-envelope baseline assumed symmetric per bidirectional pair:

| Quantity | How it's obtained | Trust it for |
| :--- | :--- | :--- |
| **Change in `A→B` vs `B→A` delay** | Directly measured vs rolling baseline | ✅ Detecting *which* direction degraded, and by how much |
| **Absolute one-way delay** | Baseline-anchored gauge estimate | ⚠️ Only as accurate as the symmetric-baseline assumption |
| **RTT** | Independent 4-timestamp echo | ✅ Non-tautological cross-check of the gauge solution |
| **Loss & jitter** | Per direction, directly | ✅ |
| **Residual bandwidth** | Configured capacity minus netlink `IFLA_STATS64` RX | ⚠️ Estimate (disabled by default in Color 20) |

Full derivation, failure modes, and *"Why not STAMP / TWAMP?"*: **[docs/measurement.md](docs/measurement.md)**.

## How veer relates to tools you already use

**veer** is a **directional TE layer**, not a full routing suite. It runs isolated in its own network namespace alongside your existing stack.

| Tool | Primary purpose | Direction-aware delay? | Relation to veer |
| :--- | :--- | :--- | :--- |
| **FRR** (`pathd` / PCEP) | Full routing suite; SR-TE typically with a PCE | Uses IGP/TE metrics | Keep it for BGP/IGP; veer adds measured per-direction steering |
| **BIRD** | BGP / OSPF / Babel daemon | No | Coexists; veer installs routes under its own protocol ID |
| **babeld** (Babel-RTT) | Mesh routing with RTT metrics | Round-trip only | Closest in spirit; veer splits RTT into directions and uses SR |
| **VPP** | Userspace DPDK vector data plane | n/a (data plane) | veer uses the stock Linux kernel — no dedicated cores or DPDK |
| **Cilium** | Kubernetes networking & eBPF policy | n/a | Different scope (in-cluster vs. inter-site WAN/overlay) |
| **Tailscale / WireGuard** | Encrypted connectivity & mesh | Picks reachable paths | Complementary; tested coexisting on the same hosts |

## Features

- **3 pluggable kernel backends** behind `trait DataplaneBackend`:
  - `srv6-usid` *(default)* — NEXT-C-SID + `encap.red` (fixed `40 B` overhead, no SRH; best cloud/DRG compatibility)
  - `srv6-full` — 128-bit SIDs + SRH (RFC 8754 / 8986), service chaining, automatic MTU recomputation
  - `sr-mpls` — SR-MPLS over GRE with explicit neighbor & label validation
- **3 TE Colors & 2PC anti-flapping** — local link down **`5 ms`**, mid-link urgent LSA **`20 ms`**, isolated 4-netns E2E S-BFD **`174 ms`** (`176 ms` shared socket), and trans-Pacific WAN lab `p95 ≈ 280.5 ms` ([breakdown](docs/benchmarks.md#4-color-30-failover-breakdown))
- **eBPF/TCX classifier** — hot rule updates in `~12 ms` with `0%` packet loss; pure-Rust `SYS_bpf` with `BPF_OBJ_GET_INFO_BY_FD` ABI checks; tenant SRv6 SRH/control-port drops; experimental `End.BPF`
- **Tiny static footprint** — `~1.66 MiB` (`x86_64`) / `~1.39 MiB` (`aarch64`) static `musl` binary (`opt-level = 3` hot crates; `~1.25 MB` pure `opt-level = "s"`), `~1.5 MB` live RSS, `~152.3 KiB` TC BPF maps on `40 vCPU` (`-34.1%`), single-threaded `tokio`, zero C dependencies in userspace (eBPF programs in `ebpf/*.bpf.c` are uAPI C)
- **Atomic safety** — `te-agent --rollback` removes every route and rule owned by veer
- **Observability** — Prometheus metrics (`789` series across 4 nodes, `~30 kbps` at 15 s scrape), 3 alerting rules, Grafana Geomap dashboard, VictoriaLogs event shipper
- **Packaging** — `deb` / `rpm` / `apk` / `archlinux` (`amd64` & `arm64`) with SELinux guidance

## Install

```bash
# Signed APT repository (Debian / Ubuntu)
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc | sudo tee /etc/apt/keyrings/veer.asc >/dev/null
printf 'Types: deb\nURIs: https://williamli0623.github.io/veer/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/veer.asc\n' | sudo tee /etc/apt/sources.list.d/veer.sources >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# Or install local packages from Releases
sudo apt install ./veer_*.deb
# Fedora / RHEL / AlmaLinux / Rocky
sudo dnf install ./veer-*.rpm
# Alpine
sudo apk add --allow-untrusted ./veer_*.apk
# Arch Linux
sudo pacman -U ./veer-*.pkg.tar.zst

# Or build static musl binaries from source
cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
make -C ebpf   # on Linux with clang + libbpf-dev
```

Multi-node setup: **[docs/i18n/en/quickstart.md](docs/i18n/en/quickstart.md)** · Atomic rollback & operations: **[docs/runbook.md](docs/runbook.md)**.

## Benchmarks

Our lab server has **no physical 10GbE NICs**. All published figures are either a closed-loop single-host `veth` harness or single-core CPU microbenchmarks — **not** physical line-rate or RFC 2544 results. Full methodology, per-CPU data, and raw caveats: **[docs/benchmarks.md](docs/benchmarks.md)**.

## Documentation

- [Interactive website & simulator](https://williamli0623.github.io/veer/) · [Signed package repository](https://williamli0623.github.io/veer/packages/)
- [Measurement model & gauge fixing](docs/measurement.md)
- [Flex-Algo (RFC 9350) & asymmetric TI-LFA (`v0.1` library/CLI scope)](docs/flex-algo-tilfa.md)
- [Benchmarks & failover breakdown](docs/benchmarks.md)
- [Architecture](docs/i18n/en/architecture.md) · [Quickstart & config](docs/i18n/en/quickstart.md) · [Runbook](docs/runbook.md)
- [Architecture decisions (`DECISIONS.md`)](DECISIONS.md)
- [Packaging (`packaging/nfpm.yaml`)](packaging/nfpm.yaml) · [SELinux](packaging/selinux/README.md) · [Grafana Geomap](deploy/grafana/veer-geomap.json) · [Prometheus alerts](deploy/observability/te-alerts.yml)
- Optional, off by default: [read-only RCA helper (`te-rca`)](docs/optional/te-rca.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## How this project is built

Architecture review, test design, and code audits in this repository used LLM assistance during development. All reported performance, failover, and correctness numbers come from reproducible scripts and unit tests committed in this repository, and every crate compiles cleanly under `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.

## License

Dual-licensed under **`MIT OR Apache-2.0`**, at your option. Clean-room implementation inspired by concepts from `zebra-rs`, `cradle-rs`, and `swgp-go` (zero AGPL code copied).
