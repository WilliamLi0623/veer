**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

# veer

*(formerly `sr-asymmetric-te`)*

Pluggable, lightweight Linux kernel **Asymmetric Segment Routing Traffic Engineering** daemon written in pure Rust (`MIT OR Apache-2.0`, clean-room design).

Measures true **one-way asymmetric latency, jitter, packet loss, and residual bandwidth** via authenticated in-band probes + gauge-fixing LSA flooding, runs headend-local CSPF across 3 TE Colors, and programs Linux kernel data planes through a single `trait DataplaneBackend` abstraction.

## Key Features & Verified Footprint

- **3 Pluggable Kernel Data-Plane Backends** (`trait DataplaneBackend`, zero CSPF coupling):
  - `srv6-usid` *(default)*: SRv6 NEXT-C-SID + `encap.red` single carrier (fixed 40 B overhead, no SRH; `SJC↔TYO` throughput statistically indistinguishable from bare OCI DRG GRE, meeting `≥ 90%`).
  - `srv6-full`: Full 128-bit SID + SRH (RFC 8754 / 8986), supporting `service_chain_sids` with automatic MTU recomputation.
  - `sr-mpls`: SR-MPLS over GRE (`mpls_router` / `mpls_iptunnel`) with explicit `mpls_neighbors` and label validation.
- **3 TE Colors**:
  - **Color 10 (`min-latency`)**: Directed hop-bounded Bellman-Ford on asymmetric one-way delay with soft loss/negative-cycle fallback.
  - **Color 20 (`widest-path`)**: Two-phase exact Widest-Path (max bottleneck capacity, tie-break by min latency), proven to avoid a live 50M edge (`112 Mbps` sender).
  - **Color 30 (`disjoint-pair`)**: True Bhandari/Suurballe node-disjoint pair with pre-installed probe tables and **20 ms BLAKE3-MAC S-BFD keepalive** (`fast_e2e_sbfd_failover` on silent E2E blackhole: `p95 = 280.51 ms`, 15 s zero oscillation, 10 s recovery hold).
- **eBPF Data-Plane Enhancements (`ebpf/`, `crates/te-ebpf`)**:
  - TCX ingress classifier (`veth-te`) with deterministic precedence (`flow_rules` -> `dscp_map` -> `lpm_rules_v4` -> default), IPv4 fragment safety, tenant SRv6/control-plane drops (`TC_ACT_SHOT`), hot rule updates in **`12.067 ms` (`0%` loss)**, and pure-Rust `SYS_bpf` with `BPF_OBJ_GET_INFO_BY_FD` ABI checking.
  - Experimental `End.BPF` (`SEG6_LOCAL_ACTION_END_T`, `BPF_REDIRECT`, zero `bpf_skb_pull_data`), Multi-VRF (`vrf-c20`), and Service Chaining (`SJC vrf-sc table 150`).
- **Tiny Production Footprint** (static `musl`, zero C dependencies, `Threads=1`):
  - `te-agent`: **`1.245 MB`** (`x86_64`) / **`1.057 MB`** (`aarch64`), live RSS **`1.39–1.62 MB`** (`MemoryHigh=24M`, `MemoryMax=30M`).
  - `te-ebpf-ctl`: **`0.401 MB`** (`x86_64`) / **`0.358 MB`** (`aarch64`).
  - BPF map total `bytes_memlock`: **`71.6 KiB`** (`2 vCPU`) / **`233.3 KiB`** (`40 vCPU`).
  - Prometheus series: **`789` total across 4 nodes** (`< 2000` budget); out-of-band 15 s scrape bandwidth **`30.06 kbps`** (`< 100 kbps` budget).

## Core Documentation

- [Architecture](docs/i18n/en/architecture.md)
- [Quickstart and configuration](docs/i18n/en/quickstart.md)
- [Operations runbook and atomic rollback](docs/i18n/en/runbook.md)
- [Architecture decisions (ADR-001 through ADR-005)](docs/i18n/en/decisions.md)

## Architecture & Stage History

| Stage | Scope | Report & Evidence | Independent Review |
| :--- | :--- | :--- | :--- |
| **Stage 0** | Zero-code kernel PoC, DRG matrix, 3 backends, `seg6` `RTAX_MTU` formula | [`docs/stage0-matrix.md`](docs/stage0-matrix.md) | [`stage0-mythos-review.md`](docs/reviews/stage0-mythos-review.md) |
| **Stage 1** | `te-probe v2` one-way telemetry, gauge fixing, netlink `IFLA_STATS64`, GTSM | [`docs/stage1-telemetry.md`](docs/stage1-telemetry.md) | [`stage1-mythos-review.md`](docs/reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | `te-cspf` (Suurballe, 2-phase widest), `te-dataplane`, `te-agent`, 2PC, `--rollback` | [`docs/stage2-control-plane.md`](docs/stage2-control-plane.md) | [`stage2-mythos-review.md`](docs/reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | TCX eBPF, `te-ebpf`, `End.BPF`, Multi-VRF, SC, tenant isolation, S-BFD | [`docs/stage3-ebpf.md`](docs/stage3-ebpf.md) | [`stage3-mythos-review.md`](docs/reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | `/v1/geomap`, VictoriaLogs shipper, Grafana Geomap, 3 alerts, runbook, 8 chaos drills, `t0` soak freeze | [`docs/stage4-hardening-and-chaos.md`](docs/stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](docs/reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | R430 two-tier kernel/XDP/VPP `26.06` benchmark, de-leaked 12-case RCA (`heuristic 12/12`, `local-claude 11/12`), hardened bounded-write guardrails (`12/12` + live replay/rate-limit) | [`docs/stage5-benchmark-and-ai-agent.md`](docs/stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](docs/reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](docs/reviews/stage5.1-mythos-review.md) |

## Quickstart & Operations

- **Decisions:** [`DECISIONS.md`](DECISIONS.md) (ADR-001 through ADR-005)
- **Full Roadmap:** [`docs/architecture-and-roadmap.md`](docs/architecture-and-roadmap.md)
- **Operations & Atomic Rollback Runbook:** [`docs/runbook.md`](docs/runbook.md)
- **Grafana Geomap Dashboard:** [`deploy/grafana/sr-asymmetric-te-geomap.json`](deploy/grafana/sr-asymmetric-te-geomap.json)
- **Alert Rules (3 focused alerts):** [`deploy/observability/te-alerts.yml`](deploy/observability/te-alerts.yml)
- **Cross-Distro Packages (`deb` / `rpm` / `apk` / `archlinux`, `amd64` & `arm64`):** [`packaging/nfpm.yaml`](packaging/nfpm.yaml) and [`packaging/selinux/README.md`](packaging/selinux/README.md)
- **Signed Package Repository (GitHub Pages):** <https://williamli0623.github.io/veer/> (`APT`, `RPM/DNF`, `Alpine APK`, `Arch Pacman`; keys under [`packaging/keys/`](packaging/keys/)). To switch to a custom or org domain without code edits, set repository variables `PAGES_CNAME` and/or `PAGES_SITE_URL` and re-run `Release & Linux Packages` with `deploy_pages=true`.

```bash
# Install from the signed package repository (see https://williamli0623.github.io/veer/ for all distros)
# Debian / Ubuntu:
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc | sudo tee /etc/apt/keyrings/veer.asc >/dev/null
printf 'Types: deb\nURIs: https://williamli0623.github.io/veer/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/veer.asc\n' | sudo tee /etc/apt/sources.list.d/veer.sources >/dev/null
sudo apt-get update && sudo apt-get install -y veer
```

```bash
# Build & test
cargo test --workspace
cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf -p te-rca
cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
make -C ebpf

# Read-only LLM RCA evaluation (12 de-leaked chaos cases)
cargo run --release -p te-rca -- eval-suite --dir eval/stage5-rca-cases --backend heuristic
cargo run --release -p te-rca -- eval-suite --dir eval/stage5-rca-cases --backend local-claude

# Atomic rollback of all proto 199 state
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
```

## Isolation & Security

All forwarding, probes, eBPF hooks, and routes are strictly isolated inside `netns: srv6-lab` using custom `proto 199` (never modifying host routing, `prod-net`, Tailscale, or `net.netfilter.nf_hooks_lwtunnel`). No real public IPs, Tailscale IPs, keys, or PSKs are stored in this repository.

## License

Dual-licensed under **`MIT OR Apache-2.0`**. Concepts inspired by `zebra-rs`, `cradle-rs`, and `swgp-go` (clean-room implementation; zero AGPL code copied).
