# sr-asymmetric-te

> **EtherGuard-inspired asymmetric single-way latency Traffic Engineering** with a lightweight **Rust** control plane and **Linux kernel** pluggable data planes (**SRv6 uSID**, **SRv6 full SRH**, and **SR-MPLS**).

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

## Overview

`sr-asymmetric-te` combines:

- **Clock-offset-invariant one-way latency telemetry** (derived from `KusakabeShi/EtherGuard-VPN`'s original directed-graph math, extended with `CLOCK_MONOTONIC_RAW`, linear EWMA, gauge fixing, packet loss, jitter, and residual bandwidth estimation).
- **In-band neighbor LSA flooding + headend local CSPF** (no central PCE in the forwarding critical path; strict source routing eliminates micro-loops even during transient view divergence).
- **Multi-class Coloring & anti-flapping**:
  - **Color 10 (Latency-Sensitive)**: directed shortest path (Bellman-Ford on asymmetric weights).
  - **Color 20 (Bulk Throughput)**: widest-path routing (automatically avoids low-capacity links).
  - **Color 30 (High Reliability)**: node/edge-disjoint primary/backup paths (Suurballe) with fast failover.
- **Pluggable Linux kernel data-plane backends** (zero userspace packet copying, `< 30 MB` RSS budget for 1 GB cloud instances):
  - `srv6-usid` *(default)*: SRv6 NEXT-C-SID + `encap.red` single carrier (fixed 40 B overhead, no SRH extension header).
  - `srv6-full`: Full 128-bit SID + IPv6 Segment Routing Header (SRH).
  - `sr-mpls`: SR-MPLS over GRE (`mpls_router` / `mpls_iptunnel`).

## Documentation

- [DECISIONS.md](DECISIONS.md) — ADR-001 locked-in architecture decisions & isolation guardrails.
- [docs/architecture-and-roadmap.md](docs/architecture-and-roadmap.md) — Full deep research report and Stage 0 → Stage 5 engineering roadmap.

## Roadmap

- **Stage 0** — Zero-code Linux kernel data-plane PoC (`srv6-usid`, `srv6-full`, `sr-mpls` in isolated `netns: srv6-lab`) & underlay capability matrix.
- **Stage 1** — Minimal Rust asymmetric one-way probe daemon (`tokio`, `socket2`, `blake3`, Prometheus `/metrics`).
- **Stage 2** — Rust in-band LSA flooding, multi-Color CSPF solver (`petgraph`), `rtnetlink` programmer, anti-flapping state machine.
- **Stage 3** — eBPF data-plane enhancements (`aya` TC classifier/marker, per-Color counters, optional obfuscation, multi-VRF / service chaining).
- **Stage 4** — Production hardening, Grafana Geomap visualization, VictoriaLogs annotations, and chaos fault-injection drills.
- **Stage 5 (Optional)** — High-PPS Linux kernel vs XDP vs VPP benchmark and bounded AI/LLM NetOps RCA controller.

## Hygiene & Security

Never commit real public IPs, Tailscale IPs, private keys, or secrets to this repository. Use placeholder addresses in examples and keep host-specific inventories under ignored `local/` paths.
