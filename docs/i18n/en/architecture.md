**English** | [简体中文](../zh-CN/architecture.md) | [繁體中文](../zh-TW/architecture.md) | [日本語](../ja/architecture.md) | [한국어](../ko/architecture.md)

Back to [README](../../../README.md) | [Quickstart](quickstart.md) | [Runbook](runbook.md)

# Architecture

`veer` is a clean-room Rust daemon that measures directed one-way network quality across isolated Linux hosts, computes loop-free asymmetric Segment Routing paths locally on each headend, and programs Linux kernel data planes through a single `trait DataplaneBackend` interface.

## Design principles

- **Clock-sync-free one-way delay:** Directed edge probes exchange four timestamps and run gauge fixing on the flooded graph so forward and return delays remain distinct without requiring sub-millisecond PTP or NTP accuracy.
- **No central PCE in the forwarding path:** Each node floods authenticated in-band LSAs over point-to-point adjacencies and runs headend-local CSPF. Strict source routing prevents forwarding loops during transient convergence.
- **Isolated service ingress:** All forwarding, probing, eBPF classifiers, and routes stay inside `netns: srv6-lab` using unassigned `proto 199`. Host routing, existing routing namespaces, Tailscale, and `net.netfilter.nf_hooks_lwtunnel` (kept at `0`) are untouched.
- **Tiny static footprint:** Single-threaded `tokio` (`current_thread`), direct `AF_NETLINK` and `SYS_bpf` calls, and static `musl` builds produce `veerd` at `~3.12 MiB` (`x86_64`) / `~2.47 MiB` (`aarch64`) in `v0.8.1`. The packaged units run it under `MemoryHigh=24M` / `MemoryMax=30M`; measured memory use by mesh size is in [benchmarks](../../benchmarks.md).

## End-to-end architecture

```mermaid
flowchart LR
    subgraph Control["Control Plane (te-agent, Threads=1)"]
        P["te-probe v2 (UDP 52010)<br/>4-TS probes + MTU + GTSM"]
        G["Gauge Fixing Solver<br/>directed delay, jitter, loss"]
        C["te-cspf<br/>Color 10 / 20 / 30 solvers"]
        H["2PC Anti-Flap State Machine<br/>propose -> install -> verify -> commit"]
        S["S-BFD Keepalive (UDP 52030)<br/>20 ms interval / 80 ms timeout"]
        P --> G --> C --> H
        S --> H
    end

    subgraph Data["Linux Kernel Data Plane (netns: srv6-lab, proto 199)"]
        E["TCX eBPF Ingress Classifier<br/>flow -> dscp -> lpm_v4 -> default"]
        B1["srv6-usid (default)<br/>NEXT-C-SID + encap.red (40 / 64 B)"]
        B2["srv6-full<br/>128-bit SID + SRH"]
        B3["sr-mpls<br/>MPLS over GRE"]
        E --> B1
        E --> B2
        E --> B3
    end

    subgraph Obs["Out-of-Band Observability & AI Ops"]
        M["HTTP/1.1 API<br/>/metrics, /v1/graph, /v1/geomap,<br/>/v1/paths, /v1/events, /healthz"]
        V["VictoriaLogs Shipper<br/>bounded async mpsc(128)"]
        R["veerctl (read-only)<br/>heuristic / local-claude"]
        PG["PolicyGuard (default off)<br/>loopback + >=32 B token + dry-run"]
        M --> R
        PG --> H
    end

    H -->|"AF_NETLINK"| Data
    Control --> M
    H --> V
```

## Telemetry and gauge fixing (`veer-probe`)

Every adjacency runs authenticated UDP probes (`probe_port = 52010`) with per-node BLAKE3-derived keys and anti-replay boot-epoch checks.

- **Directed metrics:** Each node measures incoming directed delay, EWMA baseline, jitter, short/long packet loss ratios, binary-searched path MTU, and residual bandwidth via netlink `IFLA_STATS64`.
- **Gauge fixing:** Adjacent link observations yield relative clock-offset potentials per node. Solving potentials removes clock skew while preserving true asymmetric differences (`A->B` vs `B->A`). Clock steps trigger automatic `boot_epoch` resets and filter clearing.
- **LSA flooding:** Authenticated `EdgeLsaPacket` updates flood across point-to-point adjacencies with TTL decrement and per-peer damped urgent notifications on `UP -> DOWN` transitions.

## Local CSPF and TE colors (`veer-cspf`)

The solver consumes only the directed graph and outputs backend-agnostic `AbstractPath` objects (`Vec<NodeId>` plus cost, RTT, bottleneck capacity, and verified MTU).

| Color | Objective | Algorithm | Typical use |
| :--- | :--- | :--- | :--- |
| **10** | `min-latency` | Hop-bounded directed Bellman-Ford on one-way delay with soft loss/negative-cycle fallback | Interactive, voice, latency-sensitive traffic |
| **20** | `widest-path` | Two-phase widest path (maximize bottleneck capacity, tie-break by min latency) | Bulk transfers, high-throughput flows (inter-region cloud DRG median `1789.38 Mbps` vs bare GRE `1733.78 Mbps`) |
| **30** | `disjoint-pair` | Bhandari/Suurballe node-disjoint primary/backup pair (undirected edge-disjoint fallback) | Loss-sensitive critical paths backed by `20 ms / 80 ms` S-BFD |

### Switching time contract and 2PC anti-flapping

- **Non-failure optimization:** EWMA smoothing (`alpha = 0.2`), `confirm_ticks = 3`, hysteresis thresholds (`hysteresis_abs_ms`, `hysteresis_rtt_pct`), and step-wise exponential hold-down decay target `<= 25 s` after a sustained latency shift to prevent jitter-induced flapping. In versions after `v0.8.1`, a path far over its loss bound may leave the hold-down early (`loss_constraint_escape`, at most once per `max_hold_s`).
- **Failure failover:** Local link-down events, urgent LSAs reporting `LINK_DOWN`, and Color 30 S-BFD timeouts bypass hold-down, hysteresis, and negative-cycle freeze immediately. Color 30 S-BFD achieved `p95 = 280.51 ms` failover on silent end-to-end blackholes with a `10 s` recovery hold. When a negative cycle elsewhere is scoped to a known node set, recomputed failover paths use real one-way delays with those nodes removed, and fall back to unit-cost hops only if that finds no path or a weaker protection, loss or bandwidth result. Outside failover, an unfrozen Color 30 policy keeps its primary from that pruned graph and fills a missing or lossy backup from the unpruned one; a still-valid previous backup is not replaced on cost alone by such a fill. Wherever `min-latency` has to use unit-cost hops, it first keeps to edges within `max_loss_ratio` (even if that path is longer) and relaxes the bound only if no such path fits the hop limit.
- **Two-phase commit:** `propose()` never mutates active state. `commit_install()` runs only after `install_route()` and `verify_route()` both succeed. A periodic `10 s` kernel audit self-heals drifted `proto 199` routes.

## Pluggable data-plane backends (`veer-dataplane`)

All backends implement `trait DataplaneBackend` and manage routes via direct `AF_NETLINK` `NETLINK_ROUTE` calls in `netns: srv6-lab` (`proto 199`).

| Backend ID | Encoding | Overhead | Notes |
| :--- | :--- | :--- | :--- |
| `srv6-usid` *(default)* | SRv6 NEXT-C-SID + `encap.red`, one or two containers | `40 B` (no SRH) up to 5 node hops; `64 B` (reduced SRH) for 6 to 11 | `lblen 32 nflen 16` gives 6 slots per container; one container holds 5 node hops + 1 function slot `0xD000..0xFFFF`. Two containers (`usid_max_containers = 2`, the default) are used only when every live node runs `veer/v3` on Linux `6.12` LTS or `7.0`; otherwise paths stop at 5 hops. Best cloud/DRG compatibility. |
| `srv6-full` | Full 128-bit SID + SRH (RFC 8754 / 8986) | `40 B + 8 B + 16 B * N` | Supports `service_chain_sids` (up to 4 extra SIDs) with automatic MTU recomputation. |
| `sr-mpls` | SR-MPLS over GRE (`mpls_router` / `mpls_iptunnel`) | Label stack + GRE | Uses explicit `mpls_neighbors`, `mpls_adj_labels`, and `mpls_node_labels` with label range checks (`16..=1048575`). |

- **MTU compensation:** `seg6` routes compute `route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom` explicitly rather than relying on implicit PMTUD across `dev sr0`.
- **SID block protection:** High-priority `ip -6 rule pref 100 to <SID_BLOCK>/32 lookup main` prevents `skb->mark` hijacking during outer lookups.

## eBPF enhancements (`ebpf/`, `crates/veer-ebpf`)

- **TCX ingress classifier (`te_tc_classifier.bpf.c`):** Attached to `veth-te` via TCX with deterministic precedence: `flow_rules` -> `dscp_map` -> `lpm_rules_v4` -> `default_color`. Skips `flow_rules` on IPv4 fragments and drops tenant SRv6 SRH, SID-block, and probe-port (`52010`/`52030`) traffic (`TC_ACT_SHOT`). In versions after `v0.8.1`, every fragment still skips `flow_rules`, but a UDP first fragment to a probe or S-BFD port is dropped. So are a frame that still carries a VLAN tag behind the one the kernel removed (stacked tags) and a frame too short for its IPv4 or IPv6 header, and an unfragmented or first-fragment IPv4 UDP packet without a whole UDP header. Tenant packets that carry another packet (IPIP, IPv6-in-IP, GRE, L2TP, MPLS-in-IP) are dropped too: all of them by default, or with `tenant_tunnels = "drop-local"` only those addressed to this node, a neighbor's configured transport or MPLS gateway address, multicast, broadcast, or `0.0.0.0`. In versions after `v0.8.1`, the SID-block destinations it drops are those in the configuration-driven IPv6 SID-prefix LPM map; until the map is committed, the two default blocks `fd7e:7e00::/32` and `fd7e:7e0f::/32` are dropped, as in `v0.8.1`.
- **Hot updates and ABI safety:** `veerctl ebpf` invokes `SYS_bpf` directly in pure Rust and validates map `type`, `key_size`, and `value_size` via `BPF_OBJ_GET_INFO_BY_FD` before every access. Hot rule updates complete in `12.067 ms` with `0%` packet loss. Total BPF map `bytes_memlock` is `71.6 KiB` (`2 vCPU`) / `233.3 KiB` (`40 vCPU`).
- **Experimental `End.BPF` (`te_end_bpf.bpf.c`):** Uses `SEG6_LOCAL_ACTION_END_T` (`table=254`) returning `BPF_REDIRECT` on helper success without `bpf_skb_pull_data`.
- **Multi-VRF and service chaining:** Supports `vrf-c20` (`table 120`, function `0xD020`) and `vrf-sc` (`table 150`, `End.T 0xD050`).

## Observability, read-only RCA, and bounded writes

- **Observability footprint:** Across 4 live nodes, Prometheus scrapes `789` total series (`< 2000` budget) at `30.06 kbps` out-of-band bandwidth (`< 100 kbps` budget). `EventShipperHandle` uses a bounded `mpsc::channel(128)` with non-blocking `try_send` and `2 s` HTTP timeout to feed local rotating JSONL and VictoriaLogs.
- **Read-only LLM RCA (`crates/veerctl`):** Evaluates telemetry over 12 cases (zero ground-truth leakage, anonymized raw edges/nodes/events). The deterministic `heuristic` backend scores `12/12` (`100.0%`), and the isolated `local-claude` backend scores `11/12` (`91.7%`). LLM output is never wired directly to route mutations.
- **Bounded-write guardrails (`policy_guard.rs`):** `agent_write_enabled` defaults to `false` (strictly read-only). When enabled, `AgentConfig::validate` requires a loopback `metrics_bind` and an `api_write_token` of at least 32 bytes. Every change requires Bearer auth, strict `#[serde(deny_unknown_fields)]`, hard numeric bounds, control-character-free `reason`, mandatory 2-step dry-run (`POST /v1/policies?dry_run=1` -> single-use BLAKE3-bound `dry_run_token` -> `POST /v1/policies/tune`), channel-permit reservation before commit, monotonic rate limiting, and audit event logging.

## Further reading

- [Quickstart and configuration](quickstart.md)
- [Operations runbook and atomic rollback](runbook.md)
