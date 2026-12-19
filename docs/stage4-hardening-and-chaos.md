# Stage 4: Production Hardening, Global Map Visualization & 8-Scenario Chaos Drills

- **Date:** 2026-12-20
- **Status:** Deployed & verified on 4 live nodes (`WAT`, `SJC-ARM`, `TYO-ARM`, `KIX-x86-2`); 7-day soak initiated; pending Mythos Stage 4 final review
- **Runbook:** [`docs/runbook.md`](runbook.md)
- **Grafana Dashboard:** [`deploy/grafana/sr-asymmetric-te-geomap.json`](../deploy/grafana/sr-asymmetric-te-geomap.json)
- **Alert Rules:** [`deploy/observability/te-alerts.yml`](../deploy/observability/te-alerts.yml)
- **Raw Evidence:** [`docs/stage4-evidence/README.md`](stage4-evidence/README.md)

## 1. Deliverables Added in Stage 4

1. **Observability API & Non-Blocking VictoriaLogs Shipper (`crates/te-agent/src/shipper.rs`, `api.rs`)**:
   - Added `old_summary` & `new_summary` (exact old/new SID stacks) to `TeEvent`.
   - Added bounded async `EventShipperHandle` (`mpsc::channel(128)`, `try_send` zero-blocking on main loop, `2 s` HTTP timeout) supporting both local append-only JSONL (`event_log_path = "/var/lib/srv6-lab/events.jsonl"`, `ReadWritePaths=-/var/lib/srv6-lab`) and VictoriaLogs `POST /insert/jsonline`.
   - Added pre-rendered `GET /v1/geomap` returning city-level nodes, directed forward/return edges, and active SR policy SID stacks.
   - Exported `te_event_ship_ok_total`, `te_event_ship_errors_total`, and `te_event_ship_drops_total`.
2. **Visualization, Alerting & Deployment Templates (`deploy/`)**:
   - `deploy/grafana/sr-asymmetric-te-geomap.json`: Grafana 11+ Geomap dashboard with toggleable Forward/Return Network layers, active Route layer, VictoriaLogs switch annotations, one-way latency, S-BFD, eBPF, RSS (`24/30 MB`), and sync panels.
   - `deploy/observability/te-alerts.yml`: strictly 3 anti-fatigue alerts (`SrTeCycleInconsistency`, `SrTePolicyNoPathOrDesync`, `SrTeAgentHighRss`).
   - `deploy/observability/prometheus-scrape.example.yml` and `victorialogs-systemd.example.service` (placeholder-only, no real IPs).
3. **Operations Tooling (`scripts/stage4/`, `docs/runbook.md`)**:
   - `apply-qos-prio.sh`: 3-band `tc prio + fq_codel` script strictly scoped to `srv6-lab` WAN WG interfaces.
   - `mock-victorialogs-verify.py`: zero-dependency VictoriaLogs ingest latency verifier.
   - `chaos-suite.py`: parameterized 8-scenario chaos orchestrator with automatic `try/finally` restoration.
   - `docs/runbook.md`: complete deploy, health check, alert playbook, hot eBPF rule, and verified atomic rollback manual.

## 2. Acceptance Criteria Verification (Roadmap Stage 4)

| # | Requirement | Status | Measured Evidence |
| :--- | :--- | :--- | :--- |
| 1 | At least 8 chaos scenarios pass (one-way latency, one-way loss, jitter, link down/flap, node down, controller down, clock step, partition) | **通过** | All 8/8 passed live (Section 3 below). |
| 2 | Path switch annotation reaches VictoriaLogs / Grafana in `< 5 s` with old & new SID stacks | **通过（本地模拟接收器）** | `mock-victorialogs-verify.py` received 7 events with **`ingest_ms = 5 ms`** (`<< 5000 ms`) and `has_old_new_sid_stack = True`. *(Production `SIN-ARM` VictoriaLogs / Grafana stack not modified.)* |
| 3 | 7-day soak: Micro node peak RSS `< 30 MB`, 0 OOM, 0 abnormal restarts | **未完成（已启动 4 节点实时浸泡）** | Steady-state baseline started 2026-12-20: `WAT 1.59 MB`, `SJC 1.39 MB`, `TYO 1.39 MB`, `KIX 1.62 MB` (`MemoryHigh=24M`, `MemoryMax=30M`). |
| 4 | 7-day steady-state false switches `<= 2 / Color / day` | **未完成（已启动 4 节点实时浸泡）** | Initial 60 s post-hold-down `±2 ms` jitter drill yielded `0` switches. |
| 5 | End-to-end `SJC ↔ TYO` Color 20 throughput `>= 90%` of bare DRG GRE | **通过** | 5×5s `iperf3 -P 4`: bare DRG GRE median **`1733.78 Mbps`** vs SRv6-uSID Color 20 (`mtu 9000` -> `8936` inner) median **`1789.38 Mbps`** -> **`103.21%`**. |
| 6 | Zero `prod-net` eBGP flaps, zero Tailscale interruption | **通过** | All 4 `prod-net` BGP sessions `Established` with exact unchanged `Since` timestamps (`06:50:51.486`, `06:50:54.499`, `06:50:56.326`, `22:00:01.755`), `igp_babel` up, `nf_hooks_lwtunnel=0`, `TYO:5201 PID 1613894` untouched. |

## 3. 8-Scenario Chaos Drill Results

| # | Scenario | Fault Injection | Result | Key Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **1** | One-way latency | `SJC gre-kix` `netem delay 40ms` | **通过** | `WAT` fwd `[1,2,4] -> [1,2,3,4]` (`23.84 s`, inside ADR-002 `<= 25 s`); `KIX` ret `[4,3,1]` unchanged. |
| **2** | One-way packet loss | `SJC gre-tyo` (active `2->3`) `netem loss 3%` | **通过** | After crossing the 1000-pkt `loss_long` window (`21.2 s` continuation from `0.013` -> `~0.020`, `0.018` after switch), `WAT` fwd rerouted `[1,2,3,4] -> [1,2,4]`; qdisc restored (`noqueue`). |
| **3** | Sub-hysteresis jitter | `SJC gre-kix` `0/2 ms` alternating 5 s for 60 s **after** `min_hold_s=30` expired | **通过** | `switches: 1 -> 1` (**`0` switches**). |
| **4** | Link down / 10 Hz flap | `WAT wg-sjc` down/up 10× over 2 s | **通过** | `active`, `locators_restored = 2`, `verify_errors = 0`, `rss = 1.53 MB`. |
| **5** | Transit node daemon down | `systemctl stop te-agent` on `SJC` | **通过** | `WAT` rerouted to `[1,3,4]`; `ping 5/5 0%` loss (`187.95 ms`); clean recovery after restart. |
| **6** | Controller / OOB outage | Stopped `mock-victorialogs` (`127.0.0.1:9428` refused) | **通过** | `ping 15/15 0%` loss (`167.94 ms`), `verify_errors = 0`, `te_sbfd_primary_up = 1`, `event_ship_errors = 7`, `event_ship_drops = 0`. |
| **7** | Clock step + process freeze | `date -s '+0.5s'` + `SIGSTOP 1.5s / SIGCONT` on `KIX` | **通过** | `switches: 1 -> 1`, `cycle_delta = 0`, `in_sync = true`; clock restored immediately. |
| **8** | Network partition | `KIX` downed both `gre-sjc` & `gre-tyo` for 5 s | **通过** | `WAT` kept installed route (fail-static, no blackhole flush), restored `in_sync = true` and `ping 5/5 0%` loss (`169.18 ms`) upon heal. |

## 4. Resource, Series & Bandwidth Audit

| Node | Active Series | Scrape Payload | 15 s Scrape Rate | Steady-State RSS | `verify_err` / `apply_err` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `WAT` (`x86_64`, 40 vCPU) | `219` | `15,690 B` | `8.37 kbps` | `1.59 MB` | `0` / `0` |
| `SJC-ARM` (`arm64`, 2 OCPU) | `177` | `12,621 B` | `6.73 kbps` | `1.39 MB` | `0` / `0` |
| `TYO-ARM` (`arm64`, 2 OCPU) | `175` | `12,365 B` | `6.59 kbps` | `1.39 MB` | `0` / `0` |
| `KIX-x86-2` (`x86_64`, 2 vCPU) | `218` | `15,692 B` | `8.37 kbps` | `1.62 MB` | `0` / `0` |
| **Total** | **`789`** (`< 2000`) | **`56,368 B`** | **`30.06 kbps`** (`< 100 kbps`) | **Peak `1.62 MB`** (`< 30 MB`) | **`0` / `0`** |

## 5. Honest Engineering Notes

- **`apply-qos-prio.sh` finding**: Attaching 3-band `tc prio + fq_codel` directly on `WAT wg-sjc` yielded `15%` EF ping loss (vs `7%` without `prio`) during 10-stream `iperf3` (`107 Mbps` sender), because the actual bottleneck queue sits outside `srv6-lab` on the physical ISP uplink rather than inside `wg-sjc`. Effective tunnel QoS requires an egress `tbf`/HTB shaper slightly below the physical uplink capacity.
- **`/v1/geomap` node list**: Currently `nodes` reflects `telemetry.node_names` (local node + direct adjacencies, 3 nodes on `WAT`); remote transit-only nodes (`KIX` `id=4`) still appear in `edges` and `active_routes`. Including all LSA-known node IDs in `nodes` is a clean minor follow-up.
- **VictoriaLogs verification**: Tested live against `scripts/stage4/mock-victorialogs-verify.py` (`127.0.0.1:9428`) so no production monitoring server was altered.
- **7-day soak**: Cannot be completed within a single engineering session; accurately marked `未完成` with 4-node live soak active since `2026-12-20`.
