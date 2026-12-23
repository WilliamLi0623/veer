# Veer Multi-Node Soak Test Methodology (7 to 30 Days)

Automated T1/T2 CI verifies kernel compatibility, eBPF verifier acceptance, Flex-Algo TI-LFA, WireGuard NAT plumbing, and crash recovery over minutes. To cross the trust threshold for continuous production deployment, run a structured **7-to-30-day multi-node soak** following the protocol below.

## 1. Staged Promotion Gate (`Observe -> Simulate -> Apply`)

Never enable active route programming on day 1 of a new deployment:

1. **Phase 1: `Observe` (48 hours)**
   - Generate starter configs with `veerctl init --out /etc/veer/veerd.toml` (defaults to `execution_mode = "observe"`, `0600` permissions).
   - Run `veerd --config /etc/veer/veerd.toml --check-config --json` and `sudo veerctl doctor --config /etc/veer/veerd.toml`.
   - Start `veerd --mode observe` on all PoPs. Verify Prometheus scraping, LSA stability, zero `te_write_blocked_total`, and zero `te_cycle_inconsistency_total`.
2. **Phase 2: `Simulate` (72 hours)**
   - Add `[[policies]]` and run `veerd --mode simulate` (immutable for process lifetime).
   - Poll `veerctl plan` and `/v1/plan` periodically; confirm planned path choices match operator intuition, `te_write_blocked_total == 0`, and host/netns routes remain untouched.
3. **Phase 3: `Apply` (7 to 30 days on shadow or canary VRF traffic)**
   - Switch `execution_mode = "apply"` on egress/transit nodes first, then headends.
   - Keep `agent_write_enabled = false` and `wg_write_enabled = false` (with `wg_endpoint_write_enabled` / `wg_psk_write_enabled` unset) unless explicitly testing bounded API tuning or NAT traversal.

## 2. Required Telemetry & Recording Rules

Load both alert rules and soak recording rules in Prometheus:

- [`deploy/observability/te-alerts.yml`](../deploy/observability/te-alerts.yml)
- [`deploy/observability/te-recording-rules.yml`](../deploy/observability/te-recording-rules.yml)

Collect four independent signal layers throughout the soak window:

1. **Daemon telemetry (`/metrics`)**:
   - `te_process_rss_bytes`, `te_start_time_seconds`, `te_heartbeat_unix_ms`
   - `te_sec_tick_max_60s_us`, `te_reactor_max_stall_us`, `te_compute_offload_drops_total`
   - `te_policy_dataplane_in_sync`, `te_policy_runtime_switch_total`, `te_dataplane_apply_errors_total`, `te_dataplane_verify_errors_total`
   - `te_cycle_inconsistency_total`, `te_write_blocked_total`, `te_sbfd_both_slots_dead_total`, `te_sbfd_primary_resumed_total`
   - `te_lsa_originations_total`, `te_lsa_origination_suppressed_total`, `te_flood_db_entries`, `te_flood_db_evictions_total`, `te_flood_db_rejects_total`, `te_flood_relay_frames_total`, `te_control_tx_bytes_total`
2. **Systemd cgroup accounting**:
   - `MemoryCurrent`, `MemoryPeak`, `NRestarts`, and `/sys/fs/cgroup/system.slice/veerd.service/memory.events` (`oom`, `oom_kill`, `high`)
   - `container_memory_working_set_bytes` (via cAdvisor or systemd exporter)
3. **Host kernel slab & netns health**:
   - `node_slabinfo_active_objs{slab="ip6_dst_cache"}` (detects SRv6 dst cache leaks under continuous path churn)
   - `sysctl net.netfilter.nf_hooks_lwtunnel` (must remain `0`)
   - Daily `ip -n <netns> route show table all proto 199 | wc -l` and `ip -n <netns> nexthop show proto 199 | wc -l`
4. **Independent blackbox data-plane probe**:
   - Continuous external UDP/ICMP probe (`blackbox_exporter` or `veer-ab-probe`) traversing the managed VRF across headend pairs so forwarding regressions are caught independently of `veerd`'s own probe loop.

## 3. Scheduled Chaos Events During Soak

To prove resilience beyond idle uptime, inject controlled faults at least twice per week on canary nodes:

- **Day 3 & Day 17**: `kill -9 $(pidof veerd)` followed by systemd restart; confirm zero data-plane packet loss on active overlay flows and zero residual orphan routes/rules/nexthops.
- **Day 6 & Day 20**: Inject `+80 ms` unidirectional `tc netem` delay on one WAN underlay for 15 minutes, then remove; confirm only the degraded direction steers onto a relay and switches back cleanly after `min_hold_s`.
- **Day 10 & Day 24**: Drop UDP `52010` unidirectionally on a relay node via `nftables` for `3 * lsa_ttl_s`; confirm clean LSA expiry and repopulation without flapping healthy headend pairs.
- **Day 14 & Day 28**: Run `systemctl stop veerd && veerd --config /etc/veer/veerd.toml --rollback`, verify zero `proto 199` residuals while `proto 4` static locators remain intact, then restart `veerd`.

## 4. Quantitative Pass / Fail Exit Criteria

A 7-to-30-day soak run passes only if **every** criterion below holds over the full window:

| Criterion | Metric / Query | Pass Threshold |
| :--- | :--- | :--- |
| **Zero OOM / crashes** | `changes(te_start_time_seconds[30d])` (excl. planned chaos) & cgroup `oom_kill` | `0` unexpected restarts, `0` OOM kills |
| **Bounded daemon RSS & flood DB hygiene** | `veer:process_rss_mib:current`, `veer:process_rss_bytes:delta_24h`, `te_flood_db_evictions_total{reason="silence"}`, `te_flood_db_rejects_total{reason="capacity"}`, `te_lsa_originations_total{kind="edge_lsa"}`, `te_flood_relay_frames_total` | Steady RSS `< 8 MiB` at `N <= 20` (`< 20 MiB` at `N = 50`, hard cap `< 30 MiB`), 7-day linear drift `<= 10 KiB/day`, `0` silence evictions on live origins, `0` capacity rejects, steady `edge_lsa` origination rate `<= 1/I_min + 1/R` |
| **Bounded kernel `ip6_dst_cache`** | `veer:kernel_ip6_dst_cache_objs:delta_24h` | Returns to baseline after path switches; no monotonic growth over 7 days |
| **Dataplane sync availability** | `veer:policy_in_sync:ratio_24h` | `>= 99.9%` (`in_sync == 1` outside injected failure ticks) |
| **Main loop responsiveness** | `veer:heartbeat_age_s:current` & `veer:reactor_stall_us:max_1h` | Heartbeat lag `< 3 s`, reactor stall `< 250 ms` |
| **Write firewall hygiene** | `veer:write_blocked:increase_24h` | `0` in all modes |
| **No unexplained oscillation** | `veer:runtime_switches:rate_1h` during quiet periods | `0` switches/hour when no underlay fault or chaos event is active |
| **Blackbox overlay availability** | `veer:blackbox_probe_success:ratio_24h` | `>= 99.9%` outside full-partition chaos windows |
| **Host netns isolation** | Pre/post diff of host root routes, rules, and `nf_hooks_lwtunnel` | Byte-for-byte unchanged |

## 5. Archiving & Reporting Soak Evidence

When publishing soak results, archive:

1. Hardware/VM specs, `uname -a`, `veerd --version`, `sha256sum` of deployed binaries, and anonymized topology summary.
2. Exported Prometheus range snapshots for all recording rules in `deploy/observability/te-recording-rules.yml`.
3. Exact timestamps of every injected chaos event and any unplanned incident or rollback.
