**English** | [简体中文](../zh-CN/runbook.md) | [繁體中文](../zh-TW/runbook.md) | [日本語](../ja/runbook.md) | [한국어](../ko/runbook.md)

Back to [README](../../../README.md) | [Architecture](architecture.md) | [Quickstart](quickstart.md)

# Operations runbook

This runbook covers deployment, health verification, alert response, atomic rollback, and daily v0.1 checks for `veer`.

> [!NOTE]
> **v0.1 compatibility:** crate and binary names (`veerd`, `veer-probe`, `veerctl ebpf`, `veerctl`) keep their names until a coordinated v0.2 cutover; KDF domain strings, eBPF paths (`/usr/local/lib/veer/`, `/usr/lib/veer/`), Prometheus job (`job="veer"`), and VictoriaLogs label (`app="veer"`) now use `veer`.

## 1. Isolation boundaries

All forwarding, probing, eBPF classifiers, and SRv6/SR-MPLS routes run strictly inside isolated `netns: srv6-lab` (with test client netns `srv6-client` and transit service-chain netns `srv6-sc` where enabled). All agent-owned routes and policy rules use unassigned `proto 199`.

- **Never modify:** existing host routing namespaces, Tailscale, physical NICs, or `net.netfilter.nf_hooks_lwtunnel` (must remain `0`).
- **Never attach `ebpf/experimental/te_wg_obfs_proto.bpf.o`:** Keep the archived experimental obfuscation prototype off physical NICs and production WireGuard ports.
- **Keep `agent_write_enabled = false`:** Leave production v0.1 nodes strictly read-only. Enable bounded writes only on ephemeral loopback test instances.

## 2. Deployment and rolling upgrades

Rolling upgrade order: **`egress / transit -> headend`** (save `/usr/local/bin/veerd.prev` before atomic replacement).

1. Cross-compile static `musl` binaries:
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
   cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
   ```
2. Compile eBPF objects on a host with `clang` and `libbpf-dev`:
   ```bash
   make -C ebpf clean all
   ```
3. Stage binaries atomically and restart `veerd`:
   ```bash
   install -m 755 veerd.new /usr/local/bin/veerd.new
   cp -a /usr/local/bin/veerd /usr/local/bin/veerd.prev
   mv -f /usr/local/bin/veerd.new /usr/local/bin/veerd
   # Copy *.bpf.o to /usr/local/lib/veer/
   ./scripts/ebpf/setup-client-veth.sh <role>
   ./scripts/ebpf/attach-ebpf.sh <role> /usr/local/lib/veer
   systemctl daemon-reload && systemctl restart veerd
   ```
   Optional WAN priority queueing: `./scripts/chaos/apply-qos-prio.sh <role> apply`.

**Downgrading to `v0.7.0`:** if the config sets `wg_endpoint_write_enabled` or `wg_psk_write_enabled`, deleting the keys is not enough and can widen write permission. Follow the [downgrade procedure](../../runbook.md#downgrading-from-v080-to-v070) first.

## 3. Health checks

```bash
systemctl is-active veerd
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
```

Committed policy switches expose fixed-cardinality `te_policy_switch_install_seconds` and `te_policy_switch_detection_seconds` histograms. `/v1/events` and VictoriaLogs switch records include `install_ms`, `detection_ms`, and, for S-BFD failovers, `primary_replies_during_evidence_wait`. A peer that answers again after silence logs `INFO S-BFD peer <id> heard again after silence`.

```sh
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. Alert playbooks

Alert definitions live in [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml).

| Alert | Trigger | Action |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` for `0m` | Check `chronyc tracking` on all PoPs; verify `te_node_clock_potential_ms` and `/v1/graph.json` closure errors. Agents fail-static unless the active path fails. |
| **`SrTePolicyDesyncOrAgentDown`** | `te_policy_dataplane_in_sync == 0` or `up{job="veer"} == 0` for `1m` | Inspect `journalctl -u veerd -n 50`, `te_dataplane_verify_errors_total`, and `ip -n srv6-lab -br link`. If `verify_errors` climbs, restore `veerd.prev` or run `--rollback`. `degraded == 1` does not page; watch it on the dashboard. |
| **`SrTeAgentHighRssOrRestart`** | `te_process_rss_bytes > 8 MiB` or `changes(te_start_time_seconds[1h]) > 0` for `2m` | Check `te_event_ship_drops_total`, policy count, cgroup `memory.peak`/`oom_kill`, and `oif_stats` entries (`bpftool map show`). Installed `proto 199` routes persist across a `veerd` restart; if `te_sbfd_primary_failed == 1`, read the S-BFD known issue in section 8 before restarting. |

## 5. Atomic rollback

Rollback leaves host routing, existing host routing namespaces, and Tailscale untouched. `--rollback` exits non-zero if the route, L2 map, tunnel policy or WireGuard endpoint step fails.

`--rollback` removes the routes, rules and nexthops that carry one of the configured protocol numbers (`route_proto`, and that of each `[[flex_algos]]` entry), also those a script of yours installed. Once `veerd` runs again in Apply mode it puts back its own, including the `blackhole` guard routes for `usid_prefix` and `full_prefix` (`/32`, metric 4096). It does not put back others, and in Apply mode it can also delete routes, rules and nexthops with these numbers that it does not manage. Give your own, such as local `End` or `End.DT46` SID routes, a protocol number that none of these use.

```bash
# 1) Stop agent
systemctl stop veerd
# 2) Remove all proto 199 routes (v4, v6, MPLS) and policy rules
/usr/local/bin/veerd --config /etc/veer/veerd.toml --rollback
# 3) Detach and verify zero TCX / End.BPF hooks
./scripts/ebpf/teardown-ebpf.sh <role>
# 4) Optional: remove QoS qdisc
./scripts/chaos/apply-qos-prio.sh <role> clear
# 5) Optional: remove client veth, vrf-c20, and vrf-sc
./scripts/ebpf/teardown-client-veth.sh <role>
```

Verify zero remaining `proto 199` state:

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # expect 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # expect 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # expect 0
ip -n srv6-lab rule show protocol 199 | wc -l            # expect 0
```

## 6. Daily steady-state operation audit

Do not run chaos scripts or restart `veerd` during an steady-state operation window. Run read-only checks daily:

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak veerd
cat /sys/fs/cgroup/system.slice/veerd.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. Hot eBPF rule operations

```bash
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf lpm-del --prefix 10.97.4.2/32
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

Once `attach-ebpf.sh` has switched the classifier, it runs with new maps and the default rules, also if the optional `End.BPF` step fails afterwards. What was set with `flow-set`, `lpm-set`, `dscp-set`, `sid-sync` or `init-defaults` is gone: set it again (`EXTRA_FLOW_RULE="<dst> <proto> <dport> <color>"` carries one flow rule over; in Apply mode with `ebpf_pin_dir`, `veerd` fills in the SID prefixes itself). If your probe and S-BFD ports are not `52010` and `52030`, pass `PROBE_PORT` and `SBFD_PORT` on every run: the classifier protects only the ports it was given. On ingress the script switches `veth-te` only. A classifier you attached to another device yourself keeps the old program and its old maps: replace it there with `${PIN_ROOT}/progs/te_tc_classify_eth` (`PIN_ROOT` is `/sys/fs/bpf/te_stage3` by default), running `bpftool` through `nsenter --net=/run/netns/<ns>`. Do this only if `bpftool net show` lists the old classifier as the only program on that hook: the classifier ends the chain, and `bpftool net detach` removes the last program. If your `bpftool` has `prepend`, attach the new program with it before you detach the old one; otherwise detach first, and packets pass unclassified and unfiltered in between.

## 8. Common failure modes

- **S-BFD `primary_up=0` after config change:** Confirm both `fast_probe_src` (TX overlay IP) and `fast_probe_reflector_ip` (peer's `fast_probe_dst`) are set inside `vrf-c10`, and that return policy rules match `from <reflector_ip> to <src_ip>`.
- **A tenant's own GRE, IPIP or similar tunnel stops** (in versions after `v0.8.1`): tenant tunnel packets are dropped by default. Set `tenant_tunnels = "drop-local"` (needs `ebpf_pin_dir`, Apply mode) and restart `veerd` to drop only those addressed to this node, a neighbor's configured transport or MPLS gateway address, multicast, broadcast, or `0.0.0.0`.
- **BPF ABI mismatch in `veerctl ebpf` or `te_ebpf_read_errors_total`:** The `.bpf.o` object and userspace binary drifted. Re-run `attach-ebpf.sh` with the matching `.bpf.o`. In versions after `v0.8.1`, `te_ebpf_sid_filter_degraded` is 1 while the SID filter does not hold the configured prefixes or `tenant_tunnels` is not in force (only on a node with `ebpf_pin_dir` set; checked every 5 s in every mode; Observe and Simulate do not repair it).
- **`DF=1` TCP stalls from client netns:** Confirm the client default route MTU is capped to the inner SRv6-uSID-over-WG MTU (`1380`).
- **Bounded-write agent refuses startup:** When `agent_write_enabled = true`, verify `metrics_bind` is a loopback address and `api_write_token` is at least 32 bytes.
- **`WARN S-BFD failover to node <id> failed to install: apply errors N, verify errors M; retrying`:** the route install or its read-back failed. `veerd` retries while the primary stays silent, backing off from twice the primary timeout up to `max(1 s, twice the primary timeout)`, and logs at most every 10 s per session while installs keep failing. Check the route table and the interface of the backup's first hop.
- **Newer behaviour (since `v0.8.1`):** computed monthly TX figures for S-BFD are higher because they are no longer divided by the mesh size, so `--monthly-quota-gb` warnings can newly fire. Details are in the [main runbook](../../runbook.md).
- **Newer behaviour (versions after `v0.8.2`):** S-BFD probes a path that has not answered for 2 s every fifth interval; a policy far over `max_loss_ratio` can leave the hold-down (`loss_constraint_escape`). Details are in the [main runbook](../../runbook.md).
- **Known issue: Color 30 traffic can stay on a dead path:** A path that never answered S-BFD (dead when installed) is failed over after about 4 s (event `sbfd_never_armed_failover`), but only while the backup probe is up and is answered over the peer's ordinary route. It is not when that route is broken too: both ends starting onto a path dead in both directions, or a peer whose route back stays broken (for instance a `v0.7.0` peer). After a restart during a failover, `veerd` keeps the kernel route until the new primary answers or is declared dead, provided that route is the new backup path and the peer answers within the hold (6 s at the default timers, 14 s after start at most). Otherwise one restarting end returns to the broken path for about 4 s, and two restarting ends can stay on it. `v0.7.0` fails over no path that never answered. Alert when one policy shows `te_sbfd_primary_up == 0`, `te_sbfd_backup_up == 1` and `te_policy_using_backup == 0` for more than 30 s, then confirm the active hops (`GET /v1/paths`; hysteresis holding a third, healthy path also matches). Mitigation: take the faulty underlay link down at either end (`ip -n <netns> link set dev <iface> down`) until the fault is fixed. While `te_sbfd_primary_failed == 1`, do this before restarting or upgrading `veerd`; a restart alone is not a remedy. On long or jittery links, raise `fast_probe_timeout_ms` to enter this state less often.
- **Color 30 S-BFD can still fail over a healthy primary after a short silence, more rarely than `v0.7.0`:** since `v0.8.1` a failover is held until the backup probes sent during the primary's silence are answered or overdue, and dropped if all of them were lost too (`te_sbfd_shared_silence_total`). A false failover remains possible when no backup probe fell into a silence of both paths: at the default timers the backup is probed about every 100 ms. The backup works, and the primary is eligible again once it has answered without a gap for 10 s. Raising `fast_probe_timeout_ms` to 200 ms, or above the silences the underlay produces, makes it rare. It also delays the failover on a real outage, and the backup timeout grows with it (3 times the primary timeout once that exceeds the 300 ms default). See "Other limits of Color 30 S-BFD" in the [main runbook](../../runbook.md).
- **`probe.probe_interval_ms` must be the same on all nodes** (default 100, read at start). A node judges a peer's silence by its own interval, so one of two nodes with different values (on `veer/v2` the one with the shorter value) can declare a healthy link down. No restart order avoids a mismatch during a change. See "Changing `probe_interval_ms`" in the [main runbook](../../runbook.md).
- **`fast_probe_timeout_ms` defaults to 80 ms:** raising it on a headend to 200 makes false failovers after a short silence of both paths rare, and lengthens the primary timeout by 120 ms, so a real outage is detected later by up to that much (restart that `veerd`).
- **The never-armed verdict has assumptions:** the peer sends the unmarked replies of both S-BFD slots over one route (no ECMP or port-based policy routing), and no local filter is keyed to exactly the primary probe table's fwmark. If not, a primary that delivers can be left. Check both when `sbfd_never_armed_failover` appears for a path that works.
- **A Color 30 probe slot can move before the route is installed** (first install, committed path gone, or forced departure). If the install keeps failing, the slot may watch a path other than the one the kernel route uses, so do not read its `te_sbfd_*` values as the state of the installed route; look at the kernel route itself. Check `te_policy_dataplane_in_sync`, `te_dataplane_apply_errors_total` and `te_dataplane_verify_errors_total`, and fix the netlink error.
