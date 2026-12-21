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

## 3. Health checks

```bash
systemctl is-active veerd
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. Alert playbooks

Alert definitions live in [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml).

| Alert | Trigger | Action |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` for `2m` | Check `chronyc tracking` on all PoPs; verify `te_node_clock_potential_ms` and `/v1/graph.json` closure errors. Agents fail-static unless the active path fails. |
| **`SrTePolicyNoPathOrDesync`** | `in_sync == 0` or `degraded == 1` for `1m` | Inspect `journalctl -u veerd -n 50`, `te_dataplane_verify_errors_total`, and `ip -n srv6-lab -br link`. If `verify_errors` climbs, restore `veerd.prev` or run `--rollback`. |
| **`SrTeAgentHighRss`** | `te_process_rss_bytes > 24 MiB` for `5m` | Check `te_event_ship_drops_total`, policy count, and `oif_stats` entries (`bpftool map show`). Restart `veerd` safely; installed `proto 199` routes persist across restarts. |

## 5. Atomic rollback

Rollback leaves host routing, existing host routing namespaces, and Tailscale untouched.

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

## 8. Common failure modes

- **S-BFD `primary_up=0` after config change:** Confirm both `fast_probe_src` (TX overlay IP) and `fast_probe_reflector_ip` (peer's `fast_probe_dst`) are set inside `vrf-c10`, and that return policy rules match `from <reflector_ip> to <src_ip>`.
- **BPF ABI mismatch in `veerctl ebpf` or `te_ebpf_read_errors_total`:** The `.bpf.o` object and userspace binary drifted. Re-run `attach-ebpf.sh` with the matching `.bpf.o`.
- **`DF=1` TCP stalls from client netns:** Confirm the client default route MTU is capped to the inner SRv6-uSID-over-WG MTU (`1380`).
- **Bounded-write agent refuses startup:** When `agent_write_enabled = true`, verify `metrics_bind` is a loopback address and `api_write_token` is at least 32 bytes.
