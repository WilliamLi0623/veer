**English** | [简体中文](../zh-CN/runbook.md) | [繁體中文](../zh-TW/runbook.md) | [日本語](../ja/runbook.md) | [한국어](../ko/runbook.md)

Back to [README](../../../README.md) | [Architecture](architecture.md) | [Quickstart](quickstart.md) | [Decisions](decisions.md)

# Operations runbook

This runbook covers deployment, health verification, alert response, atomic rollback, and daily soak checks for `veer`.

> [!NOTE]
> Under **ADR-004** (soak-safe compatibility boundary), live Stage 1-4 crates, binaries (`te-agent`, `te-ebpf-ctl`), paths (`/usr/local/lib/sr-asymmetric-te/`), KDF domain strings, Prometheus job (`job="sr-asymmetric-te"`), and VictoriaLogs label (`app="sr-asymmetric-te"`) keep their original names until the post-soak v0.2 cutover.

## 1. Isolation boundaries

All forwarding, probing, eBPF classifiers, and SRv6/SR-MPLS routes run strictly inside isolated `netns: srv6-lab` (with test client netns `srv6-client` and transit service-chain netns `srv6-sc` where enabled). All agent-owned routes and policy rules use unassigned `proto 199`.

- **Never modify:** `netns: prod-net`, Tailscale, physical NICs, or `net.netfilter.nf_hooks_lwtunnel` (must remain `0`).
- **Never attach `te_wg_obfs_proto.bpf.o`:** Keep the obfuscation prototype off physical NICs and production WireGuard ports.
- **Keep `agent_write_enabled = false`:** Leave production soak nodes strictly read-only. Enable bounded writes only on ephemeral loopback test instances.

## 2. Deployment and rolling upgrades

Rolling upgrade order: **`KIX -> TYO -> SJC -> WAT`** (save `/usr/local/bin/te-agent.prev` before atomic replacement).

1. Cross-compile static `musl` binaries:
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
   cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
   ```
2. Compile eBPF objects on a host with `clang` and `libbpf-dev`:
   ```bash
   make -C ebpf clean all
   ```
3. Stage binaries atomically and restart `te-agent`:
   ```bash
   install -m 755 te-agent.new /usr/local/bin/te-agent.new
   cp -a /usr/local/bin/te-agent /usr/local/bin/te-agent.prev
   mv -f /usr/local/bin/te-agent.new /usr/local/bin/te-agent
   # Copy *.bpf.o to /usr/local/lib/sr-asymmetric-te/
   /usr/local/share/sr-asymmetric-te/stage3/setup-client-veth.sh <role>
   /usr/local/share/sr-asymmetric-te/stage3/attach-ebpf.sh <role> /usr/local/lib/sr-asymmetric-te
   systemctl daemon-reload && systemctl restart te-agent
   ```
   Optional WAN priority queueing: `/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> apply`.

## 3. Health checks

```bash
systemctl is-active te-agent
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
| **`SrTePolicyNoPathOrDesync`** | `in_sync == 0` or `degraded == 1` for `1m` | Inspect `journalctl -u te-agent -n 50`, `te_dataplane_verify_errors_total`, and `ip -n srv6-lab -br link`. If `verify_errors` climbs, restore `te-agent.prev` or run `--rollback`. |
| **`SrTeAgentHighRss`** | `te_process_rss_bytes > 24 MiB` for `5m` | Check `te_event_ship_drops_total`, policy count, and `oif_stats` entries (`bpftool map show`). Restart `te-agent` safely; installed `proto 199` routes persist across restarts. |

## 5. Atomic rollback

Rollback leaves host routing, `netns: prod-net`, and Tailscale untouched.

```bash
# 1) Stop agent
systemctl stop te-agent
# 2) Remove all proto 199 routes (v4, v6, MPLS) and policy rules
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
# 3) Detach and verify zero TCX / End.BPF hooks
/usr/local/share/sr-asymmetric-te/stage3/teardown-ebpf.sh <role>
# 4) Optional: remove Stage 4 QoS qdisc
/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> clear
# 5) Optional: remove client veth, vrf-c20, and vrf-sc
/usr/local/share/sr-asymmetric-te/stage3/teardown-client-veth.sh <role>
```

Verify zero remaining `proto 199` state:

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # expect 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # expect 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # expect 0
ip -n srv6-lab rule show protocol 199 | wc -l            # expect 0
```

## 6. Daily 7-day soak audit

Do not run chaos scripts or restart `te-agent` during an active soak window. Run read-only checks daily:

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak te-agent
cat /sys/fs/cgroup/system.slice/te-agent.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. Hot eBPF rule operations

```bash
te-ebpf-ctl lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
te-ebpf-ctl lpm-del --prefix 10.97.4.2/32
te-ebpf-ctl dscp-set --dscp 46 --color 10
te-ebpf-ctl flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
te-ebpf-ctl stats --prom
```

## 8. Common failure modes

- **S-BFD `primary_up=0` after config change:** Confirm both `fast_probe_src` (TX overlay IP) and `fast_probe_reflector_ip` (peer's `fast_probe_dst`) are set inside `vrf-c10`, and that return policy rules match `from <reflector_ip> to <src_ip>`.
- **BPF ABI mismatch in `te-ebpf-ctl` or `te_ebpf_read_errors_total`:** The `.bpf.o` object and userspace binary drifted. Re-run `attach-ebpf.sh` with the matching `.bpf.o`.
- **`DF=1` TCP stalls from client netns:** Confirm the client default route MTU is capped to the inner SRv6-uSID-over-WG MTU (`1380`).
- **Bounded-write agent refuses startup:** When `agent_write_enabled = true`, verify `metrics_bind` is a loopback address and `api_write_token` is at least 32 bytes.
