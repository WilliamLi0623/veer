# Operations Runbook — `sr-asymmetric-te`

## 1. Architecture & Isolation Boundaries

All forwarding, probing, eBPF classifiers, and SRv6/SR-MPLS routes run strictly inside isolated **`netns: srv6-lab`** (with isolated test client netns `srv6-client` and transit service-chain netns `srv6-sc` on `SJC`). All agent-owned routes and policy rules use custom unassigned protocol **`proto 199`**.

- **Hard Isolation Guardrails**:
  - Never modify `netns: prod-net`, Tailscale, physical NICs, or `net.netfilter.nf_hooks_lwtunnel` (must remain `0`).
  - Never attach `te_wg_obfs_proto.bpf.o` to physical NICs or production WireGuard ports.

## 2. Deployment & Upgrades

1. Cross-compile static `musl` binaries:
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
   cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
   ```
2. Compile eBPF objects on a host with `clang` + `libbpf-dev`:
   ```bash
   make -C ebpf clean all
   ```
3. Stage binaries atomically (`install -m 755 te-agent.new /usr/local/bin/te-agent.new && mv -f ...`), copy `*.bpf.o` to `/usr/local/lib/sr-asymmetric-te/`, run:
   ```bash
   /usr/local/share/sr-asymmetric-te/stage3/setup-client-veth.sh <role>
   /usr/local/share/sr-asymmetric-te/stage3/attach-ebpf.sh <role> /usr/local/lib/sr-asymmetric-te
   systemctl daemon-reload && systemctl restart te-agent
   ```
   *(Optional WAN priority queueing: `/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> apply`.)*

## 3. Health Checks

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

## 4. Alert Playbooks (3 Anti-Fatigue Alerts)

| Alert | Trigger | Action |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` for `2m` | Check `chronyc tracking` on all PoPs; verify `te_node_clock_potential_ms` & `/v1/graph.json` closure errors. Agents fail-static unless active path fails. |
| **`SrTePolicyNoPathOrDesync`** | `in_sync == 0` or `degraded == 1` for `1m` | Inspect `journalctl -u te-agent -n 50`, `te_dataplane_verify_errors_total`, and underlay link state (`ip -n srv6-lab -br link`). If `verify_errors` climbs, roll back to previous binary or run `--rollback`. |
| **`SrTeAgentHighRss`** | `te_process_rss_bytes > 24 MiB` for `5m` | Check `te_event_ship_drops_total`, policy count, and `oif_stats` entries (`bpftool map show`). Restart `te-agent` safely (active `proto 199` forwarding routes persist across restarts). |

## 5. Atomic Rollback (Zero Impact to Host / `prod-net` / Tailscale)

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

Verify post-rollback:
```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # expect 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # expect 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # expect 0
ip -n srv6-lab rule show protocol 199 | wc -l            # expect 0
```

## 5.1 Rolling Upgrade Order & Stage 4 Config Fields

Upgrade order: **`KIX -> TYO -> SJC -> WAT`** (save `/usr/local/bin/te-agent.prev` before atomic `mv -f`).

Optional Stage 4 config fields in `/etc/srv6-lab/agent.toml`:
- `victorialogs_url = "http://<MONITORING_MGMT_IP>:9428/insert/jsonline"` (must be `http://`, no CRLF/userinfo, numeric `u16` port)
- `event_log_path = "/var/lib/srv6-lab/events.jsonl"` (managed by `StateDirectory=srv6-lab`, auto-rotates at `1 MiB` to `.1`)
- `[node_coords]` (`"<node_id>" = [lat, lon]`, city-level coordinates for `/v1/geomap`)

## 5.2 7-Day Soak Daily Audit Procedure

Do NOT run chaos scripts or restart `te-agent` during the 7-day soak. Check daily:
```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak te-agent
cat /sys/fs/cgroup/system.slice/te-agent.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 6. Hot eBPF Rule Management

```bash
te-ebpf-ctl lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
te-ebpf-ctl lpm-del --prefix 10.97.4.2/32
te-ebpf-ctl dscp-set --dscp 46 --color 10
te-ebpf-ctl flow-set --dst 0.0.0.0 --proto tcp --dport 443 --color 10 --rule-id 2
te-ebpf-ctl stats --prom
```

## 7. Common Failure Modes

- **S-BFD `primary_up=0` after config change**: confirm BOTH `fast_probe_src` (TX overlay IP) and `fast_probe_reflector_ip` (peer's `fast_probe_dst`) are set inside `vrf-c10` and that return policy rules match `from <reflector_ip> to <src_ip>`.
- **BPF ABI mismatch error in `te-ebpf-ctl` / `te_ebpf_read_errors_total`**: `.bpf.o` and userspace binary versions drifted; re-run `attach-ebpf.sh` with matching `.bpf.o`.
- **DF=1 TCP stalls from client netns**: confirm client default route MTU is capped to inner SRv6-uSID-over-WG MTU (`1380`).
