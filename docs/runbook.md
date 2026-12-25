# Operations Runbook: `veer`

## 1. Architecture & Isolation Boundaries

All forwarding, probing, eBPF classifiers, and SRv6/SR-MPLS routes run strictly inside isolated **`netns: srv6-lab`** (with isolated test client netns `srv6-client` and optional transit service-chain netns `srv6-sc`). All agent-owned routes and policy rules use custom unassigned protocol **`proto 199`**.

- **Isolation Guardrails (`v0.3.0`)**:
  - `v0.3.0` runs strictly inside an identity-verified isolated network namespace (`NSFS_MAGIC` + non-root `(dev, ino)`) with `WriteMode::Apply(WriteScope)` restricting netlink mutations to Veer's own configured `route_proto` IDs (and optional `RTPROT_STATIC` IPv6 `/48` locators). Host netns execution is disabled in `v0.3.0`; explicit opt-in underlay split (for Multi-WAN) is planned for `v0.4.0` behind `WriteScope` and SID ingress ACL guardrails.
  - Never modify existing host routing namespaces, Tailscale, physical NICs, or `net.netfilter.nf_hooks_lwtunnel` (must remain `0`).
  - Never attach the archived experimental `ebpf/experimental/te_wg_obfs_proto.bpf.o` prototype to physical NICs or production WireGuard ports (Veer remains transport-agnostic at L3).

## 2. Deployment & Upgrades

1. Cross-compile static `musl` binaries (`veerd` and `veerctl`; legacy `te-*` names are transitional symlinks):
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
   cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
   ```
2. Compile eBPF objects on a host with `clang` + `libbpf-dev`:
   ```bash
   make -C ebpf clean all
   ```
3. Stage binaries atomically (`install -m 755 veerd.new /usr/local/bin/veerd.new && mv -f ...`), copy `*.bpf.o` to `/usr/local/lib/veer/`, run:
   ```bash
   ./scripts/ebpf/setup-client-veth.sh <role>
   ./scripts/ebpf/attach-ebpf.sh <role> /usr/local/lib/veer
   systemctl daemon-reload && systemctl restart veerd
   ```
   *(Optional WAN priority queueing: `./scripts/chaos/apply-qos-prio.sh <role> apply`.)*

## 3. Health Checks & Pre-flight Diagnostics

```bash
# Generate a minimal observe-mode starter config (mode 0600, OS CSPRNG PSK, refuses overwrite)
sudo veerctl init --out /etc/veer/veerd.toml --netns srv6-lab --node-id 1 --node-name node-1

# Pre-flight compatibility & config validation (read-only + ephemeral anon netns; exit 0=PASS, 2=WARN, 1=FAIL)
sudo veerctl doctor --config /etc/veer/veerd.toml
veerd --config /etc/veer/veerd.toml --check-config --json

# Safe staged rollout: Observe (metrics/LSA/S-BFD reflector only) -> Simulate (shadow diff via /v1/plan) -> Apply
veerd --config /etc/veer/veerd.toml --mode observe
veerd --config /etc/veer/veerd.toml --mode simulate
veerctl plan --agent-url http://127.0.0.1:9186

systemctl is-active veerd
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/flex | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/wg | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/l2 | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. Alert Playbooks (3 Anti-Fatigue Alerts)

| Alert | Trigger | Action |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` for `0m` | Check `chronyc tracking` on all PoPs; verify `te_node_clock_potential_ms` & `/v1/graph.json` closure errors. Agents fail-static unless active path fails. |
| **`SrTePolicyDesyncOrAgentDown`** | `te_policy_dataplane_in_sync == 0` or `up{job="veer"} == 0` for `1m` | Inspect `journalctl -u veerd -n 50`, `te_dataplane_verify_errors_total`, and underlay link state (`ip -n srv6-lab -br link`). If `verify_errors` climbs, roll back to previous binary or run `--rollback`. |
| **`SrTeAgentHighRssOrRestart`** | `te_process_rss_bytes > 8 MiB` or `changes(te_start_time_seconds[1h]) > 0` for `2m` | Check `te_event_ship_drops_total`, policy count, cgroup `memory.peak`/`oom_kill`, and `oif_stats` entries (`bpftool map show`). Restart `veerd` safely (active `proto 199` forwarding routes persist across restarts), but if `te_sbfd_primary_failed == 1` read [Known Issues](#8-known-issues) first. |

## 5. Atomic Rollback (Zero Impact to Host / Tailscale)

> **Note:** `--rollback` is an explicit operator teardown command that always removes routes/rules/nexthops tagged with Veer's configured protocol IDs (and restores saved WireGuard peer endpoints from `wg_state_path` if present), regardless of whether the config file sets `execution_mode = "observe"` or `"simulate"`.
>
> It exits non-zero if the route, L2 map or WireGuard endpoint step fails; a failed L2 or WireGuard step does not stop the others. Any saved endpoint that could not be restored keeps `wg_state_path` in place: fix the cause (for example a removed or renamed interface) and rerun, or delete the file if those peers no longer need restoring.
>
> Endpoint restore does not depend on the write gates, but it does need `wg_state_path`: after setting `wg_endpoint_write_enabled = false` (or `wg_write_enabled = false`), keep `wg_state_path` in the config until a `--rollback` or manual endpoint cleanup has run, otherwise previously punched endpoints are silently left in place.

```bash
# 1) Stop agent
systemctl stop veerd
# 2) Remove all proto 199 routes (v4, v6, MPLS) and policy rules
/usr/local/bin/veerd --config /etc/veer/veerd.toml --rollback
# 3) Detach and verify zero TCX / End.BPF hooks
./scripts/ebpf/teardown-ebpf.sh <role>
# 4) Optional: remove WAN QoS qdisc
./scripts/chaos/apply-qos-prio.sh <role> clear
# 5) Optional: remove client veth, vrf-c20, and vrf-sc
./scripts/ebpf/teardown-client-veth.sh <role>
```

Verify post-rollback:
```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # expect 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # expect 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # expect 0
ip -d -n srv6-lab rule show | grep -c 'proto 199'        # expect 0
```

## 5.1 Rolling Upgrade Order & Optional Observability Fields

Upgrade order: **`egress / transit -> headend`** (save `/usr/local/bin/veerd.prev` before atomic `mv -f`).

- **Upgrading to `v0.7.0` eBPF (`oif_stats` 256 slots + `te_l2_pw.bpf.o`)**: upgrade `veerd` / `veerctl` **first**, then reload `.bpf.o` objects via `scripts/ebpf/attach-ebpf.sh` (and optionally `scripts/ebpf/attach-l2pw.sh` for Route C L2 PWs). `veerd` auto-detects both the legacy 32-slot (`max_entries = 160`) and the new 256-slot (`max_entries = 1280`, `oif_slot_by_ifindex` `BPF_F_RDONLY_PROG`) `oif_stats` layouts via `BPF_OBJ_GET_INFO_BY_FD`, assigns up to 255 transport ifaces stably (overflow to slot 255 exported as `iface="other"`), and re-syncs automatically on startup, `RTMGRP_LINK`, and map inode reload.

- **Upgrading from `<= v0.2.2` with `manage_fwmark_rules = true`**: starting in `v0.2.3`, S-BFD probe fwmark rules use dedicated priorities **`500..=798`** (separate from Color policy rules starting at **`800+`**) to avoid priority collisions with 6+ S-BFD sessions. Run `veerd --config /etc/veer/veerd.toml --rollback` once before starting `v0.2.3` so legacy `790+` proto-owned S-BFD rules are cleanly removed rather than left as duplicates.

Optional observability config fields in `/etc/veer/veerd.toml`:
- `victorialogs_url = "http://<MONITORING_MGMT_IP>:9428/insert/jsonline"` (must be `http://`, no CRLF/userinfo, numeric `u16` port)
- `event_log_path = "/var/lib/srv6-lab/events.jsonl"` (managed by `StateDirectory=srv6-lab`, auto-rotates at `1 MiB` to `.1`)
- `[node_coords]` (`"<node_id>" = [lat, lon]`, city-level coordinates for `/v1/geomap`)

### Downgrading from `v0.8.0` to `v0.7.0`

`v0.8.0` adds two config keys, `wg_endpoint_write_enabled` and `wg_psk_write_enabled`. `v0.7.0` rejects a config that contains either one, so with one set it can neither start nor run `--rollback`. Deleting the keys is not enough: `v0.7.0` has the single gate `wg_write_enabled`, so deleting them can grant writes the `v0.8.0` config had turned off.

1. `v0.7.0` has no restart hold and fails over no path that never answered. While `te_sbfd_primary_failed == 1`, fix or remove the faulty path first ([Known Issues](#8-known-issues)), or the downgrade can move traffic back to it.
2. Run any `--rollback` you need with the `v0.8.0` binary, before replacing it. A plain downgrade needs none.
3. If either key is set, delete both and set the `v0.7.0` config from what the `v0.8.0` config granted:

| `v0.8.0` granted | Set for `v0.7.0` |
| :--- | :--- |
| No WireGuard writes | `wg_write_enabled = false` |
| Endpoint writes only | `wg_write_enabled = true` (keep `nat_role` and `wg_state_path`) |
| Endpoint and PSK writes | `wg_write_enabled = true` (keep `nat_role` and `wg_state_path`) |
| PSK writes only | `wg_write_enabled = true` **and** `nat_role = "disabled"` |

For PSK writes only, `v0.7.0` with any other `nat_role` also writes NAT endpoints (and refuses to start without `wg_state_path`). `nat_role = "disabled"` also stops this node's NAT-traversal signalling. If the node must keep its NAT role, either accept endpoint writes, or turn post-quantum PSK rotation off first: on `v0.8.0` set `wg_pq_drain = true` across the fleet, wait until `ip netns exec <netns> wg show <iface>` no longer lists a `preshared key` for those peers, then set `wg_pq_psk_enabled = false`, `wg_pq_drain = false` and `wg_write_enabled = false`.

4. Keep `wg_state_path` if endpoint writes were ever on, so a later `--rollback` can restore the saved endpoints.
5. Validate with the old binary, then swap and restart:

```bash
/usr/local/bin/veerd.prev --config /etc/veer/veerd.toml --check-config
```

After the downgrade, a restarting `v0.7.0` node withdraws its remote Flex `/48` routes until it has relearned the other nodes' state: a few seconds from `v0.8.0` peers, up to about 31 s from `v0.7.0` peers.

## 5.2 Daily Health Audit Procedure

During steady-state operation, avoid restarting `veerd` unnecessarily. Check daily:
```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak veerd
cat /sys/fs/cgroup/system.slice/veerd.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 6. Hot eBPF Rule Management

```bash
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf lpm-del --prefix 10.97.4.2/32
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 0.0.0.0 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

## 7. Common Failure Modes

- **`veerd` keeps restarting (`activating (auto-restart)`)**: the packaged units have no start limit and start the daemon again every 5 s, so that an address or device that comes up late after a reboot (for example an overlay address named by `metrics_bind`: `failed to bind API ... Address not available`) does not leave it stopped. A lasting error, such as an invalid config, shows as the same restart loop and never as a `failed` unit: read `journalctl -u veerd -n 20`, and alert on `up{job="veer"} == 0`. In apply mode each start writes its rules, blackholes and locator routes before it binds the API, so stop the unit (`systemctl stop veerd`) before `veerd --rollback`, or the next start puts them back. Packages up to `v0.8.0` gave up after 10 starts in 20 s and stayed `failed` until `systemctl reset-failed veerd && systemctl start veerd`.
- **S-BFD `primary_up=0` after config change**: confirm BOTH `fast_probe_src` (TX overlay IP) and `fast_probe_reflector_ip` (peer's `fast_probe_dst`) are set inside `vrf-c10` and that return policy rules match `from <reflector_ip> to <src_ip>`.
- **Probe interface re-created (`wg-quick down/up`, networkd restart)**: `veerd` binds the probe socket to the new interface within about 1 s, logs `LINK_RECREATED: <iface> ifindex <old> -> <new>`, and re-installs the locator routes it manages. A restart is not needed. The S-BFD sockets are bound to `vrf_name`; if that VRF device itself is re-created, restart `veerd`.
- **Flex-Algo routes or `flex_route_unverified` after a `veerd` restart**: the restarted node re-learns FlexAlgo adverts and `EdgeAttr` from the others. Upgraded peers re-send them within a few seconds; `v0.7.0` peers only on their periodic refresh, so allow about 31 s before investigating. Meanwhile it keeps the installed Flex `/48` routes through live neighbors, and Flex pseudowires report `degraded` / `restart_hold`, for up to 35 s. A Flex service still in `restart_hold` or `flex_route_unverified` after that has no computed route: check `ip -n <netns> -6 route show table <table_id>` and the peers. Peers can also lose their own Flex route to the restarted node for a few seconds, until it has verified its path MTU again and re-sent its `EdgeAttr`.
- **Flex-Algo routes or pseudowires drop for about 1 s after a delay change**: peers on `v0.7.0` or earlier exclude a node's edges from the moment its new `EdgeAttr` arrives until the LSA naming the new generation does, one tick later (`flex_route_unverified` on Flex L2 services). Upgrade the peers that show it; upgrading only the node whose delay changed does not help. An upgraded peer excludes them only while its stored `EdgeAttr` is older than the node's LSA, or they differ across boot epochs; the node re-sends `EdgeAttr` at least every 30 s.
- **Node ignored by its neighbors after a reboot (`te_stale_epoch_drops_total` rising on the neighbors)**: the wall clock came up earlier than before the reboot, for example without an RTC battery. `veerd` learns from the neighbors' probe echoes which boot epoch it must exceed, logs `WARN peer <id> remembers boot epoch ...`, and is accepted again within seconds. Versions up to `v0.6.0` stay ignored until the clock passes its old value; there, set the time and restart `veerd`.
- **S-BFD return-path behavior, multi-path reflection & `te_sbfd_both_slots_dead_total` (`v0.7.0`)**: when both endpoints configure reciprocal Color 30 `DisjointPair` policies (`manage_fwmark_rules = true`, `fast_probe_src` inside peer `dst_prefix`, and explicit `fast_probe_reflector_ip`), `veer-sbfd-refl` answers slot-1 backup probes with up to 3 replies in one `sendmmsg` (unmarked legacy copy first per Invariant SB1, plus `SO_MARK` cmsg copies on the local primary and backup probe tables, byte-compatible with `v0.6.0` 48 B framing), eliminating bidirectional direct-link return-path co-fate even when one side's backup slot is the direct link. Backup-slot hysteresis, fast re-arm (every tick until 3 replies), and a bounded late-arm failover window `[primary_death, primary_death + bk_timeout]` prevent backup re-arm churn from silently missing failovers (`te_sbfd_reflector_multi_replies_total`, `te_sbfd_reply_first_leg_total{leg}`, `te_sbfd_late_arm_failovers_total`). After that window closes, a backup that was dead or unarmed and then collects 3 new replies re-opens one more window of the same length, at most once per primary-death episode (until the primary replies, its path changes, or a failover commits). S-BFD only reroutes a policy while slot 0 probes its installed active path and both probe tables are current. While hysteresis holds a path outside the freshly computed pair, slot 0 probes that path and slot 1 the fresh backup. A policy with no second path keeps slot 1 empty, and S-BFD then takes no verdict for it; link probes and urgent LSAs cover that path. While a probe table is waiting to be re-installed after a failure (for example after `WARN probe table <id> install failed`), a failover verdict is held instead: `te_sbfd_primary_failed` stays `0`, no failover is counted, and the verdict is retried every `fast_probe_timeout_ms` until both tables are current; each hold restarts the late-arm window and restores its one re-open. Re-installing the primary probe table restarts slot 0, which must answer 3 probes again before it can be declared dead that way (a path that never answers is covered by the never-armed verdict below). A table that cannot be installed blocks S-BFD failover for that session until it can. A failover needs the backup slot to count as alive when the primary is declared dead: with the backup already silent, none is taken and the neighbor-probe detector plus urgent `LINK_DOWN` LSA remain. It also needs a backup reply received at least `fast_probe_timeout_ms` after the primary's last one, and slot 1 is probed every tick while slot 0 is overdue. The failover is then held until the slot-1 probes sent during the silence are answered or overdue (up to about one backup round trip), and dropped if all of them were lost too, which `te_sbfd_shared_silence_total` counts: that was a silence of both paths, not a fault of the primary. A held failover is still taken when the primary has answered again meanwhile. When all return paths stop at the same instant (for example the peer's `veerd` stops, and its reflector with it), no failover is taken. The same holds for a real two-way failure if the peer can reply only over the failed link (a one-sided policy whose peer routes back over it, or a `v0.6.0` reflector): that is left to the neighbor probes. `te_sbfd_both_slots_dead_total` counts the edge where both slots have timed out.
- **`WARN S-BFD failover to node <id> failed to install: apply errors N, verify errors M; retrying`**: the route install or its read-back failed. `veerd` retries for as long as the primary stays silent, backing off from twice the primary timeout and doubling up to `max(1 s, twice the primary timeout)`; a slot bound to a new path starts over. Once the primary answers again, the failed failover is given up and its back-off ends with it, so a later outage is judged at once and starts over too. The line is logged on the first failure and then at most every 10 s per session. If both slots were silent in the meantime, the retry waits until slot-1 replies have been arriving for a primary timeout, so that a healed primary can answer first. Fix the netlink error (check the route table and the interface of the backup's first hop).
- **What `te_sbfd_primary_failed == 1` means (Color 30)**: `veerd` remembers the hop lists S-BFD declared dead, at most 4 and in memory only. A remembered path ranks last and is never removed: it is still used when nothing else is usable. A path that crosses one of its links or transit nodes ranks behind the clean ones. It is forgotten once that same path has answered S-BFD without a gap for 10 s. While a remembered path can be probed (its links are up), slot 0 stays on it, so S-BFD takes no failover verdict for the path traffic is on; link probes and urgent LSAs still cover it, but a second path that drops only SRv6 traffic is not detected. Several remembered paths take turns on slot 0, each giving it up after 30 s without a reply. Traffic moves for latency only after slot 1 has seen the new path answer. A path slot 1 has heard nothing from for 2 s is offered the slot again only after the other candidates, and for 30 s after the slot leaves it (unless a probe hears it) it is not moved onto for latency and an emergency move takes it only when nothing ranked better is usable. An emergency move can use a path no probe has seen: on link down, or (event `sbfd_avoid_failed_path`, no hold-down) off a remembered path, or one crossing its links or nodes, whose probes have all gone unanswered for 2 s. A worker stall does not count toward that, and nothing is forced while the local uplink is congested. Once every remembered path has a link down, S-BFD protects the traffic path again while the flag stays `1` and the computed path applies; one that crosses a failed path's link or node is taken only when the current path is over `max_loss_ratio`. `te_policy_using_backup` is `1` while traffic is on a path other than the remembered ones. Restarting `veerd` clears the memory.
- **A primary that never answered (Color 30, event `sbfd_never_armed_failover`)**: a path already dead when slot 0 moved onto it never answers, so it never arms. `veerd` declares it dead when slot 0 has heard nothing for a window of `max(2 s, 10 x fast_probe_timeout_ms)` while slot 1 is up and is answered over the peer's ordinary route (the unmarked legacy reply copy, which is the only return slot 0 has; it counts even when a marked copy arrives first), and all of that then holds without a break for a second window with at least 20 probes sent: about 4 s at the default timers, against one `fast_probe_timeout_ms` for an armed path. It applies only to the path traffic is on, or while nothing is installed yet, in which case the path is remembered and no failover is counted. A probe the kernel refuses with the route's own error (no route, unreachable, blackhole, prohibit) counts as sent; a probe dropped by a local filter or a full queue does not. The log line starts with `WARN S-BFD to node <id> never armed on`.
- **Restart hold (Color 30)**: after a restart, `veerd` leaves the route the kernel kept in place while that route is the path S-BFD probes as backup, the new primary differs from it, and the primary has not yet answered 3 probes. Meanwhile `GET /v1/paths` shows the policy `frozen` with no active hops. The hold installs and records nothing: the primary is installed once it answers, and if it never does, the never-armed verdict above records it and the kept route is installed. It ends as soon as slot 1 has had no reply for `max(2 s, backup timeout)`, since the kept route is then no better (this is also what happens while the peer's `veerd` is down), otherwise two never-armed windows and 2 s after the first probes (6 s at the default timers), and at the latest 14 s after start.
- **Runtime defaults (`v0.2.2`)**: `offload_compute_thread = true` by default (single-owner `GaugeWarmState` on `veer-compute`; queue-full skips increment `te_compute_offload_drops_total` without running inline compute), and `severe_hold_override = false` by default (opt-in only; allows breaking an active hold-down window on severe clock-free active-path excursion while still blocking immediate ping-pong back to `prev_active_hops` and rate-limiting to once per `max_hold_s`).
- **WireGuard NAT endpoint writes** (opt-in) and `PunchCoord` happen only after the tunnel's `rx_bytes` has stood still for `max(3 s, 4 x probe_interval_ms)`, in addition to the 30 s handshake guard; the window stretches to four times the peer's recent receive gaps, at most 20 s. A repair after a real NAT rebind, and the first write after start, are later by about that window.
- **`WARN link event refresh_if_indices failed: ...` / `WARN link poll refresh_if_indices failed: ...`**: `veerd` could not re-read the interface indices after a link change or during the poll. The periodic route audit no longer rewrites a policy route while the first hop of the active path is down. When a transport comes back up, the routes of the policies whose first hop is that peer are rewritten on the first `1 s` tick after that peer is heard again (later while route writes are frozen). `te_policy_dataplane_in_sync` does not report the pending rewrite, and L2 pseudowires that follow those policies are not dropped for it.
- **BPF ABI mismatch error in `veerctl ebpf` / `te_ebpf_read_errors_total`**: `.bpf.o` and userspace binary versions drifted; re-run `attach-ebpf.sh` with matching `.bpf.o`.
- **DF=1 TCP stalls from client netns**: confirm client default route MTU is capped to inner SRv6-uSID-over-WG MTU (`1380`).
- **Frequent `fast_e2e_sbfd_failover` on trans-Pacific / high-RTT links (`RTT > 150 ms`)**: the low-RTT defaults (`fast_probe_interval_ms = 20`, `fast_probe_timeout_ms = 80`) are tighter than normal WAN jitter on long paths. Raise them in `veerd.toml` (for example `fast_probe_interval_ms = 30`, `fast_probe_timeout_ms = 180`) to avoid false failovers while keeping low-RTT metro/regional defaults unchanged.
- **Multi-Transport Dual-Stack IPv4/IPv6 & Multi-WAN (`v0.4.0`)**:
  - Provision one WireGuard device per candidate transport (e.g. `wg-sjc-4` over IPv4 and `wg-sjc-6` over IPv6, up to 4 transports per peer) with distinct inner `/30` IPv4 probe addresses and `AllowedIPs = 0.0.0.0/0, ::/0` (or at minimum covering `usid_prefix`, `full_prefix`, and any Flex-Algo ULA blocks).
  - `transport_mode` semantics: `primary-only` (default, byte-compatible with `v0.3.x`), `failover` (fast failover to a healthy backup when primary is explicitly down, or a damped one when it loses 5 % or more and the backup at most half as much, followed by damped return to primary after hold-down and `confirm_ticks` once primary recovers), and `per-direction` (independent per-direction latency/jitter/loss/bias steering with hold-down, rolling hourly switch budget, and immediate failover only for explicit local or remote down events; loss-only changes remain damped).
  - Restart behavior: when a protocol-owned main nexthop still has the configured interface and gateway of a transport, startup preserves that transport selection before the selector evaluates fresh measurements. An absent or mismatched nexthop falls back to the primary transport.
  - Control-plane frames (LSA, `MsgType 9`, Flex-Algo, WG-NAT) automatically steer onto live transports (and dual-send on `active_outbound` when it differs from the lowest-ID live transport) so a silently blackholed primary underlay cannot expire LSAs.
  - Disable IPv6 nftables/firewalld reverse-path filtering (`fib saddr . iif oif missing drop/reject`) inside `srv6-lab`; under per-direction asymmetric dual-stack (`A -> B` on IPv6, `B -> A` on IPv4), strict IPv6 rpfilter drops return SRv6 packets arriving on the alternate WireGuard interface (`veerctl doctor` checks this automatically).
  - Logical edge MTU takes the monotonic minimum verified MTU across candidate transports (for example `min(1420, 1400) = 1400 B` -> `1360 B` uSID inner MTU) gated on whether primary has ever been DF-verified, so losing primary or a single random MTU probe miss never triggers a cluster-wide cascade to `1280 B`.
  - Wire transport-ID mismatches (`te_transport_id_mismatch_total`) force fail-closed fallback to primary and automatically recover after 20 consecutive clean probes with matching IDs (no restart required).
  - Observability: Prometheus exports `te_transport_delta_ms`, `te_transport_jitter_ms`, `te_transport_loss_short_ratio`, `te_transport_asymmetry_divergence_ms`, `te_transport_active`, `te_transport_link_down`, `te_transport_id_mismatch_total`, `te_transport_reference_splice_total`, and `te_transport_switches_total`. `GET /v1/graph` includes the `transports` array, and `GET /v1/plan` (in `Simulate` mode) reports `planned_transport_switches`.
  - With `manage_locator_routes = true` (default), single-transport primary `down -> up` flaps automatically repair `proto 4` (`metric 1024`) fallback locators on both `RTMGRP_LINK` recovery and periodic 10 s audit. `veerd --rollback` deletes all `proto 199` (and Flex-Algo) `metric 512` `/48` overrides (matching exact `RTA_PRIORITY`) and per-peer IPv6 nexthops cleanly in order, restoring forwarding to untouched `proto 4` (`metric 1024`) primary fallbacks.
- **Control-Plane Scalability, Demand Relay & Eviction (`v0.5.0`)**:
  - `relay_mode = "demand"` (default) with `relay_rho = 2` reduces full-mesh flooding copies from `d^2` to `d * (1 + rho)` unilaterally with zero wire changes (`PROTOCOL_VERSION = 2` unchanged; mixed `v0.4.x`/`v0.5.0` clusters stay safe). Any unknown, down, or `>= 10%` lossy direct edge `O -> Y` falls back to relaying to `Y`, and newly-down / delay-jump urgent frames plus NAT signaling (`EndpointObserve`, `PunchCoord`) always relay blind. Instant rollback to `v0.4.1` blind flooding: set `relay_mode = "blind"`, `lsa_min_interval_ms = 0`, and `probe.flood_evict_after_s = 0`.
  - Flood DB capacities derive from optional `probe.max_nodes` (`2..=256`, default `256` origins and `8192` edge keys). Dead `highest_seen` replay entries evict only after local monotonic `CLOCK_MONOTONIC_RAW` silence `probe.flood_evict_after_s` (`3600 s` default, never on live long-uptime origins).
  - **Mesh size**: `veerd` keeps link state for at most `256` remote origins, whatever `probe.max_nodes` says. Supported and tested: full mesh up to `50` nodes, and up to `100` nodes at degree `10` on `veer/v3`; anything larger is computed, not deployed. Past the cap a node drops further origins, so its paths ignore them and nodes can hold different partial topologies: `veerd` logs `LSA database full (256 remote origins)` and `te_flood_db_rejects_total{db="edge_lsa",reason="capacity"}` rises. `veerctl mesh validate` fails above `256` active nodes, and `[L3]` (`doctor`, `estimate`; a warning in `--check-config`) fails above `256` remote origins. For compatibility `probe.max_nodes` up to `1024` still loads with `[identity] mode != "off"` and `wire_epoch = "auto"`; values above `256` add no LSA capacity, log a startup `WARN`, make `[L3]` fail even on a small mesh, and will be rejected in a later minor release.
  - LSAs claiming more than `16` fragments (`256` adjacencies, the configurable maximum) are dropped and counted as `te_flood_db_rejects_total{db="edge_lsa",reason="older"}`.
  - Observability: Prometheus exports `te_control_tx_bytes_total{kind,path}`, `te_control_tx_packets_total{kind,path}`, `te_control_rx_frames_total{kind,result}`, `te_flood_db_entries{db}`, `te_flood_db_versions{db}`, `te_flood_db_evictions_total{db,reason}`, `te_flood_db_rejects_total{db,reason}`, `te_lsa_originations_total{kind,reason}` (including `relay_health` upward crossings of `10%` loss), `te_lsa_origination_suppressed_total{kind}`, `te_lsa_origination_interval_ms{kind}`, `te_flood_relay_frames_total{kind,decision}`, `te_relay_memo_total{result}`, `te_cspf_pair_rejected_total{reason}`, `te_identity_verify_total{result}` (including `ingress_damped`), `te_identity_verify_us_total`, `te_identity_pair_mac_total{key}`, `te_identity_registry_generation`, `te_identity_registry_reloads_total{result}`, `te_probe_adaptive_pin_flaps_total`, `te_structure_csnp_requests_total`, `te_sbfd_reflector_multi_replies_total`, `te_sbfd_reflector_batches_total`, `te_sbfd_reply_first_leg_total{leg}`, `te_sbfd_late_arm_failovers_total`, `te_wg_pq_*`, `te_ebpf_oif_slots_assigned`, `te_gauge_robust_downweighted_pairs`, `te_cspf_self_load_compensated_edges`, `te_gauge_scoped_freeze_policies`, `te_cspf_confirm_set_installs_total`, `te_l2_pw_state{state}`, `te_l2_pw_installs_total{result}`, `te_l2_pw_dropped_max_frame_total`, and `te_wire_epoch{epoch}` (225 constant-cardinality series total, independent of cluster size; 40/40 new in `v0.7.0`).
- **Saturated Single-Uplink Self-Induced Mis-Steering Protection**:
  - Control-plane UDP probe, LSA, and S-BFD sockets apply `probe.probe_dscp = 48` (CS6 `IP_TOS` plus Linux `SO_PRIORITY = 6`) by default so control traffic queues ahead of bulk TCP flows on saturated home/edge uplinks. The mark applies to the inner packet. Linux `wireguard.ko` does not copy it to the outer WireGuard UDP/IP header (`probe_dscp = 0` disables QoS marking).
  - When a node has at least 3 admin-up local adjacencies and at least 2 of them (covering `>= 50%` of admin-up peers) simultaneously show `silent_down`, remote probe-timeout `link_down`, or `loss_short >= 5%`, `veerd` treats the condition as shared-fate local uplink congestion: non-`admin_down` local outgoing links stay alive and re-optimization holds until local saturation clears, preventing instant failover onto low-capacity backup relays while preserving immediate failover for single-link failures, remote intermediate-hop failures, and real local interface/carrier `admin_down` events.
  - While that condition holds with loss on at least `2` peers still being heard, a probe-silent peer is not originated as `LINK_DOWN` either, so uncongested remote nodes do not move their traffic to a detour. The peer is originated once congestion clears or about `2.4 s` after it was last heard. This node's Flex-Algo computation also keeps the link until then, so that its hop-by-hop routes agree with the other nodes'; its Flex routes move on the first `1 s` tick after the peer is originated, and if the link really is dead, Flex traffic on it is lost until then.
  - The `loss_short` average needs seconds to reach `5%` when a transfer starts. A newly silent peer is therefore held back, until about `1 s` after it was last heard, while at least `2` peers still being heard have also just started losing probes and, with the silent ones, make up a third of the live peers. This reduces false failovers at the start of a saturating transfer but does not rule them out. Cost: a real failure that coincides with such loss is detected up to about `0.7 s` later, and one that takes several peers down at once up to about `0.1 s` later. Otherwise detection stays at `350 ms` (default probe interval). Steady background loss does not count, nor do standby transports or peers probed slower than every `200 ms`; interface-down events are never held back.
  - The far end of the saturated link sees probes missing from one peer only, so neither rule above applies to it. Once a peer's next probe is overdue, `veerd` therefore also follows the RX byte counters of that peer's tunnel interfaces (a dump about every `70 ms`, only until the peer is heard again or declared down): while data keeps arriving, or some probes get through, a probe-silent peer is not declared down until about `2.4 s` after its silence began. A cut stops data and probes together, so detection stays at `350 ms` for idle and busy links alike. If data keeps arriving after the last probe and stops later, detection follows within about `0.4 s` of the last data. Limits: the peer must be probed at least every `200 ms`; interfaces shared by two adjacencies are not used; an interface that also carries traffic from non-`veer` peers delays the detection of a cut by up to about `2 s`, so give each adjacency its own tunnel interface. For the same reason a blocked probe port, or a dead `veerd` on a peer whose kernel still forwards, is reported about `2 s` later while traffic flows.
  - CSPF evaluates effective edge loss as `min(loss_long, 2 * loss_short)`, keeping steady loss (`>= 2%`) pruned while letting transient saturation bursts clear within ~10 s once `loss_short` recovers instead of remaining poisoned for the full 100 s long window.
- **Underlay `fq` Queue `flow_limit` & Multi-Color Isolation (11-Node WAN Finding)**:
  - Linux's default `fq` qdisc caps each 5-tuple at `flow_limit 100p` (~140 KB). Because all inner TCP streams over a WireGuard tunnel share ONE outer UDP 5-tuple, a high-BDP trans-continental tunnel carrying bulk flows (e.g. 32-stream BitTorrent or RRUL) can experience severe tail drops (`> 10%`) and bufferbloat on the underlay NIC even when the physical NIC is below line rate.
  - `veerctl doctor` (`scale_headroom` check) inspects root-netns underlay qdiscs read-only via `RTM_GETQDISC` and emits a `[FQ_BDP]` warning whenever a non-loopback NIC runs `fq` with `flow_limit <= 256`.
  - Recommended mitigation: raise `flow_limit` on the underlay NIC (`tc qdisc replace dev <iface> root fq limit 20000 flow_limit 4096`) or switch to `fq_codel`, AND isolate interactive traffic (`EF`/`AF41`/`AF21` -> Color 10 `min-latency`) from bulk flows (`CS1`/`CS0` -> Color 20 `widest-path`) using eBPF TCX DSCP classification (`veerctl ebpf dscp-set`).
- **Large-Mesh Flood TTL (`L16`) & `veer/v3` Bandwidth Estimation**:
  - For planned sizes above `256` (`veerctl estimate --nodes`, or a `probe.max_nodes > 256`; computed only, see mesh size above), `veerctl estimate [--wire-epoch v3]` and `veerctl doctor` evaluate `L16`: `lsa_flood_ttl` must be at least `D_est = ceil(ln N / ln max(d - 1, 2)) + 1` (static `WARN`), and at any size `doctor` escalates `[L16]` to `FAIL` when the live `/v1/graph` BFS diameter exceeds `lsa_flood_ttl`. The live figure is the all-pairs diameter of the local node's `/v1/graph` view for `N <= 1024` (local eccentricity above that). That view only reaches `lsa_flood_ttl` hops: once the local eccentricity reaches the TTL it may be truncated, and its diameter can exceed the real one, so `doctor` then asks to raise the TTL stepwise and re-run instead of naming a value. The hop figures, or `live graph unavailable` when the daemon cannot be queried, appear in the check detail whatever the verdict. Use `--wire-epoch v3` (or point `--config` at a `v3` config) to model 104 B `v3` probes, `+80 B` Ed25519 flooded wrappers, and 59 B `MetricLsa` entries. Since the versions after `v0.8.0`, the monthly TX figures of `doctor`, `--check-config` (`L13`) and `veerctl estimate` count S-BFD per originating node (no division by the mesh size, so about `N` times higher for `N` nodes; `--sbfd-policies P` is the number of sessions this node originates, not a mesh-wide total). In `veer/v3` the `MetricLsa` term follows `metric_refresh_s` (30 s default), `--lsa-refresh-s` sets that cadence, and `EdgeTransport` follows the LSA refresh. `--monthly-quota-gb` warnings can newly fire; these are computed figures, not measurements.
- **Hard MTU Pruning (`min_path_mtu` & Flex-Algo `min_link_mtu`) & Soft Capacity Penalty (`low_capacity_penalty_ms`)**:
  - Set `min_path_mtu` (`1280..=9000`) on any `[[policies]]` entry to enforce a hard inner payload MTU floor across Color 10, 20, and 30 CSPF (pruned via conservative bucketed underlay MTU tiers `min_path_mtu + real_overhead(hops)`). Unlike `min_capacity_mbps`, `min_path_mtu` is never soft-relaxed: if no satisfying path exists, `veerd` keeps the active route, marks the policy `degraded`, and emits a `PolicyMtuInfeasible` event.
  - Set optional `low_capacity_penalty_ms` (finite `> 0.0`, requires `min_capacity_mbps > 0.0`, supported on `min-latency` and `disjoint-pair` policies only) to add a headend-local directed latency penalty to edges with `capacity_mbps < min_capacity_mbps` (zero wire bytes): keeps traffic off low-capacity Micro relays nominally while allowing asymmetric unidirectional detouring whenever a direct link degrades beyond the penalty.
  - Set `min_link_mtu` (`1280..=9000`) on `[[flex_algos]]` to prune underlay links below the threshold using flooded `effective_mtu` (unverified links count as `1280 B`) and apply it to Flex policy route MTU clamping. Because `min_link_mtu` enters the FAD digest only when set, `None` stays bit-compatible with `v0.5.0`, whereas non-`v0.6` origins fail closed on digest mismatch (`veerctl doctor` warns when mixed-version participants may disagree).
  - For Layer 2 overlays (GRETAP, IP6GRETAP, L2TPv3-IP, VXLAN) riding Veer L3 policies ("Route B"), see [`docs/l2-route-b.md`](l2-route-b.md) and validate live overlay device MTUs with `veerctl doctor` check #16 (`l2_mtu`). For native SRv6 L2 E-Line pseudowires ("Route C", `[[l2_services]]`, `End.DX2`, `te_l2_pw.bpf.o`, `GET /v1/l2`, `veerctl doctor` check #18 `l2_services`), see [`docs/l2-eline.md`](l2-eline.md).
- **Node Identity & `veer/v3` Single Wire Epoch (`[identity]`)**:
  - Generate each node's `0600` Ed25519/X25519 seed outside any Git working tree with `veerctl mesh keygen --out /etc/veer/node.key`, then distribute an admin-signed `registry.toml` and set `[identity] mode = "observe"` or `"enforce"`, `mesh_admin_pk = "<64-hex>"`, and `wire_epoch = "auto"`.
  - Under `wire_epoch = "auto"`, nodes stay on `veer/v2` while any live `v0.5` origin lacks `LSA_CAP_V3_READY`, upgrade to `veer/v3` (Ed25519 signatures on flooded frames with dedup-before-verify and 64/s per-origin verify budget; X25519+BLAKE3 pair MACs on probes and MTU probes) once every live origin advertises `LSA_CAP_V3_READY` continuously for `3 * lsa_ttl_s`, and revert TX to `veer/v2` within one LSA refresh if a non-revoked `v0.5` node rejoins.
  - In `mode = "enforce"`, `veer/v2` frames are accepted only from origins explicitly listed in the signed `registry.toml` with `roles = ["legacy-v2"]` (unknown or revoked origins are dropped). While the node is on `veer/v3`, flooded `veer/v2` frames of any other origin are rejected at every `boot_epoch`, because each PSK holder can sign one; the only exception is the first 10 s after a `v2 -> v3` upgrade, while peers finish the same upgrade. `veer/v2` probes of such a peer are accepted until it has been authenticated on `veer/v3` with the same or a newer `boot_epoch`. Because `veer/v2` shares a cluster PSK, revoking a `legacy-v2` node also requires rotating the cluster PSK (or removing the `legacy-v2` role and completing the `veer/v3` upgrade).
  - **Start epoch in `mode = "enforce"`**: if the signed registry contains no active `legacy-v2` node, `veerd` starts directly on `veer/v3` and logs `IDENTITY enforce: registry has no legacy-v2 node`. A peer that still runs with `[identity] mode = "off"` or `wire_epoch = "v2"` is then ignored from the first frame. Roll out in the order `off` -> `observe` on all nodes -> `enforce`, or list the remaining `veer/v2` nodes with `roles = ["legacy-v2"]` first. All other nodes start on `veer/v2`; one that restarts inside a `veer/v3` fleet moves to `veer/v3` as soon as it hears an authenticated `veer/v3` frame, normally within a few seconds. A `v0.6.0` node still waits `3 * lsa_ttl_s` after its own restart, and upgraded Enforce nodes ignore its LSAs during that time.
  - **Live `SIGHUP` registry reload & anti-rollback (`v0.7.0`)**: Updating `registry.toml` (adding/revoking nodes, rotating keys, or changing roles) with a strictly higher `generation` takes effect without restarting `veerd` via `systemctl reload veerd` (`ExecReload=/bin/kill -HUP $MAINPID`). `veerd` verifies `admin_sig`, atomically persists `identity.registry_state_path` (default `/var/lib/veer/registry.generation`), swaps the verified registry, and immediately purges pair keys, `StructureDb`, `LsaDb`, flood DBs, verify-budget buckets, and ingress-damper state for newly revoked nodes. Same-generation reloads are accepted as no-ops only when canonical bytes are identical; lower-generation reloads are rejected (`te_identity_registry_reloads_total{result="rollback_rejected"}`) and startups with `generation < persisted` fail hard. **Intentional rollback recovery**: if an operator intentionally signed a lower generation during an emergency, re-sign the desired registry with `generation > current_floor` via `veerctl mesh sign-registry` (preferred), or stop `veerd`, remove `/var/lib/veer/registry.generation`, and start `veerd` again.
  - **Persisted `uA` bindings**: when `identity.mode != "off"`, `veerd` atomically saves its adjacency `uA` slot assignments and withdrawal-hold deadlines to `<identity.registry_state_path>.ua` (default `/var/lib/veer/registry.generation.ua`) whenever they change, so a restart keeps sticky slots and an adjacency removed while stopped is held for 60 s. A missing, unreadable, corrupt or other-node file never blocks startup: slots are allocated afresh (with a `WARN` for all but a missing file) and the file is overwritten on the next change; a failed write is logged and not retried until the next change. To reset sticky bindings and holds, stop `veerd`, delete the file, and start it again. Give each instance on a host its own `registry_state_path`: instances sharing one would overwrite each other's `.ua` file.
  - **Per-ingress-peer verify damping (`v0.7.0`)**: Each direct adjacency has a bad-signature bucket (burst `8`, refill `0.2/s`); exhausting it damps relayed frames (`hdr.node_id != from_peer`) from that neighbor for `30 s` (`te_identity_verify_total{result="ingress_damped"}`) before touching origin verify budgets or Ed25519 CPU, while own-origin frames and honest neighbors continue verifying normally.
  - Monitor verification outcomes, reloads, and epoch transitions via `te_identity_verify_total{result}`, `te_identity_verify_us_total`, `te_identity_registry_generation`, `te_identity_registry_reloads_total{result}`, and `te_wire_epoch{epoch="v2|v3"}`.
- **Regime A (`veer/v3`, SPT-DAG Flex, Multi-Container uSID)**:
  - Once active on `veer/v3`, nodes emit reliable `StructureLsa` (`MsgType 10`, acked per hop by `StructureAck` `MsgType 13` with `2*RTT + 50 ms` retransmit capped at 16 frames per peer per tick oldest-first, per-peer ack watermarks, targeted single-origin ranged CSNP `[o, o]` repairs counted in `te_structure_csnp_requests_total`, and periodic 30 s per-adjacency `Csnp` `MsgType 12`, refreshable via `structure_refresh_s = 300`) carrying per-adjacency `uA` slots (`0xE000 | (peer & 0x0FFF)` default, or opt-in sticky `ua_alloc = "local-index"`; slot bindings and the 60 s `uA` withdrawal hold persist across restarts in `<identity.registry_state_path>.ua`, see below), `caps16`, and Rule E5 refresh hints (`payload[3]` / `MetricLsa` `payload[1]`) so receivers lengthen TTLs monotonically (`3 * max(local, advertised)`), alongside unacked drift-extrapolated `MetricLsa` (`MsgType 11`, refreshable via `metric_refresh_s = 30`).
  - When every live node advertises `CAP16_FAD_SEMANTICS_2` (bit 9), Flex-Algo switches from `O(N^2)` APSP to Johnson-reduced SPT-DAG + O(E) tight-edge SCC loop check + memoized on-demand TI-LFA SPTs (`~13.4 ms`, `~1.46 MiB` at `N = 1000, d = 10` in a compute-only benchmark); mixed-epoch fleets stay on APSP for bit-identical agreement.
  - `usid_max_containers` defaults to `2` starting in `v0.7.0` (set `usid_max_containers = 1` to opt out) on Stage-0-verified kernels (`6.12` LTS / `7.0`) to negotiate `CAP16_MULTI_CONTAINER` (bit 5) and enable 2-container `srv6-usid` encoding up to 11 hops (`64 B` real overhead / `80 B` headroom); any `v0.6.0` or unverified-kernel peer keeps the entire mesh at `c = 1`. Optional `pic_nexthops = true` probes kernel `LWTUNNEL_ENCAP_SEG6` nexthop support at Apply startup and falls back cleanly when unsupported.
- **Adaptive Probe Cadence (`H17`) & Fleet Lifecycle CLI (`veerctl mesh`)**:
  - In `veer/v3` epoch, peers advertising `CAP16_ADAPTIVE_PROBE` (bit 7) step quiet links down a geometric ladder (`k in 0..=3`, `base * 2^k <= 1000 ms`, promoting after `60 s / 120 s / 600 s` quiet scaled by `2^min(pin_flaps, 3)` on pin-to-unpin transitions within 600 s and exported via `te_probe_adaptive_pin_flaps_total`, saving up to `87.5%` probe bytes) while pinning Flex PLR neighbors, non-S-BFD active policy first hops (optionally relaxed to `k <= probe.adaptive_active_max_k`, default `0`), 60 s post-recovery links, any short loss, `> 3 ms` excursions, and active MTU probes to `k = 0`. Receivers keep `PROBE_FLAG_PIN_REQ` sticky for at least `30 s` after the last local trigger, scale `expected_pps` and silent timeouts (`compute_probe_silent_thr_ns(base * 2^k)`), and use a trailing 5-sample min when `k > 0`. Model savings via `veerctl estimate --adaptive-quiet-frac <0..1>`.
  - Manage multi-node `veer/v3` fleets with `veerctl mesh keygen`, `veerctl mesh validate --mesh mesh.toml [--configs <dir>]`, `veerctl mesh plan --mesh new.toml --from old.toml` (enforcing strictly increasing `generation` and emitting PQ PSK steps for revoked or rotated nodes), and `veerctl mesh render --mesh mesh.toml --admin-key <path> --out <dir>` (writes only to `--out` and refuses to emit private key material). Rendered node configs set `usid_max_containers` to the node's own value, else `1` for a `v0.6` or `single-container` role, else the mesh-level value; with none of these the key is omitted and `veerd` uses its default. Remove those two roles once the node is upgraded, or the next render pins it, and with it the whole mesh, to `c = 1`. `legacy-v2` does not affect the rendered value, but `mesh plan` still predicts `c = 1` for such a node unless it has its own `usid_max_containers`.

## 8. Known Issues

### Color 30 S-BFD needs the peer's ordinary return route to leave a path that never answered

A path that never answered is [failed over](#7-common-failure-modes) only while slot 1 is up and is answered over the peer's ordinary route. It is not when that route is broken as well, for example:

- both headends start with no routes installed onto a direct path that is dead in both directions;
- the peer's route back to this node is dead and the peer does not repair it (a `v0.7.0` peer, for instance);
- both headends restart `veerd` during a two-way S-BFD failover and the restart hold does not cover both.

The restart hold covers a restart only while the route the kernel kept is the backup of the first path pair computed after start. It is not when hysteresis had traffic on a third path, or when the topology was not yet complete at that computation. It also does not help when the peer's `veerd` does not answer during the hold, or when `fast_probe_timeout_ms` is so high that the verdict (two windows of `max(2 s, 10 x fast_probe_timeout_ms)`) does not land within 14 s of start. In those cases one restarting end moves traffic to the broken path and moves it back after about 4 s; two restarting ends can each leave the other without a return leg.

In the listed cases traffic can stay blackholed until the path recovers or is removed from the topology. `v0.7.0` fails over no path that never answered.

**Detection:** alert when the same policy shows all three for more than 30 s:

```promql
te_sbfd_primary_up == 0
  and on (instance, policy) te_sbfd_backup_up == 1
  and on (instance, policy) te_policy_using_backup == 0
```

Then confirm the active hops (`GET /v1/paths`), because hysteresis holding a third, healthy path can also match.

**Mitigation (no config change):**

- Take the faulty underlay link down at either end (`ip -n <netns> link set dev <iface> down`). The link-down LSA removes paths over it from CSPF. Keep it down until the data-plane fault is fixed.
- While `te_sbfd_primary_failed == 1`, do this before restarting or upgrading `veerd`.
- Restarting `veerd` on its own is not a remedy: it forgets which path failed.
- On long or jittery links where S-BFD fails over often, raise `fast_probe_timeout_ms` as [Common Failure Modes](#7-common-failure-modes) advises. This reduces how often the failed state is entered.

### Other limits of Color 30 S-BFD

- While a remembered path has its links up and has not recovered, no failover verdict is taken for the traffic path. A second fault on the detour that drops only SRv6 traffic is not acted on.
- Emergency moves (link down, leaving a dead remembered path) can install a path no probe has seen.
- The never-armed verdict assumes the peer sends the unmarked replies of both slots over one route. Peer-side ECMP or port-based policy routing breaks that assumption, as does local filtering keyed to exactly the primary probe table's fwmark.
- A stopped peer `veerd` makes the neighbor-probe detector treat a direct link to it as down (also in `v0.7.0`). S-BFD itself takes no failover for it.
- A short silence of both probe slots can still fail over a healthy primary, more rarely than in `v0.7.0`. It happens when no backup probe was sent during the silence: the backup is probed every 5th tick (100 ms at the default timers) until the primary is overdue, so a silence little longer than `fast_probe_timeout_ms` can fall between two backup probes. It can also happen when this node's ingress drops while a reply copy over a much slower marked return path is still on its way. Compared with `v0.8.0` at the default 80 ms, in simulation: a silence of 80 to about 150 ms now fails over in roughly one run in five where `v0.8.0` did not, and a longer one almost never, where `v0.8.0` did in more than one run in ten. At 200 ms it is several times rarer than with `v0.8.0`.
- Random loss on the backup path can hide a short outage of the primary: if every backup probe sent during the outage was lost, it looks like a silence of both paths and no failover is taken. A primary that stays dead is always left. With `fast_probe_timeout_ms` close to the jitter of the path (30 ms against 25 ms in simulation) some outages of that length are missed too.
- After a false failover traffic is on a working backup, `te_sbfd_failover_total` counts it, and the primary is remembered as failed until it has answered without a gap for 10 s. Raising `fast_probe_timeout_ms`, to 200 ms or above the silences the underlay produces, makes it rare. It also delays the failover on a real outage, and the backup timeout grows with it (3 times the primary timeout once that exceeds the 300 ms default).
- A pause of about 1 s that holds S-BFD packets without dropping them (a paused VM, a stalled queue) can fail over a healthy primary; `v0.8.0` does not. Traffic moves to a working backup.
- S-BFD probes are small: a fault that drops only large packets is not seen.
