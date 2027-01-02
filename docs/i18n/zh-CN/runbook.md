[English](../en/runbook.md) | **简体中文** | [繁體中文](../zh-TW/runbook.md) | [日本語](../ja/runbook.md) | [한국어](../ko/runbook.md)

返回 [README](../../../README.zh-CN.md) | [系统架构](architecture.md) | [快速上手](quickstart.md)

# 运维手册与原子回滚

本手册覆盖 `veer` 的部署升级、健康检查、告警排查、原子回滚与 日常健康巡检。

> [!NOTE]
> **v0.1 兼容边界：** 现有 crate/二进制名（`veerd`、`veer-probe`、`veerctl ebpf`、`veerctl`）在 v0.1 期间保持不变，待 v0.2 统一迁移。KDF 域分隔符、eBPF 路径（`/usr/local/lib/veer/`、`/usr/lib/veer/`）、Prometheus job（`job="veer"`）与 VictoriaLogs 标签（`app="veer"`）已统一为 `veer`。

## 1. 隔离边界

所有转发、探针、eBPF 分类器与 SRv6/SR-MPLS 路由均严格隔离在 `netns: srv6-lab` 内（按需配备测试客户端 `srv6-client` 及服务链 `srv6-sc`），并使用未分配协议 `proto 199`。

- **严禁修改**：existing host routing namespaces、Tailscale、物理网卡以及 `net.netfilter.nf_hooks_lwtunnel`（必须保持为 `0`）。
- **严禁挂载 `ebpf/experimental/te_wg_obfs_proto.bpf.o`**：已归档的实验性混淆原型不得挂载到物理网卡或生产 WireGuard 端口。
- **保持 `agent_write_enabled = false`**：生产v0.1节点维持完全只读；仅在临时隔离的回环测试实例中开启有界写 API。

## 2. 部署与滚动升级

滚动升级顺序：**`egress / transit → headend`**（原子替换前保留 `/usr/local/bin/veerd.prev`）。

1. 交叉编译静态 `musl` 二进制：
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
   cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
   ```
2. 在装有 `clang` 与 `libbpf-dev` 的主机上编译 eBPF 目标文件：
   ```bash
   make -C ebpf clean all
   ```
3. 原子替换二进制并重启 `veerd`：
   ```bash
   install -m 755 veerd.new /usr/local/bin/veerd.new
   cp -a /usr/local/bin/veerd /usr/local/bin/veerd.prev
   mv -f /usr/local/bin/veerd.new /usr/local/bin/veerd
   # 将 *.bpf.o 复制到 /usr/local/lib/veer/
   ./scripts/ebpf/setup-client-veth.sh <role>
   ./scripts/ebpf/attach-ebpf.sh <role> /usr/local/lib/veer
   systemctl daemon-reload && systemctl restart veerd
   ```
   可选 WAN 优先级队列：`./scripts/chaos/apply-qos-prio.sh <role> apply`。

**降级到 `v0.7.0`：**若配置中设置了 `wg_endpoint_write_enabled` 或 `wg_psk_write_enabled`，仅删除这两个键并不够，还可能扩大写权限。请先按[降级步骤（英文）](../../runbook.md#downgrading-from-v080-to-v070)操作。

## 3. 健康检查

```bash
systemctl is-active veerd
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
```

已提交的策略切换会暴露固定基数的 `te_policy_switch_install_seconds` 与 `te_policy_switch_detection_seconds` 直方图。`/v1/events` 和 VictoriaLogs 切换记录包含 `install_ms`、`detection_ms`，S-BFD 故障切换还包含 `primary_replies_during_evidence_wait`。静默对端重新应答时会记录 `INFO S-BFD peer <id> heard again after silence`。

```sh
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. 告警处置手册（3 条防疲劳告警）

告警规则定义见 [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml)。

| 告警名称 | 触发条件 | 处置步骤 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` 持续 `0m` | 检查各节点 `chronyc tracking`、查看 `te_node_clock_potential_ms` 与 `/v1/graph.json` 闭环误差。只要活跃路径健康，agent 会保持 fail-static。 |
| **`SrTePolicyDesyncOrAgentDown`** | `te_policy_dataplane_in_sync == 0` 或 `up{job="veer"} == 0` 持续 `1m` | 检查 `journalctl -u veerd -n 50`、`te_dataplane_verify_errors_total` 与 `ip -n srv6-lab -br link`。若 `verify_errors` 上升，回退 `veerd.prev` 或执行 `--rollback`。`degraded == 1` 不告警，请在看板上关注。 |
| **`SrTeAgentHighRssOrRestart`** | `te_process_rss_bytes > 8 MiB` 或 `changes(te_start_time_seconds[1h]) > 0` 持续 `2m` | 检查 `te_event_ship_drops_total`、策略数量、cgroup `memory.peak`/`oom_kill` 及 `oif_stats` 条目数（`bpftool map show`）。重启 `veerd` 时已下发的 `proto 199` 路由会保留；若 `te_sbfd_primary_failed == 1`，重启前请先阅读第 8 节的 S-BFD 已知问题。 |

## 5. 原子回滚

回滚过程不影响宿主路由、existing host routing namespaces 或 Tailscale。若路由、L2 map、隧道策略或 WireGuard 端点任一步骤失败，`--rollback` 以非零状态退出。

`--rollback` 会删除带有任一已配置协议号（`route_proto`，以及每个 `[[flex_algos]]` 条目的 `route_proto`）的路由、规则和 nexthop，包括你自己的脚本安装的条目。`veerd` 再次以 Apply 模式运行后，会装回自己管理的条目，包括 `usid_prefix` 与 `full_prefix` 的 `blackhole` 防护路由（`/32`，metric 4096）。其他条目不会装回；在 Apply 模式下，它还可能删除带有这些协议号但不归它管理的路由、规则和 nexthop。你自己的条目（例如本地 `End`、`End.DT46` SID 路由）请使用与上述都不同的协议号。

```bash
# 1) 停止守护进程
systemctl stop veerd
# 2) 清除所有 proto 199 路由（IPv4、IPv6、MPLS）与策略规则
/usr/local/bin/veerd --config /etc/veer/veerd.toml --rollback
# 3) 卸载并验证 TCX / End.BPF 钩子归零
./scripts/ebpf/teardown-ebpf.sh <role>
# 4) 可选：移除 QoS qdisc
./scripts/chaos/apply-qos-prio.sh <role> clear
# 5) 可选：移除客户端 veth、vrf-c20 与 vrf-sc
./scripts/ebpf/teardown-client-veth.sh <role>
```

验证 `proto 199` 残余状态归零：

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 期望 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 期望 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 期望 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 期望 0
```

## 6. 日常稳定运行每日巡检

v0.1窗口内禁止运行混沌脚本或重启 `veerd`，每日仅执行只读检查：

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak veerd
cat /sys/fs/cgroup/system.slice/veerd.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF 热规则操作

```bash
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf lpm-del --prefix 10.97.4.2/32
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

`attach-ebpf.sh` 切换分类器后，使用的是新的 map 和默认规则，即使随后的可选 `End.BPF` 步骤失败也是如此。用 `flow-set`、`lpm-set`、`dscp-set`、`sid-sync` 或 `init-defaults` 设置的内容会丢失，需要重新设置（`EXTRA_FLOW_RULE="<dst> <proto> <dport> <color>"` 可带上一条流规则；在 Apply 模式下且设置了 `ebpf_pin_dir` 时，SID 前缀由 `veerd` 自动填入）。如果探测端口和 S-BFD 端口不是 `52010` 和 `52030`，每次运行都要传入 `PROBE_PORT` 和 `SBFD_PORT`：分类器只保护传给它的端口。入方向上，脚本只切换 `veth-te`。你自行挂到其他设备上的分类器仍是旧程序和旧 map：请在该设备上换成 `${PIN_ROOT}/progs/te_tc_classify_eth`（`PIN_ROOT` 默认为 `/sys/fs/bpf/te_stage3`），并通过 `nsenter --net=/run/netns/<ns>` 运行 `bpftool`。仅当 `bpftool net show` 显示旧分类器是该挂载点上唯一的程序时才这样做：分类器会终止程序链，而 `bpftool net detach` 移除的是最后一个程序。如果你的 `bpftool` 支持 `prepend`，先用它挂上新程序，再卸载旧程序；否则只能先卸载，其间的数据包不会被分类和过滤。

## 8. 常见故障排查

- **修改配置后 S-BFD `primary_up=0`**：确认 `fast_probe_src`（发送端 overlay IP）与 `fast_probe_reflector_ip`（对端 `fast_probe_dst`）均已配置在 `vrf-c10` 内，且回程策略规则匹配 `from <reflector_ip> to <src_ip>`。
- **租户自己的 GRE、IPIP 等隧道不通**（`v0.8.1` 之后的版本）：租户的隧道报文默认丢弃。设置 `tenant_tunnels = "drop-local"`（需要 `ebpf_pin_dir` 和 Apply 模式）并重启 `veerd` 后，只丢弃发往本节点、邻居已配置的传输或 MPLS 网关地址、组播、广播或 `0.0.0.0` 的。
- **`veerctl ebpf` 或 `te_ebpf_read_errors_total` 报 BPF ABI 不匹配**：`.bpf.o` 与用户态二进制版本不一致，请使用匹配的 `.bpf.o` 重跑 `attach-ebpf.sh`。`v0.8.1` 之后的版本中，`te_ebpf_sid_filter_degraded` 在 SID 过滤器与配置的前缀不一致，或 `tenant_tunnels` 未生效时为 1（仅限设置了 `ebpf_pin_dir` 的节点；所有模式每 5 秒检查一次；Observe 与 Simulate 不会修复）。
- **客户端 netns 内 `DF=1` TCP 卡死**：确认客户端默认路由 MTU 已限制为 SRv6-uSID-over-WG 内层 MTU（`1380`）。
- **启用有界写 API 后拒绝启动**：当 `agent_write_enabled = true` 时，确认 `metrics_bind` 为回环地址且 `api_write_token` 长度至少 `32` 字节。
- **`WARN S-BFD failover to node <id> failed to install: apply errors N, verify errors M; retrying`**：路由下发或回读校验失败。只要主路径仍无应答，`veerd` 就持续重试，退避从主超时的 2 倍起，上限为 `max(1 s, 主超时的 2 倍)`，安装持续失败期间每个会话最多每 10 s 记录一次。请检查路由表以及备份路径第一跳的接口。
- **新行为（自 `v0.8.1` 起）**：S-BFD 的月发送量估算不再除以网格规模，计算值更高，`--monthly-quota-gb` 告警可能新触发。详见[主 runbook](../../runbook.md)。
- **新行为（`v0.8.2` 之后的版本）**：超过 2 s 未应答的路径，S-BFD 改为每 5 个间隔探测一次；丢包远超 `max_loss_ratio` 的策略可提前跳出保持期（`loss_constraint_escape`）。详见[主 runbook](../../runbook.md)。
- **已知问题：Color 30 流量仍可能停留在已失效路径上**：从未应答过 S-BFD 的路径（安装时就已失效）现在会在约 4 s 后切换（事件 `sbfd_never_armed_failover`），但前提是备份探测在线且能经对端的普通路由收到回复。若这条返回路由同样中断，则不会切换：两端启动时直接落到一条双向都失效的路径上；或对端回程路由一直中断（例如 `v0.7.0` 对端）。在切换期间重启时，`veerd` 会保留内核中的原路由，直到新的主路径应答或被判定失效；前提是该路由正是新的备份路径，且对端在保持期内应答（默认定时器下 6 s，最迟为启动后 14 s）。否则仅一端重启时流量会回到故障路径约 4 s，两端同时重启时可能一直停留在故障路径上。`v0.7.0` 对任何从未应答的路径都不会切换。当同一策略同时出现 `te_sbfd_primary_up == 0`、`te_sbfd_backup_up == 1` 与 `te_policy_using_backup == 0` 超过 30 s 时告警，并确认当前生效的跳点（`GET /v1/paths`；迟滞保持第三条健康路径时也会匹配）。缓解措施：在任一端将故障的 underlay 链路置为 down（`ip -n <netns> link set dev <iface> down`），直到故障修复。当 `te_sbfd_primary_failed == 1` 时，请在重启或升级 `veerd` 之前执行；仅重启不能解决问题。在长距离或抖动大的链路上，调高 `fast_probe_timeout_ms` 可减少进入该状态的次数。
- **短暂静默后，Color 30 S-BFD 仍可能把健康的主路径切走，但比 `v0.7.0` 少见**：从 `v0.8.1` 起，切换会先等主路径静默期间发出的备份探测得到应答或超时；如果这些备份探测也全部丢失，就放弃切换（计入 `te_sbfd_shared_silence_total`）。如果两条路径同时静默的期间恰好没有发出备份探测，仍可能误切换：默认定时器下，备份路径约每 100 ms 探测一次。备份路径可正常工作，主路径在无间断应答满 10 s 后重新具备切回资格。将 `fast_probe_timeout_ms` 调高到 200 ms，或调高到超过 underlay 会产生的静默时长，可大幅减少这种情况。代价是真实故障时切换也会推迟，备份超时也随之增大（主超时的 3 倍超过默认的 300 ms 后即取该值）。详见[主 runbook](../../runbook.md) 中的 "Other limits of Color 30 S-BFD"。
- **`probe.probe_interval_ms` 在所有节点上必须相同**（默认 100，仅启动时读取）。节点按自己的间隔判断对端是否静默，因此取值不同的两个节点中的一方（`veer/v2` 上是取值较短的一端）可能把健康链路判为中断。修改期间，任何重启顺序都无法避免取值不一致。见[主 runbook](../../runbook.md) 中的 "Changing `probe_interval_ms`"。
- **`fast_probe_timeout_ms` 默认为 80 ms**：在某个头端调高到 200 后，两条路径短暂静默导致的误切换会很少见，但主路径超时长了 120 ms，真实故障的检测最多晚这么多（需重启该节点的 `veerd`）。
- **“从未应答”判定依赖两个前提**：对端把两个 S-BFD 槽位的无标记回复经同一条路由发回（没有 ECMP 或基于端口的策略路由），且本地没有过滤规则恰好匹配主探测表的 fwmark。否则，正常传输的主路径也可能被切走。当可用路径出现 `sbfd_never_armed_failover` 时，请检查这两点。
- **Color 30 的探测槽位可能早于路由下发而移动**（首次下发、已提交路径消失，或被迫离开时）。若下发持续失败，该槽位探测的可能不是内核路由所用的路径，不要把它的 `te_sbfd_*` 值当作已下发路由的状态，应直接查看内核路由。请检查 `te_policy_dataplane_in_sync`、`te_dataplane_apply_errors_total` 和 `te_dataplane_verify_errors_total`，并修复 netlink 错误。
