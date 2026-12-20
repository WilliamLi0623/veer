[English](../en/runbook.md) | **简体中文** | [繁體中文](../zh-TW/runbook.md) | [日本語](../ja/runbook.md) | [한국어](../ko/runbook.md)

返回 [README](../../../README.zh-CN.md) | [系统架构](architecture.md) | [快速上手](quickstart.md) | [架构决策](decisions.md)

# 运维手册与原子回滚

本手册覆盖 `veer` 的部署升级、健康检查、告警排查、原子回滚与 7 天浸泡巡检。

> [!NOTE]
> 根据 **ADR-004**（浸泡期兼容边界），Stage 1–4 现有 crate/二进制名（`te-agent`、`te-ebpf-ctl`）、路径（`/usr/local/lib/sr-asymmetric-te/`）、KDF 域分隔符、Prometheus job（`job="sr-asymmetric-te"`）与 VictoriaLogs 标签（`app="sr-asymmetric-te"`）在 7 天浸泡期间保持不变，待浸泡结束后在 v0.2 统一迁移。

## 1. 隔离边界

所有转发、探针、eBPF 分类器与 SRv6/SR-MPLS 路由均严格隔离在 `netns: srv6-lab` 内（按需配备测试客户端 `srv6-client` 及服务链 `srv6-sc`），并使用未分配协议 `proto 199`。

- **严禁修改**：`netns: prod-net`、Tailscale、物理网卡以及 `net.netfilter.nf_hooks_lwtunnel`（必须保持为 `0`）。
- **严禁挂载 `te_wg_obfs_proto.bpf.o`**：混淆原型不得挂载到物理网卡或生产 WireGuard 端口。
- **保持 `agent_write_enabled = false`**：生产浸泡节点维持完全只读；仅在临时隔离的回环测试实例中开启有界写 API。

## 2. 部署与滚动升级

滚动升级顺序：**`KIX → TYO → SJC → WAT`**（原子替换前保留 `/usr/local/bin/te-agent.prev`）。

1. 交叉编译静态 `musl` 二进制：
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
   cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
   ```
2. 在装有 `clang` 与 `libbpf-dev` 的主机上编译 eBPF 目标文件：
   ```bash
   make -C ebpf clean all
   ```
3. 原子替换二进制并重启 `te-agent`：
   ```bash
   install -m 755 te-agent.new /usr/local/bin/te-agent.new
   cp -a /usr/local/bin/te-agent /usr/local/bin/te-agent.prev
   mv -f /usr/local/bin/te-agent.new /usr/local/bin/te-agent
   # 将 *.bpf.o 复制到 /usr/local/lib/sr-asymmetric-te/
   /usr/local/share/sr-asymmetric-te/stage3/setup-client-veth.sh <role>
   /usr/local/share/sr-asymmetric-te/stage3/attach-ebpf.sh <role> /usr/local/lib/sr-asymmetric-te
   systemctl daemon-reload && systemctl restart te-agent
   ```
   可选 WAN 优先级队列：`/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> apply`。

## 3. 健康检查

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

## 4. 告警处置手册（3 条防疲劳告警）

告警规则定义见 [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml)。

| 告警名称 | 触发条件 | 处置步骤 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` 持续 `2m` | 检查各节点 `chronyc tracking`、查看 `te_node_clock_potential_ms` 与 `/v1/graph.json` 闭环误差。只要活跃路径健康，agent 会保持 fail-static。 |
| **`SrTePolicyNoPathOrDesync`** | `in_sync == 0` 或 `degraded == 1` 持续 `1m` | 检查 `journalctl -u te-agent -n 50`、`te_dataplane_verify_errors_total` 与 `ip -n srv6-lab -br link`。若 `verify_errors` 上升，回退 `te-agent.prev` 或执行 `--rollback`。 |
| **`SrTeAgentHighRss`** | `te_process_rss_bytes > 24 MiB` 持续 `5m` | 检查 `te_event_ship_drops_total`、策略数量及 `oif_stats` 条目数（`bpftool map show`）。可安全重启 `te-agent`，已下发的 `proto 199` 转发路由在重启期间持续生效。 |

## 5. 原子回滚

回滚过程不影响宿主路由、`netns: prod-net` 或 Tailscale。

```bash
# 1) 停止守护进程
systemctl stop te-agent
# 2) 清除所有 proto 199 路由（IPv4、IPv6、MPLS）与策略规则
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
# 3) 卸载并验证 TCX / End.BPF 钩子归零
/usr/local/share/sr-asymmetric-te/stage3/teardown-ebpf.sh <role>
# 4) 可选：移除 Stage 4 QoS qdisc
/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> clear
# 5) 可选：移除客户端 veth、vrf-c20 与 vrf-sc
/usr/local/share/sr-asymmetric-te/stage3/teardown-client-veth.sh <role>
```

验证 `proto 199` 残余状态归零：

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 期望 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 期望 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 期望 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 期望 0
```

## 6. 7 天浸泡每日巡检

浸泡窗口内禁止运行混沌脚本或重启 `te-agent`，每日仅执行只读检查：

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak te-agent
cat /sys/fs/cgroup/system.slice/te-agent.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF 热规则操作

```bash
te-ebpf-ctl lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
te-ebpf-ctl lpm-del --prefix 10.97.4.2/32
te-ebpf-ctl dscp-set --dscp 46 --color 10
te-ebpf-ctl flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
te-ebpf-ctl stats --prom
```

## 8. 常见故障排查

- **修改配置后 S-BFD `primary_up=0`**：确认 `fast_probe_src`（发送端 overlay IP）与 `fast_probe_reflector_ip`（对端 `fast_probe_dst`）均已配置在 `vrf-c10` 内，且回程策略规则匹配 `from <reflector_ip> to <src_ip>`。
- **`te-ebpf-ctl` 或 `te_ebpf_read_errors_total` 报 BPF ABI 不匹配**：`.bpf.o` 与用户态二进制版本不一致，请使用匹配的 `.bpf.o` 重跑 `attach-ebpf.sh`。
- **客户端 netns 内 `DF=1` TCP 卡死**：确认客户端默认路由 MTU 已限制为 SRv6-uSID-over-WG 内层 MTU（`1380`）。
- **启用有界写 API 后拒绝启动**：当 `agent_write_enabled = true` 时，确认 `metrics_bind` 为回环地址且 `api_write_token` 长度至少 `32` 字节。
