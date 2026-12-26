[English](../en/quickstart.md) | **简体中文** | [繁體中文](../zh-TW/quickstart.md) | [日本語](../ja/quickstart.md) | [한국어](../ko/quickstart.md)

返回 [README](../../../README.zh-CN.md) | [系统架构](architecture.md) | [运维手册](runbook.md)

# 快速上手与配置参考

本指南介绍如何构建 `veer`、配置隔离的 `netns: srv6-lab` 节点、查看遥测接口、热更新 eBPF 规则及运行只读 RCA 评估。

## 前置条件

- **操作系统与内核**：Linux `6.12+`（已在 Debian 13 `6.12.x` ARM64/x86_64 与 Linux `7.0.x` 验证）及 `iproute2` `6.15+`。
- **内核参数**：保持 `net.netfilter.nf_hooks_lwtunnel = 0`。
- **构建工具链**：Rust stable 及 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` target；编译 `ebpf/*.bpf.c` 需 `clang` 与 `libbpf-dev`。
- **占位符说明**：请使用仓库外私有清单中的真实值替换 `<NODE_MGMT_IP>`、`<MONITORING_MGMT_IP>` 与 `<64-hex-char-psk>`。

## 无 IPv6 / 纯 IPv4 环境

运行 `veer` **不要求**公网 IPv6、云 VPC IPv6 或业务流量使用 IPv6。

| 场景 | 是否支持 | 推荐后端 |
| :--- | :--- | :--- |
| 公网 / 云内网纯 IPv4，Linux 内核未禁用 IPv6 | 支持 | `srv6-usid`（默认） |
| 业务 / 租户流量纯 IPv4 | 支持 | `srv6-usid` 或 `sr-mpls` |
| 宿主机内核禁用 IPv6（`ipv6.disable=1`） | 支持（需加载 MPLS 模块） | `sr-mpls` |

- **纯 IPv4 Underlay（`srv6-usid`）**：WireGuard 与 GRE 隧道外层保持纯 IPv4，`srv6-usid` 仅在隧道内部使用私有 ULA SID（`fd7e:7e00::/32`），对运营商和云路由器完全透明，并通过 `End.DT46` 承载纯 IPv4 业务流量。
- **内核禁用 IPv6（`sr-mpls`）**：设置 `default_backend = "sr-mpls"`（MPLS over GRE over IPv4，每跳 `4 B` 标签，转发面零 IPv6 依赖）。需加载 `mpls_router` 与 `mpls_iptunnel` 模块，在 WireGuard 链路上叠加一层 GRE-over-WireGuard（`mgre-*`，因为 WireGuard 仅转发 IPv4/IPv6 而不直接发原始 MPLS 帧），并设置 `manage_locator_routes = false`。
- **`v0.1.0` 启动提示**：`v0.1.0` 的 `veerd` 在纯 `sr-mpls` 模式下启动时仍会尝试下发两条 `fd7e:7e00::/32` IPv6 保护规则；针对 `ipv6.disable=1` 节点自动跳过 IPv6 保护规则初始化将在 `v0.2.0` 中支持。

## 从发行版安装包安装

跨发行版 Linux 安装包（`amd64` 与 `arm64`）定义于 [`packaging/nfpm.yaml`](../../../packaging/nfpm.yaml)：

```bash
# 全发行版一键签名安装（支持 --repo-only / --dry-run）
curl -fsSL https://williamli0623.github.io/veer/install.sh | sh

# Debian / Ubuntu（签名 APT 源）
curl -fsSL https://williamli0623.github.io/veer/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg >/dev/null
curl -fsSL https://williamli0623.github.io/veer/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# RHEL / Fedora / AlmaLinux / Rocky（签名 DNF 源）
curl -fsSL https://williamli0623.github.io/veer/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo >/dev/null
sudo dnf install -y veer

# Alpine（签名 APK 源）
wget -qO /etc/apk/keys/veer-release.rsa.pub https://williamli0623.github.io/veer/veer-release.rsa.pub
grep -qxF "https://williamli0623.github.io/veer/apk" /etc/apk/repositories || echo "https://williamli0623.github.io/veer/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add veer

# Arch Linux（签名 Pacman 源）
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc && sudo pacman-key --lsign-key 84CD1E8FC84D9A738FE87774F76E50F057095219
curl -fsSL https://williamli0623.github.io/veer/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf >/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Sy --noconfirm veer/veer
```

安装路径：`/usr/bin/te-{agent,probe,ebpf-ctl,rca}`、`/usr/lib/veer/*.bpf.o`、`/usr/lib/systemd/system/te-{agent,probe}.service` 与 `/etc/veer/veerd.toml.example`。SELinux enforcing 主机请参阅 [`packaging/selinux/README.md`](../../../packaging/selinux/README.md)。

## 构建与测试

```bash
# 运行工作区全部单元测试
cargo test --workspace

# 交叉编译静态 musl 二进制
cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl

# 编译 eBPF 目标文件（需在安装 clang + libbpf-dev 的 Linux 上运行）
make -C ebpf clean all
```

## 最小 `veerd.toml` 示例

`AgentConfig` 启用了 `#[serde(deny_unknown_fields)]`，出现任何未知字段会在启动时立即拒绝。

```toml
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010

# 防震荡与快速保活
hysteresis_abs_ms = 3.0
hysteresis_rtt_pct = 0.10
confirm_ticks = 3
min_hold_s = 30
max_hold_s = 600
decay_s = 300
fast_probe_port = 52030
fast_probe_interval_ms = 20
fast_probe_timeout_ms = 80
fast_probe_reflector_ip = "10.99.1.2"

# 可选 eBPF 与可观测性集成
ebpf_pin_dir = "/sys/fs/bpf/te_stage3/maps"
end_bpf_pin_path = "/sys/fs/bpf/tc/globals/end_bpf_stats"
victorialogs_url = "http://<MONITORING_MGMT_IP>:9428/insert/jsonline"
event_log_path = "/var/lib/srv6-lab/events.jsonl"
manage_fwmark_rules = true
manage_locator_routes = true

# 默认严格只读（生产生产节点必须保持 false）
agent_write_enabled = false
write_min_interval_s = 30

[node_coords]
"1" = [43.46, -80.52]
"4" = [34.69, 135.50]

[probe]
node_id = 1
node_name = "node-a"
netns = "srv6-lab"
probe_port = 52010
probe_bind = "0.0.0.0"
metrics_bind = "<NODE_MGMT_IP>:9186"
psk_hex = "<64-hex-char-psk>"
probe_interval_ms = 100
mtu_interval_s = 60
lsa_interval_s = 1
lsa_ttl_s = 10
ewma_alpha = 0.2
so_timestamping = false
allow_nonzero_nf_hooks = false
allow_wildcard_metrics_bind = false

[[probe.adjacencies]]
peer_id = 2
peer_name = "node-b"
iface = "wg-b"
local_addr = "10.98.1.1"
remote_addr = "10.98.1.2"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = 300.0

[[policies]]
name = "to-node-d-c10"
endpoint = 4
color = 10
objective = "min-latency"
dst_prefix = "10.99.4.0/24"
table_id = 1010
max_loss_ratio = 0.02
use_residual_bw = false
```

## 配置字段参考

### 顶层 `AgentConfig` 字段

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `default_backend` | string | `"srv6-usid"` | 数据面后端：`"srv6-usid"`、`"srv6-full"` 或 `"sr-mpls"`。 |
| `route_proto` | u8 | `199` | 未分配的 `rt_protos` 归属 ID；拒绝 `<= 15`、`42`（`babel`）及 `186..=192`。 |
| `vrf_name` | string | `"vrf-c10"` | `netns` 内的主租户 VRF 接口。 |
| `sr_dev` | string | `"sr0"` | 承载 SRv6 locator 路由的 loopback/dummy 设备。 |
| `usid_prefix` | string | *（配置项）* | `srv6-usid` 使用的 `/32` locator 前缀。 |
| `full_prefix` | string | *（配置项）* | `srv6-full` 与 `service_chain_sids` 使用的 locator 前缀。 |
| `service_func` | u16 | `0xd010` | 默认 SRv6 功能号（必须 `>= 0xD000`）。 |
| `hysteresis_abs_ms` | f64 | `3.0` | 切换所需的最小绝对时延收益（ms）。 |
| `hysteresis_rtt_pct` | f64 | `0.10` | 切换所需的最小相对 RTT 收益。 |
| `confirm_ticks` | u32 | `3` | 触发切换前需连续满足改善条件的 tick 数。 |
| `min_hold_s` / `max_hold_s` | u64 | `30` / `600` | 指数退避保持期（hold-down）的上下界（秒）。 |
| `decay_s` | u64 | `300` | 保持期逐级减半的衰减间隔（秒）。 |
| `offload_compute_thread` | bool | `true` | 是否将较重的规范固定与 CSPF 计算卸载至专用 `veer-compute` 线程。 |
| `severe_hold_override` | bool | `false` | 可选开关（默认关闭）：主路径严重正向时延偏移时，每 `max_hold_s` 允许突破一次保持期并阻止立即回切。 |
| `fast_probe_port` | u16 | `52030` | Color 30 S-BFD 保活探测 UDP 端口。 |
| `fast_probe_interval_ms` | u64 | `20` | Color 30 S-BFD 发包间隔（ms）。 |
| `fast_probe_timeout_ms` | u64 | `80` | Color 30 S-BFD 倒换超时（ms）。 |
| `fast_probe_reflector_ip` | IPv4 | `null` | S-BFD 反射器在 VRF 内的显式绑定地址。 |
| `ebpf_pin_dir` | string | `null` | TCX BPF map 固定目录（如 `/sys/fs/bpf/te_stage3/maps`）。 |
| `end_bpf_pin_path` | string | `null` | `End.BPF` 统计 map 固定路径。 |
| `victorialogs_url` | string | `null` | 可选 `http://` VictoriaLogs JSONL 写入地址（禁止 CRLF 与 userinfo）。 |
| `event_log_path` | string | `null` | 可选本地 JSONL 事件日志（`1 MiB` 自动轮转为 `.1`）。 |
| `node_coords` | map | `{}` | 供 `/v1/geomap` 使用的城市级 `[lat, lon]` 坐标。 |
| `manage_fwmark_rules` | bool | `true` | 自动管理 `proto 199` 的 IPv4 fwmark 规则。 |
| `manage_locator_routes` | bool | `true` | 自动维护静态 `proto 4` 的 IPv6 locator 路由。 |
| `mpls_neighbors` | map | `{}` | `sr-mpls` 显式邻接配置（`iface`、`gateway`、`mtu`）。 |
| `mpls_adj_labels` / `mpls_node_labels` | map | `{}` | 显式 MPLS 标签（范围 `16..=1048575`）。 |
| `agent_write_enabled` | bool | `false` | 启用有界写 HTTP API；开启时强制回环 `metrics_bind` 与 `≥ 32 B` 令牌。 |
| `api_write_token` | string | `null` | 有界写 API 所需 Bearer 令牌（开启时长度 `≥ 32`）。 |
| `write_min_interval_s` | u64 | `30` | 两次有界写提交间的最小单调间隔（秒）。 |

### `[[policies]]` 字段

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `name` | string | *（必填）* | 策略唯一名称。 |
| `endpoint` | u16 | *（必填）* | 目的 NodeID（不可与头端相同）。 |
| `color` | u8 | *（必填）* | TE Color（`10`、`20` 或 `30`）。 |
| `objective` | string | *（必填）* | `"min-latency"`、`"widest-path"` 或 `"disjoint-pair"`。 |
| `dst_prefix` | CIDR | *（必填）* | 规范 IPv4 目的前缀（主机位必须为 0）。 |
| `table_id` | u32 | *（必填）* | 策略路由表 ID（必须 `> 255`）。 |
| `backend` | string | `null` | 可选按策略覆盖后端（`"srv6-usid"` / `"srv6-full"` / `"sr-mpls"`）。 |
| `min_capacity_mbps` | f64 | `null` | Color 20 软带宽剪枝阈值（Mbps）。 |
| `max_loss_ratio` | f64 | `0.02` | 剪枝前的最大单向丢包率阈值。 |
| `fast_probe_src` / `fast_probe_dst` | IPv4 | `null` | Color 30 S-BFD 显式 overlay 源/目的 IP。 |
| `primary_probe_table` / `backup_probe_table` | u32 | `null` | S-BFD 主/备探测专用路由表（`> 255` 且互不冲突）。 |
| `use_residual_bw` | bool | `false` | Color 20 是否使用剩余带宽（默认关闭以防自激震荡）。 |
| `service_func` | u16 | `null` | 可选按策略覆盖 SRv6 功能号（`>= 0xD000`）。 |
| `service_chain_sids` | list | `[]` | 最多 4 个 `full_prefix` 下的额外 IPv6 SID（仅限 `srv6-full`）。 |

## 启动与验证

```bash
# 启动 te-agent
/usr/local/bin/veerd --config /etc/veer/veerd.toml

# 检查健康状态、路径、地图与指标
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep '^te_policy_dataplane_in_sync'
```

## HTTP API 端点

| 方法 | 路径 | 用途 |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/healthz` | 存活检查（返回 `ok`）。 |
| `GET` / `HEAD` | `/metrics` | Prometheus 文本指标（`text/plain; version=0.0.4`）。 |
| `GET` / `HEAD` | `/v1/graph` (`/v1/graph.json`) | 规范固定后的有向图快照。 |
| `GET` / `HEAD` | `/v1/geomap` (`/v1/geomap.json`) | 供 Grafana Geomap 使用的城市节点、有向边与活跃 SID 栈。 |
| `GET` / `HEAD` | `/v1/paths` (`/v1/policies`) | 当前策略路径、MTU、同步标志与切换计数。 |
| `GET` / `HEAD` | `/v1/events` | 最近 64 条路径切换与审计事件（`application/x-ndjson`）。 |
| `POST` | `/v1/policies?dry_run=1` | *（需 `agent_write_enabled = true`）* 校验边界，返回 diff 与单次有效 `dry_run_token`（`TTL 60 s`）。 |
| `POST` | `/v1/policies/tune` | *（需 `agent_write_enabled = true`）* 经 Bearer 认证、令牌匹配与限流后提交精确 dry-run diff。 |

## 热更新 eBPF 规则（`veerctl ebpf`）

```bash
# 初始化默认 DSCP 与探针端口映射
veerctl ebpf init-defaults --default-color 20 --ef-color 10 --af11-color 30 --probe-port 52010 --sbfd-port 52030

# In versions after v0.8.1: configure the fail-closed IPv6 SID map without changing colors or control ports
veerctl ebpf sid-sync --usid-prefix fd7e:7e00 --full-prefix fd7e:7e0f [--flex-prefixes fd7e:7e80]

# 无需重启 te-agent 即可管理 LPM、DSCP 与五元组规则
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

## 只读 RCA 与护栏测试（`veerctl`）

```bash
# 运行 12 例混沌 RCA 评估集（目标 >= 75%）
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend local-claude

# 对隔离的回环测试实例执行有界写护栏与生命周期验证
export TE_WRITE_TOKEN="<random-48-char-token>"
cargo run --release -p veerctl -- test-guardrails \
  --agent-url http://127.0.0.1:19186 \
  --token-env TE_WRITE_TOKEN \
  --lifecycle \
  --wait-replay-s 3
```

## 下一步

- 参阅[运维手册与原子回滚](runbook.md)了解滚动升级、告警响应与 `--rollback`。
