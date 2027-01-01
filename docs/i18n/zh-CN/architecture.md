[English](../en/architecture.md) | **简体中文** | [繁體中文](../zh-TW/architecture.md) | [日本語](../ja/architecture.md) | [한국어](../ko/architecture.md)

返回 [README](../../../README.zh-CN.md) | [快速上手](quickstart.md) | [运维手册](runbook.md)

# 系统架构详解

`veer` 是一款洁净室纯 Rust 守护进程：在隔离的 Linux 主机之间实测有向单向链路质量，在头端本地计算无环非对称 Segment Routing 路径，并通过统一的 `trait DataplaneBackend` 接口下发 Linux 内核数据面。

## 设计原则

- **免时钟同步的单向时延测量**：有向邻接探针交换 4 个时间戳，并在泛洪图上运行规范固定（gauge fixing），无需亚毫秒级 PTP/NTP 同步即可区分去程与回程时延。
- **转发关键路径无中心 PCE**：各节点通过点对点邻接泛洪认证的带内 LSA，头端本地运行 CSPF；严格源路由保证瞬态视图收敛期间天然无环。
- **严格隔离的业务接入**：所有转发、探针、eBPF 分类器与路由均限制在 `netns: srv6-lab` 内并使用未分配协议 `proto 199`，不改动宿主路由、现有网络命名空间、Tailscale 或 `net.netfilter.nf_hooks_lwtunnel`（恒为 `0`）。
- **极小静态资源占用**：单线程 `tokio`（`current_thread`）、直接 `AF_NETLINK` 与 `SYS_bpf` 系统调用及静态 `musl` 构建，使 `veerd` 在 `v0.8.2` 中体积约 `3.17 MiB`（`x86_64`）/ `2.50 MiB`（`aarch64`）。打包的 systemd 单元以 `MemoryHigh=24M`、`MemoryMax=30M` 运行它；不同网格规模下实测的内存占用见 [benchmarks](../../benchmarks.md)。

## 端到端架构

```mermaid
flowchart LR
    subgraph Control["控制面 (te-agent, Threads=1)"]
        P["te-probe v2 (UDP 52010)<br/>4-TS 探针 + MTU + GTSM"]
        G["规范固定求解器<br/>有向时延 / 抖动 / 丢包"]
        C["te-cspf<br/>Color 10 / 20 / 30 求解器"]
        H["2PC 防震荡状态机<br/>propose -> install -> verify -> commit"]
        S["S-BFD 保活 (UDP 52030)<br/>20 ms 间隔 / 80 ms 超时"]
        P --> G --> C --> H
        S --> H
    end

    subgraph Data["Linux 内核数据面 (netns: srv6-lab, proto 199)"]
        E["TCX eBPF 入向分类器<br/>flow -> dscp -> lpm_v4 -> default"]
        B1["srv6-usid (默认)<br/>NEXT-C-SID + encap.red (40 / 64 B)"]
        B2["srv6-full<br/>128-bit SID + SRH"]
        B3["sr-mpls<br/>MPLS over GRE"]
        E --> B1
        E --> B2
        E --> B3
    end

    subgraph Obs["带外可观测性与 AI 运维"]
        M["HTTP/1.1 API<br/>/metrics, /v1/graph, /v1/geomap,<br/>/v1/paths, /v1/events, /healthz"]
        V["VictoriaLogs 上报器<br/>有界异步 mpsc(128)"]
        R["veerctl (只读)<br/>heuristic / local-claude"]
        PG["PolicyGuard (默认关闭)<br/>回环 + >=32 B 令牌 + dry-run"]
        M --> R
        PG --> H
    end

    H -->|"AF_NETLINK"| Data
    Control --> M
    H --> V
```

## 遥测与规范固定（`veer-probe`）

每条邻接使用每节点 BLAKE3 派生密钥运行认证 UDP 探针（`probe_port = 52010`），并执行防重放与 `boot_epoch` 校验。

- **有向指标**：每个节点测量入向有向时延、EWMA 基线、抖动、短/长窗口丢包率、二分法路径 MTU，以及通过 netlink `IFLA_STATS64` 获取的剩余带宽。
- **规范固定（Gauge Fixing）**：相邻链路观测值求解各节点相对时钟偏移势函数，在消除时钟偏差的同时完整保留真实非对称差异（`A->B` vs `B->A`）。检测到时钟跳变时自动重置 `boot_epoch` 并清空滤波器。
- **LSA 泛洪**：认证的 `EdgeLsaPacket` 沿点对点邻接泛洪（TTL 递减），仅在 `UP -> DOWN` 跳变时按对端指数退避发送紧急 LSA。

## 本地 CSPF 与 TE Color（`veer-cspf`）

求解器仅消费有向图并输出与数据面无关的 `AbstractPath`（`Vec<NodeId>` 及代价、RTT、瓶颈带宽与已验证 MTU）。

| Color | 优化目标 | 算法 | 典型场景 |
| :--- | :--- | :--- | :--- |
| **10** | `min-latency` | 基于单向时延的有界跳数有向 Bellman-Ford（支持高丢包与负环软回退） | 交互式、语音、时延敏感流量 |
| **20** | `widest-path` | 两阶段精确最宽路径（先最大化瓶颈带宽，再以最小时延打破平局） | 大吞吐传输（跨区域云 DRG 中位数 `1789.38 Mbps` vs 裸 DRG GRE `1733.78 Mbps`） |
| **30** | `disjoint-pair` | Bhandari/Suurballe 节点分离主备路径对（无解时回退无向边分离） | 对丢包敏感的关键业务，配合 `20 ms / 80 ms` S-BFD |

### 切换时间契约与 2PC 防震荡

- **非故障优化**：通过 EWMA 平滑（`alpha = 0.2`）、`confirm_ticks = 3`、迟滞阈值（`hysteresis_abs_ms`、`hysteresis_rtt_pct`）以及逐级指数衰减的保持期（hold-down），在持续单向时延变化后目标 **`≤ 25 s`** 切换，避免抖动引发震荡。`v0.8.1` 之后的版本中，丢包远超上限的路径可提前跳出保持期（`loss_constraint_escape`，每个 `max_hold_s` 最多一次）。
- **故障倒换**：本地链路 down、带 `LINK_DOWN` 标志的紧急 LSA 以及 Color 30 S-BFD 超时会立即绕过保持期、迟滞与负环冻结。实测静默端到端黑洞下 Color 30 S-BFD 倒换 **`p95 = 280.51 ms`**，恢复保持期 **`10 s`**。当其他位置的负环可限定到已知节点集合时，重新计算的倒换路径先在剔除这些节点后按真实单向时延求解；仅当无路径，或保护、丢包门限、带宽结果更弱时，才回退到每跳单位代价的全图。非倒换场景下，未被冻结的 Color 30 策略仍从剔除节点后的图中取主路径，缺失或超出丢包上限的备份路径则从全图补齐；仍然有效的原备份路径不会仅因代价而被这样补出的路径替换。当 `min-latency` 只能按单位代价求解时，先只使用 `max_loss_ratio` 以内的边（即使路径更长），仅当跳数上限内没有这样的路径时才放宽该门限。
- **两阶段提交（2PC）**：`propose()` 绝不修改活跃状态；仅当 `install_route()` 与 `verify_route()` 均成功后才调用 `commit_install()`。每 `10 s` 的周期性内核审计会自动修复漂移的 `proto 199` 路由。

## 可插拔数据面后端（`veer-dataplane`）

所有后端实现 `trait DataplaneBackend`，通过直接 `AF_NETLINK` `NETLINK_ROUTE` 在 `netns: srv6-lab`（`proto 199`）内管理路由。

| 后端 ID | 封装编码 | 额外开销 | 说明 |
| :--- | :--- | :--- | :--- |
| `srv6-usid` *（默认）* | SRv6 NEXT-C-SID + `encap.red`，单或双容器 | 5 个节点跳以内 `40 B`（无 SRH）；6–11 跳 `64 B`（精简 SRH） | `lblen 32 nflen 16` 每容器 6 槽位；单容器容纳 5 个节点跳 + 1 个功能号 `0xD000..0xFFFF`。仅当所有存活节点都以 `veer/v3` 运行在 Linux `6.12` LTS 或 `7.0` 上且 `usid_max_containers = 2`（默认）时使用双容器，否则最多 5 跳。云/DRG 兼容性最佳。 |
| `srv6-full` | 完整 128-bit SID + SRH（RFC 8754 / 8986） | `40 B + 8 B + 16 B × N` | 支持 `service_chain_sids`（最多 4 个额外 SID）并自动重算 MTU。 |
| `sr-mpls` | SR-MPLS over GRE（`mpls_router` / `mpls_iptunnel`） | 标签栈 + GRE | 显式配置 `mpls_neighbors`、`mpls_adj_labels` 与 `mpls_node_labels`（标签范围 `16..=1048575`）。 |

- **MTU 显式补偿**：`seg6` 路由按 `route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom` 显式写入，不依赖 `dev sr0` 的隐式 PMTUD。
- **SID 段保护**：通过高优先级规则 `ip -6 rule pref 100 to <SID_BLOCK>/32 lookup main` 防止外层查表被 `skb->mark` 劫持。

## eBPF 数据面增强（`ebpf/`、`crates/veer-ebpf`）

- **TCX 入向分类器（`te_tc_classifier.bpf.c`）**：通过 TCX 挂载在 `veth-te`，按固定优先级匹配：`flow_rules` → `dscp_map` → `lpm_rules_v4` → `default_color`。对 IPv4 分片跳过 `flow_rules`，并对租户发出的 SRv6 SRH、SID 段与探针端口（`52010`/`52030`）执行丢弃（`TC_ACT_SHOT`）。`v0.8.1` 之后的版本中，所有分片仍跳过 `flow_rules`，但发往探针端口或 S-BFD 端口的 UDP 首个分片会被丢弃；内核摘掉一层 VLAN 标签后帧内仍带标签（叠加标签）的帧，长度不足以容纳其 IPv4 或 IPv6 头的帧，以及 UDP 头不完整的 IPv4 UDP 报文（未分片或首个分片），同样丢弃。租户发出的隧道报文（IPIP、IPv6-in-IP、GRE、L2TP、MPLS-in-IP）同样丢弃：默认全部丢弃；设为 `tenant_tunnels = "drop-local"` 时只丢弃发往本节点、邻居已配置的传输或 MPLS 网关地址、组播、广播或 `0.0.0.0`的。`v0.8.1` 之后的版本中，按 SID 段丢弃的目标由配置驱动的 IPv6 SID 前缀 LPM map 决定；map 提交前与 `v0.8.1` 相同，只拦截两个默认段 `fd7e:7e00::/32` 与 `fd7e:7e0f::/32`。
- **热更新与 ABI 安全**：`veerctl ebpf` 直接以纯 Rust 调用 `SYS_bpf`，访问前强制通过 `BPF_OBJ_GET_INFO_BY_FD` 校验 map 的 `type`、`key_size` 与 `value_size`。热更新耗时 `12.067 ms`、`0%` 丢包；BPF map 总 `bytes_memlock` 为 `71.6 KiB`（`2 vCPU`）/ `233.3 KiB`（`40 vCPU`）。
- **实验性 `End.BPF`（`te_end_bpf.bpf.c`）**：基于 `SEG6_LOCAL_ACTION_END_T`（`table=254`），helper 成功后返回 `BPF_REDIRECT`，不使用 `bpf_skb_pull_data`。
- **Multi-VRF 与服务链**：支持 `vrf-c20`（`table 120`，功能号 `0xD020`）与 `vrf-sc`（`table 150`，`End.T 0xD050`）。

## 可观测性、只读 RCA 与有界写护栏

- **可观测性开销**：4 节点实时 Prometheus 序列总数 `789`（预算 `< 2000`），带外抓取带宽 `30.06 kbps`（预算 `< 100 kbps`）。`EventShipperHandle` 使用有界通道 `mpsc::channel(128)`、`try_send` 非阻塞投递与 `2 s` HTTP 超时，同时写入本地轮转 JSONL 与 VictoriaLogs。
- **只读 LLM RCA（`crates/veerctl`）**：在去泄漏 12 例混沌测试集（剥离 `case_id`、`node_name` 与策略名，直读原始匿名边/节点/事件）上，确定性 `heuristic` 得 **`12/12`（`100.0%`）**，加固隔离的 `local-claude` 得 **`11/12`（`91.7%`）**。LLM 输出绝不直接驱动路由变更。
- **有界写护栏（`policy_guard.rs`）**：默认 `agent_write_enabled = false`（严格只读）。启用时 `AgentConfig::validate` 强制 `metrics_bind` 为回环地址且 `api_write_token` 长度 `≥ 32 B`；每次写入均需 Bearer 认证、`#[serde(deny_unknown_fields)]`、硬数值边界、无控制字符 `reason`、两步 dry-run/commit（单次有效 BLAKE3 `dry_run_token`）、commit 前通道 permit 预留、单调时钟限流与审计日志。

## 延伸阅读

- [快速上手与配置参考](quickstart.md)
- [运维手册与原子回滚](runbook.md)
