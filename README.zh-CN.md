[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

# veer

可插拔、轻量的纯 Rust Linux 内核**非对称 Segment Routing 流量工程**守护进程（`MIT OR Apache-2.0`，洁净室自研）。

通过带内认证探针与规范固定（gauge fixing）LSA 泛洪实测**真实单向非对称时延、抖动、丢包与剩余带宽**，在头端本地运行 3 种 Color 的 CSPF 算路，并通过统一抽象 `trait DataplaneBackend` 下发 Linux 内核数据面。

## 核心能力与实测开销

- **3 种可插拔内核数据面后端**（`trait DataplaneBackend`，与 CSPF 完全解耦）：
  - `srv6-usid` *（默认）*：SRv6 NEXT-C-SID + `encap.red` 单载体（固定 `40 B` 开销、无 SRH；跨区域云 DRG Color 20 吞吐中位数 `1789.38 Mbps` vs 裸 GRE `1733.78 Mbps`，满足 `≥ 90%`）。
  - `srv6-full`：完整 128-bit SID + SRH（RFC 8754 / 8986），支持 `service_chain_sids` 服务链与自动 MTU 重算。
  - `sr-mpls`：SR-MPLS over GRE（`mpls_router` / `mpls_iptunnel`），支持显式 `mpls_neighbors` 与标签校验。
- **3 种 TE Color**：
  - **Color 10 (`min-latency`)**：基于单向时延的有界跳数有向 Bellman-Ford，支持高丢包与负环软回退。
  - **Color 20 (`widest-path`)**：两阶段精确最宽路径（最大化瓶颈带宽，相同时取最小时延）。
  - **Color 30 (`disjoint-pair`)**：Bhandari/Suurballe 节点分离主备路径对，配合 **`20 ms / 80 ms` BLAKE3-MAC S-BFD 保活**（静默端到端黑洞切换 `p95 = 280.51 ms`，`10 s` 恢复保持期）。
- **eBPF 数据面增强（`ebpf/`、`crates/te-ebpf`）**：
  - `veth-te` TCX 入向分类器（优先级 `flow_rules` → `dscp_map` → `lpm_rules_v4` → 默认），IPv4 分片安全、租户 SRv6/控制面丢弃（`TC_ACT_SHOT`），热更新耗时 **`12.067 ms`（`0%` 丢包）**，纯 Rust `SYS_bpf` 调用前执行 `BPF_OBJ_GET_INFO_BY_FD` ABI 校验。
  - 实验性 `End.BPF`（`SEG6_LOCAL_ACTION_END_T`，`BPF_REDIRECT`，无 `bpf_skb_pull_data`）、Multi-VRF（`vrf-c20`）与服务链（`vrf-sc`，`table 150`）。
- **极小静态资源占用**（静态 `musl`，零 C 依赖，`Threads=1`）：
  - `te-agent`：**`1.245 MB`**（`x86_64`）/ **`1.057 MB`**（`aarch64`），线上 RSS **`1.39–1.62 MB`**（`MemoryHigh=24M`、`MemoryMax=30M`）。
  - `te-ebpf-ctl`：**`0.401 MB`**（`x86_64`）/ **`0.358 MB`**（`aarch64`）。
  - BPF map 总 `bytes_memlock`：**`71.6 KiB`**（`2 vCPU`）/ **`233.3 KiB`**（`40 vCPU`）。
  - 4 节点 Prometheus 序列总数：**`789`**（预算 `< 2000`）；带外 15 s 抓取带宽：**`30.06 kbps`**（预算 `< 100 kbps`）。
- **AI 运维与护栏（`crates/te-rca`、`policy_guard.rs`）**：
  - **只读 RCA**：在去泄漏的 12 例混沌测试集上，确定性 `heuristic` 得 **`12/12`**，加固隔离的 `local-claude` 得 **`11/12`**。
  - **有界写护栏**：生产默认 `agent_write_enabled = false`（完全只读）；启用时强制回环监听、`≥ 32 B` Bearer 令牌、字段白名单、硬数值边界与两步 dry-run/commit（`12/12` 精确对抗拒绝）。

## 核心文档

- [系统架构详解](docs/i18n/zh-CN/architecture.md)
- [快速上手与配置参考](docs/i18n/zh-CN/quickstart.md)
- [运维手册与原子回滚](docs/i18n/zh-CN/runbook.md)
- [架构决策摘要（ADR-001 至 ADR-005）](docs/i18n/zh-CN/decisions.md)
- [参与贡献](CONTRIBUTING.md)
- [安全策略](SECURITY.md)

## 快速构建

```bash
# 运行工作区全部单元测试
cargo test --workspace

# 交叉编译静态 musl 二进制
cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf -p te-rca
cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf

# 编译 eBPF 目标文件
make -C ebpf

# 原子回滚所有 proto 199 路由与规则
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
```

## 相关资源

- **架构决策全文**：[`DECISIONS.md`](DECISIONS.md)
- **Grafana Geomap 仪表盘**：[`deploy/grafana/sr-asymmetric-te-geomap.json`](deploy/grafana/sr-asymmetric-te-geomap.json)
- **告警规则（3 条防疲劳告警）**：[`deploy/observability/te-alerts.yml`](deploy/observability/te-alerts.yml)
- **跨发行版安装包（`deb` / `rpm` / `apk` / `archlinux`，`amd64` 与 `arm64`）**：[`packaging/nfpm.yaml`](packaging/nfpm.yaml) 与 [`packaging/selinux/README.md`](packaging/selinux/README.md)

## 隔离与安全

所有转发、探针、eBPF 钩子与路由严格隔离在 `netns: srv6-lab` 内并使用自定义未分配协议 `proto 199`，不修改宿主路由、现有网络命名空间、Tailscale 或 `net.netfilter.nf_hooks_lwtunnel`（保持为 `0`）。仓库不包含任何真实公网 IP、Tailscale IP、私钥或 PSK。

## 开源许可

双许可 **`MIT OR Apache-2.0`**。仅借鉴 `zebra-rs`、`cradle-rs`、`swgp-go` 的架构思路（洁净室实现，未拷贝任何 AGPL 代码）。
