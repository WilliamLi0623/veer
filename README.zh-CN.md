[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

<p align="center">
  <img src="docs/assets/veer-banner.svg" alt="veer" width="680">
</p>

<p align="center">
  <b>看清是去程还是回程变慢了——并且只给慢的那个方向改道。</b>
</p>

<p align="center">
  <a href="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml"><img src="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/WilliamLi0623/veer/releases"><img src="https://img.shields.io/github/v/release/WilliamLi0623/veer" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/linux-%E2%89%A5%206.12-informational" alt="Linux">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-lightgrey" alt="Arch">
</p>

**veer** 是一个用纯 Rust 编写的小巧 Linux 守护进程：感知节点之间**每个方向**的时延、丢包与带宽变化，在头端本地算路，并直接写入 Linux 原生 Segment Routing 数据面（SRv6 或 SR-MPLS）。

无需 PTP / GPS 时钟同步，无需集中式 SDN 控制器，无需 DPDK。单个 `~1.66 MiB`（`x86_64`）/ `~1.39 MiB`（`aarch64`）静态二进制，运行内存仅 `~1.5 MB`。

> **状态：早期版本（`v0.1`）。** 已在 3 个云区域的 4 节点实验网上完成 7 天浸泡与 8 场景混沌演练，尚未用于生产环境。`1.0` 前配置与 CLI 可能调整。当前二进制暂名 `te-agent` / `te-ebpf-ctl`，计划在 `v0.2` 统一切换为 `veerd` / `veerctl`（见 [ADR-004](DECISIONS.md)）。

## 为什么做它

`ping` 只测往返时延（RTT）。当 RTT 从 `40 ms` 涨到 `120 ms` 时，你看不出是 `A → B` 还是 `B → A` 出了问题——OSPF、IS-IS 以及基于 RTT 的路由协议也看不出来，因为它们把每条链路压成了一个数。

在跨区域和多云链路上，去程和回程常常走不同路径、各自独立劣化。**veer** 把这个数字拆开：

```text
            正常时        仅 B → A 增加 +80 ms 后
A → B       20 ms         20 ms     ✓ 保留直连路径
B → A       20 ms        100 ms     ✗ 仅将 B → A 改走中继 C（~30 ms）
ping RTT    40 ms        120 ms     ← 平时只能看到的往返总和
```

## 60 秒单机体验（不需要多台云主机）

```bash
git clone https://github.com/WilliamLi0623/veer && cd veer
cargo build --release -p te-agent
sudo ./demo/run.sh        # 自动创建 3 个隔离 netns，仅给 B → A 加 +80 ms
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="sudo ./demo/run.sh 在 Linux 7.0.14 上的真实终端输出">
</p>

需要 **Linux `>= 6.12`** 并启用 SRv6 `next-csid`（**Debian 13**、**Fedora 41+**、**Arch Linux** 开箱即用；**Ubuntu 24.04** 默认 `6.8` 内核，需先装 `linux-generic-hwe-24.04`）。macOS / Windows 用户可使用 [`demo/lima.yaml`](demo/lima.yaml)。详见 [`demo/README.md`](demo/README.md)。

## 工作原理

```mermaid
flowchart LR
  subgraph A["节点 A — veer"]
    P["带内探针<br/>(BLAKE3 认证)"] --> E["分方向指标<br/>时延 · 抖动 · 丢包 · 带宽"]
    E --> F["签名链路状态泛洪"]
    F --> C["头端本地 CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid · srv6-full · sr-mpls"| K[("Linux 内核<br/>seg6 / mpls 路由<br/>+ TCX eBPF 分类器")]
  A <-. 探针 .-> B["节点 B — veer"]
  A <-. 探针 .-> R["中继 C — veer"]
```

1. **测量**：节点间通过带内认证 UDP 探针实时追踪各方向的时延变化、抖动、丢包、路径 MTU 与接口 RX 速率。
2. **泛洪**：以签名的链路状态通告（LSA）在点对点邻接间分发各方向指标。
3. **算路**：每个头端在本地按 3 种策略（Color）计算路径：
   - **10 · `min-latency`**：基于单向时延的有向 Bellman-Ford（含丢包与负环软回退）
   - **20 · `widest-path`**：两阶段最宽路径（最大化瓶颈带宽，相同时取最小时延）
   - **30 · `disjoint-pair`**：Bhandari/Suurballe 节点分离主备对，配合 `20 ms` BLAKE3-MAC S-BFD 保活
4. **下发**：通过 `AF_NETLINK` 两阶段提交（`propose → install → verify → commit`）写入内核路由；TCX eBPF 分类器按 `五元组 → DSCP → 前缀 → 默认` 分配 Color，支持无丢包热更新。

## veer 测量什么，以及不能测什么

在没有同步时钟（PTP/GPS）的前提下，**绝对单向时延在数学上不可观测**：时钟偏置与静态路径不对称会产生完全相同的时间戳。**veer** 显式锚定到一个滚动下包络基线，并假设空闲基线在同一对双向链路上是对称的：

| 指标 | 获取方式 | 可信用途 |
| :--- | :--- | :--- |
| **`A→B` 与 `B→A` 时延变化** | 相对滚动基线直接测量 | ✅ 判断*哪个方向*变慢了、慢了多少 |
| **绝对单向时延** | 基于基线锚定的规范估计 | ⚠️ 精度取决于空闲基线是否对称 |
| **RTT** | 独立 4 时间戳回显 | ✅ 对上述估计的非循环交叉校验 |
| **丢包与抖动** | 分方向序列号与 RFC 3550 抖动 | ✅ 直接观测 |
| **剩余带宽** | 配置带宽减去 netlink `IFLA_STATS64` RX | ⚠️ 近似估算（Color 20 默认关闭防自激） |

完整推导、失效边界与 *“为什么不直接用 STAMP / TWAMP？”* 见 **[docs/measurement.md](docs/measurement.md)**（英文）。

## 与常用网络工具的关系

**veer** 是一个**方向感知流量工程层**，不是完整的路由套件；它运行在独立网络命名空间里，与现有组件共存。

| 工具 | 主要用途 | 分方向时延感知？ | 与 veer 的关系 |
| :--- | :--- | :--- | :--- |
| **FRR** (`pathd` / PCEP) | 完整路由套件；SR-TE 通常配合 PCE | 使用 IGP/TE 度量 | 保留用于 BGP/IGP；veer 补充实测方向选路 |
| **BIRD** | BGP / OSPF / Babel 守护进程 | 否 | 共存；veer 使用独立协议号管理自有路由 |
| **babeld** (Babel-RTT) | 基于 RTT 的 Mesh 路由 | 仅往返 RTT | 理念最接近；veer 拆分双向并用 SR 选路 |
| **VPP** | 用户态 DPDK 向量数据面 | 不适用（数据面） | veer 直接用原生内核，无需独占核或 DPDK |
| **Cilium** | Kubernetes 网络与 eBPF 策略 | 不适用 | 场景不同（集群内 vs 跨站点 WAN/Overlay） |
| **Tailscale / WireGuard** | 加密组网与穿透 | 选可达路径 | 互补；已验证同机隔离共存 |

> 说明：**veer** 不能改变运营商公网的回程路由，只在你自己控制的多个节点/中继之间选路（至少需要 3 个节点）。

## 核心特性

- **3 种可插拔内核后端**（统一 `trait DataplaneBackend`）：
  - `srv6-usid` *（默认）*：NEXT-C-SID + `encap.red`（固定 `40 B` 开销、无 SRH，云厂商/DRG 兼容性最佳）
  - `srv6-full`：128-bit SID + SRH（RFC 8754 / 8986），支持服务链与自动 MTU 重算
  - `sr-mpls`：SR-MPLS over GRE（显式邻居与标签校验）
- **3 种 TE Color 与 2PC 防抖**：本地链路断开 **`5 ms`**、中间链路紧急 LSA **`20 ms`**、隔离 4-netns E2E S-BFD **`174 ms`**（共享 socket `176 ms`），跨洋实验网（RTT ~170 ms）实测 `p95 ≈ 280.5 ms`（[耗时拆解](docs/benchmarks.md#4-color-30-failover-breakdown)）
- **eBPF/TCX 分类器**：规则热更新 `~12 ms`（`0%` 丢包）；纯 Rust `SYS_bpf` + `BPF_OBJ_GET_INFO_BY_FD` ABI 校验；租户 SRv6 SRH/控制端口丢弃；实验性 `End.BPF`
- **极小静态体积**：静态 `musl` 二进制 `~1.66 MiB`（`x86_64`）/ `~1.39 MiB`（`aarch64`；热路径 crate 开启 `opt-level = 3`，纯 `"s"` 约 `1.25 MB`），线上 RSS `~1.5 MB`，`40 vCPU` TC BPF map `152.3 KiB`（`-34.1%`），用户态零 C 依赖（`ebpf/*.bpf.c` 为内核 uAPI C）
- **安全回滚**：`te-agent --rollback` 原子清理全部由 veer 安装的路由与规则
- **可观测性**：Prometheus 指标（4 节点 `789` 条序列，15 s 抓取约 `~30 kbps`）、3 条防疲劳告警、Grafana Geomap 仪表盘、VictoriaLogs 事件上报
- **跨发行版打包**：`deb` / `rpm` / `apk` / `archlinux`（`amd64` 与 `arm64`），含 SELinux 说明

## 安装与构建

```bash
# 签名 APT 软件源（Debian / Ubuntu）
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc | sudo tee /etc/apt/keyrings/veer.asc >/dev/null
printf 'Types: deb\nURIs: https://williamli0623.github.io/veer/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/veer.asc\n' | sudo tee /etc/apt/sources.list.d/veer.sources >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# 或安装本地 Release 包
sudo apt install ./veer_*.deb
# Fedora / RHEL / AlmaLinux / Rocky
sudo dnf install ./veer-*.rpm
# Alpine
sudo apk add --allow-untrusted ./veer_*.apk
# Arch Linux
sudo pacman -U ./veer-*.pkg.tar.zst

# 或从源码编译静态 musl 二进制
cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
make -C ebpf   # 需在 Linux 主机安装 clang + libbpf-dev
```

多节点部署见 **[docs/i18n/zh-CN/quickstart.md](docs/i18n/zh-CN/quickstart.md)**；运维与原子回滚见 **[docs/i18n/zh-CN/runbook.md](docs/i18n/zh-CN/runbook.md)**。

## 基准测试说明

实验服务器**没有物理 10GbE 网卡**。仓库中的所有吞吐与转发数据均来自单机闭环 `veth` 线束或单核 CPU 微基准，**不是**物理线速或 RFC 2544 NDR/PDR 结果。完整方法、分核占用与局限说明见 **[docs/benchmarks.md](docs/benchmarks.md)**（英文）。

## 文档导航

- [交互式官网与模拟器](https://williamli0623.github.io/veer/) · [多发行版签名包源](https://williamli0623.github.io/veer/packages/)
- [测量模型与规范固定（英文）](docs/measurement.md)
- [Flex-Algo（RFC 9350）与非对称 TI-LFA（`v0.1` 库/CLI 范围，英文）](docs/flex-algo-tilfa.md)
- [基准测试与切换耗时拆解（英文）](docs/benchmarks.md)
- [架构详解](docs/i18n/zh-CN/architecture.md) · [快速上手与配置](docs/i18n/zh-CN/quickstart.md) · [运维手册](docs/i18n/zh-CN/runbook.md)
- [架构决策全文（`DECISIONS.md`）](DECISIONS.md)
- [打包配置](packaging/nfpm.yaml) · [SELinux](packaging/selinux/README.md) · [Grafana Geomap](deploy/grafana/veer-geomap.json) · [告警规则](deploy/observability/te-alerts.yml)
- 可选组件（默认关闭）：[只读 RCA 辅助工具 `te-rca`（英文）](docs/optional/te-rca.md)
- [参与贡献](CONTRIBUTING.md) · [安全策略](SECURITY.md)

## 开发方式说明

本项目的架构评审、测试设计与代码审计过程使用了 LLM 辅助。所有公开的性能、切换与正确性数据均来自仓库内可复现脚本与单元测试，`cargo test --workspace` 与 `cargo clippy --workspace --all-targets -- -D warnings` 全部通过。

## 开源许可

双许可 **`MIT OR Apache-2.0`**。洁净室自研，仅借鉴 `zebra-rs`、`cradle-rs`、`swgp-go` 的架构思路（未拷贝任何 AGPL 代码）。
