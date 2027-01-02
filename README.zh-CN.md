[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

<p align="center">
  <img src="docs/assets/veer-banner.svg" alt="veer" width="680">
</p>

<p align="center">
  <b>看清是哪个方向变慢了，并且只给慢的那个方向改道。</b>
</p>

<p align="center">
  <a href="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml"><img src="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/WilliamLi0623/veer/releases"><img src="https://img.shields.io/github/v/release/WilliamLi0623/veer" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/linux-%E2%89%A5%206.12-informational" alt="Linux">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-lightgrey" alt="Arch">
</p>

**veer** 是一个用纯 Rust 编写的小巧 Linux 守护进程：感知节点之间**每个方向**的时延、丢包与带宽变化，在头端本地算路，并直接写入 Linux 原生 Segment Routing 数据面（SRv6 或 SR-MPLS）。

无需 PTP / GPS 时钟同步，无需集中式 SDN 控制器，无需 DPDK。构建为两个静态 `musl` 二进制：`veerd`（`~3.17 MiB` `x86_64` / `~2.50 MiB` `aarch64`）与 `veerctl`（`~1.75 MiB` `x86_64` / `~1.43 MiB` `aarch64`），并提供兼容符号链接（`te-agent`、`te-probe`、`te-ebpf-ctl`、`te-rca`）。

## 为什么做它

`ping` 只测往返时延（RTT）。当 RTT 从 `40 ms` 涨到 `120 ms` 时，看不出是 `A -> B` 还是 `B -> A` 出了问题；对称 RTT 度量（如 Babel-RTT / RFC 9616，或在无 PTP 时将往返除以 2 的默认双向 SR-PM）同样会把两个方向压成一个数。RFC 8570 虽支持在 IS-IS/OSPF 中通告单向时延，但在厂商路由器上测量单向时延通常仍依赖 PTP 或硬件时间戳。

在跨区域和多云链路上，去程和回程常常走不同路径、各自独立劣化。**veer** 按方向拆开路径比较：

```text
            正常时        仅 B -> A 增加 +80 ms 后
A -> B      20 ms         20 ms     保留直连路径
B -> A      20 ms        100 ms     仅将 B -> A 改走中继 C（~30 ms）
underlay    40 ms        120 ms     底层 ping 看到的往返总和
VRF SRv6    40 ms         50 ms     改道后的实测 VRF 往返（20 + 30）
```

## 60 秒单机体验（不需要多台云主机）

```bash
git clone https://github.com/WilliamLi0623/veer && cd veer
cargo build --release -p veerd
sudo ./demo/run.sh        # 自动创建 3 个隔离 netns，仅给 B -> A 加 +80 ms
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="sudo ./demo/run.sh 在 Linux 7.0 上的真实终端输出">
</p>

需要 **Linux `>= 6.12`** 并启用 SRv6 `next-csid`（**Debian 13**、**Ubuntu 26.04 LTS**、**Rocky Linux 10**、**Fedora 45**、**openSUSE Leap 16.0** 与 **Arch Linux** 开箱即用；较旧的 **Ubuntu 24.04** 默认 `6.8` 内核，需先装 `linux-generic-hwe-24.04`）。macOS / Windows 用户可使用 [`demo/lima.yaml`](demo/lima.yaml)。详见 [`demo/README.md`](demo/README.md)。

## 工作原理

```mermaid
flowchart LR
  subgraph A["节点 A - veer"]
    P["带内探针<br/>(BLAKE3 PSK MAC)"] --> E["分方向指标<br/>时延, 抖动, 丢包, 带宽"]
    E --> F["共享 PSK MAC 认证<br/>链路状态泛洪"]
    F --> C["头端本地 CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid, srv6-full, sr-mpls"| K[("Linux 内核<br/>seg6 / mpls 路由<br/>+ TCX eBPF 分类器")]
  A <-. 探针 .-> B["节点 B - veer"]
  A <-. 探针 .-> R["中继 C - veer"]
```

1. **测量**：节点间通过 BLAKE3-MAC 认证 UDP 探针实时追踪各方向的时延变化、抖动、丢包、路径 MTU 与接口 RX 速率。
2. **泛洪**：以共享 PSK 派生的 MAC 认证链路状态通告（LSA），在点对点邻接间分发各方向指标（任何持有集群 PSK 的节点均可发起 LSA；每节点派生密钥与 `boot_epoch` 用于防重放）。
3. **算路**：每个头端在本地按 3 种策略（Color）计算路径：
   - **10 `min-latency`**：基于单向时延的有向 Bellman-Ford（含丢包与负环软回退）
   - **20 `widest-path`**：两阶段最宽路径（最大化瓶颈带宽，相同时取最小时延）
   - **30 `disjoint-pair`**：Bhandari/Suurballe 节点分离主备对，配合 `20 ms` BLAKE3-MAC S-BFD 保活
4. **下发**：通过 `AF_NETLINK` 执行 `propose -> netlink install -> netlink readback verify -> in-memory commit`（配合每 10 s 内核对账巡检）；TCX eBPF 分类器由 `scripts/ebpf/attach-ebpf.sh` 调用 `bpftool` 加载挂载，`veerd` / `veerctl` 使用纯 Rust `SYS_bpf` 做 `BPF_OBJ_GET_INFO_BY_FD` ABI 校验、热更新 map 规则（`五元组 -> DSCP -> 前缀 -> 默认`）、按配置驱动的 IPv6 SID 前缀过滤（`v0.8.1` 之后的版本；`v0.8.1` 的目的地址过滤仅覆盖两个默认 SID 段 `fd7e:7e00::/32` 与 `fd7e:7e0f::/32`），以及读取 per-CPU 计数。

## veer 测量什么，以及不能测什么

在没有同步时钟（PTP/GPS）的前提下，**绝对单向时延在数学上不可观测**：时钟偏置与静态路径不对称会产生完全相同的时间戳。**veer** 严格区分「与时钟无关的量」和「依赖滚动下包络基线的读数」：

| 指标 | 获取方式 | 可信用途 |
| :--- | :--- | :--- |
| **同起止点路径时延差** | 节点势能在路径两端抵消 | 选路（严格与时钟无关，永久静态不对称下同样准确） |
| **有向环路时延和** | 势能在闭环内抵消 | 一致性校验与负环检测 |
| **显示的 `A->B` / `B->A` 变化量** | RTT 门控 `(offset, drift)` 规范模型 + 24 小时精确时间戳基线 | 合成时钟回归测试中持续台阶下稳态最大误差 `<= 2.2 ms`；带显式 `attribution_valid` 有效期（脱离安静锚点超过 `1 h` 标记过期）与 `gauge_inconsistency_ms` 告警（`cargo run --release -p veer-clock-harness -- --assert`） |
| **绝对单向时延** | 基于基线锚定的规范估计 | 精度取决于空闲基线是否对称 |
| **RTT** | 独立 4 时间戳回显 | 对上述估计的非循环交叉校验 |
| **丢包与抖动** | 分方向序列号与 RFC 3550 抖动 | 直接观测 |
| **剩余带宽** | 配置带宽减去 netlink `IFLA_STATS64` RX | 近似估算（Color 20 默认关闭防自激） |

完整推导、失效边界与 *“为什么不直接用 STAMP / TWAMP？”* 见 **[docs/measurement.md](docs/measurement.md)**（英文）。

## 先例与贡献定位

「同起止点路径间时钟偏置抵消」这一核心性质本身已有先例：见 [`KusakabeShi/EtherGuard-VPN`](https://github.com/KusakabeShi/EtherGuard-VPN)（MIT）与 Tango（HotNets 2022 / NSDI 2024），下包络线去漂移源自 Moon、Skelly、Towsley（1998）。**veer** 的工作是把这一已知性质接到无控制器共享 PSK 链路状态泛洪、头端分方向 CSPF 和 Linux 原生 SRv6/SR-MPLS 数据面上。

## 运行前提说明

- **netns 白名单与防冒名校验**：配置校验要求 `probe.netns` 匹配 `srv6-lab*`、`te<数字>` 或显式列在 `allowed_custom_netns` 中的非保留名（始终拒绝 `default`/`host`/`root`/`init`/`prod*`），并校验 `NSFS_MAGIC` 与 `/proc/1/ns/net`、`/proc/self/ns/net` 的 `(st_dev, st_ino)` 拦截 bind-mount 冒名。
- **底层拓扑需预置**：`veerd` 只负责下发头端 TE 路由/策略规则（及可选 WireGuard 对端 endpoint）；底层隧道（`wg-*` / `gre`）、`sr0`、VRF 与本地 SID 端点需预先创建。`scripts/lab/setup-node.sh` 是面向 4 节点实验拓扑的参考脚本，不是通用集群安装器。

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
  - `srv6-usid` *（默认）*：NEXT-C-SID + `encap.red`；5 个节点跳以内开销 `40 B`、无 SRH；仅当所有存活节点都以 `veer/v3` 运行在 Linux `6.12` LTS 或 `7.0` 上且 `usid_max_containers = 2`（默认）时，6–11 跳使用双容器加精简 SRH（`64 B`）；云厂商/DRG 兼容性最佳
  - `srv6-full`：128-bit SID + SRH（RFC 8754 / 8986），支持服务链与自动 MTU 重算
  - `sr-mpls`：SR-MPLS over GRE（显式邻居与标签校验）
- **无需公网或业务 IPv6**：`srv6-usid` 在纯 IPv4 WireGuard/GRE 隧道内封装私有 ULA SID，业务流量也可为纯 IPv4；内核禁用 IPv6（`ipv6.disable=1`）时可切换至 `sr-mpls`（详见[无 IPv6 / 纯 IPv4 部署说明](docs/i18n/zh-CN/quickstart.md)）
- **Flex-Algo（RFC 9350 语义）、非对称 TI-LFA（Option A1）与内核 `wireguard.ko` NAT 穿透**：已接入 `veerd` 主循环并受配置与能力门禁保护，支持过期目标 Flex-Algo IPv6 路由自动撤回，并在 Linux `6.12 LTS` 与 `7.0` 双轨真实内核 T2 CI 中端到端自动验证（见 [`docs/flex-algo-tilfa.md`](docs/flex-algo-tilfa.md)）。当修复路径需要载体时，TI-LFA 不保护按 SID 寻址的流量（Flex L3 策略与 Flex L2 伪线；启用 `flex_vrf_table` 时未经验证）；direct-LFA 修复不受影响
- **3 种 TE Color 与防抖**：事件驱动 `RTMGRP_LINK`、紧急 LSA 与 `20 ms` S-BFD 保活，支持多路径 `SO_MARK` 反射回程（双向直连硬断下 Color 30 会等静默期间的备份探测有结果后再切换，并保持对 `v0.6.0` 节点的兼容）、S-BFD 事件中的可选时序字段（`proof_age_ms`、`evidence_wait_ms`、`install_ms`、`detection_ms`、`primary_replies_during_evidence_wait`）、固定基数的 `te_policy_switch_install_seconds` 与 `te_policy_switch_detection_seconds` 直方图，以及静默对端恢复听见时的日志行、failover 2PC notice 待确认时延后审计自愈、有界延迟就绪（late-arm）切换、备槽防抖、可选头端本地低容量软惩罚（Color 10/30 `low_capacity_penalty_ms`，常态避开低容量 Micro 中继、单向退化超阈值时仅绕行劣化方向）、候选集防抖（H20）与故障恢复后回切更短原路径（H22）、远超丢包上限的路径可受限地提前跳出保持期（`loss_constraint_escape`，`v0.8.2` 之后的版本）（作者报告的实验切换数据见 [`docs/benchmarks.md`](docs/benchmarks.md#4-color-30-failover-breakdown)；原始日志未入库）
- **eBPF/TCX 分类器与 Route C L2 封装器**：由 `scripts/ebpf/attach-ebpf.sh` 与 `scripts/ebpf/attach-l2pw.sh` 通过 `bpftool` 加载挂载；`te_tc_classifier.bpf.o` 支持 256 槽位用户态稳定分配的 OIF 计数（`oif_slot_by_ifindex` `BPF_F_RDONLY_PROG`，255 号溢出槽输出 `iface="other"`，同时向后兼容旧版 32 槽位 map）；纯 MIT `te_l2_pw.bpf.o` 实现定长 54 B / 78 B TCX 入向 L2 伪线封装；`veerd` / `veerctl` 通过纯 Rust `SYS_bpf` 执行 `BPF_OBJ_GET_INFO_BY_FD` ABI 校验、热更新规则 map 与读取 per-CPU 计数
- **极小静态体积**：`veerd` `~3.17 MiB`（`x86_64`）/ `~2.50 MiB`（`aarch64`），`veerctl` `~1.75 MiB`（`x86_64`）/ `~1.43 MiB`（`aarch64`），`current_thread` `tokio` 主循环配合独立阻塞 OS 线程（`veer-sbfd`、`veer-sbfd-refl`、`veer-nl-stats`、`veer-compute` 及离主循环 HTTP 渲染），用户态零 C 依赖（`ebpf/*.bpf.c` 为内核 uAPI C）
- **`veer/v3` 节点身份认证、Regime A 引擎与自适应探测（`v0.6.0+`）**：基于纯 Rust `ed25519-compact` 实现每节点 Ed25519 洪泛签名（先去重后验签 + 每入向邻居验签阻尼 + 64/s 每源限流）与 X25519+BLAKE3 点对点 MAC、管理员签名 `registry.toml`（支持 `SIGHUP` 热重载、原子持久化防回滚代次下限、吊销节点状态即时清理与 `legacy-v2` 角色隔离）、无中断 E3 协议纪元协商（`wire_epoch = "auto"`，在 `MX-N10` 中与 5 个真实 `v0.5.0` 进程联调通过）、可靠 `StructureLsa`/`MetricLsa` 拆分（Rule E5 只增不减刷新提示、每邻居确认水位线、16 帧重传配额与定向 CSNP 修复）、链路状态上限为 `256` 个远端源节点（`probe.max_nodes` 取值 `2..=256`；`veer/v3` 身份下不超过 `1024` 的值仍可加载，但已弃用且不增加 LSA 容量）、Johnson SPT-DAG Flex-Algo（`N = 1000, d = 10` 耗时 `15.08 ms` / 堆 `1.46 MiB`，仅为合成图上的纯计算基准、并非受支持的集群规模；支持可选粘性本地索引 `ua_alloc = "local-index"` 将 Flex 节点 ID 扩展至 `0xCFFF`）、默认开启的双容器 11 跳 `srv6-usid`（`usid_max_containers = 2` 默认启用、受全网 `CAP16_MULTI_CONTAINER` 门禁保护，双内核 Stage 0 9/9 PASS）、H17 几何自适应探测（`N = 32` 实测总 TX 降 `52.8%`，线束静默降 `86.7%`，含抖动退避、30 s 粘滞接收端请求与可选 `probe.adaptive_active_max_k`），自有隧道接口承载批量数据的链路保持基础节奏（`v0.8.2` 之后的版本），以及同 tick 清理陈旧负显示环路，避免 scoped freeze 残留)
- **硬 MTU 剪枝、Route B 指南与 Route C 原生 L2 E-Line（`v0.6.0+`）**：支持策略级 `min_path_mtu`（`1280..=9000`，绝不软降级，无解时上报 `PolicyMtuInfeasible` / `RouteMtuBelowIpv6Min`）与 Flex-Algo `min_link_mtu`（条件进入 FAD 摘要），配套分支划分一对多 Suurballe-Tarjan Color 30 求解（`1.72 ms` @ `N = 200, P = 100`）、偏移 BF + 双标签无回溯 DP、Route B L2-over-L3 部署指南（[`docs/l2-route-b.md`](docs/l2-route-b.md)）、冻结 L2 载体 Map ABI v1（[`docs/l2-abi-v1.md`](docs/l2-abi-v1.md)）以及可选 Route C 原生 SRv6 L2 E-Line（`[[l2_services]]`、`End.DX2`、follower 2PC、`CAP16_END_DX2` 能力门控、`GET /v1/l2`、双内核 T2 `scripts/test-l2-eline-netns.sh`；[`docs/l2-eline.md`](docs/l2-eline.md)）
- **控制面规模扩展、按需中继与流量预算估算（`v0.5.0+`）**：默认启用按需中继 `relay_mode = "demand"`（`relay_rho = 2`），单侧把全互联 LSA 中继副本从 `d^2` 降至 `d*(1+rho)`（保持 `PROTOCOL_VERSION = 2` 向下兼容，可随时通过 `relay_mode = "blind"` 即时回退）；配合去量化丢包阈值与指数发包退避（`lsa_min_interval_ms = 2000`）、单调静默窗口洪泛库回收、256 条恒定基数控制面/身份/S-BFD/PQ/eBPF/Gauge/L2 指标、`veerctl estimate [--adaptive-quiet-frac q]`，以及归档的 Linux `7.0.14` 规模基准（`v0.7.0` 8/8 全绿：`S-N50-demand-L0.5-v3-enforce` **`13.22 MiB`** `VmHWM` / **`1,066.2 kbps`** 较 `v0.6.0` 降 `29.0%`、`S-N100-d10-...-mc` **`349.8 kbps`** 降 `41.8%` / `10.92 MiB`、`S-N32-demand-L0-adaptive` **`222.8 kbps`**、`S-N10-wg-v3-pq` `100.1 kbps` / `5.36 MiB` / `100%` PQ 轮换成功、`MX-N10-v07` 稳态 `0` 拒收 / `0` `bad_sig`；另保留 `v0.6.0` 22/22 归档；见 [`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived)）
- **原生后量子 WireGuard PSK 轮换与 0 字节 PQ pair-MAC（`v0.7.0` 可选）**：基于纯 Rust 混合 `ML-KEM-768 + X25519`（`ml-kem = "=0.3.7"`，零 C 依赖，仅链接进 `veerd`），通过隔离 UDP `wg_pq_port = 52040`（`"VPQK"`，分片 `<= 1,232 B`）与 `NodeIdentity` + `VerifiedRegistry` 认证，执行 M1..M4 两阶段提交、单调 `tv_sec_frozen_135s` 防死锁阶梯、外部写入保护、`wg_pq_drain` 无损退场、仅存内存清零密钥、0 字节 `veer/v3/pair-mac-pq` 点对点认证升级（含 `boot_epoch`/`degraded_zero` 恢复）以及双内核 T2 自动验证（`PQ-1..PQ-9`，含运行中接口热重建、双传输容灾与真实 120 s WireGuard 自然 rekey，`scripts/test-wg-pq-psk-netns.sh`；见 [`docs/pq-wireguard.md`](docs/pq-wireguard.md)）`v0.8.0` 已包含：可选的 `wg_endpoint_write_enabled` 与 `wg_psk_write_enabled` 分别控制 NAT 端点写入与 PSK 写入；未设置时继承 `wg_write_enabled`（[`docs/pq-wireguard.md`](docs/pq-wireguard.md)）。
- **多传输邻接：IPv4/IPv6 双栈与 Multi-WAN 自动选路（`v0.4.0`）**：每个邻居可挂载最多 4 条预置 WireGuard 传输隧道（`[[probe.adjacencies.transports]]`，支持 `primary-only` / `failover`（明确 down 事件立即切换，严重丢包时带阻尼切换，主链路恢复后阻尼回切）/ `per-direction`）；仅丢包的变化使用保持期、确认 tick 与每小时切换配额，避免两个抖动传输无限来回切换；重启时若 veer 自有 nexthop 的接口和 gateway 仍与配置匹配，会保留当前传输选择；通过参考传输隔离 Gauge + 精确无钟单向差值 `r_ab^k - r_ab^ref` 与主链路失效恒定差值拼接、静默黑洞感知控制面选路、能力位门控 `MsgType 9 (EdgeTransport)`（保持 `PROTOCOL_VERSION = 2` 向下兼容）、单调最小 MTU、`RTM_NEWNEXTHOP` 原子替换（`metric 512` `/48` 覆盖并保留/自愈 `proto 4` 基线），以及 `te_transport_*` / `/v1/graph.transports` / `/v1/plan.planned_transport_switches` 遥测，已在 Linux `6.12 LTS` 与 `7.0` 双内核端到端实测验证（`scripts/test-multi-transport-netns.sh`, `scripts/test-mixed-transport-relay-netns.sh`）
- **分阶段安全执行模式（`v0.3.0`）**：`veerd --mode observe|simulate|apply`（或配置项 `execution_mode`；CLI 仅允许权限降级、进程期内不可变、严禁 HTTP API 提权）。`Observe` 保留探测、LSA 泛洪、gauge 与 S-BFD 反射器且不写 netlink 或 WireGuard；`Simulate` 运行完整 CSPF 与类型隔离的 `ShadowPlanner`，通过 `GET /v1/plan` 与 `veerctl plan` 展示与内核路由表的差异，底层由 netlink + WireGuard 写防火墙双保险兜底（`te_write_blocked_total == 0` 不变量与 `te_execution_mode` 指标）。`v0.8.1` 之后的版本中，Observe 与 Simulate 也不写 eBPF SID map，使用固定分类器时需预先填充 SID map。
- **部署前兼容性预检、配置生成、流量预算与校验（`v0.3.0+`）**：`veerctl init --out <path> [--netns <ns>]` 生成权限 `0600`、默认 `execution_mode = "observe"`、操作系统 CSPRNG 32 字节 PSK 的最小安全起手配置（拒绝覆盖已有文件，支持自动扫描 `wg-*` 并将 `wg-<peer>-<tx>` 自动分组为多传输邻接）；`veerctl doctor [--config <path>] [--netns <ns>] [--no-functional] [--json]` 执行 18 项只读 / 临时匿名 netns 诊断（含 IPv6 rpfilter、WireGuard `AllowedIPs`、endpoint 地址族、`scale_headroom` 规模余量 / 实时跳数直径 `L16` 与底层 `fq flow_limit <= 256` 告警、`sid_partition` 16 位 SID 分区校验、Route B `l2_mtu`、`wg_pq_psk` 原生后量子轮换与 Route C `l2_services` ABI/TCX/MTU/AC 卫生检查；退出码 `0` PASS / `2` WARN / `1` FAIL，默认脱敏）；`veerctl estimate [--config <path> | --nodes N ...] [--wire-epoch v2|v3]` 在部署前估算含 WireGuard 封装的控制面带宽、月流量配额、Prometheus 序列数、内存与硬上限余量；`veerd --check-config [--json]` 原生校验配置，便于接入 `systemd` `ExecStartPre`
- **双轨真实内核 T1/T2 CI 与 6 项故障注入验证（`v0.3.0+`）**：GitHub Actions T1（`doctor` 18 项 + 全 5 个 eBPF 对象 `bpftool prog loadall` 验证器实测 + 实机 `MX-N4` 混合纪元验证）与双内核 T2（托管 `Linux 7.0` + `virtme-ng` KVM `Linux 6.12 LTS`）自动跑通 `demo/run.sh`、Flex-Algo TI-LFA、WireGuard Cone+Symmetric NAT、6 项故障注入（`SIGKILL` + v4/v6/rule/nexthop 孤儿清理、`VEER_FI_NETLINK` `ENOBUFS` 2PC + 真实 `ENODEV` 自愈、`nft` UDP 52010 单向分区、`--rollback`、宿主 root netns 零污染、`Observe`/`Simulate` 零写入）以及 `static` / `veer` / `babeld` A/B 烟雾验证
- **按协议号回滚**：`veerd --rollback` 清理 `veer` 自身 `route_proto`（及 Flex-Algo 协议号）拥有的策略路由与规则（含 `500..=798` 段 S-BFD 探测规则与 `800+` 段 Color 规则），有意保留 `RTPROT_STATIC` 邻居 locator 路由与底层隧道接口（从 `<= v0.2.2` 原地升级且启用 `manage_fwmark_rules = true` 时建议先执行一次 `--rollback`）
- **可观测性**：Prometheus 指标、3 条防疲劳告警、Grafana Geomap 仪表盘、VictoriaLogs 事件上报
- **跨发行版打包**：签名 `deb` / `rpm` / `apk` / `archlinux`（`amd64` 与 `arm64`），含 SELinux 说明

## 安装与构建

```bash
# 全发行版一键签名安装（自动识别 Debian/Ubuntu、Fedora/RHEL/Rocky/Alma、openSUSE、Alpine、Arch；支持 --repo-only / --dry-run）
curl -fsSL https://williamli0623.github.io/veer/install.sh | sh

# 或手动添加签名软件源（两行 curl）：
# Debian / Ubuntu（APT）
curl -fsSL https://williamli0623.github.io/veer/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg >/dev/null
curl -fsSL https://williamli0623.github.io/veer/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# Fedora / RHEL / AlmaLinux / Rocky（DNF）
curl -fsSL https://williamli0623.github.io/veer/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo >/dev/null
sudo dnf install -y veer

# Alpine Linux（APK）
wget -qO /etc/apk/keys/veer-release.rsa.pub https://williamli0623.github.io/veer/veer-release.rsa.pub
grep -qxF "https://williamli0623.github.io/veer/apk" /etc/apk/repositories || echo "https://williamli0623.github.io/veer/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add veer

# Arch Linux（Pacman）
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc && sudo pacman-key --lsign-key 84CD1E8FC84D9A738FE87774F76E50F057095219
curl -fsSL https://williamli0623.github.io/veer/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf >/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Sy --noconfirm veer/veer

# 或从源码编译静态 musl 二进制
cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
make -C ebpf   # 需在 Linux 主机安装 clang + libbpf-dev
```

多节点部署见 **[docs/i18n/zh-CN/quickstart.md](docs/i18n/zh-CN/quickstart.md)**；运维与原子回滚见 **[docs/i18n/zh-CN/runbook.md](docs/i18n/zh-CN/runbook.md)**。

## 基准测试说明

实验服务器**没有物理 10GbE 网卡**。仓库中的吞吐数据均来自单机闭环 `veth` 线束或单核 CPU 微基准，**不是**物理线速或 RFC 2544 NDR/PDR 结果。仓库可直接复现的检查包括 `cargo test --workspace --locked`（290+ 单测）、`cargo run --profile ci-fast --locked -p veer-clock-harness -- --assert`（合成时钟评测，`v0.8.2` 之后的版本有 13 个场景，`v0.8.2` 有 12 个：`12 / 222,240` 路由秒错误对比 `RTT/2` 的 `60,158`，含 `S8` 亚毫秒噪声零冻结、`S9` 自适应探测静默降 `80.8%`/`87.5%`、`S10` 4 节点单向锯齿与突发拥塞非 `A-B` 误差 `0.19 ms` 且 `0` 错路对比 `RTT/2` `675`，另含 fast-attack 与 20 头端防振荡门禁；`v0.8.2` 之后的版本中还有 `S11`：承载数据链路的中断检出为 `270 ms`、空闲链路为 `2120 ms`）、`veerctl verify-k1 --self-test`、双轨真实内核 T2 CI（`Linux 6.12 LTS` + 托管 `ubuntu-latest`，含 `t2-scale-smoke` 与 `MX-N4`）、`scripts/bench-control-plane-scale.sh`（8/8 全绿 `v0.7.0` 归档于 `bench/scale/results/v0.7.0/`，另保留 22/22 `v0.6.0` 归档于 `bench/scale/results/v0.6.0/`）、`scripts/lab/stage0-joint.sh`（`v0.7.0` 双内核 9/9 归档）、`scripts/bench/bench-l2-tcx.sh`（L2 TCX 达 L3 `End.DT4` 的 `98.44%`）、`bench/ab/run.sh` 及 `scripts/bench/bench-64b.sh`（需 Linux 及可选 VPP）；其余早期单次实验数据（`5/20/174/280.5 ms` 切换、`1.79 Gbps` 云链路吞吐、XDP/VPP Mpps、`12 ms` eBPF 热更新、`789` 条指标序列）为作者报告值，原始日志未随仓库归档。详见 **[docs/benchmarks.md](docs/benchmarks.md)** 与 **[docs/evidence.md](docs/evidence.md)**（英文）。

## 文档导航

- [交互式官网与模拟器](https://williamli0623.github.io/veer/) · [多发行版签名包源](https://williamli0623.github.io/veer/packages/) · [变更日志（`v0.8.2`）](CHANGELOG.md)
- [验证与 A/B 证据清单（`v0.7.0`，英文）](docs/evidence.md) · [多节点长稳 Soak 测试方法（英文）](docs/soak-methodology.md)
- [测量模型与规范固定（英文）](docs/measurement.md)
- [Flex-Algo（RFC 9350 语义）与非对称 TI-LFA（英文）](docs/flex-algo-tilfa.md)
- [基准测试与切换耗时拆解（英文）](docs/benchmarks.md) · [预注册 A/B 故障矩阵（`eval/ab/matrix.toml`）](eval/ab/matrix.toml)
- [架构详解](docs/i18n/zh-CN/architecture.md) · [快速上手与配置](docs/i18n/zh-CN/quickstart.md) · [运维手册](docs/i18n/zh-CN/runbook.md) · [后量子 WireGuard（英文）](docs/pq-wireguard.md)
- [打包配置](packaging/nfpm.yaml) · [SELinux](packaging/selinux/README.md) · [Grafana Geomap](deploy/grafana/veer-geomap.json) · [告警与记录规则](deploy/observability/te-recording-rules.yml)
- 可选组件（默认关闭）：[只读 RCA 辅助工具 `veerctl` / `te-rca`（英文）](docs/optional/te-rca.md)
- [参与贡献](CONTRIBUTING.md) · [安全策略](SECURITY.md)

## 开发方式说明

本项目的代码实现、架构评审、测试设计与代码审计过程大量使用了 LLM 与 coding agent 辅助。仓库内可直接复现的校验（`cargo test --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`veerctl verify-k1 --self-test`、双架构静态 `musl` CI 构建）与未归档原始日志的作者实验报告值在 [docs/benchmarks.md](docs/benchmarks.md) 中已明确区分。

## 开源许可

双许可 **`MIT OR Apache-2.0`**。洁净室自研，借鉴了 [`KusakabeShi/EtherGuard-VPN`](https://github.com/KusakabeShi/EtherGuard-VPN)（MIT）、Tango（NSDI 2024）、`zebra-rs`、`cradle-rs`、`swgp-go` 的思路（未拷贝任何 AGPL 代码）。
