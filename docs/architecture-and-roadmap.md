> **ADR-001 已拍板（见 [../DECISIONS.md](../DECISIONS.md)）**：决策 1 已扩展为 **A (srv6-usid) + B (srv6-full) + C (sr-mpls) 全部做成可插拔后端供用户自选**；决策 2 = **A**；决策 3 = **A**；决策 4 = **A**；决策 5 = **A**（双许可 MIT OR Apache-2.0）。
# 下一代多地域 TE 系统：EtherGuard 非对称选路思想 + Rust 控制面 + Linux 内核 SRv6 数据面

> 调研日期 2026-12-19。事实均来自当日联网核实并附链接；未能核实的标 **[未核实]**，我自己的推导标 **[推断]**。所有命令都是设计稿，没有在你的机器上跑过，Stage 0 的任务就是校正它们。

## 0. 结论速览

1. **你点名的 KexiChan fork 已经放弃真正的单向延迟。** 它的 Super 模式上报本地 RTT/2，P2P 模式把正反向差值取平均（仍是 RTT/2）。"免时钟同步单向延迟"只存在于原版 `KusakabeShi/EtherGuard-VPN`，引用和借鉴应以原版为准。
2. **生态空白依然存在，但比预想的窄。** `zebra-rs` 已实现 STAMP → RFC 8570 时延 → Flex-Algo 128 的闭环，但时延是对称的 RTT/2，且为 AGPL-3.0。没有找到"单向时延实测 + 按 Color 按方向算路 + 迟滞 + 内核 seg6 下发"的 Linux 主机 mesh 项目。
3. **数据面推荐 SRv6 uSID（NEXT-C-SID）+ `encap.red` 单 carrier。** 封装开销固定 40 B，且不带 SRH 扩展头，绕开了"OCI DRG 是否放行 Routing Header"这个文档没写的风险。SR-MPLS 只在 Stage 0 做对照。
4. **Underlay 统一抽象为 netns 内的点对点 L3 接口。** 公网段每邻居一个内核 `wireguard` 接口，DRG 段用 GRE。接口在 root netns 创建后移入 TE netns，TE netns 里没有物理网卡，不触碰 prod-net 的 netns 和 Tailscale。
5. **控制面推荐"带内邻居泛洪 + 头端本地 CSPF"，不设数据面关键路径上的中心 PCE。** Controller 只管意图下发和可观测性。

---

# Part 1 — 生态与文献调研

## 1.1 EtherGuard-VPN 剖析

### 1.1.1 仓库现状

| | 原版 [KusakabeShi/EtherGuard-VPN](https://github.com/KusakabeShi/EtherGuard-VPN) | Fork [KexiChanProjectProxy/EtherGuard-VPN](https://github.com/KexiChanProjectProxy/EtherGuard-VPN) |
|---|---|---|
| 创建 / 最近 push | 2021-08-16 / 2026-07-16（社区 PR） | 2026-01-02 / 2026-11-28 |
| Stars | 187 | 1 |
| License / Release | MIT / 无 | MIT / 无 |
| 维护状态 | 作者最后一次亲自提交是 2024-01；在 [issue #13](https://github.com/KusakabeShi/EtherGuard-VPN/issues/13) 中表示 P2P 模式需要按类 OSPF 思路重写，但没有时间 | 活跃，自有提交始于 2026-07-25 |

### 1.1.2 核心架构（已核实）

- **基于 `wireguard-go` 的 L2 Full-Mesh。** README 原文："A Full Mesh Layer2 VPN based on wireguard-go."
- **线格式与原生 WireGuard 不同。** transport header 是 14 B（原生 16 B），前两个字节是消息类型和 TTL，见 [`device/noise-protocol.go`](https://raw.githubusercontent.com/KusakabeShi/EtherGuard-VPN/master/device/noise-protocol.go)。密文内还有 4 B 的 EG 头（DstID、SrcID 各 u16）。
- **中继逐跳解密再加密。** [`device/receive.go`](https://raw.githubusercontent.com/KusakabeShi/EtherGuard-VPN/master/device/receive.go) 先解密，再查 `graph.Next()` 转发，所以中继节点能看到明文 L2 帧 **[推断]**。
- **后端有 10 种**：`tap`、`vpp`（libmemif）、`stdio`、`udpsock`、`fd` 等。`DefaultMTU = 1404`。
- **三种模式**：
  - Static：手写或用 `-mode solve` 算出 `NextHopTable`，无任何控制消息。
  - Super：SuperNode 跑 Floyd–Warshall 并分发下一跳表，自身不中继数据。
  - P2P：每个 Edge 自己跑 Floyd–Warshall。原版标注为 WIP、不建议生产使用。
- **Fork 的 Control API v2**（[super_mode README](https://raw.githubusercontent.com/KexiChanProjectProxy/EtherGuard-VPN/master/example_config/super_mode/README.md)）：
  - Super 侧去掉了 UDP 监听和 WireGuard 密钥，改为纯 HTTP。
  - 路由是 `POST /edge/v2/register`、`/report`，`GET /snapshot`、`/events`（SSE）。
  - 请求用 HMAC-SHA256 签名，带 60 秒时钟偏差窗口。所以 v2 控制面本身需要粗略对时。
  - 可选的多 SuperNode 集群是最终一致的 active-active，没有选主。
- **Fork 的混淆是移植，不是依赖。** [`device/obfuscate.go`](https://raw.githubusercontent.com/KexiChanProjectProxy/EtherGuard-VPN/master/device/obfuscate.go) 的注释写明它移植了 swgp-go 的 legacy zero-overhead handler：
  - 布局是 `aes(pkt[:16])`，握手包再加 XChaCha20-Poly1305 封装的随机填充。这与你描述的"首 16 字节 AES + 握手随机填充"一致。
  - 密钥在编译期写入。README 自述 "treat it as obfuscation, not as authentication"。
  - 移植的是 legacy 模式，所以混淆层没有重放保护。
  - `swgp-go` 本体是 AGPL-3.0（[v1.10.0](https://github.com/database64128/swgp-go/releases)，2026-05-11）。它的 `zero-overhead-2026` 模式加了时间戳防重放，需要对时。把 AGPL 派生代码放进 MIT 仓库有许可风险，借鉴思路可以，不要拷代码。

### 1.1.3 免时钟同步单向延迟的数学原理

**原版机制**（[super_mode README](https://raw.githubusercontent.com/KusakabeShi/EtherGuard-VPN/master/example_config/super_mode/README.md)）：Ping 携带发送方本地时间，接收方用自己的本地时间相减，原文称 "we get a single way latency"，再用 Pong 上报。

**推导。** 设节点 $v$ 的时钟为 $C_v(t) = t + \theta_v(t)$，真实单向延迟为 $d(u\to v) > 0$。接收方测到：

$$m(u\to v) = C_v(t_{rx}) - C_u(t_{tx}) = d(u\to v) + \theta_v - \theta_u$$

对任意路径 $P = (S=v_0, v_1, \dots, v_k=T)$ 求和，中间节点的偏移成对抵消：

$$M(P) = \sum_{i=0}^{k-1} m(v_i \to v_{i+1}) = D(P) + \theta_T - \theta_S$$

由此得到四个结论：

1. **同源同宿的路径比较与时钟无关。** $M(P_1) - M(P_2) = D(P_1) - D(P_2)$，Floyd–Warshall 选出的就是真实最短路。原作者[博客](https://www.kskb.eu.org/2021/08/rootless-routerpart-3-etherguard.html)的结论是"排名永远不会发生变化"。
2. **任意有向环的测量和等于真实环路延迟。** $\sum_{\text{cycle}} m = \sum_{\text{cycle}} d > 0$，所以理论上有负权边但没有负环。
3. **单条边的绝对值不可观测。** $m(u\to v) - m(v\to u) = [d(u\to v) - d(v\to u)] + 2(\theta_v - \theta_u)$，不对时就无法区分"链路不对称"和"时钟偏移"。能确定的只有 RTT（$m(u\to v) + m(v\to u)$）和环路和。
4. **Fork 的"修正"抹掉了非对称性。** [`correctOneWay`](https://github.com/KexiChanProjectProxy/EtherGuard-VPN/commit/5d772a1) 返回 `(raw + reverse.raw) / 2`，等于 RTT/2。Super 模式 [commit 6342014](https://github.com/KexiChanProjectProxy/EtherGuard-VPN/commit/6342014) 直接用 `time.Since(sentAt)/2`。

**边界坑。** 抵消成立的隐含前提是：同一时刻，所有边看到的 $\theta_v$ 是同一个值。

| 坑 | 机理 | 量级 | 本设计的对策 |
|---|---|---|---|
| **时钟漂移率** | 各边采样时刻相差 $\Delta t$，残差为 $(\rho_v - \rho_u)\Delta t$ | 相对漂移 50 ppm（假设值）× 16 s（原版默认 Ping 间隔）= 0.8 ms；样本陈旧 70 s 时为 3.5 ms | 探针 10 pps，全图用同一个滤波器和同一个评估时刻，残差约 5 µs |
| **NTP 阶跃 / 大幅 slew** | $\theta_v$ 跳变 $\delta$，入边 $+\delta$、出边 $-\delta$。滤波窗口内新旧样本混用时，路径和不再抵消 | chrony 默认 `maxslewrate` 是 83333 ppm（[chrony.conf](https://chrony-project.org/doc/4.3/chrony.conf.html)），远超常说的 500 ppm | 用 `CLOCK_MONOTONIC_RAW`；识别"入边 $+\delta$ 且出边 $-\delta$"的特征后重置该节点的滤波器 |
| **有向负环** | 上述不一致会让某个环的测量和小于 0，Floyd–Warshall 发散 | — | 原版把负边置 0 后重算（[`path.go`](https://raw.githubusercontent.com/KusakabeShi/EtherGuard-VPN/master/path/path.go)），这**破坏了抵消性** **[推断]**。本设计做 gauge 固定，见 2.3 |
| **非线性滤波** | 原版用 `DampingFilterRadius*2+1` 的中值窗。中值不是线性算子，窗口内 $\theta$ 在变时不严格抵消 | 小 | 短窗 min/median 加线性 EWMA，并给出误差界 |
| **相对阈值不是 gauge 不变量** | "改善 10%"的分母 $M(P)$ 含 $\theta_T - \theta_S$，可为任意值 | 可任意大 | 迟滞只用绝对差值，或用环路 RTT 归一化 |
| **原版默认其实开着 NTP** | 默认 `UseNTP: true`（[`example_conf.go`](https://raw.githubusercontent.com/KusakabeShi/EtherGuard-VPN/master/gencfg/example_conf.go)） | — | "免同步"是论证，不是它的出厂配置 |

### 1.1.4 性能与工程瓶颈

- **用户态数据面。** `wireguard-go` + TAP，每跳解密再加密。两个仓库都没有公开的 benchmark。
- **L2 广播域。** Fork 在 P2P 模式下把广播改成逐目的单播，原因是各节点路由表可能不一致，导致 ARP/ND 丢失（[commit 203711d](https://github.com/KexiChanProjectProxy/EtherGuard-VPN/commit/203711d)）。这说明分布式算路存在表不一致的窗口。
- **单一延迟指标易震荡。** 抑制手段只有 `JitterTolerance`、`AdditionalCost`（默认 10 ms）和 `RecalculateCoolDown`。[Issue #9](https://github.com/KusakabeShi/EtherGuard-VPN/issues/9) 报告高延迟第三节点加入后链路抖动，没有回复。
- **其他。** 不计丢包和带宽，没有业务染色，逐跳查表而非源路由，控制消息用 Go `gob` 编码（[issue #13](https://github.com/KusakabeShi/EtherGuard-VPN/issues/13) 有解码错误和内存泄漏报告）。

## 1.2 现有轮子横评

| 项目 | 现状 | 与本项目相关的能力 | 明确缺口 |
|---|---|---|---|
| [holo](https://github.com/holo-routing/holo)（Rust，MIT） | v0.9.0（2026-02-21），当周仍有提交 | IS-IS/OSPF/BGP/BFD，IS-IS SR-MPLS，RFC 8570；YANG/gRPC 北向；用 `rtnetlink` 装路由 | 没有 SRv6、TI-LFA、PCEP、SR Policy、STAMP；Flex-Algo 只有 YANG 模型 |
| [zebra-rs](https://github.com/zebra-rs/zebra-rs)（Rust，AGPL-3.0） | v26.12.3（2026-12-10） | IS-IS/OSPFv3 SRv6、Flex-Algo、SRv6 与 MPLS 的 TI-LFA、BGP SR Policy；STAMP 测时延并驱动 Flex-Algo 128（[PR #2453](https://github.com/zebra-rs/zebra-rs/pull/2453)）；自带 MCP server | 时延是 RTT/2（该 PR 的实验里 80/30 ms 的链路两端都量出 55 ms）；未发现 PCEP 或本地动态 CSPF **[未核实]** |
| [cradle-rs](https://github.com/cradle-rs/cradle-rs)（Rust + `aya`，AGPL-3.0） | 2026-06 创建，6 stars，无 release | 确实存在；K8s CNI，XDP/TC 实现完整的 SRv6 headend/endpoint、uSID 和 MPLS | 很新；1 GB 机器上的内存占用 **[未核实]** |
| [EasyTier](https://github.com/EasyTier/EasyTier)（Rust，LGPL-3.0） | 稳定版 v2.6.4（2026-05-12），约 1.57 万 stars | 去中心 mesh，类 OSPF 同步，`petgraph` Dijkstra，`--latency-first` | 指标是 RTT；用户态 TUN；文档中没有业务分类、SRv6 或 MPLS；内存占用无公开数据 |
| ROSE-SRv6 / HIKe / SREXT（[netgroup](https://netgroup.github.io/rose/)） | 基本停更：HIKe 2021，SREXT 2022，控制面 2024 | SRv6-PM 的交替染色丢包监测（[arXiv 2007.08633](https://arxiv.org/abs/2007.08633)）；STAMP 时延监测（[arXiv 2212.12627](https://arxiv.org/abs/2212.12627)） | 研究级代码，不能当依赖 |
| [nttcom/pola](https://github.com/nttcom/pola)（Go，MIT） | v1.4.1（2026-12-16） | 有状态 PCE，SR-MPLS 与 SRv6（含 uSID），显式路径或基于 GoBGP BGP-LS 的 CSPF | CSPF 只优化单一指标，无带宽/亲和/不相交约束；PCEP 无 TLS 和认证；不能直接编程纯 Linux 主机 |
| [FD.io VPP](https://github.com/FDio/vpp)（C） | v26.10（2026-10-28） | SRv6、SR-MPLS policy。CSIT rls2302 单核 SRv6 封装 1 SID 的 NDR 为 10.3–12.0 Mpps（[报告](https://s3-docs.fd.io/csit/rls2302/report/detailed_test_results/vpp_performance_results_3n_icx/srv6_xxv710.html)） | 默认 hugepage 池 2 GB、主堆 1 G（[文档](https://s3-docs.fd.io/vpp/26.06/gettingstarted/running/index.html)），poll mode 独占核心，不适合 1 GB / 2 vCPU 的机器 |
| [FRR](https://frrouting.org/release/)（C） | 10.7.1（2026-08） | isisd SRv6、uSID locator；staticd 静态 SRv6 SID；BGP SRv6 L3VPN | `pathd` 只支持 MPLS 数据面；TI-LFA 只支持 SR-MPLS；Flex-Algo 设为 delay 度量时本地不参与计算；时延是手填的静态值，没有 STAMP（[pathd](https://docs.frrouting.org/en/latest/pathd.html)、[isisd](https://docs.frrouting.org/en/latest/isisd.html)） |
| [corplibre/pathd-srv6](https://github.com/corplibre/pathd-srv6)（Go） | 2026-12-09 创建，0 stars，无 license | Linux SRv6 PCEP 客户端，每个 policy 一张路由表 | MVP，不可依赖，只值得看它的装表方式 |

**RFC 与论文锚点：**

| 文献 | 本设计取用的部分 |
|---|---|
| [RFC 8986](https://www.rfc-editor.org/info/rfc8986) SRv6 Network Programming | End、End.X、End.DT46、H.Encaps.Red |
| [RFC 9800](https://www.rfc-editor.org/info/rfc9800) Compressed SRv6 Segment List | NEXT-C-SID（uSID） |
| [RFC 9256](https://www.rfc-editor.org/info/rfc9256) SR Policy | (headend, color, endpoint)、候选路径、preference |
| [RFC 8762](https://www.rfc-editor.org/info/rfc8762) / [8972](https://www.rfc-editor.org/info/rfc8972) / [9503](https://www.rfc-editor.org/info/rfc9503) STAMP | 探针格式的参考；9503 可指定回程 SR 路径 |
| [RFC 7679](https://www.rfc-editor.org/info/rfc7679) / [7680](https://www.rfc-editor.org/info/rfc7680) | 单向时延和单向丢包的度量定义 |
| [RFC 9350](https://www.rfc-editor.org/info/rfc9350) Flex-Algo、[RFC 9855](https://www.rfc-editor.org/info/rfc9855) TI-LFA | 借鉴"约束 + 度量类型"的建模；TI-LFA 已于 2025-10 成为 RFC |
| [B4](https://conferences.sigcomm.org/sigcomm/2013/papers/sigcomm/p3.pdf)、[SWAN](https://conferences.sigcomm.org/sigcomm/2013/papers/sigcomm/p15.pdf)（SIGCOMM 2013） | 集中式 TE、分业务优先级、SWAN 的预留余量实现无拥塞更新 |
| [Khanna & Zinky 1989](https://dl.acm.org/doi/10.1145/75246.75252) The Revised ARPANET Routing Metric | 纯延迟度量会振荡；对策是平滑、单次变化限幅、上下界、迟滞 |

**复用、借鉴、自研：**

| 直接复用 | 借鉴思想 | 必须自己写（生态空白） |
|---|---|---|
| Linux 内核 `seg6` / `seg6local` / VRF / `wireguard` | EtherGuard 原版的偏移抵消论证 | 真正的单向、非对称遥测和 gauge 估计 |
| `rtnetlink`、`netlink-packet-route`、`aya`、`petgraph`、`tokio` | zebra-rs 的 STAMP 阻尼和异常位的置位/清除双阈值 | 按 Color 按方向的 CSPF（含 widest-path 和 Suurballe，`petgraph` 都没有） |
| VictoriaMetrics、VictoriaLogs、Grafana Geomap | Pola 和 RFC 9256 的策略对象模型；pathd-srv6 的每策略一表 | 迟滞、限幅、保持时间的防震荡状态机 |
| RFC 8762 的字段语义 | B4/SWAN 的业务分级；ARPANET HN-SPF 的教训 | 轻量带内泛洪和内核 seg6 的 make-before-break 下发 |

---

# Part 2 — 目标系统架构

## 2.1 数据面路线决策

| 维度 | SRv6 完整 SID + SRH | **SRv6 uSID + `encap.red`（推荐）** | SR-MPLS over GRE |
|---|---|---|---|
| 内核支持 | `encap.red` 自 6.0 | End 的 NEXT-C-SID 自 6.1，End.X 自 6.6，两台内核都满足（[Netdev 0x19](https://www.segment-routing.net/images/20250311-srv6-usid-linux-netdev-0x19.pdf)） | `mpls_router` / `mpls_iptunnel` 齐备 |
| 封装开销 | 2 个 SID 64 B，3 个 SID 80 B | 固定 40 B，最多 6 跳，无 SRH | 每标签 4 B，加 GRE 24 B |
| 过 WireGuard | 可以 | 可以，就是普通 IPv6 包 | 不能直接过。`wg_xmit` 丢弃非 IP 协议（[device.c](https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/wireguard/device.c)），必须再套一层 GRE |
| 过 OCI DRG | Routing Header 是否放行，文档没写 **[未核实]** | 没有扩展头，风险最小 | GRE（协议 47）跨 DRG/RPC 是否放行 **[未核实]** |
| 可编程性 | End.BPF、VRF 解封装、`count` 计数器 | 同左 | 需要自己规划标签 |
| 排错 | `tcpdump` 可读 | SID 就是路径，`ip -6 route get` 可逐跳验证 | 可读，但隧道套隧道 |
| 硬件 offload | 这些云主机没有 | 同左 | 同左 |

**结论：主线用 SRv6 uSID，SR-MPLS over GRE 只做 Stage 0 对照。**

**SID 规划（ULA，仅存在于 TE netns）：**

- uSID block：`fd7e:7e00::/32`，对应 `lblen 32 nflen 16`（iproute2 的默认值）。
- 节点 uN：`fd7e:7e00:<NodeID>::/48`，例如 WAT=`0001`、SJC=`0002`、TYO=`0003`、KIX=`0004`。
- 出口解封装 uDT46：`fd7e:7e00:<NodeID>:d0<Color>::/64`，映射到 `End.DT46 vrftable`。
- 一条 WAT→SJC→TYO→KIX 的 Color 10 路径就是单个 carrier：`fd7e:7e00:2:3:4:d010::`。

**严格逐跳带来的无环性质：** 每个节点只有三类静态状态：自己的 uN、直连邻居 locator 的接口路由、本地 uDT。它没有到非邻居的路由。路径变化只改头端的一条路由，中间节点状态不变。因此：

- 不存在分布式收敛期的微环；
- SID 栈写错的后果是丢包，不是环路；
- 去程和回程由两端头端各自独立编程，非对称是自然结果。

**已知内核坑**（Stage 0 必须逐项验证）：

- **`ip sr tunsrc` 必须显式设置**，否则每包选源地址，性能下降（[SRPerf](https://arxiv.org/pdf/2001.06182v2)）。按路由指定 `tunsrc` 要 7.1 才有，旧内核会静默忽略并返回成功。
- **seg6 的 dst_cache 曾绕过策略路由和 VRF 查表**，修复进了 7.0-rc8（[lkml](https://lkml.iu.edu/2604.0/06246.html)）。Debian 6.12.y 是否已回移 **[未核实]**。
- **seg6 encap 和 DT4 放在同一个 VRF 可能成环**（Netdev 0x19 列出的限制）。所以头端引流用 `ip rule` 加独立路由表，VRF 只放在解封装一侧。
- **End.X 用 link-local 下一跳需要 `oif`**，6.17 才支持。Debian 6.12 上用 uN 加接口路由，不用 End.X。
- **MTU：** 给 overlay 路由显式写 `mtu`，并做 MSS clamp。

## 2.2 Underlay 分层

```
┌──────────── root netns（不改动现有配置）────────────┐
│ 物理网卡 / Tailscale / (netns prod-net 独立存在)         │
│ WG 的 UDP socket、GRE 的外层查表都留在这里            │
└───────────────┬─────────────────────────────────────┘
                │ 接口创建后 `ip link set … netns te0`
┌───────────────▼──────── netns te0 ──────────────────┐
│ wg-<peer> / gre-<peer>：点对点 L3 邻接               │
│ sr0（dummy）：uN / uDT SID                           │
│ vrf-c10 / vrf-c20 / vrf-c30：解封装后的业务表         │
│ veth-svc：业务入口（可选）                            │
└─────────────────────────────────────────────────────┘
```

- **OCI DRG 段（SJC↔TYO↔KIX）：**
  - 首选 GRE over IPv4（外层用 10.x 私网地址），内层 MTU 为 9000 − 24 = 8976。
  - 如果协议 47 跨 RPC 不通，退到 FOU/UDP 封装，再不行用 WireGuard。
  - 所有转发节点的 VNIC 要开 "Skip source/destination check"，安全列表用无状态规则（[OCI 文档](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securityrules.htm)）。
  - 是否加密由你决定（见文末决策 3）。
- **公网段（WAT↔SJC、WAT↔TYO）：选内核 `wireguard.ko`，不选 XFRM。**
  - WAT 在 Symmetric NAT 后。WireGuard 由 WAT 主动发起并设 `PersistentKeepalive 25`，对端不写 Endpoint，靠 roaming 跟随。IPsec 需要 IKE 守护进程加 NAT-T，多一个常驻进程。
  - 每邻居一个 wg 接口，`AllowedIPs = ::/0, 0.0.0.0/0`，不自动加路由。这样规避了 cryptokey routing 与中转流量的冲突 **[推断]**。
  - 三种 CPU 都有硬件 AES（OCI A1 有 `aes pmull`），XFRM 的 AES-GCM 理论上单流更快。但我没有找到这三款 CPU 的可信对比数据 **[未核实]**，而且 WAT 的家宽上行大概率才是瓶颈。Stage 0 用 `iperf3` 实测，如果 WireGuard 明显拖后腿再评估 XFRM（per-CPU SA 要 6.13 起，Debian 6.12 没有）。
  - 新 WG 端口用独立号段（如 51900 起），不要和 prod-net 的 WG 端口冲突。
- **Micro 节点的定位：** `E2.1.Micro` 公网 50 Mbps，但到私网和 DRG 是 480 Mbps（[Always Free 文档](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)）。它们适合做 DRG 内的备份转发、探针观测点和控制面副本，公网边一律标 50M。
- **未来跨境边缘的 eBPF 混淆：**
  - 可行部分：6.10 起 `bpf_crypto_encrypt` 可在 TC 和 XDP 中使用（[docs.ebpf.io](https://docs.ebpf.io/linux/kfuncs/bpf_crypto_encrypt/)），够做"首 16 字节 AES 单块"。数据包不变长，MTU 不受影响。
  - 限制：
    - crypto 上下文要在 sleepable 程序里创建，只支持 skcipher。
    - 握手包填充要用 `bpf_skb_change_tail`，会线性化并丢掉 offload，只能用于握手这种低频包。
    - 要自己修 UDP 校验和。
    - 没有重放保护；包长（148/92/64）和时序特征仍在，除非做填充。
    - 这只是混淆，对主动探测没有保证。
    - 程序挂在 root netns 的物理网卡上，与 prod-net 共用，必须按 UDP 端口精确匹配。
  - 只在未来的边缘节点启用，骨干不上。现成参考：[packetveil](https://github.com/sh0rch/packetveil)、[wg-relay](https://github.com/stillya/wg-relay)。

## 2.3 免时钟同步有向图遥测协议

**探针包：固定 64 B 的 UDP 载荷，每条有向邻接单向周期发送。**

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | version、type |
| 1 | 1 | flags（包列车标记、DSCP 类别） |
| 2 | 2 | src node id |
| 4 | 2 | dst node id |
| 6 | 2 | boot epoch（进程启动时随机生成，变化即重置滤波器） |
| 8 | 8 | seq（u64，单调，兼作防重放） |
| 16 | 8 | 发送时刻 `CLOCK_MONOTONIC_RAW`，纳秒 |
| 24 | 8 | 回带：最近收到的对端 seq |
| 32 | 8 | 回带：该包的原始差值（本地接收时刻 − 对端发送时刻，i64） |
| 40 | 4 | 回带：窗口内收包数 |
| 44 | 4 | 保留 |
| 48 | 16 | 认证标签（keyed BLAKE3 或 HMAC-SHA256 截断到 128 位） |

- **开销：** 64 + 8 + 40 = 112 B，过 WireGuard（IPv4 外层）后是 172 B。默认 10 pps，约 13.8 kbps 每方向每邻接。8 节点规模总量在几百 kbps 以内。
- **接收时间戳：** 用 `SO_TIMESTAMPING` 的软件接收时间戳。注意它给的是 realtime 域的时间，要在收包后立刻读 RAW 时钟换算，或直接在用户态读 RAW 并接受调度抖动。两种做法 Stage 1 都测。
- **四个指标：**
  - **单向延迟偏置** $m(u\to v)$：接收方计算。先取 1 s 窗口的最小值（基线）和 p95（拥塞），再做 EWMA。
  - **单向丢包** $p(u\to v)$：按 seq 缺口统计，窗口 100 包（10 s，分辨率 1%），另维护 1000 包的长窗。
  - **单向抖动** $j(u\to v)$：RFC 3550 的做法，$J \mathrel{+}= (|D| - J)/16$，其中 $D$ 是相邻两包的 $m$ 之差。$\theta$ 在 100 ms 内的变化约 5 µs，可以忽略。
  - **瓶颈带宽：** 主动探测在虚拟化加隧道的环境里不可靠（[Jain & Dovrolis 的综述](https://faculty.cc.gatech.edu/~dovrolis/Papers/p120-jain.pdf)）。所以分三层：
    1. 配置的静态容量（50M、480M、实测的 1.47G 等）作为主输入；
    2. 接口计数器算利用率，剩余带宽 = 容量 − 已用；
    3. 每 60 s 发一次 20 × 1200 B 的包列车，按接收间隔离散度估算，约 3.2 kbps，只用于校验静态配置是否离谱。
- **对抗时钟问题：**
  - **用 `CLOCK_MONOTONIC_RAW`。** 它不受 NTP 调频和阶跃影响（[clock_gettime(2)](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)）。代价是各节点的偏移是任意常数，且按晶振漂移线性增长。偏移抵消对任意常数都成立；漂移靠"全图同一时刻评估"压到微秒级。
  - **线性滤波保持抵消性。** EWMA 是线性算子：$\mathrm{EWMA}[m(u\to v)] = \mathrm{EWMA}[d] + \mathrm{EWMA}[\theta_v] - \mathrm{EWMA}[\theta_u]$。只要所有边用相同的 α 和相同的采样节拍，路径和仍然抵消 **[推断]**。
  - **Gauge 固定。** 按 NTP 式的对称假设，用最小二乘估计每个节点的势 $\hat\theta_v$，使 $\hat\theta_v - \hat\theta_u \approx [m(u\to v) - m(v\to u)]/2$。然后定义 $\tilde d(u\to v) = m(u\to v) - (\hat\theta_v - \hat\theta_u)$。它有三个用途：
    - 数值为正且量级合理，可以直接画在 Grafana 上；
    - 变换不改变任何同源同宿路径的排名；
    - 环路和小于 0 就是测量不一致的告警信号，此时冻结路径，不重算。
  - **VM 暂停或迁移导致的跳变：** 识别"节点 $v$ 的所有入边同时 $+\delta$、所有出边同时 $-\delta$"，判定为时钟事件而非拓扑事件，只重置 $v$ 相关的滤波器。
  - **绝对 SLA 约束**（如"单向 < 80 ms"）不是 gauge 不变量，一律改写成环路 RTT 约束。

## 2.4 多业务染色与 CSPF

**三条典型策略：**

| Color | 用途 | 边代价与约束 | 算法 |
|---|---|---|---|
| **10** | 低延迟交互流 | 代价 = $\tilde d$ + β·抖动 + 丢包惩罚（例如 1% 丢包折 10 ms）；剪掉丢包 > 2% 的边 | 有向图最短路。原始 $m$ 有负权，用 Bellman-Ford；8 个节点的计算量可忽略 |
| **20** | 高吞吐大流 | 最大化路径上的最小剩余带宽，同宽度下取延迟最小；默认剪掉容量 < 100 Mbps 的边，无路可走时才放宽 | Widest-path（改造 Dijkstra），自己写 |
| **30** | 高可靠主备 | 主备路径节点不相交，做不到则退到边不相交；两条路径总代价最小 | Suurballe（节点拆分），自己写 |

你的拓扑上 WAT→KIX 存在节点不相交的两条路径：经 SJC 和经 TYO。但两条都走 WAT 的同一条家宽上行，这是共享风险，Color 30 无法消除它。

**Color 30 的快速倒换：** 主备两条 SID 栈都预先算好。头端沿每条路径发端到端探针（50 ms 间隔，连续丢 3 个判定故障），故障时用一次 `ip route replace` 切换。`netlink-packet-route` 目前没有 nexthop 对象支持，所以不依赖内核 nexthop group。

**防震荡**（对应 Khanna & Zinky 的四条教训）：

| 机制 | 默认值 | 说明 |
|---|---|---|
| EWMA 平滑 | α = 0.2，1 s 节拍 | 全图同参数，保持抵消性 |
| 绝对迟滞 | 改善 ≥ max(3 ms, 当前路径环路 RTT 的 10%) | 用环路 RTT 归一化，它是 gauge 不变量 |
| 持续确认 | 连续 3 次评估都满足 | 过滤毛刺 |
| 最小保持时间 | 30 s | 故障切换不受此限 |
| Flap 惩罚 | 每次切换后保持时间翻倍，上限 10 分钟，稳定后衰减 | 类似 BGP 的 flap damping |
| Color 20 自激抑制 | 以静态容量为主，剩余带宽变化超过 20% 才触发 | 大流搬过去会改变它自己看到的剩余带宽 |
| 不一致冻结 | 环路和小于 0 或链路状态过期时保持当前路径 | fail-static |

## 2.5 Rust 实现与内存预算

**Crate 栈（版本为 2026-12-19 在 crates.io 核实）：**

| 用途 | Crate | 说明 |
|---|---|---|
| 运行时 | `tokio` 1.54 | 用 `current_thread` runtime |
| 路由下发 | `rtnetlink` 0.24、`netlink-packet-route` 0.34 | 有 `encap_seg6`、`encap_seg6local`、`output_mpls`、`LinkVrf`、`LinkWireguard`。0.34 的 `Seg6Mode` 没有 `EncapRed`，要用 `Other(u32)`；seg6local 的 flavors 和计数器要用 `Other(DefaultNla)` 手工拼。1.0.0-rc3 已补上 red 模式（[docs.rs](https://docs.rs/netlink-packet-route/latest/netlink_packet_route/route/index.html)） |
| WireGuard 配置 | `netlink-packet-wireguard` 0.5 或 `wireguard-uapi` 3.0 | |
| 图算法 | `petgraph` 0.8.3 | 有 `bellman_ford` 和 `find_negative_cycle`；没有 widest-path 和 Suurballe |
| eBPF | `aya` 0.16 | 支持 TC（含 TCX，6.6 起）和 XDP。不支持 LWT 类程序（[issue #214](https://github.com/aya-rs/aya/issues/214) 2022 年至今未解决）；End.BPF 要用 `libbpf-rs` 0.28 或 iproute2 加载 |
| 系统调用 | `nix` 0.31 / `rustix` 1.1、`socket2` 0.6 | `setns`、`CLOCK_MONOTONIC_RAW`、`SO_TIMESTAMPING` |
| 认证 | `blake3` 1.8 或 `hmac` 0.13 | |
| 指标 | `prometheus-client` 0.26 | 加 `hyper` 1.13 的 HTTP/1 手写 `/metrics` |
| 控制通道 | `hyper` HTTP/1 + SSE + `serde_json` | 不推荐 `tonic`：gRPC 要带 HTTP/2 栈，这个规模用不上 |

**`< 30 MB` RSS 的控制手段：**

- 单线程 runtime，全部缓冲区定长，全部 channel 有界。
- 用系统分配器并设 `MALLOC_ARENA_MAX=1`。不要默认上 mimalloc，有项目报告它反而抬高了空闲 RSS（[案例](https://github.com/indyjonesnl/rusternetes/issues/3852)）。
- 编译配置：`opt-level="s"` 或 `"z"`、`lto=true`、`codegen-units=1`、`panic="abort"`、`strip=true`。
- systemd 设 `MemoryHigh=24M`、`MemoryMax=30M` 作为硬护栏。
- 控制指标基数：8 个节点最多 56 条有向边，每边约 8 个序列。
- eBPF map 的内存算在内核里，不计入 RSS，但占整机的 1 GB。Micro 节点上 map 容量设小（如 1024 条）。
- 设计目标是稳态 8–15 MB。我没有找到最小 tokio 守护进程 RSS 的可信公开数据，这个数字要在 Stage 1 实测确认。

**隔离架构：**

- 守护进程本身运行在 root netns，启动时在专用线程上 `setns` 进 TE netns，创建探针 socket 和 netlink socket 后返回。socket 会留在创建它的 netns 里。
- `/metrics` 监听在 root netns 的 Tailscale 地址上，只读地使用 Tailscale，不改它的任何配置。
- 所有下发的路由带自定义 `proto` 号（如 186）。清理只需 `ip -n te0 route flush proto 186`。
- `seg6_enabled`、`net.vrf.strict_mode`、`net.mpls.platform_labels` 都只在 TE netns 内设置。
- 不启用 `net.netfilter.nf_hooks_lwtunnel`，它一旦打开要重启才能关。
- 守护进程不操作 `netns: prod-net`、root netns 的路由表和 nftables。
- 业务流量进 TE netns 的方式是 veth 对加定向路由，这是唯一需要动 root netns 的地方，由你决定范围（文末决策 4）。

## 2.6 控制面同步与可观测性

**Controller 还是 Gossip：** 4–8 个节点时两者的计算量都不是问题，区别在故障域。

| 方案 | 优点 | 缺点 |
|---|---|---|
| 中心 PCE（Pola 或 EtherGuard Super 式） | 全局视图，策略集中 | 跨太平洋的单点；WAT 在 NAT 后；Controller 失联时路径冻结 |
| 纯 P2P 各自算逐跳表（EtherGuard P2P 式） | 无单点 | 各节点表不一致时会成环或丢包，EtherGuard 自己就遇到了 |
| **推荐：带内邻居泛洪 + 头端本地 CSPF** | 无单点；严格源路由下，各节点视图不一致也不会成环 | 要自己写泛洪，但这个规模下每条 LSA 一个包就装得下 |

具体做法：

- 每个节点把自己测到的入边指标打成一条带序号和认证标签的 LSA，每秒一次并在变化时立即发，沿点对点邻接逐跳泛洪。复用探针 socket，不需要 TCP，也不依赖任何路由。
- 每个头端维护全图，本地为自己发起的策略算路并下发。
- LSA 超过 10 s 未刷新即老化，该节点的边从图中移除。
- 轻量 Controller 只做两件事：分发意图（Git 管理的 TOML 策略）和汇聚可观测数据。它走 Tailscale 带外通道，挂掉不影响转发和算路。

**可观测性：**

- **指标**（Prometheus 文本格式，由 SIN 上现有的采集链路经 Tailscale 抓取，或推到 VictoriaMetrics 的 `/api/v1/import/prometheus`）：
  - `te_edge_delay_ms{src,dst}`（gauge 固定后的值）、`te_edge_raw_offset_ms`、`te_edge_loss_ratio`、`te_edge_jitter_ms`、`te_edge_capacity_mbps`、`te_edge_residual_mbps`
  - `te_node_clock_potential_ms{node}`、`te_cycle_inconsistency_total`
  - `te_policy_path_cost{headend,color,endpoint}`、`te_policy_switch_total`、`te_policy_path_hash`
- **事件：** Color 路径变化和 SID 栈快照以 JSON 行写入 VictoriaLogs（`POST /insert/jsonline`），在 Grafana 里作为 annotation 叠加（[文档](https://docs.victoriametrics.com/victorialogs/data-ingestion/)）。
- **Geomap：**
  - 用 Network 图层。它接受 Node Graph 格式的两个数据帧：节点帧带经纬度，边帧带 `source`、`target` 和数值字段。箭头可设 Forward、Reverse 或 Both，边的粗细和颜色可由字段驱动（[Geomap 文档](https://grafana.com/docs/grafana/latest/panels-visualizations/visualizations/geomap/)）。
  - 两点限制：该图层仍是 beta，图例只支持节点数据；A→B 和 B→A 两条有向边会画在同一条线上。对策是拆成"去程"和"回程"两个图层用变量切换，或并排放一个 Node Graph 面板。
  - 当前生效的 SID 栈用 Route 图层按路径逐段画。
  - 数据帧由 Controller 提供一个只读 JSON 端点最省事。
- **为 AI NetOps 预留的接口：**
  - 只读：`GET /v1/graph`、`/v1/policies`、`/v1/paths`，SSE `/v1/events`。
  - 写入只接受意图而不是 SID 栈：`POST /v1/policies?dry_run=1` 返回算路结果和差异，确认后才生效。
  - 护栏：参数范围校验、变更限速、自动回滚、全量审计日志。
  - 后续包一层 MCP server。先例有 zebra-rs 自带的 `vtyctl mcp` 和 [Juniper junos-mcp-server](https://github.com/Juniper/junos-mcp-server)。

---

# Part 3 — 分阶段落地路线图

## Stage 0 — 零代码内核数据面 PoC

- **目标与交付物：** 在 `netns: srv6-lab` 里手工跑通 uSID 显式源路由和非对称往返；一份"底层能力矩阵"（DRG 上哪些封装能过、各段实测 MTU 和吞吐）；可选的 MPLS-over-GRE 对照数据。
- **节点与隔离：** WAT、SJC-ARM、TYO-ARM、一台 KIX-x86。只新增 netns、新 WG 端口和 OCI 安全列表规则，不改动任何现有配置。
- **关键命令**（以 WAT，NodeID 1 为例）：

```bash
# 1) netns 与内核参数（全部限定在 netns 内）
ip netns add srv6-lab
ip netns exec srv6-lab sysctl -w net.ipv6.conf.all.forwarding=1 \
    net.ipv4.ip_forward=1 net.vrf.strict_mode=1 net.ipv6.seg6_flowlabel=1

# 2) 公网邻接：WG 在 root netns 创建（UDP socket 留在 root），再移入
ip link add wg-sjc type wireguard
wg set wg-sjc private-key /etc/te/wg.key peer <SJC_PUB> \
    allowed-ips ::/0,0.0.0.0/0 endpoint <SJC_PUBLIC_IP>:51902 persistent-keepalive 25
ip link set wg-sjc netns srv6-lab
ip -n srv6-lab link set wg-sjc mtu 1420 up

# 2') DRG 邻接（在 OCI 节点上）：GRE 同样先建后移
ip link add gre-tyo type gre local 10.3.x.x remote 10.4.x.x ttl 64
ip link set gre-tyo netns srv6-lab
ip -n srv6-lab link set gre-tyo mtu 8976 up

# 3) SID：dummy 承载，uN 与 uDT46
ip -n srv6-lab link add sr0 type dummy && ip -n srv6-lab link set sr0 up
ip -n srv6-lab addr add fd7e:7e00:1::1/128 dev sr0
ip -n srv6-lab sr tunsrc set fd7e:7e00:1::1
ip -n srv6-lab -6 route add fd7e:7e00:1::/48 \
    encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
ip -n srv6-lab link add vrf-c10 type vrf table 110 && ip -n srv6-lab link set vrf-c10 up
ip -n srv6-lab -6 route add fd7e:7e00:1:d010::/64 \
    encap seg6local action End.DT46 vrftable 110 dev vrf-c10

# 4) 只装直连邻居的 locator
ip -n srv6-lab -6 route add fd7e:7e00:2::/48 dev wg-sjc
ip -n srv6-lab -6 route add fd7e:7e00:3::/48 dev wg-tyo

# 5) 头端显式路径：去程 WAT→SJC→KIX
ip -n srv6-lab rule add fwmark 10 lookup 1010
ip -n srv6-lab route add 10.99.4.0/24 table 1010 mtu 1380 \
    encap seg6 mode encap.red segs fd7e:7e00:2:4:d010:: dev sr0
# 在 KIX 上装回程 KIX→TYO→WAT：segs fd7e:7e00:3:1:d010::
```

- **资源预算：** 内存和 CPU 可忽略。`iperf3` 测试时注意 OCI 每月 10 TB 的免费出站额度。
- **验收标准：**
  1. 去程经 SJC、回程经 TYO，在中间节点用 `tcpdump` 确认，各自只出现在预期的那一跳上。
  2. 外层包没有 Routing Header，封装开销为 40 B。
  3. DRG 上 GRE、原生 IPv6、带 SRH 的 IPv6 三种承载各自通或不通都有明确记录。
  4. 各段用 `ping -M do` 探出的实际 MTU 与配置一致。
  5. WAT↔SJC 的 WireGuard 吞吐不低于同路径裸 `iperf3` 的 80%。
  6. 测试前后 prod-net 的 BGP 会话数和 Babel 邻居数不变，`tailscale status` 无变化。
- **踩坑与缓解：**
  - **uDT 与 uN 的最长前缀匹配**（/64 压过 /48）是这套 SID 规划的地基，要第一个验证。不成立就退到完整 SID 加 `encap.red`。
  - **`encap.red` 的设备和查表表项。** 封装后的外层查表必须落在 netns 的 main 表里，用 `ip -6 route get` 逐跳确认。
  - **OCI 侧三件事缺一不可：** Skip source/dest check、无状态安全列表规则、允许 ICMPv6 type 2。
  - **Debian 6.12 的 dst_cache 修复是否到位不确定。** 如果出现策略路由被绕过的现象，先怀疑它。

## Stage 1 — Rust 单向遥测探针守护进程

- **目标与交付物：** `te-probe` 守护进程，包含 64 B 探针、接收侧统计、gauge 估计和 `/metrics`；一份各节点的 RSS 实测报告。
- **节点与隔离：** 4 个 PoP 的全部节点，加上 `x366li-stuff` 和 SIN-ARM 作为旁路观测点（只测量，不转发）。socket 在 TE netns，`/metrics` 在 root netns 的 Tailscale 地址。
- **Crate 与接口：** `tokio`（current_thread）、`socket2`、`nix`（`setns`、`CLOCK_MONOTONIC_RAW`、`ScmTimestampsns`）、`blake3`、`prometheus-client`、`hyper`。
- **资源预算：** RSS 目标 ≤ 15 MB，硬上限 30 MB；Micro 上 CPU < 1%；探针带宽每方向每邻接 < 20 kbps。
- **验收标准：**
  1. `E2.1.Micro` 上连续运行 72 小时，RSS 峰值 < 30 MB，且无单调增长。
  2. 用 `tc netem` 在某一方向注入 20 ms 延迟，只有该方向的指标上升 20 ± 1 ms，反方向变化 < 1 ms。这是与 RTT/2 方案的本质区别，必须演示出来。
  3. 注入 1% 丢包，长窗测量值落在 0.7%–1.3%。
  4. 在一个节点上手工 `chronyc makestep` 跳 500 ms，所有延迟指标变化 < 0.5 ms。
  5. 任意有向环的测量和与对应 RTT 之和的偏差 < 1 ms。
  6. 重启一个节点的守护进程，对端在 2 s 内识别出 epoch 变化并重置滤波器，不产生虚假的延迟突变。
- **踩坑与缓解：**
  - **`SO_TIMESTAMPING` 的时钟域是 realtime**，直接和 RAW 时间相减是错的。
  - **对任一 socket 开启接收软件时间戳，会让整机所有 skb 都被打戳**（[arXiv 2606.02057](https://arxiv.org/pdf/2606.02057)）。Micro 上先测影响，不行就退回用户态时间戳。
  - **RAW 时钟的偏移会无界增长**（50 ppm 一天约 4.3 s）。全程用 i64 纳秒，不做任何"偏移应该很小"的假设。
  - **Micro 是共享核，steal time 会抬高抖动读数。** 抖动指标按节点类型分别设基线。

## Stage 2 — Rust TE 算路器与 Netlink SRv6 编程

- **目标与交付物：** `te-agent`，包含带内 LSA 泛洪、三种 Color 的 CSPF、防震荡状态机、netlink 下发和故障切换；策略文件格式（TOML）。
- **节点与隔离：** 全部 PoP 节点。新增 TE netns 内的路由表 1010、1020、1030 和 `proto 186` 的路由。
- **Crate 与接口：** `petgraph`（图结构和 `bellman_ford`）加手写的 widest-path 和 Suurballe；`rtnetlink` 的 `RouteMessageBuilder::encap_seg6`，`encap.red` 用 `Seg6Mode::Other`；路由替换用 `NLM_F_REPLACE` 实现 make-before-break。

```bash
ip -n te0 -6 route show proto 186          # 查看守护进程下发的全部状态
ip -n te0 route show table 1010            # Color 10 当前路径
ip -n te0 route flush proto 186            # 一键回滚
```

- **资源预算：** RSS 仍 < 30 MB（含探针模块）；8 节点全量重算 < 1 ms；LSA 泛洪每邻接 < 5 kbps。
- **验收标准：**
  1. 给 SJC→TYO 单方向注入 30 ms，Color 10 的去程在 5 s 内改道，回程保持不变。
  2. 注入幅度在迟滞阈值以下的周期性抖动（±2 ms，周期 5 s），持续 1 小时，路径切换 0 次。
  3. 断开一条邻接（`ip link set down`），Color 10 在 1 s 内恢复，Color 30 在 300 ms 内切到备路径。
  4. Color 20 的大流在有更宽路径时不经过任何 50M 边，用接口计数器确认。
  5. 路径切换期间 `ping -i 0.01` 丢包不超过 1 个。
  6. 杀掉 `te-agent`，已下发的路径继续转发；重启后不产生重复或遗留路由。
  7. 读回校验：每次下发后重新读取路由，与意图逐字段比对一致。
- **踩坑与缓解：**
  - **netlink 属性被旧内核静默忽略**（`tunsrc` 的先例）。所以下发后一律读回校验。
  - **Color 20 自激振荡。** 默认只用静态容量，剩余带宽作为可选项且带大迟滞。
  - **LSA 老化与网络分区。** 分区的一侧会失去远端的边，要保证此时走降级路径或保持原状，不清空路由。
  - **重启对账。** 启动时先读出所有 `proto 186` 路由作为当前状态，再算差异，不要先清后装。

## Stage 3 — eBPF 数据面增强

- **目标与交付物：** `aya` 的 TC 染色程序（按五元组、DSCP 或 cgroup 打 `skb->mark`）；每 Color 的包和字节计数 map；End.BPF 实验一例；可选混淆的原型；多 VRF 和 service chaining 的示例。
- **节点与隔离：** 染色程序只挂在 TE netns 的业务入口 veth 上。混淆程序如果做，只在实验节点的物理网卡上按端口精确匹配。
- **Crate 与接口：** `aya` 0.16 的 `SchedClassifier`（Proxmox 7.0 和 Debian 6.12 都可用 TCX）；LPM trie 存规则；End.BPF 用 iproute2 或 `libbpf-rs` 加载：

```bash
ip -n te0 -6 route add fd7e:7e00:1:b0f0::/64 \
    encap seg6local action End.BPF endpoint object te_end.o section lwt_seg6local dev sr0
```

- **资源预算：** Micro 节点上 map 总容量 ≤ 1 MB；TC 程序每包开销目标 < 100 ns；ARM 节点吞吐下降 < 5%。
- **验收标准：**
  1. 同一对主机之间，DSCP EF 的流走 Color 10 路径，10 条并发 `iperf3` 大流走 Color 20 路径，用每 Color 计数器确认分流比例为 100%。
  2. 规则热更新（改 map）在 100 ms 内生效，期间不丢包。
  3. 挂载 TC 程序前后，SJC-ARM 的吞吐下降 < 5%。
  4. Service chaining：流量先经过指定中间节点的 VRF 再到出口，路径由 SID 栈单独表达。
  5. 卸载所有 eBPF 程序后，系统回到 Stage 2 的行为。
- **踩坑与缓解：**
  - **`aya` 不支持 LWT 程序类型**，不要为了 End.BPF 引入第二套加载器到常驻进程里，用 iproute2 一次性加载即可。
  - **End.BPF 正在被收紧而非扩展。** 2026 年有补丁禁用了它的 `bpf_skb_pull_data`（[讨论](https://ratatoskr.run/netdev/2026/09/17527017/t)）。只把它当实验，主线能力不依赖它；SID 级计数用内核自带的 `count` 属性。
  - **TC 里不能直接做 seg6 封装。** `bpf_lwt_push_encap` 的 SEG6 模式只允许在 LWT_IN 使用。所以分工是 eBPF 打标，内核路由封装。
  - **`skb->mark` 跨 netns 会被清零。** 染色程序必须挂在 TE netns 内的那一端。

## Stage 4 — 生产级加固、全球地图可视化与混沌演练

- **目标与交付物：** Grafana Geomap 仪表盘（去程和回程图层、当前 SID 栈、路径切换 annotation）；VictoriaLogs 事件流；混沌剧本和自动化脚本；RSS 和性能审计报告；运维手册（含一键回滚）。
- **节点与隔离：** 全部节点。SIN-ARM 新增 VictoriaLogs（如果尚未部署）和仪表盘。
- **接口与命令：**

```bash
# 混沌注入（全部在 TE netns 内的邻接接口上）
tc -n te0 qdisc add dev gre-tyo root netem delay 40ms 5ms loss 2%
ip -n te0 link set wg-sjc down
# 时钟扰动
chronyc makestep; systemctl kill -s STOP te-agent
```

- **资源预算：** 全部指标的活跃序列 < 2000；SIN-ARM 的 50 Mbps 限速下，遥测上行 < 100 kbps。
- **验收标准：**
  1. 混沌剧本至少 8 项全部通过：单向延迟、单向丢包、抖动、邻接中断、节点宕机、Controller 宕机、时钟跳变、网络分区。
  2. 每次路径切换在 Grafana 上 5 s 内出现 annotation，并能点开看到新旧 SID 栈。
  3. 7 天浸泡：所有 Micro 节点 RSS 峰值 < 30 MB，无 OOM，无异常重启。
  4. 7 天内稳态误切换（没有注入故障时的路径变化）≤ 每 Color 每天 2 次。
  5. 端到端：SJC↔TYO 的 Color 20 吞吐不低于裸 DRG 实测值的 90%。
  6. 全程 prod-net 的 4 个 eBGP 会话无 flap，Tailscale 无中断。
- **踩坑与缓解：**
  - **Geomap 双向边重叠。** 用双图层加变量切换。
  - **Network 图层是 beta**，升级 Grafana 前先在测试面板验证。
  - **`netem` 挂在隧道接口上会连探针一起影响**，这正是想要的；但不要挂到物理网卡上，那会影响 prod-net。
  - **告警疲劳。** 只对"不一致冻结"、"Color 无可用路径"、"RSS > 24 MB"三类告警。

## Stage 5（可选）— 硬件极限 Benchmark 与 AI TE Controller

- **目标与交付物：** R430 上 Linux 内核、XDP、VPP 三种数据面的 64 B PPS 对比报告；一个只读的 LLM RCA Agent 原型；可选的受限写入 TE Agent。
- **节点与隔离：** 只在 `lab-node-a` 的独立 VM 或专用网卡加 C9372 上进行，与生产 TE netns 物理隔离。VPP 绝不部署到云端。
- **接口与工具：** TRex 或内核 `pktgen` 发包；VPP 26.10；`aya` XDP 程序；C9372 做二层互联和流量镜像。
- **资源预算：** VPP 需要至少 2 GB hugepage 和 1–2 个独占核心，R430 的 64 GB 和 20 核足够。
- **验收标准：**
  1. 三种数据面在同一硬件、同一方法（RFC 2544 式的 NDR/PDR）下，给出单核 64 B 的 IPv6 转发、SRv6 封装、SRv6 End 三项 Mpps。
  2. 结果可重复：三次运行的偏差 < 5%。
  3. RCA Agent 在 Stage 4 的 8 项混沌场景中，定位到正确故障边和方向的比例 ≥ 6/8。
  4. 写入型 Agent 的每次变更都经过 dry-run，越界请求被护栏 100% 拒绝。
- **参照基线**（硬件不同，只能看量级）：
  - Linux 内核 SRv6 单核约 0.9–1.2 Mpps（[SRPerf](https://arxiv.org/pdf/2001.06182v2)，E5-2630 v3，内核 5.2）。
  - VPP SRv6 封装单核约 10–12 Mpps（CSIT rls2302，Ice Lake）。
- **文献切入点：**
  - 基于学习的 TE：[DOTE](https://www.usenix.org/conference/nsdi23/presentation/perry)（NSDI 2023）、[Teal](https://github.com/harvard-cns/teal)（SIGCOMM 2023）。
  - LLM 与网络：[NetLLM](https://github.com/duowuyms/NetLLM)（SIGCOMM 2024）、[NetConfEval](https://github.com/NetConfEval/NetConfEval)（CoNEXT 2024）、[HotNets 2023 的 LLM 生成网管代码](https://conferences.sigcomm.org/hotnets/2023/papers/hotnets23_mani_zhou.pdf)。
  - RCA：[RCAgent](https://arxiv.org/abs/2310.16340)（CIKM 2024）、[BiAn](https://dl.acm.org/doi/10.1145/3718958.3750505)（SIGCOMM 2025）。
- **踩坑与缓解：**
  - **R430 的网卡型号我不知道。** 做 10G 以上的 PPS 测试需要 X520/X710 这一类网卡，先确认。
  - **C9372 是否支持 SRv6 或 SR-MPLS 我没有调研**，报告里只把它当二层设备用。
  - **E5-2630 v4 是 2.2 GHz 的老核心**，绝对数字会明显低于 CSIT 报告，对比要看同机相对值。
  - **LLM 写操作的风险。** 先只读运行一个月，写入只开放"调整某 Color 的迟滞参数"这一类有界动作。

---

# 立即行动前需要你拍板的 5 个关键决策

1. **数据面编码**
   - A（推荐）：SRv6 uSID + `encap.red` 单 carrier，开销固定 40 B，无扩展头。
   - B：完整 SID + SRH，更直观，开销 64–80 B，DRG 是否放行有不确定性。
   - C：SR-MPLS over GRE 作为主线。不推荐，过 WireGuard 要套两层。

2. **控制面形态**
   - A（推荐）：带内邻居泛洪 + 头端本地 CSPF，Controller 只管意图和可观测性。
   - B：中心 PCE（放在 SJC-ARM，TYO-ARM 做备），实现最简单，但有跨洋单点。
   - C：直接采用 zebra-rs 的 IS-IS + Flex-Algo。省掉大量自研，但时延是对称的，且受 AGPL-3.0 约束。

3. **DRG 私网段是否加密**
   - A（推荐起步）：GRE 明文，保住 MTU 8976 和全部吞吐，信任 Oracle 骨干。
   - B：全部用 WireGuard，配置统一，MTU 降到约 8920，ARM 节点吞吐会下降（幅度待 Stage 0 实测）。

4. **业务流量如何进入 TE netns**
   - A（推荐）：只接入指定的 VM、容器或网段，用 veth 加定向路由，root netns 只多一个 veth 和几条明细路由。
   - B：Stage 0–2 完全不接业务，只用 netns 内的测试地址，Stage 3 再决定。
   - C：让 prod-net 的部分前缀也走 TE。这会触碰你的隔离红线，不建议在 Stage 4 之前讨论。

5. **许可与开源策略**
   - A（推荐）：自研代码用 MIT 或 Apache-2.0，对 zebra-rs、cradle-rs（AGPL）和 swgp-go（AGPL）只借鉴思路，不拷贝代码。
   - B：接受 AGPL，直接复用 cradle-rs 的 eBPF SRv6 实现和 swgp-go 的混淆代码，换取开发速度。

---

**说明：** 按你的要求，本报告没有写入任何本地文件，也没有写 plan 文件。调研由三路只读的联网检索完成。上文所有标 **[未核实]** 的条目里，对设计影响最大的三条是：OCI DRG/RPC 对 IPv6 扩展头和 GRE 的放行情况、三款 CPU 上 WireGuard 与 XFRM 的实际吞吐、最小 tokio 守护进程的实际 RSS。它们分别由 Stage 0 和 Stage 1 的验收项覆盖。
