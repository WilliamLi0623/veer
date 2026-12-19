# Stage 0 实测报告：Linux 内核数据面 PoC 与底层能力矩阵（Mythos 评审修订版）

> 实测日期：2026-12-19 ~ 2026-12-20（UTC+8）  
> 隔离范围：`netns: srv6-lab`（全节点），WireGuard 端口段 `51900+`（Stage 0 使用 `51911–51931`，避开宿主既有 `51904`）。  
> 脱敏声明：本文档不包含任何真实公网 IP、Tailscale IP、VCN 公网 IPv6 GUA 或 WireGuard 密钥，统一使用占位符。脱敏原始输出摘录见 [`docs/stage0-evidence/README.md`](stage0-evidence/README.md)。

---

## 1. 结论速览（Mythos 评审后状态）

- **Stage 1（Rust 单向遥测探针 `te-probe`）可立即启动（Go）**：它仅依赖 UDP 探针、时间戳、gauge 固定和 `/metrics`，不依赖下文已修正的数据面 MTU 细节。
- **Stage 0 核心关键问题 C1 / C2 / M1 / M5 / M8 / M9 均已复测并修复闭环**；以下矩阵严格区分**已实测闭环**与**仍保留的采样/环境局限**（如 `M2` 吞吐样本量、`M3` 反向原生 IPv6 探测与映射对象归属、`M4` TYO/KIX 物理 NIC MTU 决策、`M10` fallback 设备）。

### 验收标准逐条核对

| # | 验收标准 | 评审后判定 | 证据与说明 |
| :-- | :-- | :-- | :-- |
| 1 | 去程仅经 SJC、回程仅经 TYO，抓包确认 | **通过** | `srv6-usid`（16+16 包）、`srv6-full`（14+13 包）、`sr-mpls`（`AF_PACKET` `0x8847` 双标签→单标签）全部抓包证实；`seg6local count` 计数增量精确（5×124+3×144=1052 B）。 |
| 2 | 外层无 Routing Header，开销 40 B | **通过** | `srv6-usid` 抓包为 `next-header IPIP(4)` / `IPv6(41)`，无 Routing Header；但须修正表述：`lblen 32 nflen 16` 共 6 槽位 = **最多 5 个节点跳 + 1 个功能号**。 |
| 3 | DRG 上 GRE / 原生 IPv6 / SRH 放行情况 | **部分通过** | 3 对 GRE 全放行且无分片 8976 B。原生 IPv6：`SJC↔TYO`、`SJC→KIX` 9000 B 通过；`TYO→KIX` 因 TYO 链路 MTU=1500 且 IPv6 RA 未带 `mtu 9000` 报 `Message too long`。SRH Type 4：`SJC→TYO`、`SJC→KIX`、`TYO→KIX` 放行；反向尚未逐一补测。 |
| 4 | `ping -M do` 实测 MTU 与配置一致 | **通过（补偿后）** | 单段 WG 1420（外层 UDP 1452 B 无分片已抓包）、GRE 8976、mGRE 1396 均通过；**`WAT→KIX` 经 C1 补偿 `mtu 1444` / `1420` 后，已严格断言 `EMSGSIZE`（`Message too long`）且 TCP 恢复正常**。 |
| 5 | `WAT↔SJC` WG 吞吐 ≥ 裸 80% | **通过（单轮参考，待 M2 多轮复测）** | TX 311/327 Mbps (95.1%)；RX 首测 `-t 5` 为 491/630 Mbps (77.9%，双侧高重传)，`-t 8` 为 631/654 Mbps (96.5%)。**仅作量级参考，不作统计精度结论**。 |
| 6 | `prod-net` BGP/Babel、Tailscale 无变化 | **通过（附 M10 偏离说明）** | `WAT` 4 个 BGP 会话（`Since` 未变）和 `igp_babel`（`fe80::193`）不变；4 节点 `tailscale status` 正常；`TYO-ARM:5201` 原有 `iperf3`（PID `1613894`）持续运行；`nf_hooks_lwtunnel=0`。**偏离记录**：加载 `ip_gre`/`ip6_gre` 会在 root 与 `prod-net` 生成 DOWN 态 `gre0`/`gretap0`/`erspan0`/`ip6tnl0`/`ip6gre0` fallback 设备（无路由/无流量影响，已从 `setup-node.sh` 移除无用 `ip6_gre`/`fou`/`fou6`）。 |

---

## 2. 实验节点环境清单与变更记录

| 角色 (NodeID) | 架构 / 规格 | 内核版本 | `iproute2` | 物理 NIC / 链路 MTU / IPv4 路由 MTU | DRG 对端所见 IP |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WAT` (`1`) | x86_64, 40 vCPU / 62 GiB | `7.0.14-34-pve` | `6.15.0` | `vmbr0` / 1500 / 1500（Symmetric NAT 后） | — |
| `SJC-ARM` (`2`) | arm64, 2 OCPU / 11 GiB | `6.12.121+deb13-arm64` | `6.15.0` | `enp0s6` (`10.0.0.x/24`) / **9000** / 9000 | `<SJC_DRG_NAT_IP>` (`10.3.0.x`) |
| `TYO-ARM` (`3`) | arm64, 2 OCPU / 11 GiB | `6.12.107+deb13-arm64` | `6.15.0` | `enp0s6` (`10.0.0.y/24`) / **1500** / **9000** | `<TYO_DRG_NAT_IP>` (`10.4.0.y`) |
| `KIX-x86-2` (`4`) | x86_64, 2 vCPU / 962 MiB (`E2.1.Micro`) | `6.12.117+deb13-cloud-amd64` | `6.15.0` | `ens3` (`10.2.0.z/24`) / **1500** / **9000** | `<KIX_DRG_IP>` (`10.2.0.z`) |

**宿主机变更清单（可审计）：**
- 补装软件包：`SJC-ARM`（`wireguard-tools`）；`TYO-ARM`、`KIX-x86-2`（`wireguard-tools`, `tcpdump`, `libpcap0.8t64`）。
- 未修改任何 OCI 安全列表规则、宿主防火墙规则、`netns: prod-net` 配置或 Tailscale 配置。
- 已知环境发现：
  1. `SJC-ARM` / `TYO-ARM` 本机网卡均为 `10.0.0.x/24`，跨 DRG RPC 互访时被映射为 `10.3.0.x` / `10.4.0.y`（具体 OCI 映射对象归属待从控制台确认，暂不假定为 DRG 原生特性）。
  2. `TYO-ARM` 系统时钟比 `SJC-ARM` 慢约 **15 秒**（证明 NTP 未收敛，印证 Stage 1 `CLOCK_MONOTONIC_RAW` 及 LSA 序列号防重放的必要性）。
  3. `/usr/share/iproute2/rt_protos` 将 `186` 映射为 `bgp`（`187=isis`, `188=ospf`, `189=rip`, `192=eigrp`）；**`199` 未分配**，Stage 2 生产环境切换为 `199`。
  4. `TYO-ARM` 与 `KIX-x86-2` 物理 NIC 链路 MTU 为 `1500` 而 IPv4 路由带 `mtu 9000`（非标准配置，IPv6 RA 未带 `mtu 9000` 导致 `TYO→KIX` IPv6 9000 B 直接报 `Message too long`）。Stage 1 守护进程启动时必须对每条邻接执行双向 DF 自检并按实测降级。

---

## 3. OCI DRG 底层能力矩阵（注：吞吐均为 `-t 5` 单样本参考，M2 待多轮补强）

| 链路 | 承载类型 | 放行结果 | 实测最大无分片 MTU | RTT (ms) | 单流 TCP recv | `-P 4` TCP recv | 备注 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SJC ↔ TYO` | 裸 DRG IPv4 | ✅ PASS | **9000 B** (`s=8972`) | `100.4` | 1,582 Mbps | 1,744 Mbps | TTL=62 |
| `SJC ↔ TYO` | 裸 DRG 原生 IPv6 | ✅ PASS | **9000 B** (`s=8952`) | `100.2` | 1,517 Mbps | — | `hlim=62`（备选承载记录，未证明是否绕 IGW） |
| `SJC ↔ TYO` | **Plain GRE (proto 47)** | ✅ PASS | **8976 B** (`v4 s=8948`, `v6 s=8928`) | `100.4` | 1,727 Mbps (0 retrans) | 1,744 Mbps | `tcpdump` 证实外层 `length 9000 [DF]` 无分片 |
| `SJC ↔ TYO` | 原生 IPv6 + SRH Type 4 | ✅ PASS (单向) | — | — | — | — | `sl=0`/`sl=1` + IPv6-in-IPv6 (`nh=41`) 均到达 |
| `SJC ↔ TYO` | WG-over-DRG (UDP) | ✅ PASS | **8920 B** (`v4 s=8892`) | `101.3` | 963 Mbps | 1,699 Mbps | 单流显著低于 GRE，支撑决策 3（单样本量级） |
| `SJC ↔ KIX` | 裸 DRG IPv4 / 原生 IPv6 | ✅ PASS | **9000 B** (`v4 s=8972`, `v6 s=8952`) | `107.7` | 318 Mbps (v4) | — | `SJC→KIX` v6 9000 B 补测通过 (108 ms) |
| `SJC ↔ KIX` | **Plain GRE (proto 47)** | ✅ PASS | **8976 B** | `107.2` | 303 Mbps | — | 无分片 |
| `SJC → KIX` | 原生 IPv6 + SRH Type 4 | ✅ PASS (ICMPv6) | — | — | — | — | `KIX` 安全列表拦测试 `UDP 51999` 与 `proto 41` |
| `TYO ↔ KIX` | 裸 DRG IPv4 / 原生 IPv6 | IPv4 ✅ / IPv6 1500 | IPv4 **9000 B** / IPv6 **1500 B** | `8.9` | 535 Mbps (v4) | — | `TYO→KIX` `v6 s=8952` 本地 `Message too long` |
| `TYO ↔ KIX` | **Plain GRE (proto 47)** | ✅ PASS | **8976 B** | `9.0` | 476 Mbps | — | 贴合 `E2.1.Micro` 480M 私网标称上限 |
| `TYO → KIX` | 原生 IPv6 + SRH Type 4 | ✅ PASS (ICMPv6) | — | — | — | — | `sl=0` 与 `sl=1` 均到达 (`hlim=62`) |

> 注：Plain GRE 无加密/认证；Stage 1–2 部署时安全列表须将 `proto 47` 限定到对端 IP，LSA 认证与防重放严禁依赖源 IP 或墙钟。

---

## 4. 三种数据面后端实测对比（含 C1 MTU 模型修正）

### 4.1 核心修正：Linux `seg6_iptunnel` 内层 MTU 补偿公式（C1）

Mythos 评审精准推导并经 `WAT → KIX` 实测 **100% 证实**：
- Linux `seg6_iptunnel` 计算内层 MTU 的真实规则为：  
  `内层 MTU = (路由 mtu, 若未设则取出口 dev sr0 的 MTU) − kernel_lwtunnel_headroom`
- 它**不会**把真实出口 underlay（如 `wg-sjc` 1420）的 MTU 反馈给内层！
- 对于 `encap.red` 单 carrier，`kernel_lwtunnel_headroom` 仍按 `40 + 24 = 64 B` 扣除（比真实 40 B 多扣 24 B）。
- **黑洞复现实证**：当 `sr0 mtu 9000` 且路由**不写 `mtu`** 时，`WAT → KIX` 的 `srv6-usid` 协商出 `pmtu:8936 mss:8884`，发出 231,021 B 仅 ACK 38 B，**TCP `receiver = 0.00 Mbps`（静默黑洞）**！
- **正确做法**：**路由必须显式写入补偿后的 `mtu`**，`route_mtu = min_path_underlay_mtu − real_overhead + kernel_lwtunnel_headroom`：

| 场景 | 真实开销 | 内核 headroom | 必须写入的路由 `mtu` | 实测内层 DF 边界（`EMSGSIZE`） |
| :--- | :--- | :--- | :--- | :--- |
| `srv6-usid` `encap.red` 单 carrier, WG 1420 | 40 B | 64 B | **1444** | IPv4/IPv6 **1380 B**（`1381` 报 `Message too long`） |
| `srv6-usid` `encap.red` 单 carrier, GRE 8976 | 40 B | 64 B | **9000** | **8936 B**（`8937` 报 `Message too long`） |
| `srv6-full` 2-SID `encap`, WG 1420 | 80 B | 80 B | **1420** | **1340 B**（`1341` 报 `Message too long`） |
| `srv6-full` 2-SID `encap.red`, WG 1420 | 64 B | 80 B | **1436** | **1356 B**（`1357` 报 `Message too long`） |
| `srv6-full` 1-SID `encap`, GRE 8976 | 64 B | 64 B | **8976** | **8912 B**（`8913` 报 `Message too long`） |

> 补偿 `mtu 1444` 后，`WAT → KIX` `srv6-usid` 的 `ss -ti` 精确变为 `pmtu:1380 mss:1328`，去程 TCP 立即从 `0.00 Mbps` 恢复至 `33.7 Mbps`（`KIX` 侧同步设为 `1444` 后反向 `-R` 为 `89.3 Mbps`）。

### 4.2 三后端综合对比

| 维度 | **`srv6-usid` *(默认)*** | **`srv6-full`** | **`sr-mpls`** |
| :--- | :--- | :--- | :--- |
| 封装格式与槽位 | NEXT-C-SID + `encap.red`（无 SRH；**6 槽位 = 最多 5 节点 + 1 功能号**） | 128-bit SID + SRH Type 4 | 标签栈 over GRE（公网需 GRE-over-WG） |
| 实际开销 | 固定 **40 B** | 2-SID `encap` **80 B** / `encap.red` **64 B** | 每标签 **4 B**（公网 GRE **+24 B**） |
| `WAT↔KIX` RTT / DF | `167.2 ms` / **1380 B**（`mtu 1444` 补偿） | `167.2 ms` / **1340 B**（`mtu 1420` 补偿） | `167.5 ms` / **1388 B**（内核原生精确） |
| `SJC→TYO` over GRE 单流（参考） | 1,426 Mbps（11 retrans；同 GRE 基线 1,727） | 1,370 Mbps（`-M 8800`, 0 retrans） | 1,555 Mbps（0 retrans） |
| 过 WireGuard | 原生直通 | 原生直通 | **不能直通**（实证 `TX errors` 0→2） |
| PMTU 语义 | 需控制面按补偿公式显式写入 `mtu` | 需控制面按补偿公式显式写入 `mtu` | 原生准确（出口即为真实隧道 dev） |
| ID 段隔离要求 | NodeID `0x0001..0xCFFF`，功能号 `0xD000..0xFFFF` | 无槽位碰撞风险 | 标签按邻接/VRF 分配（`platform_labels=4096`） |

---

## 5. `dst_cache` 绕过 IPv6 PBR 实锤复现（M1）

按 Mythos 建议消除 `genid` 混淆，在 **单条 `seg6` 路由、绑核 `taskset -c 0`、零规则变更** 下交替发送 `fwmark 1`（表 211 → `DEV_A`）与 `fwmark 2`（表 212 → `DEV_B`）：

| 节点 | 内核版本 | 预期交替出口 | 实测出口（4 包连续） | 结论 |
| :--- | :--- | :--- | :--- | :--- |
| `KIX-x86-2` | `6.12.117+deb13-cloud-amd64` | `gre-sjc` / `gre-tyo` | **4/4 全走 `gre-sjc`** | **命中 `dst_cache` 绕过 PBR** |
| `SJC-ARM` | `6.12.121+deb13-arm64` | `gre-tyo` / `gre-kix` | **4/4 全走 `gre-tyo`** | **命中 `dst_cache` 绕过 PBR** |
| `WAT` | `7.0.14-34-pve` | `wg-sjc` / `wg-tyo` | **4/4 全走 `wg-sjc`** | **同样命中 `dst_cache` 绕过 PBR** |

> **工程结论**：不仅 Debian `6.12.x`，连 Proxmox `7.0.14` 上 `seg6_iptunnel` 在单路由多 `fwmark` 场景下也会把外层查表钉死在 `dst_cache` 中首包选中的出口。**Stage 2 强制要求**：
> 1. 每个 Color 使用独立路由表/独立路由条目；
> 2. 强制下发高优先级保护规则 `ip -6 rule add pref 100 to <SID_BLOCK>/32 lookup main`，杜绝内层 `skb->mark` 污染外层 SID 查表。

---

## 6. 可复现脚本与手工测试项清单（M6）

已纳入仓库并完成加固（均强制 LF + 可执行位）：
- [`scripts/stage0/common.env.example`](../scripts/stage0/common.env.example) — 脱敏模板（`IF_PREFIX=s0-`、`MPLS_PLATFORM_LABELS=4096`、`NETNS` 白名单）
- [`scripts/stage0/setup-node.sh`](../scripts/stage0/setup-node.sh) — 支持 `--keygen-only`、`umask 077`、防 root 接口误删、SID 块 `pref 100` 保护与 `blackhole` 兜底、补偿 `mtu`、全对象标记 `proto/protocol`
- [`scripts/stage0/verify-dataplanes.sh`](../scripts/stage0/verify-dataplanes.sh) — 断言 `EMSGSIZE`、`seg6local count` 增量、无 `5211` 残留、`prod-net`/`tailscale`/`nf_hooks_lwtunnel` 红线
- [`scripts/stage0/teardown.sh`](../scripts/stage0/teardown.sh) — `NETNS` 白名单、先停进程、`table all` + `-6` + `-f mpls` + `rule protocol` 全量原子清理

**本文档中为一次性手工验证、未放入 `setup-node.sh` 的项（明确标注）：**
- `SJC↔TYO` / `SJC↔KIX` / `TYO↔KIX` 的 `iperf3`、WG-over-DRG 对比及 `1-SID` SRH 吞吐测试；
- 原始 Python `AF_PACKET` `0x8847` 标签栈嗅探器与原生 IPv6 SRH Type 4 探测脚本；
- `M1` `taskset -c 0` `dst_cache` 复现脚本与 `KIX` `fwmark 20` 双 Color 临时测试；
- `wireguard.ko` 原生 MPLS 丢弃验证（`encap mpls 9999 dev wg-sjc`）。
