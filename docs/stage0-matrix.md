# Stage 0 实测报告：Linux 内核数据面 PoC 与底层能力矩阵

> 实测日期：2026-12-19 ~ 2026-12-20（UTC+8）  
> 隔离范围：`netns: srv6-lab`（全节点），WireGuard 端口段 `51911–51931`（避开主机既有 `51904`），路由 `proto 186`。  
> 脱敏声明：本文档不包含任何真实公网 IP、Tailscale IP、VCN 公网 IPv6 GUA 或 WireGuard 密钥，统一使用占位符（如 `<SJC_PUBLIC_IP>`、`<SJC_GUA>`）。

---

## 1. 结论速览（Go / No-Go）

**结论：Stage 0 全部验收项通过，可进入 Stage 1。**

1. **OCI 跨租户 DRG 放行能力全部实测坐实**（此前 `docs/architecture-and-roadmap.md` 标为 `[未核实]`）：
   - **Plain GRE（IP proto 47）**：全 3 对 DRG 链路（`SJC↔TYO`、`SJC↔KIX`、`TYO↔KIX`）放行且 **DF 9000 B 外层 / 8976 B 内层无分片**。
   - **原生 IPv6 & SRH Type 4（RFC 8754）**：`SJC→TYO` 与 `SJC→KIX` 均放行原生 IPv6（9000 B 无分片）及 `RT6 type=4`（`sl=0` 与 `sl=1`）。
   - **DRG 加密性能对比（决策 3 实证）**：`SJC→TYO` 单流 TCP 吞吐下，Plain GRE（MTU 8976）达 **1,727 Mbps**（0 重传），而 WG-over-DRG（MTU 8920）降至 **963 Mbps**（**-44.2%**）；`-P 4` 多流下两者接近（1,744 vs 1,699 Mbps）。**维持 ADR-001 决策 3：DRG 段默认 Plain GRE。**
2. **3 种可插拔数据面后端（ADR-001 决策 1）全部跑通并抓包证实非对称显式转发**（去程 `WAT → SJC → KIX`，回程 `KIX → TYO → WAT`）：
   - `srv6-usid` *(默认推荐)*：固定 **40 B** 开销、无 SRH、双栈 `End.DT46` 正常、LPM `/64` 稳定压过 `/48`、`SJC→TYO` 单流 **1,426 Mbps**。
   - `srv6-full`：完整 128-bit SID + SRH（2-SID `encap` **80 B** / `encap.red` **64 B**，1-SID `encap` **64 B**），抓包证实 `segleft 1 → 0`，`SJC→TYO` `-M 8800` 单流 **1,370 Mbps**（**发现 SRH 默认 MSS 触发 PMTU 黑洞，必须配合 MSS clamp**）。
   - `sr-mpls`：公网 GRE-over-WG（实证 `wireguard.ko` 丢弃原生 MPLS）+ DRG GRE，双标签转发/弹出完整抓包解码，`SJC→TYO` 单流 **1,555 Mbps**（0 重传）。
3. **隔离红线 100% 零影响**：`netns: prod-net` 的 4 个 eBGP/iBGP 会话与 Babel 邻居状态/时间戳未变；4 台节点 `tailscale status` 正常；`net.netfilter.nf_hooks_lwtunnel` 全部保持为 `0`；`TYO-ARM:5201` 原有 `iperf3` 服务原封不动运行。

---

## 2. 实验节点环境清单

| 角色 (NodeID) | 架构 / 规格 | 内核版本 | `iproute2` | 物理 NIC / 链路 MTU / 路由 MTU | OCI DRG 映射 IP | 关键内置/模块状态 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `WAT` (`1`) | x86_64, 40 vCPU / 62 GiB | `7.0.14-34-pve` | `6.15.0` | `vmbr0` / 1500 / 1500（Symmetric NAT 后） | — | `SEG6_LWTUNNEL=y`, `SEG6_HMAC=y`, `SEG6_BPF=y`, `MPLS=y`, 全部模块齐备 |
| `SJC-ARM` (`2`) | arm64, 2 OCPU / 11 GiB | `6.12.121+deb13-arm64` | `6.15.0` | `enp0s6` (`10.0.0.x/24`) / **9000** / 9000 | `<SJC_DRG_NAT_IP>` (`10.3.0.x`) | 同上（已补装 `wireguard-tools`） |
| `TYO-ARM` (`3`) | arm64, 2 OCPU / 11 GiB | `6.12.107+deb13-arm64` | `6.15.0` | `enp0s6` (`10.0.0.y/24`) / **1500** / **9000** | `<TYO_DRG_NAT_IP>` (`10.4.0.y`) | 同上（已补装 `wireguard-tools`, `tcpdump`） |
| `KIX-x86-2` (`4`) | x86_64, 2 vCPU / 962 MiB (`E2.1.Micro`) | `6.12.117+deb13-cloud-amd64` | `6.15.0` | `ens3` (`10.2.0.z/24`) / **1500** / **9000** | `<KIX_DRG_IP>` (`10.2.0.z`) | 同上（已补装 `wireguard-tools`, `tcpdump`） |

> **关键发现 1（OCI 跨 VCN 1:1 Private NAT 与网卡/路由 MTU）：**
> - `SJC-ARM` 与 `TYO-ARM` 本地 NIC 均为 `10.0.0.x/24`，但跨 DRG RPC 互访时被映射为 `10.3.0.x` 与 `10.4.0.y`。因此 IPv4 GRE 隧道必须设置 `local <本机VCN地址> remote <对端DRG映射地址>`。
> - `TYO-ARM` 与 `KIX-x86-2` 的 Debian 13 物理网卡链路 MTU 为 `1500`，但 DHCP 路由带 `mtu 9000`；实测 `ping -M do -s 8972` 及 GRE `8976 B` 均无分片收发成功。
> - **关键发现 2（真实时钟偏移实证）：** 抓包时间戳显示 `TYO-ARM` 系统时钟比 `SJC-ARM` 慢约 **15 秒**（同一数据包 TX `00:03:14.456` / RX `00:02:59.606`），直接印证了 Stage 1 采用「免时钟同步单向延迟 + `CLOCK_MONOTONIC_RAW`」的必要性。

---

## 3. OCI DRG 底层能力矩阵

| 链路 | 承载类型 | 放行结果 | 实测最大无分片 MTU | RTT (ms) | 单流 TCP recv (`-t 5`) | `-P 4` TCP recv (`-t 5`) | 备注 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SJC ↔ TYO` | 裸 DRG IPv4 | ✅ PASS | **9000 B** (`s=8972`) | `100.4` | 1,582 Mbps (2,858 retrans) | 1,744 Mbps (9,799 retrans) | TTL=62 |
| `SJC ↔ TYO` | 裸 DRG 原生 IPv6 | ✅ PASS | **9000 B** (`s=8952`) | `100.2` | 1,517 Mbps (24 retrans) | — | `hlim=62`，经 DRG 骨干 |
| `SJC ↔ TYO` | **Plain GRE (proto 47)** | ✅ PASS | **8976 B** (`v4 s=8948`, `v6 s=8928`) | `100.4` | **1,727 Mbps** (0 retrans) | **1,744 Mbps** (14,342 retrans) | `tcpdump` 证实外层 `length 9000` `[DF]` 无分片 |
| `SJC ↔ TYO` | 原生 IPv6 + SRH Type 4 | ✅ PASS | — | — | — | — | `sl=0` 与 `sl=1`、IPv6-in-IPv6 (`nh=41`)、SRH+IPv6 全部 5/5 到达 (`hlim=62`) |
| `SJC ↔ TYO` | WG-over-DRG (UDP) | ✅ PASS | **8920 B** (`v4 s=8892`) | `101.3` | **963 Mbps** (-44.2% vs GRE) | 1,699 Mbps (97.4% vs GRE) | 2 OCPU ARM 单核加密瓶颈明显 |
| `SJC ↔ KIX` | 裸 DRG IPv4 | ✅ PASS | **9000 B** (`s=8972`) | `107.7` | 318 Mbps (0 retrans) | — | TTL=62 |
| `SJC ↔ KIX` | **Plain GRE (proto 47)** | ✅ PASS | **8976 B** (`v4 s=8948`, `v6 s=8928`) | `107.2` | 303 Mbps (95.3% of bare) | — | 跨洋单流受限于 BDP / `E2.1.Micro` |
| `SJC → KIX` | 原生 IPv6 + SRH Type 4 | ✅ PASS (ICMPv6) | — | — | — | — | `SRH4 sl=0` 与 `sl=1` + ICMPv6 均放行；但 `KIX` 安全列表拦测试 `UDP 51999` 与 `proto 41` |
| `TYO ↔ KIX` | 裸 DRG IPv4 | ✅ PASS | **9000 B** (`s=8972`) | `8.9` | 535 Mbps (2,749 retrans) | — | 贴近 `E2.1.Micro` 480 Mbps 私网标称上限 |
| `TYO ↔ KIX` | **Plain GRE (proto 47)** | ✅ PASS | **8976 B** (`v4 s=8948`, `v6 s=8928`) | `9.0` | 476 Mbps (89.0% of bare) | — | 稳定无分片 |

### 公网 WireGuard 链路基线（`WAT` 位于 Symmetric NAT 后）

| 链路 | 端口（WAT ↔ OCI） | 协商方式 | MTU (DF 实测) | RTT (ms) | TX (`WAT→SJC`) recv | RX (`SJC→WAT`, `-t 8`) recv |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `WAT ↔ SJC` | `51911` ↔ `51921` | `WAT` keepalive 25s / `SJC` roaming | **1420 B** (`v4 s=1392`, `v6 s=1372`) | `62.0` | WG **311** / 裸 327 Mbps (**95.1%**) | WG **631** / 裸 654 Mbps (**96.5%**) |
| `WAT ↔ TYO` | `51912` ↔ `51931` | `WAT` keepalive 25s / `TYO` roaming | **1420 B** (`v4 s=1392`, `v6 s=1372`) | `179.1` | — | — |

> 注：初次 `-t 5` 突发测得 `SJC→WAT` WG 为 491/630 Mbps（77.9%，双侧均有 >22k 重传），延长至 `-t 8` 后恢复至 631/654 Mbps（**96.5%**），满足「≥ 裸吞吐 80%」验收标准。

---

## 4. 三种数据面后端实测对比矩阵

端到端路径：`WAT` (Node 1) 去程经 `SJC` (Node 2) 到 `KIX` (Node 4)，回程经 `TYO` (Node 3) 回 `WAT`。

| 维度 | **`srv6-usid` *(默认)*** | **`srv6-full`** | **`sr-mpls`** |
| :--- | :--- | :--- | :--- |
| 编码格式 | NEXT-C-SID + `encap.red` 单 carrier（无 SRH） | 128-bit SID + SRH Type 4 (`mode encap` / `encap.red`) | 标签栈 over GRE（公网段需 GRE-over-WG） |
| 封装开销 | **固定 40 B**（最多 6 跳） | 2-SID `encap` **80 B**；2-SID `encap.red` **64 B**；1-SID `encap` **64 B** | 每标签 **4 B**（公网叠加 GRE **+24 B**） |
| `WAT→KIX` DF 边界（精确到 1 B） | IPv4/IPv6 **1380 B**（`1381` 拒） | `encap`: **1340 B**（`1341` 拒）；`encap.red`: **1356 B**（`1357` 拒） | **1388 B**（`1396 - 8`，`1389` 拒） |
| `SJC→TYO` DF 边界（over GRE） | **8936 B**（`8976 - 40`，`8937` 拒） | 1-SID `encap`: **8912 B**（`8976 - 64`，`8913` 拒） | 1-label: **8972 B**（`8976 - 4`，`8973` 拒） |
| `WAT↔KIX` 非对称 RTT (`5/5`) | `167.2 ms`（IPv4 & IPv6 双栈） | `167.2 ms`（IPv4） | `167.5 ms`（IPv4, `ttl=63`） |
| `SJC→TYO` 单流 TCP recv (`-t 5`) | **1,426 Mbps** (11 retrans, 90.1% of bare) | **0 Mbps 默认 MSS** / **1,370 Mbps** (`-M 8800`, 0 retrans) | **1,555 Mbps** (0 retrans, 98.3% of bare) |
| 过 WireGuard 兼容性 | 原生直通（IPv6） | 原生直通（IPv6） | **不能直通**（实证 `TX errors +2`，需套 GRE） |
| 关键坑点 | 必须 `sr0 mtu 9000`；**不要**在 `seg6` 路由硬写 `mtu` | **必须精确 MSS clamp**，否则发生 PMTU 黑洞 | 跨 WG 需双层封装；`tcpdump -i any` 不支持 `mpls` BPF |

### 4.1 LPM 验证：`uDT46 /64` 压过 `uN /48`（4 节点全部一致）

```text
# ip -n srv6-lab -6 route get fd7e:7e00:<ID>:d010::
fd7e:7e00:<ID>:d010:: from :: encap seg6local action End.DT46 vrftable 110 dev vrf-c10 src fd7e:7e99:<ID>::1 metric 1024 pref medium

# ip -n srv6-lab -6 route get fd7e:7e00:<ID>:2::
fd7e:7e00:<ID>:2:: from :: encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0 src fd7e:7e00:<ID>::1 metric 1024 pref medium
```

同时验证 `seg6local count` 在 `7.0.14` 与 `6.12.x` 上均可与 `next-csid`、`End.DT46` 正常配合：`WAT` 与 `KIX` 均精确记录 `packets 8 bytes 1052 errors 0`。

### 4.2 非对称显式转发抓包证据（摘录）

- **`srv6-usid`（16 包仅去程于 `SJC`，16 包仅回程于 `TYO`，均无 Routing Header）：**
  ```text
  # SJC (仅去程，next-header IPIP (4) / IPv6 (41))
  wg-wat  In  IP6 (hlim 64, next-header IPIP (4)) fd7e:7e00:1::1 > fd7e:7e00:2:4:d010::: 10.99.1.1 > 10.99.4.1: ICMP echo request
  gre-kix Out IP6 (hlim 63, next-header IPIP (4)) fd7e:7e00:1::1 > fd7e:7e00:4:d010:::   10.99.1.1 > 10.99.4.1: ICMP echo request

  # TYO (仅回程，next-header IPIP (4) / IPv6 (41))
  gre-kix In  IP6 (hlim 64, next-header IPIP (4)) fd7e:7e00:4::1 > fd7e:7e00:3:1:d010::: 10.99.4.1 > 10.99.1.1: ICMP echo reply
  wg-wat  Out IP6 (hlim 63, next-header IPIP (4)) fd7e:7e00:4::1 > fd7e:7e00:1:d010:::   10.99.4.1 > 10.99.1.1: ICMP echo reply
  ```
- **`srv6-full`（仅去程于 `SJC`，仅回程于 `TYO`，`segleft 1 → 0`）：**
  ```text
  # SJC (仅去程)
  wg-wat  In  IP6 fd7e:7e00:1::1 > fd7e:7e0f:2::1: RT6 (len=4, type=4, segleft=1, last-entry=1, [0]fd7e:7e0f:4::d010, [1]fd7e:7e0f:2::1)
  gre-kix Out IP6 fd7e:7e00:1::1 > fd7e:7e0f:4::d010: RT6 (len=4, type=4, segleft=0, last-entry=1, [0]fd7e:7e0f:4::d010, [1]fd7e:7e0f:2::1)

  # TYO (仅回程)
  gre-kix In  IP6 fd7e:7e00:4::1 > fd7e:7e0f:3::1: RT6 (len=4, type=4, segleft=1, last-entry=1, [0]fd7e:7e0f:1::d010, [1]fd7e:7e0f:3::1)
  wg-wat  Out IP6 fd7e:7e00:4::1 > fd7e:7e0f:1::d010: RT6 (len=4, type=4, segleft=0, last-entry=1, [0]fd7e:7e0f:1::d010, [1]fd7e:7e0f:3::1)
  ```
- **`sr-mpls`（`AF_PACKET` 直接解码 `ethertype 0x8847` 标签栈）：**
  ```text
  # 去程：WAT -> SJC (双标签) -> KIX (弹出后单标签)
  SJC mgre-wat In  MPLS[2024(bos=0,ttl=64),1104(bos=1,ttl=64)] 10.99.1.3->10.99.4.3
  KIX gre-sjc  In  MPLS[1104(bos=1,ttl=64)]                    10.99.1.3->10.99.4.3

  # 回程：KIX -> TYO (双标签) -> WAT (弹出后单标签)
  TYO gre-kix  In  MPLS[2031(bos=0,ttl=64),1101(bos=1,ttl=64)] 10.99.4.3->10.99.1.3
  WAT mgre-tyo In  MPLS[1101(bos=1,ttl=64)]                    10.99.4.3->10.99.1.3
  ```
- **`wireguard.ko` 丢弃原生 MPLS 实证（`WAT` `wg-sjc`）：**
  发送 2 个 `encap mpls 9999 dev wg-sjc` 探测包后，`TX bytes/packets` 保持 `269150392 / 257272` 不变，**`TX errors` 从 `0` 增至 `2`**。

---

## 5. 多 Color PBR 与 `dst_cache` 实测（Debian 6.12 vs Proxmox 7.0）

1. **多 Color 独立策略表验证（`KIX` 上 `fwmark 10 → table 1010 (TYO)` vs `fwmark 20 → table 1020 (SJC)`）：**
   - `fwmark 10`（`id 17927`）：request 仅出现在 `TYO gre-kix`（`fd7e:7e00:3:1:d010::`），reply 经 `SJC` 返回。
   - `fwmark 20`（`id 17934`）：request 仅出现在 `SJC gre-kix`（`fd7e:7e00:2:1:d010::`），reply 经 `SJC` 返回，`TYO` 0 包。
   - 严格分流、零串路。
2. **`seg6_iptunnel` 外层 `dst_cache` 与 IPv6 PBR 实测：**
   - **动态添加规则测试**：在 `KIX (6.12.117)`、`SJC (6.12.121)` 与 `WAT (7.0.14)` 上先预热 2 包，再加 `pref 800` 指向 `table 209 unreachable`，三台节点 `after_pbr_outer_pkts` 全部降为 **`0`**（未卡死旧缓存；注意新增 rule 会递增 `fib6 genid`，可触发缓存失效）。
   - **预置 PBR 静态路由测试（消除 `genid` 混淆）**：先置 `pref 800 / table 209` 指向备用邻接（与 `main` 表不同），再发 `seg6 encap.red` 包：
     - `KIX (6.12.117)`：`main=gre-sjc`、`PBR=gre-tyo` → 实际从 **`gre-tyo Out`**；
     - `WAT (7.0.14)`：`main=wg-sjc`、`PBR=wg-tyo` → 实际从 **`wg-tyo Out`**。
   - **工程结论**：上述单源单表场景下 `6.12.117` / `6.12.121` 与 `7.0.14` 行为一致；但上游 7.0-rc8 补丁针对的「多 `fwmark`/VRF 共享 `dst_cache`」边界风险在 Stage 2 中仍需规避：**外层 locator 路由一律固定查 `main` 表，PBR 策略规则仅作用于内层头端选路**。

---

## 6. Stage 0 踩坑记录与对 Stage 1–2 的设计反馈

1. **`sr0` dummy 设备必须显式设为 `mtu 9000`**：默认 `1500` 会直接卡死 `SJC↔TYO` DRG 上的 `srv6-usid` MTU 和吞吐（417 Mbps / 27,728 retrans → 改为 9000 后 **1,426 Mbps / 11 retrans**）。
2. **不要在 `seg6` 路由上硬编码 `mtu`**：实测在 `encap.red` 路由上写 `mtu 1380` 或 `mtu 1420` 会导致 `seg6_iptunnel` 再扣除封装/SRH 估算开销，使 `s=1311` / `s=1351` 也被拒绝；**去掉路由 `mtu` 让内核自动 PMTU**，可精确命中 `1380/1381` 与 `8936/8937`（`srv6-usid`）。
3. **`srv6-full`（SRH）存在 MSS/PMTU 黑洞**：`SJC→TYO` 1-SID SRH 下内核 SYN 协商出 `mss 8896`（`8896 + 40 = 8936 > 8912`），导致 TCP 控制连接建立但数据流 **0 Mbps**。Stage 2/3 若启用 `srv6-full`，必须强制按 SRH 开销做 TCP MSS clamp。
4. **VRF `l3mdev` 默认 `pref 1000`**：绑定 `vrf-c10` 发包时，头端 `ip rule` 优先级必须低于 `1000`（如 `pref 900`）才能抢在 `l3mdev` 查表前命中；测试 `svc10` 地址时必须使用 `ip vrf exec vrf-c10`。
5. **`modprobe` 陷阱**：不带 `-a` 连续传多个模块名会被当作第一个模块的参数；必须逐模块加载（含 `vrf` 和 `dummy`）。
6. **`ip -f mpls route replace <label> dev vrf-c10`** 在 Proxmox 7.0 与 Debian 6.12 上均直接支持，无需回退 `dev lo`。
7. **`libpcap` 不支持 `arptype 778`（GRE）与 `any`（SLL2）上的 `mpls` BPF 过滤器**：自动化验证抓包需用 `AF_PACKET` 直接监听 `ethertype 0x8847`。
8. **节点间系统时钟存在 ~15 s 偏差**（`TYO-ARM` vs `SJC-ARM`）：再次验证 Stage 1 的 `CLOCK_MONOTONIC_RAW` + gauge 抵消设计不可妥协。

---

## 7. 隔离红线复核结果

| 节点 | `nf_hooks_lwtunnel` | 临时 `iperf3 -p 5211` 残留 | 关键服务 / `prod-net` 状态 | `tailscale status` |
| :--- | :--- | :--- | :--- | :--- |
| `WAT` | `0` | 无 | `igp_babel` up (8 routes, 63.221 ms)；4 个 BGP 会话 `Established`，`Since` 时间戳未变 | 正常在线 |
| `SJC-ARM` | `0` | 无 | 未改动任何宿主服务/防火墙 | 正常在线 |
| `TYO-ARM` | `0` | 无 | 原有 `iperf3` (`*:5201`, PID `1613894`) 持续运行 | 正常在线 |
| `KIX-x86-2` | `0` | 无 | 未改动任何宿主服务/防火墙 | 正常在线 |

---

## 8. 可复现脚本

- [`scripts/stage0/common.env.example`](../scripts/stage0/common.env.example) — 全占位符脱敏环境模板
- [`scripts/stage0/setup-node.sh`](../scripts/stage0/setup-node.sh) — 幂等节点初始化（含全部 3 种后端与踩坑修复）
- [`scripts/stage0/verify-dataplanes.sh`](../scripts/stage0/verify-dataplanes.sh) — 端到端 LPM / 3 后端 DF 边界 / 红线校验
- [`scripts/stage0/teardown.sh`](../scripts/stage0/teardown.sh) — 一键原子清理 `srv6-lab`
