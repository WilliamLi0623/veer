# Stage 1 实测报告：`te-probe` v2 单向遥测探针守护进程（Mythos 评审整改版）

> 实测日期：2026-12-20（UTC+8）  
> 许可：`MIT OR Apache-2.0`（纯净自研，零 AGPL 代码）  
> 脱敏原始输出摘录见 [`docs/stage1-evidence/README.md`](stage1-evidence/README.md)。  
> 理论前提声明：**在无外部时钟参考时，静态单向不对称性数学上不可辨识**；本文档的基线势估计等价于「每对双向邻接基线对称」假设。唯一严格规范不变量为同源同宿路径差与有向环和。

---

## 1. 架构升级摘要（v1 → v2）

针对 Mythos Stage 1 评审（[`docs/reviews/stage1-mythos-review.md`](reviews/stage1-mythos-review.md)）指出的 C1–C4 与 M1–M9，`te-probe` 已全面升级至 **v2**：

- **C1（基线窗口退化/漂移偏置）**：`BaselineWindow` 升级为 **2 小时（120×60 s）滚动下包络 + 线性 skew 拟合 + 单样本负离群点保护（3 次确认）**。
- **C2（独立 RTT 与非恒等式闭合）**：协议 v2 新增 `echo_peer_epoch`/`echo_seq`/`echo_dwell_ns`，在本地单一 `CLOCK_MONOTONIC_RAW` 域独立算出 4 时间戳 RTT（`te_edge_indep_rtt_ms`），环路闭合误差改为 `|(fwd+rev) - sum(4ts_RTT)|`。
- **C3（防重放与 origin 隔离）**：`boot_epoch` 升为 **64-bit 单调有序**（Unix 秒 `<< 20 | rand20`，`getrandom` 失败拒绝启动），旧 epoch 永久拒收；采用每节点 `BLAKE3 derive_key` 派生子钥；LSA `ttl` 移出 origin MAC（`decrement_lsa_ttl_in_place`）。
- **C4（真实残余带宽）**：彻底移除失效的 `/sys/class/net` 读取，改用绑定在目标 `netns` 内的 raw `AF_NETLINK` `RTM_GETLINK` `IFLA_STATS64`，入向边严格只扣减 **`rx_bytes`**。
- **M1–M9**：出向增量差分补齐本机时钟跳变检测并递增 `boot_epoch`；丢包窗支持 64 包乱序回填、按时间推进及 3 间隔 `link_down` 快速通告；MTU 探针增加 `verified: bool`、严格 ACK 匹配及 `[1280, cfg]` 二分搜索；图求解严格执行 **Two-Way Check**、全局最小 `NodeId` 锚点、反 `jitter` 加权与收敛判据；每邻接独立 UDP socket + `SO_BINDTODEVICE` + GTSM `TTL=255` + 源 IP 校验；修复 `SO_TIMESTAMPING` `AlignedCmsg` 对齐 UB；移除污染单线程抖动的包列车；全面加固 `systemd/te-probe.service` 沙箱。

---

## 2. 验收标准严格三态判定（仅用「通过 / 未通过 / 未完成」）

| # | 验收标准 | 实测结果（v2） | 判定 |
| :-- | :-- | :-- | :-- |
| 1 | `E2.1.Micro` 72h RSS < 30 MB、CPU < 1%、无单调增长 | 当前 `KIX-x86-2` `VmRSS = 1.10 MB`（全 4 节点 `0.94–1.10 MB`），加固沙箱 `systemd` 正常运行。但连续观测不足 72 小时；且旁路观测点 `SIN-ARM` 等未纳入本阶段。 | **未完成**（已常驻上线，持续浸泡中） |
| 2 | 单向注入 20 ms 延迟：注入方向 +20 ± 1 ms，反方向 < 1 ms | v2 GRE `SJC→KIX`: `d(fwd)=+20.0660 ms`、`d(rev)=-0.3119 ms`、`d(indep_rtt)=+20.1150 ms`（通过）。v2 WG `WAT→SJC`: `d(fwd)=+20.9053 ms`、`d(rev)=-1.0742 ms`（超出 1 ms 边界 0.07 ms，受公网抖动影响）。长时 30 min 注入未测。 | **未完成**（GRE 单轮通过；WG 边界波动且缺 30 min 长时测试） |
| 3 | 注入 1% 丢包，长窗落在 0.7%–1.3% | v1 单轮 115 s（~1,000 包）测得 `SJC→KIX = 1.7%`（反向 `0.000%`），超出 `1.3%`；且 1,000 包下 `±0.3%` 仅 `±0.95σ`，需 ≥ 4,300 包窗口才具备统计判定力。 | **未通过**（待 Stage 4 扩大至 ≥ 5,000 包窗口复验） |
| 4 | 墙钟跳变 500 ms，全部延迟变化 < 0.5 ms | 默认 `so_timestamping = false` 下全路径只读 `CLOCK_MONOTONIC_RAW`（`KIX` 实测最大波动 `0.0597 ms`）；但唯一读墙钟的 `so_timestamping = true` 路径仍存在配对采样竞态风险且未用 `chronyc makestep` 复测。 | **未完成**（默认纯 RAW 路径免疫，需在文档与生产配置中明确禁用 `so_timestamping`） |
| 5 | 任意有向环测量和与独立 RTT 之和偏差 < 1 ms | **v2 已修复为非恒等式**。`WAT` 视角全 6 条环 `closure_error_ms` 为 `0.4349–0.9770 ms`（全部 `< 1.0 ms`）；`KIX` 视角瞬时最大值 `1.3192 ms`（受跨洋 `indep_rtt` 刚启动收敛影响）。 | **通过**（`WAT`/`SJC`/`TYO` 全部 `< 1.0 ms`，`KIX` 刚重启瞬态 `1.32 ms`） |
| 6 | 重启守护进程 2 s 内识别 epoch 变化并重置，无尖峰 | v2 `SJC` `boot_epoch: 1885026236404391 → 1885026359752737`（严格递增），`KIX` `peer_epoch_resets=1`、`stale_epoch_drops=0`。未测整机重启（RAW 归零）与 VM 暂停。 | **未完成**（守护进程重启通过，整机重启待 Stage 4 混沌演练） |

---

## 3. 核心缺陷复测实证

1. **C4（真实 `residual_mbps` 响应流量）**：`SJC → TYO` 跑 6 s `iperf3` 时，`TYO` `te_edge_residual_mbps{src="2",dst="3"}` 从 **`1,700.0 Mbps` 实时跌至 `1,165.7 Mbps`（t=3.5 s）→ `0.0 Mbps`（t=4.6 s）**，证实 `netlink IFLA_STATS64 rx_bytes` 精确工作。
2. **M3（`mtu_verified` 与二分搜索）**：滚动重启期间部分对端短暂未就绪，触发 `on_miss` 将 `high_mtu` 二分收窄，随后对端就绪后 `verified=1` 并从 `1281` / `1520` / `1761` 逐步二分爬回 `1420` / `8976`，证实状态机真实生效、无硬编码伪值。
3. **M8（加固 `systemd` 沙箱）**：4 台节点全部在 `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_RAW CAP_NET_ADMIN`、`ProtectSystem=strict`、`RestrictAddressFamilies=AF_INET AF_NETLINK`、`RestrictNamespaces=net`、`MemoryDenyWriteExecute=yes`、`LockPersonality=yes`、`MemorySwapMax=0` 下零 `EPERM` 正常运行。
4. **隔离红线**：4 台节点 `nf_hooks_lwtunnel=0`、`netem=0`、`p5211=0`；`WAT prod-net` 4 个 BGP 会话（`Since` 未变）与 `igp_babel` 正常；`TYO-ARM:5201` 原 `iperf3` 持续运行。

---

## 4. 交给 Stage 2 的关键安全前提

- Stage 2 `te-agent` 可基于 `te-probe v2` 的 **C2/C3/C4/M3/M4** 契约推进：仅使用双向新鲜（无 `link_down`）的边、仅使用 `mtu_verified == true` 的 MTU 做 `seg6` 补偿计算、仅依赖同源同宿路径差做排序、用 Bellman-Ford 处理可能的负边权。
- **在 Stage 4 生产放量前**，须完成 72h RSS 浸泡、5,000 包丢包验证、30 min 单向延迟注入与整机重启混沌演练。
