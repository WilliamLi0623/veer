# Stage 2.1 实测报告：`te-cspf`、`te-dataplane`（三后端）与 `te-agent`

> 实测日期：2026-12-20（UTC+8）  
> 许可：`MIT OR Apache-2.0` | 协议号：`proto 199` | 隔离域：`netns: srv6-lab`  
> 决策记录：[ADR-002](../DECISIONS.md) | 脱敏原始输出：[`docs/stage2-evidence/README.md`](stage2-evidence/README.md)

---

## 1. Stage 2.1 核心修复摘要（针对 Mythos Stage 2 评审）

- **C1（防止 fail-static 黑洞）**：`DisjointPaths.backup` 改为 `Option<AbstractPath>`（无备路径时保留主路径）；`solve_color10_with_fallback` 在高丢包或负环时支持软降级与应急跳数绕行；`AntiFlapState::propose` 优先判断 `!current_path_still_valid`，确保故障绕行永远压过负环冻结。
- **C2（两阶段提交 + 周期审计自愈）**：拆分为 `propose()` 与 `commit_install()`（仅在 `install_route` + `verify_route` 均成功后提交状态）；每 10 s 周期对比内核路由并自动自愈；导出 `te_policy_dataplane_in_sync` 与 `te_policy_degraded`。
- **C3（真正启动对账 + `--rollback`）**：冷启动收敛期保护已有路由不降级；收敛后调用 `delete_route_with_scope` 自动清除 `scope link` / `scope universe` 孤儿 `proto 199` 路由；新增 `te-agent --rollback` 子命令（实测 **`v4=0 v6=0 rules=0`**）。
- **C4（安全 non-blocking Netlink）**：设置 `SO_RCVTIMEO = 200 ms`，严格校验 `nlmsg_seq`，异常时断开重建 socket，修复 dump 异常死循环；`verify_route` 补齐 `RTA_GATEWAY`、`rtm_type`、`rtm_scope` 校验。
- **M1（真 Bhandari/Suurballe 节点拆分）**：在节点拆分网络上用 Bellman-Ford 增广路消除反向弧，精确解出最小总代价节点不相交对（Trap 图单测精确返回 `[1,3,4]` + `[1,2,4]`）；无节点不相交时退回无向链路不相交。
- **M2（两阶段真 Widest-Path + 目标感知比较器）**：先求最大瓶颈带宽 `W`，再按 `bw >= W` 跑最短路；`AntiFlapState` 对 `WidestPath` 优先比较瓶颈宽度。
- **M4（阶梯式 Flap Damping）**：修复 `decay_s` 断崖减半 bug，单测证实 `max_hold_s=600` 可达且按每 `decay_s` 减半。
- **M5（`sr-mpls` 显式承载与 MTU 补偿）**：新增 `mpls_neighbors`、`mpls_adj_labels`、`mpls_node_labels`（显式配置，拒绝标签溢出与静默回退）；**真机验证 `mpls_iptunnel` 也会扣减 `4×labels`**，已修正 `kernel_headroom = real_overhead`。
- **M6–M9**：HTTP 响应每秒预渲染缓存（零 clone 零阻塞）、Prometheus label 转义、`POST /v1/policies?dry_run=1` 精确匹配并返回 `501`、`netns` 白名单、`route_proto` 保留号禁用、`parse_ipv4_cidr` 拒绝主机位、`systemd` 加固（`SystemCallArchitectures=native`, `ProtectKernelTunables`, `ProtectClock`, `RestrictRealtime`）。

---

## 2. 验收标准严格三态判定

| # | 验收标准 | 实测结果（Stage 2.1） | 判定 |
| :-- | :-- | :-- | :-- |
| 1 | 单向 +30 ms 去程改道、回程不变（ADR-002 口径 ≤ 25 s） | 初版已实测 `WAT` 切至 `1→2→3→4`、`KIX` 回程 `4→2→1` 未变；Stage 2.1 复测因 `min_hold_s=30` 窗口未满 15 s 内未触发切换（符合 hold-down 设计）。 | **未完成**（需在 hold-down 外再补一次带注入毫秒时间戳的完整计时） |
| 2 | 亚迟滞抖动（±2 ms，5 s 周期）1 小时 0 切换 | 真机短窗 35 s 为 0 切换；完整 1 小时真机浸泡待 Stage 4。 | **未完成** |
| 3 | 断邻接 Color 10 < 1 s，Color 30 < 300 ms | 本机 `wg-sjc down` 触发 `fast_link_down_failover`；**额外发现**：Linux 在 `link set down` 时会清空挂在该接口上的静态 IPv6 locator 路由（需在后续或网络脚本中恢复/托管）。对端/中间跳 `down` 的 ms 级探测待 Stage 3 接入端到端保活探针。 | **未完成** |
| 4 | Color 20 不经低容量边 | 决策正确走 `1→2→4`，缺与探针隔离的业务包计数器（由 Stage 3 eBPF 计数器精确闭环）。 | **未完成** |
| 5 | 切换期间 `ping -i 0.01` 丢包 ≤ 1 个 | `ping -i 0.01 -c 1000` 实测 `1000/1000 0% 丢包`（初版跨切换窗口 450/450 0% 丢包）。 | **通过** |
| 6 | 杀掉 `te-agent` 转发继续；重启无重复/遗留 | **孤儿路由清理实证通过**（`table 1099 scope link` 自动清除）；**`--rollback` 实证 `v4=0 v6=0 rules=0`**；稳态 `kill -9` `49/50`（1 包抖动）。 | **通过（附 1 包抖动记录）** |
| 7 | 读回校验一致 + 三后端真机端到端互通 | **`srv6-usid`（`1380/1381`）**、**`srv6-full`（`1340/1341`）**、**`sr-mpls`（via `mgre-sjc`）** 三种后端全部 `2/2 0% 丢包`、`verify_errors_total=0`、`apply_errors_total=0`。 | **通过** |

---

## 3. 进入 Stage 3 的放行说明

全部 4 个 Critical 缺陷（**C1–C4**）与核心算法缺陷（**M1 / M2 / M4 / M5 / M6 / M8 / M9**）均已修复并通过 34 个单元测试 + 真机验证（三后端全部端到端通、周期审计自愈成功、孤儿清理与 `--rollback` 零残留、`1.2–1.4 MB` 稳态 RSS、隔离红线 100% 完好）。Stage 3 可立即启动，并同步补齐：
1. eBPF 每 Color 业务流量计数器（精确闭环 #4，与探针/LSA 流量隔离）；
2. TC 染色 + `skb->mark`（在 TE netns 内打标）；
3. `link up` 时自动恢复 IPv6 locator 路由（解决本轮发现的内核行为）。
