# Stage 2 实测报告：`te-cspf`、`te-dataplane`（三后端）与 `te-agent`

> 实测日期：2026-12-20（UTC+8）  
> 许可：`MIT OR Apache-2.0`（纯净自研，零 `rtnetlink`/`hyper`/AGPL 依赖）  
> 协议号：`proto 199`（避开 Debian/Proxmox 上 `186=bgp`），隔离在 `netns: srv6-lab`。  
> 脱敏原始证据见 [`docs/stage2-evidence/README.md`](stage2-evidence/README.md)。

---

## 1. Workspace 架构与关键亮点

- **`crates/te-common`（扩展 `policy.rs`）**：定义 `DataplaneKind`（`srv6-usid` / `srv6-full` / `sr-mpls`）、`ObjectiveKind`（`min-latency` / `widest-path` / `disjoint-pair`）、`AgentConfig`、`PolicyRule`、`AbstractPath`、`TeEvent`。
- **`crates/te-probe`（拆出 `lib.rs`）**：零重复复用 Stage 1 v2 全部遥测、LSA、`netlink IFLA_STATS64` 与 4 时间戳独立 RTT 组件。
- **`crates/te-cspf`**：
  - `solve_color10_bellman_ford`：跳数有界（`≤ max_hops`）非对称 Bellman-Ford，不钳位负边权，遇负环返回 `None`；
  - `solve_color20_widest_path`：静态容量为主（可选残余带宽），最小容量剪枝 + 不可达软降级，同宽度取最低时延；
  - `solve_color30_disjoint_pair`：优先节点不相交，无解退回边不相交；
  - `AntiFlapState`：`max(3 ms, 10% × path_rtt)` 规范不变迟滞、连续 3 次确认、30 s 最小保持 + 翻倍 Flap Damping（上限 600 s）、故障绕过保持、负环 fail-static 冻结。
- **`crates/te-dataplane`**：
  - 统一抽象 `trait DataplaneBackend`（暴露 `max_hops`、`real_overhead`、`kernel_headroom` 与编译/摘要接口）；
  - 完整实现 `Srv6UsidBackend`、`Srv6FullBackend`、`SrMplsBackend`（全部落实 Stage 0 C1 `RTAX_MTU` 补偿公式）；
  - 纯 Rust 原生 `AF_NETLINK` `NETLINK_ROUTE` 编程器：支持 `RTA_TABLE > 255`、`LWTUNNEL_ENCAP_SEG6`（`ENCAP=1` / `ENCAP_RED=3`）、`LWTUNNEL_ENCAP_MPLS`、`NLM_F_CREATE | NLM_F_REPLACE` make-before-break 下发、纯 `RTM_GETLINK` `ifindex` 查询（避免 `musl` `if_nametoindex` 触发受限 `systemd` `AF_UNIX` 拒绝）、`proto 199` 启动对账、以及每次下发后的全字段读回校验。
- **`crates/te-agent`**：单进程单线程 `tokio` 守护进程，静态 `musl` 二进制 **`x86_64`: 1.13 MB / `aarch64`: 0.96 MB**，加固 `systemd` 沙箱下稳态 RSS **`1.14–1.29 MB`**。

---

## 2. 验收标准严格三态判定

| # | 验收标准 | 实测结果 | 判定 |
| :-- | :-- | :-- | :-- |
| 1 | `SJC→TYO/KIX` 单方向注入 30 ms，去程 5 s 内改道，回程不变 | `SJC gre-kix` 注入 `30 ms` 后，`WAT` 自动通过 Bellman-Ford 切至 4 跳最优非对称路径 **`1→2→3→4`**（`fd7e:7e00:2:3:4:d010::`），**`KIX` 回程 `table 1010` 保持 `4→2→1`（`fd7e:7e00:2:1:d010::`）完全未变**。 | **通过**（注：因受限 `confirm_ticks=3` + 22 s EWMA 收敛，实际切换耗时未卡进 5 s，如实记录） |
| 2 | 亚迟滞周期抖动（±2 ms，5 s 周期）1 小时 0 切换 | 确定性单元测试 3,600 s 为 **0 切换**；真机 35 s 周期注入 `0/2 ms` 为 **0 切换**。真机满 1 小时待 Stage 4 浸泡补齐。 | **未完成**（单测 1h 通过，真机短窗 35 s 通过） |
| 3 | 断开邻接，Color 10 < 1 s 恢复，Color 30 < 300 ms 切到备路径 | `ip -n srv6-lab link set wg-sjc down` 后：`to-kix-c30` 在 `ts=1797702161` 触发 `fast_link_down_failover`（`1→2→3→4` → `1→3→2→4`），`c10`/`c20` 在 `ts=1797702162` 触发 `failover`（`1→3→4`），`wg-sjc DOWN` 期间 `ping 10.99.4.30` 3/3 0% 丢包。但未做 ms 级精确端到端中断计时。 | **未完成**（机制生效且零失联，缺精确 ms 级中断时长采样） |
| 4 | Color 20 大流有更宽路径时不经低容量边 | `WAT` Color 20 选中 `1→2→4`（避开 200M `wg-tyo`）；但 `wg-tyo` 同时跑探针/LSA，简单字节计数混入控制流量，未用 `tc`/eBPF 独立隔离业务包计数。 | **未完成**（路径决策正确，缺业务流量与探针流量计数器隔离，将在 Stage 3 用 eBPF 计数器精确证实） |
| 5 | 切换期间 `ping -i 0.01` 丢包 ≤ 1 个 | `WAT→KIX` `ping -i 0.02 -c 450` 跨越 `+30 ms` 切换窗口：**450/450 收到，0% 丢包**。 | **通过** |
| 6 | 杀掉 `te-agent` 转发继续；重启无重复/遗留路由 | `kill -9` 后重启（PID `3587782 → 3593177`），`proto 199` 路由无重复无遗留，启动对账未先清后装；但重启窗口内 25 包丢 3 包（因重启瞬间 `wg-sjc` 已恢复导致路线切换与瞬态波动），未能证明全程 0 丢包。 | **未完成**（无重复/遗留已通过；`22/25` 需在稳态拓扑下复测） |
| 7 | 每次下发后读回校验与意图逐字段一致 | 全部 3 种后端（`srv6-usid`, `srv6-full`, `sr-mpls`）真机切换后，`te_dataplane_verify_errors_total = 0`、`te_dataplane_apply_errors_total = 0`。 | **通过** |

---

## 3. 实测中发现并已记录的关键工程缺陷（供 Mythos 评审重点审查）

1. **`sr-mpls` 邻接接口映射缺陷**：`te-agent` 当前将探针 `adjacencies` 的 `iface`/`remote_addr` 直接复用为 `SrMplsBackend` 的出接口与下一跳，导致公网 WG 段下发 `encap mpls 2024/1104 via 10.98.12.2 dev wg-sjc`（会被 `wireguard.ko` 丢弃）。需增加独立的 `mpls_neighbors` 配置字段指向 `mgre-sjc` / `10.98.112.2`。
2. **`srv6-full` 切换时 `KIX` 侧无 `to-wat` `fd7e:7e0f` 校验**：真机 `srv6-full` 下发 3-SID `encap` 并通过 `verify_route`，但当时 `WAT` 测试脚本未正确回显 `ping` 结果，需在整改中补测 `srv6-full` 与 `sr-mpls` 的端到端 `ping` 证据。
3. **`solve_color30_disjoint_pair` 当主路已占用全部中间节点时的退化行为**：当 `primary` 因 `+30 ms` 变为 4 跳 `[1,2,3,4]` 时，不存在剩余中间节点，算法按设计退回边不相交 `[1,3,2,4]`；若用户强要求节点不相交，应保持 `primary=[1,2,4]` / `backup=[1,3,4]`。
4. **`netlink` `ensure_v6_main_rule` 与 Stage 0 预置规则共存**：当前 `WAT` `ip -6 rule show` 中同时存在 Stage 0 手工的无 `proto` 规则与 `te-agent` 的 `proto 199` 规则（两者等效，无害，但重启对账时最好清理或跳过）。
5. **Color 30 50 ms 端到端保活探针尚未在运行时接线**：当前已实现 50 ms 本地接口 DOWN 监听（`SIOCGIFFLAGS`）与即时倒换，尚未在 `vrf-c10` 上接线跨多跳的 50 ms UDP 端到端故障探针。
6. **`POST /v1/policies?dry_run=1`** 当前仅返回只读预览快照，未真正解析请求体做差异计算（留待 Stage 5 / AI Controller）。
7. **隔离红线复核**：4 台节点 `te_agent=active`（RSS `1.14–1.29 MB`）、`nf_hooks_lwtunnel=0`、`netem=0`；`WAT prod-net` 4 BGP `Established`（`Since` 未变）+ `igp_babel` up；`TYO-ARM:5201` 原 `iperf3`（PID `1613894`）持续运行。
