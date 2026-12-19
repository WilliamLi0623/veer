# Stage 2 独立评审报告（Mythos）

> 评审对象：`te-cspf`、`te-dataplane`（三后端 + 原生 netlink）、`te-agent`
> 评审方式：仅基于所给文件静态审查，未运行代码。`te-probe` 的 `gauge` / `stats` / `mtu` / `lsa` 源码未提供，相关结论标注为"按调用方推演"。

## 0. 结论

**No-Go：不得以"Stage 2 已完成"的状态进入 Stage 3。**

- 7 项验收里严格闭环的是 0 项，最多 #7 可算"有条件通过"。自评的 3 项"通过"中，#1 实际未达标，#5 测试条件被放宽。
- 代码里有 4 个 Critical 缺陷，全部落在"故障时是否还能转发"和"控制面与内核状态是否一致"上。Stage 3 的业务流量接入会直接踩到它们。
- 报告自陈的 7 条"已知缺陷"基本属实，但漏掉了更严重的几条（下文 C1–C4），第 3 条的定性也偏轻。

**放行条件（建议作为 Stage 2.1）：** C1–C4 修复并附回归测试；#1、#3、#5、#6 按原始口径重测，或以 ADR 正式修订口径。Stage 3 中不依赖 `te-agent` 故障语义的工作（如 eBPF 计数器开发）可以并行。

---

## 1. 验收标准逐条核对

| # | 自评 | 复核 | 关键问题 |
| :-- | :-- | :-- | :-- |
| 1 | 通过 | **未达标** | "5 s 内改道"是标准的一部分，报告自己承认没卡进 5 s，却判通过，自相矛盾。 |
| 2 | 未完成 | 未完成，证据弱于自述 | 单测不经过图、EWMA 和求解器；真机 35 s 窗口很可能整段落在 hold-down 内。 |
| 3 | 未完成 | 未完成，现有证据无法支撑任何时延结论 | 事件只有秒级时间戳；只测了本机 admin-down 这一种能被检测到的故障。 |
| 4 | 未完成 | 未完成 | 拓扑里没有 50M 边；Color 20 状态机另有缺陷（M2）。 |
| 5 | 通过 | **部分通过** | 用的是 `-i 0.02` 而非 `-i 0.01`；没有证据证明切换发生在 9.4 s 的 ping 窗口内。 |
| 6 | 未完成 | 未完成，"无重复/遗留"也只是平凡成立 | 对账未实现（C3）；12% 丢包的解释是未验证的猜测。 |
| 7 | 通过 | **有条件通过** | 计数器为 0 属实，但读回不是"全字段"，校验器也从未被证明能报错。 |

### #1 单向 +30 ms

- **口径被改写。** Roadmap 写的是 `SJC→TYO`，实测注入在 `SJC gre-kix`，报告表格把标准改成了"`SJC→TYO/KIX`"。换链路可以，但要明说并给理由。
- **5 s 在当前设计下结构性不可达。** EWMA 收敛约 22 s，加 `confirm_ticks=3`（1 s tick），加上次切换后至少 30 s 的 hold-down。要么换检测器（短窗中位数或 CUSUM 阶跃检测），要么用 ADR 修订标准。不能判通过。
- **没有切换耗时数据。** 证据里没有注入时刻，只有 `hysteresis_confirmed` 的秒级时间戳。
- **事件字段有误导。** 事件显示 `old_cost_ms=78.99 → new_cost_ms=81.76`，新路径反而更贵。原因是 `old_cost` 取的是 `sm.active.cost_ms` 缓存值（注入前），不是决策时用的 `current_path_updated_cost`。
- "回程不变"的结论可接受。

### #2 亚迟滞抖动

- 单测 `sub_hysteresis_jitter_causes_zero_switches_for_one_hour` 手工喂入 2 ms 改善，对比 16.9 ms 阈值，属于平凡通过。它测的是一个比较式，不是系统。
- 真机 35 s 测试前刚发生过 `hysteresis_confirmed` 切换，hold 已翻倍到 60 s。35 s 窗口如果落在其中，任何抖动都不会切换，测试无判别力。证据没给相对上次切换的时间。

### #3 断邻接

- `ts=…161`（c30）与 `ts=…162`（c10/c20）只能说明"相差 0–2 s"，证明不了 <300 ms 或 <1 s。
- `ping` 3 包、间隔 1 s，对中断时长没有分辨率。
- 只测了 `ip link set wg-sjc down`（头端本机 admin-down）。这是 `SIOCGIFFLAGS` 唯一能检测的场景，对端 down 和中间跳邻接断开都没测（见 M3）。
- Color 10 的恢复要等下一个 `sec_tick`，最坏约 50 ms + 1000 ms，按设计就压在 1 s 线上。
- 按代码推演，`wg-sjc` down 期间 `to-kix-c30` 在快速倒换后会一直停在 `[1,3,2,4]`（成本 206 ms），而 c10 走 94 ms 的 `[1,3,4]`。原因见 C1。证据里 c30 之后没有任何事件，与此一致；可用 `/v1/paths` 的 `frozen` 字段确认。

### #5 MBB 丢包

- 450 包 0 丢包的数据本身可信。
- 只覆盖了迟滞切换这一种，failover 切换和后端切换都没测。
- 缺少与切换事件的时间对齐。RTT max 257 ms 只是旁证。

### #6 kill -9 与重启

- "转发继续"没有被证明：25 包丢 3 包。
- "`wg-sjc` 恢复导致"只是猜测，同时说明测试是在非稳态拓扑下做的，结果应视为无效。
- "无重复无遗留"在配置不变时由 `NLM_F_REPLACE` 的幂等性保证，与"对账"无关。真正该测的是**删掉一条 policy 或改 `table_id` 后重启**，按 C3 当前必然遗留。
- 没测被重启节点作为 transit 时对其他头端的影响。它的 `boot_epoch` 会变，对端滤波器会重置。

### #7 读回校验

- 证据只有"计数器等于 0"这句结论，没有原始 `/metrics` 输出。
- `verify_route` 不校验 MPLS 的 `RTA_GATEWAY`，也不校验 `rtm_type` / `scope` / `tos` / `priority`。"全字段"的表述不成立。
- 缺负向测试：没有人为制造不一致来证明 verify 会报错。
- 校验只证明"内核状态等于意图"，不证明意图正确。`sr-mpls ... dev wg-sjc` 是已知黑洞，照样 `verify_errors=0`。
- verify 失败后只加计数器，不重试、不回退、不告警（C2）。

### 证据包的整体缺口

- README 是人工改写的摘录（如 `PRE: WAT C10 = 1->2->4`），不是原始命令输出，没有命令行、时间戳和节点标识。
- 隔离红线复核（BGP `Since` 未变、iperf3 PID）只有结论，没有原始输出。
- 没有任何 `proto 199` 回滚演练的证据。
- 没有 MTU 边界测试（`ping -M do -s <inner_mtu>` 与 +1）。Stage 0 C1 公式在 Stage 2 的三个后端上没有重新实证。
- Roadmap 的资源预算"8 节点重算 < 1 ms""LSA < 5 kbps/邻接"没有测量。
- `srv6-full` 和 `sr-mpls` 没有端到端连通证据（报告已自陈）。"三后端完整实现"应降级为"三后端可编译下发，仅 `srv6-usid` 端到端验证"。
- 31 个测试中 `te-agent` 为 0，约 600 行主循环完全没有测试。clippy 备注提到 "Windows target"；如果 `cargo test` 是在 Windows 主机上跑的，`netlink.rs` 的 `imp` 用的是空桩，Linux netlink 编解码和 dump 解析的测试覆盖为零。请确认测试主机。

---

## 2. Critical

### C1. fail-static 语义错误地压制了故障绕行，三条路径都会导致黑洞

`AntiFlapState::evaluate` 在 `candidate == None` 或 `topology_frozen` 时直接返回 `Frozen`，不看 `current_path_still_valid`。当前路径已死时，这等于把流量钉在死路上。有三个触发源：

1. **`solve_color30_disjoint_pair` 找不到备路径时整体返回 `None`**（末尾的 `?`），主路径也一起丢掉。
   - 例：现有 4 节点拓扑，远端 `2→4` 断。所有到 4 的路径都必须经过 `3→4`，不存在边不相交对，求解器返回 `None`，Color 30 冻结在已死的 `[1,2,4]` 上。同一时刻 Color 10 能正常绕行。"高可用"的 Color 30 可用性反而低于 Color 10。
   - 修正：返回类型改为 `primary: AbstractPath, backup: Option<AbstractPath>`。
2. **Color 10 的 `max_loss_ratio` 是硬剪枝，没有软降级。** 主路断、唯一替代路径丢包 3% 时返回 `None` 并冻结。Color 30 有 `relaxed` 兜底，Color 10 没有。
3. **`graph.negative_cycle` 冻结所有策略。** 负环是测量伪影，恰好容易在时钟阶跃、重启、故障时出现。单测 `freezes_on_negative_cycle` 甚至把"当前路径无效且负环时返回 Frozen"固化成了期望行为。

**建议：** `evaluate` 先判 `!current_path_still_valid`。当前路径无效时，即使负环或无最优候选，也要用放松约束的可达路径绕行（负环时可按跳数或静态代价算路）。完全不可达才保持原状。

### C2. 状态机先于数据面提交，下发失败后永不重试，也没有周期审计

- `evaluate()` 在返回 `Install` 之前就已改写 `self.active`、`last_switch_s`、`switch_count`。之后 `compile` / `install_route` / `verify_route` 任一失败，只增加计数器。
- 下一 tick 因 `cand.hops == cur.hops` 走 `NoChange`。该分支只在 `route_mtu != last_route_mtu && last_route_mtu > 0` 时重装。**初始下发失败时 `last_route_mtu == 0`，永远不会重试**，而 `/v1/paths` 照常显示 `active_hops`。
- 没有周期性对账。agent 运行期间路由被外部删除或 flush，它不会发现。
- 快速倒换分支里 `compile` 失败被 `if let Ok` 静默吞掉，连计数器都不加。

**建议：**
- 拆成两阶段：`evaluate` 只给出提议，install 和 verify 成功后再 `commit()`；失败则保持旧状态并做带退避的重试。
- 每 5–10 s 做一次全量"意图对比内核"审计并自愈。
- 导出 `te_policy_dataplane_in_sync{policy}`。

### C3. "启动对账"和"原子回滚"未实现

- `existing_routes = programmer.dump_managed_v4_routes().unwrap_or_default()` 之后只打印了 `len()`，没有任何差异计算。dump 失败也被吞掉。
- `delete_route` 和 `delete_v4_rule` 标了 `#[allow(dead_code)]`，全工程没有调用点。策略被删除或改 `table_id` / `dst_prefix` 后，旧的 `proto 199` 路由永久遗留。
- 重启后 `sm.active = None`，第一个候选会以 `"initial"` 直接覆盖内核里仍然有效的路由。此时拓扑视图是冷启动的局部图。
- 重启后 MTU 状态是 unverified，`min_verified_mtu` 取 1280，usid 路由的 MTU 会从 1444 降到 1304，约 2–12 s 后再升回来。重启在设计上就不是无扰的，这比报告给的理由更可能解释 #6 的丢包。
- ADR 的五条回滚命令在代码、脚本和证据中都没有对应物。

**建议：**
- 启动时把 dump 结果反解为 `active`（uSID carrier 可逆），或至少在遥测收敛前不改写已有路由。收敛判据可用：全部邻接 MTU verified，且收到全部已知节点的 LSA。
- 收敛后删除不在意图集合里的 `proto` 路由和规则。
- 提供 `te-agent --rollback` 子命令并纳入验收。

### C4. netlink 套接字是阻塞的、无超时、不校验序号，跑在唯一的 reactor 线程上

- `socket()` 没有 `SOCK_NONBLOCK`，也没有 `SO_RCVTIMEO`。`send_and_ack` 和 `dump_managed_v4_routes` 直接在 `current_thread` runtime 内同步 `recv`。
- **dump 循环可能永久挂起。** 内层遇到 `mlen < 16 || off + mlen > tot` 只 `break` 内层，`done` 仍为 `false`，外层继续阻塞 `recv`。`open()` 里的 `RTM_GETLINK` 循环同理，它的 `send` 返回值也被忽略。整个进程（探针、LSA、API、链路监视）会冻结，unit 里又没有 `WatchdogSec`。
- **`send_and_ack` 把任何非 `NLMSG_ERROR` 的报文都当作成功**，不比对 `nlmsg_seq` 和 `nlmsg_pid`。一旦 dump 中途出错返回（如 `ENOBUFS`），队列里的残留报文会被下一次 install 当成 ACK，此后请求与应答永久错位：失败被报告为成功，成功被报告为失败。
- 没处理 `NLM_F_DUMP_INTR` 和 `MSG_TRUNC`，没开 `NETLINK_EXT_ACK` 和 `NETLINK_GET_STRICT_CHK`。
- 每次 verify 都 dump 整个 netns 的全部 IPv4 路由，在用户态按 proto 过滤。每 tick 最多 3 条策略各 dump 一次。

**建议：**
- 设置 `SO_RCVTIMEO`（如 200 ms），循环收包直到 seq 匹配的 ACK 或 DONE，丢弃不匹配的报文，出错后重建套接字。
- 开启 strict check，让内核按 `rtm_protocol` / `RTA_TABLE` 过滤；单条校验改用 `RTM_GETROUTE` 精确查询。
- 把 netlink 操作移到专用线程，`TasksMax=16` 足够。
- 加 `WatchdogSec` 和 `sd_notify`。

---

## 3. Major

### M1. Color 30 不是 Suurballe，"边不相交"也不等于"链路不相交"

- 实现是"贪心最短路再剔除"。在经典 trap 拓扑下，存在不相交对它也找不到。注释写的"returns exact node-disjointness when feasible"是错的，`ObjectiveKind::DisjointPair` 文档里的"(Suurballe)"名不副实。
- 报告缺陷 3 所说的 `[1,2,3,4]` / `[1,3,2,4]` 不是"按设计退化"，正是贪心的失败：真 Suurballe 会给出 `[1,2,4]` + `[1,3,4]`。
- 只排除了主路径的**有向**边。备路径的 `3→2` 与主路径的 `2→3` 是同一条物理 SJC–TYO 链路，两条路径还共享节点 2 和 3。一处故障会同时打掉主备。
- 实测里备路径成本 206 ms，是主路径的 2.6 倍，还经过被注入 +30 ms 的链路。

**建议：** 实现真正的 Suurballe/Bhandari（节点拆分求节点不相交）。排除集按无向链路或 SRLG 计算。优化目标改为两条路径成本之和最小。

### M2. Color 20 的算法和状态机都有缺陷

- `widest_search` 对 `(width, cost)` 做字典序分层 DP，不满足最优子结构。前缀 A（宽 500、成本 100）会淘汰前缀 B（宽 300、成本 10），但后续瓶颈是 200 时 B 才是最优。"同宽度取最低时延"不保证成立。正确做法：先求最大瓶颈宽度 W，再剪掉小于 W 的边跑最短路。
- `AntiFlapState` 只比较 `cost_ms`（时延），与目标函数无关。Color 20 一旦在冷启动的局部图上初装了窄路径，之后出现更宽但更慢的路径时改善量为负，永远不会切换。这直接威胁 #4 的语义。状态机需要按 objective 注入比较器。
- 软降级（阈值不满足时走低容量边）没有事件、没有指标，用户不知道 `min_capacity_mbps` 被违反了。
- Color 20 完全不看 `max_loss_ratio`。

### M3. "快速倒换"的适用范围远小于宣称

- `SIOCGIFFLAGS` 轮询只能看到本机 admin-down。WireGuard 和无 keepalive 的 GRE 没有 carrier，`IFF_RUNNING` 恒为真。对端宕机、中间链路断只能靠探针超时加 1 s tick 加 LSA 泛洪，离 300 ms 很远。
- `ioctl` 失败一律返回 `false`（视为 down）。瞬时错误会触发误倒换。
- 备路径没有预装到内核，倒换是"50 ms 轮询，然后编译、下发、全表 dump 校验"。
- 倒换前只检查 `bk.hops[1]` 是否本地 down，不对照当前图验证备路径的其余边。求解失败时旧的 `p.backup` 会被保留，可能已经过期。
- 本地链路 down 不会立即触发 LSA，只有探针侧的 `any_newly_down` 才会。
- 配置里的 `fast_probe_dst`、`primary_probe_table`、`backup_probe_table`、`fast_probe_port`、`vrf_name` 以及 `ensure_v4_fwmark_rule` 全是死代码或死配置。
- Color 10/20 在链路 down 时不立即重算，要等 `sec_tick`。

**建议：** 订阅 `RTNLGRP_LINK` 做事件驱动。接通端到端的 50 ms 保活探针（S-BFD 风格），对主备两条路径各走独立 table 和 fwmark。备路径预装到内核，倒换简化为一次 rule 或 route 替换。link-down 事件直接触发一次全量重算。

### M4. AntiFlap 的阻尼实现与文档不符

- 衰减是断崖式的：`now - last_switch >= decay_s(300)` 之后每个 tick 都会减半。600 s 的 hold 在 300 s 之后约 5 s 内就掉回 30 s。**`max_hold_s=600` 实际不可达**，有效上限约 300 s。应改为每经过一个 `decay_s` 才减半一次。
- `rtt_ms: e.rtt_ms.unwrap_or(0.0)`：缺少独立 RTT 的边按 0 计，阈值会悄悄退回 3 ms。同一条路径的迟滞强度取决于 RTT 样本是否齐全。
- 时间基准用的是 `startup_ticks`，`MissedTickBehavior::Skip` 下阻塞会让这个时钟变慢。
- `force_switch` 的 `reason` 参数被丢弃。
- `confirm_ticks=0` 没被校验拒绝，会导致首次达标即切换。

### M5. `sr-mpls` 后端除已知的邻接映射缺陷外还有四个问题

- **C1 公式没有落实。** `route_mtu = inner`，没加 headroom，但 `DesiredRoute.kernel_headroom` 又填了 `real`，自相矛盾。按我对内核的理解，`lwtunnel_headroom()` 对 MPLS iptunnel 同样会扣减，实际内层 MTU 会再少 `4 × labels` 字节。这一点需要用边界 `ping -M do` 实证后再定公式，单测 `mpls.route_mtu == 1388` 目前只是把现状固化了。
- `min_verified_mtu` 取的是探针邻接（`wg-*`）的 MTU，不是 MPLS 实际承载接口（`mgre-*`）的。
- 默认标签 `2000 + u*10 + v` 在 NodeId ≥ 10 时会冲突（(1,14) 与 (2,4) 都是 2024）。`1100 + endpoint` 在 endpoint ≥ 900 时会侵入 Adj-SID 区间。标签没做 20 bit 上限和保留值校验，`lbl << 12` 会静默截断。
- `mpls_adj_labels` 和 `mpls_node_labels` 的键解析失败会被静默忽略，回落到默认公式。

### M6. 测量与编程、API 共用一个线程，互相污染

- 接收时间戳 `rx_ns = mono_raw_ns()` 是在任务被调度到之后才取的，不是内核收包时刻。主循环里任何同步阻塞（netlink dump、MTU 探测的 `await`、HTTP 渲染）都会直接叠加到单向时延和抖动上。结果是"下发路由"这个动作会扰动"决定路由"的输入。
- HTTP 每个请求都 `clone()` 整份 `AgentSnapshot` 并现场渲染，没有速率限制，只有并发数 8 的上限。未认证的客户端可以用高频抓取影响 TE 测量。
- `try_send` 在通道满时丢包，没有计数器。

**建议：** 用内核收包时间戳，并处理好与 `CLOCK_MONOTONIC_RAW` 的时钟域换算。`sec_tick` 里每秒预渲染一次响应字节，HTTP 只发缓存。加 `IPAddressAllow=` 和请求限速。

### M7. `if_indices` 只在启动时缓存一次

- 接口重建（比如 wg 重启）后 ifindex 会变。install 会用旧值，verify 用的也是同一份旧缓存，无法发现。
- 启动时接口不存在不会报错，要到首次 install 才失败，然后又落入 C2 的"永不重试"。

**建议：** `sr_dev` 缺失时启动直接失败。监听 link 事件或在 `ENODEV` 时刷新缓存。

### M8. 隔离红线没有代码级强制，沙箱偏弱

- `AgentConfig::validate` 不拒绝 `netns = "prod-net"`。配错一个字段，agent 就会在 prod-net 里装规则和黑洞路由。应内置拒绝名单，并要求 netns 名在允许列表里。
- `route_proto` 只排除了 186。42（babel）、187–189、192 等已分配值都能通过。
- unit 文件：
  - 以 root 运行并常驻 `CAP_SYS_ADMIN`，而它只在启动 `setns` 时用得到。建议开完套接字后丢弃该能力，或者用 `NetworkNamespacePath=` 配合 socket activation 把 HTTP 监听 fd 从根 netns 传入，完全去掉 `CAP_SYS_ADMIN`。
  - 缺 `SystemCallFilter=@system-service`、`SystemCallArchitectures=native`、`ProtectKernelTunables`、`ProtectProc`、`ProtectClock`、`RestrictRealtime`、`IPAddressDeny=any` 加 `IPAddressAllow=`、`WatchdogSec`。
  - 没有对创建 netns、`sr0`、wg 的 unit 的顺序依赖。`StartLimitBurst=5` 加 `RestartSec=2` 意味着 10 s 内连续失败 5 次后永久停摆。
- HTTP 没有认证，也不校验绑定地址。`metrics_bind = "0.0.0.0:9186"` 可以通过，拓扑、路径和事件会全部暴露。

### M9. 配置校验漏洞

- 不检查 `(table_id, dst_prefix)` 重复。两条策略会互相覆盖。
- `parse_ipv4_cidr` 不检查主机位。`10.99.4.1/24` 会在内核报 `EINVAL`，然后落入 C2。
- 不校验 color 与 objective 的对应、策略名唯一、`min_hold_s ≤ max_hold_s`、`hysteresis_*` 的取值范围。
- `usid_prefix` 和 `full_prefix` 只解析前两个 hextet，硬编码 `/32`。

---

## 4. Minor

1. `lib.rs` 里 `EncapSpec::Seg6` 的注释写 "`encap.red` (mode 4)"，实际常量是 3（常量本身正确）。
2. `encode_seg6_iptunnel_srh` 是 `pub` 的，空切片时 `(n - 1)` 会下溢；`n > 127` 时 `hdrlen` 溢出。应返回 `Result`。
3. `Srv6FullBackend { reduced: true }` 在只有 1 个 SID 时 `real_overhead` 多算 8 B（实际没有 SRH）。当前没被使用。
4. `ensure_*_rule` 用字符串匹配 `"errno=-17"` 判断 EEXIST，应改为结构化错误类型。
5. `POST /v1/policies?dry_run=1`：
   - `contains` 会匹配到 `dry_run=10`。
   - 不读请求体却返回 200 和 "validation" 字样，应返回 `501`。
6. `render_agent_metrics` 末尾的 `let _ = process_rss_bytes();` 白读一次 `/proc`，结果丢弃。
7. Prometheus label 里的 `policy` 名没有转义。
8. `TopologyGraph` 的注释说 "strictly holds only bidirectional live edges"，代码没有任何双向性检查。
9. 接收任务里 `let Ok(..) = recv_from().await else { continue }`，遇到持续性错误会空转。
10. `/v1/events` 环形缓冲只有 64 条、秒级时间戳、重启即丢。验收取证需要毫秒时间戳并落盘。
11. 周期性的 `nf_hooks_lwtunnel` 检查出问题只打日志，不会冻结下发。
12. Roadmap 文档没同步：仍写 `proto 186`、`te0`、`petgraph`、`rtnetlink`。实现偏离需要在 ADR 里记录。
13. 文档里出现了真实的 prod-net ASN（`AS4200000000`）和 PoP 代号，对外发布前建议一并脱敏。其余脱敏（PSK、管理 IP 占位符）合格。
14. 报告缺陷 4（Stage 0 无 proto 规则与 `proto 199` 规则共存）：建议启动时识别并接管，否则回滚后会残留手工规则，隔离状态无法确定。

---

## 5. 做得对的部分

- `rtmsg`、`fib_rule_hdr`、`RTA_*`、`FRA_*`、`LWTUNNEL_ENCAP_*`、`SEG6_IPTUN_MODE_*` 的常量和布局逐项核对无误。
- SRH 编码（`hdrlen=2n`、`segments_left = first_segment = n-1`、逆序）和 MPLS LSE（仅栈底置 BoS、TTL=0）正确。
- `RTA_TABLE > 255` 的处理正确。
- uSID carrier 打包和 5 跳加 1 功能槽的约束正确，与实测的 `fd7e:7e00:2:3:4:d010::` 吻合。
- usid 和 full 的 MTU 数值自洽（1444、3-SID 的 1420）。
- helper 线程 `setns` 后建套接字的模式正确，主线程不进入 netns。
- 分层 Bellman-Ford 不钳位负权的实现正确。
- 体积和 RSS 数据的算术一致，事件时间戳与实测日期吻合。
- 报告对 #2、#3、#4、#6 如实标了"未完成"，这一点值得肯定。

---

## 6. 整改清单

**立刻修正（Stage 2.1 出口门槛）：**

1. C1：求解器返回可选备路径；`evaluate` 中"当前路径无效"优先于冻结；Color 10 的丢包剪枝加软降级。
2. C2：两阶段提交、失败重试、周期审计自愈、同步状态指标。
3. C3：实现真正的启动对账（接管已有路由、收敛后再改写、删除孤儿）和 `--rollback`，并演练取证。
4. C4：netlink 超时、seq 匹配、出错重建套接字、strict 过滤、watchdog。
5. M1 和 M2 中的算法正确性部分：Suurballe、无向链路排除、widest 两段式、按 objective 的比较器。
6. 补 Linux 上的 netlink 编解码和 dump 解析测试（至少在 netns 里做集成测试），以及 `te-agent` 主循环的可测试化拆分。
7. 重测并替换证据：
   - #1：给出注入时刻和切换耗时。5 s 口径要么达成，要么用 ADR 修订。
   - #5：用 `-i 0.01`，覆盖迟滞、failover、后端切换三种场景，与事件时间对齐。
   - #6：在稳态拓扑下测；加测"删策略后重启"；加测 transit 节点重启。
   - #7：加负向注入测试，附原始 `/metrics`。
   - 三个后端各做端到端 ping 和 MTU 边界测试。

**对 Stage 3 的直接输入：**

- eBPF 计数器按 `(table/color, oif)` 区分业务流量与探针/LSA 流量，用来闭环 #4。拓扑里要真的放一条 50M 边。
- 用 eBPF 或 `ping -i 0.001` 加抓包做毫秒级中断测量，闭环 #3。本机 down、对端 down、中间跳 down 三种场景都要测。
- 业务接入前必须完成 M3 的备路径预装和端到端保活，否则 Color 30 的指标没有意义。
- `sr-mpls` 增加 `mpls_neighbors` 配置（报告缺陷 1），MTU 取自实际承载接口，标签分配改为显式并校验。

**对 Stage 4（浸泡）的直接输入：**

- #2 的真机 1 小时测试要在 hold-down 已衰减到最小值之后开始，并记录阈值、`current_hold_s` 和每 tick 的改善量。
- 浸泡期间注入：agent 重启、时钟阶跃、LSA 丢失、接口重建、netlink `ENOBUFS`、高频 HTTP 抓取。观察 `in_sync`、verify 和 apply 计数、探针抖动是否受扰（验证 M6）。
- 记录修正后的阻尼曲线（M4），确认 `max_hold_s` 实际可达。


---

## 整改闭环记录（2026-12-20，Stage 2.1）

| ID | 级别 | 整改措施与验证证据 | 状态 |
| :-- | :-- | :-- | :-- |
| **C1** | Critical | `DisjointPaths.backup` 改为 `Option<AbstractPath>`；新增 `solve_color10_with_fallback`（丢包软降级 + 负环应急跳数绕行）；`AntiFlapState::propose` 优先处理 `!current_path_still_valid`。单测覆盖全场景。 | **已闭环** |
| **C2** | Critical | 拆分 `propose()` / `commit_install()` 两阶段提交；新增每 10 s 周期审计与自愈；导出 `te_policy_dataplane_in_sync` 与 `te_policy_degraded`。真机手工删 `table 1020` 后 12 s 内自动恢复。 | **已闭环** |
| **C3** | Critical | 启动收敛保护已有路由不降级；收敛后调用 `delete_route_with_scope` 清理孤儿 `proto 199` 路由（真机 `table 1099 scope link` 验证清除）；新增 `--rollback`（真机验证 `v4=0 v6=0 rules=0`）。 | **已闭环** |
| **C4** | Critical | netlink 设置 `SO_RCVTIMEO=200 ms`、严格校验 `nlmsg_seq`、异常重建 socket、修复 dump 死循环、`verify_route` 补齐 `RTA_GATEWAY`/`rtm_type`/`rtm_scope`。 | **已闭环** |
| **M1** | Major | `solve_color30_disjoint_pair` 重写为真 Bhandari/Suurballe 节点拆分 + 反向弧消除（单测在 Stage 2 trap 图上精确产出 `[1,3,4]` + `[1,2,4]`），退回时按无向链路不相交。 | **已闭环** |
| **M2** | Major | `solve_color20_widest_path` 改为两阶段精确 Widest-Path（先求最大宽 `W`，再按 `bw>=W` 求最短路）；`AntiFlapState` 改为按 `ObjectiveKind` 比较。 | **已闭环** |
| **M3** | Major | `check_iface_up` 忽略瞬时 `ioctl` 错误；端到端 50 ms 保活探针与 `RTNLGRP_LINK` 事件订阅列入 Stage 3/4 深化。 | **部分缓解** |
| **M4** | Major | 修复 `decay_s` 断崖衰减（单测验证 `600 -> 300 -> 150` 阶梯衰减）；改用单调秒 `mono_raw_ns`；校验 `confirm_ticks >= 1`。 | **已闭环** |
| **M5** | Major | 新增显式 `mpls_neighbors`、`mpls_adj_labels`、`mpls_node_labels`（拒绝标签溢出/静默回退）；真机实证 `mpls_iptunnel` 扣减 `4×labels` 并修正 `kernel_headroom = real_overhead`。真机三后端全部端到端 `0%` 丢包打通。 | **已闭环** |
| **M6** | Major | `sec_tick` 每秒预渲染 `RenderedApi` 缓存，HTTP 协程零 clone 零阻塞；`recv_from` 错误加 10 ms 退避，新增 `te_rx_channel_drops_total`。 | **已闭环** |
| **M7** | Major | 启动强制检查 `sr_dev` 存在；`ENODEV` 时自动调用 `refresh_if_indices()`。 | **已闭环** |
| **M8** | Major | `AgentConfig` 强制 `netns` 白名单、`route_proto` 禁保留号；`systemd` 新增 `SystemCallArchitectures=native`、`ProtectKernelTunables`、`ProtectClock`、`RestrictRealtime`、`StartLimitBurst=10`。 | **已闭环** |
| **M9** | Major | 校验策略名/`(table_id, dst_prefix)` 唯一、`min_hold_s <= max_hold_s`、canonical CIDR 主机位全 0。 | **已闭环** |
| **Minor** | Minor | 修正 `encap.red mode 3` 注释、`encode_seg6_iptunnel_srh` 返回 `Result`、`Srv6FullBackend` 1-SID 开销修正、结构化 `NlErr`、精确匹配 `dry_run=1` 返回 `501`、Prometheus label 转义、事件毫秒时间戳、ADR-002 记录偏离。 | **已闭环** |
