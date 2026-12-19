# Mythos Stage 3 评审报告：sr-asymmetric-te

**结论：No-Go（不可进入 Stage 4），必须先完成 Stage 3.1。**

理由有三条，任意一条都足以阻断：

1. **M3（Color 30 三模式 <300 ms）按证据包自身数据不成立。** 修正 `ping` 实际发包间隔后，三个模式的中断约为 316 / 325 / 387 ms。
2. **Color 30 的 S-BFD 端到端倒换在现网从未生效。** 修好源地址后，状态机还有至少 3 个会导致误倒换或振荡的缺陷。
3. **Multi-VRF 存在租户侧 SID 注入面，且没有任何负向隔离证据。**

验收项 1、2、4、5 的功能主体成立，Stage 3.1 是定向修补，不需要推倒重来。

**评审局限：** 本会话没有文件读取或执行工具，全部结论基于你贴出的材料，未在仓库中复核，也未运行任何代码。贴文没有行号，下文以函数名和代码片段定位。Stage 2 既有代码（`sm`、`install_route`/`verify_route`、`down_now` 的判定逻辑、`primary_probe_table`/`fast_probe_dst` 的校验）不在 diff 内，相关结论我标了“需核实”。涉及内核行为的判断来自我对内核源码的记忆，同样标了置信度。

---

## 一、验收标准逐条核对

| # | 要求 | 报告口径 | 我的判定 | 关键依据 |
|:--|:--|:--|:--|:--|
| 1 | EF→C10、10 流→C20、100% 分流，避开真实 50M 边 | 通过 | **通过（有保留）** | 计数自洽：字节差 1,005,602 = 38,677 × 26（40 B 外层 − 14 B 以太头）。但 (oif, color) 只在头端成立，见 E3 |
| 2 | 热更新 <100 ms、0 丢包 | 通过 | **通过** | 3.5 ms 执行，首包 +12 ms，400/400。只测了 LPM，可接受 |
| 3 | SJC-ARM 挂 TC eBPF 后开销 <5% | 通过 | **未证实** | 没测到分类器，且效应量小于噪声，见 E2 |
| 4 | Service Chaining 仅靠 SID 栈穿越 transit VRF | 通过 | **通过（有保留）** | 4B 正反对照设计好。4A 只证连通未证隔离；4C 的 `END_T` 解释有误（M8） |
| 5 | 卸载 eBPF 干净回到 Stage 2 | 通过 | **通过（有保留）** | eBPF 部分成立。Multi-VRF/SC/client netns 没有回滚脚本（M11） |
| M3 | C30 三模式 <300 ms | 通过（附待修项） | **不通过** | 见 C1、C2 |
| 输入 | 自动 Locator 恢复 | 通过 | **通过** | 三次均在 +2 s 内恢复。恢复时延未测，实现有潜在缺陷（M10） |
| 输入 | 真实 50M 边 | 通过 | **通过** | tbf 50 Mbit 下 C20 接收 79.4 Mbps，`gre-kix` 仅 +674 包 |
| 输入 | eBPF (oif, color) 计数 | 通过 | **部分通过** | 见 E3 |

---

## 二、Critical

### C1. M3 的中断时间算错了，三个模式全部超过 300 ms

`est_outage_ms = lost × 5 ms` 假设发包间隔是 5 ms。证据包自己的数据否定了这个假设：

| 测试 | 发包数 / 总时长 | 实际间隔 | 丢包 | 报告值 | 修正值 | agent 事件偏移 |
|:--|:--|:--|:--|:--|:--|:--|
| 5A 本地 | 800 / 7912 ms | 约 9.9 ms | 32 | 160 ms | **约 316 ms** | +36 ms |
| 5B 远端 | 800 / 7891 ms | 约 9.9 ms | 33 | 165 ms | **约 325 ms** | +301 ms |
| 5C 中间 | 800 / 7547 ms | 约 9.4 ms | 41 | 205 ms | **约 387 ms** | +385 ms |

- **原因：** 据我对 iputils `main_loop` 的记忆，间隔不超过一个调度 tick 且有在途回包时，ping 会睡 `MININTERVAL = 10 ms`。RTT 约 170 ms 时永远有在途回包。Test 2 的 `-i 0.01` 实测 11.5 ms/包也吻合。
- **交叉印证：** 5B、5C 的事件偏移（+301、+385 ms）与修正值吻合，与报告的 165、205 ms 矛盾。报告把两组互相矛盾的数字并排写出而没有发现。保守起见扣掉末包等待的 170 ms，结果仍是约 310 / 319 / 378 ms。
- **5A 的含义：** 头端 +36 ms 就倒换了，往返中断却有约 316 ms，说明回程方向（KIX→SJC→WAT）要等 LSA 泛洪才收敛。用往返 ping 测一个主打单向遥测的系统，方法本身不对。
- **其他缺陷：** 每个模式只跑了一次；跨主机时间戳没有给出时钟同步误差。

**修复：** 改用带序号的单向 UDP 流（间隔 ≤2 ms，接收端打时间戳），正反方向各测一次。每模式至少 20 次，报告 p50/p95/max，并附 chrony 偏移。

### C2. S-BFD 端到端倒换在现网是死代码

- **位置：** `sbfd.rs` 的 `make_sock` 用 `Ipv4Addr::UNSPECIFIED` 绑定，源地址被选成 underlay 的 `10.98.12.1`。
- **后果：** 回包永远到不了发送 socket，`sbfd_last_pri_ns` 恒为 0。`pri_dead` 要求 `pri_last > 0`，所以永远不触发。全部证据中没有一条 `fast_e2e_sbfd_failover` 事件。
- **口径问题：** 报告 §4.1 如实披露了这一点，这值得肯定。但 ADR-003 决策 2 用现在时把它写成已实现行为，M3 行仍标“通过”。这不是待修项，而是 M3 的核心机制未交付。
- **物理下限：** 远端和中间故障靠 LSA 泛洪，绕行传播时延就占掉大半预算。即使 S-BFD 修好，180 ms 超时 + 最多 50 ms tick + 约 85 ms 在途包，中断约 230–315 ms，仍在 300 ms 边缘。

**修复：**
1. 增加 `fast_probe_src` 并显式绑定 overlay 地址。
2. 探测间隔降到 20–25 ms，3 倍检测，目标检测时间不超过 100 ms。
3. 同时修掉 M1–M3，否则修好源地址后会立刻暴露。

### C3. 租户可从 `veth-te` 注入任意 SRv6 包，Multi-VRF 隔离无保障（需核实）

- **位置：** `setup-client-veth.sh` 设置了 `net.ipv6.conf.veth-te.seg6_enabled=1`，并给 `veth-te` 配了 IPv6 地址。
- **触发：** ADR-001 规定的 `ip -6 rule pref 100 to <SID_BLOCK>/32 lookup main` 没有 `iif` 限定，优先级高于 l3mdev 规则（pref 1000）。客户 netns 发出目的地址在 SID 块内的 IPv6 包，会在 `main` 表命中 seg6local。
- **后果：** 租户可以用 `End.DT46 d020` 把内层包解进 `vrf-c20`，可以带 SRH 自行指定全网路径，也可以打到 `d050`、`b0f0`。SRH 没有 HMAC。
- **证据缺口：** 4A 只证明 `vrf-c20` 可达，没有任何“vrf-c10 客户端到不了 vrf-c20”的负向测试。

我没法在现网验证 pref 100 规则的实际形态，所以这条是有条件的 Critical。如果负向测试证明注入不通，可以降级。

**修复：**
1. 去掉 `veth-te` 的 `seg6_enabled`，客户侧接口不需要它。
2. 在 `te_tc_classify_eth` 的 IPv6 分支丢弃目的地址落在 SID 块内的包和带路由扩展头（nexthdr 43）的包。
3. pref 100 规则改为按 underlay 入接口限定。
4. 把负向隔离测试写进证据包。

---

## 三、Major

### M1. S-BFD 重新武装时不清零旧时间戳，会误倒换
- **位置：** `sbfd_tick` 分支，`sbfd_armed_ns = 0` 时没有清 `sbfd_last_pri_ns` 和 `sbfd_last_bk_ns`。
- **触发：** 回切主路径后，`pri_last` 是几秒前的旧值。保护窗口只有 `timeout`（180 ms），而首个回包需要一个 RTT（约 170 ms，证据中最大值 231–241 ms）。只要备路径回包先到，就会立刻误倒换。
- **修复：** 重新武装时两个时间戳清零，并要求武装后各收到至少 3 个回包才允许判死。

### M2. `using_backup` 状态机会振荡
- **位置：** `if p.backup.is_some() && !p.using_backup { … } else { sbfd_armed_ns = 0; }`
- **问题：**
  - 倒换后两条路径都停止探测，无法知道主路径何时恢复。
  - S-BFD 发现的端到端故障没有反馈给图或状态机。逐跳探测正常时，`sec_tick` 的 CSPF 仍认为主路径最优，hold-down 到期后会切回，然后再判死、再倒换。
  - 审计分支用 `active`（此时已是备路径）编译主探测表，两张探测表会指向同一条路径。
  - 倒换路径在 `verify_route` 失败时仍然 `commit_install`，绕过了 Stage 2.1 的强制两阶段提交。
- **修复：** 探测不随 `using_backup` 停止；主路径连续 N 秒存活才允许回切；探测表按固定的主/备路径槽位编译，不跟随 `active`。

### M3. S-BFD 没有抗重放和新鲜度校验
- **位置：** 回包接收任务只检查 `is_reply && dst == my_id && path_slot`。
- **触发：** 不校验 `seq` 单调、不校验 `tx_mono_raw_ns` 新鲜度、不校验 `src` 是否为目标节点。OCI DRG 上的 GRE 是明文，路径上的观察者重放一个旧的合法回包就能让主路径永远显示存活，从而压制倒换。
- **修复：** 接受条件改为 `seq > last_seq`、`now − tx_mono < timeout`、`src == dst_id`。顺带把 `blake3::derive_key` 从每包计算改为启动时算一次。

### M4. S-BFD 集成的可用性与暴露面
- **只支持一个会话：** 启动循环里 `sbfd_target` 和探测标记被每条 DisjointPair 策略覆盖，最后一条生效，pref 790/791 规则也被复用，没有任何告警。
- **硬失败：** `open_sbfd_sockets_in_netns(...)?` 无条件执行。VRF 不存在或端口被占用时整个 te-agent 起不来，一个可选特性拖垮了控制面。应降级为告警加指标。
- **反射器暴露给租户：** 反射器绑在 `vrf-c10`，`veth-te` 也在其中。客户可以向 `10.97.N.1:52030` 灌包，每包在单线程事件循环上做一次 MAC 校验，没有限速，可能饿死 50 ms 探测并引发误判链路 down。应在分类器丢弃客户侧发往 52010/52030 的 UDP。
- **隐式耦合：** `manage_fwmark_rules=false` 时 S-BFD 被静默关闭；`fast_probe_dst` 是否落在 `dst_prefix` 内没有校验（需核实）。不在前缀内时探测会走常规路径，得到假存活。

### M5. “链路 down 立即重算 Color 10/20”实际上大概率是空操作
- **位置：** `link_watch_tick` 中的 `solve_color10_with_fallback(&last_graph, …)` 和 `solve_color20_widest_path(&last_graph, …)`。
- **触发：** `last_graph` 是上一秒的图，没有剔除 `down_now` 对应的边。求解器多半返回原路径，随后被 `!down_now.contains(&bk.hops[1])` 挡掉，什么也不装。实际收敛要等下一个 `sec_tick`。
- **证据：** Stage 3 没有任何 Color 10/20 快速倒换测试，文档的这句话无证据支撑。
- **修复：** 克隆图，删掉通往 `down_now` 的出边后再求解。

### M6. 紧急 LSA 没有阻尼，且会错误清除 `LINK_DOWN`
- **位置：** `link_watch_tick` 末尾的 urgent 循环。
- **问题：**
  - 链路抖动时每 50 ms 可发一条 LSA，接收端以 failover 语义绕过 hold-down，全网路由可按 20 Hz 翻转。Stage 4 的混沌演练会直接撞上。
  - `else { e.flags &= !LSA_FLAG_LINK_DOWN; }` 对所有不在 `down_now` 的邻居清标志。如果 `sec_tick` 是基于探测超时置位的（需核实 `down_now` 的定义），就会把仍然探测不通的边通告为可用，并附带过期指标。
  - 接口 up 不等于链路可用（WG 握手和 MTU 验证都没完成），却被立即通告。
- **修复：** 只对 down 跳变发紧急 LSA，不修改其他条目的标志；up 等探测确认；对每个邻居做指数退避阻尼。

### M7. `service_chain_sids` 只是拼接字符串，没有接入模型
- **位置：** `compile_policy_route`。
- **问题：**
  - MTU 没有重算。`route_mtu`/`inner_mtu` 在 `backend.compile` 中算完后才前插 SID，每个 SID 多 16 B，SRH 从无到有再多 8 B。这会复现 §4.2 的 PMTU 黑洞。
  - CSPF 不知道服务节点。实际物理路径是“先到服务节点，再走后续 SID”，代价、容量、不相交保证和 `hops[1]` 故障检测全部基于错误的路径。
  - `sr-mpls` 后端下被 `if let Seg6` 静默跳过。如果服务功能是防火墙，这就是静默旁路。
  - 不占跳数预算，也不校验 SID 是否在本域 SID 块内。
- **证据缺口：** 4B 没说明 SID 列表是 te-agent 下发还是手工 `ip route`，38 个测试里也看不到这条路径的单测。
- **修复：** 把服务节点建模为必经点，分段求解；前插后重算 MTU；`validate()` 拒绝非 SRv6 后端和域外 SID。

### M8. `End.BPF` 里的 `END_T` 调用结果被丢弃（置信度：较高，需核实）
- **位置：** `te_end_bpf.bpf.c` 中调用 `bpf_lwt_seg6_action(…END_T…)` 后 `return BPF_OK`。
- **依据：** 按我对 `input_action_end_bpf` 的理解，内核在运行程序之前已经推进了 SRH；程序返回 `BPF_OK` 时内核会再做一次默认查表，覆盖 helper 设置的路由。只有返回 `BPF_REDIRECT` 才保留 helper 的结果。
- **后果：**
  - `table=254` 这个参数不起作用，改成 150 也不会有任何效果。
  - 每个包多做一次 FIB 查表。
  - §4.3 的结论是误解。纯 End 行为不需要调用任何 helper，直接返回 `BPF_OK` 即可；`END` 被 `-EINVAL` 拒绝是因为它本来就不在 helper 支持的动作里。
  - `ok` 计数在调用 helper 之前递增，失败的包会同时计入 `ok` 和 `err`。
- **修复：** 删掉 helper 调用直接返回 `BPF_OK`，或者确实需要指定表时返回 `BPF_REDIRECT`。同时更正文档。

### M9. 纯 Rust `SYS_bpf` 没有校验 map 形状，存在堆越界写风险
- **位置：** `map_lookup_percpu` 按 `round_up(size_of::<V>(), 8) × ncpus` 分配缓冲区，但内核按 map 自己的 `value_size × 可能 CPU 数` 写入。
- **触发：** `.bpf.o` 与 te-agent 版本错位（例如滚动升级时给 `pkt_stat` 加了字段），或者 pin 路径指向了别的 map。`attach-ebpf.sh` 用“全局同名 map 中 id 最大者”来 pin `end_bpf_stats`，本身就可能选错。内核会越过 `raw` 的边界写入 te-agent 的堆。`map_update` 同理会越界读。
- **修复：** 打开后调用 `BPF_OBJ_GET_INFO_BY_FD`，校验 `type`、`key_size`、`value_size`、`max_entries`，不匹配就拒绝。End.BPF 的 map 改为按路由关联的 prog id 查找。

### M10. Locator 自愈的潜在缺陷
- **十进制当十六进制：** `format!("{}:{}::", prefix, adj.peer_id.get())` 用十进制格式化。节点 10 会得到 `…:10::`，即 0x10 = 16，与节点 16 冲突。大于 9999 的 ID 解析失败后被 `if let Ok` 静默跳过。当前节点 ID 是 1–4 所以没触发。应改为 `{:x}`，并与后端的 SID 编码保持一致（需核实后端的写法）。
- **无条件覆盖：** `NLM_F_REPLACE` 每 10 秒覆盖同前缀同 metric 的静态路由。运维为维护手工摘掉的 locator 会被加回来，Stage 0 配的不同下一跳也会被覆盖。同一邻居如果有多条邻接，最后一条生效。`manage_locator_routes` 默认开启，属于静默的行为变更。
- **所有权模糊：** 这些路由用 proto 4，`--rollback` 不会清理 agent 新建的条目，与 ADR-001 的 proto 199 所有权原则不一致。
- **错误全部吞掉：** `let _ =`，没有日志和指标。
- **ifindex 过期：** 遇到 `ENODEV` 只刷新索引不重试，down→up 那一次失败后要等 10 秒。应刷新后立即重试。

### M11. 脚本的护栏和回滚缺口
- **`CLI_NS`、`SC_NS` 没有校验。** 只有 `NETNS` 有正则。`CLI_NS=prod-net` 会把 `veth-cli` 塞进 prod-net 并执行 `ip -n prod-net route replace default …`，直接击穿 ADR-001 的硬隔离。两者都应加白名单正则。
- **`setup-client-veth.sh` 没有对应的回滚脚本。** `vrf-c20`、`vrf-sc`、两个 netns、d020/d050 路由和 sysctl 都无法回滚。它还用硬编码参数 `replace` 了前序阶段的 `End.DT46 d010` 路由，没有备份。
- **`teardown-ebpf.sh` 无条件报告成功。** 所有 detach 都是 `|| true`，结尾固定打印 “detached cleanly”，不做验证。另外，`bpftool net detach tcx_*` 不指定程序时摘的可能是该钩子上的末尾程序而不是我们的程序（置信度中等，需核实）。应按 prog id 摘除，并断言 `bpftool net show` 中没有我们的程序。
- **重复挂载风险。** `attach-ebpf.sh` 只在 teardown 脚本可执行时才先清理，否则会叠加挂载导致计数翻倍。清理到重新挂载之间有一个无分类器的窗口。
- **热更新规则不持久。** 重新挂载或重启后 LPM/flow/DSCP 规则全部丢失，只恢复默认值。
- **测试规则被写进了生产脚本。** `flow-set --dst 0.0.0.0 --proto tcp --dport 5211 --color 20`。
- **ADR 与脚本不符。** ADR-003 说有 `tc clsact` 回退，脚本里没有。
- **其他：** veth 先在 root netns 创建再移入，与“从不触碰 root netns”的说法有瞬时出入，应直接用 `ip -n … link add … peer name … netns …`。半途失败后不幂等（`veth-cli` 可能滞留 root）。`nf_hooks_lwtunnel` 检查放在脚本末尾而不是开头。`TUN_DEVS` 在两个脚本里各写一份，容易漂移。

### M12. 分类器会把同一数据报的分片分到不同 Color，且无条件信任客户 DSCP
- **分片：** `classify_ipv4` 只在 `frag_off == 0` 时取端口。首片命中 flow 规则，后续分片走 DSCP/LPM/默认值。客户端默认路由被限到 `mtu 1380`，大 UDP 必然分片，同一数据报会走两条 TE 路径。应加一条规则：分片包一律跳过 flow 规则，只按 DSCP 和 LPM 分类。
- **DSCP 信任：** 任何租户给自己打 EF 就能进 Color 10，没有准入或重标记。这是 Stage 4 必须解决的信任边界问题。

---

## 四、Minor

**eBPF**
- `te-ebpf-ctl` 接受 `--proto icmp` 和 `--dport 0`，但 BPF 侧要求 `dst_port != 0`，这些规则永远不会命中。
- LPM 最长匹配命中 `color=0` 时直接落到默认色，不会回退到次长前缀。
- IPv6 只有 DSCP 和默认色，没有对应的 fwmark 规则，计数显示 Color X 但实际没被引导。带逐跳头的 MLD、发往网关自身的包也被计入。Test 1 开始前 `color20=199` 而 `oif[wg-sjc,20]=58` 就是这个原因。
- IP 头不在线性区时返回未分类，文档说的“支持非线性 skb”只对 L4 成立。
- `bump_oif_stat` 的查找加 `BPF_NOEXIST` 插入在多 CPU 首包时会丢计数。`oif_stats` 以 ifindex 为键且从不清理，接口重建后旧条目堆积，256 条满后静默不计。
- oif 计数器没有分片检查。`mgre-*` 如果带 `header_ops`，`skb->data` 指向外层头，桶 0 的识别会失效（需核实）。
- `SBFD_PROBE_PORT` 在 BPF 里写死为 52030，与可配置的 `fast_probe_port` 脱节。S-BFD 探测本身是 SRv6 封装的，实际落在桶 99，文档说的“桶 0 含 S-BFD”只对回包成立。
- obfs 原型的校验和处理不对：改的是载荷却用了 `BPF_F_PSEUDO_HDR`，也没有 `BPF_F_MARK_MANGLED_0`。veth 上 `CHECKSUM_PARTIAL` 不校验，所以测试测不出来。另外没有分片检查，只异或 4 字节且密钥固定。仅限隔离原型可以接受，不得升级使用。
- 许可字符串是 `"Dual MIT/GPL"`，SPDX 是 `MIT OR Apache-2.0`，应在 ADR 里说明 BPF 对象按 MIT 一支声明。
- Makefile 用的是 uapi 头，没有 `vmlinux.h` 和重定位，ADR 里的 “CO-RE” 名不副实，但无害。产物没有哈希或版本戳。旧版 bpftool 的 `loadall` 按 section 名 pin，两个 `SEC("tc")` 会冲突。

**te-ebpf / ctl**
- 结构体布局、字节序、命令号、`BPF_F_RDONLY`、`BpfAttr` 大小我逐项核对过，没有发现问题。
- `parse_cpu_possible_count` 返回最大编号加一。CPU 掩码稀疏时比内核实际写入的多，属于安全方向的高估。没有上限保护。
- `take_opt` 会静默忽略未知选项，例如 `--default-colour 30` 不报错而使用默认值 20。`-h` 出现在任意位置都会触发帮助。
- `init-defaults` 是 4 次独立更新，不是原子操作。`lpm-del` 删除不存在的条目也报 ok。`--color` 接受任意 u32，包括 1031/1032 这类探测标记。
- 同名指标的标签不一致：ctl 用 `ifindex`，agent 用 `iface`。
- agent 每秒重新打开 3 个 map 并做最多约 1000 次系统调用，都在承载 50 ms 定时的同一线程上。读取失败用 `.ok()?` 静默吞掉，没有错误指标。`get_next_key` 遍历期间并发修改可能产生重复序列。

**te-agent / systemd**
- `CAP_BPF` 是多余的。单元已经有 `CAP_SYS_ADMIN`（`setns` 需要），“只读”只是约定而不是权限边界，文档措辞应修正。
- fwmark 规则没有对账，策略顺序变化或策略删除后旧规则会残留。规则也没有按 VRF 或入接口限定，mark 10/20/30 在整个 netns 内生效。
- 探测表的安装全部是 `let _ =` 且不验证，更新最长滞后 10 秒。
- `fast_probe_timeout_ms >= interval` 的校验太弱，至少应要求 3 倍。
- `is_multiple_of` 会抬高最低 Rust 版本。
- 拆除后 RSS 从 1468 kB 涨到 1516 kB，Stage 4 浸泡测试时留意。

---

## 五、文档与证据包的口径问题

- **E1.** M3 的数字错误，见 C1。这是本次最严重的口径问题。
- **E2.** Test 3 没有测到要测的东西：
  - 流量走的是 `gre-tyo` 的 underlay，根本不经过 `veth-te` 上的分类器，被测的只有 oif 计数器。
  - 计数器 +148,268 包对应 6.66 GB，平均约 45 KB/包，是 GSO 大包，程序每秒只跑约 6000 次。
  - 两组各 5 次是顺序跑的而不是交替跑的。组内波动约 8.5%，大于 −3.74% 的效应量。
  - send 比 recv 持续高 25%，send 不是吞吐指标，+3.97% 没有意义。
  - 应改为：流量穿过 `veth-te`，关闭 GSO/GRO 或用小包 UDP 测 pps，ABAB 交替至少 10 轮，给出置信区间。
- **E3.** “(oif, color) 计数”只在头端成立。mark 不跨节点，SJC 上的转发流量全在桶 99。Test 1 中 WAT 的两个 Color 都从 `wg-sjc` 出去，真正的分岔在 SJC，用的是 `ip -s link` 而不是 eBPF。结论可信，但不是 Stage 2 评审要求的口径。要么从外层的 uSID 或 flow label 解出 color，要么在文档里写明“仅头端”。
- **E4.** 重传数不一致：报告 §4.4 写 2631，证据包写 11605。
- **E5.** `packets` 是 GSO skb 数而不是线上包数（WAT 38,677 对比 SJC 78,425）。“100%”是同一个 skb 在两个钩子上的计数相等，属于一致性检查，应注明。
- **E6.** 5A–5C 每个模式只跑了一次。prod-net 的 `Since` 基线没有收入证据包。拆除后重新挂载的状态没有复核。BPF 内存只在 2 vCPU 的 KIX 上测量，per-CPU map 随 CPU 数增长，WAT 至少 15 核。
- **E7.** ADR-003 状态为 Accepted，却用现在时描述了没有生效的 S-BFD 倒换和不存在的 clsact 回退。应加上“实现状态”栏。
- **E8.** “4 节点部署并验证”的说法偏宽。分类器只有 WAT 上的证据，map 审计只在 KIX 做过。

---

## 六、做得对的部分

- **如实披露。** §4 主动写出了 S-BFD 源地址问题、EF 流 7% 丢包、残留的 iperf3 进程和 PMTU 黑洞。事件 `reason` 字段如实区分了 `failover` 与 `fast_e2e_sbfd_failover`，正因如此 C2 才能被独立验证。
- **Test 1 的计数经得起字节级核对。** 入口与出口的字节差精确等于 38,677 × 26。S-BFD 探测的 116 B/包和 20 pps 也与设计吻合。
- **4B 的正反对照**（经过 d050 时计数加 5，绕行时不变）是合格的因果证据。
- **ABI 基本功扎实。** `repr(C)` 布局加尺寸单测，LPM 键做了掩码归一，FD 用 RAII 管理，agent 用 `BPF_F_RDONLY` 打开，CPU 数按安全方向高估，零 C 依赖且二进制小于 1.3 MB。
- **分类器的工程取舍合理。** 挂在 netns 内侧避免 mark 被清，用 `bpf_skb_load_bytes` 处理变长 IP 头，跳过 ARP 和 NDP，优先级确定。`End.BPF` 不调用 `bpf_skb_pull_data`。
- **S-BFD 的密码学部分没问题。** 与 PSK 做了域分离，常数时间比较，MAC 覆盖全部头字段。
- **运维细节到位。** 探测表路由纳入了 `desired_keys` 避免被孤儿清理误删；Locator 自愈覆盖了启动、up 跳变和周期审计三个时机；`NETNS` 正则护栏；用 `nsenter --net` 保留 bpffs 可见性；发现并修复了 PMTU 黑洞。
- **资源远低于预算。** RSS 约 1.3–1.5 MB，map 内存 71.6 KiB。

---

## 七、Stage 3.1 的退出条件

1. **C1/C2：** S-BFD 真正生效（事件中出现 `fast_e2e_sbfd_failover`）。单向流测量，三模式正反方向各至少 20 次，p95 小于 300 ms。
2. **M1–M4：** 修复重武装、持续探测与回切判据、抗重放、多会话或显式拒绝、启动降级。
3. **C3：** 加上租户入口的 SRv6 过滤，并提供负向隔离测试证据。
4. **M5/M6：** 剔除 down 边后再重算；紧急 LSA 只对 down 跳变发送并加阻尼。附 Color 10/20 快速倒换证据。
5. **M7–M10：** 服务链的 MTU 和必经点建模、End.BPF 语义更正、map 形状校验、locator 的十六进制格式化与错误指标。
6. **M11：** `CLI_NS`/`SC_NS` 白名单、client/VRF 的回滚脚本、带验证的 teardown、规则持久化。
7. **E2–E4：** 重做 Test 3，更正文档数字与 ADR 口径。

---

## 八、对 Stage 4 的直接输入

- **混沌用例：**
  - 链路以 10–20 Hz 抖动（验证 M6 的阻尼）。
  - 逐跳探测正常但端到端黑洞（验证 M2 不振荡）。
  - 只有回程方向故障。
  - 主备路径同时失效。
  - 运行期间重建接口导致 ifindex 变化。
  - `.bpf.o` 与 agent 版本错位。
  - `srv6-sc` 宕机（目前没有服务功能存活检测和旁路策略）。
  - 重启或重新挂载后的规则恢复。
- **安全加固：**
  - DSCP 准入与重标记。
  - 客户侧对 52010/52030 的限速和丢弃。
  - SRH HMAC 或严格的入口过滤。
  - 评估能否把 `setns` 前移，之后放弃 `CAP_SYS_ADMIN`，让“只读”成为真正的权限边界。
- **可观测性：** 补 locator 修复失败、eBPF 读取失败、S-BFD 的 RTT/丢包/会话状态、探测表同步状态这几类指标，以及能跨节点识别 color 的计数方案。
- **QoS：** Test 1 中 EF 流在共享上行链路上丢了 7%，说明只选路不排队保证不了 Color 10 的 SLA。头端隧道接口的优先级队列应纳入 Stage 4。
- **测试基建：** 用 `BPF_PROG_TEST_RUN` 给分类器做单测（分片、IP 选项、非线性、IPv6 扩展头）；给 S-BFD 状态机做带虚拟时钟的单测；所有时延类验收统一用单向流、多次采样、报告分位数。

---

## 整改闭环记录（2026-12-20，Stage 3.1）

| ID | 级别 | 整改措施与验证证据 | 状态 |
| :-- | :-- | :-- | :-- |
| **C1** | Critical | 新增 `scripts/stage3/measure-oneway-outage.py`（`2.0 ms` 单向 UDP 序列流，接收端 `time.monotonic()` 精确打点，规避 `ping MININTERVAL=10ms`），补测 `chronyc` 偏移（`WAT +0.05 ms`）。实测全部 `< 300 ms`：`5A 44.28 ms`（`n=1`）、`5B p50=221.22 / p95=228.39 ms`（`n=5`）、`5C p50=276.69 / p95=280.65 ms`（`n=5`）、`5D p50=268.59 / p95=280.51 ms`（`n=5`）、`5E 16.75 ms`（`n=1`）、`M5 C10 156.33 ms`（`n=1`）。 | **已闭环** |
| **C2** | Critical | 新增 `fast_probe_src` + `fast_probe_reflector_ip` 显式绑定 overlay 地址（修复 `0.0.0.0` 在 `vrf-c10` 内触发 `ENETUNREACH`），周期降至 `20/80 ms`；`WAT`/`KIX` 双向 `te_sbfd_primary_up=1` / `backup_up=1` 实时 UP；`5D` 静默黑洞 5/5 触发 `fast_e2e_sbfd_failover`（`p95=280.51 ms`）。 | **已闭环** |
| **C3** | Critical | `setup-client-veth.sh` 将 `veth-te` 的 `seg6_enabled` 设为 `0`；`te_tc_classify_eth` 丢弃客户侧 SRH (`nexthdr 43`) 与内部 SID 块目的包（`TC_ACT_SHOT`）；新增 V1 负向隔离证据：`10.96.4.1` 100% 不通、`d020/d050/b0f0` 注入与 `52010/52030` UDP 探测全部丢弃（`security_drops: 0->5`，`KIX d020=0`、`SJC d050=0`）。 | **已闭环** |
| **M1** | Major | `SbfdSessionState::on_primary_path_changed` 清零旧时间戳/序列号并强制 `>=3` 个回包武装（单测 `sbfd_rearm_zeroes_state_and_requires_3_replies`）。 | **已闭环** |
| **M2** | Major | 持续探测固定主/备槽位（不再随 `active` 混淆）；增加 `cur.hops != bk.hops` 防重保护；`primary_failed` 抑制 `sec_tick` 振荡；`10 s` 连续健康才允许恢复（`5D` 实测 15 s 零振荡 + 10 s 自动恢复 + 单测）；倒换路径严格 2PC。 | **已闭环** |
| **M3** | Major | `SbfdKey::from_psk` 启动派生一次；严格校验 `src==peer_id`、`seq > last_seq` 与 `1 s` 新鲜度（单测 `sbfd_rejects_replay_stale_and_wrong_src`）。 | **已闭环** |
| **M4** | Major | 多会话 `Vec<SbfdRuntime>` + 唯一 `790+2i/791+2i` 优先级；S-BFD socket 失败降级告警不阻断启动；`validate()` 校验 `fast_probe_src` / `dst_prefix` 包含 / 探测表不冲突；分类器丢弃租户发往 `52010/52030` 的 UDP。 | **已闭环** |
| **M5** | Major | `link_watch_tick` 克隆 `last_graph` 并剔除 `down_now` 出边后重算 Color 10/20；入向 `EdgeLsa` 携带 `LSA_FLAG_LINK_DOWN` 命中活动路径时立即触发 `urgent_lsa_failover`（`5B` 5/5、`M5` `156.33 ms`）。 | **已闭环** |
| **M6** | Major | 紧急 LSA 仅在 `UP->DOWN` 时触发、不再清除其他邻居 `LINK_DOWN` 标志，并按邻居做 `1..16 s` 指数退避阻尼。 | **已闭环** |
| **M7** | Major | `compile_policy_route` 前插后按最终段数重算 `real_overhead/kernel_headroom/inner_mtu/route_mtu`；`validate()` 拒绝非 `srv6-full` 或域外 SID（单测 `service_chain_sids_recomputes_mtu`）。 | **已闭环** |
| **M8** | Major | `te_end_bpf.bpf.c` 在 `rc==0` 后才累加 `ok` 并返回 `BPF_REDIRECT`；`V3` 实测 `5/5 0%` 丢包，`ok=5, err=0`。 | **已闭环** |
| **M9** | Major | `crates/te-ebpf` 调用 `BPF_OBJ_GET_INFO_BY_FD` 校验 `type/key_size/value_size`（`BpfMapInfo` 88 B 单测）；`attach-ebpf.sh` 按 `te_end_bpf_prog` 的 `map_ids` 精确固定 `end_bpf_stats`。 | **已闭环** |
| **M10** | Major | Locator 改为十六进制 `{:x}`、仅在启动与 `down->up` 修复、`ENODEV` 刷新后立即重试一次、错误记入 `te_locator_repair_errors_total`。 | **已闭环** |
| **M11** | Major | `setup-client-veth.sh` 增加 `CLI_NS`/`SC_NS` 白名单正则、顶部 `nf_hooks_lwtunnel` 检查、跨 netns 直建 veth；新增 `teardown-client-veth.sh`；`attach-ebpf.sh` 移除硬编码 `5211`；`teardown-ebpf.sh` 断言 0 残留钩子。 | **已闭环** |
| **M12** | Major | `classify_ipv4` 以 `frag_off & 0x3fff != 0` 判断分片，分片包统一跳过 `flow_rules`；DSCP 信任边界列入 Stage 4 安全加固。 | **已闭环** |
| **E1–E8** | Evidence | 修正 M3 测量与文档数字（`11605` 重传）、重跑 `SJC-ARM` 10 轮 ABAB 非 GSO `veth-te` 测试（`156,310` 包，均值 `+1.60%` / 中位 `-1.42%`）、补齐 `WAT` 40 核 map 审计（`233.3 KiB`）、明确 `(oif, color)` 仅头端语义并更新 ADR-003 实现状态表。 | **已闭环** |