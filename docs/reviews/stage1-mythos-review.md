# Stage 1 评审报告：`te-probe` 单向遥测探针守护进程

> 评审方式：仅对所给文件做静态审读，未运行任何代码或复测。标注"推断"的条目是从代码逻辑推出的结论，需按所附方法在节点上验证。

## 0. 结论

**No-Go（有条件）**：Stage 1 不能按"6 项验收通过"关闭，Stage 2 不得基于当前遥测输出下发任何路由。

- 6 项验收中，严格闭环的为 **0 项**：#1 未完成，#3 按标准未通过，#5 是恒等式，#4 在默认配置下是空测试，#2 与 #6 的测试设计没有覆盖真正的失效模式。
- 存在 4 个会直接污染 Stage 2 算路输入的设计缺陷：基线窗口退化、epoch 无序导致防重放失效、残余带宽疑似恒等于容量、单向边零时延。
- 工程底子是好的：线格式解码无越界、`setns` 专用线程做法正确、RSS 约 1 MB、依赖克制。问题集中在数学模型的适用边界和验收证据的严谨性上。

**允许并行的工作**：Stage 2 的 CSPF 求解器、策略 TOML、`DataplaneBackend` trait 可以针对 `/v1/graph.json` 的 schema 离线开发。**禁止**：在 C1–C4 修复并重测之前，让算路结果进入转发面。

---

## 1. 验收标准逐条核对

| # | 报告判定 | 评审判定 | 核心问题 |
| :-- | :-- | :-- | :-- |
| 1 | 基线达标 | **未完成** | 观测 5 分钟，标准是 72 小时 |
| 2 | 通过 | **证据不足** | 仅 22 s 单次；反向已泄漏 0.44 ms；未测超过基线窗口的注入 |
| 3 | 部分通过 | **未通过，且标准本身不可判定** | 1.7% 在 0.7–1.3% 之外；统计表述自相矛盾 |
| 4 | 通过 | **空测试** | 默认路径根本不读墙钟；唯一读墙钟的路径未测 |
| 5 | 通过 | **恒等式，无效** | `closure_error` 在代码里恒为 0 |
| 6 | 通过 | **部分成立** | 守护进程重启不改变 `CLOCK_MONOTONIC_RAW`，未覆盖整机重启 |

### #1 RSS / CPU
- 5 分钟不能支持"无单调增长"的任何结论，只能写"未完成"，"基线达标"是过度声明。
- CPU 0.3% 没有说明采样方法和窗口。
- `MALLOC_ARENA_MAX=1` 是 glibc 的调优项，对静态 musl 二进制无效，不应作为内存护栏写进报告。
- roadmap 要求的旁路观测点（`x366li-stuff`、SIN-ARM）未部署，报告未说明这一偏离。

### #2 单向 20 ms 注入
- **反向泄漏未解释**：原始偏移之和 `d(RTT) = +19.98 ms` 已完全收敛，但被拆成 `+19.54 / +0.44`。这说明节点势 θ 在注入期间移动了 0.44 ms，与"势函数不动"的声明矛盾。22 s 就用掉了 1 ms 预算的 44%。
- **推断的原因**：基线是滚动最小值，时钟漂移使偏移向下漂的那个方向上，最小值本应持续跟随下降。注入 +20 ms 后它被冻结在注入前的值，θ 误差按 ρ·t/2 增长。也可能是最小二乘重分配所致，需定位。
- **未测最关键的场景**：注入超过 10 分钟（见 C1），按代码逻辑必然退化成 +10 / +10。
- 单次试验，无重复，无时间序列；只在一条 GRE 边上做，WG 边未测。

### #3 单向 1% 丢包
- 1.7% 落在标准之外，"部分通过"不是合法判定。
- 报告同时写了"+2.2σ"和"处于 95% CI 上沿"，两者矛盾。n=1000、p=0.01 时 σ≈3.15 包，1.96σ 区间约为 0.4%–1.6%，17 包在区间外，单尾概率约 2.7%。
- **标准本身不可判定**：±0.3% 只有 ±3 包（约 ±0.95σ），一个完全正确的实现单次通过率也只有约 73%。要让 0.7–1.3% 成为 95% 区间，需要约 4,300 个以上的独立样本。
- 未给注入前的本底丢包。
- 可能的高估来源（见 M2）：发送端 `send_to` 失败仍消耗序号，乱序包被计为丢失。
- `SJC view` 中 `short=0.01700` 不是测量值。100 包窗口只能是 0.01 的整数倍；远端边的 `loss_short` 是在 `main.rs` 合并 LSA 时直接拷贝的 `loss_ppm`（长窗）。

### #4 墙钟跳变 500 ms
- `so_timestamping = false` 时，全路径只调用 `mono_raw_ns()`，不存在任何对 `CLOCK_REALTIME` 的读取，测试必然通过，没有证明力。
- 唯一依赖墙钟的路径是 `clock.rs::realtime_to_mono_raw_ns`（SO_TIMESTAMPING 开启时），未测。该路径有真实缺陷（见 M6）。
- 标准写的是 `chronyc makestep`，实测用的是 `date -s`，且在"空闲节点"上做。

### #5 环路守恒
`gauge.rs::evaluate_cycles` 中：

- `fwd_ns` = Σ raw(u→v)，`rev_ns` = Σ raw(v→u)
- `rtt_ns` = Σ [raw(u→v) + raw(v→u)]
- `closure_error = |(fwd_ns + rev_ns) − rtt_ns|`

三者由同一组数相加得到，结果在代数上恒为 0。证据里的 `0.000000` 证明的是加法交换律。`SolvedEdge.rtt_ms` 同样是由两个单向偏移相加，不是独立测得的 RTT。

要让此项有意义，RTT 必须独立测量。协议里已有的 `echo_seq` / `echo_raw_offset_ns` 正好可以在本地单一时钟域内算出四时间戳 RTT，但接收端完全没用它。

### #6 epoch 重置
- 重置计数为 1 成立，但"2 s 内"没有时间戳证据。
- 守护进程重启后 RAW 时钟不变，θ 不变，所以"无突变"几乎是必然的。真正危险的是**整机重启**（RAW 归零，θ 跳变数十天量级），未测。
- 只给了 KIX 视角 2 条边的单点前后值。
- 重启前后的数值有一个值得注意的迹象：重启前 `51.65 / 55.84`（差 4.19 ms），重启后 `52.01 / 55.39`（差 3.38 ms），和不变。这与 C1 中"漂移偏置随基线窗口填充而增长、重置后归零"的预测一致（推断）。

### 附加证据
- "四节点 SJC→KIX 一致到 1 µs"只说明泛洪和求解器是确定性的。四个节点用的是同一份泛洪数据，这不构成精度证据。
- "wg-* = 1420 精确收敛"无证明力：WG 邻接的初值就是 `min(1420, 1500) = 1420`，收不到任何 ACK 也显示 1420（见 M3）。
- SO_TIMESTAMPING 对比中 5.35 ms 对 1.07 ms 是在不同工况下取的，报告自己也承认，不应列入对比。

---

## 2. Critical

### C1 基线窗口只有 10 分钟：持续不对称会被吸收，漂移产生虚假不对称
位置：`stats.rs::BaselineWindow`（`BASELINE_BUCKETS = 10`，60 s 桶）、`gauge.rs::solve_gauge`。

1. **持续拥塞退化为 RTT/2**。某方向持续 +20 ms 超过 10 分钟后，所有桶的最小值都含这 20 ms，θ 差移动 10 ms，结果变成两个方向各 +10 ms。θ 的移动还会连带改变该节点所有其他边的读数。这恰恰是 TE 最关心的场景，也是报告声称"严格区分于 RTT/2"的地方。
2. **时钟漂移造成虚假不对称**（推断，数学上确定，量级取决于实际漂移率）。相对漂移率 ρ 下，上漂方向的窗口最小值是最老的样本（落后 ρW），下漂方向是最新样本。θ 估计因此滞后 ρW/2，两个方向各带 ±ρW/2 的偏置。W=600 s、ρ=10 ppm 时是 ±3 ms；roadmap 自己写的 50 ppm 对应 ±15 ms。偏置在每次重置后从 0 增长 10 分钟，所以读数会随"距上次重置的时间"漂动。
3. **最小值对负向离群点零容忍**。任何一个偏低样本会污染基线 10 分钟。来源包括 VM 暂停或热迁移后的 RAW 时钟落后、SO_TIMESTAMPING 换算毛刺（M6）。暂停 200 ms 会在该节点所有边上制造约 ±100 ms 的虚假时延，其中一个方向为负。

**需要正视的根本限制**：没有外部时钟参考时，静态单向不对称不可辨识，只有环路和是规范不变量。当前实现的基线等价于"每条链路基线对称"的假设，报告应明确写出，而不是表述为已解决。

**建议**：
- 用长窗口（小时级）的下包络线性拟合同时估计偏移和漂移率（Paxson / Moon-Skelly-Towsley 一类的 skew 估计），替换固定 10 分钟最小值。
- 基线更新加离群点门限。检测到阶跃时显式重置，并通知对端（见 M1）。
- 补测：注入 30 分钟以上；测量 4 节点两两间的实际 ρ。

### C2 验收 #5 为恒等式
见 §1 #5。修正方式：用 echo 字段实现独立的四时间戳 RTT，再与 `raw(u→v) + raw(v→u)` 比较。这同时给出每条边 EWMA 一致性和时钟域抵消的真实检验。

### C3 `boot_epoch` 无序且仅 16 位：探针与 LSA 的防重放均可被绕过
位置：`stats.rs::record_probe`、`lsa.rs::LsaDb::accept`、`main.rs::random_nonzero_epoch`。

- **探针**：`epoch != self.peer_epoch` 时无条件清空重放窗和全部滤波器，然后接受。重放任意一个旧 epoch 的合法包，就能清空该边状态并注入陈旧时间戳；下一个真实包又触发一次重置。64 位滑窗对跨 epoch 重放完全无效。
- **LSA**：epoch 不同即接受并**再泛洪**。一个录下的旧 epoch LSA 在 PSK 生命周期内是永久有效的重放令牌：每秒重放一次，就能让全网拓扑视图在真假之间翻转，且每个节点都替攻击者转发。
- **碰撞**：随机 u16，每次重启有 1/65535 概率撞上旧 epoch。探针序号从 1 重新开始，会被旧的 `highest` 全部判为过旧；`IncomingEdgeStats` 没有老化，黑洞时间等于上次运行的时长。
- `getrandom` 的错误被丢弃，失败时 epoch 恒为 1，必然碰撞。
- 全网共享单一 PSK，TTL 字段在认证体内但逐跳改写重签，因此不存在源端真实性：任一节点失陷即可伪造任意 origin 的 LSA。

威胁面的限定：重放需要先抓到合法包，WG 段有加密，主要暴露面是 GRE/DRG 段和失陷节点。但 LSA 直接驱动 Stage 2 算路，这一条必须在 Stage 2 前修复。

**建议**：
- epoch 改为 64 位且可排序（持久化的启动计数器，或启动时墙钟秒加随机数），只接受更大的 epoch。
- 新 epoch 用 echo 字段做一次握手确认：对端回显我方当前 `(epoch, seq)` 后才切换。
- 每节点独立密钥（或由 PSK 加 NodeId 派生），LSA 的 origin 签名与逐跳 TTL 分离（TTL 移出 origin MAC，或逐跳另加标签）。

### C4 残余带宽疑似恒等于静态容量（推断，需现场验证）
位置：`main.rs::open_netns_udp_and_iface_stats` 与 `sec_tick` 中的利用率计算。

- 辅助线程只做了 `setns(CLONE_NEWNET)`。sysfs 的 `/sys/class/net` 视图由 **sysfs 挂载时**的 netns 决定，不随调用线程的 netns 改变（`ip netns exec` 为此要额外重挂 `/sys`）。因此 `srv6-lab` 内的 `gre-*` / `wg-*` 在该路径下不可见，`File::open` 静默失败（代码注释为 best-effort），`sysfs_files` 为空，`used = 0`，`residual == capacity`。
- 若 root netns 恰有同名接口，读到的是错误接口的计数器，更糟。
- 即使读对了，`total_rate = max(rx, tx)` 把两个方向混在一起，赋给入向边。入向边应只用 rx，这与项目的"非对称"前提直接冲突。
- 报告没有任何 `residual_mbps` 的实测证据，因此这个问题在验收中不可见。

**验证方法**：在任一节点上跑 iperf3，观察 `te_edge_residual_mbps` 是否仍等于 `te_edge_capacity_mbps`。

**建议**：在辅助线程里创建 rtnetlink socket（netlink socket 绑定创建时的 netns），用 `RTM_GETLINK` / `IFLA_STATS64` 读计数器；rx 与 tx 分别归属入向边与出向边。

---

## 3. Major

### M1 时钟跳变检测在生产路径上永远不会触发
`main.rs` 传给 `detect_clock_step_nodes` 的 `tick_deltas` 只含本机**入向**边。函数要求节点同时有至少 2 条入向和 2 条出向增量，本机的出向集合恒为空，因此永不命中。单元测试用的是人工构造的完整数据，所以能过。报告中"覆盖 VM 暂停场景"是过度声明。

即使能触发，也只重置本机滤波器，对端基线不会重置。建议：检测到本机时钟事件时递增 epoch（依赖 C3 的有序 epoch），强制所有对端同步重置。出向增量可从对端 LSA 的 `raw_offset_ns` 差分获得。

### M2 丢包窗与链路失效检测
位置：`stats.rs::LossWindow`、`main.rs` 的 `sec_tick`。

- **全黑时丢包率不涨**。丢包只在收到下一个包时按序号缺口补记。链路完全中断时 `loss` 停在中断前的值，边继续以旧的时延与丢包率被通告，直到 `lsa_ttl_s`（10 s）后整条边消失。Stage 2 得不到快速失效信号。
- 乱序到达的包（`seq < prev`）被忽略，此前已记为丢失的不会更正，乱序被计成丢包。
- 发送端 `*seq_entry += 1` 先于 `send_to`，本地发送失败也被对端计为路径丢包。
- LSA 不携带短窗丢包和 p95，远端边这两个字段是伪造值（分别等于长窗值和 raw）。Stage 2 的抗抖动状态机对远端边没有快速信号。

建议：按时间推进丢包窗（每秒按期望包数补记）；加入类 BFD 的失效判定（如 3 个间隔无包即置 down 并立即泛洪）。

### M3 MTU 自检状态机
位置：`mtu.rs`。

- `te_adj_effective_mtu` 的 HELP 写"Last DF-verified"，但初值 `min(configured, 1500)` 和连续未命中后的 `min(effective, 1420)` 都**未经验证**。真实路径 MTU 为 1400 时会报 1420，偏大，这是最危险的方向。
- `on_ack` 不校验 `seq == in_flight_seq`，不校验 `probe_size == in_flight_size`，不绑定请求方 epoch。本机重启后 `last_ack_seq = 0`，任何录下的旧大包 ACK 都能把 `effective_mtu` 抬到配置值。
- 只有"配置值或 1420"两档，没有搜索。真实 PMTU 为 8000 时直接掉到 1420，浪费 jumbo。
- 1420 候选只在本地 `EMSGSIZE` 时才发。路径中静默丢弃大包时，从不验证 1420 是否可达。
- `encode_mtu_probe` 把长度钳到 9000，而配置允许 9200。`probe_size` 字段仍写原值，ACK 回显后 `effective_mtu` 高于实际验证过的尺寸。
- 首轮探测早于对端就绪的问题，报告已自认。

建议：增加 `verified: bool` 状态并导出；未验证时 Stage 2 按最保守值处理。ACK 严格匹配在途探测。对 `[1280, configured]` 做二分搜索。

### M4 图构建：单向边零时延、自环、无双向检查
位置：`gauge.rs::solve_gauge`、`main.rs` 的 LSA 合并。

- 只有单方向观测时，树边取 `θ差 = 整个 m`，等于假设该边时延为 0。如果该节点只靠这条边连入，这条"半死"的边会以约 0 ms 的时延出现在图里，对 CSPF 最有吸引力。
- BFS 按插入顺序取第一条边，可能在有双向边可用时先选单向边作树边。
- LSA 条目的 `peer_id` 不做任何合法性检查，`peer_id == origin` 会产生自环边。
- `EdgeLsaEntry.peer_epoch` 被编码传输但合并时从不使用，无法剔除与对端当前 epoch 不符的陈旧观测。
- 输出不保证时延非负，也不标记。

建议：只有双向都新鲜的边才进入求解和输出（类 OSPF 的 two-way check）；单向边单独标记为不可用。

### M5 探测与邻接/接口没有绑定
位置：`main.rs`。

- socket 绑定 `0.0.0.0`，没有 `SO_BINDTODEVICE`，接收时丢弃 `_src_addr`。`AdjConfig.local_addr` 整个程序从未使用，报告所说"`local_addr`/`remote_addr` 解耦"名不副实。
- 发送靠 netns 路由表选路。Stage 2 在同一 netns 装入 TE 路由后，探针可能绕行其他路径，测量结果却仍记在直连边上。这是 Stage 2 上线后才会暴露的隐患。
- `incoming.entry(p.src)` 对任何通过认证的 `src` 建状态，不限于配置的邻接。`sec_tick` 只遍历配置邻接，多出来的条目永不清理。`LsaDb` 同样无上限：约 5.3 万个 origin 可把 RSS 推过 `MemoryMax`（需持有 PSK）。

建议：每邻接一个 socket 并 `SO_BINDTODEVICE`，或用 `IP_PKTINFO` 校验入接口；发送 TTL=255 并在接收端校验（GTSM）；拒绝非邻接 `src`；LSA 数据库设上限。

### M6 SO_TIMESTAMPING 路径：换算缺陷与 unsafe 问题
位置：`clock.rs::realtime_to_mono_raw_ns`、`main.rs::recv_with_timestamp`。

- **换算**：配对采样在**处理时**进行。若墙钟在包入队和处理之间前跳 500 ms，该包的接收时间被算早 500 ms，偏移偏低 500 ms。1 秒最小值滤波恰好会选中它，EWMA 下跳约 100 ms，基线被污染 10 分钟。验收 #4 应在此路径上测。
- **未定义行为**：`cmsg_buf` 是 `[u8; 256]`，对齐为 1。`CMSG_FIRSTHDR` 返回的指针被直接解引用为 `cmsghdr`，`*ts_ptr` 直接读 `timespec`，都要求 8 字节对齐。在 x86_64 和 aarch64 上实际能跑，但属于 UB。应使用对齐的缓冲区并改用 `read_unaligned`。
- 未检查 `msg_flags` 的 `MSG_TRUNC` / `MSG_CTRUNC`，未检查 `cmsg_len` 是否足够容纳 3 个 `timespec`，未检查 `sin_family` 和返回的 `msg_namelen`。
- `(1 << 3) | (1 << 4)` 数值正确，建议改用 `libc` 常量。

### M7 单线程用户态打戳的系统性污染
位置：`main.rs` 事件循环。

接收时间戳在 `recv_from` 返回后才取。同一线程上的任何工作都会推迟它：每 60 s 的 20×N 个 train 包突发、每秒的规范求解（80 轮迭代加环枚举）、LSA 泛洪、`/metrics` 渲染、被背压的 `send_to().await`。最小值滤波能保护时延，但 jitter 和 p95 直接受污染。

包列车估计器在这种结构下测的是用户态收包循环的速度，不是链路（2,629 Mbps 就是证明）。它也没有用到 `idx` 和发送时间戳。建议要么对 train 包启用内核时间戳，要么在 Stage 1 移除该指标，不应以"粗校验"的名义保留一个没有物理意义的数。

### M8 systemd 加固远低于项目自己的"隔离红线"标准
位置：`systemd/te-probe.service`。

以 root 加全量 capability 运行，仅有 3 条加固指令。`setns` 只在启动时需要 `CAP_SYS_ADMIN`。建议至少增加：

- `CapabilityBoundingSet=CAP_SYS_ADMIN`（更好：启动后主动丢弃）
- `ProtectSystem=strict`、`ProtectKernelModules=yes`、`ProtectControlGroups=yes`、`PrivateDevices=yes`
- `RestrictAddressFamilies=AF_INET AF_NETLINK`、`RestrictNamespaces=net`
- `SystemCallFilter=@system-service setns`、`MemoryDenyWriteExecute=yes`、`LockPersonality=yes`
- `MemorySwapMax=0`、`TasksMax=16`、`LimitNOFILE=256`
- PSK 改用 `LoadCredential=`

另外：`After=network-online.target` 不保证 Tailscale 地址和 `/run/netns/srv6-lab` 已就绪，应显式依赖或加 `StartLimit*`。netns 被删除重建后，进程会持有旧 netns 的 socket 继续空转，没有检测。

### M9 求解器的规模与一致性
位置：`gauge.rs::solve_gauge`。

- 阻尼 Jacobi 固定 80 轮，无收敛判据。4 节点没问题；8 节点环状或链状拓扑下可能未收敛到 µs 级。
- 每个节点以**自己**为锚点和 BFS 根，未收敛时残差依赖树形，不同头端会得到不同的边时延，与"各头端视图一致"的前提冲突。
- 最小二乘不加权，高抖动 WG 边与 GRE 边同权。
- 环枚举上限 32 个、深度 6，超出时静默截断，负环检测不完整。

建议：改为直接解法（节点数 ≤ 16 时解 Laplacian 线性方程组的成本可忽略），全网统一锚点（如最小 NodeId），按 jitter 加权。

---

## 4. Minor

- **`metrics.rs::serve_http`**
  - `accept` 出错时 `continue` 不让出，`EMFILE` 下会空转并拖累探测循环。
  - 16 个连接各占 2 s，容易被慢连接占满。
  - 不校验 HTTP 方法；带查询串的路径返回 404。
  - 不同指标族的样本按边交错输出，不符合 Prometheus 文本格式的分组要求。
- **`config.rs`**
  - `lsa_interval_s` 被定义但从未使用。
  - `lsa_ttl_s = 0` 会让所有边永远不被通告。
  - `capacity_mbps = NaN` 能通过校验。
  - `metrics_bind` 无校验，`0.0.0.0` 可用，而 `graph.json` 无认证地暴露全拓扑。
  - `netns` 只拒绝字符串 `prod-net`，含 `/` 的值可逃出 `/run/netns/`。
  - `iface` 未校验字符集。
  - 缺 `deny_unknown_fields`，拼写错误的键被静默忽略。
  - `ProbeConfig` 派生了 `Debug` / `Serialize`，含 `psk_hex`，有日志泄露风险；PSK 未清零。
- **`wire.rs`**
  - 先做完整 BLAKE3 再检查长度。建议按消息类型先做长度预筛，降低垃圾包的 CPU 成本。
  - 手写的恒定时间比较建议换成 `blake3::Hash` 的比较。
  - Train 包没有任何重放保护。
  - 邻接数超过 16 时 `encode_edge_lsa` 返回错误，被 `if let Ok` 静默吞掉。
- **`main.rs`**
  - `ctrl_c()` 每轮循环重建；未处理 SIGTERM。
  - LSA 回发给来源邻居（报告已自认）；TTL=4 硬编码。
  - `echo_rx_count` 截断为 u32；全部 echo 字段在接收端未使用。
  - nf_hooks 护栏只在启动时检查一次。
- **`stats.rs`**
  - EWMA 对线性漂移有 `ρ(1−α)/α` 的稳态滞后（50 ppm 时约 0.2 ms，两方向符号相反）。
  - `te_edge_delay_ms` 是"每秒最小值的平滑"，对短于 1 s 的拥塞不敏感，文档应写明。
- **`clock.rs`**：`debug_assert` 在 release 下被移除，`clock_gettime` 失败会静默返回 0。
- **精度展示**：`te_node_clock_potential_ms` 在 5.5e9 ms 量级上输出 6 位小数，已超出 f64 分辨率（间距约 1e-6 ms），末位无意义。
- **测试覆盖**：`mtu.rs`、HTTP、基线过期、漂移、单向边、跨 epoch 重放均无测试；丢包测试用的是确定性序列。
- **探测带宽**：roadmap 的"每方向每邻接 < 20 kbps"未实测。按包长粗估 4 节点时约 17 kbps，LSA 随节点数线性增长，8 节点时可能超标（估算）。
- **脱敏**：
  - roadmap 中的主机名 `x366li-stuff` 形似个人账号标识。
  - ADR 中的 `AS4200000000` 可在 external BGP 注册表反查到所有者。
  - 证据中的时钟势直接暴露各节点开机时长。
  - 若仓库将公开，前两项应替换。
- **ADR 偏离未记录**：roadmap 列出的 `nix` / `prometheus-client` / `hyper` 被替换为手写实现。方向合理，但应补进 `DECISIONS.md`。

---

## 5. 做得对的部分

- `setns` 放在 tokio 运行时启动前的专用线程，socket fd 携带 netns，主线程留在 root netns。这是正确且线程安全的做法。
- `decode_packet` 的长度检查完整，静态审读未发现可由网络输入触发的 panic 或越界。
- `i64` 锚定相对增量加 `i128` 树势确实解决了大偏移的 f64 截断，对应单元测试有效。
- `ReplayWindow` 在单一 epoch 内实现正确。
- Stage 1 只开 UDP socket、不写任何路由或规则，隔离红线在构造上成立，复核证据可信。
- 二进制体积和 RSS 远低于预算。

---

## 6. 对 Stage 2 控制面 / 算路器的直接输入

1. **只信规范不变量**。同源同宿的路径**时延差**与 θ 无关，可以放心用于路径排序。**绝对时延**含 `θ_dst − θ_src` 的估计误差，在 C1 修复前不得用于"时延 < X ms"这类 SLA 约束。
2. **边权可能为负**。不要直接上 Dijkstra，也不要把负值钳到 0（会破坏不变性）。用 Bellman-Ford，或先做势重标定使边权非负。
3. **只用双向新鲜的边**；单向边、`verified = false` 的 MTU、未握手确认的新 epoch 一律视为不可用。
4. **残余带宽在 C4 修复前按"未知"处理**，不参与带宽约束。
5. **失效检测不能依赖 `loss_ratio`**。在 M2 修复前，头端需要独立的存活判定，否则黑洞最长持续一个 `lsa_ttl_s`。
6. **抗抖动状态机的迟滞门限**要大于 C1 的漂移偏置量级（先实测 ρ），否则重置后 10 分钟内的读数漂动会触发无意义的重路由。
7. **MTU**：`route_mtu` 取路径上 `effective_mtu` 的最小值，且只取已验证的值。
8. **LSA 安全是转发面安全的前提**。C3 不修，任何能重放一个旧包的位置都能操纵全网选路。

---

## 7. 关闭 Stage 1 的退出条件

1. 修复 C1–C4 和 M1–M5，各配回归测试。
2. 按修正后的方法重做验收：
   - #1：完整 72 小时，按固定间隔采 RSS，给出斜率。
   - #2：22 s、5 min、30 min 三档注入，各至少 3 次；GRE 与 WG 各一条边；附时间序列。
   - #3：窗口不少于 5,000 包或多个独立窗口取平均；附注入前本底；修订标准使其可判定。
   - #4：在 `so_timestamping = true` 下用 `chronyc makestep` 重测。
   - #5：用独立测得的 RTT。
   - #6：增加整机重启和 VM 暂停/恢复。
3. 报告中的判定用语只允许"通过 / 未通过 / 未完成"。


---

## 整改闭环记录（2026-12-20，te-probe v2）

| ID | 级别 | 整改措施与真机复测证据 | 状态 |
| :-- | :-- | :-- | :-- |
| **C1** | Critical | `BaselineWindow` 升级为 120 桶（2 h）下包络线性 skew 拟合 + 负离群点 3 次确认保护；在报告顶部明确声明「静态单向不对称不可辨识、基线对称假设」。30 min 注入与长期 ρ 测量列入 Stage 4 混沌演练。 | **代码已闭环 / 长时复测转入 Stage 4** |
| **C2** | Critical | 协议 v2 实现独立 4 时间戳 RTT（`echo_peer_epoch`/`echo_seq`/`echo_dwell_ns`）并经 `EdgeLsaEntry.indep_rtt_us` 全网透传；实测 `WAT` 6 条环 `closure_error_ms = 0.4349–0.9770 ms`（真实非零非恒等式）。 | **已闭环** |
| **C3** | Critical | `boot_epoch` 改为 64-bit 单调有序（`secs<<20 \| rand20`），`getrandom` 失败拒绝启动；`IncomingEdgeStats` 与 `LsaDb` 永久拒绝低 epoch 重放；引入 `BLAKE3 derive_key` 每节点派生子钥，并将 `ttl` 移出 origin MAC。真机重启 `SJC` 验证 `boot_epoch` 严格递增且 `peer_epoch_resets=1`。 | **已闭环** |
| **C4** | Critical | 移除失效的 `/sys/class/net` 读取，新增 `netlink_stats.rs`（netns 内 `AF_NETLINK` `RTM_GETLINK` `IFLA_STATS64` `rx_bytes`）；真机 `SJC→TYO` `iperf3` 验证 `residual_mbps` 从 `1,700.0` 实时跌至 `1,165.7 -> 0.0 Mbps`。 | **已闭环** |
| **M1** | Major | 通过合并对端 LSA `raw_offset_ns` 差分补齐本机出向增量；检测时钟跳变时递增本机 `boot_epoch` 通知全网重置（已补单元测试）。 | **已闭环** |
| **M2** | Major | `LossWindow` 增加 64 包乱序回填、`tick_1s` 按时间推进（全黑涨至 100%）、3 间隔 `link_down` 快速通告；`send_to` 成功后才消耗 seq；LSA 真实透传 `loss_short_ppm` 与 `p95_offset_ns`。 | **已闭环** |
| **M3** | Major | `MtuState` 增加 `verified: bool` 导出 `te_adj_mtu_verified`；ACK 严格匹配 `(epoch, seq, size)`；`[1280, cfg]` 二分搜索 + 启动前 12 s 每 2 s 重试；配置硬限 `<= 9000`。真机已观测 `verified=1` 与二分爬坡。 | **已闭环** |
| **M4** | Major | `solve_gauge` 严格执行 Two-Way Check（仅双向新鲜且非 `link_down` 边进入求解）、拒绝自环、校验 `peer_epoch`。 | **已闭环** |
| **M5** | Major | 每邻接独立 UDP socket + `SO_BINDTODEVICE` + GTSM `TTL=255` + 源 IP 校验；拒绝非邻接 `src`；`LsaDb` 上限 `64` origin。 | **已闭环** |
| **M6** | Major | 新增 `#[repr(C, align(8))] struct AlignedCmsg` + `read_unaligned` + `msg_flags`/`cmsg_len`/`sin_family` 校验 + `libc` 常量。默认禁用 `so_timestamping`。 | **已闭环** |
| **M7** | Major | 从 Stage 1 移除受用户态单线程调度的包列车估算器，避免污染 `jitter`/`p95`。 | **已闭环** |
| **M8** | Major | `systemd/te-probe.service` 全面加固（`CapabilityBoundingSet`、`ProtectSystem=strict`、`RestrictAddressFamilies`、`RestrictNamespaces=net`、`MemoryDenyWriteExecute`、`LockPersonality`、`MemorySwapMax=0`、`TasksMax=16`），4 节点零 `EPERM` 正常运行。 | **已闭环** |
| **M9** | Major | `solve_gauge` 改为全网最小 `NodeId` 统一锚点、反 `jitter` 加权、显式 `1 ns` 收敛判据（最多 400 轮）并将环枚举上限扩至 `64` / 深度 `8`。 | **已闭环** |
| **Minor** | Minor | `metrics.rs` 分组导出、`GET/HEAD` 校验、剥离 query string、`accept` 退避；`config.rs` `deny_unknown_fields`、脱敏 `Debug`、禁 `0.0.0.0` `metrics_bind`、校验 `lsa_ttl_s`/`iface`/`netns`/`is_finite()`；`wire.rs` 先查长度再算 MAC；`main.rs` 监听 `SIGTERM`、LSA 泛洪跳过来源接口、周期校验 `nf_hooks_lwtunnel`；`clock.rs` `assert_eq!` 替代 `debug_assert_eq!`；`DECISIONS.md` 补记 crate 偏离。 | **已闭环** |
