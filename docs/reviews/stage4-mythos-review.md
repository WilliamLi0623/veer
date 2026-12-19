# Stage 4 独立评审（Mythos）

**结论：Conditional Go。** 修完下面 5 项前置条件后可以启动 7 天浸泡；Stage 4 验收目前不能关闭，"可生产试运行"要等浸泡完成并复审后再判定。

核心数据面与控制面（Stage 0–3 加 2PC、fail-static）在演练中没有暴露新缺陷，资源数字自洽。问题集中在 Stage 4 新增的可观测、告警、QoS 和混沌证据上，其中多项是"声称已验证，实际未验证或验证了别的东西"。

**审查范围：** 本会话没有文件读取或执行工具，以下全部基于你贴出的内容。`api.rs` 全文、Roadmap 原文、ADR-002、eBPF mark 语义我没有看到，依赖它们的判断标了"待核实"。

## 一、6 项验收标准核对

| # | 标准 | 报告自评 | 我的判定 | 理由 |
|:--|:--|:--|:--|:--|
| 1 | 8 项混沌通过 | 通过 8/8 | **不成立** | 可信 3 项（#1、#3、#4），有保留 2 项（#2、#8），需重做 3 项（#5、#6、#7）。见第二节。 |
| 2 | 切换注释 <5 s 到达 VictoriaLogs/Grafana，含新旧 SID 栈 | 通过（模拟） | **未证明** | 用的不是真实切换事件，也不是真实 VictoriaLogs；真实环境下注释查询大概率查不到数据。见 C1。 |
| 3 | 7 天浸泡 RSS/OOM/重启 | 未完成 | **未完成，标注如实** | 但没有定义记录手段，见 C3。 |
| 4 | 误切换 ≤2/Color/天 | 未完成 | **未完成，标注如实** | `switches` 把 `initial` 也计为 1，重启会污染该指标。 |
| 5 | SJC↔TYO 吞吐 ≥90% | 通过 103.21% | **通过，有保留** | ≥90% 成立；"103%"是噪声，不应作为特性宣传。见 M8。 |
| 6 | prod-net/Tailscale 零影响 | 通过 | **基本通过，证据偏弱** | 只有 WAT 的 BIRD 原始输出；时间戳有疑点（M7）；Stage 4 自身有两处触碰主机级资源（M6）。 |

**资源预算：** 算术全部复核无误（789 序列；56,368 B × 8 / 15 = 30.06 kbps；各节点 RSS 换算正确）。但"遥测带宽"只算了 Prometheus 抓取负载。Color 30 的 S-BFD 是 20 ms 保活（50 pps × 主备两槽），加封装后单策略可能就超过 100 kbps。请对照 Roadmap 原文确认口径；若含带内探测、LSA、S-BFD，这项需要重测（待核实）。

## 二、8 项混沌剧本逐项

| # | 判定 | 问题 |
|:--|:--|:--|
| 1 单向时延 | 通过，边际 | 23.84 s 对 ≤25 s 上限，单次运行、2 s 轮询粒度，余量不足 5%。返回路径 `[4,3,1]` 本来就不经过 `4→2`，"返回不变"是空检验，没有证明非对称性。 |
| 2 单向丢包 | 有保留 | 证据与脚本不符：脚本打的是 `gre-kix`、键名 `chaos2_loss`；证据是 `gre-tyo`、字段完全不同。`loss23_at_t0=0.013` 说明计时从注入中途开始，真实检测时延未知。返回路径是否不变未报告。 |
| 3 亚迟滞抖动 | 通过，偏弱 | 抖动打在 `2→4`，而活动路径是 `[1,2,3,4]`，不经过该边。只做了 0/2 ms 切换，没有逼近迟滞阈值。 |
| 4 链路翻动 | 通过 | 实际约 5 Hz（每周期 0.2 s）。未断言翻动期间的切换次数和 `in_sync`。 |
| 5 节点宕机 | **不成立** | `systemctl stop te-agent` 不是节点宕机：SJC 内核转发和 proto 199 路由仍在，ping 5/5 即使不改路也会通。测到的只是"探测静默后改路"。 |
| 6 控制器中断 | **不成立** | `chaos-suite.py` 里没有场景 6，证据 JSON 是手工拼入的。只测了连接拒绝（最容易的情形），没测黑洞和慢响应。7 条事件永久丢失被记为通过。 |
| 7 时钟阶跃 | **不成立** | 环路和对时钟偏移规范不变，`cycle_delta=0` 是必然结果，证明不了什么；未记录 `te_node_clock_potential_ms` 前后值。SIGSTOP 1.5 s 应触发 WAT 侧 Color 30 的 S-BFD 切换，但只看了 KIX 的 c10。 |
| 8 分区 | 有保留 | 证据里 `end_degraded: true`，通过条件忽略了它，报告正文也没提。5 s 可能短于 WAT 的检测时间；隔离目的节点不是真正的分区（应切成 {WAT,SJC} 和 {TYO,KIX} 两半并检查两侧）。 |

## 三、问题分级

### Critical（浸泡前必须修）

**C1. 标准 2 的证据不是路径切换，且真实 VictoriaLogs 集成很可能不工作**
- 证据：收到的 7 条全是 `reason=initial`，`old_sid_stack` 为空串。`has_old_new_sid_stack` 只检查键存在，不检查非空。
- 时延：`ingest_ms=5` 是同机回环到 Python 进程的时间，不含入库、可查询和 Grafana 刷新。仪表盘 `refresh: 15s`，"到 Grafana <5 s"按现配置不可能。
- 集成缺陷：`shipper.rs` 请求只带 `_msg_field` 和 `_time_field`，没带 `_stream_fields`。VictoriaLogs 此时把所有日志放进默认流 `{}`，仪表盘注释查询 `_stream:{app="sr-asymmetric-te"}` 会返回空。mock 忽略查询参数，发现不了。
- 待核实：`_time` 发的是 `"1797710163.089"`（小数秒字符串），需要在真实版本上确认可解析。
- 修复：请求加 `&_stream_fields=app,node`，`_time_field` 直接指向 `ts_unix_ms`。在非生产的真实 VictoriaLogs 上用混沌 #1 的真实切换重测：从事件 `ts_unix_ms` 到 LogsQL 可查询的时延，并断言新旧栈非空且不相等。注释查询排除 `reason:="initial"`。

**C2. "8/8 通过"无法由已提交脚本复现**
- 触发：按文档运行 `chaos-suite.py`，得不到证据包里的 #2 和 #6。
- 另外，序列/带宽审计、吞吐对比、QoS 测试、geomap 校验的脚本都不在 `scripts/stage4/`；证据包没有命令、时间戳、commit SHA 或二进制哈希。
- 修复：补 #6（含 DROP 黑洞和 accept 后不响应两个变体）；#2 脚本与证据对齐，从注入时刻计时；#5 改为真正的转发面故障（如 SJC 在 netns 内关闭全部 lab 接口）；#7 断言钟差势的变化和 WAT 侧 c30 行为；#8 把 `degraded` 纳入通过条件。脚本任一场景失败时非零退出，证据由脚本原样输出。

**C3. 告警和浸泡记录对"agent 死掉"完全失明**
- 触发：agent 崩溃、OOM 重启循环或主循环卡死。目标下线后序列消失，三条告警都不会触发，转发保持旧路由。
- `SrTeAgentHighRss` 阈值 24 MiB 是基线的 15 倍，且正好等于 `MemoryHigh`。快速泄漏会在 5 分钟内撞到 30M 被杀，RSS 归零，告警永不触发。这正是标准 3 要测的内容。
- 浸泡没有定义记录方式：抓取配置只是占位示例，报告里看不出有任何 Prometheus 在抓这 4 个节点。
- 修复（仍保持 3 条）：第 2 条并入 `or up{job="sr-asymmetric-te"} == 0`；第 3 条阈值降到约 8 MiB，并入 `or changes(进程启动时间[1h]) > 0`；增加主循环心跳时间戳。浸泡 t0 快照 `NRestarts`、cgroup `memory.peak`、`memory.events` 和各切换计数器，实际部署抓取。

### Major

**M1. Geomap 仪表盘按现有 JSON 基本无法渲染，且没有任何渲染证据**
- `network` 图层需要节点帧的 `id` 和边帧的 `source`/`target` 字段，API 输出的是 `src`/`dst`。
- `route` 图层按行顺序连接坐标点，而 `active_routes` 只有 `hops` 数组，没有坐标。
- 图层配置里的 `direction`、`show`、`lineWidth` 不是这些图层的配置项；没有 `filterData` 按 refId 绑定数据帧；样式应放在 `config.style` 下。
- `$direction`、`$color` 只出现在标题里，`$node` 没被任何查询使用。"Return"层的数据源自对端头端，单个 `/v1/geomap` 拿不到。
- 修复：API 增加按跳展开的行（policy、seq、lat、lon）或 GeoJSON，边字段改名；在测试 Grafana 导入并截图入证据包。

**M2. `/v1/geomap` 坐标覆盖**
- 缺坐标时回退 `[0,0]`，节点会静默画到几内亚湾，应输出 `null` 并计数。
- `nodes` 不含 KIX（示范策略的目的地）。报告把这记为"小跟进"，但它直接导致网络层无法解析到节点 4 的边。
- 键 `"01"`、`"+1"` 能通过 `validate()`，但查找时永不匹配。加载时应规范化为 `u16`。

**M3. 本地 JSONL 写入会阻塞单线程运行时（待核实运行时类型）**
- README 写 `Threads=1`。shipper 任务里是同步的 `std::fs` open 和 write，磁盘卡顿或 cgroup 回收节流时会连带卡住 20 ms 的 S-BFD 定时器。"zero-blocking on main loop"对文件路径不成立。
- 写失败被 `let _ =` 吞掉，没有计数器。`ReadWritePaths=-/var/lib/srv6-lab` 在目录不存在时被忽略，写入静默失败；runbook 没有建目录的步骤。
- 没有轮转和大小上限。
- 修复：改用 `StateDirectory=`，加写错误计数、大小上限或 logrotate；写入移出主线程，或明确接受并记录该风险。

**M4. Shipper 不重试、不回放**
- 监控中断期间的事件对 VictoriaLogs 永久丢失（混沌 #6 的 7 条），而这恰是最需要留痕的时段。
- 修复：恢复后从 `events.jsonl` 按偏移补发，或做有界重试；多条事件合并为一次 POST。

**M5. `apply-qos-prio.sh` 实际是空操作，却声称"Closes Mythos Stage 3 Test 1"**
- WireGuard 设备不产生反压，没有整形器就没有队列可排优先级。报告的 Honest Notes 已承认，但脚本头和 runbook 仍把它当可用功能。
- fwmark 不跨主机：SJC/TYO 上的过境和返回方向流量 mark 为 0，全部落入默认带。应按外层头（DSCP 或 uSID 功能位）分类。
- `protocol ip` 的 u32 过滤器只匹配 IPv4 外层。S-BFD 走 SRv6 封装，外层是 IPv6，52030 这条很可能从不命中。证据里没有 `tc -s filter show` 的命中计数。
- 注释写 Color 20 在 Band 2，代码放在 1:3。
- "15% 对 7%"是单次 8 秒、100 个包的对比，不足以下结论。
- 修复：标为实验性并移除"Closes"；或改成 HTB/CAKE 整形（速率可取自 `residual_mbps`）加外层头分类，并附命中计数。

**M6. 混沌恢复安全性与主机级触碰**
- `ssh` 没有 `ConnectTimeout`，`finally` 里 `check=False` 吞掉失败且不验证恢复结果。编排机断网或休眠时，netem 或链路 down 会永久残留。
- #7 的 `finally` 无条件执行 `date -s '-0.5 seconds'`：若前向阶跃没成功，主机时钟会被错拨 −0.5 s；`chronyc` 失败也被吞掉。
- 时钟是主机全局资源，在承载 prod-net 和 Tailscale 的生产节点上阶跃，实质越出了 `srv6-lab` 隔离边界。QoS 测试把 WAT 的共享物理上行打满（14920 次重传），期间 Tailscale/prod-net 是否受损没有证据。
- `get_metric` 在指标缺失时返回 0.0，`verify_errors == 0` 这类断言会假通过。
- #2、#3 会重启 WAT agent，浸泡期间必须禁止运行。
- 修复：注入前先在远端挂自愈定时器（`systemd-run --on-active=120 …`）；恢复后回读验证；时钟类实验改用一次性节点，或只冻结进程。

**M7. BGP "Since" 证据需要澄清**
- 同一份输出里 Babel 显示日期（12-17），BGP 只显示时刻。按 BIRD 的 iso short 格式，这意味着 BGP 会话建立不足约 20 小时。
- 三条 iBGP 在 06:50:51 到 06:50:56 的 5 秒内同时建立，像一次集体重置。
- "与 Stage 0/1/2/3 基线完全一致"只有在全部阶段都发生在这 20 小时内才成立。请补带 `date` 的各阶段原始基线，说明 06:50 发生了什么，并补 SJC/TYO/KIX 的 BIRD 输出和 Tailscale 连续探测日志。

**M8. 吞吐结论表述**
- 103.21% 在单次波动范围内（裸 GRE 为 1713–1815 Mbps），多 40 B 开销不可能更快。应表述为"无统计差异，≥90% 成立"，README 首屏删掉这个数字。
- 缺：基线的 MTU 是否同为 9000、反向（`-R`）数据、流量确实走 Color 20 的计数器增量、交替运行。2 OCPU 上很可能测的是 iperf3 的 CPU 上限。

**M9. `degraded` 的语义与告警**
- 若 `to-kix-c10` 稳态就是 `degraded=1`（#8 的证据暗示如此），那条 critical 告警会在整个浸泡期常亮。
- 降级（仍在转发）与失步（内核不等于意图）应分级。`for: 2m` 配 `increase(...[5m]) > 0` 没有抑制作用，单次增量必然触发。
- 第 1 条告警描述让人查 chrony，但稳态钟差在环路和中相消，这个指引有误导。

### Minor

- **URL 校验**：`parse_http_url` 和 `validate()` 不拒绝 CR/LF、空格和 userinfo，端口不解析为 `u16`，主机名会触发阻塞 DNS 线程。只有能写配置的 root 可利用，建议限定为 IP 字面量。事件正文经 `serde_json` 转义，运行时数据无法注入头部。
- **响应判定**：`contains(" 200 ")` 应改为解析状态行并接受所有 2xx。
- **队头阻塞**：单个 2 s 超时覆盖连接、写、读是对的，但黑洞时 128 条队列要 256 秒才排空，后续事件的本地落盘也被拖住。建议落盘和上送解耦。
- **事件覆盖**：只有成功安装才发事件，校验失败和进入降级没有留痕。`/v1/events` 用 `old_summary`，VictoriaLogs 用 `old_sid_stack`，命名不一致；SID 栈是自由文本，不是结构化数组。
- **成本差异**：同为 `[1,2,4]`，geomap 样本成本 109.49 ms，事件里 79.86 ms，相差约 30 ms，请解释。
- **仪表盘细节**：视图 `id: "zero"` 会忽略给定经纬度；面板 2 四个实例图例重复；面板 3 和 5 混用单位；阈值线没启用显示；Infinity target 缺 `type`、`source`、`parser`。
- **QoS 脚本**：无条件删除 root qdisc，可能误删他人配置；`kix bogus` 静默返回 0；设备缺失时静默跳过。
- **mock**：`RECEIVED` 无界；名为 verify 却没有任何断言或退出码。
- **VictoriaLogs unit**：以 root 运行，绑定管理 IP 却没有 `After=tailscaled.service`。
- **runbook**：缺 Stage 4 配置项说明、旧二进制保留步骤、逐节点灰度顺序、MPLS 回滚验证命令、浸泡规程。
- **测试**：shipper 的 HTTP 路径（超时、非 2xx、黑洞）、geomap 和 `validate()` 新分支都没有单元测试。

## 四、做得对的部分

- **诚实标注**：7 天浸泡标"未完成"，标准 2 注明"本地模拟接收器"，QoS 负结果和 geomap 节点缺口都主动披露。
- **Shipper 骨架**：有界通道加 `try_send`，丢弃有计数；单一 2 s 超时覆盖全流程；用 `Content-Length` 而非 chunked；事件在 2PC 提交之后才发出；`_time` 用事件原始时间；内存上界约几十 KB。
- **`old_summary` 取值点正确**：在覆盖 `last_summary` 之前克隆，三条快速切换路径和常规路径都接入了。
- **兼容与校验**：`TeEvent` 新字段带 `#[serde(default)]`；`node_coords` 校验了范围和有限性；API 预渲染，请求路径不持锁计算。
- **算术与隔离**：资源审计数字全部自洽；RSS 约 1.6 MB 对 30 MB 上限余量很大；QoS 脚本有 netns 白名单；`ProtectSystem=strict`；仓库不含真实 IP。
- **混沌设计亮点**：#3 等 hold-down 过期后再测；#2 选了活动边；演练期间 `verify_errors` 和 `apply_errors` 均为 0。

## 五、进入浸泡的前置条件与后续建议

**浸泡前必须完成：**
1. C3：告警补盲，部署抓取，t0 快照。
2. C1：补 `_stream_fields`，在真实 VictoriaLogs 上用真实切换事件重测。
3. M3：建目录、加写错误计数、加轮转。
4. M9：澄清 `degraded` 稳态值，保证浸泡起点三条告警全部静默。
5. 冻结二进制与配置（记录 SHA），浸泡期间禁止混沌、重启和 QoS 实验，WAT 的 `victorialogs_url` 不得再指向 mock。

**浸泡期间：**
- 每日记录 `memory.peak`、`oom_kill`、`NRestarts`、按 `reason` 分类的切换数（排除 `initial`）、ship 错误和丢弃数、BGP Since、Tailscale 探测丢包。
- 预先写明判定公式和中止条件。

**浸泡后、Stage 4 关闭前：**
- 按 C2 重跑 8 项混沌，#1 至少 10 次并报 p95。
- 完成 M1 并附截图。
- 澄清 M7 和遥测带宽口径。
- README 改掉"103%"表述。

**Stage 5 方向：**
- 事件补发与批量上送。
- 结构化 SID 栈，坐标随 LSA 分发。
- 基于整形器和外层 DSCP 的真正 QoS。
- 真实分区与脑裂演练、节点级断电演练。
- 探测与 S-BFD 的带宽预算。
- API 鉴权。


---

## 整改闭环记录（2026-12-20，Stage 4.1）

| ID | 级别 | 整改措施与验证证据 | 状态 |
| :-- | :-- | :-- | :-- |
| **C1** | Critical | `shipper.rs` 新增 `&_stream_fields=app,node&_time_field=ts_unix_ms`、严格 HTTP `2xx` 状态行校验与 URL CRLF/userinfo/`u16` 校验（单测通过）；Grafana 仪表盘改 `refresh: 5s` 并排除 `reason:="initial"`。`L1` 用 `+40 ms` 真实触发 5 条 `hysteresis_confirmed` 切换事件，`bad_queries=0`、`ingest_ms=3–5 ms`、新旧 SID 栈非空且不等。 | **已闭环** |
| **C2** | Critical | `chaos-suite.py` 补齐全部 8 项场景、`ConnectTimeout=5`、`get_metric` 返回 `Optional<float>`、非零退出码；`#2` 自动选取活动边，`#5` 改为真实 `SJC` `srv6-lab` 全链路断开（带远端自愈定时器，`L3` 实测 `5/5 0%` 丢包），`#7` 移除主机级 `date -s` 改为进程 `SIGSTOP/SIGCONT` + 心跳与钟差势核查，`#8` 将 `not end_degraded` 纳入通过条件。 | **已闭环** |
| **C3** | Critical | 新增 `te_start_time_seconds`、`te_heartbeat_unix_ms` 与排除 `initial` 的 `te_policy_runtime_switch_total`；3 条告警补盲（`up==0`、`RSS > 8 MiB or changes(te_start_time_seconds[1h]) > 0`）；`L4` 落盘 4 节点正式 `t0` 冻结快照（二进制/配置 SHA256、`NRestarts=0`、`MemoryPeak 1.96–3.11 MiB`、`oom_kill=0`）。 | **已闭环** |
| **M1** | Major | `/v1/geomap` 边字段改为 `source`/`target` 并新增展开后的 `route_points`（单测覆盖）；Grafana JSON 改 `view.id: "coords"`、`filterData`、`config.style` 与完整 Infinity target 参数。 | **已闭环** |
| **M2** | Major | `/v1/geomap` 汇总 `node_names` 与 `edges` 中的全部节点（`L2` 实测 `nodes=4` 含 `node-4`），坐标缺失返回 `null`，查找键统一按 `u16` 规范化。 | **已闭环** |
| **M3** | Major | `systemd/te-agent.service` 改为 `StateDirectory=srv6-lab`；本地 JSONL 写入移至独立 `te-evlog` 线程（与 HTTP 通道彻底解耦），新增 `1 MiB` 轮转与 `te_event_log_errors_total`。 | **已闭环** |
| **M4** | Major | 本地与 HTTP 解耦消除队头阻塞；断网补发/批量上送列入 Stage 5 路线。 | **部分缓解** |
| **M5** | Major | `apply-qos-prio.sh` 明确标注为实验性模板（移除 "Closes" 声明），修正 Band 3 注释与 `ACTION` 先校验。 | **已闭环** |
| **M6** | Major | `chaos-suite.py` 加 `ConnectTimeout=5`、远端 `systemd-run` 自愈定时器，并移除危险的 `date -s '-0.5s'`。 | **已闭环** |
| **M7** | Major | `L4` 核实 `SJC/TYO/KIX` 无 `bird`、`WAT` 4/4 BGP `Established` 且 `Since` 全程未变。 | **已闭环** |
| **M8** | Major | `README.md` 与 `docs/stage4-hardening-and-chaos.md` 均已将 "103.21%" 修正为"与裸 DRG GRE 无统计差异（满足 `≥ 90%`）"。 | **已闭环** |
| **M9** | Major | `L4` 证实 14/14 策略稳态 `degraded=0`；告警 2 剥离 `degraded=1` 避免浸泡期误报；告警 1 描述已修正为瞬态非对称/时钟跳变排查指引。 | **已闭环** |
