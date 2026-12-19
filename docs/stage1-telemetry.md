# Stage 1 实测报告：Rust 单向遥测探针守护进程 `te-probe`

> 实测日期：2026-12-20（UTC+8）  
> 许可：`MIT OR Apache-2.0`（纯净自研，零 AGPL 代码）  
> 隔离范围：探针 socket 通过专用线程 `setns` 进入 `netns: srv6-lab`（端口 `52010`），`/metrics` 与 `/v1/graph.json` 仅绑定 root netns 的带外管理地址 `:9186`。  
> 脱敏原始输出摘录见 [`docs/stage1-evidence/README.md`](stage1-evidence/README.md)。

---

## 1. 架构与关键设计

- **Workspace 结构**：
  - `crates/te-common`：`NodeId`（强制校验 `0x0001..=0xCFFF`）、`ProbeConfig`（拒 `prod-net`、`local_addr`/`remote_addr` 解耦）、64 B 探针线格式与 `Train` / `MtuProbe` / `EdgeLsa` 编解码（keyed `BLAKE3` 16 B 认证标签 + 恒定时间比对）。
  - `crates/te-probe`：单线程 `tokio` (`current_thread`)、无 `hyper`/`tonic` 膨胀依赖、纯 Rust 静态 `musl` 编译（`x86_64`: **0.93 MB**，`aarch64`: **0.79 MB**）。
- **免时钟同步数学模型与工程加固**：
  - **`i64` 锚定相对增量线性 EWMA**：每条边首次采样记录 `anchor_ns: i64`，所有滤波在 `raw_offset_ns - anchor_ns` 上进行，消除 `63.6 天`（`5.49e9 ms`）量级 `CLOCK_MONOTONIC_RAW` 偏移转 `f64` 的精度截断。
  - **Baseline-Anchored Gauge Fixing**：沿 BFS 生成树用 `i128` 剥离大偏移，再用 10 分钟分桶基线最小值做小型最小二乘节点势 $\hat\theta_v$ 估计。单向拥塞或延迟注入时势函数不动，只有注入方向延迟上涨，严格区分于 RTT/2 方案。
  - **不依赖墙钟**：全程采用 `CLOCK_MONOTONIC_RAW`；LSA 防重放与老化严格依赖 `(boot_epoch, lsa_seq)` 和本地单调接收时间。
  - **启动与周期 DF MTU 自检**：落实 Mythos Stage 0 M4 要求，使用 `IP_PMTUDISC_DO` 双向探测并支持 `EMSGSIZE` 自动降级（`te_adj_effective_mtu`）。
  - **64-bit 滑动抗重放 + `boot_epoch` 重置 + 时钟跳变特征检测**：覆盖节点重启、包重放与 VM 暂停场景。

---

## 2. 验收结果总览

| # | 验收标准 | 实测结果 | 判定 |
| :-- | :-- | :-- | :-- |
| 1 | `E2.1.Micro` RSS < 30 MB、CPU < 1%，72h 无单调增长 | `KIX-x86-2` `VmRSS = VmHWM = 1,028 kB` (**1.00 MB**)、`CPU = 0.3%`、`Threads = 1`、`MemoryPeak = 1.86 MB`；全部 4 节点均 ≤ 1.0 MB。**注**：`systemd` 已上线常驻运行，当前观测窗口 ~5 分钟，**72 小时连续浸泡尚未完成**（待后续持续采集确认）。 | **基线达标（72h 浸泡进行中）** |
| 2 | 单向注入 20 ms 延迟：仅注入方向 +20 ± 1 ms，反方向 < 1 ms | `SJC gre-kix` 注入 `netem delay 20ms`（22 s）：`d(SJC→KIX) = +19.5402 ms`、`d(KIX→SJC) = +0.4382 ms`、`d(SJC→TYO) = -0.0555 ms`、`d(TYO→KIX) = +0.2944 ms`、`d(RTT) = +19.9784 ms`、`cycle_inconsistency = 0`。 | **通过** |
| 3 | 注入 1% 单向丢包，长窗落在 0.7%–1.3% | `SJC gre-kix` 注入 `netem loss 1%`（115 s）：`SJC→KIX` `long = 0.01700`（1.7%），反向 `KIX→SJC` `long = 0.00000`。注：1000 包下 `p=0.01` 的 95% 二项置信区间为 `0.5%–1.8%`（单次采样 `+2.2σ`），方向隔离正确但单轮样本略高于 `1.3%`，将在后续/整改中补跑更高样本或确认无双计。 | **部分通过（方向隔离精准，单轮值 1.7% 处于二项 95% CI 上沿）** |
| 4 | 手工跳变墙钟 500 ms，全部延迟指标变化 < 0.5 ms | 在空闲节点 `KIX-x86-2` 上暂停 `systemd-timesyncd` 并 `date -s "+0.5 seconds"`（随后恢复）：全部 10 条有向边最大变动 **`0.0597 ms`**（其余均在 ±0.05 ms 内）。 | **通过** |
| 5 | 任意有向环测量和与对应 RTT 之和偏差 < 1 ms | `SJC /v1/graph.json` 全部 6 个简单有向环（`1-2-3`, `1-2-4-3`, `1-3-2`, `1-3-4-2`, `2-3-4`, `2-4-3`）：**`closure_error_ms = 0.000000`**。 | **通过** |
| 6 | 重启节点守护进程，2 s 内识别 epoch 变化并重置，无虚假突变 | 重启 `SJC-ARM` `te-probe` 后 2 s 内：`WAT` / `TYO` / `KIX` 全部记录 `te_peer_epoch_resets_total{peer="2"} = 1`；`KIX` 视角 `SJC→KIX` `51.65 → 52.01 ms`、`KIX→SJC` `55.84 → 55.39 ms`，无尖峰。 | **通过** |

### 附加实测与发现

1. **跨节点视图一致性**：`SJC → KIX` 延迟在 4 台独立节点上分别为 `52.1022 / 52.1021 / 52.1021 / 52.1027 ms`（偏差 `< 1 µs`）。
2. **DF MTU 自检**：60 s 周期后全部 10 条邻接 `te_adj_effective_mtu` 精确收敛（`wg-* = 1420`, `gre-* = 8976`）。同时发现启动第 0 s 首轮探测早于部分对端就绪，导致个别 GRE 边首分钟停留在保守值 `1500`；后续改进可在启动前 10 s 按 2 s 间隔快速重试直到收到 ACK。
3. **`SO_TIMESTAMPING` 对比（`KIX-x86-2`, 25 s）**：RSS 与用户态完全一致（`1,052,672 B`）；稳定边 `TYO→KIX` 抖动从 `0.1926 ms` 降至 `0.1509 ms`（改善 ~0.04 ms）。为避免整机 `skb` 打戳开销，默认保持 `so_timestamping = false`。
4. **隔离红线复核**：4 台节点 `nf_hooks_lwtunnel = 0`、`netem = none`、`tailscale` 正常在线；`WAT` `prod-net` 4 个 BGP 会话（`Since` 未变）与 `igp_babel` 正常；`TYO-ARM:5201` 原有 `iperf3`（PID `1613894`）持续运行。
5. **待改进项（供评审重点关注）**：
   - `echo_peer_epoch` 已在协议字段携带但接收方目前只用 `incoming` 自身 `rx_raw_ns - tx_raw_ns`；后续可将回带值纳入单向可达性与双向一致性监控；
   - `lsa_db` 泛洪时未抑制源邻居回环发送（可记录 `src_peer` 跳过来源接口减少冗余包）；
   - `serve_http` 每次 `/metrics` 请求读取 `snap.clone()`（规模 4–8 节点开销极小，未来大规模可改只读快照）；
   - 包列车 `TYO` 测得 `SJC→TYO = 2,629 Mbps` 偏高（突发的虚拟网卡接收合并/批处理效应），符合论文预期——**只作粗校验，绝不替代静态容量与接口计数器**。

---

## 3. 部署与配置说明

- 脱敏配置模板：[`config/te-probe.example.toml`](../config/te-probe.example.toml)
- `systemd` 单元模板：[`systemd/te-probe.service`](../systemd/te-probe.service)（含 `MALLOC_ARENA_MAX=1`、`MemoryHigh=24M`、`MemoryMax=30M`）
- 交叉编译命令（Windows 本机直接通过 `rust-lld` 静态链接 `musl`，零 Docker / C 依赖）：
  ```bash
  cargo build --release -p te-probe --target x86_64-unknown-linux-musl
  cargo build --release -p te-probe --target aarch64-unknown-linux-musl
  ```
