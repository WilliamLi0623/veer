[English](../en/decisions.md) | **简体中文** | [繁體中文](../zh-TW/decisions.md) | [日本語](../ja/decisions.md) | [한국어](../ko/decisions.md)

返回 [README](../../../README.zh-CN.md) | [系统架构](architecture.md) | [快速上手](quickstart.md) | [运维手册](runbook.md)

# 架构决策摘要

本页总结 **ADR-001 至 ADR-005** 的核心结论；完整原文见 [`DECISIONS.md`](../../../DECISIONS.md)。

## 决策索引

| ADR | 日期 | 状态 | 摘要 |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 2026-12-19 | 已采纳 | 可插拔后端（`srv6-usid`、`srv6-full`、`sr-mpls`）、带内 LSA 泛洪 + 头端本地 CSPF、私网 DRG 优先明文 GRE、`veth` 隔离（`nf_hooks_lwtunnel = 0`）、洁净室 `MIT OR Apache-2.0` 双许可。 |
| **ADR-002** | 2026-12-20 | 已采纳 | 纯 Rust 直连 `AF_NETLINK` 与自研 CSPF（替代 `rtnetlink` / `petgraph`）、改用未分配 `proto 199`（替代 `186`）、明确切换时间契约（非故障 `≤ 25 s`、故障 `< 1 s` / `< 300 ms`）、强制 2PC 与 `--rollback`。 |
| **ADR-003** | 2026-12-20 | 已采纳 | 标准 uAPI C eBPF（`clang 19`）+ 纯 Rust `SYS_bpf`（含 `BPF_OBJ_GET_INFO_BY_FD` ABI 校验）、实验性 `End.BPF`（`END_T table=254`、`BPF_REDIRECT`）、Color 30 S-BFD（`20 ms / 80 ms`）、Multi-VRF、服务链与租户隔离。 |
| **ADR-004** | 2026-12-20 | 已采纳 | 项目与仓库由 `sr-asymmetric-te` 更名为 **`veer`**；7 天浸泡期间保留 Stage 1–4 现有 crate/二进制/KDF/可观测性标识以保障兼容与连续性。 |
| **ADR-005** | 2026-12-20 | 已采纳 | 双层 R430 64 B 基准测试方法论（闭环 `pktgen + veth` 与纯单核 CPU 上限分离报告，不宣称物理 RFC 2544）、只读 LLM RCA（`crates/te-rca`）与默认关闭的有界写护栏（`policy_guard.rs`）。 |

## 关键权衡

### ADR-001：可插拔数据面与洁净室许可

- **后端选择**：`srv6-usid`（默认，固定 `40 B` 开销、无 SRH）规避云上 Routing Header 风险；`srv6-full` 支持完整 128-bit SID 与 `service_chain_sids`；`sr-mpls` 适配支持 MPLS-over-GRE 的链路。
- **Underlay**：OCI DRG 私网优先明文 GRE 保留 `8976` 巨帧 MTU；公网段使用内核 `wireguard.ko`（独立端口段 `51900+`）。
- **开源许可**：纯净自研 `MIT OR Apache-2.0`，仅借鉴 `zebra-rs`、`cradle-rs`、`swgp-go` 的思路，严禁拷贝 AGPL 代码。

### ADR-002：极简依赖与切换契约

- **资源占用**：移除 `rtnetlink`、`petgraph`、`hyper` 与 `nix` 后，静态 `musl` `te-agent` 为 `1.245 MB`（`x86_64`）/ `1.057 MB`（`aarch64`），线上 RSS `1.39–1.62 MB`（目标 `8–15 MB`，硬上限 `30 MB`）。
- **协议号**：Debian/Proxmox 的 `/usr/share/iproute2/rt_protos` 将 `186` 映射为 `bgp`，因此生产改用未分配协议号 `199`。
- **安全性**：2PC 确保只有 netlink 下发与回读校验均通过后，才提交活跃状态与退避计数。

### ADR-003：纯 Rust eBPF 控制面与 S-BFD

- **eBPF ABI**：用系统 `clang` 编译 uAPI C 字节码，免除 `aya` nightly 依赖；`BPF_OBJ_GET_INFO_BY_FD` 在每次访问前校验 map 形状，防止 ABI 漂移。
- **Color 30 S-BFD**：显式绑定 `vrf-c10` 内的 `fast_probe_src` 与 `fast_probe_reflector_ip`，避免 `ENETUNREACH`，静默端到端黑洞倒换达 `p95 = 280.51 ms`。

### ADR-004：浸泡期安全更名边界

- **未来目标名**：预留 `veerd`、`veerctl`、`veer-net`、`veer-te`、`veer-sr`。
- **浸泡期保持不变**：`te-agent`、`te-probe`、`te-ebpf-ctl`、KDF 域分隔串（`"sr-asymmetric-te sbfd v1"`、`"sr-asymmetric-te/v2/node-auth-key"`）、`app="sr-asymmetric-te"`、`job="sr-asymmetric-te"` 与 `/usr/local/lib/sr-asymmetric-te/`。

### ADR-005：诚实基准与 AI 运维护栏

- **双层基准分离**：实验服务器无物理 10GbE 网卡，因此闭环 `pktgen + veth` 与纯单核 CPU 上限（`BPF_PROG_TEST_RUN` / VPP `26.06-release` `pg0`）严格分开报告，绝不冒充物理 RFC 2544 NDR/PDR。VPP 仅在隔离实验机按需运行且禁用 `vpp.service` 与 `dpdk_plugin.so`。Stage 5.1 实测 VPP `pg0` 为 `15.04 / 8.86 / 8.30 Mpps`（完整向量图），XDP 微基准为 `30.93 / 17.24* / 29.57 Mpps`（`Instant` 计时、`data_out_verified=true`；Mythos 复评：`PASS WITH MINOR NOTES`）。
- **只读 RCA 与有界写**：`te-rca` 分析路径零写权限。`PolicyGuard` 默认 `agent_write_enabled = false`；开启时强制回环地址与 `≥ 32 B` Bearer 令牌，仅允许数值边界内的迟滞/丢包参数调整，且须经单次有效 BLAKE3 `dry_run_token` 两步提交。

## 阶段报告与独立评审索引

| 阶段 | 报告原文 | 独立评审原文 |
| :--- | :--- | :--- |
| **Stage 0** | [`docs/stage0-matrix.md`](../../stage0-matrix.md) | [`stage0-mythos-review.md`](../../reviews/stage0-mythos-review.md) |
| **Stage 1** | [`docs/stage1-telemetry.md`](../../stage1-telemetry.md) | [`stage1-mythos-review.md`](../../reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | [`docs/stage2-control-plane.md`](../../stage2-control-plane.md) | [`stage2-mythos-review.md`](../../reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | [`docs/stage3-ebpf.md`](../../stage3-ebpf.md) | [`stage3-mythos-review.md`](../../reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | [`docs/stage4-hardening-and-chaos.md`](../../stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](../../reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | [`docs/stage5-benchmark-and-ai-agent.md`](../../stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](../../reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](../../reviews/stage5.1-mythos-review.md) |
