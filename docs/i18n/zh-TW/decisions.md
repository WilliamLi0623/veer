[English](../en/decisions.md) | [简体中文](../zh-CN/decisions.md) | **繁體中文** | [日本語](../ja/decisions.md) | [한국어](../ko/decisions.md)

返回 [README](../../../README.zh-TW.md) | [系統架構](architecture.md) | [快速上手](quickstart.md) | [維運手冊](runbook.md)

# 架構決策摘要

本頁摘要 **ADR-001 至 ADR-005** 的核心結論；完整原文請參閱 [`DECISIONS.md`](../../../DECISIONS.md)。

## 決策索引

| ADR | 日期 | 狀態 | 摘要 |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 2026-12-19 | 已採納 | 可插拔後端（`srv6-usid`、`srv6-full`、`sr-mpls`）、帶內 LSA 泛洪 + 頭端本機 CSPF、私網 DRG 優先明文 GRE、`veth` 隔離（`nf_hooks_lwtunnel = 0`）、潔淨室 `MIT OR Apache-2.0` 雙授權。 |
| **ADR-002** | 2026-12-20 | 已採納 | 純 Rust 直連 `AF_NETLINK` 與自研 CSPF（取代 `rtnetlink`／`petgraph`）、改用未指派 `proto 199`（取代 `186`）、明確轉切時間契約（非故障 `≤ 25 s`、故障 `< 1 s`／`< 300 ms`）、強制 2PC 與 `--rollback`。 |
| **ADR-003** | 2026-12-20 | 已採納 | 標準 uAPI C eBPF（`clang 19`）+ 純 Rust `SYS_bpf`（含 `BPF_OBJ_GET_INFO_BY_FD` ABI 校驗）、實驗性 `End.BPF`（`END_T table=254`、`BPF_REDIRECT`）、Color 30 S-BFD（`20 ms / 80 ms`）、Multi-VRF、服務鏈與租戶隔離。 |
| **ADR-004** | 2026-12-20 | 已採納 | 專案與儲存庫由 `sr-asymmetric-te` 更名為 **`veer`**；7 天浸泡期間保留 Stage 1–4 現有 crate／執行檔／KDF／可觀測性識別碼以維持相容與連續性。 |
| **ADR-005** | 2026-12-20 | 已採納 | 雙層 R430 64 B 基準測試方法論（閉環 `pktgen + veth` 與純單核 CPU 上限分離報告，不宣稱實體 RFC 2544）、唯讀 LLM RCA（`crates/te-rca`）與預設關閉的有界寫入護欄（`policy_guard.rs`）。 |

## 關鍵權衡

### ADR-001：可插拔資料面與潔淨室授權

- **後端選擇**：`srv6-usid`（預設，固定 `40 B` 開銷、無 SRH）避開雲端 Routing Header 風險；`srv6-full` 支援完整 128-bit SID 與 `service_chain_sids`；`sr-mpls` 適用支援 MPLS-over-GRE 的連線。
- **Underlay**：OCI DRG 私網優先明文 GRE 以保留 `8976` 巨型訊框 MTU；公網段採用核心 `wireguard.ko`（獨立連接埠範圍 `51900+`）。
- **開源授權**：純淨自研 `MIT OR Apache-2.0`，僅借鏡 `zebra-rs`、`cradle-rs`、`swgp-go` 的概念，嚴禁複製 AGPL 程式碼。

### ADR-002：極簡相依性與轉切契約

- **資源佔用**：移除 `rtnetlink`、`petgraph`、`hyper` 與 `nix` 後，靜態 `musl` `te-agent` 為 `1.245 MB`（`x86_64`）／`1.057 MB`（`aarch64`），線上 RSS `1.39–1.62 MB`（目標 `8–15 MB`，硬上限 `30 MB`）。
- **協定編號**：Debian／Proxmox 的 `/usr/share/iproute2/rt_protos` 將 `186` 對應為 `bgp`，因此正式環境改用未指派協定編號 `199`。
- **安全性**：2PC 確保唯有 netlink 下發與回讀校驗皆通過後，才會提交現行狀態與退避計數。

### ADR-003：純 Rust eBPF 控制面與 S-BFD

- **eBPF ABI**：以系統 `clang` 編譯 uAPI C 位元組碼，免除 `aya` nightly 相依性；`BPF_OBJ_GET_INFO_BY_FD` 於每次存取前校驗 map 形狀，防止 ABI 漂移。
- **Color 30 S-BFD**：明確繫結 `vrf-c10` 內的 `fast_probe_src` 與 `fast_probe_reflector_ip`，避免 `ENETUNREACH`，靜默端到端黑洞倒換達 `p95 = 280.51 ms`。

### ADR-004：浸泡期安全更名邊界

- **未來目標名稱**：保留 `veerd`、`veerctl`、`veer-net`、`veer-te`、`veer-sr`。
- **浸泡期間維持不變**：`te-agent`、`te-probe`、`te-ebpf-ctl`、KDF 域分隔字串（`"sr-asymmetric-te sbfd v1"`、`"sr-asymmetric-te/v2/node-auth-key"`）、`app="sr-asymmetric-te"`、`job="sr-asymmetric-te"` 與 `/usr/local/lib/sr-asymmetric-te/`。

### ADR-005：誠實基準與 AI 維運護欄

- **雙層基準分離**：實驗伺服器無實體 10GbE 網卡，因此閉環 `pktgen + veth` 與純單核 CPU 上限（`BPF_PROG_TEST_RUN`／VPP `26.06-release` `pg0`）嚴格分開報告，絕不冒充實體 RFC 2544 NDR／PDR。VPP 僅於隔離實驗機按需執行，並停用 `vpp.service` 與 `dpdk_plugin.so`。Stage 5.1 實測 VPP `pg0` 為 `15.04 / 8.86 / 8.30 Mpps`（完整向量圖），XDP 微基準為 `30.93 / 17.24* / 29.57 Mpps`（`Instant` 計時、`data_out_verified=true`；Mythos 複評：`PASS WITH MINOR NOTES`）。
- **唯讀 RCA 與有界寫入**：`te-rca` 分析路徑零寫入權限。`PolicyGuard` 預設 `agent_write_enabled = false`；開啟時強制迴環位址與 `≥ 32 B` Bearer 權杖，僅允許數值邊界內的遲滯／遺失參數調整，且須經單次有效 BLAKE3 `dry_run_token` 兩步驟提交。

## 階段報告與獨立審查索引

| 階段 | 報告原文 | 獨立審查原文 |
| :--- | :--- | :--- |
| **Stage 0** | [`docs/stage0-matrix.md`](../../stage0-matrix.md) | [`stage0-mythos-review.md`](../../reviews/stage0-mythos-review.md) |
| **Stage 1** | [`docs/stage1-telemetry.md`](../../stage1-telemetry.md) | [`stage1-mythos-review.md`](../../reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | [`docs/stage2-control-plane.md`](../../stage2-control-plane.md) | [`stage2-mythos-review.md`](../../reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | [`docs/stage3-ebpf.md`](../../stage3-ebpf.md) | [`stage3-mythos-review.md`](../../reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | [`docs/stage4-hardening-and-chaos.md`](../../stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](../../reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | [`docs/stage5-benchmark-and-ai-agent.md`](../../stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](../../reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](../../reviews/stage5.1-mythos-review.md) |
