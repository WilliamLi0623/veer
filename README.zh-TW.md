[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [日本語](README.ja.md) | [한국어](README.ko.md)

# veer

*（原名 `sr-asymmetric-te`）*

可插拔、輕量的純 Rust Linux 核心**非對稱 Segment Routing 流量工程**常駐程式（`MIT OR Apache-2.0`，潔淨室自研）。

透過帶內認證探針與規範固定（gauge fixing）LSA 泛洪，實測**真實單向非對稱延遲、抖動、封包遺失與剩餘頻寬**，於頭端本機執行 3 種 Color 的 CSPF 算路，並透過統一抽象 `trait DataplaneBackend` 下發 Linux 核心資料面。

## 核心能力與實測開銷

- **3 種可插拔核心資料面後端**（`trait DataplaneBackend`，與 CSPF 完全解耦）：
  - `srv6-usid` *（預設）*：SRv6 NEXT-C-SID + `encap.red` 單一載體（固定 `40 B` 開銷、無 SRH；`SJC↔TYO` Color 20 吞吐量中位數 `1789.38 Mbps` 對比裸 DRG GRE `1733.78 Mbps`，符合 `≥ 90%`）。
  - `srv6-full`：完整 128-bit SID + SRH（RFC 8754 / 8986），支援 `service_chain_sids` 服務鏈與自動 MTU 重算。
  - `sr-mpls`：SR-MPLS over GRE（`mpls_router` / `mpls_iptunnel`），支援明確的 `mpls_neighbors` 與標籤驗證。
- **3 種 TE Color**：
  - **Color 10 (`min-latency`)**：基於單向延遲的有界跳數有向 Bellman-Ford，支援高遺失率與負環軟回退。
  - **Color 20 (`widest-path`)**：兩階段精確最寬路徑（最大化瓶頸頻寬，相同時以最小延遲打破平手）。
  - **Color 30 (`disjoint-pair`)**：Bhandari/Suurballe 節點分離主備路徑對，搭配 **`20 ms / 80 ms` BLAKE3-MAC S-BFD 保活**（靜默端到端黑洞倒換 `p95 = 280.51 ms`，`10 s` 恢復保持期）。
- **eBPF 資料面增強（`ebpf/`、`crates/te-ebpf`）**：
  - `veth-te` TCX 入向分類器（優先順序 `flow_rules` → `dscp_map` → `lpm_rules_v4` → 預設），具備 IPv4 分片安全與租戶 SRv6／控制面丟棄（`TC_ACT_SHOT`），熱更新耗時 **`12.067 ms`（`0%` 遺失）**，純 Rust `SYS_bpf` 存取前執行 `BPF_OBJ_GET_INFO_BY_FD` ABI 校驗。
  - 實驗性 `End.BPF`（`SEG6_LOCAL_ACTION_END_T`、`BPF_REDIRECT`、無 `bpf_skb_pull_data`）、Multi-VRF（`vrf-c20`）與服務鏈（`vrf-sc`，`table 150`）。
- **極小靜態資源佔用**（靜態 `musl`，零 C 相依性，`Threads=1`）：
  - `te-agent`：**`1.245 MB`**（`x86_64`）／**`1.057 MB`**（`aarch64`），線上 RSS **`1.39–1.62 MB`**（`MemoryHigh=24M`、`MemoryMax=30M`）。
  - `te-ebpf-ctl`：**`0.401 MB`**（`x86_64`）／**`0.358 MB`**（`aarch64`）。
  - BPF map 總 `bytes_memlock`：**`71.6 KiB`**（`2 vCPU`）／**`233.3 KiB`**（`40 vCPU`）。
  - 4 節點 Prometheus 序列總數：**`789`**（預算 `< 2000`）；帶外 15 s 擷取頻寬：**`30.06 kbps`**（預算 `< 100 kbps`）。
- **AI 維運與護欄（`crates/te-rca`、`policy_guard.rs`）**：
  - **唯讀 RCA**：在去洩漏的 12 例混沌測試集中，決定性 `heuristic` 達 **`12/12`**，加固隔離的 `local-claude` 達 **`11/12`**。
  - **有界寫入護欄**：正式環境預設 `agent_write_enabled = false`（完全唯讀）；啟用時強制迴環位址監聽、`≥ 32 B` Bearer 權杖、欄位白名單、硬數值邊界與兩步驟 dry-run／commit（`12/12` 精確對抗拒絕）。

## 核心文件

- [系統架構詳解](docs/i18n/zh-TW/architecture.md)
- [快速上手與組態參考](docs/i18n/zh-TW/quickstart.md)
- [維運手冊與原子回滾](docs/i18n/zh-TW/runbook.md)
- [架構決策摘要（ADR-001 至 ADR-005）](docs/i18n/zh-TW/decisions.md)

## 快速建置

```bash
# 執行工作區全部單元測試
cargo test --workspace

# 交叉編譯靜態 musl 執行檔
cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf -p te-rca
cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf

# 編譯 eBPF 目的檔
make -C ebpf

# 原子回滾所有 proto 199 路由與規則
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
```

## 階段報告與獨立審查（原文封存）

| 階段 | 範圍 | 報告 | 獨立審查 |
| :--- | :--- | :--- | :--- |
| **Stage 0** | 零程式碼核心 PoC、DRG 能力矩陣、3 種後端、`seg6` MTU 補償公式 | [`docs/stage0-matrix.md`](docs/stage0-matrix.md) | [`stage0-mythos-review.md`](docs/reviews/stage0-mythos-review.md) |
| **Stage 1** | `te-probe v2` 單向遙測、規範固定、netlink `IFLA_STATS64`、GTSM | [`docs/stage1-telemetry.md`](docs/stage1-telemetry.md) | [`stage1-mythos-review.md`](docs/reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | `te-cspf`（Suurballe、兩階段最寬）、`te-dataplane`、`te-agent`、2PC、`--rollback` | [`docs/stage2-control-plane.md`](docs/stage2-control-plane.md) | [`stage2-mythos-review.md`](docs/reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | TCX eBPF、`te-ebpf`、`End.BPF`、Multi-VRF、服務鏈、租戶隔離、S-BFD | [`docs/stage3-ebpf.md`](docs/stage3-ebpf.md) | [`stage3-mythos-review.md`](docs/reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | `/v1/geomap`、VictoriaLogs 上報、Grafana 地圖、3 條告警、8 情境混沌演練 | [`docs/stage4-hardening-and-chaos.md`](docs/stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](docs/reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | R430 雙層核心／XDP／VPP `26.06` 基準（VPP `pg0`: `15.04 / 8.86 / 8.30 Mpps`，XDP 微基準: `30.93 / 17.24* / 29.57 Mpps`）、去洩漏 12 例 RCA（`heuristic 12/12`、`local-claude 11/12`）、加固護欄（`12/12` + 即時重放／限流） | [`docs/stage5-benchmark-and-ai-agent.md`](docs/stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](docs/reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](docs/reviews/stage5.1-mythos-review.md) |

## 相關資源

- **架構決策全文**：[`DECISIONS.md`](DECISIONS.md)
- **完整路線圖**：[`docs/architecture-and-roadmap.md`](docs/architecture-and-roadmap.md)
- **Grafana Geomap 儀表板**：[`deploy/grafana/sr-asymmetric-te-geomap.json`](deploy/grafana/sr-asymmetric-te-geomap.json)
- **告警規則（3 條防疲勞告警）**：[`deploy/observability/te-alerts.yml`](deploy/observability/te-alerts.yml)
- **跨發行版安裝套件（`deb` / `rpm` / `apk` / `archlinux`，`amd64` 與 `arm64`）**：[`packaging/nfpm.yaml`](packaging/nfpm.yaml) 與 [`packaging/selinux/README.md`](packaging/selinux/README.md)

## 隔離與安全

所有轉發、探針、eBPF 掛鉤與路由嚴格隔離於 `netns: srv6-lab` 內，並使用自訂未指派協定 `proto 199`，不修改宿主路由、`prod-net`、Tailscale 或 `net.netfilter.nf_hooks_lwtunnel`（維持為 `0`）。儲存庫不包含任何真實公網 IP、Tailscale IP、私鑰或 PSK。

## 開源授權

雙授權 **`MIT OR Apache-2.0`**。僅借鏡 `zebra-rs`、`cradle-rs`、`swgp-go` 的架構概念（潔淨室實作，未複製任何 AGPL 程式碼）。
