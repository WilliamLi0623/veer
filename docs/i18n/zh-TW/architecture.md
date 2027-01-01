[English](../en/architecture.md) | [简体中文](../zh-CN/architecture.md) | **繁體中文** | [日本語](../ja/architecture.md) | [한국어](../ko/architecture.md)

返回 [README](../../../README.zh-TW.md) | [快速上手](quickstart.md) | [維運手冊](runbook.md)

# 系統架構詳解

`veer` 是一款潔淨室純 Rust 常駐程式：在隔離的 Linux 主機之間實測有向單向連線品質，於頭端本機計算無迴圈非對稱 Segment Routing 路徑，並透過統一的 `trait DataplaneBackend` 介面下發 Linux 核心資料面。

## 設計原則

- **免時鐘同步的單向延遲量測**：有向鄰接探針交換 4 個時間戳記，並在泛洪圖上執行規範固定（gauge fixing），無需次毫秒級 PTP／NTP 同步即可區分去程與回程延遲。
- **轉發關鍵路徑無中心 PCE**：各節點透過點對點鄰接泛洪經認證的帶內 LSA，頭端本機執行 CSPF；嚴格來源路由確保暫態收斂期間天然無迴圈。
- **嚴格隔離的服務存取**：所有轉發、探針、eBPF 分類器與路由皆限制在 `netns: srv6-lab` 內並使用未指派協定 `proto 199`，不更動宿主路由、現有網路命名空間、Tailscale 或 `net.netfilter.nf_hooks_lwtunnel`（恆為 `0`）。
- **極小靜態資源佔用**：單執行緒 `tokio`（`current_thread`）、直接 `AF_NETLINK` 與 `SYS_bpf` 系統呼叫及靜態 `musl` 建置，使 `veerd` 在 `v0.8.2` 中體積約 `3.17 MiB`（`x86_64`）／`2.50 MiB`（`aarch64`）。封裝的 systemd 單元以 `MemoryHigh=24M`、`MemoryMax=30M` 執行它；不同網格規模下實測的記憶體用量見 [benchmarks](../../benchmarks.md)。

## 端到端架構

```mermaid
flowchart LR
    subgraph Control["控制面 (te-agent, Threads=1)"]
        P["te-probe v2 (UDP 52010)<br/>4-TS 探針 + MTU + GTSM"]
        G["規範固定求解器<br/>有向延遲 / 抖動 / 遺失"]
        C["te-cspf<br/>Color 10 / 20 / 30 求解器"]
        H["2PC 防震盪狀態機<br/>propose -> install -> verify -> commit"]
        S["S-BFD 保活 (UDP 52030)<br/>20 ms 間隔 / 80 ms 逾時"]
        P --> G --> C --> H
        S --> H
    end

    subgraph Data["Linux 核心資料面 (netns: srv6-lab, proto 199)"]
        E["TCX eBPF 入向分類器<br/>flow -> dscp -> lpm_v4 -> default"]
        B1["srv6-usid (預設)<br/>NEXT-C-SID + encap.red (40 / 64 B)"]
        B2["srv6-full<br/>128-bit SID + SRH"]
        B3["sr-mpls<br/>MPLS over GRE"]
        E --> B1
        E --> B2
        E --> B3
    end

    subgraph Obs["帶外可觀測性與 AI 維運"]
        M["HTTP/1.1 API<br/>/metrics, /v1/graph, /v1/geomap,<br/>/v1/paths, /v1/events, /healthz"]
        V["VictoriaLogs 上報器<br/>有界非同步 mpsc(128)"]
        R["veerctl (唯讀)<br/>heuristic / local-claude"]
        PG["PolicyGuard (預設關閉)<br/>迴環 + >=32 B 權杖 + dry-run"]
        M --> R
        PG --> H
    end

    H -->|"AF_NETLINK"| Data
    Control --> M
    H --> V
```

## 遙測與規範固定（`veer-probe`）

每條鄰接使用每節點 BLAKE3 衍生金鑰執行認證 UDP 探針（`probe_port = 52010`），並執行防重放與 `boot_epoch` 校驗。

- **有向指標**：每個節點量測入向有向延遲、EWMA 基準線、抖動、短／長視窗封包遺失率、二分法路徑 MTU，以及透過 netlink `IFLA_STATS64` 取得的剩餘頻寬。
- **規範固定（Gauge Fixing）**：相鄰連線觀測值求解各節點相對時鐘偏移位勢函數，在消除時鐘偏差的同時完整保留真實非對稱差異（`A->B` 對比 `B->A`）。偵測到時鐘跳躍時自動重設 `boot_epoch` 並清空濾波器。
- **LSA 泛洪**：經認證的 `EdgeLsaPacket` 沿點對點鄰接泛洪（TTL 遞減），僅在 `UP -> DOWN` 轉態時按對端指數退避傳送緊急 LSA。

## 本機 CSPF 與 TE Color（`veer-cspf`）

求解器僅讀取有向圖並輸出與資料面無關的 `AbstractPath`（`Vec<NodeId>` 及代價、RTT、瓶頸頻寬與已驗證 MTU）。

| Color | 最佳化目標 | 演算法 | 典型情境 |
| :--- | :--- | :--- | :--- |
| **10** | `min-latency` | 基於單向延遲的有界跳數有向 Bellman-Ford（支援高遺失率與負環軟回退） | 互動式、語音、延遲敏感流量 |
| **20** | `widest-path` | 兩階段精確最寬路徑（先最大化瓶頸頻寬，再以最小延遲打破平手） | 大吞吐量傳輸（跨區域雲端 DRG 中位數 `1789.38 Mbps` 對比裸 DRG GRE `1733.78 Mbps`） |
| **30** | `disjoint-pair` | Bhandari/Suurballe 節點分離主備路徑對（無解時回退無向邊分離） | 對遺失敏感的關鍵服務，搭配 `20 ms / 80 ms` S-BFD |

### 轉切時間契約與 2PC 防震盪

- **非故障最佳化**：透過 EWMA 平滑（`alpha = 0.2`）、`confirm_ticks = 3`、遲滯門檻（`hysteresis_abs_ms`、`hysteresis_rtt_pct`）與逐級指數衰減的保持期（hold-down），於持續單向延遲變化後目標 **`≤ 25 s`** 轉換，避免抖動引發震盪。`v0.8.1` 之後的版本中，丟包遠超上限的路徑可提前跳出保持期（`loss_constraint_escape`，每個 `max_hold_s` 最多一次）。
- **故障倒換**：本機連線中斷、帶 `LINK_DOWN` 旗標的緊急 LSA 及 Color 30 S-BFD 逾時皆會立即繞過保持期、遲滯與負環凍結。實測靜默端到端黑洞下 Color 30 S-BFD 倒換 **`p95 = 280.51 ms`**，恢復保持期 **`10 s`**。當其他位置的負環可限定到已知節點集合時，重新計算的倒換路徑先在剔除這些節點後按真實單向延遲求解；僅當無路徑，或保護、遺失率門檻、頻寬結果較弱時，才回退到每跳單位代價的完整圖。非倒換場景下，未被凍結的 Color 30 策略仍從剔除節點後的圖中取主路徑，缺少或超出丟包上限的備份路徑則由完整圖補齊；仍然有效的原備份路徑不會僅因代價而被這樣補出的路徑取代。當 `min-latency` 只能按單位代價求解時，先只使用 `max_loss_ratio` 以內的邊（即使路徑更長），僅當跳數上限內沒有這樣的路徑時才放寬該門檻。
- **兩階段提交（2PC）**：`propose()` 絕不修改現行狀態；僅當 `install_route()` 與 `verify_route()` 皆成功後才呼叫 `commit_install()`。每 `10 s` 的週期性核心稽核會自動修復漂移的 `proto 199` 路由。

## 可插拔資料面後端（`veer-dataplane`）

所有後端實作 `trait DataplaneBackend`，透過直接 `AF_NETLINK` `NETLINK_ROUTE` 在 `netns: srv6-lab`（`proto 199`）內管理路由。

| 後端 ID | 封裝編碼 | 額外開銷 | 說明 |
| :--- | :--- | :--- | :--- |
| `srv6-usid` *（預設）* | SRv6 NEXT-C-SID + `encap.red`，單或雙容器 | 5 個節點跳以內 `40 B`（無 SRH）；6–11 跳 `64 B`（精簡 SRH） | `lblen 32 nflen 16` 每容器 6 槽位；單一容器容納 5 個節點跳 + 1 個功能號 `0xD000..0xFFFF`。僅當所有存活節點皆以 `veer/v3` 執行於 Linux `6.12` LTS 或 `7.0` 且 `usid_max_containers = 2`（預設）時使用雙容器，否則最多 5 跳。雲端／DRG 相容性最佳。 |
| `srv6-full` | 完整 128-bit SID + SRH（RFC 8754 / 8986） | `40 B + 8 B + 16 B × N` | 支援 `service_chain_sids`（最多 4 個額外 SID）並自動重算 MTU。 |
| `sr-mpls` | SR-MPLS over GRE（`mpls_router` / `mpls_iptunnel`） | 標籤堆疊 + GRE | 明確設定 `mpls_neighbors`、`mpls_adj_labels` 與 `mpls_node_labels`（標籤範圍 `16..=1048575`）。 |

- **MTU 明確補償**：`seg6` 路由依 `route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom` 明確寫入，不依賴 `dev sr0` 的隱式 PMTUD。
- **SID 段保護**：透過高優先權規則 `ip -6 rule pref 100 to <SID_BLOCK>/32 lookup main` 防止外層查表遭 `skb->mark` 劫持。

## eBPF 資料面增強（`ebpf/`、`crates/veer-ebpf`）

- **TCX 入向分類器（`te_tc_classifier.bpf.c`）**：透過 TCX 掛載於 `veth-te`，依固定優先順序比對：`flow_rules` → `dscp_map` → `lpm_rules_v4` → `default_color`。對 IPv4 分片略過 `flow_rules`，並對租戶送出的 SRv6 SRH、SID 段與探針連接埠（`52010`/`52030`）執行丟棄（`TC_ACT_SHOT`）。`v0.8.1` 之後的版本中，所有分片仍略過 `flow_rules`，但送往探針連接埠或 S-BFD 連接埠的 UDP 首個分片會被丟棄；核心摘除一層 VLAN 標籤後訊框內仍帶標籤（堆疊標籤）的訊框，長度不足以容納其 IPv4 或 IPv6 標頭的訊框，以及 UDP 標頭不完整的 IPv4 UDP 封包（未分段或首個分段），同樣丟棄。租戶送出的隧道封包（IPIP、IPv6-in-IP、GRE、L2TP、MPLS-in-IP）同樣丟棄：預設全部丟棄；設為 `tenant_tunnels = "drop-local"` 時只丟棄送往本節點、鄰居已設定的傳輸或 MPLS 閘道位址、群播、廣播或 `0.0.0.0`的。`v0.8.1` 之後的版本中，依 SID 段丟棄的目標由配置驅動的 IPv6 SID 前綴 LPM map 決定；map 提交前與 `v0.8.1` 相同，只攔截兩個預設段 `fd7e:7e00::/32` 與 `fd7e:7e0f::/32`。
- **熱更新與 ABI 安全**：`veerctl ebpf` 直接以純 Rust 呼叫 `SYS_bpf`，存取前強制透過 `BPF_OBJ_GET_INFO_BY_FD` 校驗 map 的 `type`、`key_size` 與 `value_size`。熱更新耗時 `12.067 ms`、`0%` 遺失；BPF map 總 `bytes_memlock` 為 `71.6 KiB`（`2 vCPU`）／`233.3 KiB`（`40 vCPU`）。
- **實驗性 `End.BPF`（`te_end_bpf.bpf.c`）**：基於 `SEG6_LOCAL_ACTION_END_T`（`table=254`），helper 成功後回傳 `BPF_REDIRECT`，不使用 `bpf_skb_pull_data`。
- **Multi-VRF 與服務鏈**：支援 `vrf-c20`（`table 120`，功能號 `0xD020`）與 `vrf-sc`（`table 150`，`End.T 0xD050`）。

## 可觀測性、唯讀 RCA 與有界寫入護欄

- **可觀測性開銷**：4 節點即時 Prometheus 序列總數 `789`（預算 `< 2000`），帶外擷取頻寬 `30.06 kbps`（預算 `< 100 kbps`）。`EventShipperHandle` 使用有界通道 `mpsc::channel(128)`、`try_send` 非阻塞投遞與 `2 s` HTTP 逾時，同時寫入本機輪替 JSONL 與 VictoriaLogs。
- **唯讀 LLM RCA（`crates/veerctl`）**：在去洩漏 12 例混沌測試集（剝離 `case_id`、`node_name` 與原則名稱，直讀原始匿名邊／節點／事件）上，決定性 `heuristic` 達 **`12/12`（`100.0%`）**，加固隔離的 `local-claude` 達 **`11/12`（`91.7%`）**。LLM 輸出絕不直接驅動路由變更。
- **有界寫入護欄（`policy_guard.rs`）**：預設 `agent_write_enabled = false`（嚴格唯讀）。啟用時 `AgentConfig::validate` 強制 `metrics_bind` 為迴環位址且 `api_write_token` 長度 `≥ 32 B`；每次寫入皆須經 Bearer 認證、`#[serde(deny_unknown_fields)]`、硬數值邊界、無控制字元 `reason`、兩步驟 dry-run／commit（單次有效 BLAKE3 `dry_run_token`）、commit 前通道 permit 預留、單調時鐘限流與稽核日誌。

## 延伸閱讀

- [快速上手與組態參考](quickstart.md)
- [維運手冊與原子回滾](runbook.md)
