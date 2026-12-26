[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [日本語](README.ja.md) | [한국어](README.ko.md)

<p align="center">
  <img src="docs/assets/veer-banner.svg" alt="veer" width="680">
</p>

<p align="center">
  <b>看清是哪個方向變慢了，並且只讓慢的那個方向改道。</b>
</p>

<p align="center">
  <a href="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml"><img src="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/WilliamLi0623/veer/releases"><img src="https://img.shields.io/github/v/release/WilliamLi0623/veer" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/linux-%E2%89%A5%206.12-informational" alt="Linux">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-lightgrey" alt="Arch">
</p>

**veer** 是一個用純 Rust 撰寫的小巧 Linux 常駐程式：量測節點之間**每個方向**的延遲、遺失率與頻寬變化，於頭端本機算路，並直接寫入 Linux 原生 Segment Routing 資料面（SRv6 或 SR-MPLS）。

無需 PTP / GPS 時鐘同步，無需集中式 SDN 控制器，無需 DPDK。兩個靜態 `musl` 執行檔：`veerd`（`~3.12 MiB` `x86_64` / `~2.47 MiB` `aarch64`）與 `veerctl`（`~1.72 MiB` `x86_64` / `~1.41 MiB` `aarch64`），`v0.7.0` 實測 `N = 50` 全互連 `v3 enforce` 峰值 RSS `13.22 MiB`、`N = 100 (d = 10)` `v3 enforce` `10.92 MiB`。

## 為什麼做它

`ping` 只測往返延遲（RTT）。當 RTT 從 `40 ms` 升至 `120 ms` 時，你無法分辨是 `A → B` 還是 `B → A` 變慢；OSPF、IS-IS 與 RTT 路由協定也無法分辨，因為它們將每條鏈路壓縮為單一數值。

```text
            正常時        僅 B → A 增加 +80 ms 後
A → B       20 ms         20 ms     ✓ 保留直連路徑
B → A       20 ms        100 ms     ✗ 僅將 B → A 改走中繼 C（~30 ms）
ping RTT    40 ms        120 ms     ← 平常唯一看得到的往返總和
```

## 60 秒單機體驗（不需多台雲端主機）

```bash
git clone https://github.com/WilliamLi0623/veer && cd veer
cargo build --release -p veerd
sudo ./demo/run.sh        # 自動建立 3 個隔離 netns，僅對 B → A 增加 +80 ms
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="sudo ./demo/run.sh 於 Linux 7.0 上的真實終端輸出">
</p>

需要 **Linux `>= 6.12`** 並啟用 SRv6 `next-csid`（**Debian 13**、**Fedora 41+**、**Arch Linux** 開箱即用；**Ubuntu 24.04** 預設為 `6.8` 核心，需安裝 `linux-generic-hwe-24.04`）。macOS / Windows 可使用 [`demo/lima.yaml`](demo/lima.yaml)。詳見 [`demo/README.md`](demo/README.md)。

## 運作原理

```mermaid
flowchart LR
  subgraph A["節點 A - veer"]
    P["帶內探針<br/>(BLAKE3 認證)"] --> E["分方向指標<br/>延遲 · 抖動 · 遺失 · 頻寬"]
    E --> F["簽章鏈路狀態泛洪"]
    F --> C["頭端本機 CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid · srv6-full · sr-mpls"| K[("Linux 核心<br/>seg6 / mpls 路由<br/>+ TCX eBPF 分類器")]
  A <-. 探針 .-> B["節點 B - veer"]
  A <-. 探針 .-> R["中繼 C - veer"]
```

1. **量測**：透過帶內認證 UDP 探針追蹤各方向延遲變化、抖動、遺失率、路徑 MTU 與介面 RX 速率。
2. **泛洪**：以簽章 LSA 於點對點鄰接間傳播各方向指標。
3. **算路**：頭端本機執行 3 種策略（Color）：**10 `min-latency`**、**20 `widest-path`**、**30 `disjoint-pair`**（Bhandari/Suurballe 主備分離 + `20 ms` S-BFD 多路徑 `SO_MARK` 反射、等待靜默期間備援探測結果的切換與備槽防抖，雙向直連硬斷時仍相容 `v0.6.0`；`v0.8.1` 之後的版本中，遠超丟包上限的路徑還可受限地提前跳出保持期（`loss_constraint_escape`））。
4. **下發**：透過 `AF_NETLINK` 兩階段提交寫入核心路由，TCX eBPF 分類器支援無遺失熱更新。

## veer 量測什麼，以及不能測什麼

沒有同步時鐘時，**絕對單向延遲在數學上無法觀測**。**veer** 錨定至滾動下包絡基線（假設閒置雙向基線對稱）：

- **直接可信**：`A→B` 與 `B→A` 相對基線的變化、同起終點路徑差、有向環總和、4 時間戳獨立 RTT 交叉校驗、分方向遺失與抖動。
- **依賴假設**：絕對單向延遲（取決於閒置基線對稱假設）、剩餘頻寬估算（Color 20 預設關閉）。

完整推導與限制請見 **[docs/measurement.md](docs/measurement.md)**（英文）。

## 與現有工具的定位

| 工具 | 主要用途 | 分方向延遲感知？ | 與 veer 的關係 |
| :--- | :--- | :--- | :--- |
| **FRR** (`pathd` / PCEP) | 完整路由套件 | 使用 IGP/TE 度量 | 保留給 BGP/IGP；veer 補充實測方向選路 |
| **BIRD** | BGP / OSPF / Babel | 否 | 可共存，以獨立協定號管理路由 |
| **babeld** (Babel-RTT) | RTT 敏感 Mesh 路由 | 僅往返 RTT | 理念接近；veer 拆分雙向並採用 SR |
| **VPP** | 使用者態 DPDK 資料面 | 不適用 | veer 直接使用原生核心 |
| **Cilium** | Kubernetes eBPF 網路 | 不適用 | 場景不同（叢集內 vs 跨站 WAN/Overlay） |
| **Tailscale / WireGuard** | 加密組網 | 選可達路徑 | 互補；已驗證同機隔離共存 |

## 核心特性與資源佔用

- **3 種可插拔核心後端**：`srv6-usid`（預設；5 個節點跳點以內 `40 B`、無 SRH；僅當所有存活節點皆以 `veer/v3` 執行於 Linux `6.12` LTS 或 `7.0` 且 `usid_max_containers = 2`（預設）時，6–11 跳使用雙容器加精簡 SRH，共 `64 B`）、`srv6-full`（128-bit SID + SRH、服務鏈與自動 MTU 重算）、`sr-mpls`（over GRE）。
- **無需公網或業務 IPv6**：`srv6-usid` 於純 IPv4 WireGuard/GRE 通道內封裝私有 ULA SID；核心停用 IPv6（`ipv6.disable=1`）時可改用 `sr-mpls`（詳見[快速上手](docs/i18n/zh-TW/quickstart.md)）。
- **eBPF/TCX 分類器**：熱更新 `~12 ms`（`0%` 遺失）、`BPF_OBJ_GET_INFO_BY_FD` ABI 校驗、租戶 SRv6 注入防護（`v0.8.1` 之後的版本使用配置驅動、fail-closed 的 IPv6 SID 前綴 map；`v0.8.1` 的目的位址過濾僅涵蓋兩個預設 SID 段 `fd7e:7e00::/32` 與 `fd7e:7e0f::/32`）與實驗性 `End.BPF`。
- **多傳輸鄰接：IPv4/IPv6 雙棧與 Multi-WAN 自動選路（`v0.4.0`）**：每個鄰居最多掛載 4 條預置 WireGuard 傳輸通道（`[[probe.adjacencies.transports]]`，`primary-only` / `failover`（恢復後阻尼回切）/ `per-direction`），採參考傳輸隔離 Gauge + 精確無鐘單向差值與參考拼接、靜默黑洞感知控制面選路、能力位門控 `MsgType 9`（維持 `PROTOCOL_VERSION = 2`）、單調最小 MTU、`RTM_NEWNEXTHOP` 原子替換與 `te_transport_*` / `/v1/graph.transports` 遙測，已於 Linux `6.12 LTS` 與 `7.0` 端到端實測驗證。
- **控制平面擴充性、按需中繼與預算估算（`v0.5.0+`）**：預設 `relay_mode = "demand"`（`relay_rho = 2`）在維持 `PROTOCOL_VERSION = 2` 零協定改動下將全互連 LSA 中繼副本由 `d^2` 降至 `d*(1+rho)`（可隨時以 `relay_mode = "blind"` 即時回退）；搭配去量化遺失門檻與指數退避（`lsa_min_interval_ms = 2000`）、單調時鐘靜默視窗泛洪庫回收（`probe.max_nodes`、`probe.flood_evict_after_s`）、`veerctl estimate` 流量與配額估算，以及歸檔的 Linux `7.0.14` 規模基準（`v0.7.0` 8/8 全綠：`N = 50` `13.22 MiB` / `1,066.2 kbps`、`N = 100 (d = 10)` `349.8 kbps` / `10.92 MiB`、`S-N32-demand-L0-adaptive` `222.8 kbps`、`S-N10-wg-v3-pq` `100.1 kbps` / `100%` 輪換成功；另保留 `v0.6.0` 22/22 歸檔；[`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived)）。
- **安全執行模式、預檢與快速初始化（`v0.3.0+`）**：`veerctl init`（`0600` 權限、預設 `observe` 模式、CSPRNG PSK，並自動將 `wg-<peer>-<tx>` 分組為多傳輸設定）、`veerctl doctor`（18 項唯讀與匿名 netns 診斷，含 IPv6 rpfilter、WireGuard `AllowedIPs`、`scale_headroom` 規模餘量 / `L16` 與底層 `fq flow_limit` 告警、`sid_partition`、Route B `l2_mtu`、`wg_pq_psk` 後量子檢查與 Route C `l2_services` 稽核）、`veerctl estimate [--wire-epoch v2|v3]`、`veerd --check-config`、`--mode observe|simulate|apply`、`/v1/l2` 與 `veerctl plan`（netlink/WG 寫入防火牆保護；`v0.8.1` 之後的版本中，Observe/Simulate 不寫 eBPF SID map，使用固定分類器時需預先填充）。
- **原生後量子 WireGuard PSK 輪換與 0 位元組 PQ pair-MAC（`v0.7.0` 可選）**：純 Rust 混合 `ML-KEM-768 + X25519`（`ml-kem = "=0.3.7"`，零 C 相依，僅連結進 `veerd`），透過隔離 UDP `wg_pq_port = 52040` 與 `VerifiedRegistry` 驗證執行 M1..M4 兩階段提交、單調 `tv_sec_frozen_135s` 防死鎖階梯、外部寫入保護、`wg_pq_drain` 無損退場、0 位元組 `veer/v3/pair-mac-pq` 點對點認證升級與雙核心 T2 實測（`PQ-1..PQ-9`，含雙傳輸容災與真實 120 s 自然 rekey，`scripts/test-wg-pq-psk-netns.sh`；[`docs/pq-wireguard.md`](docs/pq-wireguard.md)）。`v0.8.0` 已包含：可選的 `wg_endpoint_write_enabled` 與 `wg_psk_write_enabled` 分別控制 NAT 端點寫入與 PSK 寫入；未設定時繼承 `wg_write_enabled`（[`docs/pq-wireguard.md`](docs/pq-wireguard.md)）。
- **`veer/v3` 節點身分、Regime A 引擎與自適應探測（`v0.6.0+`）**：純 Rust `ed25519-compact` 實作 Ed25519 泛洪簽章（含每入向鄰居驗簽阻尼）與 X25519+BLAKE3 點對點 MAC、管理員簽章 `registry.toml`（支援 `SIGHUP` 熱重載、原子持久化防回滾與吊銷即時清除）與 `legacy-v2` 混合紀元升級（`MX-N10` 實測 5 × `v0.5.0` + 5 × `v0.6.0` 通過）、可靠 `StructureLsa`/`MetricLsa` 拆分（只增不減刷新提示與定向 CSNP 修復）、鏈路狀態上限為 `256` 個遠端源節點（`probe.max_nodes` 取值 `2..=256`；`veer/v3` 身分下不超過 `1024` 的值仍可載入，但已棄用且不增加 LSA 容量）、Johnson SPT-DAG Flex-Algo（`N = 1000` `15.08 ms` / `1.46 MiB`，僅為合成圖上的純運算基準、並非支援的叢集規模；含可選 `ua_alloc = "local-index"` 擴展 Flex 節點 ID 至 `0xCFFF`）、預設啟用雙容器 11 跳 `srv6-usid`（`usid_max_containers = 2`，全網 `CAP16_MULTI_CONTAINER` 門禁，Stage 0 9/9 PASS）、H17 幾何自適應探測（`N = 32` 總 TX 降 `52.8%`，含抖動退避與可選 `probe.adaptive_active_max_k`），自有通道介面承載大量資料的鏈路維持基礎節奏（`v0.8.1` 之後的版本）與 `veerctl mesh keygen/validate/plan/render`，附 22/22 全綠歸檔基準（[`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived)）。
- **硬 MTU 剪枝、Route B 與 Route C 原生 L2 E-Line（`v0.6.0+`）**：支援策略級 `min_path_mtu`（`PolicyMtuInfeasible` / `RouteMtuBelowIpv6Min` 事件）與 Flex-Algo `min_link_mtu`，搭配分支劃分 Suurballe-Tarjan Color 30 求解、Route B L2-over-L3 指南（[`docs/l2-route-b.md`](docs/l2-route-b.md)）、凍結 L2 ABI v1（[`docs/l2-abi-v1.md`](docs/l2-abi-v1.md)）與可選 Route C 原生 SRv6 L2 E-Line（`[[l2_services]]`、`End.DX2`、follower 2PC、`CAP16_END_DX2`、`GET /v1/l2`、雙核心 T2 `scripts/test-l2-eline-netns.sh`；[`docs/l2-eline.md`](docs/l2-eline.md)）。當修復路徑需要載體時，TI-LFA 不保護以 SID 定址的流量（Flex L3 策略與 Flex L2 偽線；啟用 `flex_vrf_table` 時未經驗證）；direct-LFA 修復不受影響。
- **雙軌真實核心 CI 與 A/B 套件（`v0.3.0+`）**：GitHub Actions 自動於 Linux `6.12 LTS`（`virtme-ng` KVM）與 `7.0` 驗證 eBPF 驗證器、Flex-Algo TI-LFA、WireGuard NAT、多傳輸雙棧倒換與黑洞測試、6 項故障注入、混合紀元 `MX-N4`、控制平面規模煙霧測試（`t2-scale-smoke`）與 `veer` vs `babeld` vs 靜態路由 A/B 煙霧測試。
- **極小體積**：靜態 `musl` 執行檔 `veerd ~3.12 MiB`（`x86_64`）/ `~2.47 MiB`（`aarch64`）、`veerctl ~1.72 MiB`（`x86_64`）/ `~1.41 MiB`（`aarch64`）；支援 `veerd --rollback` 範圍回滾（保留 `proto 4` 靜態 locator）。
- **可觀測性與打包**：Prometheus 指標、告警與記錄規則（`deploy/observability/te-recording-rules.yml`）、Grafana Geomap、VictoriaLogs；提供簽名 `deb` / `rpm` / `apk` / `archlinux`（`amd64`、`arm64`）。
- **基準限制**：無實體 10GbE 網卡，所有數值皆為單機 `veth` 或單核微基準，並非 RFC 2544 線速結果，詳見 **[docs/benchmarks.md](docs/benchmarks.md)** 與 **[docs/evidence.md](docs/evidence.md)**。

## 文件與可選工具

- [互動式官網與模擬器](https://williamli0623.github.io/veer/) · [簽名套件庫](https://williamli0623.github.io/veer/packages/) · [變更紀錄（`v0.8.1`）](CHANGELOG.md)
- [驗證與 A/B 證據清單（`v0.7.0`，英文）](docs/evidence.md) · [長穩 Soak 測試方法（英文）](docs/soak-methodology.md)
- [量測模型（英文）](docs/measurement.md)
- [Flex-Algo (RFC 9350) 與非對稱 TI-LFA（英文）](docs/flex-algo-tilfa.md) · [基準與倒換拆解（英文）](docs/benchmarks.md)
- [系統架構](docs/i18n/zh-TW/architecture.md) · [快速上手](docs/i18n/zh-TW/quickstart.md) · [維運手冊](docs/i18n/zh-TW/runbook.md) · [後量子 WireGuard（英文）](docs/pq-wireguard.md)
- 可選元件（預設關閉）：[唯讀 RCA 輔助工具 `veerctl` / `te-rca`（英文）](docs/optional/te-rca.md)
- [參與貢獻](CONTRIBUTING.md) · [安全政策](SECURITY.md)

## 授權

雙授權 **`MIT OR Apache-2.0`**。開發審查過程使用了 LLM 輔助，所有數據皆來自可重現腳本與單元測試。潔淨室實作，未複製任何 AGPL 程式碼。
