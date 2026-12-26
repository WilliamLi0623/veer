[English](../en/quickstart.md) | [简体中文](../zh-CN/quickstart.md) | **繁體中文** | [日本語](../ja/quickstart.md) | [한국어](../ko/quickstart.md)

返回 [README](../../../README.zh-TW.md) | [系統架構](architecture.md) | [維運手冊](runbook.md)

# 快速上手與組態參考

本指南說明如何建置 `veer`、設定隔離的 `netns: srv6-lab` 節點、檢視遙測介面、熱更新 eBPF 規則以及執行唯讀 RCA 評估。

## 前置條件

- **作業系統與核心**：Linux `6.12+`（已於 Debian 13 `6.12.x` ARM64/x86_64 與 Linux `7.0.x` 驗證）及 `iproute2` `6.15+`。
- **核心參數**：維持 `net.netfilter.nf_hooks_lwtunnel = 0`。
- **建置工具鏈**：Rust stable 及 `x86_64-unknown-linux-musl`／`aarch64-unknown-linux-musl` target；編譯 `ebpf/*.bpf.c` 需 `clang` 與 `libbpf-dev`。
- **預留位置說明**：請以儲存庫外私有清單中的實際值替換 `<NODE_MGMT_IP>`、`<MONITORING_MGMT_IP>` 與 `<64-hex-char-psk>`。

## 無 IPv6 / 純 IPv4 環境

執行 `veer` **不需要**公網 IPv6、雲端 VPC IPv6 或業務流量使用 IPv6。

| 情境 | 是否支援 | 建議後端 |
| :--- | :--- | :--- |
| 公網 / 雲端內網純 IPv4，Linux 核心未停用 IPv6 | 支援 | `srv6-usid`（預設） |
| 業務 / 租戶流量純 IPv4 | 支援 | `srv6-usid` 或 `sr-mpls` |
| 主機核心停用 IPv6（`ipv6.disable=1`） | 支援（需載入 MPLS 模組） | `sr-mpls` |

- **純 IPv4 Underlay（`srv6-usid`）**：WireGuard 與 GRE 通道外層維持純 IPv4，`srv6-usid` 僅於通道內部使用私有 ULA SID（`fd7e:7e00::/32`），對電信業者與雲端路由器完全透明，並透過 `End.DT46` 承載純 IPv4 流量。
- **核心停用 IPv6（`sr-mpls`）**：設定 `default_backend = "sr-mpls"`（MPLS over GRE over IPv4，每跳 `4 B` 標籤，轉發面零 IPv6 依賴）。需載入 `mpls_router` 與 `mpls_iptunnel` 模組，於 WireGuard 鏈路上疊加 GRE-over-WireGuard（`mgre-*`），並設定 `manage_locator_routes = false`。
- **`v0.1.0` 啟動說明**：`v0.1.0` 的 `veerd` 啟動時仍會嘗試安裝兩條 `fd7e:7e00::/32` IPv6 保護規則；在純 `sr-mpls` 且 `ipv6.disable=1` 節點自動略過 IPv6 初始化預計於 `v0.2.0` 支援。

## 從發行版安裝套件安裝

跨發行版 Linux 安裝套件（`amd64` 與 `arm64`）定義於 [`packaging/nfpm.yaml`](../../../packaging/nfpm.yaml)：

```bash
# 全發行版一鍵簽章安裝（支援 --repo-only / --dry-run）
curl -fsSL https://williamli0623.github.io/veer/install.sh | sh

# Debian / Ubuntu（簽章 APT 軟體源）
curl -fsSL https://williamli0623.github.io/veer/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg >/dev/null
curl -fsSL https://williamli0623.github.io/veer/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# RHEL / Fedora / AlmaLinux / Rocky（簽章 DNF 軟體源）
curl -fsSL https://williamli0623.github.io/veer/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo >/dev/null
sudo dnf install -y veer

# Alpine（簽章 APK 軟體源）
wget -qO /etc/apk/keys/veer-release.rsa.pub https://williamli0623.github.io/veer/veer-release.rsa.pub
grep -qxF "https://williamli0623.github.io/veer/apk" /etc/apk/repositories || echo "https://williamli0623.github.io/veer/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add veer

# Arch Linux（簽章 Pacman 軟體源）
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc && sudo pacman-key --lsign-key 84CD1E8FC84D9A738FE87774F76E50F057095219
curl -fsSL https://williamli0623.github.io/veer/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf >/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Sy --noconfirm veer/veer
```

安裝路徑：`/usr/bin/te-{agent,probe,ebpf-ctl,rca}`、`/usr/lib/veer/*.bpf.o`、`/usr/lib/systemd/system/te-{agent,probe}.service` 與 `/etc/veer/veerd.toml.example`。SELinux enforcing 主機請參閱 [`packaging/selinux/README.md`](../../../packaging/selinux/README.md)。

## 建置與測試

```bash
# 執行工作區全部單元測試
cargo test --workspace

# 交叉編譯靜態 musl 執行檔
cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl

# 編譯 eBPF 目的檔（需於安裝 clang + libbpf-dev 的 Linux 執行）
make -C ebpf clean all
```

## 最小 `veerd.toml` 範例

`AgentConfig` 啟用了 `#[serde(deny_unknown_fields)]`，出現任何未知欄位會於啟動時立即拒絕。

```toml
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010

# 防震盪與快速保活
hysteresis_abs_ms = 3.0
hysteresis_rtt_pct = 0.10
confirm_ticks = 3
min_hold_s = 30
max_hold_s = 600
decay_s = 300
fast_probe_port = 52030
fast_probe_interval_ms = 20
fast_probe_timeout_ms = 80
fast_probe_reflector_ip = "10.99.1.2"

# 選用 eBPF 與可觀測性整合
ebpf_pin_dir = "/sys/fs/bpf/te_stage3/maps"
end_bpf_pin_path = "/sys/fs/bpf/tc/globals/end_bpf_stats"
victorialogs_url = "http://<MONITORING_MGMT_IP>:9428/insert/jsonline"
event_log_path = "/var/lib/srv6-lab/events.jsonl"
manage_fwmark_rules = true
manage_locator_routes = true

# 預設嚴格唯讀（正式正式節點必須維持 false）
agent_write_enabled = false
write_min_interval_s = 30

[node_coords]
"1" = [43.46, -80.52]
"4" = [34.69, 135.50]

[probe]
node_id = 1
node_name = "node-a"
netns = "srv6-lab"
probe_port = 52010
probe_bind = "0.0.0.0"
metrics_bind = "<NODE_MGMT_IP>:9186"
psk_hex = "<64-hex-char-psk>"
probe_interval_ms = 100
mtu_interval_s = 60
lsa_interval_s = 1
lsa_ttl_s = 10
ewma_alpha = 0.2
so_timestamping = false
allow_nonzero_nf_hooks = false
allow_wildcard_metrics_bind = false

[[probe.adjacencies]]
peer_id = 2
peer_name = "node-b"
iface = "wg-b"
local_addr = "10.98.1.1"
remote_addr = "10.98.1.2"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = 300.0

[[policies]]
name = "to-node-d-c10"
endpoint = 4
color = 10
objective = "min-latency"
dst_prefix = "10.99.4.0/24"
table_id = 1010
max_loss_ratio = 0.02
use_residual_bw = false
```

## 組態欄位參考

### 頂層 `AgentConfig` 欄位

| 欄位 | 型別 | 預設值 | 說明 |
| :--- | :--- | :--- | :--- |
| `default_backend` | string | `"srv6-usid"` | 資料面後端：`"srv6-usid"`、`"srv6-full"` 或 `"sr-mpls"`。 |
| `route_proto` | u8 | `199` | 未指派的 `rt_protos` 歸屬 ID；拒絕 `<= 15`、`42`（`babel`）及 `186..=192`。 |
| `vrf_name` | string | `"vrf-c10"` | `netns` 內的主租戶 VRF 介面。 |
| `sr_dev` | string | `"sr0"` | 承載 SRv6 locator 路由的 loopback/dummy 裝置。 |
| `usid_prefix` | string | *（組態項）* | `srv6-usid` 使用的 `/32` locator 前置詞。 |
| `full_prefix` | string | *（組態項）* | `srv6-full` 與 `service_chain_sids` 使用的 locator 前置詞。 |
| `service_func` | u16 | `0xd010` | 預設 SRv6 功能號（必須 `>= 0xD000`）。 |
| `hysteresis_abs_ms` | f64 | `3.0` | 轉切所需的最小絕對延遲收益（ms）。 |
| `hysteresis_rtt_pct` | f64 | `0.10` | 轉切所需的最小相對 RTT 收益。 |
| `confirm_ticks` | u32 | `3` | 觸發轉切前須連續滿足改善條件的 tick 數。 |
| `min_hold_s` / `max_hold_s` | u64 | `30` / `600` | 指數退避保持期（hold-down）的上下界（秒）。 |
| `decay_s` | u64 | `300` | 保持期逐級減半的衰減間隔（秒）。 |
| `offload_compute_thread` | bool | `true` | 是否將較重的規範固定與 CSPF 計算卸載至專用 `veer-compute` 執行緒。 |
| `severe_hold_override` | bool | `false` | 選用開關（預設關閉）：主路徑嚴重正向延遲偏移時，每 `max_hold_s` 允許突破一次保持期並防止立即回切。 |
| `fast_probe_port` | u16 | `52030` | Color 30 S-BFD 保活探測 UDP 連接埠。 |
| `fast_probe_interval_ms` | u64 | `20` | Color 30 S-BFD 傳送間隔（ms）。 |
| `fast_probe_timeout_ms` | u64 | `80` | Color 30 S-BFD 倒換逾時（ms）。 |
| `fast_probe_reflector_ip` | IPv4 | `null` | S-BFD 反射器於 VRF 內的明確繫結位址。 |
| `ebpf_pin_dir` | string | `null` | TCX BPF map 固定目錄（例如 `/sys/fs/bpf/te_stage3/maps`）。 |
| `end_bpf_pin_path` | string | `null` | `End.BPF` 統計 map 固定路徑。 |
| `victorialogs_url` | string | `null` | 選用 `http://` VictoriaLogs JSONL 寫入位址（禁止 CRLF 與 userinfo）。 |
| `event_log_path` | string | `null` | 選用本機 JSONL 事件日誌（`1 MiB` 自動輪替為 `.1`）。 |
| `node_coords` | map | `{}` | 供 `/v1/geomap` 使用的城市級 `[lat, lon]` 座標。 |
| `manage_fwmark_rules` | bool | `true` | 自動管理 `proto 199` 的 IPv4 fwmark 規則。 |
| `manage_locator_routes` | bool | `true` | 自動維護靜態 `proto 4` 的 IPv6 locator 路由。 |
| `mpls_neighbors` | map | `{}` | `sr-mpls` 明確鄰接組態（`iface`、`gateway`、`mtu`）。 |
| `mpls_adj_labels` / `mpls_node_labels` | map | `{}` | 明確的 MPLS 標籤（範圍 `16..=1048575`）。 |
| `agent_write_enabled` | bool | `false` | 啟用有界寫入 HTTP API；開啟時強制迴環 `metrics_bind` 與 `≥ 32 B` 權杖。 |
| `api_write_token` | string | `null` | 有界寫入 API 所需 Bearer 權杖（開啟時長度 `≥ 32`）。 |
| `write_min_interval_s` | u64 | `30` | 兩次有界寫入提交間的最小單調間隔（秒）。 |

### `[[policies]]` 欄位

| 欄位 | 型別 | 預設值 | 說明 |
| :--- | :--- | :--- | :--- |
| `name` | string | *（必填）* | 原則唯一名稱。 |
| `endpoint` | u16 | *（必填）* | 目的 NodeID（不可與頭端相同）。 |
| `color` | u8 | *（必填）* | TE Color（`10`、`20` 或 `30`）。 |
| `objective` | string | *（必填）* | `"min-latency"`、`"widest-path"` 或 `"disjoint-pair"`。 |
| `dst_prefix` | CIDR | *（必填）* | 規範 IPv4 目的前置詞（主機位元必須為 0）。 |
| `table_id` | u32 | *（必填）* | 原則路由表 ID（必須 `> 255`）。 |
| `backend` | string | `null` | 選用按原則覆寫後端（`"srv6-usid"`／`"srv6-full"`／`"sr-mpls"`）。 |
| `min_capacity_mbps` | f64 | `null` | Color 20 軟頻寬剪枝門檻（Mbps）。 |
| `max_loss_ratio` | f64 | `0.02` | 剪枝前的最大單向遺失率門檻。 |
| `fast_probe_src` / `fast_probe_dst` | IPv4 | `null` | Color 30 S-BFD 明確 overlay 來源／目的 IP。 |
| `primary_probe_table` / `backup_probe_table` | u32 | `null` | S-BFD 主／備探測專用路由表（`> 255` 且互不衝突）。 |
| `use_residual_bw` | bool | `false` | Color 20 是否使用剩餘頻寬（預設關閉以防自激震盪）。 |
| `service_func` | u16 | `null` | 選用按原則覆寫 SRv6 功能號（`>= 0xD000`）。 |
| `service_chain_sids` | list | `[]` | 最多 4 個 `full_prefix` 下的額外 IPv6 SID（僅限 `srv6-full`）。 |

## 啟動與驗證

```bash
# 啟動 te-agent
/usr/local/bin/veerd --config /etc/veer/veerd.toml

# 檢查健康狀態、路徑、地圖與指標
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep '^te_policy_dataplane_in_sync'
```

## HTTP API 端點

| 方法 | 路徑 | 用途 |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/healthz` | 存活檢查（回傳 `ok`）。 |
| `GET` / `HEAD` | `/metrics` | Prometheus 文字指標（`text/plain; version=0.0.4`）。 |
| `GET` / `HEAD` | `/v1/graph` (`/v1/graph.json`) | 規範固定後的有向圖快照。 |
| `GET` / `HEAD` | `/v1/geomap` (`/v1/geomap.json`) | 供 Grafana Geomap 使用的城市節點、有向邊與現行 SID 堆疊。 |
| `GET` / `HEAD` | `/v1/paths` (`/v1/policies`) | 目前原則路徑、MTU、同步旗標與轉切計數。 |
| `GET` / `HEAD` | `/v1/events` | 最近 64 筆轉切與稽核事件（`application/x-ndjson`）。 |
| `POST` | `/v1/policies?dry_run=1` | *（需 `agent_write_enabled = true`）* 驗證邊界，回傳 diff 與單次有效 `dry_run_token`（`TTL 60 s`）。 |
| `POST` | `/v1/policies/tune` | *（需 `agent_write_enabled = true`）* 經 Bearer 認證、權杖比對與限流後提交精確 dry-run diff。 |

## 熱更新 eBPF 規則（`veerctl ebpf`）

```bash
# 初始化預設 DSCP 與探針連接埠對應
veerctl ebpf init-defaults --default-color 20 --ef-color 10 --af11-color 30 --probe-port 52010 --sbfd-port 52030

# In versions after v0.8.1: configure the fail-closed IPv6 SID map without changing colors or control ports
veerctl ebpf sid-sync --usid-prefix fd7e:7e00 --full-prefix fd7e:7e0f [--flex-prefixes fd7e:7e80]

# 無須重新啟動 te-agent 即可管理 LPM、DSCP 與五元組規則
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

## 唯讀 RCA 與護欄測試（`veerctl`）

```bash
# 執行 12 例混沌 RCA 評估集（目標 >= 75%）
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend local-claude

# 對隔離的迴環測試實例執行有界寫入護欄與生命週期驗證
export TE_WRITE_TOKEN="<random-48-char-token>"
cargo run --release -p veerctl -- test-guardrails \
  --agent-url http://127.0.0.1:19186 \
  --token-env TE_WRITE_TOKEN \
  --lifecycle \
  --wait-replay-s 3
```

## 下一步

- 參閱[維運手冊與原子回滾](runbook.md)瞭解滾動升級、告警處理與 `--rollback`。
