[English](../en/quickstart.md) | [简体中文](../zh-CN/quickstart.md) | [繁體中文](../zh-TW/quickstart.md) | **日本語** | [한국어](../ko/quickstart.md)

[README](../../../README.ja.md) に戻る | [アーキテクチャ](architecture.md) | [運用ランブック](runbook.md)

# クイックスタートと設定リファレンス

このガイドでは、`veer` のビルド、隔離された `netns: srv6-lab` ノードの設定、テレメトリ確認、eBPF ホットルール更新、読み取り専用 RCA 評価の手順を説明します。

## 前提条件

- **OS・カーネル**：Linux `6.12+`（Debian 13 `6.12.x` ARM64/x86_64 および Linux `7.0.x` で検証済み）、`iproute2` `6.15+`。
- **カーネル設定**：`net.netfilter.nf_hooks_lwtunnel = 0` を維持してください。
- **ビルド環境**：Rust stable と `x86_64-unknown-linux-musl`／`aarch64-unknown-linux-musl` ターゲット。`ebpf/*.bpf.c` のビルドには `clang` と `libbpf-dev` が必要です。
- **プレースホルダ**：`<NODE_MGMT_IP>`・`<MONITORING_MGMT_IP>`・`<64-hex-char-psk>` は Git 管理外のプライベートインベントリの値に置き換えてください。

## IPv4 のみ・IPv6 非対応環境

`veer` の運用にパブリック IPv6、クラウド VPC の IPv6、業務トラフィックの IPv6 は**不要**です。

| シナリオ | 対応 | 推奨バックエンド |
| :--- | :--- | :--- |
| IPv4 のみのアンダーレイ（ISP / クラウド VPC）、カーネル IPv6 有効 | 対応 | `srv6-usid`（デフォルト） |
| IPv4 のみの業務 / テナントトラフィック | 対応 | `srv6-usid` または `sr-mpls` |
| カーネルで IPv6 無効化（`ipv6.disable=1`） | 対応（MPLS モジュール必須） | `sr-mpls` |

- **IPv4 のみのアンダーレイ（`srv6-usid`）**：WireGuard/GRE トンネル外層は純 IPv4 のまま、`srv6-usid` はトンネル内部でプライベート ULA SID（`fd7e:7e00::/32`）を使用し、`End.DT46` で IPv4 トラフィックを転送します。
- **カーネル IPv6 無効化（`sr-mpls`）**：`default_backend = "sr-mpls"`（MPLS over GRE over IPv4、1 ホップ `4 B` ラベル、転送面で IPv6 不要）を指定します。`mpls_router` / `mpls_iptunnel` をロードし、WireGuard リンクには GRE-over-WireGuard（`mgre-*`）を重ね、`manage_locator_routes = false` を設定してください。
- **`v0.1.0` 起動時の補足**：`v0.1.0` の `veerd` は `sr-mpls` モードでも起動時に `fd7e:7e00::/32` の IPv6 保護ルールを 2 本登録します。`ipv6.disable=1` 環境で自動的にスキップする対応は `v0.2.0` で予定されています。

## リリースパッケージからのインストール

クロスディストロ Linux パッケージ（`amd64`・`arm64`）は [`packaging/nfpm.yaml`](../../../packaging/nfpm.yaml) で定義されています：

```bash
# 全ディストロ対応ワンライン署名インストール（--repo-only / --dry-run 対応）
curl -fsSL https://williamli0623.github.io/veer/install.sh | sh

# Debian / Ubuntu（署名済み APT リポジトリ）
curl -fsSL https://williamli0623.github.io/veer/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg >/dev/null
curl -fsSL https://williamli0623.github.io/veer/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# RHEL / Fedora / AlmaLinux / Rocky（署名済み DNF リポジトリ）
curl -fsSL https://williamli0623.github.io/veer/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo >/dev/null
sudo dnf install -y veer

# Alpine（署名済み APK リポジトリ）
wget -qO /etc/apk/keys/veer-release.rsa.pub https://williamli0623.github.io/veer/veer-release.rsa.pub
grep -qxF "https://williamli0623.github.io/veer/apk" /etc/apk/repositories || echo "https://williamli0623.github.io/veer/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add veer

# Arch Linux（署名済み Pacman リポジトリ）
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc && sudo pacman-key --lsign-key 84CD1E8FC84D9A738FE87774F76E50F057095219
curl -fsSL https://williamli0623.github.io/veer/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf >/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Sy --noconfirm veer/veer
```

インストール先：`/usr/bin/te-{agent,probe,ebpf-ctl,rca}`、`/usr/lib/veer/*.bpf.o`、`/usr/lib/systemd/system/te-{agent,probe}.service`、`/etc/veer/veerd.toml.example`。SELinux enforcing 環境では [`packaging/selinux/README.md`](../../../packaging/selinux/README.md) を参照してください。

## ビルドとテスト

```bash
# ワークスペース全体のユニットテストを実行
cargo test --workspace

# 静的 musl バイナリをクロスコンパイル
cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl

# eBPF オブジェクトをコンパイル（clang + libbpf-dev が導入された Linux 上で実行）
make -C ebpf clean all
```

## 最小構成の `veerd.toml`

`AgentConfig` は `#[serde(deny_unknown_fields)]` を有効にしており、未知のキーが含まれていると起動時に即座に拒否されます。

```toml
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010

# アンチフラップと高速キープアライブ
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

# オプションの eBPF / 可観測性連携
ebpf_pin_dir = "/sys/fs/bpf/te_stage3/maps"
end_bpf_pin_path = "/sys/fs/bpf/tc/globals/end_bpf_stats"
victorialogs_url = "http://<MONITORING_MGMT_IP>:9428/insert/jsonline"
event_log_path = "/var/lib/srv6-lab/events.jsonl"
manage_fwmark_rules = true
manage_locator_routes = true

# デフォルトは厳格な読み取り専用（本番本番ノードでは false を維持）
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

## 設定リファレンス

### トップレベル `AgentConfig` キー

| キー | 型 | デフォルト | 説明 |
| :--- | :--- | :--- | :--- |
| `default_backend` | string | `"srv6-usid"` | データプレーンバックエンド（`"srv6-usid"`／`"srv6-full"`／`"sr-mpls"`）。 |
| `route_proto` | u8 | `199` | 未割り当て `rt_protos` ID。`<= 15`・`42`（`babel`）・`186..=192` を拒否します。 |
| `vrf_name` | string | `"vrf-c10"` | `netns` 内のプライマリテナント VRF インターフェース。 |
| `sr_dev` | string | `"sr0"` | SRv6 locator ルートを保持する loopback/dummy デバイス。 |
| `usid_prefix` | string | *（設定値）* | `srv6-usid` 用の `/32` locator プレフィックス。 |
| `full_prefix` | string | *（設定値）* | `srv6-full` と `service_chain_sids` 用の locator プレフィックス。 |
| `service_func` | u16 | `0xd010` | デフォルトの SRv6 機能スロット（`>= 0xD000`）。 |
| `hysteresis_abs_ms` | f64 | `3.0` | 切り替えに必要な最小絶対遅延改善幅（ms）。 |
| `hysteresis_rtt_pct` | f64 | `0.10` | 切り替えに必要な最小相対 RTT 改善率。 |
| `confirm_ticks` | u32 | `3` | 切り替え前に連続して改善を満たすべき tick 数。 |
| `min_hold_s` / `max_hold_s` | u64 | `30` / `600` | 指数バックオフホールドダウンの下限・上限（秒）。 |
| `decay_s` | u64 | `300` | ホールドダウンを段階的に半減させる間隔（秒）。 |
| `offload_compute_thread` | bool | `true` | 重いゲージ固定および CSPF 計算を専用 `veer-compute` スレッドへオフロードします。 |
| `severe_hold_override` | bool | `false` | 任意設定（デフォルト無効）：現行経路の深刻な片道遅延増大時に `max_hold_s` ごとに 1 回ホールドダウンを上書きし、即座の往復振盪を防止します。 |
| `fast_probe_port` | u16 | `52030` | Color 30 S-BFD プローブ用 UDP ポート。 |
| `fast_probe_interval_ms` | u64 | `20` | Color 30 S-BFD 送信間隔（ms）。 |
| `fast_probe_timeout_ms` | u64 | `80` | Color 30 S-BFD フェイルオーバータイムアウト（ms）。 |
| `fast_probe_reflector_ip` | IPv4 | `null` | VRF 内 S-BFD リフレクタソケットの明示的なバインドアドレス。 |
| `ebpf_pin_dir` | string | `null` | TCX BPF map のピンディレクトリ（例：`/sys/fs/bpf/te_stage3/maps`）。 |
| `end_bpf_pin_path` | string | `null` | `End.BPF` 統計 map のピンパス。 |
| `victorialogs_url` | string | `null` | オプションの `http://` VictoriaLogs JSONL 送信先（CRLF・userinfo 不可）。 |
| `event_log_path` | string | `null` | オプションのローカル JSONL イベントログ（`1 MiB` で `.1` にローテート）。 |
| `node_coords` | map | `{}` | `/v1/geomap` 用の都市レベル `[lat, lon]` 座標。 |
| `manage_fwmark_rules` | bool | `true` | `proto 199` の IPv4 fwmark ルールを自動管理します。 |
| `manage_locator_routes` | bool | `true` | 静的 `proto 4` の IPv6 locator ルートを自動維持します。 |
| `mpls_neighbors` | map | `{}` | `sr-mpls` 用の明示的な隣接設定（`iface`・`gateway`・`mtu`）。 |
| `mpls_adj_labels` / `mpls_node_labels` | map | `{}` | 明示的な MPLS ラベル（`16..=1048575`）。 |
| `agent_write_enabled` | bool | `false` | 境界付き書き込み HTTP API を有効化します。ループバック `metrics_bind` と `≥ 32 B` トークンが必須です。 |
| `api_write_token` | string | `null` | 境界付き書き込み API の Bearer トークン（有効時は `≥ 32 B`）。 |
| `write_min_interval_s` | u64 | `30` | 連続する境界付き書き込みコミットの最小単調間隔（秒）。 |

### `[[policies]]` キー

| キー | 型 | デフォルト | 説明 |
| :--- | :--- | :--- | :--- |
| `name` | string | *（必須）* | 一意のポリシー名。 |
| `endpoint` | u16 | *（必須）* | 宛先 NodeID（ヘッドエンドと異なる値）。 |
| `color` | u8 | *（必須）* | TE Color（`10`・`20`・`30`）。 |
| `objective` | string | *（必須）* | `"min-latency"`／`"widest-path"`／`"disjoint-pair"`。 |
| `dst_prefix` | CIDR | *（必須）* | 正規化された IPv4 宛先プレフィックス（ホストビットは 0）。 |
| `table_id` | u32 | *（必須）* | ポリシールーティングテーブル ID（`> 255`）。 |
| `backend` | string | `null` | ポリシー単位のバックエンド上書き（`"srv6-usid"`／`"srv6-full"`／`"sr-mpls"`）。 |
| `min_capacity_mbps` | f64 | `null` | Color 20 ソフト帯域プルーニング閾値（Mbps）。 |
| `max_loss_ratio` | f64 | `0.02` | プルーニング前の最大片道ロス率。 |
| `fast_probe_src` / `fast_probe_dst` | IPv4 | `null` | Color 30 S-BFD の明示的な overlay 送信元／宛先 IP。 |
| `primary_probe_table` / `backup_probe_table` | u32 | `null` | S-BFD 主・予備プローブ専用テーブル（`> 255`、重複不可）。 |
| `use_residual_bw` | bool | `false` | Color 20 で残余帯域を使うか（振動防止のためデフォルト `false`）。 |
| `service_func` | u16 | `null` | ポリシー単位の SRv6 機能スロット上書き（`>= 0xD000`）。 |
| `service_chain_sids` | list | `[]` | `full_prefix` 内の追加 IPv6 SID（最大 4 個、`srv6-full` 専用）。 |

## 起動と動作確認

```bash
# te-agent を起動
/usr/local/bin/veerd --config /etc/veer/veerd.toml

# ヘルス・経路・マップ・メトリクスを確認
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep '^te_policy_dataplane_in_sync'
```

## HTTP API エンドポイント

| メソッド | パス | 用途 |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/healthz` | 死活確認（`ok` を返します）。 |
| `GET` / `HEAD` | `/metrics` | Prometheus 形式メトリクス（`text/plain; version=0.0.4`）。 |
| `GET` / `HEAD` | `/v1/graph` (`/v1/graph.json`) | ゲージ固定後の有向グラフスナップショット。 |
| `GET` / `HEAD` | `/v1/geomap` (`/v1/geomap.json`) | Grafana Geomap 用の都市ノード・有向エッジ・現行 SID スタック。 |
| `GET` / `HEAD` | `/v1/paths` (`/v1/policies`) | 現在のポリシー経路・MTU・同期フラグ・切り替え回数。 |
| `GET` / `HEAD` | `/v1/events` | 直近 64 件の経路切り替え・監査イベント（`application/x-ndjson`）。 |
| `POST` | `/v1/policies?dry_run=1` | *（`agent_write_enabled = true` 必須）* 境界を検証し、diff と使い捨て `dry_run_token`（`TTL 60 s`）を返します。 |
| `POST` | `/v1/policies/tune` | *（`agent_write_enabled = true` 必須）* Bearer 認証・トークン一致・レート制限を経て dry-run diff を適用します。 |

## eBPF ホットルール更新（`veerctl ebpf`）

```bash
# デフォルトの DSCP・プローブポートマッピングを初期化
veerctl ebpf init-defaults --default-color 20 --ef-color 10 --af11-color 30 --probe-port 52010 --sbfd-port 52030

# In versions after v0.8.1: configure the fail-closed IPv6 SID map without changing colors or control ports
veerctl ebpf sid-sync --usid-prefix fd7e:7e00 --full-prefix fd7e:7e0f [--flex-prefixes fd7e:7e80]

# te-agent を再起動せずに LPM・DSCP・5 タプルルールを操作
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

## 読み取り専用 RCA・ガードレール検証（`veerctl`）

```bash
# 12 件のカオス RCA 評価セットを実行（目標 >= 75%）
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend local-claude

# 隔離されたループバックテストインスタンスで境界付き書き込み護欄を検証
export TE_WRITE_TOKEN="<random-48-char-token>"
cargo run --release -p veerctl -- test-guardrails \
  --agent-url http://127.0.0.1:19186 \
  --token-env TE_WRITE_TOKEN \
  --lifecycle \
  --wait-replay-s 3
```

## 次のステップ

- ローリングアップグレード・アラート対応・アトミック `--rollback` については[運用ランブック](runbook.md)を参照してください。
