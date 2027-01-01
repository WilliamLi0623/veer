[English](../en/architecture.md) | [简体中文](../zh-CN/architecture.md) | [繁體中文](../zh-TW/architecture.md) | **日本語** | [한국어](../ko/architecture.md)

[README](../../../README.ja.md) に戻る | [クイックスタート](quickstart.md) | [運用ランブック](runbook.md)

# アーキテクチャ詳細

`veer` は、隔離された Linux ホスト間で有向の片道ネットワーク品質を実測し、ヘッドエンドローカルでループフリーな非対称 Segment Routing 経路を計算したうえで、単一の `trait DataplaneBackend` インターフェースを通じて Linux カーネルデータプレーンへ反映するクリーンルーム純 Rust デーモンです。

## 設計原則

- **時刻同期不要の片道遅延計測**：有向隣接プローブで 4 つのタイムスタンプを交換し、フラッディングされたグラフに対してゲージ固定（gauge fixing）を実行するため、サブミリ秒の PTP／NTP 同期なしで往路・復路の遅延差を保持できます。
- **転送クリティカルパスに中央 PCE を置かない**：各ノードがポイントツーポイント隣接上で認証付きインバンド LSA をフラッディングし、ヘッドエンドローカルで CSPF を実行します。厳密なソースルーティングにより、過渡的な収束中でも転送ループを防止します。
- **厳格に隔離されたサービス収容**：転送・プローブ・eBPF 分類器・ルートはすべて `netns: srv6-lab` 内に閉じ込め、未割り当ての `proto 199` を使用します。ホストルート、既存のルーティング名前空間、Tailscale、`net.netfilter.nf_hooks_lwtunnel`（`0` 固定）は変更しません。
- **極小の静的フットプリント**：シングルスレッド `tokio`（`current_thread`）、直接の `AF_NETLINK`／`SYS_bpf` 呼び出し、静的 `musl` ビルドにより、`v0.8.2` の `veerd` は `~3.17 MiB`（`x86_64`）／`~2.50 MiB`（`aarch64`）です。パッケージ同梱の systemd ユニットは `MemoryHigh=24M`、`MemoryMax=30M` で実行します。メッシュ規模ごとのメモリ使用量の実測値は [benchmarks](../../benchmarks.md) にあります。

## エンドツーエンド構成

```mermaid
flowchart LR
    subgraph Control["制御プレーン (te-agent, Threads=1)"]
        P["te-probe v2 (UDP 52010)<br/>4-TS プローブ + MTU + GTSM"]
        G["ゲージ固定ソルバ<br/>有向遅延・ジッター・ロス"]
        C["te-cspf<br/>Color 10 / 20 / 30 ソルバ"]
        H["2PC アンチフラップ状態機械<br/>propose -> install -> verify -> commit"]
        S["S-BFD キープアライブ (UDP 52030)<br/>20 ms 間隔 / 80 ms タイムアウト"]
        P --> G --> C --> H
        S --> H
    end

    subgraph Data["Linux カーネルデータプレーン (netns: srv6-lab, proto 199)"]
        E["TCX eBPF イングレス分類器<br/>flow -> dscp -> lpm_v4 -> default"]
        B1["srv6-usid (デフォルト)<br/>NEXT-C-SID + encap.red (40 / 64 B)"]
        B2["srv6-full<br/>128-bit SID + SRH"]
        B3["sr-mpls<br/>MPLS over GRE"]
        E --> B1
        E --> B2
        E --> B3
    end

    subgraph Obs["帯域外可観測性と AI 運用"]
        M["HTTP/1.1 API<br/>/metrics, /v1/graph, /v1/geomap,<br/>/v1/paths, /v1/events, /healthz"]
        V["VictoriaLogs 送信器<br/>境界付き非同期 mpsc(128)"]
        R["veerctl (読み取り専用)<br/>heuristic / local-claude"]
        PG["PolicyGuard (デフォルト無効)<br/>ループバック + >=32 B トークン + dry-run"]
        M --> R
        PG --> H
    end

    H -->|"AF_NETLINK"| Data
    Control --> M
    H --> V
```

## テレメトリとゲージ固定（`veer-probe`）

すべての隣接でノードごとの BLAKE3 派生鍵を用いた認証付き UDP プローブ（`probe_port = 52010`）を動作させ、リプレイ防止と `boot_epoch` 検証を行います。

- **有向メトリクス**：各ノードが着信方向の有向遅延、EWMA ベースライン、ジッター、短・長ウィンドウのパケットロス率、二分探索 MTU、および netlink `IFLA_STATS64` による残余帯域を計測します。
- **ゲージ固定（Gauge Fixing）**：隣接リンク観測値から各ノードの相対クロックオフセットポテンシャルを解くことで、時刻ずれを除去しつつ真の非対称性（`A->B` vs `B->A`）を維持します。クロックステップを検出した場合は `boot_epoch` を自動リセットし、フィルタを初期化します。
- **LSA フラッディング**：認証付き `EdgeLsaPacket` を TTL 減算付きでフラッディングし、`UP -> DOWN` 遷移時のみピア単位の指数バックオフ付き緊急 LSA を送信します。

## ローカル CSPF と TE Color（`veer-cspf`）

ソルバは有向グラフのみを入力とし、データプレーン非依存の `AbstractPath`（`Vec<NodeId>`、コスト、RTT、ボトルネック帯域、検証済み MTU）を出力します。

| Color | 目的 | アルゴリズム | 主な用途 |
| :--- | :--- | :--- | :--- |
| **10** | `min-latency` | 片道遅延に対するホップ制限付き有向 Bellman-Ford（高ロス・負閉路ソフトフォールバック付き） | 対話通信・音声・遅延重視トラフィック |
| **20** | `widest-path` | 2 段階の厳密な最広経路（ボトルネック帯域最大化、同率時は最小遅延） | 大容量転送（リージョン間クラウド DRG 中央値 `1789.38 Mbps` vs 素の DRG GRE `1733.78 Mbps`） |
| **30** | `disjoint-pair` | Bhandari/Suurballe ノードディスジョイント主・予備ペア（無解時は無向辺ディスジョイントへフォールバック） | ロス敏感な重要経路（`20 ms / 80 ms` S-BFD 併用） |

### 切り替え時間契約と 2PC アンチフラップ

- **非障害時の最適化**：EWMA 平滑化（`alpha = 0.2`）、`confirm_ticks = 3`、ヒステリシス閾値（`hysteresis_abs_ms`、`hysteresis_rtt_pct`）、段階的指数減衰ホールドダウンにより、持続的な遅延変化後 **`≤ 25 s`** を目標に切り替えます。`v0.8.1` より後のバージョンでは、ロス率が上限を大きく超えた経路は、ホールドダウン中でも早期に離れることがあります（`loss_constraint_escape`、`max_hold_s` ごとに最大 1 回）。
- **障害時のフェイルオーバー**：ローカルリンクダウン、`LINK_DOWN` 付き緊急 LSA、Color 30 S-BFD タイムアウトは、ホールドダウン・ヒステリシス・負閉路フリーズを即座にバイパスします。サイレント E2E ブラックホールでの Color 30 S-BFD 切り替えは **`p95 = 280.51 ms`**、復旧ホールドは **`10 s`** です。別の場所の負閉路が既知のノード集合に限定できる場合、再計算する切り替え経路はまずそのノードを除いた実片道遅延で求め、経路がないか、保護・損失上限・帯域の結果が劣る場合にのみ、全ホップ単位コストの全体グラフへ戻ります。切り替え以外では、凍結されていない Color 30 ポリシーはノード除外後のグラフの主経路を維持し、欠けているか損失上限を超えるバックアップだけを全体グラフから補います。まだ有効な以前のバックアップは、コスト差だけではこの補完経路に置き換えられません。`min-latency` が単位コストのホップで解く場合は、まず `max_loss_ratio` 以内のエッジだけを使い（経路が長くなっても）、ホップ上限内にそのような経路がないときだけ上限を緩めます。
- **2 フェーズコミット（2PC）**：`propose()` は現行状態を変更しません。`install_route()` と `verify_route()` の両方が成功した場合にのみ `commit_install()` を実行します。`10 s` 周期のカーネル監査でドリフトした `proto 199` ルートを自動修復します。

## プラガブルデータプレーンバックエンド（`veer-dataplane`）

すべてのバックエンドは `trait DataplaneBackend` を実装し、`netns: srv6-lab`（`proto 199`）内で直接 `AF_NETLINK` `NETLINK_ROUTE` を用いてルートを管理します。

| バックエンド ID | エンコーディング | オーバーヘッド | 備考 |
| :--- | :--- | :--- | :--- |
| `srv6-usid` *（デフォルト）* | SRv6 NEXT-C-SID + `encap.red`、1 または 2 コンテナ | 5 ノードホップまで `40 B`（SRH なし）、6〜11 ホップは `64 B`（縮小 SRH） | `lblen 32 nflen 16` でコンテナあたり 6 スロット。1 コンテナは 5 ノードホップ + 機能スロット `0xD000..0xFFFF`。2 コンテナは、稼働中の全ノードが Linux `6.12` LTS または `7.0` 上の `veer/v3` で `usid_max_containers = 2`（デフォルト）の場合にのみ使用し、それ以外は最大 5 ホップです。クラウド／DRG 互換性が最適です。 |
| `srv6-full` | フル 128-bit SID + SRH（RFC 8754 / 8986） | `40 B + 8 B + 16 B × N` | `service_chain_sids`（追加最大 4 SID）と MTU 自動再計算に対応します。 |
| `sr-mpls` | SR-MPLS over GRE（`mpls_router` / `mpls_iptunnel`） | ラベルスタック + GRE | 明示的な `mpls_neighbors`・`mpls_adj_labels`・`mpls_node_labels`（ラベル範囲 `16..=1048575`）を使用します。 |

- **MTU 明示補正**：`seg6` ルートでは `dev sr0` 越しの暗黙的 PMTUD に依存せず、`route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom` を明示的に設定します。
- **SID ブロック保護**：高優先度の `ip -6 rule pref 100 to <SID_BLOCK>/32 lookup main` により、外側ルックアップが `skb->mark` に乗っ取られるのを防ぎます。

## eBPF 拡張（`ebpf/`、`crates/veer-ebpf`）

- **TCX イングレス分類器（`te_tc_classifier.bpf.c`）**：TCX で `veth-te` にアタッチし、`flow_rules` → `dscp_map` → `lpm_rules_v4` → `default_color` の決定論的順序で分類します。IPv4 フラグメントでは `flow_rules` をスキップし、テナントからの SRv6 SRH・SID ブロック・プローブポート（`52010`/`52030`）をドロップ（`TC_ACT_SHOT`）します。`v0.8.1` より後のバージョンでは、すべてのフラグメントが引き続き `flow_rules` をスキップしますが、プローブポートまたは S-BFD ポート宛ての UDP 先頭フラグメントはドロップされます。カーネルが 1 つ外した後もフレーム内に VLAN タグが残るフレーム（多重タグ）と、IPv4 または IPv6 ヘッダーに足りない長さのフレーム、UDP ヘッダーが揃っていない IPv4 UDP パケット（非フラグメントまたは先頭フラグメント）もドロップされます。別のパケットを運ぶテナントパケット（IPIP、IPv6-in-IP、GRE、L2TP、MPLS-in-IP）も破棄します。既定ではすべて、`tenant_tunnels = "drop-local"` ではこのノード、隣接ノードの設定済みトランスポートまたは MPLS ゲートウェイアドレス、マルチキャスト、ブロードキャスト、`0.0.0.0`宛てのものだけです。`v0.8.1` より後のバージョンでは、ドロップする SID ブロックの宛先は設定駆動の IPv6 SID プレフィックス LPM map で決まります。map がコミットされるまでは、`v0.8.1` と同じく 2 つの既定ブロック `fd7e:7e00::/32` と `fd7e:7e0f::/32` 宛てを破棄します。
- **ホット更新と ABI 安全性**：`veerctl ebpf` は純 Rust で `SYS_bpf` を直接呼び出し、アクセス前に必ず `BPF_OBJ_GET_INFO_BY_FD` で map の `type`・`key_size`・`value_size` を検証します。ホット更新は `12.067 ms`、`0%` ロス、BPF map 合計 `bytes_memlock` は `71.6 KiB`（`2 vCPU`）／`233.3 KiB`（`40 vCPU`）です。
- **実験的 `End.BPF`（`te_end_bpf.bpf.c`）**：`SEG6_LOCAL_ACTION_END_T`（`table=254`）を用い、`bpf_skb_pull_data` なしでヘルパー成功時に `BPF_REDIRECT` を返します。
- **Multi-VRF とサービスチェイン**：`vrf-c20`（`table 120`、機能号 `0xD020`）と `vrf-sc`（`table 150`、`End.T 0xD050`）に対応します。

## 可観測性・読み取り専用 RCA・境界付き書き込み

- **可観測性コスト**：4 ノード合計の Prometheus 時系列数は `789`（予算 `< 2000`）、帯域外スクレイプ帯域は `30.06 kbps`（予算 `< 100 kbps`）です。`EventShipperHandle` は境界付き `mpsc::channel(128)`・非ブロッキング `try_send`・`2 s` タイムアウトでローカルローテーション JSONL と VictoriaLogs に送信します。
- **読み取り専用 LLM RCA（`crates/veerctl`）**：リーク除去済み 12 件評価セット（`case_id`・`node_name`・ポリシー名を除去した生テレメトリ）で、決定論的 `heuristic` が **`12/12`（`100.0%`）**、隔離強化した `local-claude` が **`11/12`（`91.7%`）** を記録しました。LLM 出力はルート変更に直接接続されません。
- **境界付き書き込みガードレール（`policy_guard.rs`）**：デフォルトは `agent_write_enabled = false`（完全読み取り専用）です。有効化時は `AgentConfig::validate` がループバック `metrics_bind` と `32 B` 以上の `api_write_token` を強制します。変更は Bearer 認証、`#[serde(deny_unknown_fields)]`、数値境界、制御文字なしの `reason`、2 段階 dry-run／commit（使い捨て BLAKE3 `dry_run_token`）、コミット前のチャネル permit 予約、単調クロックによるレート制限、監査ログを必須とします。

## 関連ドキュメント

- [クイックスタートと設定リファレンス](quickstart.md)
- [運用ランブックとアトミックロールバック](runbook.md)
