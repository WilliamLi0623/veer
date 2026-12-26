[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **日本語** | [한국어](README.ko.md)

<p align="center">
  <img src="docs/assets/veer-banner.svg" alt="veer" width="680">
</p>

<p align="center">
  <b>どちらの方向が遅くなったのかを特定し、その方向だけを迂回させる。</b>
</p>

<p align="center">
  <a href="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml"><img src="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/WilliamLi0623/veer/releases"><img src="https://img.shields.io/github/v/release/WilliamLi0623/veer" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/linux-%E2%89%A5%206.12-informational" alt="Linux">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-lightgrey" alt="Arch">
</p>

**veer** は純 Rust 製の軽量 Linux デーモンです。ノード間の**方向ごと**に遅延・パケットロス・帯域の変化を計測し、ヘッドエンドでローカル算路して、Linux カーネル標準の Segment Routing データプレーン（SRv6 / SR-MPLS）へ反映します。

PTP・GPS 時刻同期なし。SDN コントローラーなし。DPDK なし。静的 `musl` バイナリ `veerd`（`~3.12 MiB` `x86_64` / `~2.47 MiB` `aarch64`）・`veerctl`（`~1.72 MiB` `x86_64` / `~1.41 MiB` `aarch64`）。

## なぜ必要か

`ping` が測れるのは往復遅延（RTT）だけです。`40 ms` から `120 ms` へ悪化しても、`A → B` と `B → A` のどちらが遅くなったかは分かりません。OSPF・IS-IS・RTT ベースのルーティングも同様です。

```text
            通常時        B → A のみに +80 ms 遅延を注入
A → B       20 ms         20 ms     ✓ 直接経路を維持
B → A       20 ms        100 ms     ✗ B → A のみ中継 C 経由（~30 ms）へ迂回
ping RTT    40 ms        120 ms     ← 通常見えるのは往復の合計だけ
```

## 60 秒で単機デモを試す

```bash
git clone https://github.com/WilliamLi0623/veer && cd veer
cargo build --release -p veerd
sudo ./demo/run.sh        # 一時的な 3 つの netns を作成し、B → A のみ +80 ms を注入
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="Linux 7.0 での sudo ./demo/run.sh 実測出力">
</p>

**Linux `>= 6.12`**（SRv6 `next-csid` 有効）が必要です（Debian 13 / Fedora 41+ / Arch は標準対応。Ubuntu 24.04 は `linux-generic-hwe-24.04` が必要）。macOS / Windows では [`demo/lima.yaml`](demo/lima.yaml) を利用してください。

## 動作概要

```mermaid
flowchart LR
  subgraph A["ノード A - veer"]
    P["インバンドプローブ<br/>(BLAKE3 認証)"] --> E["方向別メトリクス<br/>遅延 · ジッター · ロス · 帯域"]
    E --> F["署名付き LSA フラッディング"]
    F --> C["ヘッドエンド CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid · srv6-full · sr-mpls"| K[("Linux カーネル<br/>seg6 / mpls ルート<br/>+ TCX eBPF 分類器")]
  A <-. プローブ .-> B["ノード B - veer"]
  A <-. プローブ .-> R["中継 C - veer"]
```

## 計測できるものとできないもの

同期クロックがない限り、**絶対的な片道遅延は数学的に識別不能**です。**veer** はローリング下包絡ベースラインにアンカーし、アイドル時の双方向対称性を仮定します：

- **直接信頼可能**：`A→B` と `B→A` のベースラインからの変化量、同一始点/終点の経路差、有向閉路和、4 タイムスタンプ独立 RTT 照合、方向別ロス・ジッター。
- **仮定に依存**：絶対片道遅延、残余帯域推定（Color 20 ではデフォルト無効）。

数式と制約は **[docs/measurement.md](docs/measurement.md)**（英語）を参照してください。

## 既存ツールとの関係

| ツール | 主な用途 | 方向別遅延の認識 | veer との関係 |
| :--- | :--- | :--- | :--- |
| **FRR** (`pathd` / PCEP) | 総合ルーティングスイート | IGP/TE メトリック | BGP/IGP と併用し、veer が方向別制御を追加 |
| **BIRD** | BGP / OSPF / Babel | なし | 共存可能（独立プロトコル番号で経路管理） |
| **babeld** (Babel-RTT) | RTT メッシュルーティング | 往復のみ | 思想が近い。veer は方向分離 + SR を利用 |
| **VPP** | ユーザー空間 DPDK | 対象外 | veer は標準カーネルデータプレーンを利用 |
| **Cilium** | Kubernetes eBPF | 対象外 | 対象領域が異なる（クラスタ内 vs 拠点間 WAN） |
| **Tailscale / WireGuard** | 暗号化メッシュ | 到達性重視 | 補完関係（同一ホストでの共存を確認済み） |

## 主な特徴とドキュメント

- **3 つのカーネルバックエンド**：`srv6-usid`（デフォルト。5 ノードホップまでは `40 B` で SRH なし。稼働中の全ノードが Linux `6.12` LTS または `7.0` 上の `veer/v3` で `usid_max_containers = 2`（デフォルト）の場合に限り、6〜11 ホップは 2 コンテナ + 縮小 SRH の `64 B`）、`srv6-full`（128-bit SID + SRH）、`sr-mpls`（over GRE）。
- **パブリック/業務 IPv6 不要**：`srv6-usid` は IPv4 の WireGuard/GRE トンネル内にプライベート ULA SID をカプセル化します。カーネルで IPv6 を無効化（`ipv6.disable=1`）した環境では `sr-mpls` を利用できます（[クイックスタート](docs/i18n/ja/quickstart.md)参照）。
- **eBPF/TCX 分類器**：`~12 ms`・ロス `0%` のホット更新、`BPF_OBJ_GET_INFO_BY_FD` ABI 検証、テナント SRv6 注入防止（`v0.8.1` より後のバージョンでは設定駆動で fail-closed の IPv6 SID プレフィックス map。`v0.8.1` の宛先アドレスフィルタが対象とするのは 2 つの既定 SID ブロック `fd7e:7e00::/32` と `fd7e:7e0f::/32` のみ）、実験的 `End.BPF`。
- **マルチトランスポート隣接：IPv4/IPv6 デュアルスタック・Multi-WAN 自動選択（`v0.4.0`）**：各ピアに最大 4 本の WireGuard インターフェースを束ね（`[[probe.adjacencies.transports]]`、`primary-only` / `failover`（復旧後の減衰復帰付き）/ `per-direction`）、参照分離 Gauge + クロック非依存の方向別差分・参照スプライシング、ブラックホール耐性制御プレーン選択、能力ゲート付き `MsgType 9`（`PROTOCOL_VERSION = 2` 互換）、単調最小 MTU、`RTM_NEWNEXTHOP` 原子置換と `te_transport_*` / `/v1/graph.transports` 計測を Linux `6.12 LTS` / `7.0` でエンドツーエンド検証済み。
- **コントロールプレーン拡張性・オンデマンド中継・帯域見積もり（`v0.5.0+`）**：デフォルト `relay_mode = "demand"`（`relay_rho = 2`）により `PROTOCOL_VERSION = 2` 互換のままフルメッシュ LSA 中継を `d^2` から `d*(1+rho)` へ削減（`relay_mode = "blind"` で即時ロールバック可能）。非量子化ロス閾値＋指数バックオフ（`lsa_min_interval_ms = 2000`）、単調時刻ベースの Flood DB 退避（`probe.max_nodes`・`probe.flood_evict_after_s`）、`veerctl estimate` による事前帯域・系列・上限試算、およびアーカイブ済みの Linux `7.0.14` 規模ベンチマーク（`v0.7.0` 8/8 PASS：`N = 50` `13.22 MiB` / `1,066.2 kbps`、`N = 100 (d = 10)` `349.8 kbps` / `10.92 MiB`、`S-N32-demand-L0-adaptive` `222.8 kbps`、`S-N10-wg-v3-pq` `100.1 kbps` / `100%` ローテーション成功；`v0.6.0` 22/22 アーカイブ併存；[`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived)）。
- **段階的安全モード・事前診断・初期設定生成（`v0.3.0+`）**：`veerctl init`（`0600`・デフォルト `observe`・CSPRNG PSK、`wg-<peer>-<tx>` マルチトランスポート自動グループ化）、`veerctl doctor`（18 項目の読み取り専用／匿名 netns 診断、`scale_headroom`・`L16`・`fq flow_limit`・`sid_partition`・Route B `l2_mtu`・`wg_pq_psk`・Route C `l2_services` 含む）、`veerctl estimate [--wire-epoch v2|v3]`、`veerd --check-config`、`--mode observe|simulate|apply`・`/v1/l2`・`veerctl plan`（netlink/WG 書き込みファイアウォール。`v0.8.1` より後のバージョンでは、Observe/Simulate は eBPF SID map を書き込まないため、固定分類器を使う場合は事前に投入します）。
- **ネイティブ耐量子 WireGuard PSK ローテーション＆0 バイト PQ pair-MAC（`v0.7.0` オプトイン）**：純 Rust ハイブリッド `ML-KEM-768 + X25519`（`ml-kem = "=0.3.7"`、C 依存なし、`veerd` のみにリンク）。隔離 UDP `wg_pq_port = 52040` 上で `VerifiedRegistry` 認証付き M1..M4 2PC、単調 `tv_sec_frozen_135s` デッドロック回避ラダー、外部書込保護、`wg_pq_drain`、0 バイト `veer/v3/pair-mac-pq` 認証強化、実カーネル T2 検証（`PQ-1..PQ-9`・2 トランスポート耐障害・実 120 s 自然 rekey、`scripts/test-wg-pq-psk-netns.sh`、[`docs/pq-wireguard.md`](docs/pq-wireguard.md)）。`v0.8.0` に含まれる項目：任意の `wg_endpoint_write_enabled` と `wg_psk_write_enabled` で NAT エンドポイント書き込みと PSK 書き込みを個別に制御できます。未設定の場合は `wg_write_enabled` を継承します（[`docs/pq-wireguard.md`](docs/pq-wireguard.md)）。
- **`veer/v3` ノード ID・Regime A・適応プローブ（`v0.6.0+`）**：純 Rust `ed25519-compact` による Ed25519 署名（ピア別検証ダンピング付き）と X25519+BLAKE3 MAC、署名付き `registry.toml`（`SIGHUP` ホットリロード・ロールバック防止・失効即時パージ対応）と E3 混在エポック切替（実 `v0.5.0` 混在 `MX-N10` 検証済み）、`StructureLsa`/`MetricLsa` 分離（延長専用リフレッシュヒント・対象指定 CSNP 修復）、リンクステートはリモート発信元 `256` まで（`probe.max_nodes` は `2..=256`。`veer/v3` ID では `1024` までの値も読み込めるが非推奨で、LSA 容量は増えない）、Johnson SPT-DAG Flex-Algo（`N = 1000` `15.08 ms` / `1.46 MiB` は合成グラフでの計算のみのベンチマークで、サポート対象のメッシュ規模ではない。Flex NodeId を `0xCFFF` まで拡張する `ua_alloc = "local-index"` 対応）、デフォルト有効の 2 コンテナ 11 ホップ `srv6-usid`（`usid_max_containers = 2`・メッシュ全体 `CAP16_MULTI_CONTAINER` ゲート、Stage 0 9/9 PASS）、H17 適応プローブ（`N = 32` TX `-52.8%`・フラップバックオフ・任意の `probe.adaptive_active_max_k`）、専用トンネルインターフェースで大量データを運ぶリンクは基本間隔を維持（`v0.8.1` より後のバージョン）、`veerctl mesh keygen/validate/plan/render`、22/22 PASS Linux `7.0.14` アーカイブ（`N = 50` `13.39 MiB` `v3 enforce`、`N = 100 (d = 10)` `7.87 MiB` `v3 enforce`、[`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived)）。
- **厳格 MTU 枝刈り・S-BFD マルチパス反射・Route B/C L2 E-Line（`v0.6.0+`）**：ポリシー単位の `min_path_mtu`（`PolicyMtuInfeasible` / `RouteMtuBelowIpv6Min` イベント）および Flex-Algo `min_link_mtu`、Suurballe-Tarjan Color 30 と `SO_MARK` マルチパス反射・無応答中のバックアッププローブの結果を待つ切替・バックアップスロットヒステリシス（双方向直結断線でも `v0.6.0` 互換を維持）・ロス上限を大きく超えた経路を回数制限付きでホールドダウン中でも離れる `loss_constraint_escape`（`v0.8.1` より後のバージョン）、Route B L2 ガイド（[`docs/l2-route-b.md`](docs/l2-route-b.md)）、凍結済み L2 ABI v1（[`docs/l2-abi-v1.md`](docs/l2-abi-v1.md)）、およびオプトイン Route C ネイティブ SRv6 L2 E-Line（`[[l2_services]]`・`End.DX2`・follower 2PC・`CAP16_END_DX2`・`GET /v1/l2`・実カーネル T2 `scripts/test-l2-eline-netns.sh`、[`docs/l2-eline.md`](docs/l2-eline.md)）。修復にキャリアが必要な場合、TI-LFA は SID 宛てのトラフィック（Flex L3 ポリシーと Flex L2 擬似回線）を保護しません（`flex_vrf_table` 使用時は未検証）。direct-LFA の修復には影響しません。
- **実カーネル T1/T2 CI と A/B 比較基盤（`v0.3.0+`）**：Linux `6.12 LTS`（`virtme-ng` KVM）および `7.0` 上で eBPF verifier、Flex-Algo TI-LFA、WireGuard NAT、マルチトランスポート切替・ブラックホール試験、6 種の障害注入、混在エポック `MX-N4`、規模スモーク（`t2-scale-smoke`）、`veer` vs `babeld` vs 静的経路の A/B スモーク試験を自動実行。
- **極小フットプリント**：静的 `musl` `veerd ~3.12 MiB`（`x86_64`）/ `~2.47 MiB`（`aarch64`）、`veerctl ~1.72 MiB`（`x86_64`）/ `~1.41 MiB`（`aarch64`）、`veerd --rollback` によるスコープ付きロールバック。
- **ベンチマークの限界**：物理 10GbE NIC を持たないため、数値はすべて単機 `veth`／単核マイクロベンチマークです（RFC 2544 ラインレートではありません）。詳細は **[docs/benchmarks.md](docs/benchmarks.md)** と **[docs/evidence.md](docs/evidence.md)**。
- **ドキュメント**：[変更履歴（`v0.8.1`）](CHANGELOG.md) · [検証・A/B 根拠（`v0.7.0`）](docs/evidence.md) · [長期 Soak 試験手順](docs/soak-methodology.md) · [計測モデル](docs/measurement.md) · [ベンチマーク](docs/benchmarks.md) · [耐量子 WireGuard（英語）](docs/pq-wireguard.md) · [アーキテクチャ](docs/i18n/ja/architecture.md) · [クイックスタート](docs/i18n/ja/quickstart.md) · [運用ランブック](docs/i18n/ja/runbook.md) · オプション（デフォルト無効）：[`veerctl` / `te-rca`](docs/optional/te-rca.md) · [CONTRIBUTING](CONTRIBUTING.md) · [SECURITY](SECURITY.md)

## ライセンス

デュアルライセンス **`MIT OR Apache-2.0`**。設計・コードレビューには LLM を補助的に利用していますが、全数値はリポジトリ内の再現可能スクリプトと単体テストで検証済みです。クリーンルーム実装であり、AGPL コードは一切含みません。
