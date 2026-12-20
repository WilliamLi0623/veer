[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **日本語** | [한국어](README.ko.md)

# veer

*（旧称 `sr-asymmetric-te`）*

プラガブルかつ軽量な純 Rust 製 Linux カーネル **非対称 Segment Routing トラフィックエンジニアリング** デーモンです（`MIT OR Apache-2.0`、クリーンルーム実装）。

認証付きインバンドプローブとゲージ固定（gauge fixing）LSA フラッディングにより、**実測の片道非対称遅延・ジッター・パケットロス・残余帯域**を計測し、ヘッドエンドローカルの 3 Color CSPF で算路したうえで、統一抽象 `trait DataplaneBackend` を通じて Linux カーネルデータプレーンへ反映します。

## 主な機能と実測フットプリント

- **3 種類のプラガブルデータプレーンバックエンド**（`trait DataplaneBackend`、CSPF と完全分離）：
  - `srv6-usid` *（デフォルト）*：SRv6 NEXT-C-SID + `encap.red` 単一キャリア（固定 `40 B` オーバーヘッド、SRH なし。`SJC↔TYO` Color 20 スループット中央値は `1789.38 Mbps` vs 素の DRG GRE `1733.78 Mbps`、`≥ 90%` を達成）。
  - `srv6-full`：フル 128-bit SID + SRH（RFC 8754 / 8986）。`service_chain_sids` サービスチェインと MTU 自動再計算に対応します。
  - `sr-mpls`：SR-MPLS over GRE（`mpls_router` / `mpls_iptunnel`）。明示的な `mpls_neighbors` とラベル検証に対応します。
- **3 つの TE Color**：
  - **Color 10 (`min-latency`)**：片道遅延に対するホップ制限付き有向 Bellman-Ford。高ロス・負閉路時のソフトフォールバックを備えます。
  - **Color 20 (`widest-path`)**：2 段階の厳密な最広経路（ボトルネック帯域を最大化し、同率時は最小遅延でタイブレーク）。
  - **Color 30 (`disjoint-pair`)**：Bhandari/Suurballe によるノードディスジョイント主・予備ペアと、**`20 ms / 80 ms` BLAKE3-MAC S-BFD キープアライブ**（サイレントな E2E ブラックホール時の切り替え `p95 = 280.51 ms`、`10 s` の復旧ホールド）。
- **eBPF データプレーン拡張（`ebpf/`、`crates/te-ebpf`）**：
  - `veth-te` TCX イングレス分類器（優先順位 `flow_rules` → `dscp_map` → `lpm_rules_v4` → デフォルト）。IPv4 フラグメント安全性とテナント SRv6／制御プレーンドロップ（`TC_ACT_SHOT`）を実装し、ホットルール更新は **`12.067 ms`（`0%` ロス）** です。純 Rust の `SYS_bpf` 呼び出し前に `BPF_OBJ_GET_INFO_BY_FD` で ABI を検証します。
  - 実験的 `End.BPF`（`SEG6_LOCAL_ACTION_END_T`、`BPF_REDIRECT`、`bpf_skb_pull_data` 不使用）、Multi-VRF（`vrf-c20`）、サービスチェイン（`vrf-sc`、`table 150`）に対応します。
- **極小の静的リソース消費**（静的 `musl`、C 依存ゼロ、`Threads=1`）：
  - `te-agent`：**`1.245 MB`**（`x86_64`）／**`1.057 MB`**（`aarch64`）、実運用 RSS **`1.39–1.62 MB`**（`MemoryHigh=24M`、`MemoryMax=30M`）。
  - `te-ebpf-ctl`：**`0.401 MB`**（`x86_64`）／**`0.358 MB`**（`aarch64`）。
  - BPF map 合計 `bytes_memlock`：**`71.6 KiB`**（`2 vCPU`）／**`233.3 KiB`**（`40 vCPU`）。
  - 4 ノード合計 Prometheus 時系列数：**`789`**（予算 `< 2000`）。帯域外 15 s スクレイプ帯域：**`30.06 kbps`**（予算 `< 100 kbps`）。
- **AI 運用とガードレール（`crates/te-rca`、`policy_guard.rs`）**：
  - **読み取り専用 RCA**：リーク除去済みの 12 件カオス評価セットで、決定論的 `heuristic` が **`12/12`**、隔離強化された `local-claude` が **`11/12`** を達成しました。
  - **境界付き書き込みガードレール**：本番デフォルトは `agent_write_enabled = false`（完全読み取り専用）です。有効化時はループバック待受、`≥ 32 B` Bearer トークン、許可リスト、数値上限・下限、2 段階 dry-run／commit を強制します（`12/12` の敵対的リクエストを完全拒否）。

## コアドキュメント

- [アーキテクチャ詳細](docs/i18n/ja/architecture.md)
- [クイックスタートと設定リファレンス](docs/i18n/ja/quickstart.md)
- [運用ランブックとアトミックロールバック](docs/i18n/ja/runbook.md)
- [設計判断サマリー（ADR-001〜ADR-005）](docs/i18n/ja/decisions.md)

## クイックビルド

```bash
# ワークスペース全体のユニットテストを実行
cargo test --workspace

# 静的 musl バイナリをクロスコンパイル
cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf -p te-rca
cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf

# eBPF オブジェクトをコンパイル
make -C ebpf

# すべての proto 199 ルートとルールをアトミックロールバック
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
```

## ステージ報告書・独立レビュー（原文アーカイブ）

| ステージ | 対象範囲 | 報告書 | 独立レビュー |
| :--- | :--- | :--- | :--- |
| **Stage 0** | ゼロコードカーネル PoC、DRG マトリクス、3 バックエンド、`seg6` MTU 補正式 | [`docs/stage0-matrix.md`](docs/stage0-matrix.md) | [`stage0-mythos-review.md`](docs/reviews/stage0-mythos-review.md) |
| **Stage 1** | `te-probe v2` 片道テレメトリ、ゲージ固定、netlink `IFLA_STATS64`、GTSM | [`docs/stage1-telemetry.md`](docs/stage1-telemetry.md) | [`stage1-mythos-review.md`](docs/reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | `te-cspf`（Suurballe、2 段階最広）、`te-dataplane`、`te-agent`、2PC、`--rollback` | [`docs/stage2-control-plane.md`](docs/stage2-control-plane.md) | [`stage2-mythos-review.md`](docs/reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | TCX eBPF、`te-ebpf`、`End.BPF`、Multi-VRF、サービスチェイン、テナント分離、S-BFD | [`docs/stage3-ebpf.md`](docs/stage3-ebpf.md) | [`stage3-mythos-review.md`](docs/reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | `/v1/geomap`、VictoriaLogs 送信、Grafana マップ、3 アラート、8 シナリオカオス試験 | [`docs/stage4-hardening-and-chaos.md`](docs/stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](docs/reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | R430 2 層カーネル／XDP／VPP `26.06` ベンチマーク（VPP `pg0`: `15.04 / 8.86 / 8.30 Mpps`、XDP マイクロベンチ: `30.93 / 17.24* / 29.57 Mpps`）、リーク除去 12 件 RCA（`heuristic 12/12`、`local-claude 11/12`）、強化ガードレール（`12/12` + 実機リプレイ／レート制限） | [`docs/stage5-benchmark-and-ai-agent.md`](docs/stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](docs/reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](docs/reviews/stage5.1-mythos-review.md) |

## 関連リソース

- **設計判断全文**：[`DECISIONS.md`](DECISIONS.md)
- **ロードマップ全文**：[`docs/architecture-and-roadmap.md`](docs/architecture-and-roadmap.md)
- **Grafana Geomap ダッシュボード**：[`deploy/grafana/sr-asymmetric-te-geomap.json`](deploy/grafana/sr-asymmetric-te-geomap.json)
- **アラートルール（疲労防止の 3 ルール）**：[`deploy/observability/te-alerts.yml`](deploy/observability/te-alerts.yml)
- **クロスディストロパッケージ（`deb` / `rpm` / `apk` / `archlinux`、`amd64`・`arm64`）**：[`packaging/nfpm.yaml`](packaging/nfpm.yaml)・[`packaging/selinux/README.md`](packaging/selinux/README.md)

## 分離とセキュリティ

すべての転送・プローブ・eBPF フック・ルートは `netns: srv6-lab` 内に厳格に隔離され、未割り当てプロトコル `proto 199` を使用します。ホストルート、`prod-net`、Tailscale、`net.netfilter.nf_hooks_lwtunnel`（`0` を維持）には一切触れません。本リポジトリには実パブリック IP・Tailscale IP・秘密鍵・PSK は一切含まれません。

## ライセンス

デュアルライセンス **`MIT OR Apache-2.0`**。`zebra-rs`・`cradle-rs`・`swgp-go` からは設計アイデアのみを参照しています（クリーンルーム実装、AGPL コードのコピーはありません）。
