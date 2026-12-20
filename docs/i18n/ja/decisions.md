[English](../en/decisions.md) | [简体中文](../zh-CN/decisions.md) | [繁體中文](../zh-TW/decisions.md) | **日本語** | [한국어](../ko/decisions.md)

[README](../../../README.ja.md) に戻る | [アーキテクチャ](architecture.md) | [クイックスタート](quickstart.md) | [運用ランブック](runbook.md)

# 設計判断サマリー（ADR）

このページは **ADR-001〜ADR-005** の要点をまとめたものです。正式な全文は [`DECISIONS.md`](../../../DECISIONS.md) を参照してください。

## 設計判断インデックス

| ADR | 日付 | ステータス | 要約 |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 2026-12-19 | 承認済み | プラガブルバックエンド（`srv6-usid`、`srv6-full`、`sr-mpls`）、インバンド LSA フラッディング + ヘッドエンドローカル CSPF、私網 DRG は平文 GRE 優先、`veth` 分離（`nf_hooks_lwtunnel = 0`）、クリーンルーム `MIT OR Apache-2.0`。 |
| **ADR-002** | 2026-12-20 | 承認済み | 純 Rust 直接 `AF_NETLINK` と自前 CSPF（`rtnetlink`／`petgraph` 置き換え）、未割り当て `proto 199`（`186` から移行）、切り替え時間契約（最適化 `≤ 25 s`、障害 `< 1 s`／`< 300 ms`）、2PC と `--rollback` の必須化。 |
| **ADR-003** | 2026-12-20 | 承認済み | 標準 uAPI C eBPF（`clang 19`）+ 純 Rust `SYS_bpf`（`BPF_OBJ_GET_INFO_BY_FD` ABI 検証付き）、実験的 `End.BPF`（`END_T table=254`、`BPF_REDIRECT`）、Color 30 S-BFD（`20 ms / 80 ms`）、Multi-VRF、サービスチェイン、テナント分離。 |
| **ADR-004** | 2026-12-20 | 承認済み | プロジェクト・リポジトリ名を `sr-asymmetric-te` から **`veer`** に改名。7 日間ソーク中の互換性とメトリクス継続性のため Stage 1〜4 の既存 crate／バイナリ／KDF／可観測性識別子は維持します。 |
| **ADR-005** | 2026-12-20 | 承認済み | 2 層 R430 64 B ベンチマーク手法（閉ループ `pktgen + veth` と純シングルコア CPU 上限を分離し、物理 RFC 2544 を標榜しない）、読み取り専用 LLM RCA（`crates/te-rca`）、デフォルト無効の境界付き書き込みガードレール（`policy_guard.rs`）。 |

## 主なトレードオフ

### ADR-001：プラガブルデータプレーンとライセンス

- **バックエンド選定**：`srv6-usid`（デフォルト、固定 `40 B`、SRH なし）はクラウド上の Routing Header リスクを回避します。`srv6-full` は 128-bit SID リストと `service_chain_sids` に対応し、`sr-mpls` は MPLS-over-GRE 対応経路向けです。
- **アンダーレイ**：OCI DRG 私網区間ではジャンボ MTU（`8976`）を保つため平文 GRE を優先し、パブリック WAN 区間ではカーネル `wireguard.ko`（ポート帯 `51900+`）を使用します。
- **ライセンス**：純粋なクリーンルーム `MIT OR Apache-2.0` とし、`zebra-rs`・`cradle-rs`・`swgp-go` からは概念のみを参照して AGPL コードはコピーしません。

### ADR-002：最小依存と切り替え時間契約

- **フットプリント**：`rtnetlink`・`petgraph`・`hyper`・`nix` を外したことで、静的 `musl` の `te-agent` は `1.245 MB`（`x86_64`）／`1.057 MB`（`aarch64`）、実運用 RSS は `1.39–1.62 MB`（目標 `8–15 MB`、上限 `30 MB`）です。
- **プロトコル番号**：Debian／Proxmox の `/usr/share/iproute2/rt_protos` が `186` を `bgp` に割り当てているため、本番では未割り当ての `199` を採用しました。
- **安全性**：2PC により、netlink 適用と読み戻し検証がともに成功した後にのみ現行経路とホールドダウンカウンタを更新します。

### ADR-003：純 Rust eBPF 制御プレーンと S-BFD

- **eBPF ABI**：システム `clang` で uAPI C バイトコードをコンパイルすることで `aya` nightly 依存を排除し、`BPF_OBJ_GET_INFO_BY_FD` で map 形状ドリフトによるメモリ破損を防ぎます。
- **Color 30 S-BFD**：`vrf-c10` 内で `fast_probe_src` と `fast_probe_reflector_ip` を明示バインドして `ENETUNREACH` を解消し、サイレント E2E ブラックホールで `p95 = 280.51 ms` のフェイルオーバーを達成しました。

### ADR-004：ソーク安全な改名境界

- **将来の予約名**：`veerd`・`veerctl`・`veer-net`・`veer-te`・`veer-sr`。
- **ソーク期間中に維持する識別子**：`te-agent`、`te-probe`、`te-ebpf-ctl`、KDF ドメイン文字列（`"sr-asymmetric-te sbfd v1"`、`"sr-asymmetric-te/v2/node-auth-key"`）、`app="sr-asymmetric-te"`、`job="sr-asymmetric-te"`、`/usr/local/lib/sr-asymmetric-te/`。

### ADR-005：誠実なベンチマークと AI 運用ガードレール

- **ベンチマーク分離**：検証サーバーに物理 10GbE NIC がないため、閉ループ `pktgen + veth` と純 CPU 上限（`BPF_PROG_TEST_RUN`／VPP `26.06-release` `pg0`）を分離して報告し、物理 RFC 2544 NDR／PDR とは主張しません。VPP は `vpp.service` と `dpdk_plugin.so` を無効化した隔離検証機のみでオンデマンド実行します。Stage 5.1 の実測では VPP `pg0` が `15.04 / 8.86 / 8.30 Mpps`（フルベクトルグラフ）、XDP マイクロベンチが `30.93 / 17.24* / 29.57 Mpps`（`Instant` 計測、`data_out_verified=true`、Mythos 再レビュー：`PASS WITH MINOR NOTES`）でした。
- **読み取り専用 RCA と境界付き書き込み**：`te-rca` の分析経路は書き込み権限ゼロです。`PolicyGuard` はデフォルト `agent_write_enabled = false` で、有効化時はループバック待受・`≥ 32 B` Bearer 認証・数値境界・使い捨て BLAKE3 `dry_run_token` による 2 段階コミットを強制します。

## ステージ報告書・独立レビュー一覧

| ステージ | 報告書原文 | 独立レビュー原文 |
| :--- | :--- | :--- |
| **Stage 0** | [`docs/stage0-matrix.md`](../../stage0-matrix.md) | [`stage0-mythos-review.md`](../../reviews/stage0-mythos-review.md) |
| **Stage 1** | [`docs/stage1-telemetry.md`](../../stage1-telemetry.md) | [`stage1-mythos-review.md`](../../reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | [`docs/stage2-control-plane.md`](../../stage2-control-plane.md) | [`stage2-mythos-review.md`](../../reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | [`docs/stage3-ebpf.md`](../../stage3-ebpf.md) | [`stage3-mythos-review.md`](../../reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | [`docs/stage4-hardening-and-chaos.md`](../../stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](../../reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | [`docs/stage5-benchmark-and-ai-agent.md`](../../stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](../../reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](../../reviews/stage5.1-mythos-review.md) |
