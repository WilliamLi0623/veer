[English](../en/runbook.md) | [简体中文](../zh-CN/runbook.md) | [繁體中文](../zh-TW/runbook.md) | **日本語** | [한국어](../ko/runbook.md)

[README](../../../README.ja.md) に戻る | [アーキテクチャ](architecture.md) | [クイックスタート](quickstart.md)

# 運用ランブックとアトミックロールバック

本ランブックでは、`veer` のデプロイ、ヘルスチェック、アラート対応、アトミックロールバック、および 定常運用試験の日次確認手順を説明します。

> [!NOTE]
> **v0.1 互換境界：** 既存の crate／バイナリ名（`veerd`、`veer-probe`、`veerctl ebpf`、`veerctl`）は v0.2 移行まで維持されます。KDF ドメイン文字列、eBPF パス（`/usr/local/lib/veer/`、`/usr/lib/veer/`）、Prometheus job（`job="veer"`）、VictoriaLogs ラベル（`app="veer"`）は `veer` に統一済みです。

## 1. 分離境界

すべての転送・プローブ・eBPF 分類器・SRv6／SR-MPLS ルートは、隔離された `netns: srv6-lab` 内で動作し（必要に応じてテストクライアント `srv6-client` およびサービスチェイン `srv6-sc` を使用）、未割り当てプロトコル `proto 199` を利用します。

- **変更禁止**：existing host routing namespaces、Tailscale、物理 NIC、`net.netfilter.nf_hooks_lwtunnel`（`0` を維持）。
- **`ebpf/experimental/te_wg_obfs_proto.bpf.o` のアタッチ禁止**：アーカイブ済みの実験用難読化プロトタイプを物理 NIC や本番 WireGuard ポートへアタッチしないでください。
- **`agent_write_enabled = false` を維持**：本番v0.1ノードは厳格な読み取り専用のままにします。境界付き書き込みは一時的なループバック検証インスタンスのみで有効化してください。

## 2. デプロイとローリングアップグレード

ローリングアップグレード順序：**`egress / transit → headend`**（アトミック置換前に `/usr/local/bin/veerd.prev` を保存してください）。

1. 静的 `musl` バイナリをクロスコンパイルします：
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
   cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
   ```
2. `clang` と `libbpf-dev` が入ったホストで eBPF オブジェクトをビルドします：
   ```bash
   make -C ebpf clean all
   ```
3. バイナリをアトミック置換し、`veerd` を再起動します：
   ```bash
   install -m 755 veerd.new /usr/local/bin/veerd.new
   cp -a /usr/local/bin/veerd /usr/local/bin/veerd.prev
   mv -f /usr/local/bin/veerd.new /usr/local/bin/veerd
   # *.bpf.o を /usr/local/lib/veer/ にコピー
   ./scripts/ebpf/setup-client-veth.sh <role>
   ./scripts/ebpf/attach-ebpf.sh <role> /usr/local/lib/veer
   systemctl daemon-reload && systemctl restart veerd
   ```
   任意の WAN 優先制御：`./scripts/chaos/apply-qos-prio.sh <role> apply`。

**`v0.7.0` へのダウングレード：**設定に `wg_endpoint_write_enabled` または `wg_psk_write_enabled` がある場合、キーを削除するだけでは不十分で、書き込み権限が広がることがあります。先に[ダウングレード手順（英語）](../../runbook.md#downgrading-from-v080-to-v070)に従ってください。

## 3. ヘルスチェック

```bash
systemctl is-active veerd
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
```

コミット済みポリシー切替では、固定カーディナリティの `te_policy_switch_install_seconds` と `te_policy_switch_detection_seconds` ヒストグラムを公開します。`/v1/events` と VictoriaLogs の切替レコードには `install_ms`、`detection_ms`、S-BFD フェイルオーバーでは `primary_replies_during_evidence_wait` が含まれます。無音後に再び応答したピアは `INFO S-BFD peer <id> heard again after silence` を記録します。

```sh
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. アラートプレイブック（疲労防止の 3 ルール）

アラート定義は [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml) にあります。

| アラート | 発火条件 | 対応手順 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` が `0m` 継続 | 全 PoP の `chronyc tracking`、`te_node_clock_potential_ms`、`/v1/graph.json` の閉路誤差を確認します。現行経路が健全な間、エージェントは fail-static を維持します。 |
| **`SrTePolicyDesyncOrAgentDown`** | `te_policy_dataplane_in_sync == 0` または `up{job="veer"} == 0` が `1m` 継続 | `journalctl -u veerd -n 50`、`te_dataplane_verify_errors_total`、`ip -n srv6-lab -br link` を確認します。`verify_errors` が増加する場合は `veerd.prev` への切り戻しまたは `--rollback` を実行します。`degraded == 1` は通知されないため、ダッシュボードで確認してください。 |
| **`SrTeAgentHighRssOrRestart`** | `te_process_rss_bytes > 8 MiB` または `changes(te_start_time_seconds[1h]) > 0` が `2m` 継続 | `te_event_ship_drops_total`、ポリシー数、cgroup の `memory.peak`/`oom_kill`、`oif_stats` エントリ数（`bpftool map show`）を確認します。`veerd` を再起動しても投入済みの `proto 199` ルートは維持されます。`te_sbfd_primary_failed == 1` の場合は、再起動の前に第 8 節の S-BFD の既知の問題を確認してください。 |

## 5. アトミックロールバック

ロールバックはホストルート、existing host routing namespaces、Tailscale に一切影響しません。経路・L2 map・トンネルポリシー・WireGuard エンドポイントのいずれかの処理が失敗すると、`--rollback` は非ゼロで終了します。

`--rollback` は、設定済みのプロトコル番号（`route_proto` と、各 `[[flex_algos]]` エントリの `route_proto`）のいずれかを持つ経路・ルール・nexthop を削除します。独自のスクリプトが追加したものも対象です。`veerd` が再び Apply モードで動作すると、自身が管理する項目を戻します（`usid_prefix` と `full_prefix` の `blackhole` 保護経路、`/32`、metric 4096 を含む）。それ以外は戻しません。さらに Apply モードでは、これらの番号を持つ管理外の経路・ルール・nexthop を削除することがあります。ローカルの `End` や `End.DT46` SID 経路など独自の項目には、これらのどれとも異なるプロトコル番号を使ってください。

```bash
# 1) エージェント停止
systemctl stop veerd
# 2) proto 199 の全ルート（IPv4/IPv6/MPLS）とポリシールールを削除
/usr/local/bin/veerd --config /etc/veer/veerd.toml --rollback
# 3) TCX / End.BPF フックをデタッチし残存ゼロを確認
./scripts/ebpf/teardown-ebpf.sh <role>
# 4) 任意：QoS qdisc を削除
./scripts/chaos/apply-qos-prio.sh <role> clear
# 5) 任意：クライアント veth、vrf-c20、vrf-sc を削除
./scripts/ebpf/teardown-client-veth.sh <role>
```

`proto 199` の残存がゼロであることを確認します：

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 期待値 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 期待値 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 期待値 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 期待値 0
```

## 6. 日次ヘルス監査

v0.1 期間中はカオススクリプトの実行や `veerd` の再起動を行わず、読み取り専用で毎日確認します。

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak veerd
cat /sys/fs/cgroup/system.slice/veerd.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF ホットルール操作

```bash
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf lpm-del --prefix 10.97.4.2/32
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

`attach-ebpf.sh` が分類器を切り替えると、新しい map と既定ルールで動作します。その後の任意の `End.BPF` ステップが失敗した場合も同じです。`flow-set`、`lpm-set`、`dscp-set`、`sid-sync`、`init-defaults` で設定した内容は失われるため、設定し直してください（`EXTRA_FLOW_RULE="<dst> <proto> <dport> <color>"` でフロールールを 1 件だけ引き継げます。`ebpf_pin_dir` を設定した Apply モードでは、SID プレフィックスは `veerd` が自動で設定します）。プローブと S-BFD のポートが `52010` と `52030` でない場合は、実行のたびに `PROBE_PORT` と `SBFD_PORT` を渡してください。分類器が保護するのは渡されたポートだけです。ingress で切り替えるのは `veth-te` のみです。別のデバイスに自分でアタッチした分類器は古いプログラムと古い map のままなので、そのデバイスで `${PIN_ROOT}/progs/te_tc_classify_eth` に置き換えてください（`PIN_ROOT` の既定値は `/sys/fs/bpf/te_stage3`）。`bpftool` は `nsenter --net=/run/netns/<ns>` 経由で実行します。この作業は、`bpftool net show` でそのフックのプログラムが古い分類器だけであることを確認できた場合に限ってください。分類器はチェーンを終端し、`bpftool net detach` は最後のプログラムを外すためです。`bpftool` が `prepend` に対応していれば、それで新しいプログラムをアタッチしてから古いものを外します。対応していなければ先に外すことになり、その間のパケットは分類もフィルターもされません。

## 8. よくある障害パターン

- **設定変更後に S-BFD `primary_up=0`**：`fast_probe_src`（送信側 overlay IP）と `fast_probe_reflector_ip`（対向の `fast_probe_dst`）の両方が `vrf-c10` 内に設定され、復路ポリシールールが `from <reflector_ip> to <src_ip>` に一致していることを確認してください。
- **テナント自身の GRE や IPIP などのトンネルが通らない**（`v0.8.1` より後のバージョン）：テナントのトンネルパケットは既定で破棄されます。`tenant_tunnels = "drop-local"`（`ebpf_pin_dir` と Apply モードが必要）を設定して `veerd` を再起動すると、このノード、隣接ノードの設定済みトランスポートまたは MPLS ゲートウェイアドレス、マルチキャスト、ブロードキャスト、`0.0.0.0` 宛てのものだけを破棄します。
- **`veerctl ebpf` または `te_ebpf_read_errors_total` で BPF ABI 不一致**：`.bpf.o` とユーザースペースバイナリのバージョンがずれています。一致する `.bpf.o` で `attach-ebpf.sh` を再実行してください。`v0.8.1` より後のバージョンでは、`te_ebpf_sid_filter_degraded` は SID フィルターが設定済みプレフィックスを保持していない間、または `tenant_tunnels` が適用されていない間 1 になります（`ebpf_pin_dir` を設定したノードのみ。全モードで 5 秒ごとに確認。Observe と Simulate は修復しません）。
- **クライアント netns からの `DF=1` TCP が停滞**：クライアントのデフォルトルート MTU が SRv6-uSID-over-WG 内側 MTU（`1380`）に制限されていることを確認してください。
- **境界付き書き込み API 有効時に起動拒否**：`agent_write_enabled = true` の場合、`metrics_bind` がループバックアドレスであり、`api_write_token` が 32 バイト以上であることを確認してください。
- **`WARN S-BFD failover to node <id> failed to install: apply errors N, verify errors M; retrying`**：ルートの投入または読み戻し確認に失敗しています。主経路が無応答の間、`veerd` は主タイムアウトの 2 倍から `max(1 s, 主タイムアウトの 2 倍)` までバックオフしながら再試行し、投入の失敗が続く間、ログはセッションごとに最大 10 s に 1 回です。ルートテーブルと予備経路の最初のホップのインターフェースを確認してください。
- **新しい動作（`v0.8.1` 以降）**：S-BFD の月間送信量の計算値はメッシュ規模で割らなくなったため大きくなり、`--monthly-quota-gb` の警告が新たに出る場合があります。詳細は[メイン runbook](../../runbook.md)を参照してください。
- **新しい動作（`v0.8.2` より後のバージョン）**：2 s 以上応答のない経路は S-BFD が 5 間隔に 1 回だけプローブします。`max_loss_ratio` を大きく超えた経路のポリシーはホールドダウン中でも離れることがあります（`loss_constraint_escape`）。詳細は[メイン runbook](../../runbook.md)を参照してください。
- **既知の問題：Color 30 のトラフィックが不通の経路に残る場合がある**：S-BFD に一度も応答しなかった経路（投入時点で不通）は約 4 s で切り替わるようになりました（イベント `sbfd_never_armed_failover`）。ただし、バックアッププローブが上がっていて、相手側の通常の経路経由で応答を受けている場合に限ります。その戻り経路も壊れていると切り替わりません。例：両端が双方向とも不通の経路に直接起動した場合、相手側の戻り経路が壊れたままの場合（`v0.7.0` の相手など）。切り替え中に再起動した `veerd` は、新しい主経路が応答するか不通と判定されるまでカーネルの経路を維持します。条件は、その経路が新しいバックアップ経路であり、相手が保持時間内に応答することです（既定のタイマーで 6 s、起動後最長 14 s）。それ以外の場合、片側だけの再起動では約 4 s のあいだ不通の経路に戻り、両端の再起動では不通の経路に残ることがあります。`v0.7.0` は一度も応答しない経路を切り替えません。同一ポリシーで `te_sbfd_primary_up == 0`、`te_sbfd_backup_up == 1`、`te_policy_using_backup == 0` が 30 s を超えて続く場合にアラートし、有効なホップを確認してください（`GET /v1/paths`。ヒステリシスが第三の正常な経路を保持している場合も一致します）。緩和策：障害が直るまで、どちらかの端でアンダーレイリンクを down にします（`ip -n <netns> link set dev <iface> down`）。`te_sbfd_primary_failed == 1` の間は、`veerd` の再起動やアップグレードの前にこれを実施してください。再起動だけでは解決しません。長距離やジッタの大きいリンクでは `fast_probe_timeout_ms` を大きくすると、この状態になる頻度が下がります。
- **短い無応答のあと、Color 30 の S-BFD が正常な主経路を切り替える場合がまだある（`v0.7.0` よりまれ）**：`v0.8.1` 以降、切り替えは、主経路の無応答中に送ったバックアップのプローブが応答されるかタイムアウトするまで保留され、それらもすべて失われていれば取りやめます（`te_sbfd_shared_silence_total` に計上）。両経路が同時に無応答だった間にバックアップのプローブが 1 つも送られていないと、誤った切り替えがまだ起こりえます。既定のタイマーでは、バックアップのプローブは約 100 ms ごとです。バックアップ経路は機能し、主経路は 10 s 間途切れなく応答すると再び選択の対象になります。`fast_probe_timeout_ms` を 200 ms、またはアンダーレイで生じる無応答時間より大きくすると、ほとんど起こらなくなります。その分、実際の障害での切り替えは遅くなり、バックアップのタイムアウトも大きくなります（主タイムアウトの 3 倍が既定の 300 ms を超えると、その値になります）。[メイン runbook](../../runbook.md) の "Other limits of Color 30 S-BFD" を参照してください。
- **`probe.probe_interval_ms` は全ノードで同じ値にする必要があります**（既定 100、起動時にのみ読み込み）。ノードは相手の無応答を自分の間隔で判定するため、値が異なる 2 ノードの一方（`veer/v2` では値が短い側）が正常なリンクを不通と判定することがあります。変更中の不一致は、どの再起動順でも避けられません。[メイン runbook](../../runbook.md) の "Changing `probe_interval_ms`" を参照してください。
- **`fast_probe_timeout_ms` の既定値は 80 ms です**：ヘッドエンドで 200 に上げると、両経路の短い無応答による誤った切り替えはまれになりますが、プライマリのタイムアウトが 120 ms 長くなるため、実際の障害の検出は最大でその分遅くなります（その `veerd` を再起動）。
- **「一度も応答なし」の判定には前提があります**：相手が 2 つの S-BFD スロットのマークなし応答を同じ経路で返すこと（ECMP やポートベースのポリシールーティングがないこと）と、主経路のプローブテーブルの fwmark だけに一致するローカルフィルタがないことです。満たされないと、正常に届く主経路が切り替えられることがあります。使える経路で `sbfd_never_armed_failover` が出たら両方を確認してください。
- **Color 30 のプローブスロットは、ルート投入より先に移る場合があります**（初回投入、確定済み経路の消失、強制離脱のとき）。投入が失敗し続けると、スロットはカーネルのルートとは別の経路を監視している場合があります。その `te_sbfd_*` の値を投入済みルートの状態として読まず、カーネルのルート自体を確認してください。`te_policy_dataplane_in_sync`、`te_dataplane_apply_errors_total`、`te_dataplane_verify_errors_total` を確認し、netlink のエラーを直してください。
