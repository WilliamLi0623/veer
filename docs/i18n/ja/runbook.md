[English](../en/runbook.md) | [简体中文](../zh-CN/runbook.md) | [繁體中文](../zh-TW/runbook.md) | **日本語** | [한국어](../ko/runbook.md)

[README](../../../README.ja.md) に戻る | [アーキテクチャ](architecture.md) | [クイックスタート](quickstart.md) | [設計判断](decisions.md)

# 運用ランブックとアトミックロールバック

本ランブックでは、`veer` のデプロイ、ヘルスチェック、アラート対応、アトミックロールバック、および 7 日間ソーク試験の日次確認手順を説明します。

> [!NOTE]
> **ADR-004**（ソーク安全互換境界）に基づき、Stage 1〜4 の既存 crate／バイナリ名（`te-agent`、`te-ebpf-ctl`）、パス（`/usr/local/lib/sr-asymmetric-te/`）、KDF ドメイン文字列、Prometheus job（`job="sr-asymmetric-te"`）、VictoriaLogs ラベル（`app="sr-asymmetric-te"`）は、ソーク完了後の v0.2 移行まで維持されます。

## 1. 分離境界

すべての転送・プローブ・eBPF 分類器・SRv6／SR-MPLS ルートは、隔離された `netns: srv6-lab` 内で動作し（必要に応じてテストクライアント `srv6-client` およびサービスチェイン `srv6-sc` を使用）、未割り当てプロトコル `proto 199` を利用します。

- **変更禁止**：`netns: prod-net`、Tailscale、物理 NIC、`net.netfilter.nf_hooks_lwtunnel`（`0` を維持）。
- **`te_wg_obfs_proto.bpf.o` のアタッチ禁止**：難読化プロトタイプを物理 NIC や本番 WireGuard ポートへアタッチしないでください。
- **`agent_write_enabled = false` を維持**：本番ソークノードは厳格な読み取り専用のままにします。境界付き書き込みは一時的なループバック検証インスタンスのみで有効化してください。

## 2. デプロイとローリングアップグレード

ローリングアップグレード順序：**`KIX → TYO → SJC → WAT`**（アトミック置換前に `/usr/local/bin/te-agent.prev` を保存してください）。

1. 静的 `musl` バイナリをクロスコンパイルします：
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
   cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
   ```
2. `clang` と `libbpf-dev` が入ったホストで eBPF オブジェクトをビルドします：
   ```bash
   make -C ebpf clean all
   ```
3. バイナリをアトミック置換し、`te-agent` を再起動します：
   ```bash
   install -m 755 te-agent.new /usr/local/bin/te-agent.new
   cp -a /usr/local/bin/te-agent /usr/local/bin/te-agent.prev
   mv -f /usr/local/bin/te-agent.new /usr/local/bin/te-agent
   # *.bpf.o を /usr/local/lib/sr-asymmetric-te/ にコピー
   /usr/local/share/sr-asymmetric-te/stage3/setup-client-veth.sh <role>
   /usr/local/share/sr-asymmetric-te/stage3/attach-ebpf.sh <role> /usr/local/lib/sr-asymmetric-te
   systemctl daemon-reload && systemctl restart te-agent
   ```
   任意の WAN 優先制御：`/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> apply`。

## 3. ヘルスチェック

```bash
systemctl is-active te-agent
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. アラートプレイブック（疲労防止の 3 ルール）

アラート定義は [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml) にあります。

| アラート | 発火条件 | 対応手順 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` が `2m` 継続 | 全 PoP の `chronyc tracking`、`te_node_clock_potential_ms`、`/v1/graph.json` の閉路誤差を確認します。現行経路が健全な間、エージェントは fail-static を維持します。 |
| **`SrTePolicyNoPathOrDesync`** | `in_sync == 0` または `degraded == 1` が `1m` 継続 | `journalctl -u te-agent -n 50`、`te_dataplane_verify_errors_total`、`ip -n srv6-lab -br link` を確認します。`verify_errors` が増加する場合は `te-agent.prev` への切り戻しまたは `--rollback` を実行します。 |
| **`SrTeAgentHighRss`** | `te_process_rss_bytes > 24 MiB` が `5m` 継続 | `te_event_ship_drops_total`、ポリシー数、`oif_stats` エントリ数（`bpftool map show`）を確認します。`te-agent` は安全に再起動でき、投入済みの `proto 199` ルートは維持されます。 |

## 5. アトミックロールバック

ロールバックはホストルート、`netns: prod-net`、Tailscale に一切影響しません。

```bash
# 1) エージェント停止
systemctl stop te-agent
# 2) proto 199 の全ルート（IPv4/IPv6/MPLS）とポリシールールを削除
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
# 3) TCX / End.BPF フックをデタッチし残存ゼロを確認
/usr/local/share/sr-asymmetric-te/stage3/teardown-ebpf.sh <role>
# 4) 任意：Stage 4 QoS qdisc を削除
/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> clear
# 5) 任意：クライアント veth、vrf-c20、vrf-sc を削除
/usr/local/share/sr-asymmetric-te/stage3/teardown-client-veth.sh <role>
```

`proto 199` の残存がゼロであることを確認します：

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 期待値 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 期待値 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 期待値 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 期待値 0
```

## 6. 7 日間ソーク日次監査

ソーク期間中はカオススクリプトの実行や `te-agent` の再起動を行わず、読み取り専用で毎日確認します。

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak te-agent
cat /sys/fs/cgroup/system.slice/te-agent.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF ホットルール操作

```bash
te-ebpf-ctl lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
te-ebpf-ctl lpm-del --prefix 10.97.4.2/32
te-ebpf-ctl dscp-set --dscp 46 --color 10
te-ebpf-ctl flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
te-ebpf-ctl stats --prom
```

## 8. よくある障害パターン

- **設定変更後に S-BFD `primary_up=0`**：`fast_probe_src`（送信側 overlay IP）と `fast_probe_reflector_ip`（対向の `fast_probe_dst`）の両方が `vrf-c10` 内に設定され、復路ポリシールールが `from <reflector_ip> to <src_ip>` に一致していることを確認してください。
- **`te-ebpf-ctl` または `te_ebpf_read_errors_total` で BPF ABI 不一致**：`.bpf.o` とユーザースペースバイナリのバージョンがずれています。一致する `.bpf.o` で `attach-ebpf.sh` を再実行してください。
- **クライアント netns からの `DF=1` TCP が停滞**：クライアントのデフォルトルート MTU が SRv6-uSID-over-WG 内側 MTU（`1380`）に制限されていることを確認してください。
- **境界付き書き込み API 有効時に起動拒否**：`agent_write_enabled = true` の場合、`metrics_bind` がループバックアドレスであり、`api_write_token` が 32 バイト以上であることを確認してください。
