[English](../en/runbook.md) | [简体中文](../zh-CN/runbook.md) | **繁體中文** | [日本語](../ja/runbook.md) | [한국어](../ko/runbook.md)

返回 [README](../../../README.zh-TW.md) | [系統架構](architecture.md) | [快速上手](quickstart.md)

# 維運手冊與原子回滾

本手冊涵蓋 `veer` 的部署升級、健康檢查、告警排查、原子回滾與 日常健康巡檢。

> [!NOTE]
> **v0.1 相容邊界：** 現有 crate／執行檔名（`veerd`、`veer-probe`、`veerctl ebpf`、`veerctl`）於 v0.1 期間維持不變，待 v0.2 統一遷移。KDF 域分隔符、eBPF 路徑（`/usr/local/lib/veer/`、`/usr/lib/veer/`）、Prometheus job（`job="veer"`）與 VictoriaLogs 標籤（`app="veer"`）已統一為 `veer`。

## 1. 隔離邊界

所有轉發、探針、eBPF 分類器與 SRv6／SR-MPLS 路由皆嚴格隔離於 `netns: srv6-lab` 內（依需求搭配測試用戶端 `srv6-client` 與服務鏈 `srv6-sc`），並使用未指派協定 `proto 199`。

- **嚴禁修改**：existing host routing namespaces、Tailscale、實體網卡以及 `net.netfilter.nf_hooks_lwtunnel`（必須維持為 `0`）。
- **嚴禁掛載 `ebpf/experimental/te_wg_obfs_proto.bpf.o`**：已封存的實驗性混淆原型不得掛載到實體網卡或正式 WireGuard 連接埠。
- **維持 `agent_write_enabled = false`**：正式v0.1節點保持完全唯讀；僅於暫時隔離的迴環測試實例中開啟有界寫入 API。

## 2. 部署與滾動升級

滾動升級順序：**`egress / transit → headend`**（原子替換前保留 `/usr/local/bin/veerd.prev`）。

1. 交叉編譯靜態 `musl` 執行檔：
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
   cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
   ```
2. 於安裝 `clang` 與 `libbpf-dev` 的主機編譯 eBPF 目的檔：
   ```bash
   make -C ebpf clean all
   ```
3. 原子替換執行檔並重新啟動 `veerd`：
   ```bash
   install -m 755 veerd.new /usr/local/bin/veerd.new
   cp -a /usr/local/bin/veerd /usr/local/bin/veerd.prev
   mv -f /usr/local/bin/veerd.new /usr/local/bin/veerd
   # 將 *.bpf.o 複製至 /usr/local/lib/veer/
   ./scripts/ebpf/setup-client-veth.sh <role>
   ./scripts/ebpf/attach-ebpf.sh <role> /usr/local/lib/veer
   systemctl daemon-reload && systemctl restart veerd
   ```
   選用 WAN 優先權佇列：`./scripts/chaos/apply-qos-prio.sh <role> apply`。

**降級到 `v0.7.0`：**若組態設定了 `wg_endpoint_write_enabled` 或 `wg_psk_write_enabled`，僅刪除這兩個鍵並不足夠，還可能擴大寫入權限。請先依[降級步驟（英文）](../../runbook.md#downgrading-from-v080-to-v070)操作。

## 3. 健康檢查

```bash
systemctl is-active veerd
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
```

已提交的策略切換會暴露固定基數的 `te_policy_switch_install_seconds` 與 `te_policy_switch_detection_seconds` 直方圖。`/v1/events` 與 VictoriaLogs 切換記錄包含 `install_ms`、`detection_ms`，S-BFD 故障切換還包含 `primary_replies_during_evidence_wait`。靜默對端重新回覆時會記錄 `INFO S-BFD peer <id> heard again after silence`。

```sh
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. 告警處置手冊（3 條防疲勞告警）

告警規則定義見 [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml)。

| 告警名稱 | 觸發條件 | 處置步驟 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` 持續 `0m` | 檢查各節點 `chronyc tracking`、檢視 `te_node_clock_potential_ms` 與 `/v1/graph.json` 閉環誤差。只要現行路徑健康，agent 會維持 fail-static。 |
| **`SrTePolicyDesyncOrAgentDown`** | `te_policy_dataplane_in_sync == 0` 或 `up{job="veer"} == 0` 持續 `1m` | 檢查 `journalctl -u veerd -n 50`、`te_dataplane_verify_errors_total` 與 `ip -n srv6-lab -br link`。若 `verify_errors` 上升，還原 `veerd.prev` 或執行 `--rollback`。`degraded == 1` 不告警，請在儀表板上留意。 |
| **`SrTeAgentHighRssOrRestart`** | `te_process_rss_bytes > 8 MiB` 或 `changes(te_start_time_seconds[1h]) > 0` 持續 `2m` | 檢查 `te_event_ship_drops_total`、原則數量、cgroup `memory.peak`/`oom_kill` 與 `oif_stats` 條目數（`bpftool map show`）。重新啟動 `veerd` 時已下發的 `proto 199` 路由會保留；若 `te_sbfd_primary_failed == 1`，重新啟動前請先閱讀第 8 節的 S-BFD 已知問題。 |

## 5. 原子回滾

回滾過程不影響宿主路由、existing host routing namespaces 或 Tailscale。若路由、L2 map、隧道策略或 WireGuard 端點任一步驟失敗，`--rollback` 會以非零狀態結束。

`--rollback` 會刪除帶有任一已設定協定號（`route_proto`，以及每個 `[[flex_algos]]` 項目的 `route_proto`）的路由、規則與 nexthop，包括你自己的腳本安裝的項目。`veerd` 再次以 Apply 模式執行後，會裝回自己管理的項目，包括 `usid_prefix` 與 `full_prefix` 的 `blackhole` 防護路由（`/32`，metric 4096）。其他項目不會裝回；在 Apply 模式下，它還可能刪除帶有這些協定號但不歸它管理的路由、規則與 nexthop。你自己的項目（例如本地 `End`、`End.DT46` SID 路由）請使用與上述都不同的協定號。

```bash
# 1) 停止常駐程式
systemctl stop veerd
# 2) 清除所有 proto 199 路由（IPv4、IPv6、MPLS）與原則規則
/usr/local/bin/veerd --config /etc/veer/veerd.toml --rollback
# 3) 卸載並驗證 TCX / End.BPF 掛鉤歸零
./scripts/ebpf/teardown-ebpf.sh <role>
# 4) 選用：移除 QoS qdisc
./scripts/chaos/apply-qos-prio.sh <role> clear
# 5) 選用：移除用戶端 veth、vrf-c20 與 vrf-sc
./scripts/ebpf/teardown-client-veth.sh <role>
```

驗證 `proto 199` 殘留狀態歸零：

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 預期 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 預期 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 預期 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 預期 0
```

## 6. 日常稳定运行每日巡檢

v0.1 期間禁止執行混沌腳本或重新啟動 `veerd`，每日僅執行唯讀檢查：

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak veerd
cat /sys/fs/cgroup/system.slice/veerd.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF 熱規則操作

```bash
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf lpm-del --prefix 10.97.4.2/32
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

`attach-ebpf.sh` 切換分類器後，使用的是新的 map 與預設規則，即使隨後的選用 `End.BPF` 步驟失敗也是如此。以 `flow-set`、`lpm-set`、`dscp-set`、`sid-sync` 或 `init-defaults` 設定的內容會遺失，需要重新設定（`EXTRA_FLOW_RULE="<dst> <proto> <dport> <color>"` 可帶上一條流規則；在 Apply 模式下且設定了 `ebpf_pin_dir` 時，SID 前綴由 `veerd` 自動填入）。如果探測埠與 S-BFD 埠不是 `52010` 與 `52030`，每次執行都要傳入 `PROBE_PORT` 與 `SBFD_PORT`：分類器只保護傳給它的埠。入方向上，腳本只切換 `veth-te`。你自行掛到其他裝置上的分類器仍是舊程式與舊 map：請在該裝置上換成 `${PIN_ROOT}/progs/te_tc_classify_eth`（`PIN_ROOT` 預設為 `/sys/fs/bpf/te_stage3`），並透過 `nsenter --net=/run/netns/<ns>` 執行 `bpftool`。僅當 `bpftool net show` 顯示舊分類器是該掛載點上唯一的程式時才這樣做：分類器會終止程式鏈，而 `bpftool net detach` 移除的是最後一個程式。如果你的 `bpftool` 支援 `prepend`，先用它掛上新程式，再卸載舊程式；否則只能先卸載，其間的封包不會被分類與過濾。

## 8. 常見故障排查

- **修改組態後 S-BFD `primary_up=0`**：確認 `fast_probe_src`（傳送端 overlay IP）與 `fast_probe_reflector_ip`（對端 `fast_probe_dst`）皆已設於 `vrf-c10` 內，且回程原則規則符合 `from <reflector_ip> to <src_ip>`。
- **租戶自己的 GRE、IPIP 等隧道不通**（`v0.8.1` 之後的版本）：租戶的隧道封包預設丟棄。設定 `tenant_tunnels = "drop-local"`（需要 `ebpf_pin_dir` 與 Apply 模式）並重新啟動 `veerd` 後，只丟棄送往本節點、鄰居已設定的傳輸或 MPLS 閘道位址、群播、廣播或 `0.0.0.0` 的。
- **`veerctl ebpf` 或 `te_ebpf_read_errors_total` 回報 BPF ABI 不符**：`.bpf.o` 與使用者空間執行檔版本不一致，請使用相符的 `.bpf.o` 重新執行 `attach-ebpf.sh`。`v0.8.1` 之後的版本中，`te_ebpf_sid_filter_degraded` 在 SID 過濾器與配置的前綴不一致，或 `tenant_tunnels` 未生效時為 1（僅限設定了 `ebpf_pin_dir` 的節點；所有模式每 5 秒檢查一次；Observe 與 Simulate 不會修復）。
- **用戶端 netns 內 `DF=1` TCP 停滯**：確認用戶端預設路由 MTU 已限制為 SRv6-uSID-over-WG 內層 MTU（`1380`）。
- **啟用有界寫入 API 後拒絕啟動**：當 `agent_write_enabled = true` 時，確認 `metrics_bind` 為迴環位址且 `api_write_token` 長度至少 `32` 位元組。
- **`WARN S-BFD failover to node <id> failed to install: apply errors N, verify errors M; retrying`**：路由下發或回讀驗證失敗。只要主路徑仍無回覆，`veerd` 就持續重試，退避從主逾時的 2 倍起，上限為 `max(1 s, 主逾時的 2 倍)`，安裝持續失敗期間每個工作階段最多每 10 s 記錄一次。請檢查路由表以及備援路徑第一跳的介面。
- **新行為（自 `v0.8.1` 起）**：S-BFD 的每月傳送量估算不再除以網格規模，計算值更高，`--monthly-quota-gb` 警告可能新觸發。詳見[主 runbook](../../runbook.md)。
- **新行為（`v0.8.2` 之後的版本）**：超過 2 s 未回覆的路徑，S-BFD 改為每 5 個間隔探測一次；丟包遠超 `max_loss_ratio` 的原則可提前跳出保持期（`loss_constraint_escape`）。詳見[主 runbook](../../runbook.md)。
- **已知問題：Color 30 流量仍可能停留在已失效路徑上**：從未回覆過 S-BFD 的路徑（安裝時就已失效）現在會在約 4 s 後切換（事件 `sbfd_never_armed_failover`），但前提是備援探測在線且能經對端的一般路由收到回覆。若這條回程路由同樣中斷，則不會切換：兩端啟動時直接落到一條雙向都失效的路徑上；或對端回程路由持續中斷（例如 `v0.7.0` 對端）。在切換期間重新啟動時，`veerd` 會保留核心中的原路由，直到新的主路徑回覆或被判定失效；前提是該路由正是新的備援路徑，且對端在保持期內回覆（預設計時器下 6 s，最晚為啟動後 14 s）。否則僅一端重新啟動時流量會回到故障路徑約 4 s，兩端同時重新啟動時可能一直停留在故障路徑上。`v0.7.0` 對任何從未回覆的路徑都不會切換。當同一策略同時出現 `te_sbfd_primary_up == 0`、`te_sbfd_backup_up == 1` 與 `te_policy_using_backup == 0` 超過 30 s 時告警，並確認目前生效的跳點（`GET /v1/paths`；遲滯保持第三條健康路徑時也會符合）。緩解措施：在任一端將故障的 underlay 鏈路設為 down（`ip -n <netns> link set dev <iface> down`），直到故障修復。當 `te_sbfd_primary_failed == 1` 時，請在重新啟動或升級 `veerd` 之前執行；僅重新啟動無法解決問題。在長距離或抖動大的鏈路上，調高 `fast_probe_timeout_ms` 可減少進入該狀態的次數。
- **短暫靜默後，Color 30 S-BFD 仍可能把健康的主路徑切走，但比 `v0.7.0` 少見**：從 `v0.8.1` 起，切換會先等主路徑靜默期間送出的備援探測得到回覆或逾時；如果這些備援探測也全部遺失，就放棄切換（計入 `te_sbfd_shared_silence_total`）。如果兩條路徑同時靜默的期間恰好沒有送出備援探測，仍可能誤切換：預設計時器下，備援路徑約每 100 ms 探測一次。備援路徑可正常運作，主路徑在無間斷回覆滿 10 s 後重新具備切回資格。將 `fast_probe_timeout_ms` 調高到 200 ms，或調高到超過 underlay 會產生的靜默時長，可大幅減少這種情況。代價是真實故障時切換也會延後，備援逾時也隨之增大（主逾時的 3 倍超過預設的 300 ms 後即取該值）。詳見[主 runbook](../../runbook.md) 中的 "Other limits of Color 30 S-BFD"。
- **`probe.probe_interval_ms` 在所有節點上必須相同**（預設 100，僅啟動時讀取）。節點依自己的間隔判斷對端是否靜默，因此數值不同的兩個節點中的一方（`veer/v2` 上是數值較短的一端）可能把健康鏈路判為中斷。修改期間，任何重新啟動順序都無法避免數值不一致。見[主 runbook](../../runbook.md) 中的 "Changing `probe_interval_ms`"。
- **`fast_probe_timeout_ms` 預設為 80 ms**：在某個頭端調高到 200 後，兩條路徑短暫靜默造成的誤切換會很少見，但主路徑逾時長了 120 ms，真實故障的偵測最多晚這麼多（需重新啟動該節點的 `veerd`）。
- **「從未回覆」判定依賴兩個前提**：對端把兩個 S-BFD 槽位的未標記回覆經同一條路由送回（沒有 ECMP 或依連接埠的原則路由），且本地沒有過濾規則恰好比對主探測表的 fwmark。否則，正常傳輸的主路徑也可能被切走。當可用路徑出現 `sbfd_never_armed_failover` 時，請檢查這兩點。
- **Color 30 的探測槽位可能早於路由下發而移動**（首次下發、已提交路徑消失，或被迫離開時）。若下發持續失敗，該槽位探測的可能不是核心路由所用的路徑，不要把它的 `te_sbfd_*` 值當作已下發路由的狀態，應直接查看核心路由。請檢查 `te_policy_dataplane_in_sync`、`te_dataplane_apply_errors_total` 和 `te_dataplane_verify_errors_total`，並修復 netlink 錯誤。
