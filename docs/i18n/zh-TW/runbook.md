[English](../en/runbook.md) | [简体中文](../zh-CN/runbook.md) | **繁體中文** | [日本語](../ja/runbook.md) | [한국어](../ko/runbook.md)

返回 [README](../../../README.zh-TW.md) | [系統架構](architecture.md) | [快速上手](quickstart.md) | [架構決策](decisions.md)

# 維運手冊與原子回滾

本手冊涵蓋 `veer` 的部署升級、健康檢查、告警排查、原子回滾與 7 天浸泡巡檢。

> [!NOTE]
> 依據 **ADR-004**（浸泡期相容邊界），Stage 1–4 現有 crate／執行檔名（`te-agent`、`te-ebpf-ctl`）、路徑（`/usr/local/lib/sr-asymmetric-te/`）、KDF 域分隔符、Prometheus job（`job="sr-asymmetric-te"`）與 VictoriaLogs 標籤（`app="sr-asymmetric-te"`）於 7 天浸泡期間保持不變，待浸泡結束後在 v0.2 統一遷移。

## 1. 隔離邊界

所有轉發、探針、eBPF 分類器與 SRv6／SR-MPLS 路由皆嚴格隔離於 `netns: srv6-lab` 內（依需求搭配測試用戶端 `srv6-client` 與服務鏈 `srv6-sc`），並使用未指派協定 `proto 199`。

- **嚴禁修改**：`netns: prod-net`、Tailscale、實體網卡以及 `net.netfilter.nf_hooks_lwtunnel`（必須維持為 `0`）。
- **嚴禁掛載 `te_wg_obfs_proto.bpf.o`**：混淆原型不得掛載到實體網卡或正式 WireGuard 連接埠。
- **維持 `agent_write_enabled = false`**：正式浸泡節點保持完全唯讀；僅於暫時隔離的迴環測試實例中開啟有界寫入 API。

## 2. 部署與滾動升級

滾動升級順序：**`KIX → TYO → SJC → WAT`**（原子替換前保留 `/usr/local/bin/te-agent.prev`）。

1. 交叉編譯靜態 `musl` 執行檔：
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
   cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
   ```
2. 於安裝 `clang` 與 `libbpf-dev` 的主機編譯 eBPF 目的檔：
   ```bash
   make -C ebpf clean all
   ```
3. 原子替換執行檔並重新啟動 `te-agent`：
   ```bash
   install -m 755 te-agent.new /usr/local/bin/te-agent.new
   cp -a /usr/local/bin/te-agent /usr/local/bin/te-agent.prev
   mv -f /usr/local/bin/te-agent.new /usr/local/bin/te-agent
   # 將 *.bpf.o 複製至 /usr/local/lib/sr-asymmetric-te/
   /usr/local/share/sr-asymmetric-te/stage3/setup-client-veth.sh <role>
   /usr/local/share/sr-asymmetric-te/stage3/attach-ebpf.sh <role> /usr/local/lib/sr-asymmetric-te
   systemctl daemon-reload && systemctl restart te-agent
   ```
   選用 WAN 優先權佇列：`/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> apply`。

## 3. 健康檢查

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

## 4. 告警處置手冊（3 條防疲勞告警）

告警規則定義見 [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml)。

| 告警名稱 | 觸發條件 | 處置步驟 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0` 持續 `2m` | 檢查各節點 `chronyc tracking`、檢視 `te_node_clock_potential_ms` 與 `/v1/graph.json` 閉環誤差。只要現行路徑健康，agent 會維持 fail-static。 |
| **`SrTePolicyNoPathOrDesync`** | `in_sync == 0` 或 `degraded == 1` 持續 `1m` | 檢查 `journalctl -u te-agent -n 50`、`te_dataplane_verify_errors_total` 與 `ip -n srv6-lab -br link`。若 `verify_errors` 上升，還原 `te-agent.prev` 或執行 `--rollback`。 |
| **`SrTeAgentHighRss`** | `te_process_rss_bytes > 24 MiB` 持續 `5m` | 檢查 `te_event_ship_drops_total`、原則數量與 `oif_stats` 條目數（`bpftool map show`）。可安全重新啟動 `te-agent`，已下發的 `proto 199` 轉發路由於重啟期間持續生效。 |

## 5. 原子回滾

回滾過程不影響宿主路由、`netns: prod-net` 或 Tailscale。

```bash
# 1) 停止常駐程式
systemctl stop te-agent
# 2) 清除所有 proto 199 路由（IPv4、IPv6、MPLS）與原則規則
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
# 3) 卸載並驗證 TCX / End.BPF 掛鉤歸零
/usr/local/share/sr-asymmetric-te/stage3/teardown-ebpf.sh <role>
# 4) 選用：移除 Stage 4 QoS qdisc
/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> clear
# 5) 選用：移除用戶端 veth、vrf-c20 與 vrf-sc
/usr/local/share/sr-asymmetric-te/stage3/teardown-client-veth.sh <role>
```

驗證 `proto 199` 殘留狀態歸零：

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 預期 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 預期 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 預期 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 預期 0
```

## 6. 7 天浸泡每日巡檢

浸泡期間禁止執行混沌腳本或重新啟動 `te-agent`，每日僅執行唯讀檢查：

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak te-agent
cat /sys/fs/cgroup/system.slice/te-agent.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF 熱規則操作

```bash
te-ebpf-ctl lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
te-ebpf-ctl lpm-del --prefix 10.97.4.2/32
te-ebpf-ctl dscp-set --dscp 46 --color 10
te-ebpf-ctl flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
te-ebpf-ctl stats --prom
```

## 8. 常見故障排查

- **修改組態後 S-BFD `primary_up=0`**：確認 `fast_probe_src`（傳送端 overlay IP）與 `fast_probe_reflector_ip`（對端 `fast_probe_dst`）皆已設於 `vrf-c10` 內，且回程原則規則符合 `from <reflector_ip> to <src_ip>`。
- **`te-ebpf-ctl` 或 `te_ebpf_read_errors_total` 回報 BPF ABI 不符**：`.bpf.o` 與使用者空間執行檔版本不一致，請使用相符的 `.bpf.o` 重新執行 `attach-ebpf.sh`。
- **用戶端 netns 內 `DF=1` TCP 停滯**：確認用戶端預設路由 MTU 已限制為 SRv6-uSID-over-WG 內層 MTU（`1380`）。
- **啟用有界寫入 API 後拒絕啟動**：當 `agent_write_enabled = true` 時，確認 `metrics_bind` 為迴環位址且 `api_write_token` 長度至少 `32` 位元組。
