[English](../en/runbook.md) | [简体中文](../zh-CN/runbook.md) | [繁體中文](../zh-TW/runbook.md) | [日本語](../ja/runbook.md) | **한국어**

[README](../../../README.ko.md)로 돌아가기 | [아키텍처](architecture.md) | [빠른 시작](quickstart.md) | [설계 결정](decisions.md)

# 운영 런북 및 원자적 롤백

이 런북은 `veer`의 배포, 상태 점검, 알림 대응, 원자적 롤백, 7일 소크 일일 감사 절차를 다룹니다.

> [!NOTE]
> **ADR-004**(소크 안전 호환성 경계)에 따라 Stage 1~4의 기존 crate/바이너리 이름(`te-agent`, `te-ebpf-ctl`), 경로(`/usr/local/lib/sr-asymmetric-te/`), KDF 도메인 문자열, Prometheus job(`job="sr-asymmetric-te"`), VictoriaLogs 라벨(`app="sr-asymmetric-te"`)은 소크 종료 후 v0.2 전환 전까지 유지됩니다.

## 1. 격리 경계

모든 포워딩, 프로브, eBPF 분류기, SRv6/SR-MPLS 라우트는 격리된 `netns: srv6-lab` 내부(필요 시 테스트 클라이언트 `srv6-client`, 서비스 체인 `srv6-sc`)에서만 동작하며 미할당 프로토콜 `proto 199`를 사용합니다.

- **변경 금지**: `netns: prod-net`, Tailscale, 물리 NIC, `net.netfilter.nf_hooks_lwtunnel`(`0` 유지).
- **`te_wg_obfs_proto.bpf.o` 부착 금지**: 난독화 프로토타입을 물리 NIC나 운영 WireGuard 포트에 부착하지 마세요.
- **`agent_write_enabled = false` 유지**: 운영 소크 노드는 완전 읽기 전용으로 유지하고, 제한적 쓰기는 임시 루프백 테스트 인스턴스에서만 활성화하세요.

## 2. 배포 및 롤링 업그레이드

롤링 업그레이드 순서: **`KIX → TYO → SJC → WAT`**(원자적 교체 전에 `/usr/local/bin/te-agent.prev`를 백업하세요).

1. 정적 `musl` 바이너리를 크로스 컴파일합니다:
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf
   cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf
   ```
2. `clang`과 `libbpf-dev`가 설치된 호스트에서 eBPF 오브젝트를 컴파일합니다:
   ```bash
   make -C ebpf clean all
   ```
3. 바이너리를 원자적으로 교체하고 `te-agent`를 재시작합니다:
   ```bash
   install -m 755 te-agent.new /usr/local/bin/te-agent.new
   cp -a /usr/local/bin/te-agent /usr/local/bin/te-agent.prev
   mv -f /usr/local/bin/te-agent.new /usr/local/bin/te-agent
   # *.bpf.o 파일을 /usr/local/lib/sr-asymmetric-te/ 로 복사
   /usr/local/share/sr-asymmetric-te/stage3/setup-client-veth.sh <role>
   /usr/local/share/sr-asymmetric-te/stage3/attach-ebpf.sh <role> /usr/local/lib/sr-asymmetric-te
   systemctl daemon-reload && systemctl restart te-agent
   ```
   선택적 WAN 우선순위 큐: `/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> apply`.

## 3. 상태 점검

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

## 4. 알림 플레이북(피로 방지 3개 알림)

알림 규칙 정의는 [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml)에 있습니다.

| 알림 이름 | 발생 조건 | 조치 절차 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0`이 `2m` 지속 | 모든 PoP의 `chronyc tracking`, `te_node_clock_potential_ms`, `/v1/graph.json` 폐루프 오차를 점검합니다. 활성 경로가 정상이면 에이전트는 fail-static을 유지합니다. |
| **`SrTePolicyNoPathOrDesync`** | `in_sync == 0` 또는 `degraded == 1`이 `1m` 지속 | `journalctl -u te-agent -n 50`, `te_dataplane_verify_errors_total`, `ip -n srv6-lab -br link`를 확인합니다. `verify_errors`가 증가하면 `te-agent.prev`로 복원하거나 `--rollback`을 실행합니다. |
| **`SrTeAgentHighRss`** | `te_process_rss_bytes > 24 MiB`가 `5m` 지속 | `te_event_ship_drops_total`, 정책 수, `oif_stats` 항목 수(`bpftool map show`)를 확인합니다. `te-agent`를 안전하게 재시작해도 기존 `proto 199` 라우트는 유지됩니다. |

## 5. 원자적 롤백

롤백은 호스트 라우팅, `netns: prod-net`, Tailscale에 영향을 주지 않습니다.

```bash
# 1) 에이전트 중지
systemctl stop te-agent
# 2) 모든 proto 199 라우트(IPv4/IPv6/MPLS) 및 정책 규칙 제거
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
# 3) TCX / End.BPF 훅 분리 및 0개 확인
/usr/local/share/sr-asymmetric-te/stage3/teardown-ebpf.sh <role>
# 4) 선택: Stage 4 QoS qdisc 제거
/usr/local/share/sr-asymmetric-te/stage4/apply-qos-prio.sh <role> clear
# 5) 선택: 클라이언트 veth, vrf-c20, vrf-sc 제거
/usr/local/share/sr-asymmetric-te/stage3/teardown-client-veth.sh <role>
```

잔여 `proto 199` 상태가 0인지 확인합니다:

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 기대값 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 기대값 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 기대값 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 기대값 0
```

## 6. 7일 소크 일일 감사

소크 기간 중에는 카오스 스크립트 실행이나 `te-agent` 재시작을 금지하고, 읽기 전용 점검만 매일 수행합니다.

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak te-agent
cat /sys/fs/cgroup/system.slice/te-agent.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF 핫 룰 운영

```bash
te-ebpf-ctl lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
te-ebpf-ctl lpm-del --prefix 10.97.4.2/32
te-ebpf-ctl dscp-set --dscp 46 --color 10
te-ebpf-ctl flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
te-ebpf-ctl stats --prom
```

## 8. 자주 발생하는 장애

- **설정 변경 후 S-BFD `primary_up=0`**: `fast_probe_src`(송신 overlay IP)와 `fast_probe_reflector_ip`(피어의 `fast_probe_dst`)가 모두 `vrf-c10`에 설정되었는지, 역방향 정책 규칙이 `from <reflector_ip> to <src_ip>`와 일치하는지 확인하세요.
- **`te-ebpf-ctl` 또는 `te_ebpf_read_errors_total`에서 BPF ABI 불일치**: `.bpf.o`와 유저스페이스 바이너리 버전이 어긋났습니다. 일치하는 `.bpf.o`로 `attach-ebpf.sh`를 다시 실행하세요.
- **클라이언트 netns에서 `DF=1` TCP 멈춤**: 클라이언트 기본 라우트 MTU가 SRv6-uSID-over-WG 내부 MTU(`1380`)로 제한되어 있는지 확인하세요.
- **제한적 쓰기 API 활성화 시 시작 거부**: `agent_write_enabled = true`일 때는 `metrics_bind`가 루프백 주소이고 `api_write_token` 길이가 최소 `32`바이트여야 합니다.
