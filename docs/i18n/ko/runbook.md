[English](../en/runbook.md) | [简体中文](../zh-CN/runbook.md) | [繁體中文](../zh-TW/runbook.md) | [日本語](../ja/runbook.md) | **한국어**

[README](../../../README.ko.md)로 돌아가기 | [아키텍처](architecture.md) | [빠른 시작](quickstart.md)

# 운영 런북 및 원자적 롤백

이 런북은 `veer`의 배포, 상태 점검, 알림 대응, 원자적 롤백, 상시 운영 일일 감사 절차를 다룹니다.

> [!NOTE]
> **v0.1 호환 경계:** 기존 crate/바이너리 이름(`veerd`, `veer-probe`, `veerctl ebpf`, `veerctl`)은 v0.2 전환 전까지 유지됩니다. KDF 도메인 문자열, eBPF 경로(`/usr/local/lib/veer/`, `/usr/lib/veer/`), Prometheus job(`job="veer"`), VictoriaLogs 라벨(`app="veer"`)은 `veer`로 통일되었습니다.

## 1. 격리 경계

모든 포워딩, 프로브, eBPF 분류기, SRv6/SR-MPLS 라우트는 격리된 `netns: srv6-lab` 내부(필요 시 테스트 클라이언트 `srv6-client`, 서비스 체인 `srv6-sc`)에서만 동작하며 미할당 프로토콜 `proto 199`를 사용합니다.

- **변경 금지**: existing host routing namespaces, Tailscale, 물리 NIC, `net.netfilter.nf_hooks_lwtunnel`(`0` 유지).
- **`ebpf/experimental/te_wg_obfs_proto.bpf.o` 부착 금지**: 보관된 실험용 난독화 프로토타입을 물리 NIC나 운영 WireGuard 포트에 부착하지 마세요.
- **`agent_write_enabled = false` 유지**: 운영 v0.1 노드는 완전 읽기 전용으로 유지하고, 제한적 쓰기는 임시 루프백 테스트 인스턴스에서만 활성화하세요.

## 2. 배포 및 롤링 업그레이드

롤링 업그레이드 순서: **`egress / transit → headend`**(원자적 교체 전에 `/usr/local/bin/veerd.prev`를 백업하세요).

1. 정적 `musl` 바이너리를 크로스 컴파일합니다:
   ```bash
   cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
   cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl
   ```
2. `clang`과 `libbpf-dev`가 설치된 호스트에서 eBPF 오브젝트를 컴파일합니다:
   ```bash
   make -C ebpf clean all
   ```
3. 바이너리를 원자적으로 교체하고 `veerd`를 재시작합니다:
   ```bash
   install -m 755 veerd.new /usr/local/bin/veerd.new
   cp -a /usr/local/bin/veerd /usr/local/bin/veerd.prev
   mv -f /usr/local/bin/veerd.new /usr/local/bin/veerd
   # *.bpf.o 파일을 /usr/local/lib/veer/ 로 복사
   ./scripts/ebpf/setup-client-veth.sh <role>
   ./scripts/ebpf/attach-ebpf.sh <role> /usr/local/lib/veer
   systemctl daemon-reload && systemctl restart veerd
   ```
   선택적 WAN 우선순위 큐: `./scripts/chaos/apply-qos-prio.sh <role> apply`.

**`v0.7.0`으로 다운그레이드:** 설정에 `wg_endpoint_write_enabled` 또는 `wg_psk_write_enabled`가 있으면 키를 삭제하는 것만으로는 부족하며 쓰기 권한이 넓어질 수 있습니다. 먼저 [다운그레이드 절차(영문)](../../runbook.md#downgrading-from-v080-to-v070)를 따르세요.

## 3. 상태 점검

```bash
systemctl is-active veerd
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_process_rss_bytes|te_dataplane_|te_policy_dataplane_in_sync|te_sbfd_|te_ebpf_security_drops_total|te_locator_repair_errors_total|te_event_ship_)'
```

커밋된 정책 전환은 고정 카디널리티의 `te_policy_switch_install_seconds` 및 `te_policy_switch_detection_seconds` 히스토그램을 노출합니다. `/v1/events`와 VictoriaLogs 전환 레코드에는 `install_ms`, `detection_ms`가 포함되고 S-BFD 페일오버에는 `primary_replies_during_evidence_wait`도 포함됩니다. 무응답 피어가 다시 응답하면 `INFO S-BFD peer <id> heard again after silence` 로그가 남습니다.

```sh
ip -n srv6-lab route show proto 199
nsenter --net=/run/netns/srv6-lab bpftool net show
sysctl net.netfilter.nf_hooks_lwtunnel
```

## 4. 알림 플레이북(피로 방지 3개 알림)

알림 규칙 정의는 [`deploy/observability/te-alerts.yml`](../../../deploy/observability/te-alerts.yml)에 있습니다.

| 알림 이름 | 발생 조건 | 조치 절차 |
| :--- | :--- | :--- |
| **`SrTeCycleInconsistency`** | `increase(te_cycle_inconsistency_total[5m]) > 0`이 `0m` 지속 | 모든 PoP의 `chronyc tracking`, `te_node_clock_potential_ms`, `/v1/graph.json` 폐루프 오차를 점검합니다. 활성 경로가 정상이면 에이전트는 fail-static을 유지합니다. |
| **`SrTePolicyDesyncOrAgentDown`** | `te_policy_dataplane_in_sync == 0` 또는 `up{job="veer"} == 0`이 `1m` 지속 | `journalctl -u veerd -n 50`, `te_dataplane_verify_errors_total`, `ip -n srv6-lab -br link`를 확인합니다. `verify_errors`가 증가하면 `veerd.prev`로 복원하거나 `--rollback`을 실행합니다. `degraded == 1`은 호출하지 않으므로 대시보드에서 확인합니다. |
| **`SrTeAgentHighRssOrRestart`** | `te_process_rss_bytes > 8 MiB` 또는 `changes(te_start_time_seconds[1h]) > 0`이 `2m` 지속 | `te_event_ship_drops_total`, 정책 수, cgroup `memory.peak`/`oom_kill`, `oif_stats` 항목 수(`bpftool map show`)를 확인합니다. `veerd`를 재시작해도 설치된 `proto 199` 라우트는 유지됩니다. `te_sbfd_primary_failed == 1`이면 재시작 전에 8절의 S-BFD 알려진 문제를 확인하세요. |

## 5. 원자적 롤백

롤백은 호스트 라우팅, existing host routing namespaces, Tailscale에 영향을 주지 않습니다. 경로, L2 map, 터널 정책, WireGuard 엔드포인트 단계 중 하나라도 실패하면 `--rollback`은 0이 아닌 코드로 종료합니다.

`--rollback`은 설정된 프로토콜 번호(`route_proto`와 각 `[[flex_algos]]` 항목의 `route_proto`) 중 하나가 붙은 경로, 규칙, nexthop을 삭제하며, 직접 만든 스크립트가 설치한 항목도 포함됩니다. `veerd`가 다시 Apply 모드로 실행되면 자신이 관리하는 항목을 다시 설치합니다(`usid_prefix`와 `full_prefix`의 `blackhole` 보호 경로, `/32`, metric 4096 포함). 그 밖의 항목은 다시 설치하지 않으며, Apply 모드에서는 이 번호가 붙었지만 관리하지 않는 경로, 규칙, nexthop을 삭제할 수도 있습니다. 로컬 `End`, `End.DT46` SID 경로 같은 자체 항목에는 이들과 겹치지 않는 프로토콜 번호를 사용하세요.

```bash
# 1) 에이전트 중지
systemctl stop veerd
# 2) 모든 proto 199 라우트(IPv4/IPv6/MPLS) 및 정책 규칙 제거
/usr/local/bin/veerd --config /etc/veer/veerd.toml --rollback
# 3) TCX / End.BPF 훅 분리 및 0개 확인
./scripts/ebpf/teardown-ebpf.sh <role>
# 4) 선택: QoS qdisc 제거
./scripts/chaos/apply-qos-prio.sh <role> clear
# 5) 선택: 클라이언트 veth, vrf-c20, vrf-sc 제거
./scripts/ebpf/teardown-client-veth.sh <role>
```

잔여 `proto 199` 상태가 0인지 확인합니다:

```bash
ip -n srv6-lab route show table all proto 199 | wc -l    # 기대값 0
ip -n srv6-lab -6 route show table all proto 199 | wc -l # 기대값 0
ip -n srv6-lab -f mpls route show proto 199 | wc -l      # 기대값 0
ip -n srv6-lab rule show protocol 199 | wc -l            # 기대값 0
```

## 6. 상시 운영 일일 감사

v0.1 기간 중에는 카오스 스크립트 실행이나 `veerd` 재시작을 금지하고, 읽기 전용 점검만 매일 수행합니다.

```bash
systemctl show -p NRestarts,MemoryCurrent,MemoryPeak veerd
cat /sys/fs/cgroup/system.slice/veerd.service/memory.events
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep -E '^(te_start_time_seconds|te_heartbeat_unix_ms|te_policy_runtime_switch_total|te_event_ship_|te_event_log_errors_total)'
```

## 7. eBPF 핫 룰 운영

```bash
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf lpm-del --prefix 10.97.4.2/32
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

`attach-ebpf.sh`가 분류기를 전환하면 새 map과 기본 규칙으로 동작하며, 이후의 선택적 `End.BPF` 단계가 실패해도 마찬가지입니다. `flow-set`, `lpm-set`, `dscp-set`, `sid-sync`, `init-defaults`로 설정한 내용은 사라지므로 다시 설정하세요(`EXTRA_FLOW_RULE="<dst> <proto> <dport> <color>"`로 흐름 규칙 하나를 넘길 수 있으며, `ebpf_pin_dir`을 설정한 Apply 모드에서는 `veerd`가 SID 프리픽스를 직접 채웁니다). 프로브와 S-BFD 포트가 `52010`과 `52030`이 아니면 실행할 때마다 `PROBE_PORT`와 `SBFD_PORT`를 전달하세요. 분류기는 전달받은 포트만 보호합니다. ingress에서는 `veth-te`만 전환합니다. 다른 장치에 직접 연결한 분류기는 이전 프로그램과 이전 map을 그대로 사용하므로, 해당 장치에서 `${PIN_ROOT}/progs/te_tc_classify_eth`로 교체하세요(`PIN_ROOT` 기본값은 `/sys/fs/bpf/te_stage3`). `bpftool`은 `nsenter --net=/run/netns/<ns>`을 통해 실행합니다. 이 작업은 `bpftool net show`에서 이전 분류기가 해당 훅의 유일한 프로그램일 때만 하세요. 분류기는 체인을 끝내고, `bpftool net detach`는 마지막 프로그램을 제거하기 때문입니다. `bpftool`이 `prepend`를 지원하면 이를 사용해 새 프로그램을 먼저 연결한 뒤 이전 프로그램을 분리하세요. 지원하지 않으면 먼저 분리해야 하며, 그 사이의 패킷은 분류되지도 필터링되지도 않습니다.

## 8. 자주 발생하는 장애

- **설정 변경 후 S-BFD `primary_up=0`**: `fast_probe_src`(송신 overlay IP)와 `fast_probe_reflector_ip`(피어의 `fast_probe_dst`)가 모두 `vrf-c10`에 설정되었는지, 역방향 정책 규칙이 `from <reflector_ip> to <src_ip>`와 일치하는지 확인하세요.
- **테넌트 자신의 GRE, IPIP 등의 터널이 통하지 않음**(`v0.8.1`보다 뒤의 버전): 테넌트 터널 패킷은 기본적으로 폐기됩니다. `tenant_tunnels = "drop-local"`(`ebpf_pin_dir`와 Apply 모드 필요)을 설정하고 `veerd`를 재시작하면 이 노드, 이웃의 구성된 트랜스포트 또는 MPLS 게이트웨이 주소, 멀티캐스트, 브로드캐스트, `0.0.0.0`으로 향하는 것만 폐기합니다.
- **`veerctl ebpf` 또는 `te_ebpf_read_errors_total`에서 BPF ABI 불일치**: `.bpf.o`와 유저스페이스 바이너리 버전이 어긋났습니다. 일치하는 `.bpf.o`로 `attach-ebpf.sh`를 다시 실행하세요. `v0.8.1`보다 뒤의 버전에서는 `te_ebpf_sid_filter_degraded`는 SID 필터가 구성된 프리픽스를 갖고 있지 않거나 `tenant_tunnels`가 적용되지 않은 동안 1입니다(`ebpf_pin_dir`을 설정한 노드에만 해당, 모든 모드에서 5초마다 확인하며 Observe와 Simulate는 복구하지 않음).
- **클라이언트 netns에서 `DF=1` TCP 멈춤**: 클라이언트 기본 라우트 MTU가 SRv6-uSID-over-WG 내부 MTU(`1380`)로 제한되어 있는지 확인하세요.
- **제한적 쓰기 API 활성화 시 시작 거부**: `agent_write_enabled = true`일 때는 `metrics_bind`가 루프백 주소이고 `api_write_token` 길이가 최소 `32`바이트여야 합니다.
- **`WARN S-BFD failover to node <id> failed to install: apply errors N, verify errors M; retrying`**: 라우트 설치 또는 재확인에 실패한 것입니다. 주 경로가 무응답인 동안 `veerd`는 주 타임아웃의 2배에서 `max(1 s, 주 타임아웃의 2배)`까지 백오프하며 재시도하고, 설치가 계속 실패하는 동안 로그는 세션당 최대 10 s에 한 번 남깁니다. 라우트 테이블과 백업 경로 첫 홉의 인터페이스를 확인하세요.
- **새 동작(`v0.8.1`부터)**: S-BFD 월간 전송량 계산값은 메시 크기로 나누지 않게 되어 더 커지므로 `--monthly-quota-gb` 경고가 새로 발생할 수 있습니다. 자세한 내용은 [메인 runbook](../../runbook.md)을 참고하세요.
- **새 동작(`v0.8.2`보다 뒤의 버전)**: 2 s 넘게 응답이 없는 경로는 S-BFD가 5주기마다 한 번만 프로브합니다. `max_loss_ratio`를 크게 넘은 정책은 홀드다운 중에도 경로를 벗어날 수 있습니다(`loss_constraint_escape`). 자세한 내용은 [메인 runbook](../../runbook.md)을 참고하세요.
- **알려진 문제: Color 30 트래픽이 끊긴 경로에 남을 수 있습니다**: S-BFD에 한 번도 응답하지 않은 경로(설치 시점에 끊김)는 이제 약 4 s 후 절체됩니다(이벤트 `sbfd_never_armed_failover`). 단, 백업 프로브가 살아 있고 상대의 일반 경로를 통해 응답을 받을 때에만 해당합니다. 그 복귀 경로까지 끊겼으면 절체되지 않습니다. 예: 양방향 모두 끊긴 경로 위에서 양쪽이 처음 기동한 경우, 상대의 복귀 경로가 계속 끊긴 경우(`v0.7.0` 상대 등). 절체 중에 재시작한 `veerd`는 새 주 경로가 응답하거나 끊긴 것으로 판정될 때까지 커널 경로를 유지합니다. 단, 그 경로가 새 백업 경로이고 상대가 보류 시간 안에 응답해야 합니다(기본 타이머에서 6 s, 기동 후 최대 14 s). 그렇지 않으면 한쪽만 재시작할 때는 약 4 s 동안 끊긴 경로로 돌아가고, 양쪽이 재시작하면 끊긴 경로에 남을 수 있습니다. `v0.7.0`은 한 번도 응답하지 않은 경로를 절체하지 않습니다. 한 정책에서 `te_sbfd_primary_up == 0`, `te_sbfd_backup_up == 1`, `te_policy_using_backup == 0`이 30 s 넘게 지속되면 경보를 내고 활성 홉을 확인하세요(`GET /v1/paths`; 히스테리시스가 정상인 제3의 경로를 유지하는 경우도 일치합니다). 완화: 결함이 해결될 때까지 어느 한쪽에서 언더레이 링크를 down으로 두세요(`ip -n <netns> link set dev <iface> down`). `te_sbfd_primary_failed == 1`인 동안에는 `veerd`를 재시작하거나 업그레이드하기 전에 이 조치를 하세요. 재시작만으로는 해결되지 않습니다. 길거나 지터가 큰 링크에서는 `fast_probe_timeout_ms`를 높이면 이 상태에 덜 들어갑니다.
- **짧은 무응답 뒤에 Color 30 S-BFD가 정상인 주 경로를 절체하는 경우가 아직 있습니다(`v0.7.0`보다 드묾)**: `v0.8.1`부터 절체는 주 경로가 무응답인 동안 보낸 백업 프로브가 응답되거나 시간 초과될 때까지 보류되고, 그 프로브도 모두 손실되었으면 취소됩니다(`te_sbfd_shared_silence_total`에 집계). 두 경로가 동시에 무응답인 동안 백업 프로브가 하나도 전송되지 않았다면 잘못된 절체가 여전히 일어날 수 있습니다. 기본 타이머에서 백업은 약 100 ms마다 프로브됩니다. 백업 경로는 동작하며, 주 경로는 10 s 동안 끊김 없이 응답하면 다시 선택 대상이 됩니다. `fast_probe_timeout_ms`를 200 ms로, 또는 언더레이에서 발생하는 무응답 시간보다 크게 높이면 거의 일어나지 않습니다. 그만큼 실제 장애 시의 절체도 늦어지고, 백업 타임아웃도 함께 늘어납니다(주 타임아웃의 3배가 기본값 300 ms를 넘으면 그 값이 됩니다). [메인 runbook](../../runbook.md)의 "Other limits of Color 30 S-BFD"를 참고하세요.
- **`probe.probe_interval_ms`는 모든 노드에서 같아야 합니다**(기본 100, 기동 시에만 읽음). 노드는 피어의 무응답을 자신의 간격으로 판단하므로, 값이 다른 두 노드 중 한쪽(`veer/v2`에서는 값이 짧은 쪽)이 정상 링크를 다운으로 판정할 수 있습니다. 변경 중의 불일치는 어떤 재시작 순서로도 피할 수 없습니다. [메인 runbook](../../runbook.md)의 "Changing `probe_interval_ms`"를 참고하세요.
- **`fast_probe_timeout_ms`의 기본값은 80 ms입니다**: 헤드엔드에서 200으로 높이면 두 경로의 짧은 무응답에 의한 잘못된 절체는 드물어지지만, 프라이머리 타임아웃이 120 ms 길어져 실제 장애 감지는 최대 그만큼 늦어집니다(해당 `veerd` 재시작).
- **"한 번도 응답 없음" 판정에는 전제가 있습니다**: 피어가 두 S-BFD 슬롯의 마크 없는 응답을 같은 경로로 보내야 하고(ECMP나 포트 기반 정책 라우팅 없음), 주 프로브 테이블의 fwmark에만 일치하는 로컬 필터가 없어야 합니다. 그렇지 않으면 정상 전달 중인 주 경로가 절체될 수 있습니다. 동작하는 경로에서 `sbfd_never_armed_failover`가 나오면 두 가지를 확인하세요.
- **Color 30 프로브 슬롯은 라우트 설치보다 먼저 옮겨질 수 있습니다**(최초 설치, 확정 경로 소실, 강제 이탈 시). 설치가 계속 실패하면 슬롯은 커널 라우트와 다른 경로를 감시하고 있을 수 있습니다. 그 `te_sbfd_*` 값을 설치된 라우트의 상태로 읽지 말고 커널 라우트 자체를 확인하세요. `te_policy_dataplane_in_sync`, `te_dataplane_apply_errors_total`, `te_dataplane_verify_errors_total`을 확인하고 netlink 오류를 해결하세요.
