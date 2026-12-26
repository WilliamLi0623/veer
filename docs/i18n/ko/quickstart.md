[English](../en/quickstart.md) | [简体中文](../zh-CN/quickstart.md) | [繁體中文](../zh-TW/quickstart.md) | [日本語](../ja/quickstart.md) | **한국어**

[README](../../../README.ko.md)로 돌아가기 | [아키텍처](architecture.md) | [운영 런북](runbook.md)

# 빠른 시작 및 설정 참조

이 가이드는 `veer` 빌드, 격리된 `netns: srv6-lab` 노드 설정, 텔레메트리 확인, eBPF 핫 룰 갱신, 읽기 전용 RCA 평가 방법을 안내합니다.

## 사전 요구 사항

- **OS 및 커널**: Linux `6.12+`(Debian 13 `6.12.x` ARM64/x86_64 및 Linux `7.0.x` 검증 완료), `iproute2` `6.15+`.
- **커널 설정**: `net.netfilter.nf_hooks_lwtunnel = 0`을 유지해야 합니다.
- **빌드 도구**: Rust stable 및 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` 타깃. `ebpf/*.bpf.c` 빌드는 `clang`과 `libbpf-dev`가 필요합니다.
- **자리 표시자**: `<NODE_MGMT_IP>`, `<MONITORING_MGMT_IP>`, `<64-hex-char-psk>`를 Git 외부 개인 인벤토리의 실제 값으로 교체하세요.

## IPv4 전용 / IPv6 없는 환경

`veer` 실행에는 공인 IPv6, 클라우드 VPC IPv6, 서비스 트래픽 IPv6가 **필요하지 않습니다**.

| 시나리오 | 지원 여부 | 권장 백엔드 |
| :--- | :--- | :--- |
| IPv4 전용 언더레이(ISP / 클라우드 VPC), 커널 IPv6 활성 | 지원 | `srv6-usid`(기본) |
| IPv4 전용 서비스 / 테넌트 트래픽 | 지원 | `srv6-usid` 또는 `sr-mpls` |
| 커널 IPv6 비활성화(`ipv6.disable=1`) | 지원(MPLS 모듈 필요) | `sr-mpls` |

- **IPv4 전용 언더레이(`srv6-usid`)**: WireGuard/GRE 터널 외부는 순수 IPv4를 유지하고, `srv6-usid`는 터널 내부에서만 사설 ULA SID(`fd7e:7e00::/32`)를 캡슐화하며 `End.DT46`으로 IPv4 트래픽을 전달합니다.
- **커널 IPv6 비활성화(`sr-mpls`)**: `default_backend = "sr-mpls"`(MPLS over GRE over IPv4, 홉당 `4 B` 라벨, 포워딩 평면 IPv6 불필요)를 사용합니다. `mpls_router` 및 `mpls_iptunnel` 모듈을 로드하고 WireGuard 링크에 GRE-over-WireGuard(`mgre-*`)를 추가하며 `manage_locator_routes = false`를 설정하세요.
- **`v0.1.0` 시작 시 참고**: `v0.1.0`의 `veerd`는 `sr-mpls` 모드에서도 시작 시 `fd7e:7e00::/32` IPv6 보호 규칙 2개를 등록합니다. `ipv6.disable=1` 환경에서 이를 자동 건너뛰는 기능은 `v0.2.0`에 반영될 예정입니다.

## 릴리스 패키지로 설치

멀티 배포판 Linux 패키지(`amd64`·`arm64`)는 [`packaging/nfpm.yaml`](../../../packaging/nfpm.yaml)에 정의되어 있습니다:

```bash
# 전체 배포판 원라인 서명 설치(--repo-only / --dry-run 지원)
curl -fsSL https://williamli0623.github.io/veer/install.sh | sh

# Debian / Ubuntu(서명된 APT 저장소)
curl -fsSL https://williamli0623.github.io/veer/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg >/dev/null
curl -fsSL https://williamli0623.github.io/veer/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# RHEL / Fedora / AlmaLinux / Rocky(서명된 DNF 저장소)
curl -fsSL https://williamli0623.github.io/veer/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo >/dev/null
sudo dnf install -y veer

# Alpine(서명된 APK 저장소)
wget -qO /etc/apk/keys/veer-release.rsa.pub https://williamli0623.github.io/veer/veer-release.rsa.pub
grep -qxF "https://williamli0623.github.io/veer/apk" /etc/apk/repositories || echo "https://williamli0623.github.io/veer/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add veer

# Arch Linux(서명된 Pacman 저장소)
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc && sudo pacman-key --lsign-key 84CD1E8FC84D9A738FE87774F76E50F057095219
curl -fsSL https://williamli0623.github.io/veer/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf >/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Sy --noconfirm veer/veer
```

설치 경로: `/usr/bin/te-{agent,probe,ebpf-ctl,rca}`, `/usr/lib/veer/*.bpf.o`, `/usr/lib/systemd/system/te-{agent,probe}.service`, `/etc/veer/veerd.toml.example`. SELinux enforcing 환경은 [`packaging/selinux/README.md`](../../../packaging/selinux/README.md)를 참조하세요.

## 빌드 및 테스트

```bash
# 워크스페이스 전체 단위 테스트 실행
cargo test --workspace

# 정적 musl 바이너리 크로스 컴파일
cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl

# eBPF 오브젝트 컴파일(clang + libbpf-dev가 설치된 Linux에서 실행)
make -C ebpf clean all
```

## 최소 `veerd.toml` 예제

`AgentConfig`는 `#[serde(deny_unknown_fields)]`가 적용되어 알 수 없는 필드가 있으면 시작 시 즉시 거부됩니다.

```toml
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010

# 안티플랩 및 고속 킵얼라이브
hysteresis_abs_ms = 3.0
hysteresis_rtt_pct = 0.10
confirm_ticks = 3
min_hold_s = 30
max_hold_s = 600
decay_s = 300
fast_probe_port = 52030
fast_probe_interval_ms = 20
fast_probe_timeout_ms = 80
fast_probe_reflector_ip = "10.99.1.2"

# 선택적 eBPF / 관측성 연동
ebpf_pin_dir = "/sys/fs/bpf/te_stage3/maps"
end_bpf_pin_path = "/sys/fs/bpf/tc/globals/end_bpf_stats"
victorialogs_url = "http://<MONITORING_MGMT_IP>:9428/insert/jsonline"
event_log_path = "/var/lib/srv6-lab/events.jsonl"
manage_fwmark_rules = true
manage_locator_routes = true

# 기본값은 완전 읽기 전용(운영 운영 노드는 반드시 false 유지)
agent_write_enabled = false
write_min_interval_s = 30

[node_coords]
"1" = [43.46, -80.52]
"4" = [34.69, 135.50]

[probe]
node_id = 1
node_name = "node-a"
netns = "srv6-lab"
probe_port = 52010
probe_bind = "0.0.0.0"
metrics_bind = "<NODE_MGMT_IP>:9186"
psk_hex = "<64-hex-char-psk>"
probe_interval_ms = 100
mtu_interval_s = 60
lsa_interval_s = 1
lsa_ttl_s = 10
ewma_alpha = 0.2
so_timestamping = false
allow_nonzero_nf_hooks = false
allow_wildcard_metrics_bind = false

[[probe.adjacencies]]
peer_id = 2
peer_name = "node-b"
iface = "wg-b"
local_addr = "10.98.1.1"
remote_addr = "10.98.1.2"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = 300.0

[[policies]]
name = "to-node-d-c10"
endpoint = 4
color = 10
objective = "min-latency"
dst_prefix = "10.99.4.0/24"
table_id = 1010
max_loss_ratio = 0.02
use_residual_bw = false
```

## 설정 참조

### 최상위 `AgentConfig` 키

| 키 | 타입 | 기본값 | 설명 |
| :--- | :--- | :--- | :--- |
| `default_backend` | string | `"srv6-usid"` | 데이터플레인 백엔드(`"srv6-usid"` / `"srv6-full"` / `"sr-mpls"`). |
| `route_proto` | u8 | `199` | 미할당 `rt_protos` 소유 ID. `<= 15`, `42`(`babel`), `186..=192`는 거부됩니다. |
| `vrf_name` | string | `"vrf-c10"` | `netns` 내부 기본 테넌트 VRF 인터페이스. |
| `sr_dev` | string | `"sr0"` | SRv6 locator 라우트를 보유하는 loopback/dummy 장치. |
| `usid_prefix` | string | *(설정값)* | `srv6-usid`용 `/32` locator 프리픽스. |
| `full_prefix` | string | *(설정값)* | `srv6-full` 및 `service_chain_sids`용 locator 프리픽스. |
| `service_func` | u16 | `0xd010` | 기본 SRv6 기능 슬롯(`>= 0xD000`). |
| `hysteresis_abs_ms` | f64 | `3.0` | 전환에 필요한 최소 절대 지연 이득(ms). |
| `hysteresis_rtt_pct` | f64 | `0.10` | 전환에 필요한 최소 상대 RTT 이득. |
| `confirm_ticks` | u32 | `3` | 전환 전 연속으로 개선 조건을 충족해야 하는 tick 수. |
| `min_hold_s` / `max_hold_s` | u64 | `30` / `600` | 지수 백오프 홀드다운 하한/상한(초). |
| `decay_s` | u64 | `300` | 홀드다운 단계적 반감 간격(초). |
| `offload_compute_thread` | bool | `true` | 무거운 게이지 고정 및 CSPF 계산을 전용 `veer-compute` 스레드로 오프로드합니다. |
| `severe_hold_override` | bool | `false` | 선택 옵션(기본 꺼짐): 활성 경로의 심각한 지연 급증 시 `max_hold_s`마다 한 번 hold-down을 재정의하며 즉각적인 핑퐁을 차단합니다. |
| `fast_probe_port` | u16 | `52030` | Color 30 S-BFD 프로브용 UDP 포트. |
| `fast_probe_interval_ms` | u64 | `20` | Color 30 S-BFD 전송 주기(ms). |
| `fast_probe_timeout_ms` | u64 | `80` | Color 30 S-BFD 페일오버 타임아웃(ms). |
| `fast_probe_reflector_ip` | IPv4 | `null` | VRF 내 S-BFD 리플렉터 소켓의 명시적 바인드 주소. |
| `ebpf_pin_dir` | string | `null` | TCX BPF map 고정 디렉터리(예: `/sys/fs/bpf/te_stage3/maps`). |
| `end_bpf_pin_path` | string | `null` | `End.BPF` 통계 map 고정 경로. |
| `victorialogs_url` | string | `null` | 선택적 `http://` VictoriaLogs JSONL 수신 URL(CRLF/userinfo 금지). |
| `event_log_path` | string | `null` | 선택적 로컬 JSONL 이벤트 로그(`1 MiB`에서 `.1`로 로테이션). |
| `node_coords` | map | `{}` | `/v1/geomap`용 도시 수준 `[lat, lon]` 좌표. |
| `manage_fwmark_rules` | bool | `true` | `proto 199` IPv4 fwmark 규칙을 자동 관리합니다. |
| `manage_locator_routes` | bool | `true` | 정적 `proto 4` IPv6 locator 라우트를 자동 유지합니다. |
| `mpls_neighbors` | map | `{}` | `sr-mpls`용 명시적 인접 설정(`iface`, `gateway`, `mtu`). |
| `mpls_adj_labels` / `mpls_node_labels` | map | `{}` | 명시적 MPLS 레이블(`16..=1048575`). |
| `agent_write_enabled` | bool | `false` | 제한적 쓰기 HTTP API 활성화. 루프백 `metrics_bind`와 `≥ 32 B` 토큰이 필수입니다. |
| `api_write_token` | string | `null` | 제한적 쓰기 API Bearer 토큰(활성화 시 `≥ 32 B`). |
| `write_min_interval_s` | u64 | `30` | 연속 제한적 쓰기 커밋 간 최소 단조 간격(초). |

### `[[policies]]` 키

| 키 | 타입 | 기본값 | 설명 |
| :--- | :--- | :--- | :--- |
| `name` | string | *(필수)* | 고유 정책 이름. |
| `endpoint` | u16 | *(필수)* | 목적지 NodeID(헤드엔드와 달라야 함). |
| `color` | u8 | *(필수)* | TE Color(`10`, `20`, `30`). |
| `objective` | string | *(필수)* | `"min-latency"` / `"widest-path"` / `"disjoint-pair"`. |
| `dst_prefix` | CIDR | *(필수)* | 정규 IPv4 목적지 프리픽스(호스트 비트는 0). |
| `table_id` | u32 | *(필수)* | 정책 라우팅 테이블 ID(`> 255`). |
| `backend` | string | `null` | 정책별 백엔드 재정의(`"srv6-usid"` / `"srv6-full"` / `"sr-mpls"`). |
| `min_capacity_mbps` | f64 | `null` | Color 20 소프트 대역폭 가지치기 임계값(Mbps). |
| `max_loss_ratio` | f64 | `0.02` | 가지치기 전 최대 단방향 손실률. |
| `fast_probe_src` / `fast_probe_dst` | IPv4 | `null` | Color 30 S-BFD용 명시적 overlay 출발지/목적지 IP. |
| `primary_probe_table` / `backup_probe_table` | u32 | `null` | S-BFD 주/백업 프로브 전용 테이블(`> 255`, 중복 불가). |
| `use_residual_bw` | bool | `false` | Color 20 잔여 대역폭 사용 여부(진동 방지를 위해 기본값 `false`). |
| `service_func` | u16 | `null` | 정책별 SRv6 기능 슬롯 재정의(`>= 0xD000`). |
| `service_chain_sids` | list | `[]` | `full_prefix` 내 추가 IPv6 SID(최대 4개, `srv6-full` 전용). |

## 실행 및 검증

```bash
# te-agent 실행
/usr/local/bin/veerd --config /etc/veer/veerd.toml

# 상태, 경로, 지도, 메트릭 확인
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep '^te_policy_dataplane_in_sync'
```

## HTTP API 엔드포인트

| 메서드 | 경로 | 용도 |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/healthz` | 생존 확인(`ok` 반환). |
| `GET` / `HEAD` | `/metrics` | Prometheus 텍스트 지표(`text/plain; version=0.0.4`). |
| `GET` / `HEAD` | `/v1/graph` (`/v1/graph.json`) | 게이지 고정 후 방향성 그래프 스냅샷. |
| `GET` / `HEAD` | `/v1/geomap` (`/v1/geomap.json`) | Grafana Geomap용 도시 노드, 방향성 엣지, 활성 SID 스택. |
| `GET` / `HEAD` | `/v1/paths` (`/v1/policies`) | 현재 정책 경로, MTU, 동기화 플래그, 전환 카운터. |
| `GET` / `HEAD` | `/v1/events` | 최근 64개 경로 전환 및 감사 이벤트(`application/x-ndjson`). |
| `POST` | `/v1/policies?dry_run=1` | *(`agent_write_enabled = true` 필요)* 경계를 검증하고 diff와 일회용 `dry_run_token`(`TTL 60 s`)을 반환합니다. |
| `POST` | `/v1/policies/tune` | *(`agent_write_enabled = true` 필요)* Bearer 인증, 토큰 일치, 속도 제한 검증 후 정확한 dry-run diff를 반영합니다. |

## eBPF 핫 룰 관리(`veerctl ebpf`)

```bash
# 기본 DSCP 및 프로브 포트 매핑 초기화
veerctl ebpf init-defaults --default-color 20 --ef-color 10 --af11-color 30 --probe-port 52010 --sbfd-port 52030

# In versions after v0.8.1: configure the fail-closed IPv6 SID map without changing colors or control ports
veerctl ebpf sid-sync --usid-prefix fd7e:7e00 --full-prefix fd7e:7e0f [--flex-prefixes fd7e:7e80]

# te-agent 재시작 없이 LPM, DSCP, 5-tuple 규칙 관리
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

## 읽기 전용 RCA 및 가드레일 테스트(`veerctl`)

```bash
# 12개 카오스 RCA 평가 세트 실행(목표 >= 75%)
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend local-claude

# 격리된 루프백 테스트 인스턴스에 대해 제한적 쓰기 가드레일 검증
export TE_WRITE_TOKEN="<random-48-char-token>"
cargo run --release -p veerctl -- test-guardrails \
  --agent-url http://127.0.0.1:19186 \
  --token-env TE_WRITE_TOKEN \
  --lifecycle \
  --wait-replay-s 3
```

## 다음 단계

- 롤링 업그레이드, 알림 대응, 원자적 `--rollback`은 [운영 런북](runbook.md)을 참조하세요.
