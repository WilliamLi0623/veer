[English](../en/architecture.md) | [简体中文](../zh-CN/architecture.md) | [繁體中文](../zh-TW/architecture.md) | [日本語](../ja/architecture.md) | **한국어**

[README](../../../README.ko.md)로 돌아가기 | [빠른 시작](quickstart.md) | [운영 런북](runbook.md)

# 아키텍처 상세

`veer`는 격리된 Linux 호스트 간 방향성 단방향 네트워크 품질을 실측하고, 헤드엔드 로컬에서 루프 없는 비대칭 Segment Routing 경로를 계산하여 단일 `trait DataplaneBackend` 인터페이스로 Linux 커널 데이터플레인에 적용하는 클린룸 순수 Rust 데몬입니다.

## 설계 원칙

- **시각 동기화 불필요 단방향 지연 측정**: 방향성 인접 프로브가 4개의 타임스탬프를 교환하고 플러딩된 그래프에 게이지 고정(gauge fixing)을 수행하여, 서브밀리초 PTP/NTP 동기화 없이 순방향과 역방향 지연을 구분합니다.
- **포워딩 임계 경로에 중앙 PCE 없음**: 각 노드는 점대점 인접성에서 인증된 인밴드 LSA를 플러딩하고 헤드엔드 로컬에서 CSPF를 실행합니다. 엄격한 소스 라우팅으로 일시적 수렴 중에도 포워딩 루프를 방지합니다.
- **엄격하게 격리된 서비스 유입**: 모든 포워딩, 프로브, eBPF 분류기, 라우트는 `netns: srv6-lab` 내부와 미할당 `proto 199`로 제한됩니다. 호스트 라우팅, 기존 라우팅 네임스페이스, Tailscale, `net.netfilter.nf_hooks_lwtunnel`(`0` 고정)은 변경하지 않습니다.
- **초경량 정적 리소스 점유**: 단일 스레드 `tokio`(`current_thread`), 직접 `AF_NETLINK`/`SYS_bpf` 호출, 정적 `musl` 빌드로 `v0.8.2`의 `veerd` 바이너리는 `~3.17 MiB`(`x86_64`) / `~2.50 MiB`(`aarch64`)입니다. 패키지에 포함된 systemd 유닛은 `MemoryHigh=24M`, `MemoryMax=30M`으로 실행합니다. 메시 규모별 메모리 사용량 실측값은 [benchmarks](../../benchmarks.md)에 있습니다.

## 종단 간 아키텍처

```mermaid
flowchart LR
    subgraph Control["제어플레인 (te-agent, Threads=1)"]
        P["te-probe v2 (UDP 52010)<br/>4-TS 프로브 + MTU + GTSM"]
        G["게이지 고정 솔버<br/>방향성 지연 / 지터 / 손실"]
        C["te-cspf<br/>Color 10 / 20 / 30 솔버"]
        H["2PC 안티플랩 상태머신<br/>propose -> install -> verify -> commit"]
        S["S-BFD 킵얼라이브 (UDP 52030)<br/>20 ms 주기 / 80 ms 타임아웃"]
        P --> G --> C --> H
        S --> H
    end

    subgraph Data["Linux 커널 데이터플레인 (netns: srv6-lab, proto 199)"]
        E["TCX eBPF 인그레스 분류기<br/>flow -> dscp -> lpm_v4 -> default"]
        B1["srv6-usid (기본값)<br/>NEXT-C-SID + encap.red (40 / 64 B)"]
        B2["srv6-full<br/>128-bit SID + SRH"]
        B3["sr-mpls<br/>MPLS over GRE"]
        E --> B1
        E --> B2
        E --> B3
    end

    subgraph Obs["대역 외 관측성 및 AI 운영"]
        M["HTTP/1.1 API<br/>/metrics, /v1/graph, /v1/geomap,<br/>/v1/paths, /v1/events, /healthz"]
        V["VictoriaLogs 전송기<br/>제한된 비동기 mpsc(128)"]
        R["veerctl (읽기 전용)<br/>heuristic / local-claude"]
        PG["PolicyGuard (기본 비활성)<br/>루프백 + >=32 B 토큰 + dry-run"]
        M --> R
        PG --> H
    end

    H -->|"AF_NETLINK"| Data
    Control --> M
    H --> V
```

## 텔레메트리 및 게이지 고정(`veer-probe`)

모든 인접 링크는 노드별 BLAKE3 파생 키를 사용하는 인증된 UDP 프로브(`probe_port = 52010`)를 실행하며, 리플레이 방지 및 `boot_epoch` 검증을 수행합니다.

- **방향성 지표**: 각 노드는 수신 방향 지연, EWMA 기준선, 지터, 단기/장기 패킷 손실률, 이진 탐색 경로 MTU, netlink `IFLA_STATS64` 기반 잔여 대역폭을 측정합니다.
- **게이지 고정(Gauge Fixing)**: 인접 링크 관측값으로 노드별 상대 시계 오프셋 퍼텐셜을 계산하여 시각 편차를 제거하면서 실제 비대칭 차이(`A->B` vs `B->A`)를 보존합니다. 시각 점프 감지 시 `boot_epoch`를 자동 재설정하고 필터를 초기화합니다.
- **LSA 플러딩**: 인증된 `EdgeLsaPacket`을 TTL 감소와 함께 플러딩하고, `UP -> DOWN` 전환 시에만 피어별 지수 백오프가 적용된 긴급 LSA를 전송합니다.

## 로컬 CSPF 및 TE Color(`veer-cspf`)

솔버는 방향성 그래프만 입력받아 데이터플레인 독립적인 `AbstractPath`(`Vec<NodeId>`, 비용, RTT, 병목 대역폭, 검증된 MTU)를 출력합니다.

| Color | 목적 | 알고리즘 | 주요 용도 |
| :--- | :--- | :--- | :--- |
| **10** | `min-latency` | 단방향 지연 기반 홉 제한 방향성 Bellman-Ford(고손실·음수 사이클 소프트 폴백) | 대화형, 음성, 지연 민감 트래픽 |
| **20** | `widest-path` | 2단계 정확 최광 경로(병목 대역폭 최대화, 동률 시 최소 지연) | 대용량 전송(리전 간 클라우드 DRG 중앙값 `1789.38 Mbps` vs 순수 DRG GRE `1733.78 Mbps`) |
| **30** | `disjoint-pair` | Bhandari/Suurballe 노드 분리 주/백업 경로 쌍(불가 시 무방향 엣지 분리 폴백) | 손실 민감 핵심 경로(`20 ms / 80 ms` S-BFD 병행) |

### 전환 시간 계약 및 2PC 안티플랩

- **비장애 최적화**: EWMA 평활화(`alpha = 0.2`), `confirm_ticks = 3`, 히스테리시스 임계값(`hysteresis_abs_ms`, `hysteresis_rtt_pct`), 단계적 지수 감쇠 홀드다운을 적용해 지속적 지연 변화 후 **`≤ 25 s`** 내 전환을 목표로 합니다. `v0.8.2`보다 뒤의 버전에서는 손실률이 상한을 크게 넘은 경로가 홀드다운 중에도 일찍 벗어날 수 있습니다(`loss_constraint_escape`, `max_hold_s`당 최대 1회).
- **장애 페일오버**: 로컬 링크 다운, `LINK_DOWN` 포함 긴급 LSA, Color 30 S-BFD 타임아웃은 홀드다운, 히스테리시스, 음수 사이클 동결을 즉시 우회합니다. 무음 종단 간 블랙홀에서 Color 30 S-BFD 전환은 **`p95 = 280.51 ms`**, 복구 홀드는 **`10 s`**입니다. 다른 곳의 음수 사이클이 알려진 노드 집합으로 한정되면, 재계산되는 페일오버 경로는 먼저 해당 노드를 제외한 실제 단방향 지연으로 구하며, 경로가 없거나 보호·손실 한도·대역폭 결과가 더 약할 때만 홉당 단위 비용의 전체 그래프를 사용합니다. 페일오버가 아닐 때, 동결되지 않은 Color 30 정책은 노드를 제외한 그래프의 주 경로를 유지하고, 없거나 손실 한도를 넘는 백업만 전체 그래프에서 채웁니다. 여전히 유효한 이전 백업은 비용 차이만으로 이렇게 채운 경로로 교체되지 않습니다. `min-latency`가 단위 비용 홉으로 풀어야 할 때는 먼저 `max_loss_ratio` 이내의 간선만 사용하며(경로가 더 길어지더라도), 홉 제한 안에 그런 경로가 없을 때만 한도를 완화합니다.
- **2단계 커밋(2PC)**: `propose()`는 활성 상태를 수정하지 않습니다. `install_route()`와 `verify_route()`가 모두 성공한 뒤에만 `commit_install()`을 호출합니다. `10 s` 주기 커널 감사가 드리프트된 `proto 199` 라우트를 자동 복구합니다.

## 플러거블 데이터플레인 백엔드(`veer-dataplane`)

모든 백엔드는 `trait DataplaneBackend`를 구현하며 `netns: srv6-lab`(`proto 199`)에서 직접 `AF_NETLINK` `NETLINK_ROUTE`로 라우트를 관리합니다.

| 백엔드 ID | 인코딩 | 오버헤드 | 비고 |
| :--- | :--- | :--- | :--- |
| `srv6-usid` *(기본값)* | SRv6 NEXT-C-SID + `encap.red`, 컨테이너 1개 또는 2개 | 노드 홉 5개까지 `40 B`(SRH 없음), 6–11홉은 `64 B`(축소 SRH) | `lblen 32 nflen 16`으로 컨테이너당 6슬롯. 컨테이너 1개는 노드 홉 5개 + 기능 슬롯 `0xD000..0xFFFF`. 컨테이너 2개는 활성 노드 모두 Linux `6.12` LTS 또는 `7.0`에서 `veer/v3`이고 `usid_max_containers = 2`(기본)일 때만 사용하며, 그 외에는 최대 5홉입니다. 클라우드/DRG 호환성이 가장 우수합니다. |
| `srv6-full` | 전체 128-bit SID + SRH(RFC 8754 / 8986) | `40 B + 8 B + 16 B × N` | `service_chain_sids`(추가 최대 4 SID) 및 자동 MTU 재계산을 지원합니다. |
| `sr-mpls` | SR-MPLS over GRE(`mpls_router` / `mpls_iptunnel`) | 레이블 스택 + GRE | 명시적 `mpls_neighbors`, `mpls_adj_labels`, `mpls_node_labels`(범위 `16..=1048575`)를 사용합니다. |

- **MTU 명시 보정**: `seg6` 라우트는 `dev sr0`의 암묵적 PMTUD에 의존하지 않고 `route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom`을 명시적으로 설정합니다.
- **SID 블록 보호**: 높은 우선순위의 `ip -6 rule pref 100 to <SID_BLOCK>/32 lookup main`으로 외부 룩업이 `skb->mark`에 의해 가로채어지는 것을 방지합니다.

## eBPF 확장(`ebpf/`, `crates/veer-ebpf`)

- **TCX 인그레스 분류기(`te_tc_classifier.bpf.c`)**: TCX로 `veth-te`에 부착되며 `flow_rules` → `dscp_map` → `lpm_rules_v4` → `default_color` 순서로 매칭합니다. IPv4 단편 패킷은 `flow_rules`를 건너뛰며, 테넌트에서 발생한 SRv6 SRH, SID 블록, 프로브 포트(`52010`/`52030`) 트래픽을 드롭(`TC_ACT_SHOT`)합니다. `v0.8.1`보다 뒤의 버전에서는 모든 단편이 계속 `flow_rules`를 건너뛰지만, 프로브 포트나 S-BFD 포트로 향하는 UDP 첫 번째 단편은 드롭합니다. 커널이 태그 하나를 제거한 뒤에도 프레임 안에 VLAN 태그가 남아 있는 프레임(중첩 태그)과 IPv4 또는 IPv6 헤더를 담기에 너무 짧은 프레임, UDP 헤더가 온전하지 않은 IPv4 UDP 패킷(비단편 또는 첫 번째 단편)도 드롭합니다. 다른 패킷을 실어 나르는 테넌트 패킷(IPIP, IPv6-in-IP, GRE, L2TP, MPLS-in-IP)도 폐기합니다. 기본값은 전부이며, `tenant_tunnels = "drop-local"`이면 이 노드, 이웃의 구성된 트랜스포트 또는 MPLS 게이트웨이 주소, 멀티캐스트, 브로드캐스트, `0.0.0.0`로 향하는 것만 폐기합니다. `v0.8.1`보다 뒤의 버전에서는 드롭하는 SID 블록 대상이 구성 기반 IPv6 SID 프리픽스 LPM map으로 정해집니다. map이 커밋될 때까지는 `v0.8.1`과 같이 두 기본 블록 `fd7e:7e00::/32`와 `fd7e:7e0f::/32`로 향하는 패킷을 폐기합니다.
- **핫 갱신 및 ABI 안전성**: `veerctl ebpf`은 순수 Rust에서 `SYS_bpf`를 직접 호출하며, 접근 전 반드시 `BPF_OBJ_GET_INFO_BY_FD`로 map의 `type`, `key_size`, `value_size`를 검증합니다. 핫 갱신은 `12.067 ms`, `0%` 손실이며 BPF map 총 `bytes_memlock`은 `71.6 KiB`(`2 vCPU`) / `233.3 KiB`(`40 vCPU`)입니다.
- **실험적 `End.BPF`(`te_end_bpf.bpf.c`)**: `SEG6_LOCAL_ACTION_END_T`(`table=254`)를 사용하며 `bpf_skb_pull_data` 없이 헬퍼 성공 시 `BPF_REDIRECT`를 반환합니다.
- **Multi-VRF 및 서비스 체인**: `vrf-c20`(`table 120`, 기능 `0xD020`)과 `vrf-sc`(`table 150`, `End.T 0xD050`)를 지원합니다.

## 관측성, 읽기 전용 RCA 및 제한적 쓰기

- **관측성 비용**: 4개 노드 실시간 Prometheus 시계열 총합은 `789`(예산 `< 2000`), 대역 외 스크레이프 대역폭은 `30.06 kbps`(예산 `< 100 kbps`)입니다. `EventShipperHandle`은 제한된 `mpsc::channel(128)`, 논블로킹 `try_send`, `2 s` HTTP 타임아웃으로 로컬 로테이션 JSONL과 VictoriaLogs에 전송합니다.
- **읽기 전용 LLM RCA(`crates/veerctl`)**: 누출 제거된 12개 평가 세트(`case_id`, `node_name`, 정책명을 제거한 원본 익명 텔레메트리)에서 결정론적 `heuristic`이 **`12/12`(`100.0%`)**, 격리 강화된 `local-claude`가 **`11/12`(`91.7%`)**를 기록했습니다. LLM 출력은 라우트 변경에 직접 연결되지 않습니다.
- **제한적 쓰기 가드레일(`policy_guard.rs`)**: 기본값은 `agent_write_enabled = false`(완전 읽기 전용)입니다. 활성화 시 `AgentConfig::validate`가 루프백 `metrics_bind`와 `32 B` 이상의 `api_write_token`을 강제합니다. 모든 변경은 Bearer 인증, `#[serde(deny_unknown_fields)]`, 수치 범위, 제어 문자 없는 `reason`, 2단계 dry-run/commit(일회용 BLAKE3 `dry_run_token`), 커밋 전 채널 permit 예약, 단조 시계 기반 속도 제한, 감사 로그가 필수입니다.

## 추가 문서

- [빠른 시작 및 설정 참조](quickstart.md)
- [운영 런북 및 원자적 롤백](runbook.md)
