[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | **한국어**

# veer

*(이전 이름: `sr-asymmetric-te`)*

플러거블하고 가벼운 순수 Rust 기반 Linux 커널 **비대칭 Segment Routing 트래픽 엔지니어링** 데몬입니다(`MIT OR Apache-2.0`, 클린룸 구현).

인증된 인밴드 프로브와 게이지 고정(gauge fixing) LSA 플러딩으로 **실제 단방향 비대칭 지연, 지터, 패킷 손실, 잔여 대역폭**을 측정하고, 헤드엔드 로컬에서 3개 Color의 CSPF 경로를 계산하여 단일 추상화 `trait DataplaneBackend`를 통해 Linux 커널 데이터플레인에 반영합니다.

## 주요 기능 및 실측 리소스

- **3종의 플러거블 데이터플레인 백엔드**(`trait DataplaneBackend`, CSPF와 완전 분리):
  - `srv6-usid` *(기본값)*: SRv6 NEXT-C-SID + `encap.red` 단일 캐리어(고정 `40 B` 오버헤드, SRH 없음; `SJC↔TYO` Color 20 처리량 중앙값 `1789.38 Mbps` vs 순수 DRG GRE `1733.78 Mbps`, `≥ 90%` 충족).
  - `srv6-full`: 전체 128-bit SID + SRH(RFC 8754 / 8986). `service_chain_sids` 서비스 체인과 자동 MTU 재계산을 지원합니다.
  - `sr-mpls`: SR-MPLS over GRE(`mpls_router` / `mpls_iptunnel`). 명시적 `mpls_neighbors`와 레이블 검증을 지원합니다.
- **3개 TE Color**:
  - **Color 10 (`min-latency`)**: 단방향 지연 기반 홉 제한 방향성 Bellman-Ford(고손실·음수 사이클 소프트 폴백 포함).
  - **Color 20 (`widest-path`)**: 2단계 정확 최광 경로(병목 대역폭 최대화, 동률 시 최소 지연 우선).
  - **Color 30 (`disjoint-pair`)**: Bhandari/Suurballe 노드 분리 주/백업 경로 쌍과 **`20 ms / 80 ms` BLAKE3-MAC S-BFD 킵얼라이브**(무음 종단 간 블랙홀 전환 `p95 = 280.51 ms`, `10 s` 복구 홀드).
- **eBPF 데이터플레인 확장(`ebpf/`, `crates/te-ebpf`)**:
  - `veth-te` TCX 인그레스 분류기(우선순위 `flow_rules` → `dscp_map` → `lpm_rules_v4` → 기본값). IPv4 단편 안전성과 테넌트 SRv6/제어플레인 드롭(`TC_ACT_SHOT`)을 제공하며, 핫 룰 갱신은 **`12.067 ms`(`0%` 손실)**입니다. 순수 Rust `SYS_bpf` 접근 전에 `BPF_OBJ_GET_INFO_BY_FD`로 ABI를 검증합니다.
  - 실험적 `End.BPF`(`SEG6_LOCAL_ACTION_END_T`, `BPF_REDIRECT`, `bpf_skb_pull_data` 미사용), Multi-VRF(`vrf-c20`), 서비스 체인(`vrf-sc`, `table 150`)을 지원합니다.
- **초경량 정적 메모리 풋프린트**(정적 `musl`, C 의존성 없음, `Threads=1`):
  - `te-agent`: **`1.245 MB`**(`x86_64`) / **`1.057 MB`**(`aarch64`), 운영 RSS **`1.39–1.62 MB`**(`MemoryHigh=24M`, `MemoryMax=30M`).
  - `te-ebpf-ctl`: **`0.401 MB`**(`x86_64`) / **`0.358 MB`**(`aarch64`).
  - BPF map 총 `bytes_memlock`: **`71.6 KiB`**(`2 vCPU`) / **`233.3 KiB`**(`40 vCPU`).
  - 4개 노드 Prometheus 시계열 총합: **`789`**(예산 `< 2000`); 대역 외 15 s 스크레이프 대역폭: **`30.06 kbps`**(예산 `< 100 kbps`).
- **AI 운영 및 가드레일(`crates/te-rca`, `policy_guard.rs`)**:
  - **읽기 전용 RCA**: 누출 제거된 12개 카오스 평가 세트에서 결정론적 `heuristic`이 **`12/12`**, 격리 강화된 `local-claude`가 **`11/12`**를 기록했습니다.
  - **제한적 쓰기 가드레일**: 운영 기본값은 `agent_write_enabled = false`(완전 읽기 전용)입니다. 활성화 시 루프백 바인드, `≥ 32 B` Bearer 토큰, 필드 허용 목록, 엄격한 수치 범위, 2단계 dry-run/commit을 강제합니다(`12/12` 적대적 요청 정확 거부).

## 핵심 문서

- [아키텍처 상세](docs/i18n/ko/architecture.md)
- [빠른 시작 및 설정 참조](docs/i18n/ko/quickstart.md)
- [운영 런북 및 원자적 롤백](docs/i18n/ko/runbook.md)
- [아키텍처 결정 요약(ADR-001~ADR-005)](docs/i18n/ko/decisions.md)

## 빠른 빌드

```bash
# 워크스페이스 전체 단위 테스트 실행
cargo test --workspace

# 정적 musl 바이너리 크로스 컴파일
cargo build --release --target x86_64-unknown-linux-musl -p te-agent -p te-ebpf -p te-rca
cargo build --release --target aarch64-unknown-linux-musl -p te-agent -p te-ebpf

# eBPF 오브젝트 컴파일
make -C ebpf

# 모든 proto 199 라우트 및 규칙 원자적 롤백
/usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
```

## 단계별 보고서 및 독립 리뷰(원문 아카이브)

| 단계 | 범위 | 보고서 | 독립 리뷰 |
| :--- | :--- | :--- | :--- |
| **Stage 0** | 무코드 커널 PoC, DRG 매트릭스, 3종 백엔드, `seg6` MTU 보정식 | [`docs/stage0-matrix.md`](docs/stage0-matrix.md) | [`stage0-mythos-review.md`](docs/reviews/stage0-mythos-review.md) |
| **Stage 1** | `te-probe v2` 단방향 텔레메트리, 게이지 고정, netlink `IFLA_STATS64`, GTSM | [`docs/stage1-telemetry.md`](docs/stage1-telemetry.md) | [`stage1-mythos-review.md`](docs/reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | `te-cspf`(Suurballe, 2단계 최광), `te-dataplane`, `te-agent`, 2PC, `--rollback` | [`docs/stage2-control-plane.md`](docs/stage2-control-plane.md) | [`stage2-mythos-review.md`](docs/reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | TCX eBPF, `te-ebpf`, `End.BPF`, Multi-VRF, 서비스 체인, 테넌트 격리, S-BFD | [`docs/stage3-ebpf.md`](docs/stage3-ebpf.md) | [`stage3-mythos-review.md`](docs/reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | `/v1/geomap`, VictoriaLogs 전송, Grafana 지도, 3개 알림, 8개 카오스 시나리오 | [`docs/stage4-hardening-and-chaos.md`](docs/stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](docs/reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | R430 2계층 커널/XDP/VPP `26.06` 벤치마크(VPP `pg0`: `15.04 / 8.86 / 8.30 Mpps`, XDP 마이크로벤치: `30.93 / 17.24* / 29.57 Mpps`), 누출 제거 12건 RCA(`heuristic 12/12`, `local-claude 11/12`), 강화 가드레일(`12/12` + 실기 리플레이/속도 제한) | [`docs/stage5-benchmark-and-ai-agent.md`](docs/stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](docs/reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](docs/reviews/stage5.1-mythos-review.md) |

## 관련 리소스

- **아키텍처 결정 전문**: [`DECISIONS.md`](DECISIONS.md)
- **전체 로드맵**: [`docs/architecture-and-roadmap.md`](docs/architecture-and-roadmap.md)
- **Grafana Geomap 대시보드**: [`deploy/grafana/sr-asymmetric-te-geomap.json`](deploy/grafana/sr-asymmetric-te-geomap.json)
- **알림 규칙(피로 방지 3개 알림)**: [`deploy/observability/te-alerts.yml`](deploy/observability/te-alerts.yml)
- **멀티 배포판 패키지(`deb` / `rpm` / `apk` / `archlinux`, `amd64`·`arm64`)**: [`packaging/nfpm.yaml`](packaging/nfpm.yaml), [`packaging/selinux/README.md`](packaging/selinux/README.md)

## 격리 및 보안

모든 포워딩, 프로브, eBPF 훅, 라우트는 `netns: srv6-lab` 내부에 엄격히 격리되며 미할당 프로토콜 `proto 199`를 사용합니다. 호스트 라우팅, `prod-net`, Tailscale, `net.netfilter.nf_hooks_lwtunnel`(`0` 유지)은 변경하지 않습니다. 저장소에는 실제 공인 IP, Tailscale IP, 개인키, PSK가 포함되지 않습니다.

## 라이선스

이중 라이선스 **`MIT OR Apache-2.0`**. `zebra-rs`, `cradle-rs`, `swgp-go`의 설계 개념만 참고했으며(클린룸 구현), AGPL 코드는 복사하지 않았습니다.
