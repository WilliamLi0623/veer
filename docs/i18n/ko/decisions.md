[English](../en/decisions.md) | [简体中文](../zh-CN/decisions.md) | [繁體中文](../zh-TW/decisions.md) | [日本語](../ja/decisions.md) | **한국어**

[README](../../../README.ko.md)로 돌아가기 | [아키텍처](architecture.md) | [빠른 시작](quickstart.md) | [운영 런북](runbook.md)

# 아키텍처 결정 요약(ADR)

이 문서는 **ADR-001~ADR-005**의 핵심 결론을 요약합니다. 공식 전문은 [`DECISIONS.md`](../../../DECISIONS.md)를 참조하세요.

## 결정 색인

| ADR | 날짜 | 상태 | 요약 |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 2026-12-19 | 채택됨 | 플러거블 백엔드(`srv6-usid`, `srv6-full`, `sr-mpls`), 인밴드 LSA 플러딩 + 헤드엔드 로컬 CSPF, 사설 DRG 평문 GRE 우선, `veth` 격리(`nf_hooks_lwtunnel = 0`), 클린룸 `MIT OR Apache-2.0`. |
| **ADR-002** | 2026-12-20 | 채택됨 | 순수 Rust 직접 `AF_NETLINK` 및 자체 CSPF(`rtnetlink`/`petgraph` 대체), 미할당 `proto 199`(`186` 대체), 전환 시간 계약(최적화 `≤ 25 s`, 장애 `< 1 s` / `< 300 ms`), 2PC 및 `--rollback` 필수화. |
| **ADR-003** | 2026-12-20 | 채택됨 | 표준 uAPI C eBPF(`clang 19`) + 순수 Rust `SYS_bpf`(`BPF_OBJ_GET_INFO_BY_FD` ABI 검증 포함), 실험적 `End.BPF`(`END_T table=254`, `BPF_REDIRECT`), Color 30 S-BFD(`20 ms / 80 ms`), Multi-VRF, 서비스 체인, 테넌트 격리. |
| **ADR-004** | 2026-12-20 | 채택됨 | 프로젝트 및 저장소 이름을 `sr-asymmetric-te`에서 **`veer`**로 변경. 7일 소크 기간 동안 호환성과 지표 연속성을 위해 Stage 1~4 crate/바이너리/KDF/관측성 식별자를 유지합니다. |
| **ADR-005** | 2026-12-20 | 채택됨 | 2계층 R430 64 B 벤치마크 방법론(폐루프 `pktgen + veth`와 순수 단일 코어 CPU 상한 분리 보고, 물리 RFC 2544 주장 배제), 읽기 전용 LLM RCA(`crates/te-rca`), 기본 비활성 제한적 쓰기 가드레일(`policy_guard.rs`). |

## 주요 트레이드오프

### ADR-001: 플러거블 데이터플레인 및 라이선스

- **백엔드 선택**: `srv6-usid`(기본값, 고정 `40 B`, SRH 없음)는 클라우드 Routing Header 위험을 피합니다. `srv6-full`은 128-bit SID 목록과 `service_chain_sids`를, `sr-mpls`는 MPLS-over-GRE 지원 구간을 담당합니다.
- **언더레이**: OCI DRG 사설 구간은 점보 MTU(`8976`) 보존을 위해 평문 GRE를 우선하며, 공인 WAN 구간은 커널 `wireguard.ko`(포트 대역 `51900+`)를 사용합니다.
- **라이선스**: 순수 클린룸 `MIT OR Apache-2.0`. `zebra-rs`, `cradle-rs`, `swgp-go`에서 아이디어만 참고하며 AGPL 코드는 복사하지 않습니다.

### ADR-002: 최소 의존성 및 전환 시간 계약

- **리소스 점유**: `rtnetlink`, `petgraph`, `hyper`, `nix`를 제외하여 정적 `musl` `te-agent`는 `1.245 MB`(`x86_64`) / `1.057 MB`(`aarch64`), 운영 RSS는 `1.39–1.62 MB`(목표 `8–15 MB`, 상한 `30 MB`)입니다.
- **프로토콜 번호**: Debian/Proxmox `/usr/share/iproute2/rt_protos`가 `186`을 `bgp`로 매핑하므로 운영 환경은 미할당 `199`로 이전했습니다.
- **안전성**: 2PC는 netlink 적용과 재조회 검증이 모두 성공한 뒤에만 활성 경로와 홀드다운 카운터를 갱신합니다.

### ADR-003: 순수 Rust eBPF 제어플레인 및 S-BFD

- **eBPF ABI**: 시스템 `clang`으로 uAPI C 바이트코드를 컴파일해 `aya` nightly 의존성을 제거하고, `BPF_OBJ_GET_INFO_BY_FD`로 map 구조 드리프트로 인한 메모리 손상을 방지합니다.
- **Color 30 S-BFD**: `vrf-c10` 내 `fast_probe_src`와 `fast_probe_reflector_ip`를 명시적으로 바인드하여 `ENETUNREACH`를 방지하고, 무음 종단 간 블랙홀에서 `p95 = 280.51 ms` 페일오버를 달성했습니다.

### ADR-004: 소크 안전 이름 변경 경계

- **향후 예약 이름**: `veerd`, `veerctl`, `veer-net`, `veer-te`, `veer-sr`.
- **소크 중 유지 식별자**: `te-agent`, `te-probe`, `te-ebpf-ctl`, KDF 도메인 문자열(`"sr-asymmetric-te sbfd v1"`, `"sr-asymmetric-te/v2/node-auth-key"`), `app="sr-asymmetric-te"`, `job="sr-asymmetric-te"`, `/usr/local/lib/sr-asymmetric-te/`.

### ADR-005: 정직한 벤치마크 및 AI 운영 가드레일

- **벤치마크 분리**: 실험 서버에 물리 10GbE NIC가 없으므로 폐루프 `pktgen + veth`와 순수 CPU 상한(`BPF_PROG_TEST_RUN` / VPP `26.06-release` `pg0`)을 분리 보고하며 물리 RFC 2544 NDR/PDR로 주장하지 않습니다. VPP는 `vpp.service`와 `dpdk_plugin.so`를 비활성화한 격리 검증기에서만 필요 시 실행합니다. Stage 5.1 실측에서 VPP `pg0`는 `15.04 / 8.86 / 8.30 Mpps`(전체 벡터 그래프), XDP 마이크로벤치는 `30.93 / 17.24* / 29.57 Mpps`(`Instant` 측정, `data_out_verified=true`, Mythos 재리뷰: `PASS WITH MINOR NOTES`)를 기록했습니다.
- **읽기 전용 RCA 및 제한적 쓰기**: `te-rca` 분석 경로에는 쓰기 권한이 없습니다. `PolicyGuard`는 기본 `agent_write_enabled = false`이며, 활성화 시 루프백 바인드, `≥ 32 B` Bearer 인증, 수치 범위, 일회용 BLAKE3 `dry_run_token` 2단계 커밋을 강제합니다.

## 단계별 보고서 및 독립 리뷰 색인

| 단계 | 보고서 원문 | 독립 리뷰 원문 |
| :--- | :--- | :--- |
| **Stage 0** | [`docs/stage0-matrix.md`](../../stage0-matrix.md) | [`stage0-mythos-review.md`](../../reviews/stage0-mythos-review.md) |
| **Stage 1** | [`docs/stage1-telemetry.md`](../../stage1-telemetry.md) | [`stage1-mythos-review.md`](../../reviews/stage1-mythos-review.md) |
| **Stage 2 / 2.1** | [`docs/stage2-control-plane.md`](../../stage2-control-plane.md) | [`stage2-mythos-review.md`](../../reviews/stage2-mythos-review.md) |
| **Stage 3 / 3.1** | [`docs/stage3-ebpf.md`](../../stage3-ebpf.md) | [`stage3-mythos-review.md`](../../reviews/stage3-mythos-review.md) |
| **Stage 4 / 4.1** | [`docs/stage4-hardening-and-chaos.md`](../../stage4-hardening-and-chaos.md) | [`stage4-mythos-review.md`](../../reviews/stage4-mythos-review.md) |
| **Stage 5 / 5.1** | [`docs/stage5-benchmark-and-ai-agent.md`](../../stage5-benchmark-and-ai-agent.md) | [`stage5-mythos-review.md`](../../reviews/stage5-mythos-review.md) / [`stage5.1-mythos-review.md`](../../reviews/stage5.1-mythos-review.md) |
