[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | **한국어**

<p align="center">
  <img src="docs/assets/veer-banner.svg" alt="veer" width="680">
</p>

<p align="center">
  <b>어느 방향이 느려졌는지 찾아내고, 그 방향만 우회합니다.</b>
</p>

<p align="center">
  <a href="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml"><img src="https://github.com/WilliamLi0623/veer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/WilliamLi0623/veer/releases"><img src="https://img.shields.io/github/v/release/WilliamLi0623/veer" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
  <img src="https://img.shields.io/badge/linux-%E2%89%A5%206.12-informational" alt="Linux">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-lightgrey" alt="Arch">
</p>

**veer**는 순수 Rust로 작성된 가벼운 Linux 데몬입니다. 노드 간 **각 방향의** 지연·손실·대역폭 변화를 측정하고, 헤드엔드에서 로컬로 경로를 계산하여 Linux 커널 기본 Segment Routing 데이터플레인(SRv6 / SR-MPLS)에 설치합니다.

PTP/GPS 시각 동기화 불필요. SDN 컨트롤러 불필요. DPDK 불필요. `~1.66 MiB` 정적 바이너리, RSS `~1.5 MB`.

> **상태: 초기 버전(`v0.1`).** 3개 클라우드 리전 4노드 실험 환경에서 7일 소크 테스트와 8종 카오스 시나리오를 검증했으며, 아직 프로덕션 배포 사례는 없습니다. 현재 바이너리 이름은 `te-agent` / `te-ebpf-ctl`이며, `v0.2`에서 `veerd` / `veerctl`로 전환 예정입니다([ADR-004](DECISIONS.md)).

## 왜 필요한가

`ping`은 왕복 지연(RTT)만 측정합니다. `40 ms`에서 `120 ms`로 증가해도 `A → B`인지 `B → A`인지 구분할 수 없으며, OSPF·IS-IS·RTT 기반 라우팅도 마찬가지입니다.

```text
            정상          B → A에만 +80 ms 지연 주입
A → B       20 ms         20 ms     ✓ 직결 경로 유지
B → A       20 ms        100 ms     ✗ B → A만 릴레이 C 경유(~30 ms)로 우회
ping RTT    40 ms        120 ms     ← 평소에는 왕복 합계만 보임
```

## 60초 단일 머신 데모

```bash
git clone https://github.com/WilliamLi0623/veer && cd veer
cargo build --release -p te-agent
sudo ./demo/run.sh        # 임시 netns 3개 생성, B → A에만 +80 ms 주입
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="Linux 7.0.14에서 sudo ./demo/run.sh 실제 출력">
</p>

**Linux `>= 6.12`**(SRv6 `next-csid` 활성)가 필요합니다(Debian 13 / Fedora 41+ / Arch 기본 지원, Ubuntu 24.04는 `linux-generic-hwe-24.04` 필요). macOS / Windows에서는 [`demo/lima.yaml`](demo/lima.yaml)을 사용하세요.

## 동작 방식

```mermaid
flowchart LR
  subgraph A["노드 A — veer"]
    P["인밴드 프로브<br/>(BLAKE3 인증)"] --> E["방향별 메트릭<br/>지연 · 지터 · 손실 · 대역폭"]
    E --> F["서명된 LSA 플러딩"]
    F --> C["헤드엔드 CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid · srv6-full · sr-mpls"| K[("Linux 커널<br/>seg6 / mpls 라우트<br/>+ TCX eBPF 분류기")]
  A <-. 프로브 .-> B["노드 B — veer"]
  A <-. 프로브 .-> R["릴레이 C — veer"]
```

## 측정할 수 있는 것과 없는 것

동기화된 시계 없이 **절대 단방향 지연은 수학적으로 식별 불가능**합니다. **veer**는 롤링 하한 기준선에 고정하며 유휴 상태의 양방향 대칭을 가정합니다:

- **직접 신뢰 가능**: `A→B` vs `B→A` 기준선 대비 변화량, 동일 출발/도착 경로 차, 방향성 사이클 합, 4 타임스탬프 독립 RTT 검증, 방향별 손실·지터.
- **가정에 의존**: 절대 단방향 지연, 잔여 대역폭 추정(Color 20 기본 비활성).

자세한 유도와 한계는 **[docs/measurement.md](docs/measurement.md)**(영문)를 참고하세요.

## 기존 도구와의 관계

| 도구 | 주요 목적 | 방향별 지연 인식 | veer와의 관계 |
| :--- | :--- | :--- | :--- |
| **FRR** (`pathd` / PCEP) | 종합 라우팅 스위트 | IGP/TE 메트릭 | BGP/IGP와 병행, veer가 방향별 제어 추가 |
| **BIRD** | BGP / OSPF / Babel | 아니요 | 공존 가능(별도 프로토콜 ID 사용) |
| **babeld** (Babel-RTT) | RTT 메시 라우팅 | 왕복만 | 가장 유사; veer는 방향 분리 + SR 사용 |
| **VPP** | 사용자 공간 DPDK | 해당 없음 | veer는 기본 커널 데이터플레인 사용 |
| **Cilium** | Kubernetes eBPF | 해당 없음 | 영역이 다름(클러스터 내부 vs 사이트 간 WAN) |
| **Tailscale / WireGuard** | 암호화 메시 | 도달성 중심 | 상호 보완(동일 호스트 공존 검증) |

## 주요 기능 및 문서

- **3종 커널 백엔드**: `srv6-usid`(기본, 고정 `40 B`), `srv6-full`(128-bit SID + SRH), `sr-mpls`(over GRE).
- **eBPF/TCX 분류기**: `~12 ms`·손실 `0%` 핫 업데이트, `BPF_OBJ_GET_INFO_BY_FD` ABI 검증, 테넌트 SRv6 주입 차단, 실험적 `End.BPF`.
- **초경량 리소스**: 정적 `musl` `~1.66 MiB`(`x86_64`) / `~1.39 MiB`(`aarch64`), RSS `~1.5 MB`, `te-agent --rollback` 원자적 롤백.
- **벤치마크 한계**: 물리 10GbE NIC가 없어 모든 수치는 단일 호스트 `veth` / 단일 코어 마이크로벤치마크입니다(RFC 2544 아님). **[docs/benchmarks.md](docs/benchmarks.md)** 참조.
- **문서**: [측정 모델](docs/measurement.md) · [벤치마크](docs/benchmarks.md) · [아키텍처](docs/i18n/ko/architecture.md) · [빠른 시작](docs/i18n/ko/quickstart.md) · [운영 런북](docs/i18n/ko/runbook.md) · [`DECISIONS.md`](DECISIONS.md) · 선택 모듈(기본 비활성): [`te-rca`](docs/optional/te-rca.md) · [CONTRIBUTING](CONTRIBUTING.md) · [SECURITY](SECURITY.md)

## 라이선스

이중 라이선스 **`MIT OR Apache-2.0`**. 설계·코드 리뷰에 LLM을 보조 활용했으며, 모든 수치는 저장소 내 재현 가능한 스크립트와 단위 테스트로 검증되었습니다. 클린룸 구현이며 AGPL 코드를 복사하지 않았습니다.
