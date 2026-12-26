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

PTP/GPS 시각 동기화 불필요. SDN 컨트롤러 불필요. DPDK 불필요. 정적 `musl` 바이너리 `veerd`(`~3.12 MiB` `x86_64` / `~2.47 MiB` `aarch64`)·`veerctl`(`~1.72 MiB` `x86_64` / `~1.41 MiB` `aarch64`).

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
cargo build --release -p veerd
sudo ./demo/run.sh        # 임시 netns 3개 생성, B → A에만 +80 ms 주입
```

<p align="center">
  <img src="docs/assets/demo-preview.svg" width="760" alt="Linux 7.0에서 sudo ./demo/run.sh 실제 출력">
</p>

**Linux `>= 6.12`**(SRv6 `next-csid` 활성)가 필요합니다(Debian 13 / Fedora 41+ / Arch 기본 지원, Ubuntu 24.04는 `linux-generic-hwe-24.04` 필요). macOS / Windows에서는 [`demo/lima.yaml`](demo/lima.yaml)을 사용하세요.

## 동작 방식

```mermaid
flowchart LR
  subgraph A["노드 A - veer"]
    P["인밴드 프로브<br/>(BLAKE3 인증)"] --> E["방향별 메트릭<br/>지연 · 지터 · 손실 · 대역폭"]
    E --> F["서명된 LSA 플러딩"]
    F --> C["헤드엔드 CSPF<br/>Color 10 / 20 / 30"]
    C --> D["DataplaneBackend"]
  end
  D -->|"srv6-usid · srv6-full · sr-mpls"| K[("Linux 커널<br/>seg6 / mpls 라우트<br/>+ TCX eBPF 분류기")]
  A <-. 프로브 .-> B["노드 B - veer"]
  A <-. 프로브 .-> R["릴레이 C - veer"]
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

- **3종 커널 백엔드**: `srv6-usid`(기본. 노드 홉 5개까지는 `40 B`, SRH 없음. 활성 노드 모두 Linux `6.12` LTS 또는 `7.0`에서 `veer/v3`이고 `usid_max_containers = 2`(기본)일 때만 6–11홉은 컨테이너 2개 + 축소 SRH로 `64 B`), `srv6-full`(128-bit SID + SRH), `sr-mpls`(over GRE).
- **공인/서비스 IPv6 불필요**: `srv6-usid`는 IPv4 WireGuard/GRE 터널 내부에 사설 ULA SID를 캡슐화합니다. 커널에서 IPv6를 비활성화(`ipv6.disable=1`)한 환경에서는 `sr-mpls`를 사용할 수 있습니다([빠른 시작](docs/i18n/ko/quickstart.md) 참조).
- **eBPF/TCX 분류기**: `~12 ms`·손실 `0%` 핫 업데이트, `BPF_OBJ_GET_INFO_BY_FD` ABI 검증, 테넌트 SRv6 주입 차단(`v0.8.1`보다 뒤의 버전에서는 구성 기반 fail-closed IPv6 SID 프리픽스 map; `v0.8.1`의 목적지 주소 필터는 기본 SID 블록 `fd7e:7e00::/32`, `fd7e:7e0f::/32` 두 개만 대상), 실험적 `End.BPF`.
- **멀티 트랜스포트 인접: IPv4/IPv6 듀얼스택 및 Multi-WAN 자동 선택(`v0.4.0`)**: 피어당 최대 4개의 사전 구성된 WireGuard 트랜스포트(`[[probe.adjacencies.transports]]`, `primary-only` / `failover`(복구 후 감쇠 복귀) / `per-direction`)를 지원하며, 기준 분리 Gauge + 시계 무관 방향별 차분·기준 스플라이싱, 블랙홀 내성 제어면 선택, 기능 게이트 `MsgType 9`(`PROTOCOL_VERSION = 2` 호환), 단조 최소 MTU, `RTM_NEWNEXTHOP` 원자 교체 및 `te_transport_*` / `/v1/graph.transports` 원격 측정을 Linux `6.12 LTS` 및 `7.0`에서 엔드투엔드 검증.
- **컨트롤 플레인 확장성·온디맨드 릴레이·예산 추정기(`v0.5.0+`)**: 기본 `relay_mode = "demand"`(`relay_rho = 2`)가 `PROTOCOL_VERSION = 2` 호환성을 유지한 채 풀메시 LSA 릴레이 복사본을 `d^2`에서 `d*(1+rho)`로 절감(`relay_mode = "blind"`로 즉시 롤백 가능). 역양자화 손실 임계값과 지수 백오프(`lsa_min_interval_ms = 2000`), 단조 시계 기반 Flood DB 정리(`probe.max_nodes`, `probe.flood_evict_after_s`), `veerctl estimate` 대역폭·할당량·시계열 모델링 및 아카이브된 Linux `7.0.14` 규모 벤치마크(`v0.7.0` 8/8 PASS: `N = 50` `13.22 MiB` / `1,066.2 kbps`, `N = 100 (d = 10)` `349.8 kbps` / `10.92 MiB`, `S-N32-demand-L0-adaptive` `222.8 kbps`, `S-N10-wg-v3-pq` `100.1 kbps` / `100%` 로테이션 성공; `v0.6.0` 22/22 병존; [`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived)).
- **단계적 안전 실행 모드·사전 진단·초기 설정 생성(`v0.3.0+`)**: `veerctl init`(`0600`, 기본 `observe`, CSPRNG PSK, `wg-<peer>-<tx>` 멀티 트랜스포트 자동 그룹화), `veerctl doctor`(18개 읽기 전용 및 익명 netns 진단, `scale_headroom`·`L16`·`fq flow_limit`·`sid_partition`·Route B `l2_mtu`·`wg_pq_psk`·Route C `l2_services` 포함), `veerctl estimate [--wire-epoch v2|v3]`, `veerd --check-config`, `--mode observe|simulate|apply`, `/v1/l2` 및 `veerctl plan`(netlink/WG 쓰기 방화벽). `v0.8.1`보다 뒤의 버전에서는 Observe/Simulate가 eBPF SID map도 쓰지 않으므로 고정 classifier를 사용할 때는 미리 채워야 합니다.
- **네이티브 양자내성 WireGuard PSK 로테이션 및 0바이트 PQ pair-MAC(`v0.7.0` 선택)**: 순수 Rust 하이브리드 `ML-KEM-768 + X25519`(`ml-kem = "=0.3.7"`, C 의존성 없음, `veerd`에만 링크)로 격리된 UDP `wg_pq_port = 52040`에서 `VerifiedRegistry` 인증 M1..M4 2PC, 단조 `tv_sec_frozen_135s` 교착 방지 래더, 외부 쓰기 보호, `wg_pq_drain`, 0바이트 `veer/v3/pair-mac-pq` P2P 인증 강화 및 듀얼 커널 실커널 T2 검증(`PQ-1..PQ-9`, 듀얼 트랜스포트 내장애성 및 실제 120 s 자연 rekey 포함, `scripts/test-wg-pq-psk-netns.sh`, [`docs/pq-wireguard.md`](docs/pq-wireguard.md)). `v0.8.0`에 포함되는 항목: 선택 항목인 `wg_endpoint_write_enabled`와 `wg_psk_write_enabled`로 NAT 엔드포인트 쓰기와 PSK 쓰기를 따로 제어하며, 미설정 시 `wg_write_enabled`를 상속합니다([`docs/pq-wireguard.md`](docs/pq-wireguard.md)).
- **`veer/v3` 노드 신원·Regime A·적응형 프로빙(`v0.6.0+`)**: 순수 Rust `ed25519-compact` 기반 Ed25519 서명(인그레스 피어별 검증 댐핑 포함) 및 X25519+BLAKE3 MAC, 서명된 `registry.toml`(`SIGHUP` 무중단 리로드·원자적 롤백 방지·폐기 즉시 정리 지원)과 E3 혼합 에포크 협상(실제 `v0.5.0` 혼합 `MX-N10` 검증), 신뢰성 `StructureLsa`/`MetricLsa` 분리(연장 전용 리프레시 힌트, 대상 CSNP 복구), 링크 상태는 원격 발신 노드 `256`개까지(`probe.max_nodes`는 `2..=256`이며, `veer/v3` 신원에서는 `1024`까지의 값도 로드되지만 더 이상 권장하지 않고 LSA 용량은 늘지 않음), Johnson SPT-DAG Flex-Algo(`N = 1000` `15.08 ms` / `1.46 MiB`는 합성 그래프의 계산 전용 벤치마크이며 지원 메시 규모가 아님, Flex NodeId를 `0xCFFF`까지 확장하는 `ua_alloc = "local-index"` 지원), 기본 활성 2-컨테이너 11홉 `srv6-usid`(`usid_max_containers = 2`, 메시 전역 `CAP16_MULTI_CONTAINER` 게이트, Stage 0 9/9 PASS), H17 적응형 프로브(`N = 32` TX `-52.8%`, 플랩 백오프 및 선택적 `probe.adaptive_active_max_k`), 전용 터널 인터페이스로 대량 데이터를 전달하는 링크는 기본 주기 유지(`v0.8.1`보다 뒤의 버전), `veerctl mesh keygen/validate/plan/render`, 22/22 PASS Linux `7.0.14` 아카이브(`N = 50` `13.39 MiB` `v3 enforce`, `N = 100 (d = 10)` `7.87 MiB` `v3 enforce`, [`docs/benchmarks.md`](docs/benchmarks.md#6-control-plane-scale--route-c-l2-tcx-v070--v060-archived)).
- **엄격한 MTU 가지치기·S-BFD 다중 경로 반사 및 Route B/C L2 E-Line(`v0.6.0+`)**: 정책별 `min_path_mtu`(`PolicyMtuInfeasible` / `RouteMtuBelowIpv6Min` 이벤트) 및 Flex-Algo `min_link_mtu`, Suurballe-Tarjan Color 30과 `SO_MARK` 다중 경로 반사·무응답 중 백업 프로브 결과를 기다리는 절체·백업 슬롯 히스테리시스(양방향 직결 단선 시에도 `v0.6.0` 호환 유지)·손실 상한을 크게 넘은 경로를 횟수 제한하에 홀드다운 중에도 벗어나는 `loss_constraint_escape`(`v0.8.1`보다 뒤의 버전), Route B L2 가이드([`docs/l2-route-b.md`](docs/l2-route-b.md)), 동결된 L2 ABI v1([`docs/l2-abi-v1.md`](docs/l2-abi-v1.md)), 및 선택형 Route C 네이티브 SRv6 L2 E-Line(`[[l2_services]]`·`End.DX2`·follower 2PC·`CAP16_END_DX2`·`GET /v1/l2`·듀얼 커널 T2 `scripts/test-l2-eline-netns.sh`, [`docs/l2-eline.md`](docs/l2-eline.md)). 복구에 캐리어가 필요한 경우 TI-LFA는 SID 주소 트래픽(Flex L3 정책과 Flex L2 의사회선)을 보호하지 않습니다(`flex_vrf_table` 사용 시 미검증). direct-LFA 복구는 영향을 받지 않습니다.
- **실제 커널 T1/T2 CI 및 A/B 비교 스위트(`v0.3.0+`)**: Linux `6.12 LTS`(`virtme-ng` KVM) 및 `7.0`에서 eBPF verifier, Flex-Algo TI-LFA, WireGuard NAT, 멀티 트랜스포트 듀얼스택/블랙홀 테스트, 6종 장애 주입, 혼합 에포크 `MX-N4`, 규모 스모크(`t2-scale-smoke`) 및 `veer` vs `babeld` vs 정적 라우팅 A/B 스모크 테스트를 자동 검증.
- **초경량 리소스**: 정적 `musl` `veerd ~3.12 MiB`(`x86_64`) / `~2.47 MiB`(`aarch64`), `veerctl ~1.72 MiB`(`x86_64`) / `~1.41 MiB`(`aarch64`), `veerd --rollback` 범위 롤백.
- **벤치마크 한계**: 물리 10GbE NIC가 없어 모든 수치는 단일 호스트 `veth` / 단일 코어 마이크로벤치마크입니다(RFC 2544 아님). **[docs/benchmarks.md](docs/benchmarks.md)** 및 **[docs/evidence.md](docs/evidence.md)** 참조.
- **문서**: [변경 이력(`v0.8.1`)](CHANGELOG.md) · [검증 및 A/B 근거(`v0.7.0`)](docs/evidence.md) · [장기 Soak 테스트 방법론](docs/soak-methodology.md) · [측정 모델](docs/measurement.md) · [벤치마크](docs/benchmarks.md) · [양자내성 WireGuard(영문)](docs/pq-wireguard.md) · [아키텍처](docs/i18n/ko/architecture.md) · [빠른 시작](docs/i18n/ko/quickstart.md) · [운영 런북](docs/i18n/ko/runbook.md) · 선택 모듈(기본 비활성): [`veerctl` / `te-rca`](docs/optional/te-rca.md) · [CONTRIBUTING](CONTRIBUTING.md) · [SECURITY](SECURITY.md)

## 라이선스

이중 라이선스 **`MIT OR Apache-2.0`**. 설계·코드 리뷰에 LLM을 보조 활용했으며, 모든 수치는 저장소 내 재현 가능한 스크립트와 단위 테스트로 검증되었습니다. 클린룸 구현이며 AGPL 코드를 복사하지 않았습니다.
