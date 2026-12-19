# Stage 1 脱敏原始证据摘录

> 本目录存放 `te-probe` 在 4 台实验节点（`WAT` / `SJC-ARM` / `TYO-ARM` / `KIX-x86-2`）上的实测输出摘录（全脱敏，不含任何真实公网 IP、Tailscale IP 或 PSK）。

## 1. 二进制体积与单元测试

```text
x86_64-unknown-linux-musl/release/te-probe   971,728 bytes (0.93 MB)
aarch64-unknown-linux-musl/release/te-probe  828,272 bytes (0.79 MB)
cargo clippy --workspace --all-targets -- -D warnings -> 0 warnings
cargo test --workspace -> te-common: 6 passed, te-probe: 8 passed
```

## 2. 资源占用与 `systemd` 监控（`VmRSS` / `VmHWM` / `CPU`）

```text
WAT:     PID 3535876 Threads=1 VmRSS=1008 kB VmHWM=1008 kB CPU=0.3% MemoryCurrent=528384  MemoryPeak=1835008
SJC-ARM: PID  531912 Threads=1 VmRSS= 944 kB VmHWM= 944 kB CPU=0.4% MemoryCurrent=262144  MemoryPeak=1814528
TYO-ARM: PID 1706470 Threads=1 VmRSS= 956 kB VmHWM= 956 kB CPU=0.3% MemoryCurrent=286720  MemoryPeak=2019328
KIX-x86: PID  152220 Threads=1 VmRSS=1028 kB VmHWM=1028 kB CPU=0.3% MemoryCurrent=294912  MemoryPeak=1953792
```

## 3. 全网 4 节点收敛与 `node_clock_potential_ms`（首次上线 8 s）

```text
# WAT 视角
te_auth_failures_total 0
te_cycle_inconsistency_total 0
te_node_clock_potential_ms{node="1"} 0.000000
te_node_clock_potential_ms{node="2"} 310283419.309000      # ~3.59 天
te_node_clock_potential_ms{node="3"} 5495373386.953919     # ~63.6 天
te_node_clock_potential_ms{node="4"} 128543037.916050      # ~1.49 天

# SJC->KIX 四节点各自计算值一致性：
WAT=52.1022ms  SJC=52.1021ms  TYO=52.1021ms  KIX=52.1027ms

# 60s 周期后全网 10 条邻接 DF MTU 自检全部收敛：
WAT: wg-sjc=1420, wg-tyo=1420
SJC: wg-wat=1420, gre-tyo=8976, gre-kix=8976
TYO: wg-wat=1420, gre-sjc=8976, gre-kix=8976
KIX: gre-sjc=8976, gre-tyo=8976
```

## 4. 验收 2：单向 `+20 ms` 延迟注入（`SJC gre-kix`）

```text
BASE:   SJC->KIX=52.0041ms  KIX->SJC=55.2329ms  RTT=107.2370ms  SJC->TYO=47.3745ms  TYO->KIX=5.4513ms
INJECT: SJC->KIX=71.5443ms  KIX->SJC=55.6711ms  RTT=127.2154ms  cycle_inc=0
DELTA:  d(SJC->KIX)=+19.5402ms  d(KIX->SJC)=+0.4382ms  d(RTT)=+19.9784ms  d(SJC->TYO)=-0.0555ms  d(TYO->KIX)=+0.2944ms
```

## 5. 验收 3：单向 `1%` 丢包注入（`SJC gre-kix`, 115 s）

```text
SJC view: SJC->KIX long=0.01700 short=0.01700 | KIX->SJC long=0.00000 short=0.00000
KIX view: SJC->KIX long=0.01700 short=0.02000
```

## 6. 验收 4：墙钟 `+500 ms` 阶跃免疫（稳态，`KIX-x86-2`）

```text
te_edge_delay_ms{src="1",dst="2"}: delta=+0.0260ms
te_edge_delay_ms{src="1",dst="3"}: delta=+0.0085ms
te_edge_delay_ms{src="2",dst="1"}: delta=-0.0425ms
te_edge_delay_ms{src="2",dst="3"}: delta=-0.0373ms
te_edge_delay_ms{src="2",dst="4"}: delta=-0.0597ms
te_edge_delay_ms{src="3",dst="1"}: delta=-0.0202ms
te_edge_delay_ms{src="3",dst="2"}: delta=+0.0378ms
te_edge_delay_ms{src="3",dst="4"}: delta=-0.0454ms
te_edge_delay_ms{src="4",dst="2"}: delta=-0.0517ms
te_edge_delay_ms{src="4",dst="3"}: delta=+0.0275ms
CLEAN_MAX_CLOCK_STEP_SHIFT_MS = 0.0597
```

## 7. 验收 5：有向环路守恒（`SJC /v1/graph.json`）

```text
label    forward_sum_ms  reverse_sum_ms  rtt_sum_ms  closure_error_ms
1-2-3        159.825361      181.672687  341.498048               0.0
1-2-4-3      167.244518      190.060729  357.305247               0.0
1-3-2        181.672687      159.825361  341.498048               0.0
1-3-4-2      190.060729      167.244518  357.305247               0.0
2-3-4        108.856546      107.887661  216.744207               0.0
2-4-3        107.887661      108.856546  216.744207               0.0
```

## 8. 验收 6：`boot_epoch` 重启平滑重置（重启 `SJC-ARM`）

```text
Epoch resets for peer=2 (within 2s): WAT=1  TYO=1  KIX=1
KIX delay right after restart: SJC->KIX=52.0131ms (pre=51.6534ms)  KIX->SJC=55.3855ms (pre=55.8393ms)
```

## 9. `SO_TIMESTAMPING` 对比（`KIX-x86-2`, 25 s）

```text
用户态 CLOCK_MONOTONIC_RAW: RSS=1052672  jitter(SJC->KIX)=5.3478ms  jitter(TYO->KIX)=0.1926ms
SO_TIMESTAMPING:           RSS=1052672  jitter(SJC->KIX)=1.0679ms  jitter(TYO->KIX)=0.1509ms
```
*(注：用户态采样紧接 1% 丢包测试结束，SJC→KIX 抖动包含残留瞬态；TYO→KIX 稳定边上内核软件打戳仅降低 ~0.04 ms。)*
