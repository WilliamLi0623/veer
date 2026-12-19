# Stage 1 脱敏原始证据摘录（v2 整改闭环版）

> 本目录存放 `te-probe` v1 与 v2（Mythos 评审整改后）在 4 台实验节点上的脱敏实测输出摘录。

## 1. v2 二进制体积与测试

```text
x86_64-unknown-linux-musl/release/te-probe   1,012,144 bytes (0.97 MB)
aarch64-unknown-linux-musl/release/te-probe    861,728 bytes (0.82 MB)
cargo clippy --workspace --all-targets -- -D warnings -> 0 warnings
cargo test --workspace -> te-common: 5 passed, te-probe: 8 passed
```

## 2. v2 沙箱加固 `systemd` 下稳态 RSS

```text
WAT:     te_process_rss_bytes 1118208 (1.07 MB)
SJC-ARM: te_process_rss_bytes  995328 (0.95 MB)
TYO-ARM: te_process_rss_bytes  983040 (0.94 MB)
KIX-x86: te_process_rss_bytes 1155072 (1.10 MB)
```

## 3. C4 — `netlink IFLA_STATS64 rx_bytes` 真机实证（`SJC → TYO` `iperf3`）

```text
PRE    TYO SJC->TYO: capacity=1,700.0 Mbps  residual=1,700.0 Mbps
t=3.5s TYO SJC->TYO: capacity=1,700.0 Mbps  residual=1,165.7 Mbps
t=4.6s TYO SJC->TYO: capacity=1,700.0 Mbps  residual=    0.0 Mbps
```

## 4. C2 — 独立 4 时间戳 RTT 与非恒等式环路闭合误差（`WAT` 视角）

```text
te_edge_rtt_ms{src="1",dst="2"} 62.0228   | te_edge_indep_rtt_ms 62.2470 / 62.3950
te_edge_rtt_ms{src="1",dst="3"} 179.1114  | te_edge_indep_rtt_ms 179.4000 / 179.3359
te_edge_rtt_ms{src="2",dst="3"} 100.3732  | te_edge_indep_rtt_ms 100.5240 / 100.5340
te_edge_rtt_ms{src="2",dst="4"} 107.2124  | te_edge_indep_rtt_ms 107.2520 / 107.2600
te_edge_rtt_ms{src="3",dst="4"} 8.3395    | te_edge_indep_rtt_ms 8.6080 / 8.5740

# 非零真实闭合误差 |(fwd+rev) - sum(4ts_RTT)|
te_cycle_rtt_closure_error_ms{cycle="1-2-3"}   0.5995
te_cycle_rtt_closure_error_ms{cycle="1-2-4-3"} 0.7229
te_cycle_rtt_closure_error_ms{cycle="1-3-2"}   0.8216
te_cycle_rtt_closure_error_ms{cycle="1-3-4-2"} 0.9770
te_cycle_rtt_closure_error_ms{cycle="2-3-4"}   0.4669
te_cycle_rtt_closure_error_ms{cycle="2-4-3"}   0.4349
```

## 5. C3 — 64-bit 单调有序 `boot_epoch` 与重启重置

```text
SJC boot_epoch: 1885026236404391 -> 1885026359752737 (monotonic=True)
KIX peer_epoch_resets(peer=2)=1  stale_epoch_drops=0
```

## 6. M3 — `te_adj_mtu_verified` 与二分搜索收敛样本

```text
WAT: wg-sjc=1281 (verified=1, climbing), wg-tyo=1281 (verified=1, climbing)
SJC: wg-wat=1420 (verified=1), gre-tyo=1761 (verified=1, climbing), gre-kix=1280 (verified=0)
TYO: wg-wat=1420 (verified=1), gre-sjc=8976 (verified=1), gre-kix=1520 (verified=1, climbing)
KIX: gre-sjc=8976 (verified=1), gre-tyo=8976 (verified=1)
```

## 7. 验收 2（v2 复测：GRE 与 WG 双边单向 `+20 ms`）

```text
GRE SJC->KIX +20ms: d(fwd)=+20.0660ms  d(rev)=-0.3119ms  d(RTT)=+19.7541ms  d(indep_rtt)=+20.1150ms
WG  WAT->SJC +20ms: d(fwd)=+20.9053ms  d(rev)=-1.0742ms  d(RTT)=+19.8310ms  d(indep_rtt)=+19.7190ms
```

## 8. 隔离红线复核（v2 上线后）

```text
WAT:     te_probe=active nf_lwt=0 netem=0 p5211=0; prod-net 4 BGP Established (Since unchanged), igp_babel up
SJC-ARM: te_probe=active nf_lwt=0 netem=0 p5211=0
TYO-ARM: te_probe=active nf_lwt=0 netem=0 p5211=0; :5201 iperf3 running (PID 1613894)
KIX-x86: te_probe=active nf_lwt=0 netem=0 p5211=0
```
