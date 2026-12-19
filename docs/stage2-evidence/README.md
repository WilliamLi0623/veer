# Stage 2 脱敏原始证据摘录

> 本目录存放 `te-agent`（`te-cspf` + `te-dataplane` 三后端 + 原生 `AF_NETLINK` 编程器）在 4 台实验节点上的脱敏实测输出摘录。

## 1. 二进制体积、单元测试与稳态 RSS

```text
x86_64-unknown-linux-musl/release/te-agent   1,185,456 bytes (1.13 MB)
aarch64-unknown-linux-musl/release/te-agent  1,006,456 bytes (0.96 MB)
cargo clippy --workspace --all-targets -- -D warnings -> 0 warnings (te-dataplane manifest unused libc on Windows target only)
cargo test --workspace -> 31 passed (te-common 5, te-cspf 6, te-dataplane 4, te-probe 8+8)

稳态 RSS (加固 systemd 沙箱下):
WAT:     1,316 kB (1.29 MB)
SJC-ARM: 1,172 kB (1.14 MB)
TYO-ARM: 1,184 kB (1.16 MB)
KIX-x86: 1,320 kB (1.29 MB)
```

## 2. 初始下发与 Color 10 / 20 / 30 端到端实测

```text
WAT proto 199 routes:
10.99.4.0/24  encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 table 1010 mtu 1444
10.99.4.20    encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 table 1020 mtu 1444
10.99.4.30    encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 table 1030 mtu 1444
blackhole fd7e:7e00::/32 dev lo metric 4096 pref medium
blackhole fd7e:7e0f::/32 dev lo metric 4096 pref medium

C10: 2/2 0% loss rtt=169.130ms
C20: 2/2 0% loss rtt=169.569ms
C30: 2/2 0% loss rtt=169.212ms
```

## 3. 验收 1 & 5：单向 `+30 ms`（`SJC gre-kix`）与 MBB 切换丢包

```text
PRE:  WAT C10 = 1->2->4 (fd7e:7e00:2:4:d010::) | KIX C10 = 4->2->1 (fd7e:7e00:2:1:d010::)
POST: WAT C10 = 1->2->3->4 (fd7e:7e00:2:3:4:d010::) | KIX C10 = 4->2->1 (fd7e:7e00:2:1:d010::) [未变]

MBB ping -i 0.02 -c 450 10.99.4.1 (跨越切换窗口):
450 packets transmitted, 450 received, 0% packet loss, time 9422ms
rtt min/avg/max/mdev = 170.073/192.099/257.459/14.245 ms
```

## 4. 验收 2：亚迟滞 `±2 ms`（5 s 周期）抖动

```text
真机 35s 窗口: C10 switches 1 -> 1 (delta=0)
单元测试 (3600s 确定性模拟): 0 switches
```

## 5. 验收 3：`wg-sjc down` 快速倒换与 `/v1/events` JSONL

```json
{"ts_unix_s":1797702104,"node":"wat","policy":"to-kix-c10","color":10,"backend":"srv6-usid","reason":"hysteresis_confirmed","old_hops":[1,2,4],"new_hops":[1,2,3,4],"old_cost_ms":78.99,"new_cost_ms":81.76}
{"ts_unix_s":1797702161,"node":"wat","policy":"to-kix-c30","color":30,"backend":"srv6-usid","reason":"fast_link_down_failover","old_hops":[1,2,3,4],"new_hops":[1,3,2,4],"old_cost_ms":79.76,"new_cost_ms":206.12}
{"ts_unix_s":1797702162,"node":"wat","policy":"to-kix-c10","color":10,"backend":"srv6-usid","reason":"failover","old_hops":[1,2,3,4],"new_hops":[1,3,4],"old_cost_ms":79.76,"new_cost_ms":94.18}
{"ts_unix_s":1797702162,"node":"wat","policy":"to-kix-c20","color":20,"backend":"srv6-usid","reason":"failover","old_hops":[1,2,3,4],"new_hops":[1,3,4],"old_cost_ms":79.76,"new_cost_ms":94.18}
```
```text
wg-sjc DOWN 期间 ping 10.99.4.30: 3 packets transmitted, 3 received, 0% packet loss, rtt=187.692ms
```

## 6. 验收 6：`kill -9` 与重启幂等对账

```text
KILLING PID=3587782 -> NEW PID=3593177
重启后 proto 199 路由表无重复、无遗留:
10.99.4.30    encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 table 1030 mtu 1444
10.99.4.0/24  encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 table 1010 mtu 1444
10.99.4.20    encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 table 1020 mtu 1444
blackhole fd7e:7e00::/32 dev lo metric 4096 pref medium
blackhole fd7e:7e0f::/32 dev lo metric 4096 pref medium
期间 ping -i 0.2 -c 25: 25 transmitted, 22 received (12% loss, 3 包丢于重启瞬态路由恢复窗口)
```

## 7. 验收 7：三后端可插拔切换（均 `verify_errors_total=0`, `apply_errors_total=0`）

```text
srv6-full: 10.99.4.0/24 encap seg6 mode encap segs 3 [ fd7e:7e0f:2::1 fd7e:7e0f:3::1 fd7e:7e0f:4::d010 ] dev sr0 mtu 1420
sr-mpls:   10.99.4.0/24 encap mpls 2024/1104 via 10.98.12.2 dev wg-sjc mtu 1412
srv6-usid: 10.99.4.0/24 encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 mtu 1444
```
*(说明：`sr-mpls` 在公网 WG 段需要独立的 `mpls_neighbors` 映射指向 `mgre-sjc` / `10.98.112.2`，当前配置默认沿用了探针 `wg-sjc` 接口，属已知待完善项。)*
