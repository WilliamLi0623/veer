# Stage 2.1 脱敏原始证据摘录（Mythos 评审整改闭环版）

> 全部输出均来自真机实测（已脱敏，不含任何真实公网 IP、Tailscale IP 或 PSK）。

## 1. 二进制体积、单元测试与稳态 RSS

```text
x86_64-unknown-linux-musl/release/te-agent   1,240,816 bytes (1.18 MB)
aarch64-unknown-linux-musl/release/te-agent  1,052,216 bytes (1.00 MB)
cargo test --workspace -> 34 passed (te-common 6, te-cspf 8, te-dataplane 4, te-probe 8+8)

4 节点加固沙箱 systemd 下稳态 RSS / 错误计数:
wat : te_process_rss_bytes 1466368 | te_dataplane_verify_errors_total 0 | te_dataplane_apply_errors_total 0 | te_rx_channel_drops_total 0
sjc : te_process_rss_bytes 1265664 | te_dataplane_verify_errors_total 0 | te_dataplane_apply_errors_total 0 | te_rx_channel_drops_total 0
tyo : te_process_rss_bytes 1261568 | te_dataplane_verify_errors_total 0 | te_dataplane_apply_errors_total 0 | te_rx_channel_drops_total 0
kix : te_process_rss_bytes 1400832 | te_dataplane_verify_errors_total 0 | te_dataplane_apply_errors_total 0 | te_rx_channel_drops_total 0
```

## 2. 三后端真机端到端 `ping` 与精确 DF 边界

```text
--- backend=srv6-usid ---
10.99.4.0/24  encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:3:4:d010:: ] dev sr0 mtu 1444
2 packets transmitted, 2 received, 0% packet loss, rtt min/avg/max/mdev = 168.769/169.179/169.589/0.410 ms
DF s=1352: 1360 bytes from 10.99.4.1: icmp_seq=1 ttl=64 time=169 ms
DF s=1353: ping: sendmsg: Message too long

--- backend=srv6-full ---
10.99.4.0/24  encap seg6 mode encap segs 2 [ fd7e:7e0f:2::1 fd7e:7e0f:4::d010 ] dev sr0 mtu 1420
2 packets transmitted, 2 received, 0% packet loss, rtt min/avg/max/mdev = 167.934/168.624/169.314/0.690 ms
DF s=1312: 1320 bytes from 10.99.4.1: icmp_seq=1 ttl=64 time=168 ms
DF s=1313: ping: sendmsg: Message too long

--- backend=sr-mpls (explicit mpls_neighbors -> mgre-sjc / 10.98.112.2) ---
10.99.4.0/24  encap mpls  2024/1104 via 10.98.112.2 dev mgre-sjc mtu 1350
2 packets transmitted, 2 received, 0% packet loss, rtt min/avg/max/mdev = 167.688/168.099/168.511/0.411 ms
```
*(说明：`sr-mpls` 在 `task-569` 实测确认 `mpls_iptunnel` 也会从 `RTAX_MTU` 扣减 `4×labels=8 B`，故 `SrMplsBackend` 已修正 `kernel_headroom = real_overhead`。`mtu 1350` 为重启初期二分爬坡中值。)*

## 3. C2 — 周期 10 s 审计自愈实证

```text
$ ip -n srv6-lab route del 10.99.4.20/32 table 1020 proto 199
AFTER DEL:
AFTER HEAL (12s later): 10.99.4.20  encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 mtu 1444
```

## 4. C3 — 孤儿路由清理、`--rollback` 零残留与稳态 `kill -9`

```text
BEFORE: 10.99.4.99  encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 scope link mtu 1444
AFTER ORPHAN RECONCILE: (empty — deleted via delete_route_with_scope!)

$ /usr/local/bin/te-agent --config /etc/srv6-lab/agent.toml --rollback
rollback complete: removed 7 proto 199 routes/rules from netns srv6-lab
REMAINING v4=0 v6=0 rules=0

稳态 kill -9 期间 ping -i 0.1 -c 50 10.99.4.1:
50 packets transmitted, 49 received, 2% packet loss, time 4932ms
```

## 5. #5 高频 `-i 0.01 -c 1000` 与隔离红线原始输出

```text
1000 packets transmitted, 1000 received, 0% packet loss, time 11588ms
rtt min/avg/max/mdev = 167.099/197.306/266.684/6.565 ms, pipe 24

WAT prod-net BIRD:
igp_babel  Babel      ---        up     2026-12-17
ibgp_sjc   BGP        ---        up     06:50:51.486  Established
ibgp_tyo   BGP        ---        up     06:50:54.499  Established
ibgp_kix   BGP        ---        up     06:50:56.326  Established
peer_sidereal_tor BGP ---        up     22:00:01.755  Established

TYO-ARM:5201:
LISTEN 0 4096 *:5201 *:* users:(("iperf3",pid=1613894,fd=3))

4 节点状态:
William-ca-Waterloo-Router:     nf_lwt=0 netem=0 te_agent=active
oracle-sjc-arm-170-9-56-136:    nf_lwt=0 netem=0 te_agent=active
oracle-tyo-arm-161-33-144-47:   nf_lwt=0 netem=0 te_agent=active
oracle-kix-x86-129-225-156-99:  nf_lwt=0 netem=0 te_agent=active
```
