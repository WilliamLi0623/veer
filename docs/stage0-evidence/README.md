# Stage 0 脱敏原始证据摘录

> 本目录存放 Stage 0 与 Mythos 复测阶段的关键命令输出（已脱敏，不含任何真实公网 IP、Tailscale IP、GUA 或密钥）。

## 1. C1 — `seg6` 内层 MTU 模型与 `WAT → KIX` TCP 黑洞复现/修复

```text
# C1a: 不设 route mtu（sr0 mtu 9000），WAT -> KIX 复现 PMTU 黑洞
$ ip -n srv6-lab route show table 1010
10.99.4.0/24  encap seg6 mode encap.red segs 1 [ fd7e:7e00:2:4:d010:: ] dev sr0 proto bgp scope link

$ ip netns exec srv6-lab ss -ti dst 10.99.4.1
ESTAB 0 497504 10.99.1.1%vrf-c10:38117 10.99.4.1:5211
  mss:8884 pmtu:8936 advmss:8884 bytes_sent:231021 bytes_acked:38 segs_out:29 segs_in:2
[  5] 0.00-4.00 sec 384 KBytes 0.79 Mbits/sec 0 sender
[  5] 0.00-4.17 sec 0.00 Bytes 0.00 Mbits/sec receiver

# C1b: 按补偿公式设 mtu 1444 (1420 - 40 + 64)
v4 s=1352: 1360 bytes from 10.99.4.1: icmp_seq=1 ttl=64 time=168 ms
v4 s=1353: ping: sendmsg: Message too long
v6 s=1332: 1340 bytes from fd7e:7e99:4::1: icmp_seq=1 ttl=64 time=168 ms
v6 s=1333: ping: sendmsg: Message too long

$ ip netns exec srv6-lab ss -ti dst 10.99.4.1
ESTAB ... mss:1328 pmtu:1380 advmss:1328 bytes_sent:1047829 bytes_acked:524598
[  5] 0.00-6.00 sec 27.9 MBytes 39.0 Mbits/sec 1139 sender
[  5] 0.00-6.17 sec 24.8 MBytes 33.7 Mbits/sec      receiver

# C1c: KIX 反向也设 mtu 1444 后 (-R)
[  5] 0.00-6.17 sec 67.8 MBytes 92.1 Mbits/sec 389 sender
[  5] 0.00-6.00 sec 63.9 MBytes 89.3 Mbits/sec     receiver

# C1d: srv6-full 2-SID 补偿验证
full 2-SID encap     (mtu 1420): s=1312 PASS (167 ms), s=1313 "ping: sendmsg: Message too long"
full 2-SID encap.red (mtu 1436): s=1329 "ping: sendmsg: Message too long"
```

## 2. M1 — `dst_cache` 绕过 IPv6 PBR（单 `seg6` 路由 + `taskset -c 0` + 双 `fwmark` 交替）

```text
# KIX (Debian 6.12.117+deb13-cloud-amd64), fwmark 1 -> gre-sjc, fwmark 2 -> gre-tyo
16:55:45.859261 gre-sjc Out IP6 fd7e:7e00:4::1 > fd7e:7e00:2:d010::: id 20239
16:55:45.984434 gre-sjc Out IP6 fd7e:7e00:4::1 > fd7e:7e00:2:d010::: id 20240  # fwmark 2 被绕过
16:55:46.097325 gre-sjc Out IP6 fd7e:7e00:4::1 > fd7e:7e00:2:d010::: id 20241
16:55:46.210207 gre-sjc Out IP6 fd7e:7e00:4::1 > fd7e:7e00:2:d010::: id 20242  # fwmark 2 被绕过

# SJC (Debian 6.12.121+deb13-arm64), fwmark 1 -> gre-tyo, fwmark 2 -> gre-kix
00:55:54.116190 gre-tyo Out IP6 fd7e:7e00:2::1 > fd7e:7e00:3:d010::: id 5459
00:55:54.220841 gre-tyo Out IP6 fd7e:7e00:2::1 > fd7e:7e00:3:d010::: id 5460   # fwmark 2 被绕过
00:55:54.326220 gre-tyo Out IP6 fd7e:7e00:2::1 > fd7e:7e00:3:d010::: id 5462
00:55:54.430686 gre-tyo Out IP6 fd7e:7e00:2::1 > fd7e:7e00:3:d010::: id 5463   # fwmark 2 被绕过

# WAT (Proxmox 7.0.14-34-pve), fwmark 1 -> wg-sjc, fwmark 2 -> wg-tyo
11:56:02.891032 wg-sjc Out IP6 fd7e:7e00:1::1 > fd7e:7e00:2:d010::: id 45025
11:56:02.960188 wg-sjc Out IP6 fd7e:7e00:1::1 > fd7e:7e00:2:d010::: id 45026   # fwmark 2 被绕过
11:56:03.028933 wg-sjc Out IP6 fd7e:7e00:1::1 > fd7e:7e00:2:d010::: id 45027
11:56:03.097314 wg-sjc Out IP6 fd7e:7e00:1::1 > fd7e:7e00:2:d010::: id 45032   # fwmark 2 被绕过
```

## 3. WG 外层 UDP 无分片 & `M3` DRG 原生 IPv6 补测

```text
# WAT wg-sjc 外层 UDP (内层 ping -M do -s 1392 = 1420 B)
11:56:50.201784 IP <WAT_LAN>.51911 > <SJC_PUBLIC_IP>.51921: UDP, length 1452
11:56:50.263838 IP <SJC_PUBLIC_IP>.51921 > <WAT_LAN>.51911: UDP, length 1452

# DRG 原生 IPv6 9000 B (s=8952)
SJC->KIX v6 s=8952: 8960 bytes from <KIX_GUA>: icmp_seq=1 ttl=62 time=108 ms
TYO->KIX v6 s=8952: ping: sendmsg: Message too long   # TYO 链路 MTU=1500，IPv6 RA 未带 mtu 9000

# TYO->KIX 原生 IPv6 + SRH Type 4 + ICMPv6
IP6 (hlim 62, next-header Routing (43)) <TYO_GUA> > <KIX_GUA>: RT6 (len=2, type=4, segleft=0, ...) ICMP6 echo request id=51966 seq=1
IP6 (hlim 62, next-header Routing (43)) <TYO_GUA> > <KIX_GUA>: RT6 (len=4, type=4, segleft=1, ...) ICMP6 echo request id=51966 seq=2
```

## 4. M10 & `rt_protos` 核查（`WAT`）

```text
/usr/share/iproute2/rt_protos:186  bgp
/usr/share/iproute2/rt_protos:187  isis
/usr/share/iproute2/rt_protos:188  ospf
/usr/share/iproute2/rt_protos:189  rip
/usr/share/iproute2/rt_protos:192  eigrp

# prod-net links (注意加载 ip_gre/ip6_gre 后内核生成了 DOWN 态 fallback 设备)
lo prod-net-lo prod-net-anycast gre0@NONE gretap0@NONE erspan0@NONE ip6tnl0@NONE ip6gre0@NONE wg-ibgp-sjc wg-sidereal
```

## 5. `sr-mpls` `AF_PACKET` 标签栈与 `seg6local` 计数

```text
SJC mgre-wat In  MPLS[2024(bos=0,ttl=64),1104(bos=1,ttl=64)] 10.99.1.3->10.99.4.3
KIX gre-sjc  In  MPLS[1104(bos=1,ttl=64)]                    10.99.1.3->10.99.4.3
TYO gre-kix  In  MPLS[2031(bos=0,ttl=64),1101(bos=1,ttl=64)] 10.99.4.3->10.99.1.3
WAT mgre-tyo In  MPLS[1101(bos=1,ttl=64)]                    10.99.4.3->10.99.1.3

# WAT/KIX End.DT46 计数（5×124 + 3×144 = 1052 B）
fd7e:7e00:1:d010::/64 encap seg6local action End.DT46 vrftable 110 packets 8 bytes 1052 errors 0 dev vrf-c10
fd7e:7e00:4:d010::/64 encap seg6local action End.DT46 vrftable 110 packets 8 bytes 1052 errors 0 dev vrf-c10
```
