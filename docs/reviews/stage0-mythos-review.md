# Stage 0 独立评审报告(`sr-asymmetric-te`)

> 评审依据仅限所给 6 份材料,未调用工具、未上机复测。因此无法给出精确行号,下文以「文件 + 步骤编号/代码片段」定位。凡涉及内核行为的推断均标注「推导」并附复测命令:它们与文档自身数据逐点吻合,但内核源码细节是凭记忆引用的,须上机确认。

---

## 0. 总评与结论

**结论:有条件 Go。**

- **Stage 1 可以启动**,前提是其范围为测量/遥测/洪泛(我只看到 Stage 0 节选,这是按文中「免时钟同步单向延迟」推断的)。它不依赖下面有问题的数据面 MTU 语义。
- **Stage 0 不得标记为「全部验收项通过」**。`docs/stage0-matrix.md` §1 的这句话应撤回,改为「6 项中 2 项通过、4 项部分通过」。
- **Stage 2(数据面编程)No-Go**,直到 C1、C2、M1 关闭。

核心问题有三个:

1. 文档对 seg6 MTU 行为的解释是错的。「内核自动 PMTU」并不存在,默认后端 `srv6-usid` 在 DRG 上能跑是数值巧合。头条路径 `WAT↔KIX` 从未跑过 TCP,按文档自身数据推导大概率是黑洞。
2. 脚本存在可触碰隔离红线的路径:在 root netns 按通用名无条件删接口,`NETNS` 无黑名单。
3. `dst_cache` 实验没有命中缺陷的触发条件,「6.12 与 7.0 行为一致」的结论无效。

---

## 1. 验收标准逐条核对

| # | 标准 | 判定 | 问题 |
| :-- | :-- | :-- | :-- |
| 1 | 去程仅经 SJC、回程仅经 TYO,抓包确认 | **通过(证据弱)** | 仅 ICMP,16 包 / 5 次 ping。无 pcap 或原始日志入库。`verify-dataplanes.sh` 完全不校验非对称性,往返都走 SJC 也会全绿。 |
| 2 | 外层无 Routing Header,开销 40 B | **通过** | 抓包 `next-header IPIP(4)` 与 1380/1381 边界互相印证。§4.1 的 `packets 8 bytes 1052` 可分解为 5×124 + 3×144,自洽。但「固定 40 B(最多 6 跳)」表述错误,见 M8。 |
| 3 | DRG 上 GRE / 原生 IPv6 / SRH 通或不通均有记录 | **部分通过** | GRE 三条链路齐全。原生 IPv6 与 SRH 只测了 `SJC→TYO`、`SJC→KIX` 单向;`TYO↔KIX` 和所有反向缺失。§1 称 `SJC→KIX`「原生 IPv6 9000 B 无分片」,但 §3 表中该链路没有 IPv6 MTU 行,且注明 KIX 安全列表拦了 `proto 41`,属过度声明。 |
| 4 | `ping -M do` 实测 MTU 与配置一致 | **部分通过** | 单段(WG 1420、GRE 8976、mGRE 1396)成立。端到端 seg6 的「1381 拒」未区分本地 `EMSGSIZE` 与静默丢包,见 C1。WG 只测了隧道内 MTU,未抓外层 UDP 确认 underlay 无分片。 |
| 5 | WAT↔SJC WG 吞吐 ≥ 裸 80% | **证据不足** | `SJC→WAT` 首测 77.9% 不达标,改 `-t 8` 重测后才达标,属事后改参。全部 n=1、未交替、RTT 62 ms 下 5–8 s 被慢启动主导。 |
| 6 | prod-net BGP/Babel、Tailscale 前后不变 | **部分通过** | 「Babel 邻居数」被替换成「8 routes」。只有 WAT 给了 BGP 证据,其余三台只有断言。未对比 `ip -n prod-net link`,见 M10。补装软件包和新增 OCI 安全列表规则没有清单。 |

---

## 2. 数据面结论技术审视

### 2.1 `sr0 mtu 9000`、不写路由 `mtu`、`srv6-full` MSS 黑洞:三条踩坑是同一个根因,且被误判

**推导**:seg6 路由的内层 MTU = 路由 `mtu` 度量(未设则取出口设备 `sr0` 的 MTU)− `lwtunnel_headroom`。它与真实出口 underlay 的 MTU 无关。headroom 按 `40 + SRH 长度` 计算,`encap.red` 单 SID 实际省掉了 SRH,但 headroom 仍按 64 B 计(高估 24 B)。

用文档自己的 5 个数据点检验,全部吻合:

| 文档数据点 | 按此模型计算 | 吻合 |
| :-- | :-- | :-- |
| §6.2 路由 `mtu 1380` 时 `s=1311` 被拒 | 1380 − 64 = 1316,最大 `s` 为 1288(若 headroom 为 40 则 1311 应通过) | ✓ |
| §6.2 路由 `mtu 1420` 时 `s=1351` 被拒 | 1420 − 64 = 1356,最大 `s` 为 1328 | ✓ |
| §6.3 SRH 1-SID 协商出 `mss 8896` | 9000 − 64 − 40 = 8896 | ✓ |
| §6.1 `sr0 1500` 卡死吞吐 | 1500 − 64 = 1436 | ✓ |
| `srv6-usid` 在 DRG 上恰好 8936/8937 | 9000 − 64 = 8936,恰等于真实值 8976 − 40 | ✓(巧合) |

由此得出四点:

1. **「去掉路由 mtu 让内核自动 PMTU」是误判。** 内核没有把 underlay MTU 反馈给内层。超限外层包在 `ip6_fragment` 被丢弃,ICMPv6 PTB 发给本机 `tunsrc`,内层源收不到任何信号。§6.3 的「0 Mbps」就是这个机制的直接证据。
2. **黑洞不是 SRH 特有的。** 根因是 `sr0=9000` 大于真实 underlay。`srv6-usid` 能跑只因为高估的 24 B 恰好等于 9000 − 8976。换任何 underlay MTU 巧合就消失。
3. **`WAT↔KIX` 默认后端大概率不能承载 TCP 大包。** 两端内层 MTU 都被算成 8936(MSS 8896),真实可用为 1380。文档在这条路径上只跑过 ICMP,所有 TCP 吞吐都是 `SJC→TYO` 单跳。验收用的头条路径从未跑过一条 TCP 流。
4. **中间跳瓶颈从未被测。** 回程 `KIX→TYO→WAT` 的首跳是 8976、次跳是 1420,瓶颈在中间。ping 的 1381 请求在 WAT 本地就被拒,所以回程方向超限时 TYO 的 PTB 能否生效完全没有验证。按上面的机制,它到不了内层源。

**修正**:路由必须写 `mtu`,值为补偿后的数:`路由 mtu = 路径各跳最小 underlay MTU − 真实开销 + 内核 headroom`。

| 场景 | 真实开销 | 内核 headroom | 路由 `mtu` |
| :-- | :-- | :-- | :-- |
| usid `encap.red` 单 carrier,WG 1420 | 40 | 64 | **1444**(内层 1380,MSS 1340) |
| usid `encap.red` 单 carrier,GRE 8976 | 40 | 64 | **9000** |
| full 2-SID `encap`,WG 1420 | 80 | 80 | **1420** |
| full 2-SID `encap.red`,WG 1420 | 64 | 80 | **1436** |
| full 1-SID `encap`,GRE 8976 | 64 | 64 | **8976** |

**复测命令**(关闭 C1 的必要条件):

```bash
# a) 现状应复现黑洞:WAT→KIX 经 usid 跑 TCP,同时看 MSS
ip netns exec srv6-lab ip vrf exec vrf-c10 iperf3 -c 10.99.4.1 -B 10.99.1.1 -p 5211 -t 30
ip netns exec srv6-lab ss -ti dst 10.99.4.1          # 预期 mss≈8896

# b) 加补偿 mtu 后:1353 应立即报 "Message too long"(本地 EMSGSIZE,而非超时)
ip -n srv6-lab route replace 10.99.4.0/24 table 1010 proto 186 mtu 1444 \
    encap seg6 mode encap.red segs fd7e:7e00:2:4:d010:: dev sr0
ping -I 10.99.1.1 -M do -s 1353 -c 1 10.99.4.1       # 需在 vrf exec 下运行

# c) KIX→WAT 反向大包(中间跳瓶颈):UDP 1400 B 与 TCP 各一次
```

`sr-mpls` 是三个后端里唯一 PMTU 语义正确的:路由 `dev` 就是真实出口,1388 = 1396 − 8 由内核正确扣减。

### 2.2 `uDT46 /64` 对 `uN /48` 的 LPM

- FIB 的最长前缀匹配是确定性的,「稳定压过」近乎同义反复。实验真正证明的是两类 `seg6local` 路由可以共存,且移位后能命中 `/64`。这一点成立。
- **真正的风险没有被识别**:`d010` 与 NodeID 共用同一个 16 位空间。若将来某节点 ID 落在功能号区间,路径「经 X 再到该节点」会在 X 上被误解封装进 VRF。必须划分全局 ID 段和本地功能段并在配置校验中强制执行(M8)。
- `verify-dataplanes.sh` 第 2 节只对 `ip route get` 的输出做文本匹配,属控制面检查。应加上 `count` 计数器增量断言。

### 2.3 `sr-mpls`

- 双标签转发/弹出抓包和「WG 丢 MPLS(`TX errors +2`)」证据充分,结论成立。
- `net.mpls.platform_labels=1048575`(`setup-node.sh` 步骤 3)会让每个 netns 分配约 8 MB 内核标签表。实际只用了 4 个标签,在 962 MiB 的 KIX 上没有必要,按需设为 4096 即可。
- GRE 默认带 DF,MPLS 内层没有 PTB 回传路径。underlay MTU 一旦下降就是静默黑洞,Stage 2 必须由控制面下发 MTU。

### 2.4 `dst_cache` 实验无效(M1)

- **动态测试**:文档已承认被 `genid` 递增混淆。
- **静态测试**:预置规则后发单一流,只证明首次外层查表遵守 `ip rule`,完全没有测到缓存。缺陷的触发条件是同一条 seg6 路由被应解析到不同外层路由的两类流先后使用,且中间没有任何 rule/route 变更。
- §5.1 的多 Color 测试用的是两条不同路由,各有各的缓存,同样不触及。
- `dst_cache` 是 per-CPU 的,不绑核的测试即便设计正确也会偶然通过。
- 文档没有给出「上游 7.0-rc8 补丁」的 commit ID 和标题,也没有确认 Debian 6.12.1xx 是否已回移。我无法从材料中核实该补丁的确切范围。我记忆中相近的修复是 input/output 两条路径共用同一缓存的问题,与文档描述的「多 fwmark/VRF 共享」未必是同一件事,请以 commit 为准。
- 「6.12 与 7.0.14 行为一致」因此不成立,应改为「未测出差异,测试未覆盖触发条件」。

**正确测法**:

- 用单条 seg6 路由,配两条规则:`fwmark 1 → 表 A(gre-sjc)`、`fwmark 2 → 表 B(gre-tyo)`,都只含外层 SID 的路由。
- `taskset -c 0` 绑核,先发 mark 1 再发 mark 2,中间不动任何 rule/route,然后调换顺序再测。
- 本地始发(output 路径)和经 veth 转发(input 路径)各测一遍,且两条路径交叉预热。

**补充风险(推导)**:seg6 外层查表会带上内层包的 `skb->mark`。Stage 2 只要存在 IPv6 的 `fwmark N lookup <color 表>` 规则,外层 SID 查表就会落进 color 表。文档给的缓解「外层固定查 main」需要落实为一条高优先级规则:`ip -6 rule add pref 100 to fd7e:7e00::/32 lookup main`(full/SVC 前缀同理)。

### 2.5 OCI DRG 结论

- **「DRG 1:1 Private NAT」只观察到现象,机制未查明。** 据我所知这不是 DRG 的公开原生能力。文档需写明是哪个 OCI 对象在做映射、是否无状态、是否对所有协议对称。KIX 没有映射(`10.2.0.z` 两侧相同),说明拓扑是异构的。在查明之前,不应把它当平台属性写进架构文档。
- **「原生 IPv6 经 DRG 骨干」未证实。** `hlim=62` 和 RTT 相近不足以排除 GUA 互访走 IGW 加 OCI 骨干。需要 VCN 路由表截图(脱敏)或摘掉 IGW 路由后复测。
- **原生 IPv6/SRH 的结论在当前架构中没有被消费。** 所有 SRv6 都跑在 GRE(IPv4 外层)或 WG 里。请在文档中明确它只是备选承载的记录。SRH 只测了小包和 ≤2 个 SID。
- **NIC 链路 MTU 1500 + 路由 `mtu 9000`**(TYO、KIX)能收发 9000 B,依赖的是驱动不强制 TX 长度和 RX 缓冲模式,不是受支持的配置。驱动更新、XDP 或 GRO 设置变化都可能让它失效。要么经你批准把链路 MTU 规范化为 9000(这触及「不改物理 NIC」红线,需要明确决策),要么在 Stage 1 守护进程启动时做 DF 自检并在邻接上降级。
- **Plain GRE 无认证、无加密**。ADR 决策 3 只论证了性能。Stage 1 须补上:安全列表把 proto 47 限定到对端地址,LSA 认证不得依赖源 IP,`te0` 入口按 SRv6 域边界过滤目的地址落在 SID 块内的外来包。

### 2.6 吞吐数据的统计效力(M2)

- 所有数据都是 `-t 5`、n=1。RTT 100 ms 下慢启动占比很大,重传数从 0 到 14,342 不等。
- Plain GRE(1,727)高于裸 IPv4(1,582),说明噪声至少 9%。「90.1% / 98.3% of bare」这种精度没有意义。
- 基线不一致:三后端都跑在 GRE 上,却以裸 IPv4 为分母。按 GRE 算是 82.6% 和 90.0%。
- `srv6-full` 用了 `-M 8800`,其余用默认 MSS,条件不同。
- 「WG 比 GRE 慢 44.2%」是单样本。决策 3 的方向大概率正确,但这个数字不应被引用。

---

## 3. `scripts/stage0/*` 评审

### `setup-node.sh`

- **root netns 无条件删接口(C2)**:`ensure_wg` 和 `ensure_drg_gre` 中的 `ip link del "$name" 2>/dev/null || true` 作用于 root netns,名字是 `wg-sjc`、`wg-tyo`、`wg-wat`、`gre-*` 这类通用名。在已有 prod-net/WG 的宿主上同名接口并不罕见,脚本会静默删掉它。
- **`chmod 700 "$(dirname "$WG_KEY_FILE")"`(步骤 2)**:若 env 写成 `/etc/wg.key` 或 `/etc/wireguard/x.key`,会把 `/etc` 或既有目录改成 700。
- **`NETNS` 无黑名单**:env 注释写了「never use root or prod-net」,但没有强制。
- **变量校验不全**:
  - 只查了 8 个变量。`*_LOCAL_IP`、端口、MTU、前缀、`NETNS`、`VRF_*`、`WG_KEY_FILE` 都没查。
  - 模板里的 `10.0.0.x` 不以 `<` 开头,能绕过占位符检测。
  - 在 `set -u` 下,缺变量会在半配置状态中途退出。
- **密钥流程死锁**:占位符校验在密钥生成(步骤 2)之前,而校验又要求对端公钥已填。首次运行永远过不了,需要增加 `--keygen-only`。
- **密钥权限窗口**:`wg genkey | tee` 之后才 `chmod 600`,应先 `umask 077`。`wg` 缺失时会留下空密钥文件,重跑时因 `-f` 判断跳过生成,之后卡死。
- **无前置检查**:没有检查 root 身份、`command -v wg ip sysctl`、iproute2 版本。
- **`modprobe` 失败只 WARN**,但后面的 `sysctl -w ... net.mpls.platform_labels` 会在 `set -e` 下硬失败,前后不一致。`fou`、`fou6`、`ip6_gre` 根本没用到。
- **幂等性是「追加式」的,不是收敛式**:
  - 接口已存在时不重新应用密钥、端口、peer。
  - 旧地址、路由、规则不清理。
  - `ensure_rule` 先删后加,中间有空窗。Stage 0 可接受,Stage 2 不可照搬。
- **`proto 186` 覆盖不全**:只有头端 encap 路由带了标记。locator 路由、`seg6local`、MPLS 路由和全部 `ip rule` 都没带。
- **CRLF 和可执行位**:
  - 工作区在 Windows 上。若没有 `.gitattributes`(`*.sh text eol=lf`、`*.env* text eol=lf`),shebang 和 `source` 进来的变量会带 `\r`。
  - 可执行位需要 `git update-index --chmod=+x`。
  - 两项从材料中都无法确认,请用 `git ls-files -s --eol scripts/stage0` 自查。

### `verify-dataplanes.sh`

- 头注释声称检查「no stray temp iperf3 on 5211」,实际没有实现。红线校验只有一个 sysctl,没有 prod-net 和 Tailscale。
- 负向用例把任何失败都当通过,无法区分 `EMSGSIZE` 和黑洞。这正是 C1 没被发现的原因。应断言 stderr 中含 `Message too long`。
- 缺失的用例:
  - IPv6 1381 负向。
  - `encap.red` 1356/1357。
  - 全部 `SJC→TYO` 边界。
  - 非对称性(可用 SJC/TYO 上 uN `count` 的增量来断言)。
  - 任何 TCP 用例。
- 不读 env 文件,与 `setup-node.sh` 的接口不一致。`wat-e2e` 模式不校验是否真在 WAT 上。
- `/tmp/verify_out.log` 是固定路径且以 root 写入,应改用 `mktemp` 加 `trap`。

### `teardown.sh`

- `NETNS` 取自环境变量且无黑名单。`NETNS=prod-net ./teardown.sh` 会删掉 prod-net。
- netns 内若还有进程(iperf3、tcpdump),`ip netns del` 只是摘名字。接口和 root 里的 WG 监听 socket 都还活着,脚本却打印「Deleted」。应先 `ip netns pids` 清理,删除后用 `ss -lun` 断言端口已释放。
- `route flush proto 186` 硬编码且多余。不加 `table all` 时它只作用于 main 表,而策略路由都在 1010–1012。**ADR-001 决策 4 写的回滚命令 `ip -n te0 route flush proto 186` 因此同样无效。**
- `grep -qw` 会把 `srv6-lab-old` 也匹配上,改用 `[[ -e /run/netns/$NETNS ]]`。
- 不清理也不提示这些残留:已加载模块、fallback 隧道设备、`/etc/srv6-lab`、OCI 安全列表规则。

### 脱敏

- 矩阵文档本身干净。
- `DECISIONS.md` 含真实 prod-net ASN `AS4200000000`,可经 prod-net 注册表定位到个人。请确认是否有意公开。
- `local/stage0.env` 是否确实被 gitignore,从材料中无法确认。

---

## 4. 分级问题清单

### Critical(关闭前 Stage 2 No-Go,Stage 0 不得结项)

| ID | 问题 | 修正 |
| :-- | :-- | :-- |
| **C1** | seg6 内层 MTU 模型误判(§2.1)。§6.2「不要写 mtu」和 §6.3「SRH 特有黑洞」的结论错误。`WAT↔KIX` 的 TCP 和中间跳瓶颈未测。 | 跑 §2.1 的三组复测。重写 §4「关键坑点」和 §6.1–6.3。`setup-node.sh` 步骤 8 的 seg6 路由按补偿表写 `mtu`。verify 增加 TCP 和 `EMSGSIZE` 断言。 |
| **C2** | 脚本可触碰隔离红线:root netns 按通用名删接口、`NETNS` 无黑名单(setup 和 teardown)、`chmod 700 dirname`。 | 接口统一加前缀(如 `s0-`,不超过 15 字符),root 中已有同名接口时中止而非删除。`NETNS` 命中 `prod-net`、空值或不匹配 `^srv6-lab` 即中止。密钥目录只允许脚本自建的专用目录。 |

### Major

| ID | 问题 | 修正 |
| :-- | :-- | :-- |
| **M1** | `dst_cache` 实验未命中触发条件,结论无效。补丁没有 commit 引用。 | 按 §2.4 重测。引用 commit ID 并核对 Debian 的回移情况。加上保护 SID 块的 `to … lookup main` 规则。 |
| **M2** | 吞吐数据 n=1、`-t 5`、基线不一致。验收 5 事后改参。 | 每项至少 5 轮、每轮至少 30 s(`-O 3`),裸与隧道交替,报中位数和范围。预先写死参数。 |
| **M3** | DRG:NAT 机制未查明;IPv6 走 DRG 未证实;`TYO↔KIX` 和反向未覆盖;KIX 的 9000 B IPv6 过度声明。 | 补测或把 §1 措辞降级。查明映射对象。 |
| **M4** | TYO、KIX 链路 MTU 1500 却跑 9000,属非受支持状态。 | 请你决策:规范化链路 MTU,或启动自检加降级。 |
| **M5** | 回滚不成立:`proto 186` 覆盖不全;`flush` 缺 `table all`;带进程时 teardown 假成功;OCI 安全列表规则和补装的软件包没有清单。 | 所有路由和规则都带 `proto/protocol 186`。回滚命令改为 `ip [-6] route flush table all proto 186`、`ip -f mpls route flush proto 186`,规则按 protocol 清理。修正 ADR-001 决策 4 的文字。补一份变更清单。 |
| **M6** | 「可复现脚本」只覆盖约一半结论。缺:1-SID 路由、`encap.red` 2-SID、table 1020 / fwmark 20、`dst_cache`、DRG 探测、MPLS-over-WG、AF_PACKET 嗅探器。 | 补脚本,或在 §8 明确列出哪些是手工项。 |
| **M7** | 没有任何原始证据入库(pcap、iperf JSON、前后快照),结论不可审计。 | 新建 `docs/stage0-evidence/`,放脱敏后的原始输出。 |
| **M8** | uSID 空间未划分;「最多 6 跳」错误。 | 6 个槽位含 1 个功能号,实际最多 5 个节点。规定 NodeID 取值区间和功能号区间(例如 NodeID ≤ `0xCFFF`、功能号 ≥ `0xD000`),配置加载时强制校验。 |
| **M9** | 变量校验、密钥流程死锁、CRLF 和可执行位。 | 见 §3。 |
| **M10** | 加载 `ip_gre`/`ip6_gre` 会在所有既有 netns(含 `prod-net` 和 root)里生成 fallback 设备(`gre0`、`ip6gre0`、`ip6tnl0` 等),teardown 后仍在。红线复核没有对比接口列表。 | 去掉不需要的模块。复核中增加 `ip -n prod-net -o link` 和 `lsmod` 的前后 diff。在文档中如实记录这一偏离。 |

### Minor

- `platform_labels=1048575` 改为按需值。
- 密钥生成前 `umask 077`;处理空密钥文件。
- `/tmp/verify_out.log` 改 `mktemp`;`grep -qw` 改精确匹配;teardown 读 `ROUTE_PROTO`。
- 删除无用项:`KIX_WG_PUB`、`fou`、`fou6`。
- 端口口径不一致:ADR 写 `51900+`,脚本头写 `51910+`,路线图写 `51902`。
- WG underlay 补一次外层 UDP 抓包,确认无分片。
- TYO 时钟慢 15 s 说明 NTP 没在工作。它不影响单向延迟设计,但 LSA 防重放不得依赖墙钟,应用序列号或 nonce。
- 记录本次测试消耗的 OCI 出站流量(10 TB 额度)。
- 确认 `DECISIONS.md` 中 ASN 是否有意公开。

---

## 5. 对 Stage 1–2 架构的直接输入

1. **MTU 是控制面的一等公民。** LSA 须携带每条有向边的 underlay MTU。头端按段列表取最小值,由 `DataplaneBackend` 计算并显式写入路由 `mtu`。建议 trait 暴露两个量:`real_overhead(path)` 和 `kernel_headroom(path)`。不要依赖 PMTUD,也不要把 MSS clamp 当主手段,它覆盖不了 UDP/QUIC。
2. **邻接配置与身份解耦。** 每条邻接独立配置 `local_addr` / `remote_addr`(因为 DRG 有地址映射)。邻居认证绑定密钥,不绑定源 IP。
3. **SID 规划。** 划分 NodeID 段和功能号段。安装 `blackhole <SID 块>/32` 兜底,防止未知 locator 沿默认路由泄漏。一条 SID 路径最多 5 个节点,超出需要多 carrier(会带 SRH),CSPF 必须把它作为约束。
4. **策略规则模板。** 所有 color 规则带 `to <业务前缀>` 选择器。SID 块用 `pref 100 … lookup main` 保护。pref 小于 1000(l3mdev)。规则更新采用先加新、后删旧,禁止先删后加。
5. **所有权标记。** 守护进程创建的每条路由、规则、MPLS 表项都带 `proto 186`。回滚命令覆盖 `table all`、双栈和 MPLS,并纳入 CI 测试。
6. **启动自检。** 每条邻接做双向 DF 探测,验证配置的 MTU,失败则降级并上报。检查 `nf_hooks_lwtunnel` 是否为 0。
7. **GRE 段安全。** 安全列表限定对端地址。LSA 认证加抗重放(单调序列号)。SRH HMAC 是否启用留作显式决策项。

---

## 6. 关闭 Stage 0 的最小复测清单

1. C1 的三组复测,并在三种后端上各跑一次 `WAT↔KIX` 双向 TCP(30 s)。
2. 修掉脚本的 C2 和 M9,然后在一台节点上做「teardown → setup → setup → verify → teardown」全流程。前后 diff:`ip -o link`(root 和 prod-net)、`ss -lun`、`ip rule`、`lsmod`。
3. 重做 `dst_cache` 测试(M1),并附上上游 commit 引用。
4. 按统一参数重跑吞吐(M2)。
5. 补测或降级 DRG 的 IPv6/SRH 覆盖(M3)。
6. 证据入库(M7),修订 `stage0-matrix.md` 的 §1、§4、§5、§6 和 ADR-001 决策 4 的回滚命令。

以上完成后,Stage 0 可以结项,Stage 2 解除 No-Go。


---

## 整改闭环记录（2026-12-20）

| ID | 级别 | 整改动作与验证证据 | 状态 |
| :-- | :-- | :-- | :-- |
| **C1** | Critical | 按 Mythos 推导在 `WAT → KIX` 实测复现 TCP 黑洞（无 route mtu 时 `pmtu:8936 mss:8884`，`receiver 0.00 Mbps`）；改用补偿公式 `mtu 1444` / `1420` 后 `ss -ti` 精确变为 `pmtu:1380 mss:1328`、TCP 恢复、`s=1353`/`1333`/`1313`/`1329` 全部明确返回 `Message too long`；`setup-node.sh` 已写入补偿 `mtu`，`verify-dataplanes.sh` 已加入 `check_emsgsize` 断言。证据见 `docs/stage0-evidence/README.md` §1。 | **已闭环** |
| **C2** | Critical | `setup-node.sh` 新增 `IF_PREFIX="s0-"` 与 `assert_root_if_absent`（严禁删除 root netns 既有接口）；`setup-node.sh` 与 `teardown.sh` 均强制校验 `NETNS =~ ^srv6-lab[a-z0-9-]*$`；`KEY_DIR` 仅允许 `/etc/srv6-lab` 或 `/var/lib/srv6-lab` 下专用目录。 | **已闭环** |
| **M1** | Major | 按 Mythos 建议重做绑核 `taskset -c 0` 单 `seg6` 路由双 `fwmark` 测试，在 `KIX (6.12.117)`、`SJC (6.12.121)`、`WAT (7.0.14)` **三节点全部实锤复现 `dst_cache` 绕过 IPv6 PBR**（4/4 锁死在首包出口）；`setup-node.sh` 新增 `pref 100/101 to <SID_BLOCK>/32 lookup main` 保护规则，并在 `docs/stage0-matrix.md` §5 纠正结论。 | **已闭环** |
| **M2** | Major | 在 `docs/stage0-matrix.md` 诚实降级全部吞吐结论为「`-t 5` 单样本量级参考」，撤回无统计意义的百分比精度声明；多轮长时基准列入 Stage 4 审计。 | **已缓解（已标注局限）** |
| **M3** | Major | 补测 `SJC→KIX` 原生 IPv6 9000 B（PASS 108 ms）、`TYO→KIX` 原生 IPv6 9000 B（本地 `Message too long`，因链路 MTU 1500 且 RA 无 mtu 9000）、`TYO→KIX` 原生 SRH4 `sl=0`/`sl=1`（2/2 到达）；撤回过度声明并注明原生 IPv6 仅作备选承载记录。 | **已缓解（已标注覆盖范围）** |
| **M4** | Major | 在报告中明确标记为待用户决策的物理 NIC 规范化项；同时纳入 Stage 1 启动自检要求（每邻接双向 DF 探测与降级）。 | **已记录为 Stage 1 约束** |
| **M5** | Major | `setup-node.sh` 为全部路由、SID、`blackhole`、MPLS 路由和 `ip rule` 统一标记 `proto/protocol "$ROUTE_PROTO"`；`teardown.sh` 改为 `table all` + `-6` + `-f mpls` + `rule del protocol` 并先停 `ip netns pids`；同步修正 `DECISIONS.md` 决策 4（并查明 `186=bgp`，Stage 2 改用未分配的 `199`）；补齐变更清单。 | **已闭环** |
| **M6** | Major | 在 `docs/stage0-matrix.md` §6 明确列出脚本覆盖范围与手工验证项清单。 | **已闭环** |
| **M7** | Major | 新建 `docs/stage0-evidence/README.md` 保存脱敏后的关键原始命令输出。 | **已闭环** |
| **M8** | Major | 修正 `uSID` 槽位表述为「最多 5 个节点跳 + 1 个功能号」，划分 NodeID `0x0001..0xCFFF` 与功能号 `0xD000..0xFFFF`，写入 `DECISIONS.md`、`common.env.example` 与 `setup-node.sh` 校验。 | **已闭环** |
| **M9** | Major | 新增 `.gitattributes` 强制 LF、`git update-index --chmod=+x`；`setup-node.sh` 增加 `--keygen-only`、`umask 077`、空密钥处理、CRLF 检测、root/命令检查、全量占位符校验；`verify-dataplanes.sh` 改用 `mktemp`+`trap`、读 `--env`、校验 `WAT`、`seg6local count` 增量、5211 残留及 `prod-net`/`tailscale` 检查。 | **已闭环** |
| **M10** | Major | 在 `docs/stage0-evidence/README.md` §4 和 `docs/stage0-matrix.md` §1 如实记录 `ip_gre`/`ip6_gre` 生成的 DOWN 态 fallback 设备偏离；从 `setup-node.sh` 移除无用的 `ip6_gre`/`fou`/`fou6`。 | **已闭环** |
| **Minor** | Minor | `MPLS_PLATFORM_LABELS=4096`；删除无用 `KIX_WG_PUB`；`grep -qw` 改为 `[[ -e /run/netns/$NETNS ]]`；补抓 `WAT wg-sjc` 外层 UDP 包 `length 1452`（无分片）；统一 `51900+` 端口口径；`LSA` 防重放禁用墙钟。 | **已闭环** |
