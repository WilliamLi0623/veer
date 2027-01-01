# Layer 2 Overlays over Veer L3 Policies (Route B)

Veer (`v0.6.0`) steers Layer 3 traffic per direction across asymmetric links using Linux SRv6 NEXT-C-SID (`srv6-usid`), SRv6 full (`srv6-full`), or SR-MPLS (`sr-mpls`). You can carry Layer 2 Ethernet overlays (**GRETAP**, **IP6GRETAP**, **L2TPv3-IP**, or **VXLAN**) over Veer today with **zero changes to `veerd`** ("Route B"): terminate the L2 tunnel endpoints (VTEPs) on routed IPv4/IPv6 addresses steered by Veer L3 policies, enforce hard MTU floors with `min_path_mtu`, and validate device MTUs with `veerctl doctor` check #16 (`l2_mtu`).

> **Scope note:** Native single-carrier eBPF L2 pseudowire encapsulation (`Route C`, `End.DX2` in `0xF800..=0xFEFF` with frozen ABI v1 in `docs/l2-abi-v1.md`) is planned for `v0.7.0`. Route B is the production-ready Layer 2 deployment pattern for `v0.6.0` and also serves as the L2-over-L3 stitching path for multi-region topologies.

---

## 1. Architecture & VTEP Prefix Aggregation

Never create one Veer `[[policies]]` entry per VTEP or per customer bridge domain. Instead, allocate one contiguous VTEP loopback prefix per PoP (for example `10.200.<pop_id>.0/24`) and attach **one Veer L3 policy per `(destination PoP, Color)`**:

- Policy count scales as **`O(P)`** (number of remote PoPs per Color), independent of the number of VTEPs, VLANs, or pseudowires.
- Every GRETAP, L2TPv3-IP, or VXLAN tunnel terminating inside `10.200.<pop_id>.0/24` inherits Veer's per-direction latency/bandwidth/disjoint-pair steering and S-BFD sub-100 ms failover automatically.
- Combine with `min_path_mtu` on the L3 policy (F3, `v0.6.0`) so CSPF prunes any underlay link whose verified MTU cannot carry the L2 overlay without silent blackholes.

```toml
# Example: one O(P) L3 policy carrying all Route B VTEPs terminating at PoP 4
[[policies]]
name = "pop4-vtep-c10"
endpoint = 4
color = 10
objective = "min-latency"
dst_prefix = "10.200.4.0/24"
table_id = 1040
min_path_mtu = 1380     # Hard floor: guarantees >= 1342 B GRETAP / L2TPv3-IP or >= 1330 B VXLAN
```

---

## 2. Bridge Domain (BD) Scaling Ceiling

For multipoint Ethernet (VXLAN HER / Linux bridge learning) over Route B:

- **Maximum recommended BD membership: `<= 500` members per bridge domain.**
- **Why:** Head-End Replication (HER) delivers `(n - 1) * r_bum` broadcast/unknown-unicast/multicast (BUM) copies per member regardless of the underlying L3 routing engine, and per-pair S-BFD / fwmark policy tables cap cleanly below the 299-rule band (`pref 500..=798`). Above ~500 members per BD, move to EVPN-BGP route reflection or segmented BDs with L3 IRB routing between them.
- Point-to-point E-Line overlays (GRETAP, L2TPv3-IP, or unicast VXLAN) do not suffer from HER amplification and are bounded only by host PPS and per-PoP L3 policy count.

---

## 3. Customer MTU Matrix (`U - S - L`)

An L2 overlay riding a Veer L3 policy incurs two stacked encapsulations:

1. **Veer SRv6/SR-MPLS transport overhead `S`**:
   - `S = 40 B`: `srv6-usid` 1 container (`1..=5` hops, `encap.red`, no SRH)
   - `S = 64 B`: `srv6-usid` 2 containers (`6..=11` hops, `encap.red`, 24 B reduced SRH)
   - `S = 80 B`: `srv6-usid` 3 containers (`12..=17` hops, `encap.red`, 40 B reduced SRH)
2. **Route B L2 overlay overhead `L`**:
   - `L = 0 B`: bare L3 IPv4/IPv6 reference (no L2 tunnel)
   - `L = 14 B`: bare Ethernet frame overhead (Route C / `End.DX2` reference)
   - `L = 18 B`: Ethernet + single 802.1Q VLAN tag (Route C tagged reference)
   - `L = 38 B`: **GRETAP** (`IPv4 20 + GRE 4 + Eth 14`) or **L2TPv3-IP (`l2spec_type none`)** (`IPv4 20 + Session 4 + Eth 14`). Add `+4 B` (`L = 42 B`) if using L2TPv3 default L2-specific sublayer (`l2spec_type default`).
   - `L = 50 B`: **VXLAN** (`IPv4 20 + UDP 8 + VXLAN 8 + Eth 14`)
   - `L = 58 B`: **IP6GRETAP** (`IPv6 40 + GRE 4 + Eth 14`)

Customer payload MTU budget is **`C = U - S - L`**. Any combination yielding **`C < 1280 B`** violates the IPv6 minimum MTU and fails `veerctl doctor` check #16 (`l2_mtu`). Setting the Linux L2 device MTU higher than `C` causes silent large-frame blackholes (customer endpoints never receive outer Path MTU ICMP PTB messages) and also fails `l2_mtu`.

### Measured & Calculated Customer MTU (`C = U - S - L`)

Values in **bold** were verified directly with `DF=1` binary-search ICMP probes on Linux `6.12.117 LTS` and `7.0.14` in Joint Stage 0 (`S0-5` and `S0-9`, `bench/stage0/results/v0.6.0/`).

#### WireGuard Underlay (`U = 1420 B`)

| L2 Overlay (`L`) | `S = 40 B` (1 container) | `S = 64 B` (2 containers) | `S = 80 B` (3 containers) |
| :--- | :---: | :---: | :---: |
| Bare L3 (`L = 0`) | 1380 | 1356 | 1340 |
| Route C untagged (`L = 14`) | 1366 | 1342 | 1326 |
| Route C 802.1Q (`L = 18`) | 1362 | 1338 | 1322 |
| GRETAP / L2TPv3-IP `l2spec none` (`L = 38`) | **1342** | 1318 | 1302 |
| L2TPv3-IP `l2spec default` (`L = 42`) | 1338 | 1314 | 1298 |
| VXLAN IPv4 (`L = 50`) | **1330** | 1306 | 1290 |
| IP6GRETAP (`L = 58`) | 1322 | 1298 | 1282 |

#### Standard 1500 B Ethernet Underlay (`U = 1500 B`)

| L2 Overlay (`L`) | `S = 40 B` (1 container) | `S = 64 B` (2 containers) | `S = 80 B` (3 containers) |
| :--- | :---: | :---: | :---: |
| Bare L3 (`L = 0`) | 1460 | 1436 | 1420 |
| Route C untagged (`L = 14`) | 1446 | 1422 | 1406 |
| Route C 802.1Q (`L = 18`) | 1442 | 1418 | 1402 |
| GRETAP / L2TPv3-IP `l2spec none` (`L = 38`) | 1422 | 1398 | 1382 |
| L2TPv3-IP `l2spec default` (`L = 42`) | 1418 | 1394 | 1378 |
| VXLAN IPv4 (`L = 50`) | 1410 | 1386 | 1370 |
| IP6GRETAP (`L = 58`) | 1402 | 1378 | 1362 |

#### Constrained Tunnel Underlay (`U = 1380 B`, e.g. WG over IPv6 PPPoE)

| L2 Overlay (`L`) | `S = 40 B` (1 container) | `S = 64 B` (2 containers) | `S = 80 B` (3 containers) |
| :--- | :---: | :---: | :---: |
| Bare L3 (`L = 0`) | 1340 | 1316 | 1300 |
| Route C untagged (`L = 14`) | 1326 | 1302 | 1286 |
| Route C 802.1Q (`L = 18`) | 1322 | 1298 | 1282 |
| GRETAP / L2TPv3-IP `l2spec none` (`L = 38`) | 1302 | **1278 (FAIL < 1280)** | **1262 (FAIL < 1280)** |
| VXLAN IPv4 (`L = 50`) | 1290 | **1266 (FAIL < 1280)** | **1250 (FAIL < 1280)** |
| IP6GRETAP (`L = 58`) | 1282 | **1258 (FAIL < 1280)** | **1242 (FAIL < 1280)** |

#### Cloud Private Fabric / OCI DRG GRE (`U = 8976 B`)

All combinations comfortably support 1500 B customer frames (and 8800+ B jumbo frames).

---

## 4. Linux Configuration Examples

Assume `U = 1420 B` WireGuard underlay, `srv6-usid` 1 container (`S = 40 B`), VTEP loopbacks `10.200.1.1` (PoP 1) and `10.200.4.1` (PoP 4) steered inside `vrf-c10` in `netns: srv6-lab`.

### GRETAP (`L = 38 B`, customer MTU `1342 B`)

```bash
ip -n srv6-lab link add gt-pop4 type gretap \
  local 10.200.1.1 remote 10.200.4.1 ttl 64 dev vrf-c10
ip -n srv6-lab link set gt-pop4 mtu 1342 up
```

### VXLAN (`L = 50 B`, customer MTU `1330 B`)

```bash
ip -n srv6-lab link add vx-pop4 type vxlan id 100 \
  local 10.200.1.1 remote 10.200.4.1 dstport 4789 df set dev vrf-c10
ip -n srv6-lab link set vx-pop4 mtu 1330 up
```

### L2TPv3-IP (`L = 38 B` with `l2spec_type none`, customer MTU `1342 B`)

> In versions after `v0.8.1` a node with the TC classifier drops tenant packets of IPIP, IPv6-in-IP, GRE, L2TP and MPLS-in-IP by default. A tunnel that enters through `veth-te`, like this one (or a GRETAP that ends in the client netns), needs `tenant_tunnels = "drop-local"` with `ebpf_pin_dir` in Apply mode in `veerd.toml` on both PoPs. Under that setting, local tunnel endpoints are also dropped because they are in the local address list. VXLAN uses UDP and is not covered by this classifier.

Terminate L2TPv3-IP in the client/VTEP netns routed through `veth-te` into `vrf-c10` (Linux `l2tp_ip` binds tunnels in the default VRF of its netns):

```bash
ip -n srv6-client l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 \
  encap ip local 10.200.1.1 remote 10.200.4.1
ip -n srv6-client l2tp add session name l2tp-pop4 \
  tunnel_id 1 session_id 1 peer_session_id 1 l2spec_type none
ip -n srv6-client link set l2tp-pop4 mtu 1342 up
```

---

## 5. Preflight Verification (`veerctl doctor`)

Run `veerctl doctor --config /etc/veer/veerd.toml` after provisioning Route B interfaces. Check #16 (`l2_mtu`) performs a read-only `RTM_GETLINK` dump inside the configured namespace, inspects every `gretap`, `ip6gretap`, `vxlan`, and `l2tp` interface, and verifies:

1. `U - S - L >= 1280 B` (fails if customer MTU falls below IPv6 minimum).
2. `dev_mtu <= U - S - L` (fails if the link MTU exceeds the effective inner budget and would silently blackhole large frames).
