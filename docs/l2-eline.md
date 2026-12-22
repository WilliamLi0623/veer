# Route C Native SRv6 L2 E-Line Pseudowires (`v0.7.0`)

Veer's **Route C** L2 E-Line dataplane transports raw Layer-2 Ethernet frames (port-based or 802.1Q VLAN-based) over asymmetric SRv6 NEXT-C-SID paths without running an L2 tunnel daemon or creating per-PW SR policies.

- **Headend encapsulation:** pure-MIT eBPF TCX ingress program (`ebpf/te_l2_pw.bpf.c`, zero GPL helpers) prepends constant-length outer `Eth + IPv6 [+ reduced SRH]` (`54 B` for `c = 1` / Flex-Algo, `78 B` for `c = 2`, `94 B` reserved for `c = 3`) and redirects to `sr0` via `bpf_redirect(sr0, BPF_F_INGRESS)`.
- **Transit forwarding:** standard Linux SRv6 NEXT-C-SID (`End` next-csid) or Flex-Algo native IPv6 routing.
- **Egress decapsulation:** kernel `seg6local action End.DX2 oif <ac_iface>` strips the outer IPv6/SRH header and delivers the original customer Ethernet frame onto the remote Attachment Circuit (AC).
- **Multiplexing:** multiple `[[l2_services]]` targeting the same `(egress, color)` multiplex onto one parent L3 policy (Color `10 | 20 | 30`) or one Flex-Algo (`128..=255`).

> For the frozen BPF map ABI (`te_l2_pw_key_v1`, `te_l2_pw_v1`, `te_l2_pw_stats_v1`), see [`docs/l2-abi-v1.md`](l2-abi-v1.md). For overlay-over-L3 alternatives (`gretap` / `vxlan`), see [`docs/l2-route-b.md`](l2-route-b.md).

---

## 1. Prerequisites & Safety Gates

Active L2 dataplane installation (`End.DX2` routes + `te_l2_pw_map` writes) activates **only** when all 5 gates hold simultaneously:

1. `execution_mode = "apply"` (never mutates in `Observe` or `Simulate`).
2. `l2_write_enabled = true` (default is `false`).
3. `[identity] mode != "off"` and active wire epoch `veer/v3` (required to authenticate `CAP16_END_DX2` bit 6 in `StructureLsa`).
4. Running kernel has archived Stage 0 `End.DX2` verification (`Linux 6.12 LTS` or `7.0`).
5. Every local `End.DX2` `/64` route (`table 254`, plus `fa.table_id` for Flex-Algo services) passes `verify_v6_routes_batch`.

Only once all 5 gates hold does a PE advertise `CAP16_END_DX2` (bit 6). Headends refuse to program forwarding carriers toward any egress PE that does not advertise bit 6 (`state = "down"`, `reason = "egress_no_end_dx2"`), and install a fail-closed `TE_L2_FLAG_DROP` entry so customer frames on a configured PW are never leaked into the host network stack.

### Kernel & AC Hygiene

- **Pure L2 AC interfaces:** AC interfaces must live inside the isolated target `netns`, carry no IPv4 or global IPv6 addresses, and preferably set `ip -n <netns> link set dev <ac> addrgenmode none`.
- **`sr0` MAC (`TE_L2_OUTER_DST_MAC`):** `bpf_redirect(sr0, BPF_F_INGRESS)` executes `eth_type_trans()`, which drops frames as `PACKET_OTHERHOST` unless `sr0` carries `02:56:45:45:52:01`. `scripts/ebpf/attach-l2pw.sh` configures this MAC automatically and `veerctl doctor` check #18 (`l2_services`) verifies it.
- **AC GRO & `veth` CE TSO/GSO:** Linux `6.12` and `7.0` have no `inet6_offloads[IPPROTO_ETHERNET]` GSO handler and `input_action_end_dx2()` checks `skb->len - ETH_HLEN > odev->mtu` without exempting `skb_is_gso()`. `attach-l2pw.sh` disables `gro` on each AC; for `veth`-attached CE namespaces, also disable `tso` and `gso` on the CE peer (`ethtool -K <ce> tso off gso off`; TX checksum offload may stay enabled).
- **MTU budget:** Set customer AC/CE MTU to at most `min_underlay_mtu - S - 14` (subtract an extra `4 B` when carrying an unstripped 802.1Q VLAN tag), where `S = 40 B` for `c = 1` / Flex-Algo and `S = 64 B` for `c = 2`. Frames exceeding `max_frame` are dropped in-program (`te_l2_pw_dropped_max_frame_total`) rather than generating outer IPv6 Packet Too Big messages that customer L2 endpoints cannot interpret.

---

## 2. Attachment & Configuration

### Step 1: Attach the TCX ingress program to each AC

```bash
sudo NETNS=srv6-lab PIN_ROOT=/sys/fs/bpf/te_l2pw \
  /usr/share/veer/scripts/ebpf/attach-l2pw.sh veth-ac1
```

### Step 2: Configure `[[l2_services]]` in `veerd.toml`

```toml
execution_mode = "simulate"       # validate with Simulate first, then switch to "apply"
l2_write_enabled = true
l2_pw_pin_dir = "/sys/fs/bpf/te_l2pw/maps"

[[l2_services]]
name = "eline-c30"
egress = 7                        # matches [[policies]] (endpoint=7, color=30)
color = 30                        # 10 | 20 | 30 | 128..=255 (Flex 40 B carrier)
ac_iface = "veth-ac1"             # pure L2 AC inside netns
vlan = 0                          # 0 = port mode; 1..=4094 = 802.1Q VLAN ID
vlan_strip = false
local_dx2_func = 0xF801           # this node's End.DX2 slot (0xF800..=0xFEFF)
remote_dx2_func = 0xF801          # remote egress End.DX2 slot (0xF800..=0xFEFF)

[[l2_services]]
name = "eline-flex128"
egress = 7                        # matches [[flex_algos]] algo = 128
color = 128
ac_iface = "veth-ac1"
vlan = 100
vlan_strip = false
local_dx2_func = 0xF802
remote_dx2_func = 0xF802
```

Validation rules:
- `l2_services` count is capped at `1,792` (aligned to `0xF800..=0xFEFF`).
- Service names, `local_dx2_func`, and `(ac_iface, vlan)` must be unique; `local_dx2_func` and `remote_dx2_func` must fall in `0xF800..=0xFEFF`.
- `vlan_strip = true` requires `vlan` in `1..=4094`.
- `ac_iface` cannot collide with `lo`, `sr_dev`, `vrf_name`, or any underlay transport interface.
- For `color in {10, 20, 30}`, a matching `[[policies]]` with backend `srv6-usid` must exist; for `color >= 128`, a matching `[[flex_algos]]` must exist.

### Step 3: Pre-flight audit & Simulate diff

```bash
sudo veerctl doctor --config /etc/veer/veerd.toml
veerd --config /etc/veer/veerd.toml --check-config --json
curl -s http://127.0.0.1:9186/v1/plan | jq '.l2_services'
curl -s http://127.0.0.1:9186/v1/l2 | jq .
```

---

## 3. Follower 2PC, Observability & Rollback

### Follower 2PC Ordering
`veerd` updates `te_l2_pw_map` strictly **after** the parent L3 policy commits (including S-BFD fast failover, `RTMGRP_LINK` down, silent probe failover, urgent LSA failover, and offloaded/inline compute commits):
1. `BPF_MAP_UPDATE_ELEM` writes the new `TeL2PwV1`.
2. `BPF_MAP_LOOKUP_ELEM` reads back and checks byte-for-byte equality.
3. On mismatch or error, `veerd` restores the previously committed valid value (or installs `TE_L2_FLAG_DROP` if none exists), increments `te_l2_pw_installs_total{result="verify_fail|reverted"}`, and marks the service `degraded`.

### Observability (Zero Per-PW Prometheus Cardinality)
- **Per-PW state:** read-only `GET /v1/l2` JSON (never exported as Prometheus labels).
- **Prometheus metrics (7 constant-cardinality series, N- and PW-independent):**
  - `te_l2_pw_state{state="up|degraded|down"}` (3 gauges)
  - `te_l2_pw_installs_total{result="ok|verify_fail|reverted"}` (3 counters)
  - `te_l2_pw_dropped_max_frame_total` (1 counter, per-CPU sum from `te_l2_pw_stats`)

### Rollback
```bash
sudo veerd --config /etc/veer/veerd.toml --rollback
```
`--rollback` removes all `route_proto`-owned `End.DX2` routes (both `table 254` and Flex tables) and deletes every entry from pinned `te_l2_pw_map`. The TCX program remains attached as a pass-through (`TC_ACT_OK` on map miss) until detached by the operator teardown command (`nsenter --net=/run/netns/<ns> bpftool net detach tcx_ingress dev <ac>`).
