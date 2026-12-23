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
5. Local `End.DX2` `/64` routes (`table 254`, plus `fa.table_id` for Flex-Algo services) for all present AC interfaces pass verify-first `verify_v6_routes_batch` (a missing AC isolates only its own PWs; clearing `CAP16_END_DX2` once verified is debounced across 3 consecutive failed ticks).

Only once all 5 gates hold does a PE advertise `CAP16_END_DX2` (bit 6). Headends refuse to program forwarding carriers toward any egress PE that does not advertise bit 6 (`state = "down"`, `reason = "egress_no_end_dx2"`), and install a fail-closed `TE_L2_FLAG_DROP` entry so customer frames on a configured PW are never leaked into the host network stack. On VLAN-only ACs (services with `vlan > 0` and no port-mode `vlan = 0`), `veerd` additionally installs a fail-closed `TE_L2_FLAG_DROP` sentinel at `(ac_ifindex, 0)` so untagged or unknown-VLAN frames never reach the PE host stack.

### Kernel & AC Hygiene

- **Pure L2 AC interfaces:** AC interfaces must live inside the isolated target `netns`, carry no IPv4 or global IPv6 addresses, and preferably set `ip -n <netns> link set dev <ac> addrgenmode none`.
- **`sr0` MAC (`TE_L2_OUTER_DST_MAC`):** `bpf_redirect(sr0, BPF_F_INGRESS)` executes `eth_type_trans()`, which drops frames as `PACKET_OTHERHOST` unless `sr0` carries `02:56:45:45:52:01`. `scripts/ebpf/attach-l2pw.sh` configures this MAC automatically and `veerctl doctor` check #18 (`l2_services`) verifies it.
- **AC GRO & `veth` CE TSO/GSO:** Linux `6.12` and `7.0` have no `inet6_offloads[IPPROTO_ETHERNET]` GSO handler and `input_action_end_dx2()` checks `skb->len - ETH_HLEN > odev->mtu` without exempting `skb_is_gso()`. `attach-l2pw.sh` disables `gro` on each AC; for `veth`-attached CE namespaces, also disable `tso` and `gso` on the CE peer (`ethtool -K <ce> tso off gso off`; TX checksum offload may stay enabled).
- **MTU budget (untagged and VLAN-tagged):** Let `max_frame = min_underlay_mtu - S` (`S = 40 B` for `c = 1` / Flex-Algo, `S = 64 B` for `c = 2`).
  - For **untagged** frames, set AC and CE IP MTU to at most `max_frame - 14`.
  - For **unstripped 802.1Q VLAN-tagged** frames (`vlan > 0 && vlan_strip = false`, or port-mode PWs carrying tagged frames), egress `End.DX2` enforces `skb->len - 14 <= AC_MTU`, which becomes `CE_IP_MTU + 4 <= AC_MTU` because the 4 B VLAN tag remains in the frame. Therefore, set tagged CE subinterface IP MTU to at most **`min(AC_MTU - 4, max_frame - 18)`** (reported directly by `veerctl doctor` check #18 as `tagged_ce_mtu<=...`).
  - Frames exceeding `max_frame` are dropped in-program (`te_l2_pw_dropped_max_frame_total`) rather than generating outer IPv6 Packet Too Big messages that customer L2 endpoints cannot interpret.
- **Asymmetric `vlan_strip` note (`v0.7.0`):** Setting `vlan_strip = true` removes the 802.1Q tag at ingress only; egress `End.DX2` does not push a VLAN tag back onto return frames. Use `vlan_strip = true` only for intentional tagged-to-untagged / asymmetric handoff (`veerctl doctor` check #18 emits a warning when enabled).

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
- Service names, `local_dx2_func`, and `(ac_iface, vlan)` must be unique; `local_dx2_func` and `remote_dx2_func` must fall in `0xF800..=0xFEFF`, and `local_dx2_func` cannot collide with `service_func` or any policy's `service_func`.
- `vlan_strip = true` requires `vlan` in `1..=4094` (ingress-only strip; see Section 1).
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
1. `BPF_MAP_UPDATE_ELEM` writes the new `TeL2PwV1`. Several changed entries (including VLAN-only `DROP` sentinels) are written with `BPF_MAP_UPDATE_BATCH`, up to 256 per call; if that call fails, each entry is written again with `BPF_MAP_UPDATE_ELEM`.
2. `BPF_MAP_LOOKUP_ELEM` reads each entry back and checks byte-for-byte equality.
3. On mismatch or error, `veerd` restores the previously committed valid value (or installs `TE_L2_FLAG_DROP` if none exists, or always `TE_L2_FLAG_DROP` when the desired state itself is `DROP`), increments `te_l2_pw_installs_total{result="verify_fail|reverted"}`, and marks the service `degraded`.
4. **Hitless Apply restart & stale-key pruning:** On Apply startup, `veerd` seeds `committed` from the existing pinned `te_l2_pw_map`, preserves valid pre-restart carriers that still match the service (color, `vlan_strip`, egress and DX2 function; any transit path) under a bounded `restart_hold` (`state = "degraded"`, `reason = "restart_hold"`; 15 s, or 35 s for Flex-Algo services) until v3 state and parent policies reconverge, and prunes stale keys belonging to removed or reconfigured services. A Flex-Algo service (`color >= 128`) also needs the other nodes' FlexAlgo adverts and `EdgeAttr` again: peers of this version re-send them as soon as they see the new boot epoch, while `v0.7.0` peers do so only on their periodic refresh (up to 30 s), which is why its hold is 35 s. During that time `veerd` also keeps the installed Flex `/48` routes through live neighbors ([restart grace](flex-algo-tilfa.md)), so the held carrier still has an underlay. The hold never reports `up`; if no route has been computed when it ends, `DROP` is installed and the service reports `flex_route_unverified`. `veerd` logs that warning once each time a service's Flex route becomes unverified, not on every sync and not during the hold. The other PE has no hold for this restart: its Flex-Algo service reports `flex_route_unverified` and drops frames for as long as it has no route to the restarted node, which can be a few seconds until that node has verified its path MTU and re-sent its `EdgeAttr`. Reloading the map inode via `attach-l2pw.sh` invalidates cached entries and repopulates the fresh map immediately. The reload itself is not hitless: while the program is detached or the new map is still empty, AC frames are passed to the PE host stack instead of being encapsulated (not dropped by `veer`), until `veerd` rewrites the entries on its next pass (at most about one tick).

### No TI-LFA Protection for Pseudowire Traffic
Pseudowire frames are SID-addressed (`End.DX2`). On a Flex-Algo pseudowire (`color >= 128`), a [TI-LFA](flex-algo-tilfa.md) repair that needs a carrier does **not** protect them without `flex_vrf_table`: during a PLR hold they follow the plain `/48` and can micro-loop or be lost at the failed node until the post-convergence path reconverges. A direct-LFA repair is a plain route and is unaffected. With `flex_vrf_table`, delivery of such traffic behind a carrier is unverified. Flex L3 policies have the same limit.

### Observability (Zero Per-PW Prometheus Cardinality)
- **Per-PW state:** read-only `GET /v1/l2` JSON (never exported as Prometheus labels).
- **Detached TCX program (`state = "degraded"`, `reason = "tcx_detached"`):** `veerd` checks each AC for a TCX ingress program from inside the target netns on its periodic kernel audit and on link events. A TCX attach or detach raises no link event, so detection and clearing can take one audit interval (about 10 s). If the query cannot be answered, the last known verdict is kept. To reattach without reloading the maps, first disable ingress GRO (a re-created AC comes back with GRO on, and aggregated frames cannot be segmented), then attach: `nsenter --net=/run/netns/<ns> ethtool -K <ac> gro off` and `nsenter --net=/run/netns/<ns> bpftool net attach tcx_ingress pinned <PIN_ROOT>/progs/te_l2_pw_encap dev <ac>`.
- **Prometheus metrics (7 constant-cardinality series, N- and PW-independent):**
  - `te_l2_pw_state{state="up|degraded|down"}` (3 gauges)
  - `te_l2_pw_installs_total{result="ok|verify_fail|reverted"}` (3 counters)
  - `te_l2_pw_dropped_max_frame_total` (1 counter, per-CPU sum from `te_l2_pw_stats`)

### Rollback
```bash
sudo veerd --config /etc/veer/veerd.toml --rollback
```
`--rollback` clears every entry from pinned `te_l2_pw_map` first (reverting ACs to pass-through before removing decap routes), then removes all `route_proto`-owned `End.DX2` routes (both `table 254` and Flex tables), and exits non-zero if map cleanup fails on a present pin path. The TCX program remains attached as a pass-through (`TC_ACT_OK` on map miss) until detached by the operator teardown command (`nsenter --net=/run/netns/<ns> bpftool net detach tcx_ingress dev <ac>`).
