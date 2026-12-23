# Frozen L2 Carrier Map ABI v1 (`te_l2_abi_v1.h`)

This document freezes the BPF map key and value ABI shared between `veerd` (userspace control plane, [`crates/veer-ebpf/src/l2_abi.rs`](../crates/veer-ebpf/src/l2_abi.rs)) and the `v0.7.0` TCX ingress L2 pseudowire encapsulator (`ebpf/te_l2_pw.bpf.c`, [`ebpf/include/te_l2_abi_v1.h`](../ebpf/include/te_l2_abi_v1.h)).

> **Status in `v0.7.0`:** `ebpf/te_l2_pw.bpf.c` (`SEC("tcx/ingress")`, `SEC("license") = "MIT"`, zero GPL-only helpers) is built, packaged (`/usr/lib/veer/te_l2_pw.bpf.o`), attached via `scripts/ebpf/attach-l2pw.sh`, and verifier-checked in CI alongside `L2PwMap` and `read_l2_pw_stats` in `crates/veer-ebpf`. The key (`8 B`) and value (`80 B`) layouts below remain frozen and byte-compatible with `v0.6.0`; additive flag bits (`TE_L2_FLAG_DROP`, `TE_L2_FLAG_REDIRECT_EGRESS`) and per-CPU `struct te_l2_pw_stats_v1` (`32 B`) were added without changing existing offsets.

---

## 1. Map Specification (for `v0.7.0`)

- **Map type:** `BPF_MAP_TYPE_HASH`
- **Flags:** preallocated (default kernel hash behavior, zero runtime allocation on packet path)
- **`max_entries`:** `2048` (`TE_L2_MAP_MAX_ENTRIES`, aligned to the `1,792` `End.DX2` function slots in `0xF800..=0xFEFF` from `crates/veer-common/src/sid_space.rs`)
- **Estimated kernel memory:** `~152 B` per entry including `htab_elem` overhead (`311,296 B`, about `304 KiB` total)

---

## 2. Struct Layouts (Verified on Both C and Rust)

### Key: `struct te_l2_pw_key_v1` (`8 B`, align `4`, host byte order)

| Offset | Size | Field | Description |
| :--- | :---: | :--- | :--- |
| `0` | 4 B | `ifindex` (`__u32`) | Customer Attachment Circuit (AC) interface index inside target `netns` (host endian) |
| `4` | 2 B | `vlan` (`__u16`) | 12-bit outer 802.1Q VLAN ID (`1..=4094`, host endian; never full TCI), or `0` for port-based E-Line |
| `6` | 2 B | `pad` (`__u16`) | Reserved; must be `0` |

### Value: `struct te_l2_pw_v1` (`80 B`, align `4`, host byte order)

| Offset | Size | Field | Description |
| :--- | :---: | :--- | :--- |
| `0` | 4 B | `abi_version` (`__u32`) | Must equal `TE_L2_ABI_VERSION` (`1`, host endian) |
| `4` | 2 B | `flags` (`__u16`) | Bit 0 `vlan_strip`, Bit 1 `counters`, Bit 2 `flex_carrier`, Bit 3 `drop` (`TC_ACT_SHOT`), Bit 4 `redirect_egress` (redirect `flags=0` instead of `BPF_F_INGRESS`) (host endian) |
| `6` | 1 B | `n_segs` (`__u8`) | Number of NEXT-C-SID containers (`1..=3`) |
| `7` | 1 B | `color` (`__u8`) | Steering TE Color (`10`, `20`, `30`) or Flex-Algo ID (`128..=255`) |
| `8` | 2 B | `hdr_len` (`__u16`) | Constant `bpf_skb_change_head` / `bpf_skb_store_bytes` length (host endian): `54` (`n=1`), `78` (`n=2`), `94` (`n=3`) = `Eth 14 + IPv6 40 [+ reduced SRH 8 + 16*(n-1)]` |
| `10` | 2 B | `max_frame` (`__u16`) | Maximum customer Ethernet frame length after optional `vlan_strip` (`min_verified_mtu - S`, host endian), enforced in-program via `TC_ACT_SHOT` (customer endpoints never see outer IPv6 PTB) |
| `12` | 4 B | `oif_ifindex` (`__u32`) | `bpf_redirect` target `sr0` interface index (host endian) |
| `16` | 16 B | `src6` (`__u8[16]`) | Outer IPv6 source address (`sr tunsrc`, network byte order) |
| `32` | 48 B | `segs[3][16]` (`__u8[3][16]`) | Stored in forward forwarding order (network byte order per 128-bit address): `segs[0]` = outer IPv6 DA container; `segs[1..n_segs-1]` are written by the BPF encapsulator into the reduced SRH in RFC 8754 reversed order |

---

## 3. Kernel Verification Provenance

All 3 constant-length `bpf_skb_change_head` + `bpf_skb_store_bytes` branches (`54 / 78 / 94 B`), in-program `max_frame` drops, QinQ rejection (both strip and transparent modes), 2-container `End` next-csid SRH shift into `End.DX2` (`SL = 0`), nested TI-LFA decap into Flex `End.DX2` through an `End.DT6 table 1601` tail (a kernel probe; `veerd` repair carriers end in `table 255` and do not carry pseudowire traffic, see `docs/flex-algo-tilfa.md`), and `seg6_lwt_headroom` (`64 / 80 / 96 B`) + wire `real_overhead` (`40 / 64 / 80 B`) were verified end-to-end on real Linux `6.12.117 LTS` and `7.0.14` kernels in Joint Stage 0 (`bench/stage0/results/v0.7.0/`), same-veth L2 TCX vs L3 `End.DT4` throughput (`bench/l2/results/v0.7.0/dual-xeon-k7.0/summary.md`, `98.44%` of L3 pps), and dual-kernel `scripts/test-l2-eline-netns.sh` CI.

Operational notes verified on both Linux `6.12.117 LTS` and `7.0.14`:
- **`sr0` MAC alignment (`TE_L2_OUTER_DST_MAC`):** `bpf_redirect(sr0, BPF_F_INGRESS)` runs `eth_type_trans()`, which marks frames `PACKET_OTHERHOST` (dropped by `ip6_rcv()`) unless `sr0` carries `02:56:45:45:52:01`. `scripts/ebpf/attach-l2pw.sh` sets this MAC automatically.
- **AC GRO / veth TSO-GSO:** Linux `6.12` and `7.0` have no `inet6_offloads[IPPROTO_ETHERNET]` GSO segmentation handler and `input_action_end_dx2()` checks `skb->len - ETH_HLEN > odev->mtu` without exempting `skb_is_gso()`. Multi-segment GSO super-packets entering an AC are therefore dropped on real underlay TX or `End.DX2` decap. `attach-l2pw.sh` disables `gro` on each AC (best-effort); for `veth`-attached CE namespaces, also disable `tso`/`gso` on the CE peer (`ethtool -K <ce> tso off gso off`; TX checksum offload may stay enabled). The `te_l2_pw_stats.gso_pkts` counter surfaces any remaining GSO super-packets.
