// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust userspace control and stats reader for Stage 3 eBPF pinned maps.
//! Uses direct `libc::syscall(libc::SYS_bpf, ...)` on Linux with zero C library
//! dependencies, preserving static `musl` cross-compilation (`x86_64` + `aarch64`).

pub mod cli;
pub mod l2_abi;
pub use cli::run_ebpf_cli;

use serde::Serialize;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/te_stage3/maps";
pub const DEFAULT_END_BPF_PIN: &str = "/sys/fs/bpf/tc/globals/end_bpf_stats";
pub const DEFAULT_L2_PW_PIN_DIR: &str = "/sys/fs/bpf/te_l2pw/maps";

/// H18 (`v0.7.0` PR 7): 256 per-CPU OIF stat slots (slots `0..=254` assigned by userspace via
/// `oif_slot_by_ifindex`, slot `255` reserved for overflow exported as `iface="other"`).
pub const TE_OIF_SLOTS: u32 = 256;
pub const TE_OIF_MAX_ASSIGNED: usize = 255;
pub const TE_OIF_OVERFLOW_SLOT: u32 = 255;
pub const TE_OIF_BUCKETS: u32 = 5;
pub const TE_OIF_LEGACY_ENTRIES: u32 = 32 * TE_OIF_BUCKETS; // 160
pub const TE_OIF_NEW_ENTRIES: u32 = TE_OIF_SLOTS * TE_OIF_BUCKETS; // 1280
/// Sentinel `ifindex` returned by `read_oif_stats` / `EbpfReader` for overflow slot 255 (`iface="other"`).
pub const OIF_OVERFLOW_IFINDEX: u32 = u32::MAX;

/// Detected kernel map layout for `oif_stats` via `BPF_OBJ_GET_INFO_BY_FD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OifLayout {
    LegacyHash,
    LegacyArray32,
    AssignedArray256,
}

/// Classifies `oif_stats` map layout from kernel `BpfMapInfo` (`map_type`, `max_entries`).
pub fn classify_oif_stats_layout(map_type: u32, max_entries: u32) -> Result<OifLayout, String> {
    const MAP_TYPE_PERCPU_HASH: u32 = 5;
    const MAP_TYPE_PERCPU_ARRAY: u32 = 6;
    match map_type {
        MAP_TYPE_PERCPU_HASH => Ok(OifLayout::LegacyHash),
        MAP_TYPE_PERCPU_ARRAY if max_entries == TE_OIF_LEGACY_ENTRIES => {
            Ok(OifLayout::LegacyArray32)
        }
        MAP_TYPE_PERCPU_ARRAY if max_entries == TE_OIF_NEW_ENTRIES => {
            Ok(OifLayout::AssignedArray256)
        }
        MAP_TYPE_PERCPU_ARRAY => Err(format!(
            "unsupported oif_stats PERCPU_ARRAY max_entries={max_entries} (expected {TE_OIF_LEGACY_ENTRIES} or {TE_OIF_NEW_ENTRIES})"
        )),
        other => Err(format!("unexpected oif_stats map_type: {other}")),
    }
}

/// Deterministic, restart-stable slot assignment diff for `oif_slot_by_ifindex` (H18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OifSlotPlan {
    pub to_upsert: Vec<(u32, u32)>,
    pub to_delete: Vec<u32>,
    pub by_ifindex: std::collections::BTreeMap<u32, u32>,
    pub assigned_count: usize,
}

/// Computes a stable `ifindex -> slot (0..=254)` plan preserving existing pinned assignments
/// across restarts/re-syncs, deleting stale old-ifindex keys (e.g. after interface re-creation),
/// and assigning new transport interfaces deterministically sorted by interface name (at most 255).
pub fn compute_stable_oif_slot_plan(
    existing: &std::collections::BTreeMap<u32, u32>,
    live_transports: &[(String, u32)],
) -> OifSlotPlan {
    use std::collections::{BTreeMap, BTreeSet};

    // Deduplicate live transports by ifindex, keeping deterministic smallest iface name per ifindex.
    let mut name_by_ifindex: BTreeMap<u32, String> = BTreeMap::new();
    for (name, ifindex) in live_transports {
        if *ifindex == 0 || *ifindex == OIF_OVERFLOW_IFINDEX {
            continue;
        }
        name_by_ifindex
            .entry(*ifindex)
            .and_modify(|cur| {
                if name < cur {
                    *cur = name.clone();
                }
            })
            .or_insert_with(|| name.clone());
    }

    let mut by_ifindex: BTreeMap<u32, u32> = BTreeMap::new();
    let mut used_slots: BTreeSet<u32> = BTreeSet::new();
    let mut to_delete: Vec<u32> = Vec::new();
    let mut to_upsert: Vec<(u32, u32)> = Vec::new();

    // Pass 1: preserve valid existing assignments for still-live ifindices (zero counter shuffling!).
    for (&ifindex, &slot) in existing {
        if name_by_ifindex.contains_key(&ifindex)
            && slot < TE_OIF_OVERFLOW_SLOT
            && used_slots.insert(slot)
        {
            by_ifindex.insert(ifindex, slot);
        } else {
            to_delete.push(ifindex);
        }
    }

    // Pass 2: assign remaining live transports deterministically sorted by (iface_name, ifindex).
    let mut unassigned: Vec<(String, u32)> = name_by_ifindex
        .into_iter()
        .filter(|(ifidx, _)| !by_ifindex.contains_key(ifidx))
        .map(|(ifidx, name)| (name, ifidx))
        .collect();
    unassigned.sort();

    let mut next_free: u32 = 0;
    for (_name, ifindex) in unassigned {
        while next_free < TE_OIF_OVERFLOW_SLOT && used_slots.contains(&next_free) {
            next_free += 1;
        }
        if next_free >= TE_OIF_OVERFLOW_SLOT {
            // Overflow interfaces (beyond 255) fall through to slot 255 (`iface="other"`).
            break;
        }
        used_slots.insert(next_free);
        by_ifindex.insert(ifindex, next_free);
        to_upsert.push((ifindex, next_free));
        next_free += 1;
    }

    let assigned_count = by_ifindex.len();
    OifSlotPlan {
        to_upsert,
        to_delete,
        by_ifindex,
        assigned_count,
    }
}

/// Pure-Rust dual-layout OIF reader logic shared by Linux `EbpfReader` and cross-platform unit tests.
/// On `AssignedArray256` (1280 entries), performs ONLY `5 * assigned + 5` lookups (never scans 1280!).
pub fn decode_oif_array_stats<F>(
    layout: OifLayout,
    assigned_by_ifindex: Option<&std::collections::BTreeMap<u32, u32>>,
    legacy_slot_ifindices: Option<&[u32; 32]>,
    mut read_slot_sum: F,
) -> Result<Vec<OifStatEntry>, String>
where
    F: FnMut(u32) -> Result<Option<PktStat>, String>,
{
    const BUCKETS: [u32; 5] = [0, 10, 20, 30, 99];
    let mut out = Vec::new();
    match layout {
        OifLayout::LegacyArray32 => {
            for slot in 0..TE_OIF_LEGACY_ENTRIES {
                if let Some(st) = read_slot_sum(slot)? {
                    if st.packets > 0 {
                        let sidx = (slot / TE_OIF_BUCKETS) as usize;
                        let real_if = legacy_slot_ifindices
                            .and_then(|arr| arr.get(sidx).copied())
                            .filter(|&v| v != 0)
                            .unwrap_or(slot / TE_OIF_BUCKETS);
                        out.push(OifStatEntry {
                            ifindex: real_if,
                            bucket: BUCKETS[(slot % TE_OIF_BUCKETS) as usize],
                            packets: st.packets,
                            bytes: st.bytes,
                        });
                    }
                }
            }
        }
        OifLayout::AssignedArray256 => {
            if let Some(assigned) = assigned_by_ifindex {
                for (&ifindex, &idx_slot) in assigned {
                    if idx_slot >= TE_OIF_OVERFLOW_SLOT {
                        continue;
                    }
                    let base = idx_slot * TE_OIF_BUCKETS;
                    for (b_idx, &bucket) in BUCKETS.iter().enumerate() {
                        if let Some(st) = read_slot_sum(base + b_idx as u32)? {
                            if st.packets > 0 {
                                out.push(OifStatEntry {
                                    ifindex,
                                    bucket,
                                    packets: st.packets,
                                    bytes: st.bytes,
                                });
                            }
                        }
                    }
                }
            }
            // Always read overflow slot 255 (`iface="other"`).
            let ov_base = TE_OIF_OVERFLOW_SLOT * TE_OIF_BUCKETS;
            for (b_idx, &bucket) in BUCKETS.iter().enumerate() {
                if let Some(st) = read_slot_sum(ov_base + b_idx as u32)? {
                    if st.packets > 0 {
                        out.push(OifStatEntry {
                            ifindex: OIF_OVERFLOW_IFINDEX,
                            bucket,
                            packets: st.packets,
                            bytes: st.bytes,
                        });
                    }
                }
            }
        }
        OifLayout::LegacyHash => {
            return Err("decode_oif_array_stats called on LegacyHash layout".to_string());
        }
    }
    out.sort_by_key(|e| (e.ifindex, e.bucket));
    Ok(out)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowKey {
    /// Network byte order IPv4 destination (0 = wildcard).
    pub dst_ip_be: u32,
    /// Network byte order L4 destination port.
    pub dst_port_be: u16,
    pub proto: u8,
    pub pad: u8,
}

impl FlowKey {
    pub fn new(dst_ip: Ipv4Addr, proto: u8, dst_port: u16) -> Self {
        Self {
            dst_ip_be: u32::from_ne_bytes(dst_ip.octets()),
            dst_port_be: dst_port.to_be(),
            proto,
            pad: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct LpmV4Key {
    pub prefixlen: u32,
    /// Network byte order IPv4 address bytes.
    pub addr_be: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct LpmV6Key {
    pub prefixlen: u32,
    pub addr: [u8; 16],
}

impl LpmV6Key {
    pub fn new(prefix: std::net::Ipv6Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 128 {
            return Err(format!("invalid IPv6 prefixlen {prefix_len}"));
        }
        let mut addr = prefix.octets();
        let full_bytes = (prefix_len / 8) as usize;
        let rem_bits = prefix_len % 8;
        if full_bytes < addr.len() {
            if rem_bits == 0 {
                addr[full_bytes..].fill(0);
            } else {
                addr[full_bytes] &= 0xff << (8 - rem_bits);
                addr[(full_bytes + 1)..].fill(0);
            }
        }
        Ok(Self {
            prefixlen: prefix_len as u32,
            addr,
        })
    }
}

pub const SID_PREFIXES_READY_BIT: u32 = 1 << 3;

/// Bit of `config_map[3]`: tenant tunnel packets are dropped only if they are addressed to an entry
/// of `tunnel_ends_v4` / `tunnel_ends_v6`. Clear (a fresh map): every tenant tunnel packet is.
pub const TUNNELS_BY_END_BIT: u32 = 1 << 4;

/// A key of an LPM trie map.
pub trait LpmKey: Copy + Ord {
    /// The key with the bits past the prefix length cleared. The trie matches on the prefix bits
    /// only, so a key written by hand with host bits set is the same entry as its masked form.
    fn masked(&self) -> Self;
}

impl LpmKey for LpmV6Key {
    fn masked(&self) -> Self {
        let len = self.prefixlen.min(128) as u8;
        Self::new(Ipv6Addr::from(self.addr), len).unwrap_or(*self)
    }
}

impl LpmKey for LpmV4Key {
    fn masked(&self) -> Self {
        let len = self.prefixlen.min(32) as u8;
        Self::new(Ipv4Addr::from(self.addr_be.to_ne_bytes()), len).unwrap_or(*self)
    }
}

/// What a sync has to add to and remove from an LPM map: `(missing, stale)`. `old` is what the map
/// returned, `new` holds masked keys. An old key that is another spelling of a wanted prefix is
/// neither: adding the masked form and then deleting the old spelling would remove the entry.
pub fn lpm_delta<K: LpmKey>(old: &[K], new: &[K]) -> (Vec<K>, Vec<K>) {
    let have: BTreeSet<K> = old.iter().map(K::masked).collect();
    let want: BTreeSet<K> = new.iter().copied().collect();
    let missing = new.iter().filter(|k| !have.contains(k)).copied().collect();
    let stale = old
        .iter()
        .filter(|k| !want.contains(&k.masked()))
        .copied()
        .collect();
    (missing, stale)
}

/// Where a tunnel packet from a tenant would be taken apart: prefixes of addresses of this node, and
/// of the neighbors it knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelEnds {
    pub v4: Vec<(Ipv4Addr, u8)>,
    pub v6: Vec<(Ipv6Addr, u8)>,
}

#[cfg(target_os = "linux")]
fn unique<K: LpmKey>(keys: impl Iterator<Item = Result<K, String>>) -> Result<Vec<K>, String> {
    Ok(keys
        .collect::<Result<BTreeSet<K>, _>>()?
        .into_iter()
        .collect())
}

#[cfg(target_os = "linux")]
impl TunnelEnds {
    fn keys(&self) -> Result<(Vec<LpmV4Key>, Vec<LpmV6Key>), String> {
        Ok((
            unique(self.v4.iter().map(|&(a, l)| LpmV4Key::new(a, l)))?,
            unique(self.v6.iter().map(|&(a, l)| LpmV6Key::new(a, l)))?,
        ))
    }
}

impl LpmV4Key {
    pub fn new(prefix: Ipv4Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 32 {
            return Err(format!("invalid IPv4 prefixlen {prefix_len}"));
        }
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        let masked = Ipv4Addr::from(u32::from(prefix) & mask);
        Ok(Self {
            prefixlen: prefix_len as u32,
            addr_be: u32::from_ne_bytes(masked.octets()),
        })
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleVal {
    pub color: u32,
    pub rule_id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PktStat {
    pub packets: u64,
    pub bytes: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OifKey {
    pub ifindex: u32,
    pub bucket: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct EndStat {
    pub packets: u64,
    pub bytes: u64,
    pub last_hoplimit: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ColorStatsSnapshot {
    pub unclassified: PktStat,
    pub color10: PktStat,
    pub color20: PktStat,
    pub color30: PktStat,
    pub other: PktStat,
    pub security_drops: PktStat,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BpfMapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
    pub ifindex: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub pad: u32,
    pub map_extra: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OifStatEntry {
    pub ifindex: u32,
    pub bucket: u32,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EndBpfStats {
    pub ok: EndStat,
    pub err: EndStat,
}

/// Result of a live `BPF_PROG_LOAD` + `BPF_LINK_CREATE(BPF_TCX_INGRESS)` probe inside an
/// isolated anonymous network namespace (auto-destroyed on thread exit).
#[derive(Debug, Clone, Default, Serialize)]
pub struct BpfTcxProbeReport {
    pub prog_load_ok: bool,
    pub tcx_link_ok: bool,
    pub prog_load_err: Option<String>,
    pub tcx_link_err: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct XdpTestRunResult {
    pub prog_pin: String,
    pub repeat: u32,
    pub retval: u32,
    pub kernel_duration_ns_per_pkt: u32,
    pub data_size_out: u32,
    pub elapsed_ns_total: u64,
    pub ns_per_pkt: f64,
    pub mpps: f64,
    pub data_out_verified: bool,
    #[serde(skip)]
    pub data_out_head: Vec<u8>,
}

/// `struct __sk_buff` size and the field offsets that `BPF_PROG_TEST_RUN` accepts as `ctx_in`
/// (checked against the kernel headers by the `uapi-verify` CI job).
pub const SK_BUFF_SIZE: u32 = 192;
pub const SK_BUFF_CB_OFFSET: u32 = 48;
pub const SK_BUFF_GSO_SEGS_OFFSET: u32 = 164;
pub const SK_BUFF_GSO_SIZE_OFFSET: u32 = 176;

/// The `__sk_buff` fields a `tc` / `tcx` test run may set; every other byte stays zero, so the
/// kernel attaches the skb to the loopback device of the current netns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkbTestRunCtx {
    pub cb: [u32; 5],
    pub gso_size: u32,
    pub gso_segs: u32,
}

impl SkbTestRunCtx {
    /// Encodes the context as `struct __sk_buff` in host byte order.
    pub fn to_bytes(&self) -> [u8; SK_BUFF_SIZE as usize] {
        let mut out = [0u8; SK_BUFF_SIZE as usize];
        let mut put = |off: u32, v: u32| {
            out[off as usize..off as usize + 4].copy_from_slice(&v.to_ne_bytes())
        };
        for (i, v) in self.cb.iter().enumerate() {
            put(SK_BUFF_CB_OFFSET + 4 * i as u32, *v);
        }
        put(SK_BUFF_GSO_SEGS_OFFSET, self.gso_segs);
        put(SK_BUFF_GSO_SIZE_OFFSET, self.gso_size);
        out
    }
}

/// Program verdict and resulting frame of one `BPF_PROG_TEST_RUN` on an skb program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkbTestRunResult {
    pub retval: u32,
    pub data_out: Vec<u8>,
}

/// Verifies `BPF_PROG_TEST_RUN` output packet state matches the expected post-repeat invariant.
pub fn verify_xdp_test_run_output(
    mode: &str,
    repeat: u32,
    retval: u32,
    data_out: &[u8],
) -> Result<(), String> {
    if retval != 1 {
        return Err(format!(
            "unexpected XDP retval={retval} (expected 1=XDP_DROP)"
        ));
    }
    if data_out.len() < 64 {
        return Err(format!("data_out len {} < 64", data_out.len()));
    }
    match mode {
        "ipv6" => {
            if data_out[12..14] != [0x86, 0xdd] {
                return Err(format!(
                    "ipv6 ethertype corrupted: {:02x?}",
                    &data_out[12..14]
                ));
            }
            let mut expected_hl: u8 = 64;
            let steps = repeat % 62;
            for _ in 0..steps {
                expected_hl -= 1;
                if expected_hl <= 2 {
                    expected_hl = 64;
                }
            }
            if data_out[21] != expected_hl {
                return Err(format!(
                    "ipv6 hop_limit mismatch after repeat={repeat}: got {}, expected {expected_hl}",
                    data_out[21]
                ));
            }
        }
        "encap" => {
            if data_out.len() != 64 || data_out[12..14] != [0x08, 0x00] {
                return Err(format!(
                    "encap reset failed: len={} ethertype={:02x?}",
                    data_out.len(),
                    &data_out[12..14]
                ));
            }
            if data_out[0..12]
                == [
                    0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
                ]
            {
                return Err(
                    "encap output MAC bytes untouched; program did not execute adjust_head(-40)"
                        .to_string(),
                );
            }
        }
        "end" => {
            if data_out[38..42] != [0xfd, 0x7e, 0x7e, 0x00] {
                return Err(format!("end locator corrupted: {:02x?}", &data_out[38..42]));
            }
            let base: [u16; 6] = [0x0001, 0x0002, 0x0004, 0xd010, 0x0000, 0x0000];
            let rot = (repeat as usize) % 6;
            let mut expected = [0u8; 12];
            for i in 0..6 {
                let w = base[(i + rot) % 6].to_be_bytes();
                expected[i * 2] = w[0];
                expected[i * 2 + 1] = w[1];
            }
            if data_out[42..54] != expected {
                return Err(format!(
                    "end cyclic uSID rotation mismatch (rot={rot}): got {:02x?}, expected {:02x?}",
                    &data_out[42..54],
                    expected
                ));
            }
        }
        other => return Err(format!("unknown mode '{other}'")),
    }
    Ok(())
}

/// Builds a valid 64-byte Ethernet + L3 test frame for `BPF_PROG_TEST_RUN` XDP benchmarks.
pub fn build_xdp_bench_packet(mode: &str) -> Result<Vec<u8>, String> {
    let mut pkt = vec![0u8; 64];
    // dst MAC 02:00:00:00:00:02, src MAC 02:00:00:00:00:01
    pkt[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    pkt[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    match mode {
        "ipv6" | "end" => {
            pkt[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
            pkt[14] = 0x60; // IPv6 version 6
            pkt[18..20].copy_from_slice(&10u16.to_be_bytes()); // payload len (10B => 14+40+10=64B)
            pkt[20] = 17; // UDP
            pkt[21] = 64; // hop_limit
                          // src = fd7e:7e00:9::1
            let src: [u8; 16] = [
                0xfd, 0x7e, 0x7e, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ];
            // dst = fd7e:7e00:1:2:4:d010:: (for end shift test) or fd7e:7e00:4::1
            let dst: [u8; 16] = if mode == "end" {
                [
                    0xfd, 0x7e, 0x7e, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x04, 0xd0, 0x10, 0, 0,
                    0, 0,
                ]
            } else {
                [
                    0xfd, 0x7e, 0x7e, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]
            };
            pkt[22..38].copy_from_slice(&src);
            pkt[38..54].copy_from_slice(&dst);
            pkt[54..56].copy_from_slice(&50000u16.to_be_bytes());
            pkt[56..58].copy_from_slice(&50001u16.to_be_bytes());
            pkt[58..60].copy_from_slice(&10u16.to_be_bytes());
        }
        "encap" => {
            pkt[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
            pkt[14] = 0x45; // IPv4 IHL=5
            pkt[16..18].copy_from_slice(&50u16.to_be_bytes()); // total len 50 (14+50=64B)
            pkt[22] = 64; // TTL
            pkt[23] = 17; // UDP
            pkt[26..30].copy_from_slice(&[10, 99, 1, 1]);
            pkt[30..34].copy_from_slice(&[10, 99, 4, 1]);
            pkt[34..36].copy_from_slice(&50000u16.to_be_bytes());
            pkt[36..38].copy_from_slice(&50001u16.to_be_bytes());
            pkt[38..40].copy_from_slice(&30u16.to_be_bytes());
        }
        other => {
            return Err(format!(
                "unknown xdp bench mode '{other}' (use ipv6|encap|end)"
            ))
        }
    }
    Ok(pkt)
}

pub fn color_to_slot(color: u32) -> u32 {
    match color {
        0 => 0,
        10 => 1,
        20 => 2,
        30 => 3,
        _ => 4,
    }
}

/// Parses Linux `/sys/devices/system/cpu/possible` strings (e.g. `"0"`, `"0-39"`, `"0-1,4-5"`).
pub fn parse_cpu_possible_count(raw: &str) -> Result<usize, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty cpu possible string".to_string());
    }
    let mut max_cpu = 0usize;
    let mut seen = false;
    for part in s.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start: usize = a
                .trim()
                .parse()
                .map_err(|_| format!("bad cpu range start '{a}'"))?;
            let end: usize = b
                .trim()
                .parse()
                .map_err(|_| format!("bad cpu range end '{b}'"))?;
            if end < start {
                return Err(format!("invalid cpu range '{p}'"));
            }
            if !seen || end > max_cpu {
                max_cpu = end;
                seen = true;
            }
        } else {
            let idx: usize = p.parse().map_err(|_| format!("bad cpu index '{p}'"))?;
            if !seen || idx > max_cpu {
                max_cpu = idx;
                seen = true;
            }
        }
    }
    if !seen {
        return Err(format!("no cpu entries in '{s}'"));
    }
    Ok(max_cpu + 1)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::path::Path;
    use std::time::Duration;

    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_OBJ_GET: libc::c_long = 7;
    const BPF_PROG_TEST_RUN: libc::c_long = 10;
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;
    const BPF_MAP_UPDATE_BATCH: libc::c_long = 26;
    const BPF_PROG_QUERY: libc::c_long = 16;
    const BPF_LINK_CREATE: libc::c_long = 28;
    const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
    const BPF_TCX_INGRESS: u32 = 46;
    const BPF_F_TEST_XDP_LIVE_FRAMES: u32 = 1 << 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrProgQuery {
        target_ifindex: u32,
        attach_type: u32,
        query_flags: u32,
        attach_flags: u32,
        prog_ids: u64,
        prog_cnt: u32,
        pad0: u32,
        prog_attach_flags: u64,
        link_ids: u64,
        link_attach_flags: u64,
        revision: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BpfProgInfoHead {
        prog_type: u32,
        id: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfInsn {
        code: u8,
        regs: u8,
        off: i16,
        imm: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrLinkCreate {
        prog_fd: u32,
        target_ifindex: u32,
        attach_type: u32,
        flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrBatch {
        in_batch: u64,
        out_batch: u64,
        keys: u64,
        values: u64,
        count: u32,
        map_fd: u32,
        elem_flags: u64,
        flags: u64,
    }

    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
    const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;

    const BPF_ANY: u64 = 0;
    const BPF_F_RDONLY: u32 = 1 << 3;
    const BPF_F_RDONLY_PROG: u32 = 1 << 7;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrObjGet {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrObjInfo {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrMapElem {
        map_fd: u32,
        pad0: u32,
        key: u64,
        value_or_next_key: u64,
        flags: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrTestRun {
        prog_fd: u32,
        retval: u32,
        data_size_in: u32,
        data_size_out: u32,
        data_in: u64,
        data_out: u64,
        repeat: u32,
        duration: u32,
        ctx_size_in: u32,
        ctx_size_out: u32,
        ctx_in: u64,
        ctx_out: u64,
        flags: u32,
        cpu: u32,
        batch_size: u32,
    }

    #[repr(C)]
    union BpfAttr {
        obj: BpfAttrObjGet,
        info: BpfAttrObjInfo,
        map: BpfAttrMapElem,
        test: BpfAttrTestRun,
        batch: BpfAttrBatch,
        prog_load: BpfAttrProgLoad,
        prog_query: BpfAttrProgQuery,
        link_create: BpfAttrLinkCreate,
        pad: [u8; 128],
    }

    fn sys_bpf(
        cmd: libc::c_long,
        attr: &mut BpfAttr,
        size: usize,
    ) -> Result<libc::c_long, std::io::Error> {
        let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut BpfAttr, size) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    }

    struct BpfFd(RawFd);
    impl Drop for BpfFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    /// Opens a pinned BPF map AND verifies its kernel metadata (`type`, `key_size`, `value_size`)
    /// via `BPF_OBJ_GET_INFO_BY_FD` before any element access (prevents heap overflow on ABI drift - Mythos M9).
    fn open_pinned_map_info(
        path: &str,
        rdonly: bool,
        exp_type: u32,
        exp_key_size: usize,
        exp_val_size: usize,
    ) -> Result<(BpfFd, BpfMapInfo), String> {
        let cpath = CString::new(path).map_err(|e| format!("invalid pin path '{path}': {e}"))?;
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.obj = BpfAttrObjGet {
            pathname: cpath.as_ptr() as usize as u64,
            bpf_fd: 0,
            file_flags: if rdonly { BPF_F_RDONLY } else { 0 },
        };
        let fd = sys_bpf(BPF_OBJ_GET, &mut attr, std::mem::size_of::<BpfAttrObjGet>())
            .map_err(|e| format!("BPF_OBJ_GET({path}) failed: {e}"))?;
        let wrapped = BpfFd(fd as RawFd);

        let mut info = BpfMapInfo::default();
        let mut iattr = BpfAttr { pad: [0u8; 128] };
        iattr.info = BpfAttrObjInfo {
            bpf_fd: wrapped.0 as u32,
            info_len: std::mem::size_of::<BpfMapInfo>() as u32,
            info: &mut info as *mut BpfMapInfo as usize as u64,
        };
        sys_bpf(
            BPF_OBJ_GET_INFO_BY_FD,
            &mut iattr,
            std::mem::size_of::<BpfAttrObjInfo>(),
        )
        .map_err(|e| format!("BPF_OBJ_GET_INFO_BY_FD({path}) failed: {e}"))?;

        if info.map_type != exp_type
            || info.key_size as usize != exp_key_size
            || info.value_size as usize != exp_val_size
        {
            return Err(format!(
                "BPF map ABI mismatch on {path}: got (type={}, ks={}, vs={}), expected (type={exp_type}, ks={exp_key_size}, vs={exp_val_size})",
                info.map_type, info.key_size, info.value_size
            ));
        }
        Ok((wrapped, info))
    }

    fn open_pinned_map_checked(
        path: &str,
        rdonly: bool,
        exp_type: u32,
        exp_key_size: usize,
        exp_val_size: usize,
    ) -> Result<BpfFd, String> {
        open_pinned_map_info(path, rdonly, exp_type, exp_key_size, exp_val_size).map(|(fd, _)| fd)
    }

    fn map_lookup<K, V: Copy + Default>(fd: RawFd, key: &K) -> Result<Option<V>, String> {
        let mut val = V::default();
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.map = BpfAttrMapElem {
            map_fd: fd as u32,
            pad0: 0,
            key: key as *const K as usize as u64,
            value_or_next_key: &mut val as *mut V as usize as u64,
            flags: 0,
        };
        match sys_bpf(
            BPF_MAP_LOOKUP_ELEM,
            &mut attr,
            std::mem::size_of::<BpfAttrMapElem>(),
        ) {
            Ok(_) => Ok(Some(val)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(format!("BPF_MAP_LOOKUP_ELEM failed: {e}")),
        }
    }

    fn map_update<K, V>(fd: RawFd, key: &K, val: &V) -> Result<(), String> {
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.map = BpfAttrMapElem {
            map_fd: fd as u32,
            pad0: 0,
            key: key as *const K as usize as u64,
            value_or_next_key: val as *const V as usize as u64,
            flags: BPF_ANY,
        };
        sys_bpf(
            BPF_MAP_UPDATE_ELEM,
            &mut attr,
            std::mem::size_of::<BpfAttrMapElem>(),
        )
        .map_err(|e| format!("BPF_MAP_UPDATE_ELEM failed: {e}"))?;
        Ok(())
    }

    fn map_delete<K>(fd: RawFd, key: &K) -> Result<(), String> {
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.map = BpfAttrMapElem {
            map_fd: fd as u32,
            pad0: 0,
            key: key as *const K as usize as u64,
            value_or_next_key: 0,
            flags: 0,
        };
        match sys_bpf(
            BPF_MAP_DELETE_ELEM,
            &mut attr,
            std::mem::size_of::<BpfAttrMapElem>(),
        ) {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(e) => Err(format!("BPF_MAP_DELETE_ELEM failed: {e}")),
        }
    }

    fn map_lookup_percpu<K, V: Copy + Default>(
        fd: RawFd,
        key: &K,
        ncpus: usize,
    ) -> Result<Option<Vec<V>>, String> {
        let stride = (std::mem::size_of::<V>() + 7) & !7;
        let mut raw = vec![0u8; stride * ncpus];
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.map = BpfAttrMapElem {
            map_fd: fd as u32,
            pad0: 0,
            key: key as *const K as usize as u64,
            value_or_next_key: raw.as_mut_ptr() as usize as u64,
            flags: 0,
        };
        match sys_bpf(
            BPF_MAP_LOOKUP_ELEM,
            &mut attr,
            std::mem::size_of::<BpfAttrMapElem>(),
        ) {
            Ok(_) => {
                let mut out = Vec::with_capacity(ncpus);
                for i in 0..ncpus {
                    let mut v = V::default();
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            raw.as_ptr().add(i * stride),
                            &mut v as *mut V as *mut u8,
                            std::mem::size_of::<V>(),
                        );
                    }
                    out.push(v);
                }
                Ok(Some(out))
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(format!("BPF_MAP_LOOKUP_ELEM failed: {e}")),
        }
    }

    fn map_get_next_key<K: Copy + Default>(
        fd: RawFd,
        prev: Option<&K>,
    ) -> Result<Option<K>, String> {
        let mut next = K::default();
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.map = BpfAttrMapElem {
            map_fd: fd as u32,
            pad0: 0,
            key: prev.map(|p| p as *const K as usize as u64).unwrap_or(0),
            value_or_next_key: &mut next as *mut K as usize as u64,
            flags: 0,
        };
        match sys_bpf(
            BPF_MAP_GET_NEXT_KEY,
            &mut attr,
            std::mem::size_of::<BpfAttrMapElem>(),
        ) {
            Ok(_) => Ok(Some(next)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(format!("BPF_MAP_GET_NEXT_KEY failed: {e}")),
        }
    }

    pub fn possible_cpu_count() -> Result<usize, String> {
        let raw = std::fs::read_to_string("/sys/devices/system/cpu/possible")
            .map_err(|e| format!("failed to read cpu/possible: {e}"))?;
        parse_cpu_possible_count(&raw)
    }

    fn map_path(pin_dir: &str, name: &str) -> String {
        Path::new(pin_dir).join(name).to_string_lossy().into_owned()
    }

    struct ConfigMapLock(File);

    /// `(device, inode)` of the locked pin directory and of the pins a writer goes on to open.
    struct PinIdentity(Vec<(String, Option<(u64, u64)>)>);

    fn path_identity(path: &str) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }

    impl ConfigMapLock {
        /// Records what `pin_dir` and the pins `names` in it are, before any of them is opened.
        fn identity(&self, pin_dir: &str, names: &[&str]) -> Result<PinIdentity, String> {
            use std::os::unix::fs::MetadataExt;
            let held =
                self.0.metadata().map(|m| (m.dev(), m.ino())).map_err(|e| {
                    format!("stat of the locked pin directory {pin_dir} failed: {e}")
                })?;
            if path_identity(pin_dir) != Some(held) {
                return Err(format!(
                    "pin directory {pin_dir} was replaced before it was locked"
                ));
            }
            let mut seen = vec![(pin_dir.to_string(), Some(held))];
            for name in names {
                let path = map_path(pin_dir, name);
                let id = path_identity(&path);
                seen.push((path, id));
            }
            Ok(PinIdentity(seen))
        }

        /// Fails if the directory or one of the pins is no longer what it was when `identity`
        /// looked. The lock means nothing to a loader: a writer that opened one map before a
        /// reload and another after it would commit the ready bit of a new, empty filter.
        ///
        /// This catches a replacement between `identity` and this call, which spans the opens and
        /// ends before the first write.
        /// It does not catch a loader that had already replaced one pin of the pair before
        /// `identity` looked and replaces the other later, nor a replacement after this call
        /// (the write then goes to the old maps). A loader therefore has to replace the whole
        /// directory, as the stock scripts do. In Apply mode `veerd` compares the filter with its
        /// configuration again every 5 s.
        fn unchanged(&self, seen: &PinIdentity) -> Result<(), String> {
            for (path, id) in &seen.0 {
                if id.is_none() || path_identity(path) != *id {
                    return Err(format!(
                        "{path} was replaced while the maps were being opened (a reload?)"
                    ));
                }
            }
            Ok(())
        }
    }

    impl Drop for ConfigMapLock {
        fn drop(&mut self) {
            unsafe {
                libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }

    /// How long a `veerctl ebpf` command waits for the lock. A holder needs milliseconds.
    const CONFIG_MAP_LOCK_WAIT: Duration = Duration::from_secs(2);

    /// Serializes writers of `config_map[3]` and of the SID prefix map across processes (`veerd`,
    /// `veerctl ebpf`, the attach script) with `flock` on the pin directory itself. bpffs has no
    /// regular files (creating one fails: `EPERM` for a name with a dot, `EACCES` otherwise,
    /// `EROFS` on a read-only mount), and a directory descriptor can be locked on a read-only
    /// mount too, so no writable path beside the pins is needed.
    fn lock_config_map(pin_dir: &str, wait: Duration) -> Result<ConfigMapLock, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(pin_dir)
            .map_err(|e| {
                format!("open pin directory {pin_dir} for the config map lock failed: {e}")
            })?;
        // A wait too long to add to the clock has no deadline.
        let deadline = std::time::Instant::now().checked_add(wait);
        let mut pause = Duration::from_millis(1);
        loop {
            if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(ConfigMapLock(dir));
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => {}
                std::io::ErrorKind::WouldBlock => {
                    let left = deadline.map_or(Duration::MAX, |d| {
                        d.saturating_duration_since(std::time::Instant::now())
                    });
                    if left.is_zero() {
                        return Err(format!(
                            "pin directory {pin_dir} is locked by another writer of the config \
                             map (waited {} ms)",
                            wait.as_millis()
                        ));
                    }
                    std::thread::sleep(pause.min(left));
                    pause = (pause * 2).min(Duration::from_millis(10));
                }
                _ => return Err(format!("lock pin directory {pin_dir} failed: {err}")),
            }
        }
    }

    pub fn get_config_u32(pin_dir: &str, idx: u32) -> Result<u32, String> {
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "config_map"),
            true,
            BPF_MAP_TYPE_ARRAY,
            4,
            4,
        )?;
        map_lookup::<u32, u32>(fd.0, &idx)?.ok_or_else(|| format!("config_map has no index {idx}"))
    }

    pub fn set_config_u32(pin_dir: &str, idx: u32, val: u32) -> Result<(), String> {
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "config_map"),
            false,
            BPF_MAP_TYPE_ARRAY,
            4,
            4,
        )?;
        map_update(fd.0, &idx, &val)
    }

    pub fn set_dscp_color(pin_dir: &str, dscp: u8, color: u32) -> Result<(), String> {
        if dscp >= 64 {
            return Err(format!("DSCP {dscp} out of range 0..=63"));
        }
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "dscp_map"),
            false,
            BPF_MAP_TYPE_ARRAY,
            4,
            4,
        )?;
        let k = dscp as u32;
        map_update(fd.0, &k, &color)
    }

    pub fn set_lpm_v4_rule(
        pin_dir: &str,
        prefix: Ipv4Addr,
        prefix_len: u8,
        color: u32,
        rule_id: u32,
    ) -> Result<(), String> {
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "lpm_rules_v4"),
            false,
            BPF_MAP_TYPE_LPM_TRIE,
            std::mem::size_of::<LpmV4Key>(),
            std::mem::size_of::<RuleVal>(),
        )?;
        let key = LpmV4Key::new(prefix, prefix_len)?;
        let val = RuleVal { color, rule_id };
        map_update(fd.0, &key, &val)
    }

    pub fn del_lpm_v4_rule(pin_dir: &str, prefix: Ipv4Addr, prefix_len: u8) -> Result<(), String> {
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "lpm_rules_v4"),
            false,
            BPF_MAP_TYPE_LPM_TRIE,
            std::mem::size_of::<LpmV4Key>(),
            std::mem::size_of::<RuleVal>(),
        )?;
        let key = LpmV4Key::new(prefix, prefix_len)?;
        map_delete(fd.0, &key)
    }

    /// Makes `blocked_sid_prefixes` hold exactly `prefixes` and commits it with the ready bit of
    /// `config_map[3]`. Without that bit the classifier drops the two default SID blocks only, so
    /// this function never clears it: clearing it would give up every other block during a change.
    ///
    /// - The map already holds the set: nothing is rewritten; the ready bit is set if it is clear.
    /// - Both sets fit the map together: missing prefixes are added, then stale ones are removed.
    ///   The set the map was committed with stays in force until the additions are done.
    /// - They do not fit together: the additions fill the free entries, then each further one takes
    ///   the place of a stale prefix. Prefixes in both sets stay in force throughout.
    ///
    /// The ready bit of a map that had none is set after the last change. An error (or a killed
    /// process) in between leaves a committed map committed with part of the change done, and an
    /// uncommitted one uncommitted; the next sync completes it.
    pub fn sync_sid_prefixes(pin_dir: &str, prefixes: &[(Ipv6Addr, u8)]) -> Result<usize, String> {
        sync_sid_prefixes_within(pin_dir, prefixes, CONFIG_MAP_LOCK_WAIT)
    }

    /// Whether the filter is committed with exactly `prefixes`: the ready bit is set and the map
    /// holds the set, no more and no less. Reads only, takes no lock and needs no write access,
    /// so `veerd` can ask on every eBPF tick in any mode. A sync that is running meanwhile can
    /// make this report `false` for a moment; the caller asks again on its next tick.
    pub fn sid_filter_in_sync(pin_dir: &str, prefixes: &[(Ipv6Addr, u8)]) -> Result<bool, String> {
        let (fd, map_info) = open_pinned_map_info(
            &map_path(pin_dir, "blocked_sid_prefixes"),
            true,
            BPF_MAP_TYPE_LPM_TRIE,
            std::mem::size_of::<LpmV6Key>(),
            std::mem::size_of::<u32>(),
        )?;
        if get_config_u32(pin_dir, 3)? & SID_PREFIXES_READY_BIT == 0 {
            return Ok(false);
        }
        let mut new_keys = Vec::with_capacity(prefixes.len());
        for &(prefix, prefix_len) in prefixes {
            let key = LpmV6Key::new(prefix, prefix_len)?;
            if !new_keys.contains(&key) {
                new_keys.push(key);
            }
        }
        let Some(old_keys) = lpm_keys::<LpmV6Key>(fd.0, map_info.max_entries)? else {
            return Ok(false);
        };
        let (missing, stale) = lpm_delta(&old_keys, &new_keys);
        Ok(!new_keys.is_empty() && missing.is_empty() && stale.is_empty())
    }

    /// Every key of an LPM map, or `None` if the walk cannot be trusted: without the lock a key can
    /// be deleted under it, and it then starts over (a key seen twice, or more keys than fit).
    fn lpm_keys<K: LpmKey + Default>(
        fd: RawFd,
        max_entries: u32,
    ) -> Result<Option<Vec<K>>, String> {
        let mut last = None;
        let mut keys: Vec<K> = Vec::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map_get_next_key::<K>(fd, last.as_ref())? {
            if !seen.insert(key) || keys.len() == max_entries as usize {
                return Ok(None);
            }
            keys.push(key);
            last = Some(key);
        }
        Ok(Some(keys))
    }

    /// Makes an LPM map hold exactly `new` (masked, unique, no more than fit). Additions first; where
    /// the map has no room for one, a single stale prefix makes way for it, so at most one entry is
    /// absent at any time and the map is never emptied. Call with the config map lock held.
    fn lpm_replace<K: LpmKey + Default>(
        fd: RawFd,
        max_entries: u32,
        new: &[K],
    ) -> Result<(), String> {
        let old = lpm_keys::<K>(fd, max_entries)?
            .ok_or("the map changed while it was read, by a writer without the lock")?;
        let (missing, stale) = lpm_delta(&old, new);
        let mut free = (max_entries as usize).saturating_sub(old.len());
        let mut stale = stale.iter();
        for key in &missing {
            if free > 0 {
                free -= 1;
            } else if let Some(old) = stale.next() {
                map_delete(fd, old)?;
            }
            map_update(fd, key, &1u32)?;
        }
        for old in stale {
            map_delete(fd, old)?;
        }
        Ok(())
    }

    fn open_tunnel_maps(pin_dir: &str, rdonly: bool) -> Result<[(BpfFd, BpfMapInfo); 2], String> {
        let open = |name: &str, key_size| {
            open_pinned_map_info(
                &map_path(pin_dir, name),
                rdonly,
                BPF_MAP_TYPE_LPM_TRIE,
                key_size,
                std::mem::size_of::<u32>(),
            )
        };
        Ok([
            open("tunnel_ends_v4", std::mem::size_of::<LpmV4Key>())?,
            open("tunnel_ends_v6", std::mem::size_of::<LpmV6Key>())?,
        ])
    }

    /// Whether the classifier applies this tunnel policy: `None` drops every tenant tunnel packet,
    /// `Some` those addressed to `ends`. Fails on a classifier without the check. Reads only, like
    /// [`sid_filter_in_sync`].
    pub fn tunnel_policy_in_sync(pin_dir: &str, ends: Option<&TunnelEnds>) -> Result<bool, String> {
        let [(fd4, info4), (fd6, info6)] = open_tunnel_maps(pin_dir, true)?;
        let by_end = get_config_u32(pin_dir, 3)? & TUNNELS_BY_END_BIT != 0;
        let Some(ends) = ends else {
            return Ok(!by_end);
        };
        if !by_end {
            return Ok(false);
        }
        let (v4, v6) = ends.keys()?;
        if v4.is_empty() && v6.is_empty() {
            return Ok(false);
        }
        let (Some(old4), Some(old6)) = (
            lpm_keys::<LpmV4Key>(fd4.0, info4.max_entries)?,
            lpm_keys::<LpmV6Key>(fd6.0, info6.max_entries)?,
        ) else {
            return Ok(false);
        };
        let same4 = lpm_delta(&old4, &v4);
        let same6 = lpm_delta(&old6, &v6);
        Ok(same4.0.is_empty() && same4.1.is_empty() && same6.0.is_empty() && same6.1.is_empty())
    }

    /// Applies a tunnel policy (see [`tunnel_policy_in_sync`]). The entries are complete before the
    /// bit that relies on them is set, and any failure clears it: every tenant tunnel packet is
    /// dropped then, never let through by an incomplete list.
    pub fn sync_tunnel_policy_within(
        pin_dir: &str,
        ends: Option<&TunnelEnds>,
        lock_wait: Duration,
    ) -> Result<(), String> {
        let keys = ends.map(TunnelEnds::keys).transpose();
        let config_lock = lock_config_map(pin_dir, lock_wait)?;
        // Dropping all needs the state word only, so that it works when the lists cannot be opened.
        let names: &[&str] = if ends.is_some() {
            &["tunnel_ends_v4", "tunnel_ends_v6", "config_map"]
        } else {
            &["config_map"]
        };
        let pins = config_lock.identity(pin_dir, names)?;
        let config_fd = open_pinned_map_checked(
            &map_path(pin_dir, "config_map"),
            false,
            BPF_MAP_TYPE_ARRAY,
            4,
            4,
        )?;
        config_lock.unchanged(&pins)?;
        let set_bit = |on: bool| -> Result<(), String> {
            let idx = 3u32;
            let state = map_lookup::<u32, u32>(config_fd.0, &idx)?
                .ok_or_else(|| format!("config_map has no index {idx}"))?;
            let want = if on {
                state | TUNNELS_BY_END_BIT
            } else {
                state & !TUNNELS_BY_END_BIT
            };
            if want != state {
                map_update(config_fd.0, &idx, &want)?;
            }
            Ok(())
        };
        let filled = keys.and_then(|keys| {
            let Some((v4, v6)) = keys else {
                return Ok(false);
            };
            let [(fd4, info4), (fd6, info6)] = open_tunnel_maps(pin_dir, false)?;
            config_lock.unchanged(&pins)?;
            // A namespace always has a local address: an empty list is a failed read of it.
            if v4.is_empty() && v6.is_empty() {
                return Err("refusing an empty list of tunnel ends".to_string());
            }
            for (family, have, room) in [
                ("IPv4", v4.len(), info4.max_entries),
                ("IPv6", v6.len(), info6.max_entries),
            ] {
                if have > room as usize {
                    return Err(format!("{have} {family} tunnel ends, the map holds {room}"));
                }
            }
            lpm_replace(fd4.0, info4.max_entries, &v4)?;
            lpm_replace(fd6.0, info6.max_entries, &v6)?;
            Ok(true)
        });
        match filled {
            Ok(on) => set_bit(on),
            Err(e) => match set_bit(false) {
                Ok(()) => Err(format!("{e}; every tenant tunnel packet is dropped")),
                Err(clear) => Err(format!(
                    "{e}; going back to dropping all failed too: {clear}"
                )),
            },
        }
    }

    /// [`sync_sid_prefixes`] with the caller's bound on the wait for the lock. The wait sleeps on
    /// the calling thread: `veerd`, which syncs on its only runtime thread, passes a bound far
    /// below its probe interval and retries on a later tick.
    pub fn sync_sid_prefixes_within(
        pin_dir: &str,
        prefixes: &[(Ipv6Addr, u8)],
        lock_wait: Duration,
    ) -> Result<usize, String> {
        if prefixes.is_empty() {
            return Err("refusing an empty SRv6 tenant prefix set".to_string());
        }
        // Built before the lock is taken: other writers do not wait for it. The cap keeps a huge
        // input from being collected only to be refused by the map's capacity below.
        const MAX_UNIQUE_PREFIXES: usize = 4096;
        let mut new_keys: Vec<LpmV6Key> = Vec::new();
        for &(prefix, prefix_len) in prefixes {
            let key = LpmV6Key::new(prefix, prefix_len)?;
            if !new_keys.contains(&key) {
                if new_keys.len() == MAX_UNIQUE_PREFIXES {
                    return Err(format!(
                        "SRv6 tenant prefix set has more than {MAX_UNIQUE_PREFIXES} unique entries"
                    ));
                }
                new_keys.push(key);
            }
        }
        let config_lock = lock_config_map(pin_dir, lock_wait)?;
        let pins = config_lock.identity(pin_dir, &["blocked_sid_prefixes", "config_map"])?;
        let (fd, map_info) = open_pinned_map_info(
            &map_path(pin_dir, "blocked_sid_prefixes"),
            false,
            BPF_MAP_TYPE_LPM_TRIE,
            std::mem::size_of::<LpmV6Key>(),
            std::mem::size_of::<u32>(),
        )?;
        let capacity = map_info.max_entries as usize;
        if new_keys.len() > capacity {
            return Err(format!(
                "SRv6 tenant prefix set has {} unique entries, map capacity is {}",
                new_keys.len(),
                map_info.max_entries
            ));
        }
        let config_fd = open_pinned_map_checked(
            &map_path(pin_dir, "config_map"),
            false,
            BPF_MAP_TYPE_ARRAY,
            4,
            4,
        )?;
        config_lock.unchanged(&pins)?;
        let config_idx = 3u32;
        let old_state = map_lookup::<u32, u32>(config_fd.0, &config_idx)?
            .ok_or_else(|| format!("config_map has no index {config_idx}"))?;

        lpm_replace(fd.0, map_info.max_entries, &new_keys)?;
        // Read again right before the write: a `v0.8.1` `veerctl` writes the rule bits of this
        // word without the lock.
        let state = map_lookup::<u32, u32>(config_fd.0, &config_idx)?.unwrap_or(old_state);
        if state & SID_PREFIXES_READY_BIT == 0 {
            map_update(config_fd.0, &config_idx, &(state | SID_PREFIXES_READY_BIT))?;
        }
        Ok(new_keys.len())
    }

    pub fn set_flow_rule(
        pin_dir: &str,
        dst_ip: Ipv4Addr,
        proto: u8,
        dst_port: u16,
        color: u32,
        rule_id: u32,
    ) -> Result<(), String> {
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "flow_rules"),
            false,
            BPF_MAP_TYPE_HASH,
            std::mem::size_of::<FlowKey>(),
            std::mem::size_of::<RuleVal>(),
        )?;
        let key = FlowKey::new(dst_ip, proto, dst_port);
        let val = RuleVal { color, rule_id };
        map_update(fd.0, &key, &val)
    }

    pub fn del_flow_rule(
        pin_dir: &str,
        dst_ip: Ipv4Addr,
        proto: u8,
        dst_port: u16,
    ) -> Result<(), String> {
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "flow_rules"),
            false,
            BPF_MAP_TYPE_HASH,
            std::mem::size_of::<FlowKey>(),
            std::mem::size_of::<RuleVal>(),
        )?;
        let key = FlowKey::new(dst_ip, proto, dst_port);
        map_delete(fd.0, &key)
    }

    pub fn read_color_stats(pin_dir: &str) -> Result<ColorStatsSnapshot, String> {
        let ncpus = possible_cpu_count()?;
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "color_stats"),
            true,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            4,
            std::mem::size_of::<PktStat>(),
        )?;
        let read_slot = |slot: u32| -> Result<PktStat, String> {
            let mut sum = PktStat::default();
            if let Some(vals) = map_lookup_percpu::<u32, PktStat>(fd.0, &slot, ncpus)? {
                for v in vals {
                    sum.packets = sum.packets.saturating_add(v.packets);
                    sum.bytes = sum.bytes.saturating_add(v.bytes);
                }
            }
            Ok(sum)
        };
        Ok(ColorStatsSnapshot {
            unclassified: read_slot(0)?,
            color10: read_slot(1)?,
            color20: read_slot(2)?,
            color30: read_slot(3)?,
            other: read_slot(4)?,
            security_drops: read_slot(5)?,
        })
    }

    /// P1-1: Computes inverted `known_empty_mask` (0 = all enabled, bit0=flow_exact_empty,
    /// bit1=flow_wild_empty, bit2=lpm_empty) and preserves bit3, which commits the configured
    /// SRv6 tenant prefix map. Fails loudly if maps cannot be opened or updated so rules are never
    /// silently bypassed.
    pub fn sync_feature_flags(pin_dir: &str) -> Result<u32, String> {
        let config_lock = lock_config_map(pin_dir, CONFIG_MAP_LOCK_WAIT)?;
        let pins = config_lock.identity(pin_dir, &["flow_rules", "lpm_rules_v4", "config_map"])?;
        let mut has_exact = false;
        let mut has_wild = false;
        let mut has_lpm = false;

        let flow_fd = open_pinned_map_checked(
            &map_path(pin_dir, "flow_rules"),
            true,
            BPF_MAP_TYPE_HASH,
            std::mem::size_of::<FlowKey>(),
            std::mem::size_of::<RuleVal>(),
        )?;
        let mut prev: Option<FlowKey> = None;
        let mut flow_truncated = false;
        for i in 0..512 {
            let Some(k) = map_get_next_key(flow_fd.0, prev.as_ref())? else {
                break;
            };
            if k.dst_ip_be == 0 {
                has_wild = true;
            } else {
                has_exact = true;
            }
            if has_exact && has_wild {
                break;
            }
            if i == 511 {
                flow_truncated = true;
            }
            prev = Some(k);
        }
        if flow_truncated {
            has_exact = true;
            has_wild = true;
        }

        let lpm_fd = open_pinned_map_checked(
            &map_path(pin_dir, "lpm_rules_v4"),
            true,
            BPF_MAP_TYPE_LPM_TRIE,
            std::mem::size_of::<LpmV4Key>(),
            std::mem::size_of::<RuleVal>(),
        )?;
        if map_get_next_key::<LpmV4Key>(lpm_fd.0, None)?.is_some() {
            has_lpm = true;
        }
        let config_fd = open_pinned_map_checked(
            &map_path(pin_dir, "config_map"),
            false,
            BPF_MAP_TYPE_ARRAY,
            4,
            4,
        )?;
        let config_idx = 3u32;
        let existing_state = map_lookup::<u32, u32>(config_fd.0, &config_idx)?
            .ok_or_else(|| format!("config_map has no index {config_idx}"))?;

        let mut known_empty_mask = 0u32;
        if !has_exact {
            known_empty_mask |= 0x1;
        }
        if !has_wild {
            known_empty_mask |= 0x2;
        }
        if !has_lpm {
            known_empty_mask |= 0x4;
        }
        // Only sync_sid_prefixes may set the ready bit, and only sync_tunnel_policy the tunnel bit. A rule-only update must not
        // convert a partially populated SID map into a ready filter.
        let committed_state =
            known_empty_mask | (existing_state & (SID_PREFIXES_READY_BIT | TUNNELS_BY_END_BIT));
        config_lock.unchanged(&pins)?;
        map_update(config_fd.0, &config_idx, &committed_state)?;
        Ok(committed_state)
    }

    fn open_oif_stats_any(pin_dir: &str) -> Result<(BpfFd, OifLayout), String> {
        let p = map_path(pin_dir, "oif_stats");
        let cpath = CString::new(p.as_str()).map_err(|e| format!("invalid pin path '{p}': {e}"))?;
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.obj = BpfAttrObjGet {
            pathname: cpath.as_ptr() as usize as u64,
            bpf_fd: 0,
            file_flags: BPF_F_RDONLY,
        };
        let fd = sys_bpf(BPF_OBJ_GET, &mut attr, std::mem::size_of::<BpfAttrObjGet>())
            .map_err(|e| format!("BPF_OBJ_GET({p}) failed: {e}"))?;
        let wrapped = BpfFd(fd as RawFd);
        let mut info = BpfMapInfo::default();
        let mut iattr = BpfAttr { pad: [0u8; 128] };
        iattr.info = BpfAttrObjInfo {
            bpf_fd: wrapped.0 as u32,
            info_len: std::mem::size_of::<BpfMapInfo>() as u32,
            info: &mut info as *mut BpfMapInfo as usize as u64,
        };
        sys_bpf(
            BPF_OBJ_GET_INFO_BY_FD,
            &mut iattr,
            std::mem::size_of::<BpfAttrObjInfo>(),
        )
        .map_err(|e| format!("BPF_OBJ_GET_INFO_BY_FD({p}) failed: {e}"))?;
        if info.value_size as usize != std::mem::size_of::<PktStat>() {
            return Err(format!(
                "oif_stats value_size mismatch: {}",
                info.value_size
            ));
        }
        let layout = classify_oif_stats_layout(info.map_type, info.max_entries)?;
        Ok((wrapped, layout))
    }

    fn read_oif_slot_ifindices_from_fd(sfd: RawFd) -> [u32; 32] {
        let mut out = [0u32; 32];
        for (i, slot_val) in out.iter_mut().enumerate() {
            let k = i as u32;
            if let Ok(Some(v)) = map_lookup::<u32, u32>(sfd, &k) {
                *slot_val = v;
            }
        }
        out
    }

    fn read_oif_slot_ifindices(pin_dir: &str) -> [u32; 32] {
        if let Ok(sfd) = open_pinned_map_checked(
            &map_path(pin_dir, "oif_slot_ifindex"),
            true,
            BPF_MAP_TYPE_ARRAY,
            4,
            4,
        ) {
            read_oif_slot_ifindices_from_fd(sfd.0)
        } else {
            [0u32; 32]
        }
    }

    fn read_oif_slot_map_from_fd(
        fd: RawFd,
    ) -> Result<std::collections::BTreeMap<u32, u32>, String> {
        let mut out = std::collections::BTreeMap::new();
        let mut prev: Option<u32> = None;
        for _ in 0..=TE_OIF_SLOTS {
            let Some(k) = map_get_next_key::<u32>(fd, prev.as_ref())? else {
                break;
            };
            if let Some(slot) = map_lookup::<u32, u32>(fd, &k)? {
                out.insert(k, slot);
            }
            prev = Some(k);
        }
        Ok(out)
    }

    fn open_oif_slot_by_ifindex(pin_dir: &str, rdonly: bool) -> Result<BpfFd, String> {
        let p = map_path(pin_dir, "oif_slot_by_ifindex");
        let (fd, info) = open_pinned_map_info(&p, rdonly, BPF_MAP_TYPE_HASH, 4, 4)?;
        if info.max_entries != TE_OIF_SLOTS {
            return Err(format!(
                "oif_slot_by_ifindex max_entries mismatch: got {}, expected {}",
                info.max_entries, TE_OIF_SLOTS
            ));
        }
        if (info.map_flags & BPF_F_RDONLY_PROG) == 0 {
            return Err("oif_slot_by_ifindex missing required BPF_F_RDONLY_PROG flag".to_string());
        }
        Ok(fd)
    }

    fn map_update_percpu<K, V: Copy>(fd: RawFd, key: &K, vals: &[V]) -> Result<(), String> {
        let stride = (std::mem::size_of::<V>() + 7) & !7;
        let mut raw = vec![0u8; stride * vals.len()];
        for (i, v) in vals.iter().enumerate() {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    v as *const V as *const u8,
                    raw.as_mut_ptr().add(i * stride),
                    std::mem::size_of::<V>(),
                );
            }
        }
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.map = BpfAttrMapElem {
            map_fd: fd as u32,
            pad0: 0,
            key: key as *const K as usize as u64,
            value_or_next_key: raw.as_mut_ptr() as usize as u64,
            flags: BPF_ANY,
        };
        sys_bpf(
            BPF_MAP_UPDATE_ELEM,
            &mut attr,
            std::mem::size_of::<BpfAttrMapElem>(),
        )
        .map_err(|e| format!("BPF_MAP_UPDATE_ELEM(percpu) failed: {e}"))?;
        Ok(())
    }

    fn zero_oif_stats_slot(pin_dir: &str, idx_slot: u32) -> Result<(), String> {
        let ncpus = possible_cpu_count()?;
        let p = map_path(pin_dir, "oif_stats");
        let (fd, info) = open_pinned_map_info(
            &p,
            false,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            4,
            std::mem::size_of::<PktStat>(),
        )?;
        if info.max_entries != TE_OIF_NEW_ENTRIES || idx_slot >= TE_OIF_OVERFLOW_SLOT {
            return Ok(());
        }
        let zeros = vec![PktStat::default(); ncpus];
        let base = idx_slot * TE_OIF_BUCKETS;
        for b in 0..TE_OIF_BUCKETS {
            let k = base + b;
            map_update_percpu(fd.0, &k, &zeros)?;
        }
        Ok(())
    }

    /// Userspace writer managing `oif_slot_by_ifindex` (`BPF_F_RDONLY_PROG`, H18).
    pub struct OifSlotWriter;

    impl OifSlotWriter {
        /// Synchronizes `oif_slot_by_ifindex` stably for `live_transports` (`(iface_name, ifindex)`).
        /// Preserves existing assignments across restarts, deletes stale old-ifindex keys, zeroes
        /// any reused `oif_stats` slot before assigning it to a new ifindex, and returns `Ok(None)`
        /// when pinned maps use the legacy 160-entry layout (upgrade safe).
        pub fn sync_slots(
            pin_dir: &str,
            live_transports: &[(String, u32)],
        ) -> Result<Option<usize>, String> {
            let p = map_path(pin_dir, "oif_slot_by_ifindex");
            if !Path::new(&p).exists() {
                return Ok(None);
            }
            let fd = open_oif_slot_by_ifindex(pin_dir, false)?;
            let existing = read_oif_slot_map_from_fd(fd.0)?;
            let plan = compute_stable_oif_slot_plan(&existing, live_transports);
            for old_if in &plan.to_delete {
                map_delete(fd.0, old_if)?;
            }
            // Gate W3 P2-5: Always zero every newly assigned slot in `to_upsert` before
            // exposing it in `oif_slot_by_ifindex` (even if the previous interface was deleted in
            // an earlier sync call), and propagate zeroing errors rather than discarding them.
            for &(ifindex, slot) in &plan.to_upsert {
                zero_oif_stats_slot(pin_dir, slot)?;
                map_update(fd.0, &ifindex, &slot)?;
            }
            Ok(Some(plan.assigned_count))
        }
    }

    /// Pure-Rust `SYS_bpf` wrapper for pinned Route C L2 pseudowire map (`te_l2_pw_map`, ABI v1).
    pub struct L2PwMap {
        fd: BpfFd,
    }

    impl L2PwMap {
        /// Opens and ABI-verifies pinned `te_l2_pw_map` (HASH, ks=8, vs=80, max_entries=2048).
        pub fn open_checked(pin_dir: &str, rdonly: bool) -> Result<Self, String> {
            let p = map_path(pin_dir, "te_l2_pw_map");
            let (fd, info) = open_pinned_map_info(
                &p,
                rdonly,
                BPF_MAP_TYPE_HASH,
                std::mem::size_of::<crate::l2_abi::TeL2PwKeyV1>(),
                std::mem::size_of::<crate::l2_abi::TeL2PwV1>(),
            )?;
            if info.max_entries != crate::l2_abi::TE_L2_MAP_MAX_ENTRIES {
                return Err(format!(
                    "te_l2_pw_map max_entries mismatch: got {}, expected {}",
                    info.max_entries,
                    crate::l2_abi::TE_L2_MAP_MAX_ENTRIES
                ));
            }
            Ok(Self { fd })
        }

        pub fn lookup(
            &self,
            key: &crate::l2_abi::TeL2PwKeyV1,
        ) -> Result<Option<crate::l2_abi::TeL2PwV1>, String> {
            map_lookup(self.fd.0, key)
        }

        pub fn update(
            &self,
            key: &crate::l2_abi::TeL2PwKeyV1,
            val: &crate::l2_abi::TeL2PwV1,
        ) -> Result<(), String> {
            map_update(self.fd.0, key, val)
        }

        /// `BPF_MAP_UPDATE_BATCH` (5.6+) with `BPF_ANY` semantics. On `Err` any prefix may have
        /// been applied (`count` is not trusted): rewrite every element with [`Self::update`].
        pub fn update_batch(
            &self,
            keys: &[crate::l2_abi::TeL2PwKeyV1],
            vals: &[crate::l2_abi::TeL2PwV1],
        ) -> Result<(), String> {
            if keys.len() != vals.len() {
                return Err(format!(
                    "batch of {} keys and {} values",
                    keys.len(),
                    vals.len()
                ));
            }
            if keys.is_empty() {
                return Ok(());
            }
            let count = u32::try_from(keys.len()).map_err(|_| "batch too large".to_string())?;
            let mut attr = BpfAttr { pad: [0u8; 128] };
            attr.batch = BpfAttrBatch {
                in_batch: 0,
                out_batch: 0,
                keys: keys.as_ptr() as usize as u64,
                values: vals.as_ptr() as usize as u64,
                count,
                map_fd: self.fd.0 as u32,
                elem_flags: 0,
                flags: 0,
            };
            sys_bpf(
                BPF_MAP_UPDATE_BATCH,
                &mut attr,
                std::mem::size_of::<BpfAttrBatch>(),
            )
            .map_err(|e| format!("BPF_MAP_UPDATE_BATCH failed: {e}"))?;
            Ok(())
        }

        pub fn delete(&self, key: &crate::l2_abi::TeL2PwKeyV1) -> Result<(), String> {
            map_delete(self.fd.0, key)
        }

        pub fn list_keys(&self) -> Result<Vec<crate::l2_abi::TeL2PwKeyV1>, String> {
            let mut keys = Vec::new();
            let mut prev: Option<crate::l2_abi::TeL2PwKeyV1> = None;
            for _ in 0..=crate::l2_abi::TE_L2_MAP_MAX_ENTRIES {
                let Some(k) =
                    map_get_next_key::<crate::l2_abi::TeL2PwKeyV1>(self.fd.0, prev.as_ref())?
                else {
                    break;
                };
                keys.push(k);
                prev = Some(k);
            }
            Ok(keys)
        }
    }

    /// Reads summed per-CPU `te_l2_pw_stats` (`TeL2PwStatsV1`, 32 B) from `pin_dir`.
    pub fn read_l2_pw_stats(pin_dir: &str) -> Result<crate::l2_abi::TeL2PwStatsV1, String> {
        let ncpus = possible_cpu_count()?;
        let p = map_path(pin_dir, "te_l2_pw_stats");
        let (fd, info) = open_pinned_map_info(
            &p,
            true,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            4,
            std::mem::size_of::<crate::l2_abi::TeL2PwStatsV1>(),
        )?;
        if info.max_entries != 1 {
            return Err(format!(
                "te_l2_pw_stats max_entries mismatch: got {}, expected 1",
                info.max_entries
            ));
        }
        let mut sum = crate::l2_abi::TeL2PwStatsV1::default();
        let k0 = 0u32;
        if let Some(vals) =
            map_lookup_percpu::<u32, crate::l2_abi::TeL2PwStatsV1>(fd.0, &k0, ncpus)?
        {
            for v in vals {
                sum.passed = sum.passed.saturating_add(v.passed);
                sum.dropped_max_frame = sum.dropped_max_frame.saturating_add(v.dropped_max_frame);
                sum.encap_err = sum.encap_err.saturating_add(v.encap_err);
                sum.gso_pkts = sum.gso_pkts.saturating_add(v.gso_pkts);
            }
        }
        Ok(sum)
    }

    /// Reads the kernel program ID of a pinned BPF program via read-only `BPF_OBJ_GET` + `BPF_OBJ_GET_INFO_BY_FD`.
    pub fn read_pinned_prog_id(prog_pin_path: &str) -> Result<u32, String> {
        let cpath = CString::new(prog_pin_path)
            .map_err(|e| format!("invalid pin path '{prog_pin_path}': {e}"))?;
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.obj = BpfAttrObjGet {
            pathname: cpath.as_ptr() as usize as u64,
            bpf_fd: 0,
            file_flags: BPF_F_RDONLY,
        };
        let fd = sys_bpf(BPF_OBJ_GET, &mut attr, std::mem::size_of::<BpfAttrObjGet>())
            .map_err(|e| format!("BPF_OBJ_GET({prog_pin_path}) failed: {e}"))?;
        let pfd = BpfFd(fd as RawFd);
        let mut info = BpfProgInfoHead::default();
        let mut iattr = BpfAttr { pad: [0u8; 128] };
        iattr.info = BpfAttrObjInfo {
            bpf_fd: pfd.0 as u32,
            info_len: std::mem::size_of::<BpfProgInfoHead>() as u32,
            info: &mut info as *mut BpfProgInfoHead as usize as u64,
        };
        sys_bpf(
            BPF_OBJ_GET_INFO_BY_FD,
            &mut iattr,
            std::mem::size_of::<BpfAttrObjInfo>(),
        )
        .map_err(|e| format!("BPF_OBJ_GET_INFO_BY_FD({prog_pin_path}) failed: {e}"))?;
        Ok(info.id)
    }

    /// Queries attached `BPF_TCX_INGRESS` program IDs on `ifindex` inside the caller's current netns
    /// via read-only `BPF_PROG_QUERY`. Call inside `NetnsHandle::run(...)` for isolated namespaces.
    pub fn query_tcx_ingress_progs(ifindex: u32) -> Result<Vec<u32>, String> {
        let mut ids = [0u32; 16];
        let mut qattr = BpfAttr { pad: [0u8; 128] };
        qattr.prog_query = BpfAttrProgQuery {
            target_ifindex: ifindex,
            attach_type: BPF_TCX_INGRESS,
            query_flags: 0,
            attach_flags: 0,
            prog_ids: ids.as_mut_ptr() as usize as u64,
            prog_cnt: ids.len() as u32,
            pad0: 0,
            prog_attach_flags: 0,
            link_ids: 0,
            link_attach_flags: 0,
            revision: 0,
        };
        sys_bpf(
            BPF_PROG_QUERY,
            &mut qattr,
            std::mem::size_of::<BpfAttrProgQuery>(),
        )
        .map_err(|e| format!("BPF_PROG_QUERY(TCX_INGRESS, ifindex={ifindex}) failed: {e}"))?;
        let cnt = (unsafe { qattr.prog_query.prog_cnt } as usize).min(ids.len());
        Ok(ids[..cnt].to_vec())
    }

    fn read_oif_stats_from_fd(
        fd: RawFd,
        layout: OifLayout,
        ncpus: usize,
        assigned_slots: Option<&std::collections::BTreeMap<u32, u32>>,
        legacy_slot_ifindices: Option<&[u32; 32]>,
    ) -> Result<Vec<OifStatEntry>, String> {
        if matches!(
            layout,
            OifLayout::LegacyArray32 | OifLayout::AssignedArray256
        ) {
            return decode_oif_array_stats(layout, assigned_slots, legacy_slot_ifindices, |slot| {
                if let Some(vals) = map_lookup_percpu::<u32, PktStat>(fd, &slot, ncpus)? {
                    let mut pkts = 0u64;
                    let mut bytes = 0u64;
                    for v in vals {
                        pkts = pkts.saturating_add(v.packets);
                        bytes = bytes.saturating_add(v.bytes);
                    }
                    Ok(Some(PktStat {
                        packets: pkts,
                        bytes,
                    }))
                } else {
                    Ok(None)
                }
            });
        }
        let mut out = Vec::new();
        // Legacy PERCPU_HASH: loop BPF_MAP_LOOKUP_BATCH (5.6+) until ENOENT; fall back to
        // GET_NEXT_KEY on EINVAL/EOPNOTSUPP (never trust unchanged input `count` on error).
        let stride = (std::mem::size_of::<PktStat>() + 7) & !7;
        let val_sz = stride * ncpus;
        let max_batch = 64usize;
        let mut keys = vec![OifKey::default(); max_batch];
        let mut vals_raw = vec![0u8; val_sz * max_batch];
        let mut in_batch_val = 0u64;
        let mut has_in_batch = false;
        let mut out_batch = 0u64;
        let mut batch_supported = false;
        for _ in 0..64 {
            let mut battr = BpfAttr { pad: [0u8; 128] };
            battr.batch = BpfAttrBatch {
                in_batch: if has_in_batch {
                    &in_batch_val as *const u64 as usize as u64
                } else {
                    0
                },
                out_batch: &mut out_batch as *mut u64 as usize as u64,
                keys: keys.as_mut_ptr() as usize as u64,
                values: vals_raw.as_mut_ptr() as usize as u64,
                count: max_batch as u32,
                map_fd: fd as u32,
                elem_flags: 0,
                flags: 0,
            };
            let batch_rc = sys_bpf(
                BPF_MAP_LOOKUP_BATCH,
                &mut battr,
                std::mem::size_of::<BpfAttrBatch>(),
            );
            let got = unsafe { battr.batch.count } as usize;
            let done_enoent = matches!(&batch_rc, Err(e) if e.raw_os_error() == Some(libc::ENOENT));
            if batch_rc.is_ok() || done_enoent {
                batch_supported = true;
                for (i, key) in keys.iter().enumerate().take(got.min(max_batch)) {
                    let mut pkts = 0u64;
                    let mut bytes = 0u64;
                    for cpu in 0..ncpus {
                        let off = i * val_sz + cpu * stride;
                        let mut v = PktStat::default();
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                vals_raw.as_ptr().add(off),
                                &mut v as *mut PktStat as *mut u8,
                                std::mem::size_of::<PktStat>(),
                            );
                        }
                        pkts = pkts.saturating_add(v.packets);
                        bytes = bytes.saturating_add(v.bytes);
                    }
                    out.push(OifStatEntry {
                        ifindex: key.ifindex,
                        bucket: key.bucket,
                        packets: pkts,
                        bytes,
                    });
                }
                if done_enoent || got == 0 {
                    break;
                }
                in_batch_val = out_batch;
                has_in_batch = true;
            } else {
                batch_supported = false;
                out.clear();
                break;
            }
        }
        if batch_supported {
            out.sort_by_key(|e| (e.ifindex, e.bucket));
            return Ok(out);
        }
        let mut prev: Option<OifKey> = None;
        for _ in 0..512 {
            let Some(k) = map_get_next_key(fd, prev.as_ref())? else {
                break;
            };
            if let Some(vals) = map_lookup_percpu::<OifKey, PktStat>(fd, &k, ncpus)? {
                let mut pkts = 0u64;
                let mut bytes = 0u64;
                for v in vals {
                    pkts = pkts.saturating_add(v.packets);
                    bytes = bytes.saturating_add(v.bytes);
                }
                out.push(OifStatEntry {
                    ifindex: k.ifindex,
                    bucket: k.bucket,
                    packets: pkts,
                    bytes,
                });
            }
            prev = Some(k);
        }
        out.sort_by_key(|e| (e.ifindex, e.bucket));
        Ok(out)
    }

    pub fn read_oif_stats(pin_dir: &str) -> Result<Vec<OifStatEntry>, String> {
        let ncpus = possible_cpu_count()?;
        let (fd, layout) = open_oif_stats_any(pin_dir)?;
        let (assigned, legacy_ifs) = match layout {
            OifLayout::AssignedArray256 => {
                let sfd = open_oif_slot_by_ifindex(pin_dir, true)?;
                (Some(read_oif_slot_map_from_fd(sfd.0)?), None)
            }
            OifLayout::LegacyArray32 => (None, Some(read_oif_slot_ifindices(pin_dir))),
            OifLayout::LegacyHash => (None, None),
        };
        read_oif_stats_from_fd(fd.0, layout, ncpus, assigned.as_ref(), legacy_ifs.as_ref())
    }

    /// P0-7 + H18: Cached BPF map reader keeping pinned FDs open across ticks with automatic
    /// dual-layout (`160` legacy / `1280` 256-slot) detection via `BPF_OBJ_GET_INFO_BY_FD`.
    /// Automatically reopens if pin-path inode changes (checked every 30 s) or on read error.
    pub struct EbpfReader {
        pin_dir: String,
        end_bpf_pin: Option<String>,
        ncpus: usize,
        color_fd: Option<BpfFd>,
        color_ino: u64,
        oif_fd: Option<(BpfFd, OifLayout)>,
        oif_ino: u64,
        oif_slot_fd: Option<BpfFd>,
        oif_slot_ino: u64,
        oif_slots_assigned: usize,
        oif_map_reloaded: bool,
        end_fd: Option<BpfFd>,
        end_ino: u64,
        last_stat_check: std::time::Instant,
    }

    fn path_ino(p: &str) -> u64 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(p).map(|m| m.ino()).unwrap_or(0)
    }

    impl EbpfReader {
        pub fn new(pin_dir: String, end_bpf_pin: Option<String>) -> Self {
            Self {
                pin_dir,
                end_bpf_pin,
                ncpus: possible_cpu_count().unwrap_or(1),
                color_fd: None,
                color_ino: 0,
                oif_fd: None,
                oif_ino: 0,
                oif_slot_fd: None,
                oif_slot_ino: 0,
                oif_slots_assigned: 0,
                oif_map_reloaded: false,
                end_fd: None,
                end_ino: 0,
                last_stat_check: std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(60))
                    .unwrap_or_else(std::time::Instant::now),
            }
        }

        pub fn oif_slots_assigned(&self) -> usize {
            self.oif_slots_assigned
        }

        /// Returns `true` once after `oif_stats` / `oif_slot_by_ifindex` inode changed (e.g. eBPF reload).
        pub fn take_oif_map_reloaded(&mut self) -> bool {
            std::mem::take(&mut self.oif_map_reloaded)
        }

        fn maybe_refresh(&mut self) {
            if self.last_stat_check.elapsed() < std::time::Duration::from_secs(30)
                && self.color_fd.is_some()
                && self.oif_fd.is_some()
            {
                return;
            }
            self.last_stat_check = std::time::Instant::now();
            let cp = map_path(&self.pin_dir, "color_stats");
            let cino = path_ino(&cp);
            if self.color_fd.is_none() || cino != self.color_ino {
                self.color_fd = open_pinned_map_checked(
                    &cp,
                    true,
                    BPF_MAP_TYPE_PERCPU_ARRAY,
                    4,
                    std::mem::size_of::<PktStat>(),
                )
                .ok();
                self.color_ino = cino;
            }
            let op = map_path(&self.pin_dir, "oif_stats");
            let oino = path_ino(&op);
            if self.oif_fd.is_none() || oino != self.oif_ino {
                self.oif_fd = open_oif_stats_any(&self.pin_dir).ok();
                self.oif_ino = oino;
                self.oif_slot_fd = None;
                self.oif_slot_ino = 0;
            }
            match self.oif_fd.as_ref().map(|(_, l)| *l) {
                Some(OifLayout::AssignedArray256) => {
                    let sp = map_path(&self.pin_dir, "oif_slot_by_ifindex");
                    let sino = path_ino(&sp);
                    if self.oif_slot_fd.is_none() || sino != self.oif_slot_ino {
                        self.oif_slot_fd = open_oif_slot_by_ifindex(&self.pin_dir, true).ok();
                        self.oif_slot_ino = sino;
                        if self.oif_slot_fd.is_some() {
                            self.oif_map_reloaded = true;
                        }
                    }
                }
                Some(OifLayout::LegacyArray32) => {
                    let sp = map_path(&self.pin_dir, "oif_slot_ifindex");
                    let sino = path_ino(&sp);
                    if self.oif_slot_fd.is_none() || sino != self.oif_slot_ino {
                        self.oif_slot_fd =
                            open_pinned_map_checked(&sp, true, BPF_MAP_TYPE_ARRAY, 4, 4).ok();
                        self.oif_slot_ino = sino;
                    }
                }
                _ => {}
            }
            if let Some(ref ep) = self.end_bpf_pin {
                let eino = path_ino(ep);
                if self.end_fd.is_none() || eino != self.end_ino {
                    self.end_fd = open_pinned_map_checked(
                        ep,
                        true,
                        BPF_MAP_TYPE_PERCPU_ARRAY,
                        4,
                        std::mem::size_of::<EndStat>(),
                    )
                    .ok();
                    self.end_ino = eino;
                }
            }
        }

        pub fn read_all(
            &mut self,
        ) -> Result<(ColorStatsSnapshot, Vec<OifStatEntry>, Option<EndBpfStats>), String> {
            self.maybe_refresh();
            let cfd = self.color_fd.as_ref().ok_or("color_stats not pinned")?.0;
            let read_slot = |slot: u32| -> Result<PktStat, String> {
                let mut sum = PktStat::default();
                if let Some(vals) = map_lookup_percpu::<u32, PktStat>(cfd, &slot, self.ncpus)? {
                    for v in vals {
                        sum.packets = sum.packets.saturating_add(v.packets);
                        sum.bytes = sum.bytes.saturating_add(v.bytes);
                    }
                }
                Ok(sum)
            };
            let cs = match (|| -> Result<ColorStatsSnapshot, String> {
                Ok(ColorStatsSnapshot {
                    unclassified: read_slot(0)?,
                    color10: read_slot(1)?,
                    color20: read_slot(2)?,
                    color30: read_slot(3)?,
                    other: read_slot(4)?,
                    security_drops: read_slot(5)?,
                })
            })() {
                Ok(v) => v,
                Err(e) => {
                    self.color_fd = None;
                    return Err(e);
                }
            };
            let oif = if let Some((ref ofd, layout)) = self.oif_fd {
                let (assigned, legacy_ifs) = match layout {
                    OifLayout::AssignedArray256 => {
                        let m = self
                            .oif_slot_fd
                            .as_ref()
                            .and_then(|sfd| read_oif_slot_map_from_fd(sfd.0).ok())
                            .unwrap_or_default();
                        self.oif_slots_assigned = m.len();
                        (Some(m), None)
                    }
                    OifLayout::LegacyArray32 => {
                        let arr = self
                            .oif_slot_fd
                            .as_ref()
                            .map(|sfd| read_oif_slot_ifindices_from_fd(sfd.0));
                        self.oif_slots_assigned = arr
                            .as_ref()
                            .map(|a| a.iter().filter(|&&v| v != 0).count())
                            .unwrap_or(0);
                        (None, arr)
                    }
                    OifLayout::LegacyHash => {
                        self.oif_slots_assigned = 0;
                        (None, None)
                    }
                };
                match read_oif_stats_from_fd(
                    ofd.0,
                    layout,
                    self.ncpus,
                    assigned.as_ref(),
                    legacy_ifs.as_ref(),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        self.oif_fd = None;
                        self.oif_slot_fd = None;
                        return Err(e);
                    }
                }
            } else {
                self.oif_slots_assigned = 0;
                Vec::new()
            };
            let end_st = if let Some(ref efd) = self.end_fd {
                let read_es = |slot: u32| -> Result<EndStat, String> {
                    let mut sum = EndStat::default();
                    if let Some(vals) = map_lookup_percpu::<u32, EndStat>(efd.0, &slot, self.ncpus)?
                    {
                        for v in vals {
                            sum.packets = sum.packets.saturating_add(v.packets);
                            sum.bytes = sum.bytes.saturating_add(v.bytes);
                            sum.last_hoplimit = sum.last_hoplimit.max(v.last_hoplimit);
                        }
                    }
                    Ok(sum)
                };
                match (read_es(0), read_es(1)) {
                    (Ok(ok), Ok(err)) => Some(EndBpfStats { ok, err }),
                    _ => {
                        self.end_fd = None;
                        None
                    }
                }
            } else {
                None
            };
            Ok((cs, oif, end_st))
        }
    }

    pub fn read_end_bpf_stats(pin_path: &str) -> Result<EndBpfStats, String> {
        let ncpus = possible_cpu_count()?;
        let fd = open_pinned_map_checked(
            pin_path,
            true,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            4,
            std::mem::size_of::<EndStat>(),
        )?;
        let read_slot = |slot: u32| -> Result<EndStat, String> {
            let mut sum = EndStat::default();
            if let Some(vals) = map_lookup_percpu::<u32, EndStat>(fd.0, &slot, ncpus)? {
                for v in vals {
                    sum.packets = sum.packets.saturating_add(v.packets);
                    sum.bytes = sum.bytes.saturating_add(v.bytes);
                    if v.last_hoplimit > 0 {
                        sum.last_hoplimit = v.last_hoplimit;
                    }
                }
            }
            Ok(sum)
        };
        Ok(EndBpfStats {
            ok: read_slot(0)?,
            err: read_slot(1)?,
        })
    }

    pub fn run_xdp_test_run(
        prog_pin: &str,
        pkt_in: &[u8],
        repeat: u32,
    ) -> Result<XdpTestRunResult, String> {
        run_xdp_test_run_opts(prog_pin, pkt_in, repeat, false)
    }

    pub fn run_xdp_test_run_opts(
        prog_pin: &str,
        pkt_in: &[u8],
        repeat: u32,
        live_frames: bool,
    ) -> Result<XdpTestRunResult, String> {
        let cpath =
            CString::new(prog_pin).map_err(|e| format!("invalid pin path '{prog_pin}': {e}"))?;
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.obj = BpfAttrObjGet {
            pathname: cpath.as_ptr() as usize as u64,
            bpf_fd: 0,
            file_flags: 0,
        };
        let fd = sys_bpf(BPF_OBJ_GET, &mut attr, std::mem::size_of::<BpfAttrObjGet>())
            .map_err(|e| format!("BPF_OBJ_GET({prog_pin}) failed: {e}"))?;
        let pfd = BpfFd(fd as RawFd);

        let mut pkt_out = vec![0u8; 256];
        let mut tattr = BpfAttr { pad: [0u8; 128] };
        tattr.test = BpfAttrTestRun {
            prog_fd: pfd.0 as u32,
            retval: 0,
            data_size_in: pkt_in.len() as u32,
            data_size_out: if live_frames { 0 } else { pkt_out.len() as u32 },
            data_in: pkt_in.as_ptr() as usize as u64,
            data_out: if live_frames {
                0
            } else {
                pkt_out.as_mut_ptr() as usize as u64
            },
            repeat,
            duration: 0,
            ctx_size_in: 0,
            ctx_size_out: 0,
            ctx_in: 0,
            ctx_out: 0,
            flags: if live_frames {
                BPF_F_TEST_XDP_LIVE_FRAMES
            } else {
                0
            },
            cpu: 0,
            batch_size: if live_frames { 64 } else { 0 },
        };
        let t0 = std::time::Instant::now();
        sys_bpf(
            BPF_PROG_TEST_RUN,
            &mut tattr,
            std::mem::size_of::<BpfAttrTestRun>(),
        )
        .map_err(|e| format!("BPF_PROG_TEST_RUN({prog_pin}) failed: {e}"))?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let out = unsafe { tattr.test };
        let ns_per_pkt = if repeat > 0 {
            elapsed_ns as f64 / repeat as f64
        } else {
            0.0
        };
        let mpps = if elapsed_ns > 0 && repeat > 0 {
            (repeat as f64 * 1000.0) / elapsed_ns as f64
        } else {
            0.0
        };
        let out_len = (out.data_size_out as usize).min(pkt_out.len());
        Ok(XdpTestRunResult {
            prog_pin: prog_pin.to_string(),
            repeat,
            retval: out.retval,
            kernel_duration_ns_per_pkt: out.duration,
            data_size_out: out.data_size_out,
            elapsed_ns_total: elapsed_ns,
            ns_per_pkt,
            mpps,
            data_out_verified: false,
            data_out_head: pkt_out[..out_len].to_vec(),
        })
    }

    /// Runs a pinned `tc` / `tcx` program once over `pkt` (an Ethernet frame) with `BPF_PROG_TEST_RUN`.
    /// Exactly one repetition, because the program rewrites the skb. `out_cap` bounds the returned
    /// frame; a larger result fails the syscall with `ENOSPC`.
    pub fn run_skb_test_run(
        prog_pin: &str,
        pkt: &[u8],
        ctx: Option<&SkbTestRunCtx>,
        out_cap: usize,
    ) -> Result<SkbTestRunResult, String> {
        let cpath =
            CString::new(prog_pin).map_err(|e| format!("invalid pin path '{prog_pin}': {e}"))?;
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.obj = BpfAttrObjGet {
            pathname: cpath.as_ptr() as usize as u64,
            bpf_fd: 0,
            file_flags: 0,
        };
        let fd = sys_bpf(BPF_OBJ_GET, &mut attr, std::mem::size_of::<BpfAttrObjGet>())
            .map_err(|e| format!("BPF_OBJ_GET({prog_pin}) failed: {e}"))?;
        let pfd = BpfFd(fd as RawFd);

        let ctx_bytes = ctx.map(SkbTestRunCtx::to_bytes);
        let mut data_out = vec![0u8; out_cap];
        let mut tattr = BpfAttr { pad: [0u8; 128] };
        tattr.test = BpfAttrTestRun {
            prog_fd: pfd.0 as u32,
            retval: 0,
            data_size_in: pkt.len() as u32,
            data_size_out: data_out.len() as u32,
            data_in: pkt.as_ptr() as usize as u64,
            data_out: data_out.as_mut_ptr() as usize as u64,
            repeat: 1,
            duration: 0,
            ctx_size_in: ctx_bytes.as_ref().map_or(0, |b| b.len() as u32),
            ctx_size_out: 0,
            ctx_in: ctx_bytes.as_ref().map_or(0, |b| b.as_ptr() as usize as u64),
            ctx_out: 0,
            flags: 0,
            cpu: 0,
            batch_size: 0,
        };
        // Stop at the last field: the kernel rejects a non-zero byte past it, and struct padding is
        // not guaranteed to be zero.
        let size = std::mem::offset_of!(BpfAttrTestRun, batch_size) + std::mem::size_of::<u32>();
        sys_bpf(BPF_PROG_TEST_RUN, &mut tattr, size)
            .map_err(|e| format!("BPF_PROG_TEST_RUN({prog_pin}) failed: {e}"))?;
        let out = unsafe { tattr.test };
        data_out.truncate(out.data_size_out as usize);
        Ok(SkbTestRunResult {
            retval: out.retval,
            data_out,
        })
    }

    /// Probes `BPF_PROG_LOAD` (minimal 2-instruction `SCHED_CLS`) and `BPF_LINK_CREATE(BPF_TCX_INGRESS)`
    /// on `lo` inside a throwaway `unshare(CLONE_NEWNET)` thread (zero host or `/run/netns` traces).
    pub fn probe_ebpf_tcx_in_anon_netns() -> Result<BpfTcxProbeReport, String> {
        let handle = std::thread::spawn(move || -> Result<BpfTcxProbeReport, String> {
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(format!(
                    "unshare(CLONE_NEWNET) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut rep = BpfTcxProbeReport::default();
            // Minimal valid SCHED_CLS program: r0 = 0 (TC_ACT_OK); exit.
            let insns = [
                BpfInsn {
                    code: 0xb7,
                    regs: 0,
                    off: 0,
                    imm: 0,
                },
                BpfInsn {
                    code: 0x95,
                    regs: 0,
                    off: 0,
                    imm: 0,
                },
            ];
            let lic = b"MIT\0";
            let mut name = [0u8; 16];
            name[..11].copy_from_slice(b"veer_doctor");
            let mut pattr = BpfAttr { pad: [0u8; 128] };
            pattr.prog_load = BpfAttrProgLoad {
                prog_type: BPF_PROG_TYPE_SCHED_CLS,
                insn_cnt: insns.len() as u32,
                insns: insns.as_ptr() as usize as u64,
                license: lic.as_ptr() as usize as u64,
                log_level: 0,
                log_size: 0,
                log_buf: 0,
                kern_version: 0,
                prog_flags: 0,
                prog_name: name,
                prog_ifindex: 0,
                expected_attach_type: 0,
            };
            let pfd = match sys_bpf(
                BPF_PROG_LOAD,
                &mut pattr,
                std::mem::size_of::<BpfAttrProgLoad>(),
            ) {
                Ok(fd) => {
                    rep.prog_load_ok = true;
                    BpfFd(fd as RawFd)
                }
                Err(e) => {
                    rep.prog_load_err = Some(format!("BPF_PROG_LOAD(SCHED_CLS) failed: {e}"));
                    return Ok(rep);
                }
            };

            let lo_idx = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
            if lo_idx == 0 {
                rep.tcx_link_err = Some("if_nametoindex(lo) failed in anon netns".to_string());
                return Ok(rep);
            }
            let mut lattr = BpfAttr { pad: [0u8; 128] };
            lattr.link_create = BpfAttrLinkCreate {
                prog_fd: pfd.0 as u32,
                target_ifindex: lo_idx,
                attach_type: BPF_TCX_INGRESS,
                flags: 0,
            };
            match sys_bpf(BPF_LINK_CREATE, &mut lattr, 64) {
                Ok(lfd) => {
                    let _link = BpfFd(lfd as RawFd);
                    rep.tcx_link_ok = true;
                }
                Err(e) => {
                    rep.tcx_link_err =
                        Some(format!("BPF_LINK_CREATE(BPF_TCX_INGRESS) failed: {e}"));
                }
            }
            Ok(rep)
        });
        handle
            .join()
            .map_err(|_| "ebpf tcx probe thread panicked".to_string())?
    }

    /// Checks pinned Stage 3 / End.BPF maps against expected kernel ABI via `BPF_OBJ_GET_INFO_BY_FD`.
    pub fn verify_pinned_maps_abi(
        pin_dir: Option<&str>,
        end_bpf_pin: Option<&str>,
    ) -> Vec<(String, Result<String, String>)> {
        let mut out = Vec::new();
        if let Some(dir) = pin_dir {
            let checks: [(&str, u32, usize, usize); 8] = [
                ("config_map", BPF_MAP_TYPE_ARRAY, 4, 4),
                ("dscp_map", BPF_MAP_TYPE_ARRAY, 4, 4),
                (
                    "blocked_sid_prefixes",
                    BPF_MAP_TYPE_LPM_TRIE,
                    std::mem::size_of::<LpmV6Key>(),
                    std::mem::size_of::<u32>(),
                ),
                (
                    "tunnel_ends_v4",
                    BPF_MAP_TYPE_LPM_TRIE,
                    std::mem::size_of::<LpmV4Key>(),
                    std::mem::size_of::<u32>(),
                ),
                (
                    "tunnel_ends_v6",
                    BPF_MAP_TYPE_LPM_TRIE,
                    std::mem::size_of::<LpmV6Key>(),
                    std::mem::size_of::<u32>(),
                ),
                (
                    "lpm_rules_v4",
                    BPF_MAP_TYPE_LPM_TRIE,
                    std::mem::size_of::<LpmV4Key>(),
                    std::mem::size_of::<RuleVal>(),
                ),
                (
                    "flow_rules",
                    BPF_MAP_TYPE_HASH,
                    std::mem::size_of::<FlowKey>(),
                    std::mem::size_of::<RuleVal>(),
                ),
                (
                    "color_stats",
                    BPF_MAP_TYPE_PERCPU_ARRAY,
                    4,
                    std::mem::size_of::<PktStat>(),
                ),
            ];
            for (name, mtype, ks, vs) in checks {
                let p = map_path(dir, name);
                let res = open_pinned_map_checked(&p, true, mtype, ks, vs)
                    .map(|_| format!("ABI ok (type={mtype}, ks={ks}, vs={vs})"));
                out.push((p, res));
            }
            let op = map_path(dir, "oif_stats");
            match open_oif_stats_any(dir) {
                Ok((_, layout)) => {
                    out.push((
                        op,
                        Ok(format!(
                            "ABI ok (layout={layout:?}, vs={})",
                            std::mem::size_of::<PktStat>()
                        )),
                    ));
                    if layout == OifLayout::AssignedArray256 {
                        let sp = map_path(dir, "oif_slot_by_ifindex");
                        let sres = open_oif_slot_by_ifindex(dir, true).map(|_| {
                            format!(
                                "ABI ok (HASH, ks=4, vs=4, max_entries={}, BPF_F_RDONLY_PROG)",
                                TE_OIF_SLOTS
                            )
                        });
                        out.push((sp, sres));
                    }
                }
                Err(e) => out.push((op, Err(e))),
            }
        }
        if let Some(ep) = end_bpf_pin {
            let res = open_pinned_map_checked(
                ep,
                true,
                BPF_MAP_TYPE_PERCPU_ARRAY,
                4,
                std::mem::size_of::<EndStat>(),
            )
            .map(|_| {
                format!(
                    "ABI ok (type={BPF_MAP_TYPE_PERCPU_ARRAY}, ks=4, vs={})",
                    std::mem::size_of::<EndStat>()
                )
            });
            out.push((ep.to_string(), res));
        }
        out
    }

    #[cfg(test)]
    mod pin_identity_tests {
        use super::*;

        /// A parent directory that this test alone creates, holding a pin directory `pins` with
        /// ordinary files in it: the check only compares device and inode.
        fn parent_with(names: &[&str]) -> std::path::PathBuf {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let parent = std::env::temp_dir().join(format!(
                "veer-pin-identity-{}-{nanos}-{}",
                std::process::id(),
                names.join("-")
            ));
            // Fails if the path exists: nothing that is not this test's is ever removed.
            std::fs::create_dir(&parent).unwrap();
            std::fs::create_dir(parent.join("pins")).unwrap();
            for name in names {
                std::fs::write(parent.join("pins").join(name), b"").unwrap();
            }
            parent
        }

        #[test]
        fn a_pin_or_directory_replaced_after_the_first_look_is_refused() {
            let parent = parent_with(&["a", "b"]);
            let dir = parent.join("pins");
            let path = dir.to_str().unwrap();
            let lock = lock_config_map(path, Duration::ZERO).unwrap();
            let seen = lock.identity(path, &["a", "b"]).unwrap();
            assert!(lock.unchanged(&seen).is_ok());

            // One pin replaced by a new file of the same name. The old one is kept under another
            // name so that its inode number cannot be handed to the new file.
            std::fs::rename(dir.join("b"), dir.join("b-old")).unwrap();
            std::fs::write(dir.join("b"), b"").unwrap();
            let err = lock.unchanged(&seen).unwrap_err();
            assert!(err.contains("was replaced"), "{err}");
            std::fs::remove_file(dir.join("b")).unwrap();
            std::fs::rename(dir.join("b-old"), dir.join("b")).unwrap();
            assert!(lock.unchanged(&seen).is_ok());

            // A pin that was missing at the first look is refused even if nothing changes.
            let partial = lock.identity(path, &["a", "missing"]).unwrap();
            assert!(lock.unchanged(&partial).is_err());

            // The directory replaced: the lock is on the old one.
            let moved = parent.join("pins-old");
            std::fs::rename(&dir, &moved).unwrap();
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("a"), b"").unwrap();
            std::fs::write(dir.join("b"), b"").unwrap();
            assert!(lock.unchanged(&seen).is_err());
            assert!(lock.identity(path, &["a", "b"]).is_err());
            drop(lock);
            std::fs::remove_dir_all(&parent).unwrap();
        }

        #[test]
        fn a_second_holder_of_the_directory_lock_is_refused_within_the_wait() {
            let parent = parent_with(&["lock"]);
            let dir = parent.join("pins");
            let path = dir.to_str().unwrap();
            let held = lock_config_map(path, Duration::ZERO).unwrap();
            let err = lock_config_map(path, Duration::from_millis(5))
                .err()
                .unwrap();
            assert!(err.contains("locked by another writer"), "{err}");
            drop(held);
            assert!(lock_config_map(path, Duration::ZERO).is_ok());
            std::fs::remove_dir_all(&parent).unwrap();
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn possible_cpu_count() -> Result<usize, String> {
        Ok(1)
    }
    pub fn set_config_u32(_pin_dir: &str, _idx: u32, _val: u32) -> Result<(), String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn get_config_u32(_pin_dir: &str, _idx: u32) -> Result<u32, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn set_dscp_color(_pin_dir: &str, _dscp: u8, _color: u32) -> Result<(), String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn set_lpm_v4_rule(
        _pin_dir: &str,
        _prefix: Ipv4Addr,
        _prefix_len: u8,
        _color: u32,
        _rule_id: u32,
    ) -> Result<(), String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn del_lpm_v4_rule(
        _pin_dir: &str,
        _prefix: Ipv4Addr,
        _prefix_len: u8,
    ) -> Result<(), String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn sync_sid_prefixes(
        _pin_dir: &str,
        _prefixes: &[(Ipv6Addr, u8)],
    ) -> Result<usize, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn sync_sid_prefixes_within(
        _pin_dir: &str,
        _prefixes: &[(Ipv6Addr, u8)],
        _lock_wait: std::time::Duration,
    ) -> Result<usize, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn tunnel_policy_in_sync(
        _pin_dir: &str,
        _ends: Option<&TunnelEnds>,
    ) -> Result<bool, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn sync_tunnel_policy_within(
        _pin_dir: &str,
        _ends: Option<&TunnelEnds>,
        _lock_wait: std::time::Duration,
    ) -> Result<(), String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn sid_filter_in_sync(
        _pin_dir: &str,
        _prefixes: &[(Ipv6Addr, u8)],
    ) -> Result<bool, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn set_flow_rule(
        _pin_dir: &str,
        _dst_ip: Ipv4Addr,
        _proto: u8,
        _dst_port: u16,
        _color: u32,
        _rule_id: u32,
    ) -> Result<(), String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn del_flow_rule(
        _pin_dir: &str,
        _dst_ip: Ipv4Addr,
        _proto: u8,
        _dst_port: u16,
    ) -> Result<(), String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn read_color_stats(_pin_dir: &str) -> Result<ColorStatsSnapshot, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn read_oif_stats(_pin_dir: &str) -> Result<Vec<OifStatEntry>, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn read_end_bpf_stats(_pin_path: &str) -> Result<EndBpfStats, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn sync_feature_flags(_pin_dir: &str) -> Result<u32, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub struct EbpfReader;
    impl EbpfReader {
        pub fn new(_pin_dir: String, _end_bpf_pin: Option<String>) -> Self {
            Self
        }
        pub fn oif_slots_assigned(&self) -> usize {
            0
        }
        pub fn take_oif_map_reloaded(&mut self) -> bool {
            false
        }
        pub fn read_all(
            &mut self,
        ) -> Result<(ColorStatsSnapshot, Vec<OifStatEntry>, Option<EndBpfStats>), String> {
            Err("BPF syscall requires Linux".to_string())
        }
    }
    pub struct OifSlotWriter;
    impl OifSlotWriter {
        pub fn sync_slots(
            _pin_dir: &str,
            _live_transports: &[(String, u32)],
        ) -> Result<Option<usize>, String> {
            Err("BPF syscall requires Linux".to_string())
        }
    }
    pub struct L2PwMap;
    impl L2PwMap {
        pub fn open_checked(_pin_dir: &str, _rdonly: bool) -> Result<Self, String> {
            Err("BPF syscall requires Linux".to_string())
        }
        pub fn lookup(
            &self,
            _key: &crate::l2_abi::TeL2PwKeyV1,
        ) -> Result<Option<crate::l2_abi::TeL2PwV1>, String> {
            Err("BPF syscall requires Linux".to_string())
        }
        pub fn update(
            &self,
            _key: &crate::l2_abi::TeL2PwKeyV1,
            _val: &crate::l2_abi::TeL2PwV1,
        ) -> Result<(), String> {
            Err("BPF syscall requires Linux".to_string())
        }
        pub fn update_batch(
            &self,
            _keys: &[crate::l2_abi::TeL2PwKeyV1],
            _vals: &[crate::l2_abi::TeL2PwV1],
        ) -> Result<(), String> {
            Err("BPF syscall requires Linux".to_string())
        }
        pub fn delete(&self, _key: &crate::l2_abi::TeL2PwKeyV1) -> Result<(), String> {
            Err("BPF syscall requires Linux".to_string())
        }
        pub fn list_keys(&self) -> Result<Vec<crate::l2_abi::TeL2PwKeyV1>, String> {
            Err("BPF syscall requires Linux".to_string())
        }
    }
    pub fn read_l2_pw_stats(_pin_dir: &str) -> Result<crate::l2_abi::TeL2PwStatsV1, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn read_pinned_prog_id(_prog_pin_path: &str) -> Result<u32, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn query_tcx_ingress_progs(_ifindex: u32) -> Result<Vec<u32>, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn run_xdp_test_run(
        _prog_pin: &str,
        _pkt_in: &[u8],
        _repeat: u32,
    ) -> Result<XdpTestRunResult, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn run_xdp_test_run_opts(
        _prog_pin: &str,
        _pkt_in: &[u8],
        _repeat: u32,
        _live_frames: bool,
    ) -> Result<XdpTestRunResult, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn run_skb_test_run(
        _prog_pin: &str,
        _pkt: &[u8],
        _ctx: Option<&SkbTestRunCtx>,
        _out_cap: usize,
    ) -> Result<SkbTestRunResult, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn probe_ebpf_tcx_in_anon_netns() -> Result<BpfTcxProbeReport, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub fn verify_pinned_maps_abi(
        _pin_dir: Option<&str>,
        _end_bpf_pin: Option<&str>,
    ) -> Vec<(String, Result<String, String>)> {
        Vec::new()
    }
}

pub use imp::*;

pub fn set_default_color(pin_dir: &str, color: u32) -> Result<(), String> {
    set_config_u32(pin_dir, 0, color)
}

pub fn set_probe_port(pin_dir: &str, port: u16) -> Result<(), String> {
    set_config_u32(pin_dir, 1, port as u32)
}

pub fn set_sbfd_port(pin_dir: &str, port: u16) -> Result<(), String> {
    set_config_u32(pin_dir, 2, port as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lpm_delta_names_what_to_add_and_what_to_remove() {
        let key = |hextet: u16| {
            LpmV6Key::new(Ipv6Addr::new(0xfd00, hextet, 0, 0, 0, 0, 0, 0), 32).unwrap()
        };
        let (a, b, c) = (key(1), key(2), key(3));
        assert_eq!(lpm_delta(&[a, b], &[b, a]), (vec![], vec![]));
        assert_eq!(lpm_delta(&[a, b], &[b, c]), (vec![c], vec![a]));
        assert_eq!(lpm_delta(&[], &[a]), (vec![a], vec![]));
        assert_eq!(lpm_delta(&[a], &[]), (vec![], vec![a]));
        // Host bits are cleared by the key, so two spellings of one prefix are one entry.
        let spelled = LpmV6Key::new("fd00:1:ffff::1".parse().unwrap(), 32).unwrap();
        assert_eq!(lpm_delta(&[a], &[spelled]), (vec![], vec![]));
        // A key written by hand keeps its host bits in the map. It is the wanted entry, not a
        // stale one beside a missing one: deleting it would delete the entry just added.
        let by_hand = LpmV6Key {
            prefixlen: 32,
            addr: "fd00:1:ffff::1".parse::<Ipv6Addr>().unwrap().octets(),
        };
        assert_eq!(lpm_delta(&[by_hand], &[a]), (vec![], vec![]));
        assert_eq!(lpm_delta(&[by_hand], &[b]), (vec![b], vec![by_hand]));
    }

    #[test]
    fn cpu_possible_parser_handles_ranges_and_lists() {
        assert_eq!(parse_cpu_possible_count("0\n").unwrap(), 1);
        assert_eq!(parse_cpu_possible_count("0-1\n").unwrap(), 2);
        assert_eq!(parse_cpu_possible_count("0-39").unwrap(), 40);
        assert_eq!(parse_cpu_possible_count("0-1,4-5").unwrap(), 6);
        assert!(parse_cpu_possible_count("").is_err());
        assert!(parse_cpu_possible_count("5-2").is_err());
    }

    #[test]
    fn skb_test_run_ctx_sets_only_cb_and_gso_fields() {
        assert_eq!(SkbTestRunCtx::default().to_bytes(), [0u8; 192]);
        let b = SkbTestRunCtx {
            cb: [1, 2, 3, 4, 5],
            gso_size: 1000,
            gso_segs: 2,
        }
        .to_bytes();
        let word = |off: usize| u32::from_ne_bytes(b[off..off + 4].try_into().unwrap());
        let cb: Vec<u32> = (0..5).map(|i| word(48 + 4 * i)).collect();
        assert_eq!(cb, [1, 2, 3, 4, 5]);
        assert_eq!((word(164), word(176)), (2, 1000));
        let set = [48..68, 164..168, 176..180];
        assert!((0..b.len()).all(|i| set.iter().any(|r| r.contains(&i)) || b[i] == 0));
    }

    #[test]
    fn lpm_and_flow_keys_match_bpf_layout() {
        assert_eq!(std::mem::size_of::<FlowKey>(), 8);
        assert_eq!(std::mem::size_of::<LpmV4Key>(), 8);
        assert_eq!(std::mem::size_of::<RuleVal>(), 8);
        assert_eq!(std::mem::size_of::<OifKey>(), 8);
        assert_eq!(std::mem::size_of::<PktStat>(), 16);
        assert_eq!(std::mem::size_of::<EndStat>(), 24);
        assert_eq!(std::mem::size_of::<BpfMapInfo>(), 88);

        let lk = LpmV4Key::new(Ipv4Addr::new(10, 97, 4, 2), 24).unwrap();
        assert_eq!(lk.prefixlen, 24);
        assert_eq!(lk.addr_be.to_ne_bytes(), [10, 97, 4, 0]);
        assert!(LpmV4Key::new(Ipv4Addr::new(10, 0, 0, 0), 33).is_err());

        let fk = FlowKey::new(Ipv4Addr::new(10, 97, 4, 2), 6, 5211);
        assert_eq!(fk.dst_ip_be.to_ne_bytes(), [10, 97, 4, 2]);
        assert_eq!(fk.dst_port_be.to_ne_bytes(), 5211u16.to_be_bytes());
        assert_eq!(fk.proto, 6);
    }

    #[test]
    fn lpm_v6_sid_keys_mask_to_the_configured_locator_block() {
        let k = LpmV6Key::new("fd7e:7e80:1234:5678::1".parse().unwrap(), 32).unwrap();
        assert_eq!(k.prefixlen, 32);
        assert_eq!(
            k.addr,
            "fd7e:7e80::"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );

        let k = LpmV6Key::new("fd7e:7e80:1234:5678::1".parse().unwrap(), 37).unwrap();
        assert_eq!(k.prefixlen, 37);
        assert_eq!(k.addr[4] & 0x07, 0);
        assert!(k.addr[5..].iter().all(|b| *b == 0));
        assert_eq!(std::mem::size_of::<LpmV6Key>(), 20);
    }

    #[test]
    fn color_slot_mapping_is_deterministic() {
        assert_eq!(color_to_slot(0), 0);
        assert_eq!(color_to_slot(10), 1);
        assert_eq!(color_to_slot(20), 2);
        assert_eq!(color_to_slot(30), 3);
        assert_eq!(color_to_slot(42), 4);
    }

    #[test]
    fn xdp_bench_packets_are_64_bytes() {
        let p6 = build_xdp_bench_packet("ipv6").unwrap();
        assert_eq!(p6.len(), 64);
        assert_eq!(&p6[12..14], &[0x86, 0xdd]);
        let pe = build_xdp_bench_packet("encap").unwrap();
        assert_eq!(pe.len(), 64);
        assert_eq!(&pe[12..14], &[0x08, 0x00]);
        let pu = build_xdp_bench_packet("end").unwrap();
        assert_eq!(pu.len(), 64);
        assert_eq!(&pu[38..44], &[0xfd, 0x7e, 0x7e, 0x00, 0x00, 0x01]);
        assert!(build_xdp_bench_packet("invalid").is_err());
    }

    #[test]
    fn verify_xdp_test_run_checks_cyclic_rotation_and_retval() {
        let mut p = build_xdp_bench_packet("end").unwrap();
        // 10_000_000 % 6 == 4 -> [0x0000, 0x0000, 0x0001, 0x0002, 0x0004, 0xd010]
        p[42..54].copy_from_slice(&[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x04, 0xd0, 0x10,
        ]);
        assert!(verify_xdp_test_run_output("end", 10_000_000, 1, &p).is_ok());
        assert!(verify_xdp_test_run_output("end", 10_000_000, 2, &p).is_err());
        assert!(verify_xdp_test_run_output("end", 1, 1, &p).is_err());
        let mut pe = build_xdp_bench_packet("encap").unwrap();
        assert!(verify_xdp_test_run_output("encap", 10_000_000, 1, &pe).is_err());
        pe[0..12].fill(0x00);
        assert!(verify_xdp_test_run_output("encap", 10_000_000, 1, &pe).is_ok());

        let mut p6 = build_xdp_bench_packet("ipv6").unwrap();
        assert!(verify_xdp_test_run_output("ipv6", 10, 1, &p6).is_err());
        p6[21] = 54;
        assert!(verify_xdp_test_run_output("ipv6", 10, 1, &p6).is_ok());
    }

    /// Wave 3 PR 7 (H18): deterministic sorted initial assignment, zero slot shuffling across
    /// restart/re-sync, stale ifindex deletion on interface re-creation, and 255-slot cap.
    #[test]
    fn oif_slot_assignment_deterministic() {
        use std::collections::BTreeMap;

        // 1) Initial assignment sorts deterministically by interface name (regardless of input order).
        let empty = BTreeMap::new();
        let initial = compute_stable_oif_slot_plan(
            &empty,
            &[
                ("wg-tyo".into(), 40),
                ("gre-kix".into(), 12),
                ("wg-sjc".into(), 25),
            ],
        );
        assert_eq!(initial.assigned_count, 3);
        assert!(initial.to_delete.is_empty());
        assert_eq!(initial.by_ifindex.get(&12), Some(&0)); // gre-kix -> 0
        assert_eq!(initial.by_ifindex.get(&25), Some(&1)); // wg-sjc  -> 1
        assert_eq!(initial.by_ifindex.get(&40), Some(&2)); // wg-tyo  -> 2

        // 2) Restart/re-sync with a new lexicographically earlier interface (`a-new`) preserves ALL
        //    existing slots (`0, 1, 2` untouched -> zero counter shuffling!).
        let added = compute_stable_oif_slot_plan(
            &initial.by_ifindex,
            &[
                ("a-new".into(), 99),
                ("gre-kix".into(), 12),
                ("wg-sjc".into(), 25),
                ("wg-tyo".into(), 40),
            ],
        );
        assert_eq!(added.assigned_count, 4);
        assert!(added.to_delete.is_empty());
        assert_eq!(added.by_ifindex.get(&12), Some(&0));
        assert_eq!(added.by_ifindex.get(&25), Some(&1));
        assert_eq!(added.by_ifindex.get(&40), Some(&2));
        assert_eq!(added.by_ifindex.get(&99), Some(&3));
        assert_eq!(added.to_upsert, vec![(99, 3)]);

        // 3) Interface re-creation (`wg-sjc` ifindex 25 -> 125): old key 25 is deleted and slot 1 reused.
        let recreated = compute_stable_oif_slot_plan(
            &added.by_ifindex,
            &[
                ("a-new".into(), 99),
                ("gre-kix".into(), 12),
                ("wg-sjc".into(), 125),
                ("wg-tyo".into(), 40),
            ],
        );
        assert_eq!(recreated.to_delete, vec![25]);
        assert_eq!(recreated.by_ifindex.get(&125), Some(&1));
        assert_eq!(recreated.by_ifindex.get(&12), Some(&0));
        assert_eq!(recreated.by_ifindex.get(&40), Some(&2));
        assert_eq!(recreated.by_ifindex.get(&99), Some(&3));

        // 4) Hard cap at 255 assigned slots (slot 255 is strictly reserved for overflow `other`).
        let many: Vec<(String, u32)> = (1..=270u32)
            .map(|i| (format!("wg-{i:03}"), 1000 + i))
            .collect();
        let capped = compute_stable_oif_slot_plan(&empty, &many);
        assert_eq!(capped.assigned_count, TE_OIF_MAX_ASSIGNED);
        assert!(capped
            .by_ifindex
            .values()
            .all(|&s| s < TE_OIF_OVERFLOW_SLOT));
    }

    /// Wave 3 PR 7 (H18): dual-layout 160 (legacy) & 1280 (256-slot) OIF reader detection,
    /// bounded `5 * assigned + 5` lookup count on 1280, and overflow slot 255 -> `OIF_OVERFLOW_IFINDEX`.
    #[test]
    fn oif_reader_legacy_160_and_new_1280() {
        use std::collections::BTreeMap;

        assert_eq!(
            classify_oif_stats_layout(6, 160).unwrap(),
            OifLayout::LegacyArray32
        );
        assert_eq!(
            classify_oif_stats_layout(6, 1280).unwrap(),
            OifLayout::AssignedArray256
        );
        assert_eq!(
            classify_oif_stats_layout(5, 512).unwrap(),
            OifLayout::LegacyHash
        );
        assert!(classify_oif_stats_layout(6, 320).is_err());

        // Legacy 160 layout: scans 160 slots and resolves real ifindex from `oif_slot_ifindex`.
        let mut legacy_ifs = [0u32; 32];
        legacy_ifs[7] = 39; // 39 & 31 == 7
        let mut legacy_lookups = 0usize;
        let legacy_res =
            decode_oif_array_stats(OifLayout::LegacyArray32, None, Some(&legacy_ifs), |slot| {
                legacy_lookups += 1;
                if slot == 7 * 5 + 1 {
                    Ok(Some(PktStat {
                        packets: 42,
                        bytes: 4200,
                    }))
                } else {
                    Ok(None)
                }
            })
            .unwrap();
        assert_eq!(legacy_lookups, 160);
        assert_eq!(legacy_res.len(), 1);
        assert_eq!(legacy_res[0].ifindex, 39);
        assert_eq!(legacy_res[0].bucket, 10);
        assert_eq!(legacy_res[0].packets, 42);

        // New 1280 layout: reads ONLY `5 * assigned + 5` slots (NEVER scans 1280!), maps overflow to `other`.
        let mut assigned = BTreeMap::new();
        assigned.insert(39u32, 0u32);
        assigned.insert(71u32, 1u32); // same mod-32 residue as 39 (7), now zero aliasing!
        let mut new_lookups = 0usize;
        let new_res =
            decode_oif_array_stats(OifLayout::AssignedArray256, Some(&assigned), None, |slot| {
                new_lookups += 1;
                match slot {
                    1 => Ok(Some(PktStat {
                        packets: 100,
                        bytes: 10_000,
                    })), // slot 0 bucket 1 (c10)
                    7 => Ok(Some(PktStat {
                        packets: 200,
                        bytes: 20_000,
                    })), // slot 1 bucket 2 (c20)
                    1279 => Ok(Some(PktStat {
                        packets: 5,
                        bytes: 500,
                    })), // slot 255 bucket 4 (other)
                    _ => Ok(None),
                }
            })
            .unwrap();
        assert_eq!(
            new_lookups,
            2 * 5 + 5,
            "must read ONLY assigned slots + overflow"
        );
        assert_eq!(new_res.len(), 3);
        assert_eq!(
            (new_res[0].ifindex, new_res[0].bucket, new_res[0].packets),
            (39, 10, 100)
        );
        assert_eq!(
            (new_res[1].ifindex, new_res[1].bucket, new_res[1].packets),
            (71, 20, 200)
        );
        assert_eq!(
            (new_res[2].ifindex, new_res[2].bucket, new_res[2].packets),
            (OIF_OVERFLOW_IFINDEX, 99, 5)
        );
    }
}
