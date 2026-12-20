// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust userspace control and stats reader for Stage 3 eBPF pinned maps.
//! Uses direct `libc::syscall(libc::SYS_bpf, ...)` on Linux with zero C library
//! dependencies, preserving static `musl` cross-compilation (`x86_64` + `aarch64`).

use serde::Serialize;
use std::net::Ipv4Addr;

pub const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/te_stage3/maps";
pub const DEFAULT_END_BPF_PIN: &str = "/sys/fs/bpf/tc/globals/end_bpf_stats";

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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LpmV4Key {
    pub prefixlen: u32,
    /// Network byte order IPv4 address bytes.
    pub addr_be: u32,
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

/// Verifies `BPF_PROG_TEST_RUN` output packet state matches the expected post-repeat invariant.
pub fn verify_xdp_test_run_output(mode: &str, repeat: u32, retval: u32, data_out: &[u8]) -> Result<(), String> {
    if retval != 1 {
        return Err(format!("unexpected XDP retval={retval} (expected 1=XDP_DROP)"));
    }
    if data_out.len() < 64 {
        return Err(format!("data_out len {} < 64", data_out.len()));
    }
    match mode {
        "ipv6" => {
            if data_out[12..14] != [0x86, 0xdd] {
                return Err(format!("ipv6 ethertype corrupted: {:02x?}", &data_out[12..14]));
            }
            if !(3..=64).contains(&data_out[21]) {
                return Err(format!("ipv6 hop_limit out of wrap range [3,64]: {}", data_out[21]));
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
            let src: [u8; 16] = [0xfd, 0x7e, 0x7e, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            // dst = fd7e:7e00:1:2:4:d010:: (for end shift test) or fd7e:7e00:4::1
            let dst: [u8; 16] = if mode == "end" {
                [0xfd, 0x7e, 0x7e, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x04, 0xd0, 0x10, 0, 0, 0, 0]
            } else {
                [0xfd, 0x7e, 0x7e, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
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
        other => return Err(format!("unknown xdp bench mode '{other}' (use ipv6|encap|end)")),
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
    use std::os::unix::io::RawFd;
    use std::path::Path;

    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
    const BPF_OBJ_GET: libc::c_long = 7;
    const BPF_PROG_TEST_RUN: libc::c_long = 10;
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;

    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
    const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
    const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;

    const BPF_ANY: u64 = 0;
    const BPF_F_RDONLY: u32 = 1 << 3;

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
        pad: [u8; 128],
    }

    fn sys_bpf(cmd: libc::c_long, attr: &mut BpfAttr, size: usize) -> Result<libc::c_long, std::io::Error> {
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
                unsafe { libc::close(self.0); }
            }
        }
    }

    /// Opens a pinned BPF map AND verifies its kernel metadata (`type`, `key_size`, `value_size`)
    /// via `BPF_OBJ_GET_INFO_BY_FD` before any element access (prevents heap overflow on ABI drift — Mythos M9).
    fn open_pinned_map_checked(
        path: &str,
        rdonly: bool,
        exp_type: u32,
        exp_key_size: usize,
        exp_val_size: usize,
    ) -> Result<BpfFd, String> {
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
        sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut iattr, std::mem::size_of::<BpfAttrObjInfo>())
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
        Ok(wrapped)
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
        sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr, std::mem::size_of::<BpfAttrMapElem>())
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
        match sys_bpf(BPF_MAP_DELETE_ELEM, &mut attr, std::mem::size_of::<BpfAttrMapElem>()) {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(e) => Err(format!("BPF_MAP_DELETE_ELEM failed: {e}")),
        }
    }

    fn map_lookup_percpu<K, V: Copy + Default>(fd: RawFd, key: &K, ncpus: usize) -> Result<Option<Vec<V>>, String> {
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
        match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr, std::mem::size_of::<BpfAttrMapElem>()) {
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

    fn map_get_next_key<K: Copy + Default>(fd: RawFd, prev: Option<&K>) -> Result<Option<K>, String> {
        let mut next = K::default();
        let mut attr = BpfAttr { pad: [0u8; 128] };
        attr.map = BpfAttrMapElem {
            map_fd: fd as u32,
            pad0: 0,
            key: prev.map(|p| p as *const K as usize as u64).unwrap_or(0),
            value_or_next_key: &mut next as *mut K as usize as u64,
            flags: 0,
        };
        match sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut attr, std::mem::size_of::<BpfAttrMapElem>()) {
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

    pub fn set_config_u32(pin_dir: &str, idx: u32, val: u32) -> Result<(), String> {
        let fd = open_pinned_map_checked(&map_path(pin_dir, "config_map"), false, BPF_MAP_TYPE_ARRAY, 4, 4)?;
        map_update(fd.0, &idx, &val)
    }

    pub fn set_dscp_color(pin_dir: &str, dscp: u8, color: u32) -> Result<(), String> {
        if dscp >= 64 {
            return Err(format!("DSCP {dscp} out of range 0..=63"));
        }
        let fd = open_pinned_map_checked(&map_path(pin_dir, "dscp_map"), false, BPF_MAP_TYPE_ARRAY, 4, 4)?;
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

    pub fn del_flow_rule(pin_dir: &str, dst_ip: Ipv4Addr, proto: u8, dst_port: u16) -> Result<(), String> {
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

    pub fn read_oif_stats(pin_dir: &str) -> Result<Vec<OifStatEntry>, String> {
        let ncpus = possible_cpu_count()?;
        let fd = open_pinned_map_checked(
            &map_path(pin_dir, "oif_stats"),
            true,
            BPF_MAP_TYPE_PERCPU_HASH,
            std::mem::size_of::<OifKey>(),
            std::mem::size_of::<PktStat>(),
        )?;
        let mut out = Vec::new();
        let mut prev: Option<OifKey> = None;
        for _ in 0..512 {
            let Some(k) = map_get_next_key(fd.0, prev.as_ref())? else {
                break;
            };
            if let Some(vals) = map_lookup_percpu::<OifKey, PktStat>(fd.0, &k, ncpus)? {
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

    /// Runs a pinned XDP program via `BPF_PROG_TEST_RUN` (pure single-core CPU ceiling benchmark).
    pub fn run_xdp_test_run(
        prog_pin: &str,
        pkt_in: &[u8],
        repeat: u32,
    ) -> Result<XdpTestRunResult, String> {
        let cpath = CString::new(prog_pin).map_err(|e| format!("invalid pin path '{prog_pin}': {e}"))?;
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
            data_size_out: pkt_out.len() as u32,
            data_in: pkt_in.as_ptr() as usize as u64,
            data_out: pkt_out.as_mut_ptr() as usize as u64,
            repeat,
            duration: 0,
            ctx_size_in: 0,
            ctx_size_out: 0,
            ctx_in: 0,
            ctx_out: 0,
            flags: 0,
            cpu: 0,
            batch_size: 0,
        };
        let t0 = std::time::Instant::now();
        sys_bpf(BPF_PROG_TEST_RUN, &mut tattr, std::mem::size_of::<BpfAttrTestRun>())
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
    pub fn del_lpm_v4_rule(_pin_dir: &str, _prefix: Ipv4Addr, _prefix_len: u8) -> Result<(), String> {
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
    pub fn del_flow_rule(_pin_dir: &str, _dst_ip: Ipv4Addr, _proto: u8, _dst_port: u16) -> Result<(), String> {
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
    pub fn run_xdp_test_run(
        _prog_pin: &str,
        _pkt_in: &[u8],
        _repeat: u32,
    ) -> Result<XdpTestRunResult, String> {
        Err("BPF syscall requires Linux".to_string())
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
    fn cpu_possible_parser_handles_ranges_and_lists() {
        assert_eq!(parse_cpu_possible_count("0\n").unwrap(), 1);
        assert_eq!(parse_cpu_possible_count("0-1\n").unwrap(), 2);
        assert_eq!(parse_cpu_possible_count("0-39").unwrap(), 40);
        assert_eq!(parse_cpu_possible_count("0-1,4-5").unwrap(), 6);
        assert!(parse_cpu_possible_count("").is_err());
        assert!(parse_cpu_possible_count("5-2").is_err());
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
        p[42..54].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x04, 0xd0, 0x10]);
        assert!(verify_xdp_test_run_output("end", 10_000_000, 1, &p).is_ok());
        assert!(verify_xdp_test_run_output("end", 10_000_000, 2, &p).is_err());
        assert!(verify_xdp_test_run_output("end", 1, 1, &p).is_err());
        let pe = build_xdp_bench_packet("encap").unwrap();
        assert!(verify_xdp_test_run_output("encap", 10_000_000, 1, &pe).is_ok());
    }
}
