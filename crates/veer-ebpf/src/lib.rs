// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust userspace control and stats reader for Stage 3 eBPF pinned maps.
//! Uses direct `libc::syscall(libc::SYS_bpf, ...)` on Linux with zero C library
//! dependencies, preserving static `musl` cross-compilation (`x86_64` + `aarch64`).

pub mod cli;
pub mod l2_abi;
pub use cli::run_ebpf_cli;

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
            if data_out[0..12] == [0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01] {
                return Err("encap output MAC bytes untouched; program did not execute adjust_head(-40)".to_string());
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
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_OBJ_GET: libc::c_long = 7;
    const BPF_PROG_TEST_RUN: libc::c_long = 10;
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;
    const BPF_LINK_CREATE: libc::c_long = 28;
    const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
    const BPF_TCX_INGRESS: u32 = 46;
    const BPF_F_TEST_XDP_LIVE_FRAMES: u32 = 1 << 1;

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
        batch: BpfAttrBatch,
        prog_load: BpfAttrProgLoad,
        link_create: BpfAttrLinkCreate,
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

    /// P1-1: Computes inverted `known_empty_mask` (0 = all enabled, bit0=flow_exact_empty,
    /// bit1=flow_wild_empty, bit2=lpm_empty) and writes `config_map[3]`. Fails loudly if maps
    /// cannot be opened or updated so rules are never silently bypassed.
    pub fn sync_feature_flags(pin_dir: &str) -> Result<u32, String> {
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
            let Some(k) = map_get_next_key(flow_fd.0, prev.as_ref())? else { break };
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
        set_config_u32(pin_dir, 3, known_empty_mask)?;
        Ok(known_empty_mask)
    }

    fn open_oif_stats_any(pin_dir: &str) -> Result<(BpfFd, u32), String> {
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
        sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut iattr, std::mem::size_of::<BpfAttrObjInfo>())
            .map_err(|e| format!("BPF_OBJ_GET_INFO_BY_FD({p}) failed: {e}"))?;
        if info.value_size as usize != std::mem::size_of::<PktStat>() {
            return Err(format!("oif_stats value_size mismatch: {}", info.value_size));
        }
        if info.map_type != BPF_MAP_TYPE_PERCPU_ARRAY && info.map_type != BPF_MAP_TYPE_PERCPU_HASH {
            return Err(format!("unexpected oif_stats map_type: {}", info.map_type));
        }
        Ok((wrapped, info.map_type))
    }

    fn read_oif_slot_ifindices_from_fd(sfd: RawFd) -> [u32; 32] {
        let mut out = [0u32; 32];
        for (i, slot_val) in out.iter_mut().enumerate() {
            let k = i as u32;
            let mut v = 0u32;
            let mut attr = BpfAttr { pad: [0u8; 128] };
            attr.map = BpfAttrMapElem {
                map_fd: sfd as u32,
                pad0: 0,
                key: &k as *const u32 as usize as u64,
                value_or_next_key: &mut v as *mut u32 as usize as u64,
                flags: 0,
            };
            if sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr, std::mem::size_of::<BpfAttrMapElem>()).is_ok() {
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

    fn read_oif_stats_from_fd(
        fd: RawFd,
        map_type: u32,
        ncpus: usize,
        slot_ifindices: Option<&[u32; 32]>,
    ) -> Result<Vec<OifStatEntry>, String> {
        let mut out = Vec::new();
        if map_type == BPF_MAP_TYPE_PERCPU_ARRAY {
            const BUCKETS: [u32; 5] = [0, 10, 20, 30, 99];
            for slot in 0..160u32 {
                if let Some(vals) = map_lookup_percpu::<u32, PktStat>(fd, &slot, ncpus)? {
                    let mut pkts = 0u64;
                    let mut bytes = 0u64;
                    for v in vals {
                        pkts = pkts.saturating_add(v.packets);
                        bytes = bytes.saturating_add(v.bytes);
                    }
                    if pkts > 0 {
                        let sidx = (slot / 5) as usize;
                        let real_if = slot_ifindices
                            .and_then(|arr| arr.get(sidx).copied())
                            .filter(|&v| v != 0)
                            .unwrap_or(slot / 5);
                        out.push(OifStatEntry {
                            ifindex: real_if,
                            bucket: BUCKETS[(slot % 5) as usize],
                            packets: pkts,
                            bytes,
                        });
                    }
                }
            }
            out.sort_by_key(|e| (e.ifindex, e.bucket));
            return Ok(out);
        }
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
                in_batch: if has_in_batch { &in_batch_val as *const u64 as usize as u64 } else { 0 },
                out_batch: &mut out_batch as *mut u64 as usize as u64,
                keys: keys.as_mut_ptr() as usize as u64,
                values: vals_raw.as_mut_ptr() as usize as u64,
                count: max_batch as u32,
                map_fd: fd as u32,
                elem_flags: 0,
                flags: 0,
            };
            let batch_rc = sys_bpf(BPF_MAP_LOOKUP_BATCH, &mut battr, std::mem::size_of::<BpfAttrBatch>());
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
            let Some(k) = map_get_next_key(fd, prev.as_ref())? else { break };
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
        let (fd, map_type) = open_oif_stats_any(pin_dir)?;
        let slot_ifs = if map_type == BPF_MAP_TYPE_PERCPU_ARRAY {
            Some(read_oif_slot_ifindices(pin_dir))
        } else {
            None
        };
        read_oif_stats_from_fd(fd.0, map_type, ncpus, slot_ifs.as_ref())
    }

    /// P0-7: Cached BPF map reader keeping pinned FDs open across ticks.
    /// Automatically reopens if pin-path inode changes (checked every 30 s) or on read error.
    pub struct EbpfReader {
        pin_dir: String,
        end_bpf_pin: Option<String>,
        ncpus: usize,
        color_fd: Option<BpfFd>,
        color_ino: u64,
        oif_fd: Option<(BpfFd, u32)>,
        oif_ino: u64,
        oif_slot_fd: Option<BpfFd>,
        oif_slot_ino: u64,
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
                end_fd: None,
                end_ino: 0,
                last_stat_check: std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(60))
                    .unwrap_or_else(std::time::Instant::now),
            }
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
                    &cp, true, BPF_MAP_TYPE_PERCPU_ARRAY, 4, std::mem::size_of::<PktStat>(),
                ).ok();
                self.color_ino = cino;
            }
            let op = map_path(&self.pin_dir, "oif_stats");
            let oino = path_ino(&op);
            if self.oif_fd.is_none() || oino != self.oif_ino {
                self.oif_fd = open_oif_stats_any(&self.pin_dir).ok();
                self.oif_ino = oino;
            }
            let sp = map_path(&self.pin_dir, "oif_slot_ifindex");
            let sino = path_ino(&sp);
            if self.oif_slot_fd.is_none() || sino != self.oif_slot_ino {
                self.oif_slot_fd = open_pinned_map_checked(
                    &sp, true, BPF_MAP_TYPE_ARRAY, 4, 4,
                ).ok();
                self.oif_slot_ino = sino;
            }
            if let Some(ref ep) = self.end_bpf_pin {
                let eino = path_ino(ep);
                if self.end_fd.is_none() || eino != self.end_ino {
                    self.end_fd = open_pinned_map_checked(
                        ep, true, BPF_MAP_TYPE_PERCPU_ARRAY, 4, std::mem::size_of::<EndStat>(),
                    ).ok();
                    self.end_ino = eino;
                }
            }
        }

        pub fn read_all(&mut self) -> Result<(ColorStatsSnapshot, Vec<OifStatEntry>, Option<EndBpfStats>), String> {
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
            let oif = if let Some((ref ofd, mtype)) = self.oif_fd {
                let slot_ifs = if mtype == BPF_MAP_TYPE_PERCPU_ARRAY {
                    self.oif_slot_fd
                        .as_ref()
                        .map(|sfd| read_oif_slot_ifindices_from_fd(sfd.0))
                } else {
                    None
                };
                match read_oif_stats_from_fd(ofd.0, mtype, self.ncpus, slot_ifs.as_ref()) {
                    Ok(v) => v,
                    Err(e) => {
                        self.oif_fd = None;
                        self.oif_slot_fd = None;
                        return Err(e);
                    }
                }
            } else {
                Vec::new()
            };
            let end_st = if let Some(ref efd) = self.end_fd {
                let read_es = |slot: u32| -> Result<EndStat, String> {
                    let mut sum = EndStat::default();
                    if let Some(vals) = map_lookup_percpu::<u32, EndStat>(efd.0, &slot, self.ncpus)? {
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
            data_size_out: if live_frames { 0 } else { pkt_out.len() as u32 },
            data_in: pkt_in.as_ptr() as usize as u64,
            data_out: if live_frames { 0 } else { pkt_out.as_mut_ptr() as usize as u64 },
            repeat,
            duration: 0,
            ctx_size_in: 0,
            ctx_size_out: 0,
            ctx_in: 0,
            ctx_out: 0,
            flags: if live_frames { BPF_F_TEST_XDP_LIVE_FRAMES } else { 0 },
            cpu: 0,
            batch_size: if live_frames { 64 } else { 0 },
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
            let pfd = match sys_bpf(BPF_PROG_LOAD, &mut pattr, std::mem::size_of::<BpfAttrProgLoad>()) {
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
                    rep.tcx_link_err = Some(format!("BPF_LINK_CREATE(BPF_TCX_INGRESS) failed: {e}"));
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
            let checks: [(&str, u32, usize, usize); 5] = [
                ("config_map", BPF_MAP_TYPE_ARRAY, 4, 4),
                ("dscp_map", BPF_MAP_TYPE_ARRAY, 4, 4),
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
            let ores = open_oif_stats_any(dir)
                .map(|(_, mt)| format!("ABI ok (type={mt}, vs={})", std::mem::size_of::<PktStat>()));
            out.push((op, ores));
        }
        if let Some(ep) = end_bpf_pin {
            let res = open_pinned_map_checked(
                ep,
                true,
                BPF_MAP_TYPE_PERCPU_ARRAY,
                4,
                std::mem::size_of::<EndStat>(),
            )
            .map(|_| format!("ABI ok (type={BPF_MAP_TYPE_PERCPU_ARRAY}, ks=4, vs={})", std::mem::size_of::<EndStat>()));
            out.push((ep.to_string(), res));
        }
        out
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
    pub fn sync_feature_flags(_pin_dir: &str) -> Result<u32, String> {
        Err("BPF syscall requires Linux".to_string())
    }
    pub struct EbpfReader;
    impl EbpfReader {
        pub fn new(_pin_dir: String, _end_bpf_pin: Option<String>) -> Self {
            Self
        }
        pub fn read_all(&mut self) -> Result<(ColorStatsSnapshot, Vec<OifStatEntry>, Option<EndBpfStats>), String> {
            Err("BPF syscall requires Linux".to_string())
        }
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
        let mut pe = build_xdp_bench_packet("encap").unwrap();
        assert!(verify_xdp_test_run_output("encap", 10_000_000, 1, &pe).is_err());
        pe[0..12].fill(0x00);
        assert!(verify_xdp_test_run_output("encap", 10_000_000, 1, &pe).is_ok());

        let mut p6 = build_xdp_bench_packet("ipv6").unwrap();
        assert!(verify_xdp_test_run_output("ipv6", 10, 1, &p6).is_err());
        p6[21] = 54;
        assert!(verify_xdp_test_run_output("ipv6", 10, 1, &p6).is_ok());
    }
}
