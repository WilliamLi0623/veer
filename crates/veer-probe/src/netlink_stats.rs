// SPDX-License-Identifier: MIT OR Apache-2.0
use std::collections::BTreeMap;

/// The leading fields of the kernel's `rtnl_link_stats64` for one interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

pub type LinkBytesMap = BTreeMap<String, LinkCounters>;

/// Reads per-interface 64-bit RX/TX byte counters directly from a netlink socket
/// bound INSIDE the target netns.
///
/// Stage 6 (P1-2):
/// - Enforces `200 ms SO_RCVTIMEO`, `nlmsg_seq` validation, `NLM_F_DUMP_INTR`, and max-frame bound
///   so a dropped `NLMSG_DONE` can never hang the reactor indefinitely.
/// - Reuses a single receive buffer across ticks.
/// - Prefers `RTM_GETSTATS` (`IFLA_STATS_LINK_64`) (~85% smaller dump than `RTM_GETLINK`) with
///   automatic fallback to `RTM_GETLINK` on kernels returning `EOPNOTSUPP`.
#[cfg(target_os = "linux")]
pub mod imp {
    use super::*;
    use std::ffi::CStr;
    use std::os::unix::io::RawFd;

    const NETLINK_ROUTE: libc::c_int = 0;
    const RTM_NEWLINK: u16 = 16;
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWSTATS: u16 = 92;
    const RTM_GETSTATS: u16 = 94;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_DUMP: u16 = 0x300;
    const NLM_F_DUMP_INTR: u16 = 0x10;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const IFLA_IFNAME: u16 = 3;
    const IFLA_STATS64: u16 = 23;
    const IFLA_STATS_LINK_64: u16 = 1;
    // Byte offsets in `struct rtnl_link_stats64`, checked against <linux/if_link.h> in CI.
    const LINK_STATS64_RX_PACKETS_OFFSET: usize = 0;
    const LINK_STATS64_TX_PACKETS_OFFSET: usize = 8;
    const LINK_STATS64_RX_BYTES_OFFSET: usize = 16;
    const LINK_STATS64_TX_BYTES_OFFSET: usize = 24;
    const FILTER_MASK_LINK_64: u32 = 1 << 0; // IFLA_STATS_FILTER_BIT(IFLA_STATS_LINK_64)
    const MAX_DUMP_FRAMES: usize = 64;

    #[repr(C)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }

    #[repr(C)]
    struct IfInfoMsg {
        ifi_family: u8,
        pad: u8,
        ifi_type: u16,
        ifi_index: i32,
        ifi_flags: u32,
        ifi_change: u32,
    }

    #[repr(C)]
    struct IfStatsMsg {
        family: u8,
        pad1: u8,
        pad2: u16,
        ifindex: u32,
        filter_mask: u32,
    }

    #[repr(C)]
    struct RtAttr {
        rta_len: u16,
        rta_type: u16,
    }

    pub struct NetnsLinkStats {
        fd: RawFd,
        seq: u32,
        buf: Vec<u8>,
        ifnames: BTreeMap<u32, String>,
        use_getstats: bool,
    }

    impl Drop for NetnsLinkStats {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    unsafe impl Send for NetnsLinkStats {}

    impl NetnsLinkStats {
        /// Must be called on the helper thread AFTER `setns(CLONE_NEWNET)`.
        pub fn open_in_current_netns() -> Result<Self, String> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "netlink socket failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 200_000,
            };
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &tv as *const _ as *const _,
                    std::mem::size_of::<libc::timeval>() as _,
                )
            };
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as _;
            let rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(format!("netlink bind failed: {err}"));
            }
            let mut st = Self {
                fd,
                seq: 0,
                buf: vec![0u8; 32768],
                ifnames: BTreeMap::new(),
                use_getstats: true,
            };
            let _ = st.refresh_ifnames();
            Ok(st)
        }

        fn refresh_ifnames(&mut self) -> Result<LinkBytesMap, String> {
            let (out, names) = self.dump_getlink()?;
            if !names.is_empty() {
                self.ifnames = names;
            }
            Ok(out)
        }

        /// Queries the byte and packet counters of all links inside the bound netns.
        pub fn dump_bytes(&mut self) -> Result<LinkBytesMap, String> {
            if self.use_getstats {
                match self.dump_getstats() {
                    Ok((out, unknown_idx)) => {
                        // A link created since the names were read is not in `out`. The
                        // `RTM_GETLINK` dump that learns its name has every link's counters.
                        if unknown_idx {
                            if let Ok(links) = self.refresh_ifnames() {
                                return Ok(links);
                            }
                        }
                        return Ok(out);
                    }
                    Err(err)
                        if err.contains("EOPNOTSUPP")
                            || err.contains("errno=-95")
                            || err.contains("errno=-22") =>
                    {
                        self.use_getstats = false;
                    }
                    Err(err) => return Err(err),
                }
            }
            self.refresh_ifnames()
        }

        fn dump_getstats(&mut self) -> Result<(LinkBytesMap, bool), String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            #[repr(C)]
            struct Req {
                hdr: NlMsgHdr,
                msg: IfStatsMsg,
            }
            let req = Req {
                hdr: NlMsgHdr {
                    nlmsg_len: std::mem::size_of::<Req>() as u32,
                    nlmsg_type: RTM_GETSTATS,
                    nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                    nlmsg_seq: target_seq,
                    nlmsg_pid: 0,
                },
                msg: IfStatsMsg {
                    family: libc::AF_UNSPEC as u8,
                    pad1: 0,
                    pad2: 0,
                    ifindex: 0,
                    filter_mask: FILTER_MASK_LINK_64,
                },
            };
            let sent = unsafe {
                libc::send(
                    self.fd,
                    &req as *const _ as *const libc::c_void,
                    std::mem::size_of::<Req>(),
                    0,
                )
            };
            if sent < 0 {
                return Err(format!(
                    "netlink RTM_GETSTATS send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut out = BTreeMap::new();
            let mut unknown_idx = false;
            for _ in 0..MAX_DUMP_FRAMES {
                let n = unsafe {
                    libc::recv(
                        self.fd,
                        self.buf.as_mut_ptr() as *mut libc::c_void,
                        self.buf.len(),
                        0,
                    )
                };
                if n <= 0 {
                    return Err(format!(
                        "netlink RTM_GETSTATS recv timeout/error: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let (done, saw_unknown) = parse_stats_frame(
                    &self.buf[..n as usize],
                    target_seq,
                    &self.ifnames,
                    &mut out,
                )?;
                unknown_idx |= saw_unknown;
                if done {
                    return Ok((out, unknown_idx));
                }
            }
            Err("netlink RTM_GETSTATS exceeded max frames".to_string())
        }

        fn dump_getlink(&mut self) -> Result<(LinkBytesMap, BTreeMap<u32, String>), String> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let target_seq = self.seq;
            #[repr(C)]
            struct Req {
                hdr: NlMsgHdr,
                msg: IfInfoMsg,
            }
            let req = Req {
                hdr: NlMsgHdr {
                    nlmsg_len: std::mem::size_of::<Req>() as u32,
                    nlmsg_type: RTM_GETLINK,
                    nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                    nlmsg_seq: target_seq,
                    nlmsg_pid: 0,
                },
                msg: IfInfoMsg {
                    ifi_family: libc::AF_UNSPEC as u8,
                    pad: 0,
                    ifi_type: 0,
                    ifi_index: 0,
                    ifi_flags: 0,
                    ifi_change: 0,
                },
            };
            let sent = unsafe {
                libc::send(
                    self.fd,
                    &req as *const _ as *const libc::c_void,
                    std::mem::size_of::<Req>(),
                    0,
                )
            };
            if sent < 0 {
                return Err(format!(
                    "netlink send failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let mut out = BTreeMap::new();
            let mut names = BTreeMap::new();
            for _ in 0..MAX_DUMP_FRAMES {
                let n = unsafe {
                    libc::recv(
                        self.fd,
                        self.buf.as_mut_ptr() as *mut libc::c_void,
                        self.buf.len(),
                        0,
                    )
                };
                if n <= 0 {
                    return Err(format!(
                        "netlink recv timeout/error: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut offset = 0usize;
                let total = n as usize;
                let mut done = false;
                while offset + std::mem::size_of::<NlMsgHdr>() <= total {
                    let hdr = unsafe {
                        std::ptr::read_unaligned(self.buf.as_ptr().add(offset) as *const NlMsgHdr)
                    };
                    let msg_len = hdr.nlmsg_len as usize;
                    if msg_len < std::mem::size_of::<NlMsgHdr>() || offset + msg_len > total {
                        break;
                    }
                    if hdr.nlmsg_seq == target_seq {
                        if (hdr.nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
                            return Err("netlink RTM_GETLINK dump interrupted".to_string());
                        }
                        if hdr.nlmsg_type == NLMSG_DONE {
                            done = true;
                            break;
                        }
                        if hdr.nlmsg_type == NLMSG_ERROR {
                            return Err("netlink RTM_GETLINK returned NLMSG_ERROR".to_string());
                        }
                        if hdr.nlmsg_type == RTM_NEWLINK {
                            let ifinfo_off = offset + std::mem::size_of::<NlMsgHdr>();
                            let attr_start = ifinfo_off + std::mem::size_of::<IfInfoMsg>();
                            let msg_end = offset + msg_len;
                            if attr_start <= msg_end {
                                let ifi = unsafe {
                                    std::ptr::read_unaligned(
                                        self.buf.as_ptr().add(ifinfo_off) as *const IfInfoMsg
                                    )
                                };
                                let mut aoff = attr_start;
                                let mut name: Option<String> = None;
                                let mut counters: Option<LinkCounters> = None;
                                while aoff + std::mem::size_of::<RtAttr>() <= msg_end {
                                    let rta = unsafe {
                                        std::ptr::read_unaligned(
                                            self.buf.as_ptr().add(aoff) as *const RtAttr
                                        )
                                    };
                                    let rlen = rta.rta_len as usize;
                                    if rlen < std::mem::size_of::<RtAttr>() || aoff + rlen > msg_end
                                    {
                                        break;
                                    }
                                    let val_off = aoff + std::mem::size_of::<RtAttr>();
                                    let val_len = rlen - std::mem::size_of::<RtAttr>();
                                    match rta.rta_type {
                                        IFLA_IFNAME if val_len > 0 => {
                                            let slice = &self.buf[val_off..val_off + val_len];
                                            if let Ok(cs) = CStr::from_bytes_until_nul(slice) {
                                                name = cs.to_str().ok().map(|s| s.to_string());
                                            }
                                        }
                                        IFLA_STATS64 if val_len >= 32 => {
                                            counters = Some(parse_link_stats64(
                                                &self.buf[val_off..val_off + val_len],
                                            ));
                                        }
                                        _ => {}
                                    }
                                    aoff += (rlen + 3) & !3;
                                }
                                if let Some(ref n_s) = name {
                                    if ifi.ifi_index > 0 {
                                        names.insert(ifi.ifi_index as u32, n_s.clone());
                                    }
                                }
                                if let (Some(n_s), Some(c)) = (name, counters) {
                                    out.insert(n_s, c);
                                }
                            }
                        }
                    }
                    offset += (msg_len + 3) & !3;
                }
                if done {
                    return Ok((out, names));
                }
            }
            Err("netlink RTM_GETLINK exceeded max frames".to_string())
        }
    }

    /// Reads the counters from a `rtnl_link_stats64` value of at least 32 bytes, as carried by
    /// both `IFLA_STATS64` and `IFLA_STATS_LINK_64`.
    fn parse_link_stats64(val: &[u8]) -> LinkCounters {
        let field = |off: usize| u64::from_ne_bytes(val[off..off + 8].try_into().unwrap());
        LinkCounters {
            rx_bytes: field(LINK_STATS64_RX_BYTES_OFFSET),
            tx_bytes: field(LINK_STATS64_TX_BYTES_OFFSET),
            rx_packets: field(LINK_STATS64_RX_PACKETS_OFFSET),
            tx_packets: field(LINK_STATS64_TX_PACKETS_OFFSET),
        }
    }

    pub(crate) fn parse_stats_frame(
        frame: &[u8],
        target_seq: u32,
        ifnames: &BTreeMap<u32, String>,
        out: &mut LinkBytesMap,
    ) -> Result<(bool, bool), String> {
        let mut offset = 0usize;
        let total = frame.len();
        let mut unknown_idx = false;
        while offset + std::mem::size_of::<NlMsgHdr>() <= total {
            let hdr =
                unsafe { std::ptr::read_unaligned(frame.as_ptr().add(offset) as *const NlMsgHdr) };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < std::mem::size_of::<NlMsgHdr>() || offset + msg_len > total {
                return Err("truncated netlink stats frame".to_string());
            }
            if hdr.nlmsg_seq == target_seq {
                if (hdr.nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
                    return Err("netlink RTM_GETSTATS dump interrupted".to_string());
                }
                if hdr.nlmsg_type == NLMSG_DONE {
                    return Ok((true, unknown_idx));
                }
                if hdr.nlmsg_type == NLMSG_ERROR {
                    let errno = if msg_len >= 20 {
                        i32::from_ne_bytes(frame[offset + 16..offset + 20].try_into().unwrap())
                    } else {
                        -1
                    };
                    return Err(format!("netlink RTM_GETSTATS NLMSG_ERROR errno={errno}"));
                }
                if hdr.nlmsg_type == RTM_NEWSTATS {
                    let st_off = offset + std::mem::size_of::<NlMsgHdr>();
                    let attr_start = st_off + std::mem::size_of::<IfStatsMsg>();
                    let msg_end = offset + msg_len;
                    if attr_start <= msg_end {
                        let ism = unsafe {
                            std::ptr::read_unaligned(frame.as_ptr().add(st_off) as *const IfStatsMsg)
                        };
                        let mut aoff = attr_start;
                        while aoff + std::mem::size_of::<RtAttr>() <= msg_end {
                            let rta = unsafe {
                                std::ptr::read_unaligned(frame.as_ptr().add(aoff) as *const RtAttr)
                            };
                            let rlen = rta.rta_len as usize;
                            if rlen < std::mem::size_of::<RtAttr>() || aoff + rlen > msg_end {
                                break;
                            }
                            let val_off = aoff + std::mem::size_of::<RtAttr>();
                            let val_len = rlen - std::mem::size_of::<RtAttr>();
                            if rta.rta_type == IFLA_STATS_LINK_64 && val_len >= 32 {
                                let counters =
                                    parse_link_stats64(&frame[val_off..val_off + val_len]);
                                if let Some(name) = ifnames.get(&ism.ifindex) {
                                    out.insert(name.clone(), counters);
                                } else {
                                    unknown_idx = true;
                                }
                            }
                            aoff += (rlen + 3) & !3;
                        }
                    }
                }
            }
            offset += (msg_len + 3) & !3;
        }
        Ok((false, unknown_idx))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Needs no privileges: reads the links of the namespace the test runs in.
        #[test]
        fn a_link_without_a_cached_name_is_in_the_first_snapshot() {
            let mut stats = NetnsLinkStats::open_in_current_netns().unwrap();
            // As for a link created after the names were read.
            stats.ifnames.clear();
            assert!(stats.dump_bytes().unwrap().contains_key("lo"));
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub mod imp {
    use super::*;
    pub struct NetnsLinkStats;
    impl NetnsLinkStats {
        pub fn open_in_current_netns() -> Result<Self, String> {
            Ok(Self)
        }
        pub fn dump_bytes(&mut self) -> Result<LinkBytesMap, String> {
            Ok(BTreeMap::new())
        }
    }
}

pub use imp::NetnsLinkStats;

/// Non-blocking wrapper around `NetnsLinkStats` executing dumps on a dedicated OS thread
/// so Tokio's `current_thread` reactor never blocks on `SO_RCVTIMEO`.
pub struct AsyncNetnsLinkStats {
    trigger_tx: std::sync::mpsc::SyncSender<()>,
    latest: std::sync::Arc<std::sync::Mutex<(LinkBytesMap, i64)>>,
}

impl AsyncNetnsLinkStats {
    pub fn spawn(mut stats: NetnsLinkStats) -> Self {
        Self::spawn_with(move || stats.dump_bytes())
    }

    pub fn spawn_with<F>(mut dump_fn: F) -> Self
    where
        F: FnMut() -> Result<LinkBytesMap, String> + Send + 'static,
    {
        let (trigger_tx, trigger_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let latest = std::sync::Arc::new(std::sync::Mutex::new((BTreeMap::new(), 0i64)));
        let latest_bg = std::sync::Arc::clone(&latest);
        std::thread::Builder::new()
            .name("veer-nl-stats".to_string())
            .spawn(move || {
                while trigger_rx.recv().is_ok() {
                    // Stamped before the read, so the counters are never older than `ts_ns`.
                    let ts_ns = crate::clock::mono_raw_ns();
                    if let Ok(map) = dump_fn() {
                        if let Ok(mut guard) = latest_bg.lock() {
                            *guard = (map, ts_ns);
                        }
                    }
                }
            })
            .expect("failed to spawn netlink stats thread");
        Self { trigger_tx, latest }
    }

    /// Requests a background refresh without blocking (coalesces if a refresh is already queued).
    pub fn trigger(&self) {
        let _ = self.trigger_tx.try_send(());
    }

    /// Returns the most recent completed link counter snapshot.
    pub fn latest(&self) -> LinkBytesMap {
        self.latest.lock().map(|g| g.0.clone()).unwrap_or_default()
    }

    /// Returns the most recent completed link counter snapshot and the monotonic time
    /// just before it was read.
    pub fn latest_with_ts(&self) -> (LinkBytesMap, i64) {
        self.latest.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn stats_frame_yields_all_four_counters() {
        // One RTM_NEWSTATS (92) message for ifindex 7 carrying IFLA_STATS_LINK_64 (1), whose
        // value starts with rx_packets, tx_packets, rx_bytes and tx_bytes.
        let mut attr = Vec::new();
        attr.extend_from_slice(&36u16.to_ne_bytes());
        attr.extend_from_slice(&1u16.to_ne_bytes());
        for counter in [11u64, 22, 3_300, 4_400] {
            attr.extend_from_slice(&counter.to_ne_bytes());
        }
        let mut frame = Vec::new();
        frame.extend_from_slice(&(16 + 12 + attr.len() as u32).to_ne_bytes());
        frame.extend_from_slice(&92u16.to_ne_bytes());
        frame.extend_from_slice(&0u16.to_ne_bytes()); // flags
        frame.extend_from_slice(&5u32.to_ne_bytes()); // seq
        frame.extend_from_slice(&0u32.to_ne_bytes()); // pid
        frame.extend_from_slice(&[0; 4]); // family and padding
        frame.extend_from_slice(&7u32.to_ne_bytes()); // ifindex
        frame.extend_from_slice(&1u32.to_ne_bytes()); // filter_mask
        frame.extend_from_slice(&attr);

        // An index with no cached name is reported and left out, for `dump_bytes` to resolve.
        let mut unnamed = LinkBytesMap::new();
        let flags = imp::parse_stats_frame(&frame, 5, &BTreeMap::new(), &mut unnamed).unwrap();
        assert_eq!((flags, unnamed.len()), ((false, true), 0));

        let names = BTreeMap::from([(7, "wg-test".to_string())]);
        let mut out = LinkBytesMap::new();
        imp::parse_stats_frame(&frame, 5, &names, &mut out).unwrap();
        assert_eq!(
            out.get("wg-test"),
            Some(&LinkCounters {
                rx_packets: 11,
                tx_packets: 22,
                rx_bytes: 3_300,
                tx_bytes: 4_400,
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn async_netlink_stats_triggers_and_updates_snapshot() {
        let mut count = 0u64;
        let async_stats = AsyncNetnsLinkStats::spawn_with(move || {
            count += 1;
            let mut m = BTreeMap::new();
            let c = LinkCounters {
                rx_bytes: count * 100,
                tx_bytes: count * 200,
                ..Default::default()
            };
            m.insert("wg-sjc".to_string(), c);
            Ok(m)
        });
        // The stamp is taken before the read, so it lies between here and the check. Reading the
        // clock first also starts the stub clock off Linux, which counts from its first reading.
        let t0 = crate::clock::mono_raw_ns();
        async_stats.trigger();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let (snap, ts_ns) = async_stats.latest_with_ts();
            if let Some(&c) = snap.get("wg-sjc") {
                assert_eq!((c.rx_bytes, c.tx_bytes), (100, 200));
                assert!((t0..=crate::clock::mono_raw_ns()).contains(&ts_ns));
                assert_eq!(async_stats.latest().get("wg-sjc"), Some(&c));
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out waiting for async netlink stats snapshot");
    }
}
