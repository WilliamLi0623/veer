use std::collections::BTreeMap;

/// Reads per-interface 64-bit RX/TX byte counters directly from a netlink socket
/// bound INSIDE the target netns (fixes Mythos Stage 1 C4 where `/sys/class/net`
/// ignored `setns(CLONE_NEWNET)` and silently left `residual == capacity`).
#[cfg(target_os = "linux")]
pub mod imp {
    use super::*;
    use std::ffi::CStr;
    use std::os::unix::io::RawFd;

    const NETLINK_ROUTE: libc::c_int = 0;
    const RTM_GETLINK: u16 = 18;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;
    const IFLA_IFNAME: u16 = 3;
    const IFLA_STATS64: u16 = 23;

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
    struct RtAttr {
        rta_len: u16,
        rta_type: u16,
    }

    pub struct NetnsLinkStats {
        fd: RawFd,
        seq: u32,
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
                libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE)
            };
            if fd < 0 {
                return Err(format!(
                    "netlink socket failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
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
            Ok(Self { fd, seq: 0 })
        }

        /// Queries `rx_bytes` and `tx_bytes` for all links inside the bound netns.
        pub fn dump_bytes(&mut self) -> Result<BTreeMap<String, (u64, u64)>, String> {
            self.seq = self.seq.wrapping_add(1).max(1);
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
                    nlmsg_seq: self.seq,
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
            let mut buf = vec![0u8; 32768];
            let mut done = false;
            while !done {
                let n = unsafe {
                    libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                };
                if n < 0 {
                    return Err(format!(
                        "netlink recv failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut offset = 0usize;
                let total = n as usize;
                while offset + std::mem::size_of::<NlMsgHdr>() <= total {
                    let hdr = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const NlMsgHdr)
                    };
                    let msg_len = hdr.nlmsg_len as usize;
                    if msg_len < std::mem::size_of::<NlMsgHdr>() || offset + msg_len > total {
                        break;
                    }
                    if hdr.nlmsg_type == NLMSG_DONE {
                        done = true;
                        break;
                    }
                    if hdr.nlmsg_type == NLMSG_ERROR {
                        return Err("netlink returned NLMSG_ERROR".to_string());
                    }
                    let ifinfo_off = offset + std::mem::size_of::<NlMsgHdr>();
                    let attr_start = ifinfo_off + std::mem::size_of::<IfInfoMsg>();
                    let msg_end = offset + msg_len;
                    if attr_start <= msg_end {
                        let mut aoff = attr_start;
                        let mut name: Option<String> = None;
                        let mut rx_tx: Option<(u64, u64)> = None;
                        while aoff + std::mem::size_of::<RtAttr>() <= msg_end {
                            let rta = unsafe {
                                std::ptr::read_unaligned(buf.as_ptr().add(aoff) as *const RtAttr)
                            };
                            let rlen = rta.rta_len as usize;
                            if rlen < std::mem::size_of::<RtAttr>() || aoff + rlen > msg_end {
                                break;
                            }
                            let val_off = aoff + std::mem::size_of::<RtAttr>();
                            let val_len = rlen - std::mem::size_of::<RtAttr>();
                            match rta.rta_type {
                                IFLA_IFNAME if val_len > 0 => {
                                    let slice = &buf[val_off..val_off + val_len];
                                    if let Ok(cs) = CStr::from_bytes_until_nul(slice) {
                                        name = cs.to_str().ok().map(|s| s.to_string());
                                    }
                                }
                                IFLA_STATS64 if val_len >= 32 => {
                                    // struct rtnl_link_stats64 layout:
                                    // [0..8] rx_packets, [8..16] tx_packets,
                                    // [16..24] rx_bytes, [24..32] tx_bytes
                                    let rx = u64::from_ne_bytes(
                                        buf[val_off + 16..val_off + 24].try_into().unwrap(),
                                    );
                                    let tx = u64::from_ne_bytes(
                                        buf[val_off + 24..val_off + 32].try_into().unwrap(),
                                    );
                                    rx_tx = Some((rx, tx));
                                }
                                _ => {}
                            }
                            aoff += (rlen + 3) & !3;
                        }
                        if let (Some(n), Some(rt)) = (name, rx_tx) {
                            out.insert(n, rt);
                        }
                    }
                    offset += (msg_len + 3) & !3;
                }
            }
            Ok(out)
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
        pub fn dump_bytes(&mut self) -> Result<BTreeMap<String, (u64, u64)>, String> {
            Ok(BTreeMap::new())
        }
    }
}

pub use imp::NetnsLinkStats;
