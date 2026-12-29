// SPDX-License-Identifier: MIT OR Apache-2.0
//! The tenant SRv6 ingress filter of the production `te_tc_classifier.bpf.o`, driven the way
//! `veerd` and `veerctl ebpf` drive it: maps pinned on a real bpffs, `sync_sid_prefixes` and
//! `sync_feature_flags` from this crate, and verdicts read with `BPF_PROG_TEST_RUN`.
//!
//! The frame builders are tested on every OS. The kernel cases exist on Linux only and are
//! `#[ignore]`d: they need root, bpffs, `bpftool` and the built object, and CI runs them with
//!
//! ```sh
//! make -C ebpf te_tc_classifier.bpf.o
//! sudo env VEER_BPF_DIR="$PWD/ebpf" <test binary> --ignored
//! ```
//!
//! `BPFTOOL` overrides the `bpftool` binary. A missing prerequisite fails the case.
//!
//! What a test run cannot show: what the kernel does to a frame before the hook (VLAN untagging,
//! GRO, a nonlinear skb); the netns suites cover real traffic.

use std::net::Ipv6Addr;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// Ethernet + IPv6 + `l4`.
fn ipv6_frame(dst: Ipv6Addr, next_header: u8, hop_limit: u8, l4: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0x0b, 0x02, 0, 0, 0, 0, 0x0a];
    f.extend_from_slice(&ETH_P_IPV6.to_be_bytes());
    let mut ip = [0u8; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    ip[6] = next_header;
    ip[7] = hop_limit;
    ip[8..24].copy_from_slice(&"2001:db8:aaaa::1".parse::<Ipv6Addr>().unwrap().octets());
    ip[24..40].copy_from_slice(&dst.octets());
    f.extend_from_slice(&ip);
    f.extend_from_slice(l4);
    f
}

fn udp(dst_port: u16) -> Vec<u8> {
    let mut s = vec![0u8; 8 + 16];
    s[0..2].copy_from_slice(&40000u16.to_be_bytes());
    s[2..4].copy_from_slice(&dst_port.to_be_bytes());
    s[4..6].copy_from_slice(&24u16.to_be_bytes());
    s
}

/// A tenant UDP datagram to `dst`.
fn tenant6(dst: &str) -> Vec<u8> {
    ipv6_frame(dst.parse().unwrap(), UDP, 64, &udp(4000))
}

/// A neighbor solicitation to a solicited-node multicast address.
fn neighbor_solicitation() -> Vec<u8> {
    let mut icmp = vec![0u8; 24];
    icmp[0] = 135;
    ipv6_frame("ff02::1:ff00:1".parse().unwrap(), ICMPV6, 255, &icmp)
}

/// Ethernet + IPv4 (no options) + UDP.
fn tenant4(dst_port: u16) -> Vec<u8> {
    let l4 = udp(dst_port);
    let mut f = vec![0x02, 0, 0, 0, 0, 0x0b, 0x02, 0, 0, 0, 0, 0x0a];
    f.extend_from_slice(&ETH_P_IP.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = UDP;
    ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
    ip[16..20].copy_from_slice(&[198, 51, 100, 1]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&l4);
    f
}

#[test]
fn frames_have_the_layout_the_classifier_parses() {
    let f = tenant6("fd7e:7e00:1::1");
    assert_eq!(f.len(), 14 + 40 + 24);
    assert_eq!(&f[12..14], &[0x86, 0xdd]);
    assert_eq!(f[14 + 6], UDP);
    assert_eq!(&f[14 + 24..14 + 28], &[0xfd, 0x7e, 0x7e, 0x00]);
    let ns = neighbor_solicitation();
    assert_eq!(
        (ns[14 + 6], ns[14 + 7], ns[14 + 24], ns[14 + 40]),
        (ICMPV6, 255, 0xff, 135)
    );
    let v4 = tenant4(4000);
    assert_eq!((v4[14], v4[14 + 9]), (0x45, UDP));
    assert_eq!(&v4[14 + 20 + 2..14 + 20 + 4], &4000u16.to_be_bytes());
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::io::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;
    use veer_ebpf::{
        read_color_stats, run_skb_test_run, set_config_u32, sync_feature_flags, sync_sid_prefixes,
        SID_PREFIXES_READY_BIT,
    };

    const OK: u32 = 0;
    const SHOT: u32 = 2;
    /// Inside `fd7e:7e00::/32`, the default uSID block.
    const IN_USID: &str = "fd7e:7e00:1::1";
    /// Inside `fd7e:7e0f::/32`, the default full-SID block.
    const IN_FULL: &str = "fd7e:7e0f:1::1";
    /// Inside `fd00:aaaa::/32`, a Flex-Algo style prefix that no default covers.
    const IN_FLEX: &str = "fd00:aaaa:1::1";
    const OUTSIDE: &str = "2001:db8::1";

    fn prefix(p: &str) -> (Ipv6Addr, u8) {
        (p.parse().unwrap(), 32)
    }

    fn defaults() -> Vec<(Ipv6Addr, u8)> {
        vec![prefix("fd7e:7e00::"), prefix("fd7e:7e0f::")]
    }

    /// The freshly loaded production object with its own pinned maps.
    struct Fixture {
        dir: PathBuf,
        prog: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn path(p: &Path) -> &str {
        p.to_str().expect("utf-8 path")
    }

    impl Fixture {
        fn new(case: &str) -> Self {
            let objs = PathBuf::from(
                std::env::var("VEER_BPF_DIR")
                    .expect("set VEER_BPF_DIR to the built ebpf/ directory"),
            );
            // bpffs rejects '.' in names.
            let dir = PathBuf::from(format!(
                "/sys/fs/bpf/veer_ci_tc_{}_{case}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
            let bin = std::env::var("BPFTOOL").unwrap_or_else(|_| "bpftool".to_string());
            let out = Command::new(&bin)
                .args([
                    "prog",
                    "loadall",
                    path(&objs.join("te_tc_classifier.bpf.o")),
                    path(&dir.join("prog")),
                    "pinmaps",
                    path(&dir.join("maps")),
                ])
                .output()
                .unwrap_or_else(|e| panic!("cannot run {bin}: {e}"));
            assert!(
                out.status.success(),
                "{bin} prog loadall: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            // The pin is named after the function; older libbpf cut it to the 15-byte kernel name.
            let prog = std::fs::read_dir(dir.join("prog"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("te_tc_classify"))
                })
                .expect("the classifier program is pinned");
            Self { dir, prog }
        }

        fn maps(&self) -> String {
            path(&self.dir.join("maps")).to_string()
        }

        fn verdict(&self, pkt: &[u8]) -> u32 {
            run_skb_test_run(path(&self.prog), pkt, None, pkt.len() + 128)
                .unwrap()
                .retval
        }

        fn security_drops(&self) -> u64 {
            read_color_stats(&self.maps())
                .unwrap()
                .security_drops
                .packets
        }
    }

    /// The filter is closed until the first sync, which must succeed on a real bpffs: the lock it
    /// takes cannot be a regular file there.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn first_sync_on_bpffs_opens_the_filter_for_destinations_outside_the_prefixes() {
        let fx = Fixture::new("first");
        assert_eq!(
            fx.verdict(&tenant6(OUTSIDE)),
            SHOT,
            "closed before the first sync"
        );
        assert_eq!(
            fx.verdict(&neighbor_solicitation()),
            OK,
            "NDP passes while closed"
        );
        assert_eq!(
            fx.verdict(&tenant4(4000)),
            OK,
            "IPv4 is not held by the SID filter"
        );
        assert_eq!(fx.security_drops(), 1);

        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
        assert_eq!(
            fx.verdict(&tenant6(IN_FLEX)),
            OK,
            "not configured, so not a SID block"
        );
        assert_eq!(fx.verdict(&neighbor_solicitation()), OK);
        assert_eq!(fx.security_drops(), 3);
        // bpffs holds pins only: the sync left nothing else behind.
        let mut names: Vec<String> = std::fs::read_dir(fx.maps())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.retain(|n| n.ends_with("lock"));
        assert!(names.is_empty(), "{names:?}");
    }

    /// A sync of the set the map already holds is what every `veerd` start does.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn sync_of_an_unchanged_set_keeps_the_filter_and_repairs_a_missing_ready_bit() {
        let fx = Fixture::new("same");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        // Same set, other order and a duplicate.
        let again = vec![
            prefix("fd7e:7e0f::"),
            prefix("fd7e:7e00::"),
            prefix("fd7e:7e0f::"),
        ];
        assert_eq!(sync_sid_prefixes(&fx.maps(), &again).unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);

        // A sync that died before its last step: entries complete, ready bit clear.
        set_config_u32(&fx.maps(), 3, 0x7).unwrap();
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), SHOT);
        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
        // The repair kept the rule bits it found.
        assert_eq!(
            sync_feature_flags(&fx.maps()).unwrap(),
            0x7 | SID_PREFIXES_READY_BIT
        );
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn sync_of_a_changed_set_adds_and_removes_prefixes() {
        let fx = Fixture::new("change");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        let next = vec![prefix("fd7e:7e00::"), prefix("fd00:aaaa::")];
        assert_eq!(sync_sid_prefixes(&fx.maps(), &next).unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT, "kept");
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), SHOT, "added");
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), OK, "removed");
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);

        // From a map that was never committed: stale entries go, the bit comes last.
        set_config_u32(&fx.maps(), 3, 0).unwrap();
        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);

        // More prefixes than the 64 entries of the map are refused before anything is written.
        let many: Vec<(Ipv6Addr, u8)> = (0..65u16)
            .map(|i| (Ipv6Addr::new(0xfd00, i, 0, 0, 0, 0, 0, 0), 32))
            .collect();
        assert!(sync_sid_prefixes(&fx.maps(), &many).is_err());
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
        // A full map whose union with the new set does not fit is replaced, not grown.
        sync_sid_prefixes(&fx.maps(), &many[..64]).unwrap();
        let other: Vec<(Ipv6Addr, u8)> = (0..64u16)
            .map(|i| (Ipv6Addr::new(0xfd01, i, 0, 0, 0, 0, 0, 0), 32))
            .collect();
        assert_eq!(sync_sid_prefixes(&fx.maps(), &other).unwrap(), 64);
        assert_eq!(fx.verdict(&tenant6("fd00:3:1::1")), OK);
        assert_eq!(fx.verdict(&tenant6("fd01:3f:1::1")), SHOT);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
    }

    /// A rule update must neither open a filter that was never committed nor close a committed one.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn feature_flag_sync_leaves_the_ready_bit_as_it_found_it() {
        let fx = Fixture::new("flags");
        assert_eq!(sync_feature_flags(&fx.maps()).unwrap(), 0x7);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), SHOT);
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        assert_eq!(
            sync_feature_flags(&fx.maps()).unwrap(),
            0x7 | SID_PREFIXES_READY_BIT
        );
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
    }

    /// Writers in different processes exclude each other through the pin directory.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn a_sync_waits_for_the_lock_on_the_pin_directory() {
        let fx = Fixture::new("lock");
        let dir = std::fs::File::open(fx.maps()).unwrap();
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) }, 0);
        let (tx, rx) = mpsc::channel();
        let maps = fx.maps();
        let worker = std::thread::spawn(move || {
            let done = sync_sid_prefixes(&maps, &defaults());
            tx.send(()).unwrap();
            done
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the sync ran while another holder had the lock"
        );
        assert_eq!(
            fx.verdict(&tenant6(OUTSIDE)),
            SHOT,
            "nothing was written meanwhile"
        );
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_UN) }, 0);
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the sync ends once the lock is free");
        assert_eq!(worker.join().unwrap().unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
    }
}
