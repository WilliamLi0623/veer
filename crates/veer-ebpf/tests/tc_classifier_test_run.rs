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
        get_config_u32, read_color_stats, run_skb_test_run, set_config_u32, sync_feature_flags,
        sync_sid_prefixes, sync_sid_prefixes_within, SID_PREFIXES_READY_BIT,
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

    fn bpftool(args: &[&str]) -> String {
        let bin = std::env::var("BPFTOOL").unwrap_or_else(|_| "bpftool".to_string());
        let out = Command::new(&bin)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("cannot run {bin}: {e}"));
        assert!(
            out.status.success(),
            "{bin} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// `bpftool` key bytes of a `/32` in `blocked_sid_prefixes`: the first two hextets, then
    /// `tail` as the last address byte, which a masked key has as zero.
    fn key32(a: u16, b: u16, tail: u8) -> Vec<String> {
        let mut bytes = vec![32u8, 0, 0, 0];
        bytes.extend_from_slice(&a.to_be_bytes());
        bytes.extend_from_slice(&b.to_be_bytes());
        bytes.extend_from_slice(&[0; 11]);
        bytes.push(tail);
        bytes.iter().map(|x| x.to_string()).collect()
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
            // The guard exists before anything can fail, so a failed load leaves no directory.
            let mut fx = Self {
                prog: PathBuf::new(),
                dir,
            };
            bpftool(&[
                "prog",
                "loadall",
                path(&objs.join("te_tc_classifier.bpf.o")),
                path(&fx.dir.join("prog")),
                "pinmaps",
                path(&fx.dir.join("maps")),
            ]);
            // The pin is named after the function; older libbpf cut it to the 15-byte kernel name.
            fx.prog = std::fs::read_dir(fx.dir.join("prog"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("te_tc_classify"))
                })
                .expect("the classifier program is pinned");
            fx
        }

        /// Writes an entry of the prefix map the way an operator would with `bpftool`.
        fn put(&self, key: &[String], value: u8) {
            let map = format!("{}/blocked_sid_prefixes", self.maps());
            let value = value.to_string();
            let mut args = vec!["map", "update", "pinned", &map, "key"];
            args.extend(key.iter().map(String::as_str));
            args.extend(["value", &value, "0", "0", "0"]);
            bpftool(&args);
        }

        /// The first value byte of an entry, or `None` if this exact key is not in the map.
        fn value(&self, key: &[String]) -> Option<u8> {
            let map = format!("{}/blocked_sid_prefixes", self.maps());
            let dump: String = bpftool(&["-j", "map", "dump", "pinned", &map])
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let bytes: Vec<String> = key
                .iter()
                .map(|x| format!("\"0x{:02x}\"", x.parse::<u8>().unwrap()))
                .collect();
            let needle = format!("\"key\":[{}],\"value\":[\"0x", bytes.join(","));
            let at = dump.find(&needle)? + needle.len();
            u8::from_str_radix(&dump[at..at + 2], 16).ok()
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
        // The rule bits of a fresh map are zero, and the prefix sync does not touch them.
        assert_eq!(
            get_config_u32(&fx.maps(), 3).unwrap(),
            SID_PREFIXES_READY_BIT
        );
    }

    /// A sync of the set the map already holds is what every `veerd` start does.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn sync_of_an_unchanged_set_keeps_the_filter_and_repairs_a_missing_ready_bit() {
        let fx = Fixture::new("same");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        // Mark the entries: a rewrite would put the value back to 1.
        let (usid, full) = (key32(0xfd7e, 0x7e00, 0), key32(0xfd7e, 0x7e0f, 0));
        assert_eq!((fx.value(&usid), fx.value(&full)), (Some(1), Some(1)));
        fx.put(&usid, 7);
        fx.put(&full, 7);
        // Same set, other order and a duplicate.
        let again = vec![
            prefix("fd7e:7e0f::"),
            prefix("fd7e:7e00::"),
            prefix("fd7e:7e0f::"),
        ];
        assert_eq!(sync_sid_prefixes(&fx.maps(), &again).unwrap(), 2);
        assert_eq!((fx.value(&usid), fx.value(&full)), (Some(7), Some(7)));
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);

        // A sync that died before its last step: entries complete, ready bit clear. The rule
        // bits are not this function's to change.
        set_config_u32(&fx.maps(), 3, 0x5).unwrap();
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), SHOT);
        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);
        assert_eq!(
            get_config_u32(&fx.maps(), 3).unwrap(),
            0x5 | SID_PREFIXES_READY_BIT
        );
        assert_eq!((fx.value(&usid), fx.value(&full)), (Some(7), Some(7)));
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
    }

    /// A key written with `bpftool` keeps its host bits. It is the configured prefix under another
    /// spelling: the sync must not add the masked key and then delete the entry through the old one.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn a_hand_written_key_with_host_bits_is_the_prefix_it_spells() {
        let fx = Fixture::new("alias");
        fx.put(&key32(0xfd7e, 0x7e00, 9), 7);
        fx.put(&key32(0xfd7e, 0x7e0f, 0), 7);
        set_config_u32(&fx.maps(), 3, 0x7 | SID_PREFIXES_READY_BIT).unwrap();
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);
        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);
        assert_eq!(
            fx.verdict(&tenant6(IN_USID)),
            SHOT,
            "the entry is still there"
        );
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        // And it goes when the prefix is no longer configured.
        let next = vec![prefix("fd7e:7e0f::"), prefix("fd00:aaaa::")];
        assert_eq!(sync_sid_prefixes(&fx.maps(), &next).unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), SHOT);
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn sync_of_a_changed_set_adds_and_removes_prefixes() {
        let fx = Fixture::new("change");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        let usid = key32(0xfd7e, 0x7e00, 0);
        fx.put(&usid, 7);
        let next = vec![prefix("fd7e:7e00::"), prefix("fd00:aaaa::")];
        assert_eq!(sync_sid_prefixes(&fx.maps(), &next).unwrap(), 2);
        assert_eq!(fx.value(&usid), Some(7), "a kept prefix is not rewritten");
        assert_eq!(fx.value(&key32(0xfd7e, 0x7e0f, 0)), None);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT, "kept");
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), SHOT, "added");
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), OK, "removed");
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);

        // From a map that was never committed: stale entries go, missing ones come, the bit last.
        set_config_u32(&fx.maps(), 3, 0).unwrap();
        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);
        assert_eq!(
            fx.value(&usid),
            Some(7),
            "a kept prefix is not rewritten here either"
        );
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

    /// A reload swaps the pins under a writer; the lock does not stop a loader. A sync that has
    /// taken the lock on a directory that is then replaced must not write, and one that finds a
    /// pin missing must fail before it touches the other map.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn a_sync_refuses_pins_that_are_not_all_there() {
        let fx = Fixture::new("pins");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        let cfg = format!("{}/config_map", fx.maps());
        let aside = format!("{}/config_map_aside", fx.maps());
        std::fs::rename(&cfg, &aside).unwrap();
        let next = [prefix("fd00:aaaa::")];
        assert!(sync_sid_prefixes(&fx.maps(), &next).is_err());
        assert!(sync_feature_flags(&fx.maps()).is_err());
        std::fs::rename(&aside, &cfg).unwrap();
        // Nothing was written to the prefix map meanwhile.
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), OK);
        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);
    }

    /// Writers exclude each other through the pin directory, and a writer that cannot get the
    /// lock gives up with an error instead of hanging its caller.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn a_sync_waits_for_the_lock_on_the_pin_directory_and_then_gives_up() {
        let fx = Fixture::new("lock");
        let dir = std::fs::File::open(fx.maps()).unwrap();
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) }, 0);

        // Held for 300 ms: the sync waits and then runs.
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

        // Held for good: both syncs return an error and change nothing.
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) }, 0);
        let started = std::time::Instant::now();
        let err = sync_sid_prefixes(&fx.maps(), &[prefix("fd00:aaaa::")]).unwrap_err();
        assert!(err.contains("locked by another writer"), "{err}");
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert!(started.elapsed() < Duration::from_secs(5));
        // The daemon's bound: it gives up within its own, much shorter, wait.
        let started = std::time::Instant::now();
        let wait = Duration::from_millis(2);
        assert!(sync_sid_prefixes_within(&fx.maps(), &defaults(), wait).is_err());
        assert!(started.elapsed() < Duration::from_millis(500));
        // A wait too long for the clock is no deadline, not a panic.
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_UN) }, 0);
        assert_eq!(
            sync_sid_prefixes_within(&fx.maps(), &defaults(), Duration::MAX).unwrap(),
            2
        );
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) }, 0);
        assert!(get_config_u32(&fx.maps(), 4).is_err(), "no such index");
        assert!(sync_feature_flags(&fx.maps()).is_err());
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), OK);
    }
}
