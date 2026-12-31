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

/// Ethernet + IPv4 + `l4`. `ihl` is in 32-bit words, `frag` is the flags and fragment offset
/// field (`0x2000` = more fragments, low 13 bits = offset in 8-byte units).
fn ipv4_frame(ihl: u8, proto: u8, frag: u16, l4: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0x0b, 0x02, 0, 0, 0, 0, 0x0a];
    f.extend_from_slice(&ETH_P_IP.to_be_bytes());
    let mut ip = vec![0u8; usize::from(ihl) * 4];
    ip[0] = 0x40 | ihl;
    let total = (ip.len() + l4.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[6..8].copy_from_slice(&frag.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
    ip[16..20].copy_from_slice(&[198, 51, 100, 1]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(l4);
    f
}

/// Ethernet + IPv4 (no options) + UDP, one whole datagram.
fn tenant4(dst_port: u16) -> Vec<u8> {
    ipv4_frame(5, UDP, 0, &udp(dst_port))
}

/// `frame` with VLAN tags `(TPID, TCI)` put in band behind the MAC addresses, outermost first.
fn tagged(frame: &[u8], tags: &[(u16, u16)]) -> Vec<u8> {
    let mut f = frame[..12].to_vec();
    for (tpid, tci) in tags {
        f.extend_from_slice(&tpid.to_be_bytes());
        f.extend_from_slice(&tci.to_be_bytes());
    }
    f.extend_from_slice(&frame[12..]);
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
    assert_eq!(&v4[14 + 2..14 + 4], &44u16.to_be_bytes());
    let first = ipv4_frame(6, UDP, 0x2000, &udp(4000));
    assert_eq!(
        (first[14], first[14 + 6], first.len()),
        (0x46, 0x20, 14 + 24 + 24)
    );
    let q = tagged(&v4, &[(0x8100, 0), (0x88a8, 5)]);
    assert_eq!(&q[12..22], &[0x81, 0, 0, 0, 0x88, 0xa8, 0, 5, 0x08, 0]);
    assert_eq!(&q[22..], &v4[14..]);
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
        get_config_u32, read_color_stats, run_skb_test_run, set_config_u32, set_default_color,
        set_flow_rule, sid_filter_in_sync, sync_feature_flags, sync_sid_prefixes,
        sync_sid_prefixes_within, sync_tunnel_policy_within, tunnel_policy_in_sync, SkbTestRunCtx,
        TunnelEnds, SID_PREFIXES_READY_BIT, TUNNELS_BY_END_BIT,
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

        /// The verdict on `pkt` as a GSO packet of 1448-byte segments.
        fn verdict_gso(&self, pkt: &[u8]) -> u32 {
            let ctx = SkbTestRunCtx {
                cb: [0; 5],
                gso_size: 1448,
                gso_segs: 2,
            };
            run_skb_test_run(path(&self.prog), pkt, Some(&ctx), pkt.len() + 128)
                .unwrap()
                .retval
        }

        fn verdict(&self, pkt: &[u8]) -> u32 {
            run_skb_test_run(path(&self.prog), pkt, None, pkt.len() + 128)
                .unwrap()
                .retval
        }

        /// Packets counted as Color 10, Color 20 and unclassified.
        fn colors(&self) -> (u64, u64, u64) {
            let st = read_color_stats(&self.maps()).unwrap();
            (
                st.color10.packets,
                st.color20.packets,
                st.unclassified.packets,
            )
        }

        fn security_drops(&self) -> u64 {
            read_color_stats(&self.maps())
                .unwrap()
                .security_drops
                .packets
        }
    }

    /// Before the first sync the classifier drops what `v0.8.1` drops, the two default blocks. The
    /// sync must succeed on a real bpffs: the lock it takes cannot be a regular file there.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn default_blocks_are_dropped_before_the_first_sync_and_the_configured_ones_after() {
        let fx = Fixture::new("first");
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);
        assert_eq!(fx.verdict(&tenant6(IN_FULL)), SHOT);
        assert_eq!(
            fx.verdict(&tenant6("fd7e:7e01:1::1")),
            OK,
            "next to a default"
        );
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), OK, "not known yet");
        assert_eq!(fx.verdict(&neighbor_solicitation()), OK);
        assert_eq!(fx.verdict(&tenant4(4000)), OK);
        assert_eq!(fx.security_drops(), 2);

        let configured = vec![prefix("fd7e:7e00::"), prefix("fd00:aaaa::")];
        assert!(!sid_filter_in_sync(&fx.maps(), &configured).unwrap());
        assert_eq!(sync_sid_prefixes(&fx.maps(), &configured).unwrap(), 2);
        assert!(sid_filter_in_sync(&fx.maps(), &configured).unwrap());
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
        assert_eq!(fx.verdict(&tenant6(IN_USID)), SHOT);
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), SHOT);
        assert_eq!(
            fx.verdict(&tenant6(IN_FULL)),
            OK,
            "a default that is not configured"
        );
        // The rule bits of a fresh map are zero, and the prefix sync does not touch them.
        assert_eq!(
            get_config_u32(&fx.maps(), 3).unwrap(),
            SID_PREFIXES_READY_BIT
        );

        // What `veerd` looks for on its tick: a set that differs, or a ready bit that an older
        // `veerctl` cleared by writing the rule bits alone.
        assert!(!sid_filter_in_sync(&fx.maps(), &defaults()).unwrap());
        assert!(!sid_filter_in_sync(&fx.maps(), &configured[..1]).unwrap());
        set_config_u32(&fx.maps(), 3, 0x7).unwrap();
        assert!(!sid_filter_in_sync(&fx.maps(), &configured).unwrap());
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

    /// A rule update must neither commit a prefix map that never was nor undo a committed one.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn feature_flag_sync_leaves_the_ready_bit_as_it_found_it() {
        let fx = Fixture::new("flags");
        assert_eq!(sync_feature_flags(&fx.maps()).unwrap(), 0x7);
        assert_eq!(get_config_u32(&fx.maps(), 3).unwrap(), 0x7);
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        assert_eq!(
            sync_feature_flags(&fx.maps()).unwrap(),
            0x7 | SID_PREFIXES_READY_BIT
        );
        assert_eq!(fx.verdict(&tenant6(OUTSIDE)), OK);
    }

    /// A sync that finds a pin missing fails before it touches the other map. (The check for a
    /// pin replaced while a sync runs is unit-tested in the library, on ordinary files.)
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

    /// The kernel takes the outer VLAN tag out of the frame before the hook, so the program never
    /// sees a single tag in band (a test run does not untag; the netns suite sends real tagged
    /// traffic). A tag in the frame is a stacked one, behind which the stack still finds the packet.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn a_vlan_tag_left_in_the_frame_is_dropped() {
        let fx = Fixture::new("vlan");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        for tags in [
            &[(0x8100u16, 0u16)][..],
            &[(0x88a8, 0)],
            &[(0x8100, 0), (0x8100, 0)],
            &[(0x88a8, 100), (0x8100, 5)],
        ] {
            for frame in [
                tenant6(IN_USID),
                tenant6(OUTSIDE),
                tenant4(52010),
                tenant4(4000),
            ] {
                assert_eq!(fx.verdict(&tagged(&frame, tags)), SHOT, "{tags:x?}");
            }
        }
        assert_eq!(fx.security_drops(), 16);
        // Neither do MPLS frames.
        for ethertype in [[0x88, 0x47], [0x88, 0x48]] {
            let mut mpls = tenant4(4000);
            mpls[12..14].copy_from_slice(&ethertype);
            assert_eq!(fx.verdict(&mpls), SHOT);
        }
        // Other non-IP frames still pass untouched: ARP.
        let mut arp = tenant4(4000)[..12].to_vec();
        arp.extend_from_slice(&[0x08, 0x06]);
        arp.extend_from_slice(&[0u8; 28]);
        assert_eq!(fx.verdict(&arp), OK);
        assert_eq!(fx.colors(), (0, 0, 0));
    }

    /// The control ports are closed to tenants also for a first fragment, for a header with
    /// options, and when the UDP header is not there to be checked.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn ipv4_udp_that_cannot_be_checked_against_the_control_ports_is_dropped() {
        let fx = Fixture::new("udp4");
        assert_eq!(fx.verdict(&tenant4(4000)), OK);
        assert_eq!(fx.verdict(&tenant4(52010)), SHOT, "probe port");
        assert_eq!(fx.verdict(&tenant4(52030)), SHOT, "S-BFD port");
        assert_eq!(
            fx.verdict(&ipv4_frame(6, UDP, 0, &udp(52010))),
            SHOT,
            "with options"
        );
        assert_eq!(fx.verdict(&ipv4_frame(6, UDP, 0, &udp(4000))), OK);
        assert_eq!(
            fx.verdict(&ipv4_frame(5, UDP, 0x2000, &udp(52030))),
            SHOT,
            "first fragment"
        );
        assert_eq!(fx.verdict(&ipv4_frame(5, UDP, 0x2000, &udp(4000))), OK);
        // A later fragment has no UDP header; bytes that look like the probe port are payload.
        assert_eq!(
            fx.verdict(&ipv4_frame(5, UDP, 0x0001, &udp(52010))),
            OK,
            "later fragment"
        );
        assert_eq!(fx.security_drops(), 4);

        // Four bytes of UDP header, whole and as a first fragment.
        let short = &udp(52010)[..4];
        assert_eq!(fx.verdict(&ipv4_frame(5, UDP, 0, short)), SHOT);
        assert_eq!(fx.verdict(&ipv4_frame(5, UDP, 0x2000, short)), SHOT);
        assert_eq!(fx.verdict(&ipv4_frame(6, UDP, 0, short)), SHOT);
        // The total length ends before the UDP header; what follows is padding, not a port.
        let mut padded = ipv4_frame(5, UDP, 0, &udp(4000));
        padded[14 + 2..14 + 4].copy_from_slice(&24u16.to_be_bytes());
        assert_eq!(fx.verdict(&padded), SHOT);
        // The total length holds the UDP header, the frame does not.
        let mut cut = ipv4_frame(5, UDP, 0, &udp(4000));
        cut.truncate(14 + 20 + 4);
        assert_eq!(fx.verdict(&cut), SHOT);
        // A frame that ends inside the IPv4 options, whatever the protocol.
        let mut in_options = ipv4_frame(6, 1, 0, &[0u8; 8]);
        in_options.truncate(14 + 22);
        assert_eq!(fx.verdict(&in_options), SHOT);
        // A header that claims fewer than 20 bytes. (A frame that ends inside the IPv4 header
        // cannot be test-run, the kernel refuses it; the netns suite sends one.)
        let mut ihl4 = tenant4(4000);
        ihl4[14] = 0x44;
        assert_eq!(fx.verdict(&ihl4), SHOT);
        assert_eq!(fx.security_drops(), 11);
        // TCP is not held to this: a short TCP header only loses the port rules.
        assert_eq!(fx.verdict(&ipv4_frame(5, 6, 0, &[0u8; 2])), OK);
    }

    /// A port rule colors whole datagrams only, so that the fragments of one datagram cannot
    /// leave on different paths.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn fragments_of_one_datagram_get_one_color() {
        let fx = Fixture::new("frag");
        set_default_color(&fx.maps(), 20).unwrap();
        set_flow_rule(
            &fx.maps(),
            "198.51.100.1".parse().unwrap(),
            UDP,
            4000,
            10,
            1,
        )
        .unwrap();
        set_flow_rule(&fx.maps(), "198.51.100.1".parse().unwrap(), 6, 4000, 10, 2).unwrap();
        sync_feature_flags(&fx.maps()).unwrap();
        let tcp = {
            let mut t = vec![0u8; 20];
            t[2..4].copy_from_slice(&4000u16.to_be_bytes());
            t[12] = 0x50;
            t
        };

        assert_eq!(fx.verdict(&tenant4(4000)), OK);
        assert_eq!(fx.verdict(&ipv4_frame(6, UDP, 0, &udp(4000))), OK);
        assert_eq!(fx.verdict(&ipv4_frame(5, 6, 0, &tcp)), OK);
        assert_eq!(fx.verdict(&ipv4_frame(6, 6, 0, &tcp)), OK);
        assert_eq!(
            fx.colors(),
            (4, 0, 0),
            "whole datagrams follow the port rule"
        );

        assert_eq!(fx.verdict(&ipv4_frame(5, UDP, 0x2000, &udp(4000))), OK);
        assert_eq!(fx.verdict(&ipv4_frame(5, UDP, 0x0003, &udp(4000))), OK);
        assert_eq!(fx.verdict(&ipv4_frame(5, 6, 0x2000, &tcp)), OK);
        assert_eq!(fx.verdict(&ipv4_frame(5, 6, 0x0003, &tcp)), OK);
        assert_eq!(
            fx.colors(),
            (4, 4, 0),
            "first and later fragments get the default"
        );
        assert_eq!(fx.security_drops(), 0);
    }

    /// A GSO packet above 64 KiB has an IPv4 total length of 0. Without GSO a 0 is a cut header.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn a_total_length_of_zero_is_accepted_on_gso_packets_only() {
        let fx = Fixture::new("big");
        for (proto, l4) in [(6u8, vec![0u8; 40]), (50, vec![0u8; 40]), (UDP, udp(4000))] {
            let mut pkt = ipv4_frame(5, proto, 0, &l4);
            pkt[14 + 2..14 + 4].copy_from_slice(&[0, 0]);
            assert_eq!(fx.verdict_gso(&pkt), OK, "protocol {proto}");
            assert_eq!(fx.verdict(&pkt), SHOT, "protocol {proto}");
        }
        let mut probe = tenant4(52010);
        probe[14 + 2..14 + 4].copy_from_slice(&[0, 0]);
        assert_eq!(fx.verdict_gso(&probe), SHOT, "the port check still applies");
    }

    /// Port bytes beyond the IPv4 total length are padding and match no flow rule.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn tcp_padding_is_not_read_as_a_port() {
        let fx = Fixture::new("pad");
        set_default_color(&fx.maps(), 20).unwrap();
        set_flow_rule(&fx.maps(), "198.51.100.1".parse().unwrap(), 6, 4000, 10, 1).unwrap();
        sync_feature_flags(&fx.maps()).unwrap();
        let mut tcp = vec![0u8; 20];
        tcp[2..4].copy_from_slice(&4000u16.to_be_bytes());
        let mut pkt = ipv4_frame(5, 6, 0, &tcp);
        assert_eq!(fx.verdict(&pkt), OK);
        pkt[14 + 2..14 + 4].copy_from_slice(&22u16.to_be_bytes());
        assert_eq!(fx.verdict(&pkt), OK);
        assert_eq!(fx.colors(), (1, 1, 0));
    }

    /// Every fragment repeats the next-header value of the fragment header; only the first one
    /// carries that header.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn a_later_ipv6_fragment_is_not_walked_as_extension_headers() {
        const FRAGMENT: u8 = 44;
        const DSTOPTS: u8 = 60;
        const ROUTING: u8 = 43;
        let fx = Fixture::new("frag6");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        // Fragment header (next header, offset in 8-byte units, more-fragments), then `rest`.
        let frag = |dst: &str, next: u8, offset: u16, more: u16, rest: &[u8]| {
            let mut l4 = vec![next, 0];
            l4.extend_from_slice(&((offset << 3) | more).to_be_bytes());
            l4.extend_from_slice(&[0, 0, 0, 1]);
            l4.extend_from_slice(rest);
            ipv6_frame(dst.parse().unwrap(), FRAGMENT, 64, &l4)
        };
        // Payload that would read as a routing header, or as options longer than the frame.
        let as_routing = [ROUTING, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let too_long = [UDP, 0xff, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        for payload in [&as_routing, &too_long] {
            assert_eq!(fx.verdict(&frag(OUTSIDE, DSTOPTS, 1, 0, payload)), OK);
            assert_eq!(fx.verdict(&frag(OUTSIDE, DSTOPTS, 0x100, 1, payload)), OK);
            assert_eq!(
                fx.verdict(&frag(OUTSIDE, DSTOPTS, 0, 1, payload)),
                SHOT,
                "first"
            );
            assert_eq!(
                fx.verdict(&frag(IN_USID, DSTOPTS, 1, 0, payload)),
                SHOT,
                "SID"
            );
        }
        assert_eq!(fx.verdict(&frag(OUTSIDE, ROUTING, 1, 0, &too_long)), SHOT);
    }

    /// IPv6 extension-header walks stop at the IPv6 payload length and never inspect Ethernet
    /// padding as another extension header.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn ipv6_extension_walk_does_not_read_ethernet_padding() {
        const DSTOPTS: u8 = 60;
        const UDP: u8 = 17;
        let fx = Fixture::new("pad6");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        // The declared payload contains one destination-options header whose next header is another
        // destination-options header. The second header exists only in Ethernet padding and claims
        // UDP, which the old skb->len-bounded walk accepted.
        let mut frame = ipv6_frame(
            OUTSIDE.parse().unwrap(),
            DSTOPTS,
            64,
            &[DSTOPTS, 0, 0, 0, 0, 0, 0, 0],
        );
        frame[14 + 4..14 + 6].copy_from_slice(&8u16.to_be_bytes());
        frame.extend_from_slice(&[UDP, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(fx.verdict(&frame), SHOT);

        // A packet without payload: fine with "no next header", not with a header in the padding.
        const NONE: u8 = 59;
        for (next, dst, want) in [
            (NONE, OUTSIDE, OK),
            (NONE, IN_USID, SHOT),
            (DSTOPTS, OUTSIDE, SHOT),
            (0, OUTSIDE, SHOT),
            (43, OUTSIDE, SHOT),
            (41, OUTSIDE, SHOT),
        ] {
            let mut empty = ipv6_frame(dst.parse().unwrap(), next, 64, &[UDP, 0, 0, 0, 0, 0, 0, 0]);
            empty[14 + 4..14 + 6].copy_from_slice(&[0, 0]);
            assert_eq!(fx.verdict(&empty), want, "{next} {dst}");
        }
    }

    /// A tunnel packet is dropped whatever it carries and wherever it goes, unless the policy is to
    /// drop by where the tunnel ends. A failed sync goes back to dropping all.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn tenant_tunnel_packets_follow_the_policy() {
        const TUNNELS: [u8; 5] = [4, 41, 47, 115, 137];
        const DSTOPTS: u8 = 60;
        const FRAGMENT: u8 = 44;
        let wait = Duration::from_secs(1);
        let to4 = |proto: u8, frag: u16, dst: [u8; 4]| {
            let mut f = ipv4_frame(5, proto, frag, &[0u8; 48]);
            f[14 + 16..14 + 20].copy_from_slice(&dst);
            f
        };
        let to6 = |next: u8, dst: &str| ipv6_frame(dst.parse().unwrap(), next, 64, &[0u8; 48]);
        let fx = Fixture::new("tun");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();

        // A fresh classifier, and one whose policy is to drop all.
        assert!(tunnel_policy_in_sync(&fx.maps(), None).unwrap());
        for proto in TUNNELS {
            assert_eq!(
                fx.verdict(&to4(proto, 0, [198, 51, 100, 1])),
                SHOT,
                "{proto}"
            );
            assert_eq!(
                fx.verdict(&to4(proto, 0x0010, [198, 51, 100, 1])),
                SHOT,
                "{proto}"
            );
            assert_eq!(fx.verdict(&to6(proto, OUTSIDE)), SHOT, "{proto}");
        }
        for proto in [1u8, 50, 51, 89, 132] {
            assert_eq!(fx.verdict(&to4(proto, 0, [198, 51, 100, 1])), OK, "{proto}");
        }
        assert_eq!(fx.verdict(&to6(ICMPV6, OUTSIDE)), OK);

        let ends = TunnelEnds {
            v4: vec![
                ("10.98.12.1".parse().unwrap(), 32),
                ("127.0.0.0".parse().unwrap(), 8),
            ],
            v6: vec![("2001:db8:ee::1".parse().unwrap(), 128)],
        };
        assert!(!tunnel_policy_in_sync(&fx.maps(), Some(&ends)).unwrap());
        sync_tunnel_policy_within(&fx.maps(), Some(&ends), wait).unwrap();
        assert!(tunnel_policy_in_sync(&fx.maps(), Some(&ends)).unwrap());
        assert!(!tunnel_policy_in_sync(&fx.maps(), None).unwrap());
        for proto in TUNNELS {
            assert_eq!(fx.verdict(&to4(proto, 0, [198, 51, 100, 1])), OK, "{proto}");
            for end in [
                [10, 98, 12, 1],
                [127, 1, 2, 3],
                [0, 0, 0, 0],
                [224, 0, 0, 9],
                [255, 255, 255, 255],
            ] {
                assert_eq!(fx.verdict(&to4(proto, 0, end)), SHOT, "{proto} {end:?}");
                assert_eq!(
                    fx.verdict(&to4(proto, 0x0010, end)),
                    SHOT,
                    "{proto} {end:?}"
                );
            }
            assert_eq!(fx.verdict(&to6(proto, OUTSIDE)), OK, "{proto}");
            assert_eq!(fx.verdict(&to6(proto, "2001:db8:ee::1")), SHOT, "{proto}");
            assert_eq!(fx.verdict(&to6(proto, "ff0e::1")), SHOT, "{proto}");
            assert_eq!(fx.verdict(&to6(proto, IN_USID)), SHOT, "{proto}");
            // Behind an extension header, and in a later fragment.
            let mut opts = vec![proto, 0, 1, 4, 0, 0, 0, 0];
            opts.extend_from_slice(&[0u8; 40]);
            let later = [proto, 0, 0, 0x10, 0, 0, 0, 1, 9, 9, 9, 9, 9, 9, 9, 9];
            for (dst, want) in [("2001:db8:ee::1", SHOT), (OUTSIDE, OK)] {
                let dst: Ipv6Addr = dst.parse().unwrap();
                assert_eq!(
                    fx.verdict(&ipv6_frame(dst, DSTOPTS, 64, &opts)),
                    want,
                    "{proto}"
                );
                assert_eq!(
                    fx.verdict(&ipv6_frame(dst, FRAGMENT, 64, &later)),
                    want,
                    "{proto}"
                );
            }
        }
        assert_eq!(
            fx.verdict(&to4(47, 0, [240, 0, 0, 9])),
            OK,
            "a unicast address to Linux"
        );
        // Other traffic to a tunnel end is not the tunnel check's business.
        assert_eq!(fx.verdict(&to4(1, 0, [10, 98, 12, 1])), OK);

        // The other writers of the state word keep the policy.
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        assert_ne!(
            sync_feature_flags(&fx.maps()).unwrap() & TUNNELS_BY_END_BIT,
            0
        );
        assert!(tunnel_policy_in_sync(&fx.maps(), Some(&ends)).unwrap());

        // An address that went away, one that came.
        let moved = TunnelEnds {
            v4: vec![("10.98.13.1".parse().unwrap(), 32)],
            v6: vec![],
        };
        sync_tunnel_policy_within(&fx.maps(), Some(&moved), wait).unwrap();
        assert_eq!(fx.verdict(&to4(47, 0, [10, 98, 12, 1])), OK);
        assert_eq!(fx.verdict(&to4(47, 0, [10, 98, 13, 1])), SHOT);
        assert_eq!(fx.verdict(&to6(47, "2001:db8:ee::1")), OK);

        // Lists that cannot be right, or do not fit.
        let too_many = TunnelEnds {
            v4: (0..1025u32)
                .map(|i| ((0x0a00_0000 + i).into(), 32))
                .collect(),
            v6: vec![],
        };
        for bad in [&too_many, &TunnelEnds::default()] {
            sync_tunnel_policy_within(&fx.maps(), Some(&moved), wait).unwrap();
            assert!(sync_tunnel_policy_within(&fx.maps(), Some(bad), wait).is_err());
            assert_eq!(
                fx.verdict(&to4(47, 0, [198, 51, 100, 1])),
                SHOT,
                "back to dropping all"
            );
        }
        sync_tunnel_policy_within(&fx.maps(), Some(&moved), wait).unwrap();
        sync_tunnel_policy_within(&fx.maps(), None, wait).unwrap();
        assert_eq!(fx.verdict(&to4(47, 0, [198, 51, 100, 1])), SHOT);
        assert_eq!(
            get_config_u32(&fx.maps(), 3).unwrap() & TUNNELS_BY_END_BIT,
            0
        );
    }

    /// NDP is recognised by its type and code; a frame that ends before them is not NDP. (A frame
    /// that ends inside the IPv6 header cannot be test-run; the netns suite sends one.)
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn ndp_needs_its_type_and_code_bytes() {
        let fx = Fixture::new("short6");
        sync_sid_prefixes(&fx.maps(), &defaults()).unwrap();
        assert_eq!(
            fx.verdict(&tenant6(OUTSIDE)[..14 + 40]),
            SHOT,
            "truncated IPv6 payload"
        );
        // Block the multicast range the solicitation goes to, so that only NDP gets through.
        sync_sid_prefixes(&fx.maps(), &[prefix("ff02::")]).unwrap();
        let ns = neighbor_solicitation();
        assert_eq!(fx.verdict(&ns[..14 + 40 + 2]), OK);
        assert_eq!(fx.verdict(&ns[..14 + 40 + 1]), SHOT);
        assert_eq!(fx.security_drops(), 2);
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
            let done = sync_sid_prefixes(&maps, &[prefix("fd7e:7e00::"), prefix("fd00:aaaa::")]);
            tx.send(()).unwrap();
            done
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the sync ran while another holder had the lock"
        );
        assert_eq!(
            fx.verdict(&tenant6(IN_FLEX)),
            OK,
            "nothing was written meanwhile"
        );
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_UN) }, 0);
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the sync ends once the lock is free");
        assert_eq!(worker.join().unwrap().unwrap(), 2);
        assert_eq!(fx.verdict(&tenant6(IN_FLEX)), SHOT);
        assert_eq!(sync_sid_prefixes(&fx.maps(), &defaults()).unwrap(), 2);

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
