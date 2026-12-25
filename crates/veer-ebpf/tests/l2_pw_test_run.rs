// SPDX-License-Identifier: MIT OR Apache-2.0
//! `BPF_PROG_TEST_RUN` cases for the production `te_l2_pw.bpf.o` (TCX L2 pseudowire encapsulator).
//!
//! The frame builders are tested on every OS. The kernel cases exist on Linux only and are
//! `#[ignore]`d: they need root, bpffs, `bpftool` and the built objects, and CI runs them with
//!
//! ```sh
//! make -C ebpf te_l2_pw.bpf.o test-objs
//! sudo env VEER_BPF_DIR="$PWD/ebpf" <test binary> --ignored
//! ```
//!
//! `BPFTOOL` overrides the `bpftool` binary. A missing prerequisite fails the case.
//!
//! What a test run cannot show: the redirect target and its ingress/egress flag (the netns E-Line
//! script covers those), and GSO is synthetic (a linear skb with `gso_type` 0).

use veer_ebpf::l2_abi::{l2_encap_hdr_len, TeL2PwV1, TE_L2_ABI_VERSION, TE_L2_OUTER_DST_MAC};

const TPID_8021Q: u16 = 0x8100;
const TPID_8021AD: u16 = 0x88a8;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const TCP: u8 = 6;
const UDP: u8 = 17;

const SRC_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
const DST_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];
const SRC6: [u8; 16] = [0xfd, 0x7e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const SEGS: [[u8; 16]; 3] = [
    [0xfd, 0, 0, 0, 0xaa, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2],
    [0xfd, 0, 0, 0, 0xbb, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4],
    [0; 16],
];

/// Ethernet frame: MACs, VLAN tags `(TPID, TCI)` outermost first, EtherType, payload.
fn frame(tags: &[(u16, u16)], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = [DST_MAC, SRC_MAC].concat();
    for (tpid, tci) in tags {
        f.extend_from_slice(&tpid.to_be_bytes());
        f.extend_from_slice(&tci.to_be_bytes());
    }
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// A recognisable byte pattern, so a shifted or truncated copy cannot compare equal.
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn ipv4(ihl: u8, proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; usize::from(ihl) * 4];
    p[0] = 0x40 | ihl;
    let total = (p.len() + l4.len()) as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p.extend_from_slice(l4);
    p
}

fn ipv6(next_header: u8, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    p[6] = next_header;
    p[7] = 64;
    p.extend_from_slice(l4);
    p
}

fn tcp(doff: u8, data: usize) -> Vec<u8> {
    let mut s = vec![0u8; usize::from(doff) * 4];
    s[12] = doff << 4;
    s.extend(pattern(data));
    s
}

fn udp(data: usize) -> Vec<u8> {
    let mut s = vec![0u8; 8];
    s[4..6].copy_from_slice(&((8 + data) as u16).to_be_bytes());
    s.extend(pattern(data));
    s
}

/// The map entry the control plane would write for `n_segs` carriers.
fn pw(n_segs: u8) -> TeL2PwV1 {
    TeL2PwV1 {
        abi_version: TE_L2_ABI_VERSION,
        flags: 0,
        n_segs,
        color: 10,
        hdr_len: l2_encap_hdr_len(n_segs).unwrap(),
        max_frame: 0,
        oif_ifindex: 1,
        src6: SRC6,
        segs: SEGS,
    }
}

/// Outer Ethernet + IPv6 (+ one-segment reduced SRH) that must precede an inner frame of
/// `inner_len` bytes. Written out independently of the program's own structs.
fn outer(cfg: &TeL2PwV1, inner_len: usize) -> Vec<u8> {
    let srh_len: usize = if cfg.n_segs == 2 { 24 } else { 0 };
    let mut h = TE_L2_OUTER_DST_MAC.to_vec();
    h.extend_from_slice(&[0x02, 0x56, 0x45, 0x45, 0x52, 0x02]);
    h.extend_from_slice(&ETH_P_IPV6.to_be_bytes());
    h.extend_from_slice(&[0x60, 0, 0, 0]);
    h.extend_from_slice(&((inner_len + srh_len) as u16).to_be_bytes());
    // Next header: 43 = Routing (SRH), 143 = Ethernet.
    h.push(if cfg.n_segs == 2 { 43 } else { 143 });
    h.push(64);
    h.extend_from_slice(&cfg.src6);
    h.extend_from_slice(&cfg.segs[0]);
    if cfg.n_segs == 2 {
        // Next header, (len/8)-1, type 4 = SRH, segments left, last entry, flags, tag.
        h.extend_from_slice(&[143, 2, 4, 1, 0, 0, 0, 0]);
        h.extend_from_slice(&cfg.segs[1]);
    }
    h
}

fn encapsulated(cfg: &TeL2PwV1, inner: &[u8]) -> Vec<u8> {
    let mut out = outer(cfg, inner.len());
    out.extend_from_slice(inner);
    out
}

#[test]
fn frame_builders_place_tags_and_header_lengths() {
    let f = frame(&[(TPID_8021AD, 0xa064), (TPID_8021Q, 7)], ETH_P_IP, &[0xee]);
    assert_eq!(f.len(), 14 + 8 + 1);
    assert_eq!(
        f[12..],
        [0x88, 0xa8, 0xa0, 0x64, 0x81, 0, 0, 7, 0x08, 0, 0xee]
    );

    let v4 = ipv4(6, TCP, &tcp(8, 10));
    assert_eq!((v4.len(), v4[0], v4[9]), (24 + 32 + 10, 0x46, TCP));
    assert_eq!(v4[24 + 12], 0x80);
    let v6 = ipv6(UDP, &udp(10));
    assert_eq!((v6.len(), v6[6], v6[5]), (40 + 18, UDP, 18));
    assert_eq!(pattern(253)[250..], [250, 0, 1]);
}

#[test]
fn expected_outer_headers_match_the_frozen_lengths() {
    for n in [1u8, 2] {
        let cfg = pw(n);
        let h = outer(&cfg, 100);
        assert_eq!(h.len(), usize::from(cfg.hdr_len));
        let payload = u16::from_be_bytes([h[18], h[19]]);
        assert_eq!(payload, if n == 1 { 100 } else { 124 });
        assert_eq!(encapsulated(&cfg, &[1, 2, 3])[h.len()..], [1, 2, 3]);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use veer_ebpf::l2_abi::{
        TeL2PwKeyV1, TeL2PwStatsV1, TE_L2_FLAG_DROP, TE_L2_FLAG_REDIRECT_EGRESS,
        TE_L2_FLAG_VLAN_STRIP,
    };
    use veer_ebpf::{read_l2_pw_stats, run_skb_test_run, L2PwMap, SkbTestRunCtx, SkbTestRunResult};

    const OK: u32 = 0;
    const SHOT: u32 = 2;
    const REDIRECT: u32 = 7;
    const ETH_P_ARP: u16 = 0x0806;
    const HOP_BY_HOP: u8 = 0;
    /// `lo`, the device of a test-run skb.
    const IFINDEX: u32 = 1;
    /// TCI with PCP 5, DEI 0, VLAN 100: the priority bits must survive re-insertion.
    const TCI: u16 = 0xa064;
    const VID: u16 = 100;

    /// Freshly loaded production program (own maps) plus the hwaccel shim wired to it.
    struct Fixture {
        dir: PathBuf,
        map: L2PwMap,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn bpftool(args: &[&str]) {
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
                "/sys/fs/bpf/veer_ci_l2_{}_{case}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
            for (obj, progs, maps) in [
                ("te_l2_pw.bpf.o", "prod", "maps"),
                ("test/te_l2_hwaccel_shim.bpf.o", "shim", "shim_maps"),
            ] {
                bpftool(&[
                    "prog",
                    "loadall",
                    path(&objs.join(obj)),
                    path(&dir.join(progs)),
                    "pinmaps",
                    path(&dir.join(maps)),
                ]);
            }
            bpftool(&[
                "map",
                "update",
                "pinned",
                path(&dir.join("shim_maps/te_l2_shim_jmp")),
                "key",
                "0",
                "0",
                "0",
                "0",
                "value",
                "pinned",
                path(&dir.join("prod/te_l2_pw_encap")),
            ]);
            let map = L2PwMap::open_checked(path(&dir.join("maps")), false).unwrap();
            Self { dir, map }
        }

        fn set(&self, vlan: u16, cfg: &TeL2PwV1) {
            let key = TeL2PwKeyV1 {
                ifindex: IFINDEX,
                vlan,
                pad: 0,
            };
            self.map.update(&key, cfg).unwrap();
        }

        fn stats(&self) -> TeL2PwStatsV1 {
            read_l2_pw_stats(path(&self.dir.join("maps"))).unwrap()
        }

        fn exec(&self, prog: &str, pkt: &[u8], ctx: Option<&SkbTestRunCtx>) -> SkbTestRunResult {
            run_skb_test_run(path(&self.dir.join(prog)), pkt, ctx, pkt.len() + 128).unwrap()
        }

        /// Runs the production program on a frame with no hwaccel tag.
        fn run(&self, pkt: &[u8]) -> SkbTestRunResult {
            self.exec("prod/te_l2_pw_encap", pkt, None)
        }

        /// Runs `pkt` with `(tpid, tci)` as its hardware-accelerated outer tag.
        fn run_tagged(
            &self,
            (tpid, tci): (u16, u16),
            pkt: &[u8],
            gso_size: u32,
        ) -> SkbTestRunResult {
            let ctx = SkbTestRunCtx {
                cb: [u32::from(tpid), u32::from(tci), 0, 0, 0],
                gso_size,
                gso_segs: if gso_size > 0 { 2 } else { 0 },
            };
            self.exec("shim/te_l2_hwaccel", pkt, Some(&ctx))
        }

        fn run_gso(&self, pkt: &[u8], gso_size: u32) -> SkbTestRunResult {
            let ctx = SkbTestRunCtx {
                cb: [0; 5],
                gso_size,
                gso_segs: 2,
            };
            self.exec("prod/te_l2_pw_encap", pkt, Some(&ctx))
        }
    }

    fn assert_redirect(got: &SkbTestRunResult, want: &[u8]) {
        assert_eq!(got.retval, REDIRECT);
        assert_eq!(got.data_out, want);
    }

    fn stats(passed: u64, dropped_max_frame: u64, encap_err: u64, gso_pkts: u64) -> TeL2PwStatsV1 {
        TeL2PwStatsV1 {
            passed,
            dropped_max_frame,
            encap_err,
            gso_pkts,
        }
    }

    fn udp_frame(data: usize) -> Vec<u8> {
        frame(&[], ETH_P_IP, &ipv4(5, UDP, &udp(data)))
    }

    /// The control plane batches its PW writes; the kernel must store what element writes would.
    /// Fails, rather than falling back, on a kernel without `BPF_MAP_UPDATE_BATCH`.
    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn batched_update_reads_back_like_per_element_updates() {
        const N: u16 = 300;
        let fx = Fixture::new("batch");
        let keys: Vec<TeL2PwKeyV1> = (0..N)
            .map(|i| TeL2PwKeyV1 {
                ifindex: 2 + u32::from(i % 3),
                vlan: i + 1,
                pad: 0,
            })
            .collect();
        // Every value differs, so a wrong stride or a shifted element cannot compare equal.
        let vals = |base: u16| -> Vec<TeL2PwV1> {
            (0..N)
                .map(|i| TeL2PwV1 {
                    max_frame: base + i,
                    ..pw(1 + (i % 2) as u8)
                })
                .collect()
        };
        let read = || -> Vec<Option<TeL2PwV1>> {
            keys.iter().map(|k| fx.map.lookup(k).unwrap()).collect()
        };
        let (first, second) = (vals(1000), vals(2000));

        for (k, v) in keys.iter().zip(&first) {
            fx.map.update(k, v).unwrap();
        }
        let per_element = read();
        for k in &keys {
            fx.map.delete(k).unwrap();
        }
        fx.map.update_batch(&keys, &first).unwrap();
        assert_eq!(read(), per_element);
        assert_eq!(
            per_element,
            first.iter().copied().map(Some).collect::<Vec<_>>()
        );
        assert_eq!(fx.map.list_keys().unwrap().len(), usize::from(N));

        // Existing entries are overwritten, as with a `BPF_ANY` element update.
        fx.map.update_batch(&keys, &second).unwrap();
        assert_eq!(read(), second.iter().copied().map(Some).collect::<Vec<_>>());
        assert_eq!(fx.map.list_keys().unwrap().len(), usize::from(N));

        fx.map.update_batch(&[], &[]).unwrap();
        assert!(fx.map.update_batch(&keys, &first[1..]).is_err());
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn lookup_miss_passes_the_frame_untouched() {
        let fx = Fixture::new("miss");
        // A VLAN-specific entry must not capture untagged traffic.
        fx.set(VID, &pw(1));
        let f = udp_frame(64);
        let got = fx.run(&f);
        assert_eq!((got.retval, got.data_out), (OK, f));
        assert_eq!(fx.stats(), stats(0, 0, 0, 0));
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn tagged_frames_prefer_the_vlan_key_then_fall_back_to_the_port_key() {
        let fx = Fixture::new("keys");
        let port = pw(1);
        fx.set(0, &port);
        let f = udp_frame(64);
        let inner = frame(&[(TPID_8021Q, TCI)], ETH_P_IP, &f[14..]);
        assert_redirect(
            &fx.run_tagged((TPID_8021Q, TCI), &f, 0),
            &encapsulated(&port, &inner),
        );

        let mut specific = pw(1);
        specific.segs[0] = SEGS[1];
        fx.set(VID, &specific);
        assert_redirect(
            &fx.run_tagged((TPID_8021Q, TCI), &f, 0),
            &encapsulated(&specific, &inner),
        );
        // Another VLAN still lands on the port entry, as does untagged traffic.
        let other = frame(&[(TPID_8021Q, VID + 1)], ETH_P_IP, &f[14..]);
        assert_redirect(
            &fx.run_tagged((TPID_8021Q, VID + 1), &f, 0),
            &encapsulated(&port, &other),
        );
        assert_redirect(&fx.run(&f), &encapsulated(&port, &f));
        assert_eq!(fx.stats(), stats(4, 0, 0, 0));
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn unusable_entries_drop_and_only_abi_errors_are_counted() {
        let fx = Fixture::new("config");
        let f = udp_frame(64);
        let down = TeL2PwV1 {
            flags: TE_L2_FLAG_DROP,
            ..pw(1)
        };
        let no_oif = TeL2PwV1 {
            oif_ifindex: 0,
            ..pw(1)
        };
        for cfg in [down, no_oif] {
            fx.set(0, &cfg);
            assert_eq!(fx.run(&f).retval, SHOT, "{cfg:?}");
        }
        assert_eq!(fx.stats(), stats(0, 0, 0, 0));

        let bad = [
            TeL2PwV1 {
                abi_version: TE_L2_ABI_VERSION + 1,
                ..pw(1)
            },
            TeL2PwV1 {
                hdr_len: 78,
                ..pw(1)
            },
            TeL2PwV1 {
                hdr_len: 54,
                ..pw(2)
            },
            // c = 3 is ABI-reserved.
            pw(3),
        ];
        for (i, cfg) in bad.iter().enumerate() {
            fx.set(0, cfg);
            assert_eq!(fx.run(&f).retval, SHOT, "{cfg:?}");
            assert_eq!(fx.stats(), stats(0, 0, i as u64 + 1, 0), "{cfg:?}");
        }
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn untagged_frames_get_the_54_or_78_byte_header() {
        let fx = Fixture::new("untagged");
        let frames = [
            udp_frame(64),
            frame(&[], ETH_P_IPV6, &ipv6(TCP, &tcp(5, 1000))),
            frame(&[], ETH_P_ARP, &pattern(46)),
        ];
        let mut passed = 0;
        for n in [1u8, 2] {
            let cfg = pw(n);
            fx.set(0, &cfg);
            for f in &frames {
                assert_redirect(&fx.run(f), &encapsulated(&cfg, f));
                passed += 1;
            }
        }
        let egress = TeL2PwV1 {
            flags: TE_L2_FLAG_REDIRECT_EGRESS,
            ..pw(1)
        };
        fx.set(0, &egress);
        assert_redirect(&fx.run(&frames[0]), &encapsulated(&egress, &frames[0]));
        assert_eq!(fx.stats(), stats(passed + 1, 0, 0, 0));
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn dot1q_tags_are_kept_inline_or_stripped() {
        let fx = Fixture::new("dot1q");
        let f = udp_frame(64);
        let mut passed = 0;
        for n in [1u8, 2] {
            let keep = pw(n);
            fx.set(0, &keep);
            for tag in [(TPID_8021Q, TCI), (TPID_8021AD, TCI)] {
                let inner = frame(&[tag], ETH_P_IP, &f[14..]);
                assert_redirect(&fx.run_tagged(tag, &f, 0), &encapsulated(&keep, &inner));
                passed += 1;
            }
            let strip = TeL2PwV1 {
                flags: TE_L2_FLAG_VLAN_STRIP,
                ..pw(n)
            };
            fx.set(0, &strip);
            assert_redirect(
                &fx.run_tagged((TPID_8021Q, TCI), &f, 0),
                &encapsulated(&strip, &f),
            );
            // Stripping an untagged frame is a no-op.
            assert_redirect(&fx.run(&f), &encapsulated(&strip, &f));
            passed += 2;
        }
        assert_eq!(fx.stats(), stats(passed, 0, 0, 0));
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn qinq_is_rejected_in_both_modes() {
        let fx = Fixture::new("qinq");
        // The outer tag is pushed by the shim; this inner one stays inline.
        let f = frame(&[(TPID_8021Q, 7)], ETH_P_IP, &udp_frame(64)[14..]);
        let mut errors = 0;
        for flags in [0, TE_L2_FLAG_VLAN_STRIP] {
            fx.set(0, &TeL2PwV1 { flags, ..pw(1) });
            for tpid in [TPID_8021Q, TPID_8021AD] {
                assert_eq!(
                    fx.run_tagged((tpid, TCI), &f, 0).retval,
                    SHOT,
                    "{flags:#x} {tpid:#x}"
                );
                errors += 1;
                assert_eq!(fx.stats(), stats(0, 0, errors, 0), "{flags:#x} {tpid:#x}");
            }
        }
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn max_frame_is_inclusive_and_counts_a_kept_tag() {
        let fx = Fixture::new("maxframe");
        let f = udp_frame(200);
        let len = f.len() as u16;
        let limit = |max_frame, flags| TeL2PwV1 {
            max_frame,
            flags,
            ..pw(1)
        };
        let tag = (TPID_8021Q, TCI);

        // (max_frame, flags, tagged, verdict)
        let cases = [
            (len, 0, false, REDIRECT),
            (len - 1, 0, false, SHOT),
            (0, 0, false, REDIRECT),
            (len + 4, 0, true, REDIRECT),
            (len + 3, 0, true, SHOT),
            (len, TE_L2_FLAG_VLAN_STRIP, true, REDIRECT),
            (len - 1, TE_L2_FLAG_VLAN_STRIP, true, SHOT),
        ];
        let mut want = stats(0, 0, 0, 0);
        for (max_frame, flags, tagged, verdict) in cases {
            fx.set(0, &limit(max_frame, flags));
            let got = if tagged {
                fx.run_tagged(tag, &f, 0)
            } else {
                fx.run(&f)
            };
            assert_eq!(
                got.retval, verdict,
                "max={max_frame} flags={flags:#x} tagged={tagged}"
            );
            if verdict == REDIRECT {
                want.passed += 1;
            } else {
                want.dropped_max_frame += 1;
            }
            assert_eq!(
                fx.stats(),
                want,
                "max={max_frame} flags={flags:#x} tagged={tagged}"
            );
        }
    }

    #[test]
    #[ignore = "needs root, bpffs, bpftool, built .o"]
    fn gso_frames_are_limited_by_the_estimated_segment_size() {
        const MSS: u32 = 1000;
        let fx = Fixture::new("gso");
        let v4 = |ihl, proto, l4: Vec<u8>| frame(&[], ETH_P_IP, &ipv4(ihl, proto, &l4));
        let v6 = |nh, l4: Vec<u8>| frame(&[], ETH_P_IPV6, &ipv6(nh, &l4));
        // Frame and the header bytes the program must add to gso_size.
        let cases: [(&str, Vec<u8>, u32); 8] = [
            ("ipv4 tcp doff 5", v4(5, TCP, tcp(5, 2000)), 14 + 20 + 20),
            ("ipv4 tcp doff 8", v4(5, TCP, tcp(8, 2000)), 14 + 20 + 32),
            ("ipv4 ihl 6 tcp", v4(6, TCP, tcp(5, 2000)), 14 + 24 + 20),
            ("ipv4 udp", v4(5, UDP, udp(2000)), 14 + 20 + 8),
            ("ipv6 tcp", v6(TCP, tcp(5, 2000)), 14 + 40 + 20),
            ("ipv6 udp", v6(UDP, udp(2000)), 14 + 40 + 8),
            (
                "ipv6 ext header",
                v6(HOP_BY_HOP, pattern(2000)),
                14 + 40 + 32,
            ),
            ("non-ip", frame(&[], ETH_P_ARP, &pattern(2000)), 14 + 52),
        ];
        let mut want = stats(0, 0, 0, 0);
        let cfg = pw(1);
        for (name, f, hdr) in &cases {
            let est = (MSS + hdr) as u16;
            // The whole frame exceeds the limit, so only the per-segment estimate can pass it.
            assert!(f.len() > usize::from(est) + 4, "{name}");
            for tagged in [false, true] {
                let need = est + if tagged { 4 } else { 0 };
                for (max_frame, verdict) in [(need, REDIRECT), (need - 1, SHOT)] {
                    fx.set(0, &TeL2PwV1 { max_frame, ..cfg });
                    let got = if tagged {
                        fx.run_tagged((TPID_8021Q, TCI), f, MSS)
                    } else {
                        fx.run_gso(f, MSS)
                    };
                    assert_eq!(
                        got.retval, verdict,
                        "{name} tagged={tagged} max={max_frame}"
                    );
                    want.gso_pkts += 1;
                    if verdict == REDIRECT {
                        want.passed += 1;
                    } else {
                        want.dropped_max_frame += 1;
                    }
                    assert_eq!(fx.stats(), want, "{name} tagged={tagged} max={max_frame}");
                }
            }
        }
        // The rewrite itself is the same as for a non-GSO frame.
        fx.set(0, &cfg);
        let f = &cases[0].1;
        assert_redirect(&fx.run_gso(f, MSS), &encapsulated(&cfg, f));
    }
}
