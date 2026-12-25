// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ground-truth UDP one-way delay (OWD), loss, and outage probe for single-host multi-netns
//! A/B benchmarks where all namespaces share the same kernel `CLOCK_MONOTONIC_RAW`.
//!
//! Packet layout (24 bytes header, big-endian, optional zero-padding to `--payload-bytes`):
//!   [0..4]   magic   = 0x56454142 ("VEAB")
//!   [4..8]   dir_tag = u32 (caller-chosen direction ID, e.g. 1 = A->B, 2 = B->A)
//!   [8..16]  seq     = u64 (1-based monotonic sequence number)
//!   [16..24] tx_ns   = u64 (sender CLOCK_MONOTONIC_RAW nanoseconds)

use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MAGIC: u32 = 0x5645_4142; // "VEAB"
const HEADER_LEN: usize = 24;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_stop_signal as *const () as usize);
        libc::signal(libc::SIGINT, handle_stop_signal as *const () as usize);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

/// Returns nanoseconds from `CLOCK_MONOTONIC_RAW` on Linux/Unix (shared across all netns
/// on the same host kernel), or a process-local monotonic clock on non-Unix platforms.
pub fn mono_raw_ns() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts);
        }
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }
    #[cfg(not(target_os = "linux"))]
    {
        static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let origin = ORIGIN.get_or_init(Instant::now);
        origin.elapsed().as_nanos() as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProbePacket {
    dir_tag: u32,
    seq: u64,
    tx_ns: u64,
}

fn encode_packet(pkt: ProbePacket, buf: &mut [u8]) -> Result<usize, String> {
    if buf.len() < HEADER_LEN {
        return Err(format!("buffer too small ({} < {HEADER_LEN})", buf.len()));
    }
    buf[0..4].copy_from_slice(&MAGIC.to_be_bytes());
    buf[4..8].copy_from_slice(&pkt.dir_tag.to_be_bytes());
    buf[8..16].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[16..24].copy_from_slice(&pkt.tx_ns.to_be_bytes());
    Ok(buf.len())
}

fn decode_packet(buf: &[u8]) -> Option<ProbePacket> {
    if buf.len() < HEADER_LEN {
        return None;
    }
    let magic = u32::from_be_bytes(buf[0..4].try_into().ok()?);
    if magic != MAGIC {
        return None;
    }
    let dir_tag = u32::from_be_bytes(buf[4..8].try_into().ok()?);
    let seq = u64::from_be_bytes(buf[8..16].try_into().ok()?);
    let tx_ns = u64::from_be_bytes(buf[16..24].try_into().ok()?);
    Some(ProbePacket {
        dir_tag,
        seq,
        tx_ns,
    })
}

fn take_opt<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return Ok(Some(
                args.get(i + 1)
                    .ok_or_else(|| format!("missing value for {name}"))?
                    .as_str(),
            ));
        }
        i += 1;
    }
    Ok(None)
}

fn print_usage() {
    println!("veer-ab-probe {}", env!("CARGO_PKG_VERSION"));
    println!("  now-ns");
    println!("  recv --bind <ip:port> --out <recv.csv> [--duration-s <sec>]");
    println!("  send --bind <ip:port> --target <ip:port> --pps <rate> --duration-s <sec> --sent-out <sent.csv> [--dir-tag <u32>] [--payload-bytes <24..1400>]");
}

fn run_recv(args: &[String]) -> Result<(), String> {
    let bind: SocketAddr = take_opt(args, "--bind")?
        .ok_or("missing --bind <ip:port>")?
        .parse()
        .map_err(|e| format!("invalid --bind: {e}"))?;
    let out_path = take_opt(args, "--out")?.ok_or("missing --out <recv.csv>")?;
    let duration_s: Option<f64> = take_opt(args, "--duration-s")?
        .map(|s| {
            s.parse::<f64>()
                .map_err(|_| format!("invalid --duration-s '{s}'"))
        })
        .transpose()?;

    let sock = UdpSocket::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;

    let file = File::create(out_path).map_err(|e| format!("create {out_path}: {e}"))?;
    let mut writer = BufWriter::new(file);
    writeln!(writer, "seq,dir_tag,tx_ns,rx_ns,owd_ms").map_err(|e| e.to_string())?;

    let start = Instant::now();
    let deadline = duration_s.map(|d| start + Duration::from_secs_f64(d.max(0.1)));
    let mut buf = [0u8; 2048];
    let mut count = 0u64;

    while !STOP_FLAG.load(Ordering::Relaxed) {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }
        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                let rx_ns = mono_raw_ns();
                if let Some(pkt) = decode_packet(&buf[..n]) {
                    let owd_ms = (rx_ns as i128 - pkt.tx_ns as i128) as f64 / 1_000_000.0;
                    writeln!(
                        writer,
                        "{},{},{},{},{:.6}",
                        pkt.seq, pkt.dir_tag, pkt.tx_ns, rx_ns, owd_ms
                    )
                    .map_err(|e| e.to_string())?;
                    count += 1;
                    if count.is_multiple_of(128) {
                        let _ = writer.flush();
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => return Err(format!("recv_from failed: {e}")),
        }
    }
    writer.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn run_send(args: &[String]) -> Result<(), String> {
    let bind: SocketAddr = take_opt(args, "--bind")?
        .ok_or("missing --bind <ip:port>")?
        .parse()
        .map_err(|e| format!("invalid --bind: {e}"))?;
    let target: SocketAddr = take_opt(args, "--target")?
        .ok_or("missing --target <ip:port>")?
        .parse()
        .map_err(|e| format!("invalid --target: {e}"))?;
    let pps: f64 = take_opt(args, "--pps")?
        .ok_or("missing --pps <rate>")?
        .parse()
        .map_err(|_| "invalid --pps")?;
    if !(pps.is_finite() && pps > 0.0 && pps <= 2000.0) {
        return Err(format!("--pps {pps} out of supported range (0, 2000]"));
    }
    let duration_s: f64 = take_opt(args, "--duration-s")?
        .ok_or("missing --duration-s <sec>")?
        .parse()
        .map_err(|_| "invalid --duration-s")?;
    if !(duration_s.is_finite() && duration_s > 0.0) {
        return Err("--duration-s must be > 0".to_string());
    }
    let sent_out = take_opt(args, "--sent-out")?.ok_or("missing --sent-out <sent.csv>")?;
    let dir_tag: u32 = take_opt(args, "--dir-tag")?
        .unwrap_or("1")
        .parse()
        .map_err(|_| "invalid --dir-tag")?;
    let payload_bytes: usize = take_opt(args, "--payload-bytes")?
        .unwrap_or("64")
        .parse()
        .map_err(|_| "invalid --payload-bytes")?;
    if !(HEADER_LEN..=1400).contains(&payload_bytes) {
        return Err(format!(
            "--payload-bytes {payload_bytes} must be in {HEADER_LEN}..=1400"
        ));
    }

    let sock = UdpSocket::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
    let file = File::create(sent_out).map_err(|e| format!("create {sent_out}: {e}"))?;
    let mut writer = BufWriter::new(file);
    writeln!(writer, "seq,dir_tag,tx_ns").map_err(|e| e.to_string())?;

    let interval_ns = (1_000_000_000.0 / pps).round() as u64;
    let total_pkts = (duration_s * pps).round().max(1.0) as u64;
    let mut buf = vec![0u8; payload_bytes];
    let t0 = Instant::now();

    for seq in 1..=total_pkts {
        if STOP_FLAG.load(Ordering::Relaxed) {
            break;
        }
        let target_offset = Duration::from_nanos(interval_ns.saturating_mul(seq - 1));
        if let Some(rem) = target_offset.checked_sub(t0.elapsed()) {
            std::thread::sleep(rem);
        }
        let tx_ns = mono_raw_ns();
        let pkt = ProbePacket {
            dir_tag,
            seq,
            tx_ns,
        };
        let n = encode_packet(pkt, &mut buf)?;
        // Ignore transient ENETUNREACH/EPERM/ENOBUFS during link-down or blackhole fault cells
        // while still logging the sent sequence so loss and outage duration are measured faithfully.
        let _ = sock.send_to(&buf[..n], target);
        writeln!(writer, "{seq},{dir_tag},{tx_ns}").map_err(|e| e.to_string())?;
        if seq.is_multiple_of(128) {
            let _ = writer.flush();
        }
    }
    writer.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn main() -> Result<(), String> {
    install_signal_handlers();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return Ok(());
    }
    match args[0].as_str() {
        "-V" | "--version" => {
            println!("veer-ab-probe {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "now-ns" => {
            println!("{}", mono_raw_ns());
            Ok(())
        }
        "recv" => run_recv(&args[1..]),
        "send" => run_send(&args[1..]),
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip_and_bad_magic_rejected() {
        let pkt = ProbePacket {
            dir_tag: 2,
            seq: 42,
            tx_ns: 123_456_789_012,
        };
        let mut buf = [0u8; 64];
        assert_eq!(encode_packet(pkt, &mut buf).unwrap(), 64);
        assert_eq!(decode_packet(&buf), Some(pkt));

        buf[0] ^= 0xff;
        assert_eq!(decode_packet(&buf), None);
        assert_eq!(decode_packet(&buf[..10]), None);
    }

    #[test]
    fn loopback_send_recv_produces_valid_csv() {
        let t1 = mono_raw_ns();
        std::thread::sleep(Duration::from_millis(2));
        let t2 = mono_raw_ns();
        assert!(t2 >= t1, "monotonic clock went backwards: {t1} -> {t2}");

        let rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();
        drop(rx_sock);

        let base = std::env::temp_dir().join(format!("veer-ab-probe-test-{}", std::process::id()));
        let sent_p = base.with_extension("sent.csv");
        let recv_p = base.with_extension("recv.csv");
        let _ = std::fs::remove_file(&sent_p);
        let _ = std::fs::remove_file(&recv_p);

        let rx_addr_s = rx_addr.to_string();
        let recv_p_s = recv_p.to_string_lossy().to_string();
        let handle = std::thread::spawn(move || {
            run_recv(&[
                "--bind".to_string(),
                rx_addr_s,
                "--out".to_string(),
                recv_p_s,
                "--duration-s".to_string(),
                "0.6".to_string(),
            ])
        });

        std::thread::sleep(Duration::from_millis(60));
        run_send(&[
            "--bind".to_string(),
            "127.0.0.1:0".to_string(),
            "--target".to_string(),
            rx_addr.to_string(),
            "--pps".to_string(),
            "40".to_string(),
            "--duration-s".to_string(),
            "0.25".to_string(),
            "--dir-tag".to_string(),
            "1".to_string(),
            "--sent-out".to_string(),
            sent_p.to_string_lossy().to_string(),
        ])
        .unwrap();

        handle.join().unwrap().unwrap();
        let sent_lines = std::fs::read_to_string(&sent_p).unwrap();
        let recv_lines = std::fs::read_to_string(&recv_p).unwrap();
        assert!(
            sent_lines.lines().count() >= 9,
            "expected >= 8 sent rows: {sent_lines}"
        );
        assert!(
            recv_lines.lines().count() >= 6,
            "expected >= 5 recv rows: {recv_lines}"
        );
        let _ = std::fs::remove_file(&sent_p);
        let _ = std::fs::remove_file(&recv_p);
    }
}
