/// Nanosecond timestamps strictly derived from CLOCK_MONOTONIC_RAW on Linux
/// (immune to NTP/chrony slew and wall-clock steps).
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
pub fn mono_raw_ns() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC_RAW) failed");
    (ts.tv_sec as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i64)
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
pub fn realtime_ns() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_REALTIME) failed");
    (ts.tv_sec as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i64)
}

/// Convert a software SO_TIMESTAMPING realtime timestamp into the local
/// CLOCK_MONOTONIC_RAW domain using a paired snapshot.
/// Note: still inherently sensitive to a wall-clock step occurring between NIC enqueue
/// and userspace `recvmsg`; the default mode uses pure `CLOCK_MONOTONIC_RAW`.
#[cfg(target_os = "linux")]
pub fn realtime_to_mono_raw_ns(sw_realtime_ns: i64) -> i64 {
    let raw_now = mono_raw_ns();
    let rt_now = realtime_ns();
    let delta = rt_now.saturating_sub(sw_realtime_ns);
    // Clamp against wall-clock steps between NIC enqueue and recvmsg (2 s window).
    raw_now.saturating_sub(delta).clamp(
        raw_now.saturating_sub(2_000_000_000),
        raw_now.saturating_add(1_000_000),
    )
}

#[cfg(not(target_os = "linux"))]
pub fn mono_raw_ns() -> i64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_nanos().min(i64::MAX as u128) as i64
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn realtime_to_mono_raw_ns(_sw_realtime_ns: i64) -> i64 {
    mono_raw_ns()
}

/// Reads current process VmRSS in bytes from /proc/self/status on Linux.
#[cfg(target_os = "linux")]
pub fn process_rss_bytes() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
pub fn process_rss_bytes() -> u64 {
    0
}

/// Generates a strictly monotonic-friendly 64-bit boot_epoch:
/// upper 44 bits = Unix seconds (monotonic across restarts > 1s apart),
/// lower 20 bits = CSPRNG random bits. Fails loudly if CSPRNG fails (Mythos C3).
pub fn generate_boot_epoch() -> Result<u64, String> {
    let mut r = [0u8; 4];
    getrandom::getrandom(&mut r).map_err(|e| format!("getrandom failed: {e}"))?;
    let rand20 = (u32::from_be_bytes(r) & 0x000f_ffff) as u64;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("system time before unix epoch: {e}"))?
        .as_secs();
    let epoch = (secs << 20) | rand20;
    Ok(if epoch == 0 { 1 } else { epoch })
}

/// How far above the local wall clock a learned epoch may lie (10 years).
const MAX_EPOCH_LEAD_S: u64 = 10 * 366 * 86_400;
/// 2026-01-01. A wall clock below this is known to be wrong and is not used as the reference.
const MIN_PLAUSIBLE_UNIX_S: u64 = 1_767_225_600;

/// Returns the epoch this node must adopt after an authenticated peer echoed `echoed_epoch` as the
/// newest epoch it accepted from us, or `None` when the current epoch is already new enough.
///
/// Peers drop every frame below the newest epoch they have seen. A node that restarts with its wall
/// clock set back would therefore stay excluded until its clock passes the old value; the echo tells
/// it which value to exceed. The receiver's anti-replay rule is unchanged.
///
/// The limit on `echoed_epoch` moves forward with the wall clock (`now_unix_s`), so whatever a faulty
/// peer made us adopt can be exceeded again after a later restart. A fixed limit could not offer that.
pub fn epoch_above_echo(current_epoch: u64, echoed_epoch: u64, now_unix_s: u64) -> Option<u64> {
    let max_s = now_unix_s
        .max(MIN_PLAUSIBLE_UNIX_S)
        .saturating_add(MAX_EPOCH_LEAD_S);
    (echoed_epoch > current_epoch && (echoed_epoch >> 20) < max_s).then(|| echoed_epoch + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_moves_above_echo_only_when_peer_remembers_a_newer_one() {
        let now_s = 1_800_000_000u64;
        let now = now_s << 20;
        let hour_back = (now_s - 3600) << 20;
        assert_eq!(
            epoch_above_echo(hour_back, now, now_s - 3600),
            Some(now + 1)
        );
        // Clock reset to 1970 by a dead RTC battery.
        assert_eq!(epoch_above_echo(5 << 20, now, 5), Some(now + 1));
        // Normal echo, no echo yet, and an echo of an older incarnation change nothing.
        assert_eq!(epoch_above_echo(now, now, now_s), None);
        assert_eq!(epoch_above_echo(now, 0, now_s), None);
        assert_eq!(epoch_above_echo(now, hour_back, now_s), None);
        assert_eq!(epoch_above_echo(now, u64::MAX, now_s), None);

        // The highest epoch a faulty peer can impose is exceeded again after a restart 1 s later.
        let worst = ((now_s + MAX_EPOCH_LEAD_S) << 20) - 1;
        let imposed = epoch_above_echo(now, worst, now_s).unwrap();
        assert_eq!(epoch_above_echo(now, imposed, now_s), None);
        assert_eq!(
            epoch_above_echo((now_s + 1) << 20, imposed, now_s + 1),
            Some(imposed + 1)
        );
    }
}
