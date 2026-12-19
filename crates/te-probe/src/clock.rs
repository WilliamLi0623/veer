/// Nanosecond timestamps strictly derived from CLOCK_MONOTONIC_RAW on Linux
/// (immune to NTP/chrony slew and wall-clock steps).
#[cfg(target_os = "linux")]
pub fn mono_raw_ns() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts) };
    debug_assert_eq!(rc, 0);
    (ts.tv_sec as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i64)
}

#[cfg(target_os = "linux")]
pub fn realtime_ns() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    debug_assert_eq!(rc, 0);
    (ts.tv_sec as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i64)
}

/// Convert a software SO_TIMESTAMPING realtime timestamp into the local
/// CLOCK_MONOTONIC_RAW domain using an immediate paired clock sample.
#[cfg(target_os = "linux")]
pub fn realtime_to_mono_raw_ns(sw_realtime_ns: i64) -> i64 {
    let raw_now = mono_raw_ns();
    let rt_now = realtime_ns();
    raw_now.saturating_sub(rt_now.saturating_sub(sw_realtime_ns))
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
