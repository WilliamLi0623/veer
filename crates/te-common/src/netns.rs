// SPDX-License-Identifier: MIT OR Apache-2.0

/// Runs `f` on a dedicated OS thread after entering `/run/netns/{netns}` via `setns(CLONE_NEWNET)`.
/// Keeps Tokio's event-loop thread in the original mount/network namespace.
#[cfg(target_os = "linux")]
pub fn run_in_netns<T, F>(netns: &str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    let netns = netns.to_string();
    let handle = std::thread::spawn(move || -> Result<T, String> {
        use std::os::unix::io::AsRawFd;
        let ns_path = format!("/run/netns/{netns}");
        let ns_file = std::fs::File::open(&ns_path)
            .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
        if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(format!(
                "setns({ns_path}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        f()
    });
    handle
        .join()
        .map_err(|_| "netns helper thread panicked".to_string())?
}

#[cfg(not(target_os = "linux"))]
pub fn run_in_netns<T, F>(_netns: &str, f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String>,
{
    f()
}
