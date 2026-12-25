// SPDX-License-Identifier: MIT OR Apache-2.0
use serde::{Deserialize, Serialize};

/// Linux `NSFS_MAGIC` (`<linux/magic.h>`), identifying real namespace filesystem inodes.
pub const NSFS_MAGIC: i64 = 0x6e73_6673;

/// Namespace execution topology mode.
///
/// `v0.3.0` runs strictly in `Isolated` mode; `Host` is forward-reserved for explicit opt-in
/// underlay split / experimental host modes in `v0.4+` behind dedicated `WriteScope` and SID ACL
/// guardrails (never selected via a `"host"` string sentinel in `probe.netns`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetnsMode {
    #[default]
    Isolated,
    Host,
}

/// Kernel filesystem + inode identity of a network namespace file descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetnsIdentity {
    pub fs_type: i64,
    pub dev: u64,
    pub ino: u64,
}

/// Returns true if `ns` matches the built-in isolated netns naming allowlist
/// (`srv6-lab*` or `te<digits>`).
pub fn is_default_allowlisted_netns(ns: &str) -> bool {
    ns.starts_with("srv6-lab")
        || (ns.starts_with("te") && ns.len() >= 3 && ns[2..].bytes().all(|b| b.is_ascii_digit()))
}

/// Returns true for reserved host/production namespace names that are always refused.
pub fn is_reserved_netns_name(ns: &str) -> bool {
    let lower = ns.to_ascii_lowercase();
    matches!(lower.as_str(), "default" | "host" | "root" | "init") || lower.starts_with("prod")
}

/// Unified netns name validation used across `ProbeConfig`, `AgentConfig`, `NetnsHandle`, and `veerctl`.
///
/// - Rejects empty names, names > 32 bytes, path traversal or non-ASCII `[A-Za-z0-9_-]` characters.
/// - Always rejects reserved host/production names (`default`, `host`, `root`, `init`, `prod*`),
///   even if listed in `allowed_custom`.
/// - When `enforce_allowlist` is true, requires `ns` to match the built-in allowlist
///   (`srv6-lab*` / `te<digits>`) or appear verbatim in `allowed_custom`.
pub fn validate_netns_name(
    ns: &str,
    allowed_custom: &[String],
    enforce_allowlist: bool,
) -> Result<(), String> {
    if ns.is_empty()
        || ns.len() > 32
        || !ns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("refusing unsafe netns name '{ns}'"));
    }
    if is_reserved_netns_name(ns) {
        return Err(format!("refusing reserved netns name '{ns}'"));
    }
    if enforce_allowlist
        && !is_default_allowlisted_netns(ns)
        && !allowed_custom.iter().any(|c| c == ns)
    {
        return Err(format!(
            "refusing netns '{ns}': must match srv6-lab*, te<digits>, or be explicitly listed in allowed_custom_netns"
        ));
    }
    Ok(())
}

/// Pure identity guard ensuring a target netns fd lives on `nsfs` and does not alias
/// `/proc/1/ns/net` (init/host netns) or `/proc/self/ns/net` (caller netns).
pub fn check_netns_identity(
    ns: &str,
    target: NetnsIdentity,
    init_ns: Option<NetnsIdentity>,
    self_ns: NetnsIdentity,
) -> Result<(), String> {
    if target.fs_type != NSFS_MAGIC {
        return Err(format!(
            "refusing netns '{ns}': not an nsfs mount (f_type=0x{:x}, expected 0x{:x})",
            target.fs_type, NSFS_MAGIC
        ));
    }
    if let Some(init) = init_ns {
        if (target.dev, target.ino) == (init.dev, init.ino) {
            return Err(format!(
                "refusing netns '{ns}': matches init/root network namespace (dev={}, ino={})",
                target.dev, target.ino
            ));
        }
    }
    if (target.dev, target.ino) == (self_ns.dev, self_ns.ino) {
        return Err(format!(
            "refusing netns '{ns}': matches current process network namespace (dev={}, ino={})",
            target.dev, target.ino
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs::File;
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::sync::Arc;

    pub fn stat_ns_fd(fd: RawFd, label: &str) -> Result<NetnsIdentity, String> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(format!(
                "fstat({label}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(fd, &mut stfs) } != 0 {
            return Err(format!(
                "fstatfs({label}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(NetnsIdentity {
            fs_type: stfs.f_type as i64,
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
        })
    }

    pub fn stat_proc_netns(pid: Option<u32>) -> Result<NetnsIdentity, String> {
        let path = match pid {
            Some(p) => format!("/proc/{p}/ns/net"),
            None => "/proc/self/ns/net".to_string(),
        };
        let file = File::open(&path).map_err(|e| format!("failed to open {path}: {e}"))?;
        stat_ns_fd(file.as_raw_fd(), &path)
    }

    #[derive(Clone, Debug)]
    enum NetnsTarget {
        Isolated {
            name: String,
            file: Arc<File>,
            identity: NetnsIdentity,
        },
        #[allow(dead_code)]
        Host,
    }

    /// Pinned, identity-verified handle to `/run/netns/<name>`.
    ///
    /// Opening once at startup and calling `setns(2)` on the held descriptor eliminates
    /// path-swap TOCTOU races and bind-mount spoofing onto the host/init network namespace.
    /// Internally backed by `NetnsTarget` to support future explicit opt-in `v0.4+` host/split modes.
    #[derive(Clone, Debug)]
    pub struct NetnsHandle {
        target: NetnsTarget,
    }

    impl NetnsHandle {
        pub fn open_checked(netns: &str) -> Result<Self, String> {
            validate_netns_name(netns, &[], false)?;
            let ns_path = format!("/run/netns/{netns}");
            let ns_file =
                File::open(&ns_path).map_err(|e| format!("failed to open {ns_path}: {e}"))?;
            let target = stat_ns_fd(ns_file.as_raw_fd(), &ns_path)?;
            let self_ns = stat_proc_netns(None)?;
            let init_ns = stat_proc_netns(Some(1)).ok();
            check_netns_identity(netns, target, init_ns, self_ns)?;
            Ok(Self {
                target: NetnsTarget::Isolated {
                    name: netns.to_string(),
                    file: Arc::new(ns_file),
                    identity: target,
                },
            })
        }

        /// Forward-reserved constructor for explicit opt-in host netns mode (disabled in `v0.3.0`).
        pub fn open_host_unsupported() -> Result<Self, String> {
            Err("host netns mode is not enabled in v0.3.0 (planned behind explicit opt-in WriteScope and SID ACL guardrails in v0.4+)".to_string())
        }

        pub fn mode(&self) -> NetnsMode {
            match self.target {
                NetnsTarget::Isolated { .. } => NetnsMode::Isolated,
                NetnsTarget::Host => NetnsMode::Host,
            }
        }

        pub fn is_isolated(&self) -> bool {
            self.mode() == NetnsMode::Isolated
        }

        pub fn name(&self) -> &str {
            match &self.target {
                NetnsTarget::Isolated { name, .. } => name,
                NetnsTarget::Host => "<host>",
            }
        }

        pub fn identity(&self) -> Option<NetnsIdentity> {
            match &self.target {
                NetnsTarget::Isolated { identity, .. } => Some(*identity),
                NetnsTarget::Host => None,
            }
        }

        /// Internal constructor for a throwaway anonymous `unshare(CLONE_NEWNET)` probe handle.
        #[doc(hidden)]
        pub fn from_anon_fd_for_probe(file: File) -> Self {
            let identity = stat_ns_fd(file.as_raw_fd(), "<anon>").unwrap_or(NetnsIdentity {
                fs_type: NSFS_MAGIC,
                dev: 0,
                ino: 0,
            });
            Self {
                target: NetnsTarget::Isolated {
                    name: "<anon>".to_string(),
                    file: Arc::new(file),
                    identity,
                },
            }
        }

        /// Runs `f` on a dedicated OS thread after entering the pinned netns fd via `setns(CLONE_NEWNET)`.
        pub fn run<T, F>(&self, f: F) -> Result<T, String>
        where
            T: Send + 'static,
            F: FnOnce() -> Result<T, String> + Send + 'static,
        {
            let (file, name) = match &self.target {
                NetnsTarget::Isolated { file, name, .. } => (Arc::clone(file), name.clone()),
                NetnsTarget::Host => {
                    return Err("host netns execution is disabled in v0.3.0".to_string());
                }
            };
            // `thread::spawn` panics at a task limit, which aborts the daemon in release builds.
            let handle = std::thread::Builder::new()
                .spawn(move || -> Result<T, String> {
                    if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                        return Err(format!(
                            "setns(/run/netns/{name}) failed: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                    f()
                })
                .map_err(|e| format!("netns helper thread spawn failed: {e}"))?;
            handle
                .join()
                .map_err(|_| "netns helper thread panicked".to_string())?
        }
    }

    pub fn run_in_netns<T, F>(netns: &str, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, String> + Send + 'static,
    {
        NetnsHandle::open_checked(netns)?.run(f)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    #[derive(Clone, Debug)]
    enum NetnsTarget {
        Isolated {
            name: String,
        },
        #[allow(dead_code)]
        Host,
    }

    #[derive(Clone, Debug)]
    pub struct NetnsHandle {
        target: NetnsTarget,
    }

    impl NetnsHandle {
        pub fn open_checked(netns: &str) -> Result<Self, String> {
            validate_netns_name(netns, &[], false)?;
            Ok(Self {
                target: NetnsTarget::Isolated {
                    name: netns.to_string(),
                },
            })
        }

        pub fn open_host_unsupported() -> Result<Self, String> {
            Err("host netns mode is not enabled in v0.3.0 (planned behind explicit opt-in WriteScope and SID ACL guardrails in v0.4+)".to_string())
        }

        pub fn mode(&self) -> NetnsMode {
            match self.target {
                NetnsTarget::Isolated { .. } => NetnsMode::Isolated,
                NetnsTarget::Host => NetnsMode::Host,
            }
        }

        pub fn is_isolated(&self) -> bool {
            self.mode() == NetnsMode::Isolated
        }

        pub fn name(&self) -> &str {
            match &self.target {
                NetnsTarget::Isolated { name } => name,
                NetnsTarget::Host => "<host>",
            }
        }

        pub fn identity(&self) -> Option<NetnsIdentity> {
            None
        }

        pub fn run<T, F>(&self, f: F) -> Result<T, String>
        where
            F: FnOnce() -> Result<T, String>,
        {
            if !self.is_isolated() {
                return Err("host netns execution is disabled in v0.3.0".to_string());
            }
            f()
        }
    }

    pub fn run_in_netns<T, F>(netns: &str, f: F) -> Result<T, String>
    where
        F: FnOnce() -> Result<T, String>,
    {
        validate_netns_name(netns, &[], false)?;
        f()
    }
}

pub use imp::{run_in_netns, NetnsHandle};
#[cfg(target_os = "linux")]
pub use imp::{stat_ns_fd, stat_proc_netns};

/// Applies best-effort control-plane QoS (`IP_TOS` DSCP + Linux `SO_PRIORITY = 6`) so probe,
/// LSA, and S-BFD packets queue ahead of bulk data on saturated uplinks.
/// `dscp == 0` disables QoS marking; values above 63 are clamped to 63.
#[cfg(target_os = "linux")]
pub fn apply_control_qos(fd: std::os::unix::io::RawFd, dscp: u8) {
    if dscp == 0 {
        return;
    }
    let tos: libc::c_int = ((dscp.min(63)) as libc::c_int) << 2;
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            &tos as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    let prio: libc::c_int = 6;
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PRIORITY,
            &prio as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_netns_name_enforces_reserved_and_allowlist() {
        assert!(validate_netns_name("srv6-lab", &[], true).is_ok());
        assert!(validate_netns_name("srv6-lab-demo-a", &[], true).is_ok());
        assert!(validate_netns_name("te0", &[], true).is_ok());
        assert!(validate_netns_name("te42", &[], true).is_ok());

        for bad in [
            "",
            "../etc",
            "srv6/lab",
            "srv6 lab",
            "default",
            "host",
            "root",
            "ROOT",
            "init",
            "prod",
            "prod-net",
            "production",
            "this-name-is-way-too-long-for-netns-limit",
        ] {
            assert!(
                validate_netns_name(bad, &[], true).is_err(),
                "expected strict rejection for '{bad}'"
            );
            assert!(
                validate_netns_name(bad, &[bad.to_string()], true).is_err(),
                "expected rejection even when listed in allowed_custom for '{bad}'"
            );
            assert!(
                validate_netns_name(bad, &[], false).is_err(),
                "expected base rejection for '{bad}'"
            );
        }

        // Custom name rejected without opt-in, accepted with explicit allowed_custom entry.
        assert!(validate_netns_name("corp-te1", &[], true).is_err());
        assert!(validate_netns_name("corp-te1", &["corp-te1".to_string()], true).is_ok());
        assert!(validate_netns_name("corp-te1", &[], false).is_ok());
    }

    #[test]
    fn check_netns_identity_rejects_root_self_and_non_nsfs() {
        let init_ns = NetnsIdentity {
            fs_type: NSFS_MAGIC,
            dev: 4,
            ino: 4026531840,
        };
        let self_ns = NetnsIdentity {
            fs_type: NSFS_MAGIC,
            dev: 4,
            ino: 4026531999,
        };
        let isolated = NetnsIdentity {
            fs_type: NSFS_MAGIC,
            dev: 4,
            ino: 4026532555,
        };
        let fake_tmpfs = NetnsIdentity {
            fs_type: 0x0102_1994,
            dev: 24,
            ino: 99,
        };

        assert!(check_netns_identity("srv6-lab", isolated, Some(init_ns), self_ns).is_ok());
        assert!(check_netns_identity("srv6-lab", isolated, None, self_ns).is_ok());

        // Bind-mount spoofing of /proc/1/ns/net -> rejected!
        let err_init =
            check_netns_identity("srv6-lab", init_ns, Some(init_ns), self_ns).unwrap_err();
        assert!(err_init.contains("init/root"));

        // Alias of current process netns -> rejected even if /proc/1/ns/net unreadable!
        let err_self = check_netns_identity("srv6-lab", self_ns, None, self_ns).unwrap_err();
        assert!(err_self.contains("current process"));

        // Non-nsfs regular file / tmpfs -> rejected!
        let err_fs =
            check_netns_identity("srv6-lab", fake_tmpfs, Some(init_ns), self_ns).unwrap_err();
        assert!(err_fs.contains("nsfs"));

        // Host mode remains explicitly disabled in v0.3.0 (forward-reserved enum, never string sentinel).
        assert!(NetnsHandle::open_host_unsupported().is_err());
        assert_eq!(NetnsMode::default(), NetnsMode::Isolated);
    }
}
