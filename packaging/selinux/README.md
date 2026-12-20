# SELinux Notes (RHEL / Rocky Linux / AlmaLinux / Fedora)

On distributions with `SELinux=enforcing`, `te-agent` and `te-probe` require:

- Capabilities: `CAP_SYS_ADMIN` (for `setns` into the isolated `netns`), `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `CAP_BPF` (`te-agent` only).
- Syscalls & filesystems: netlink route/link sockets (`AF_NETLINK`), UDP/TCP sockets (`AF_INET`), `/run/netns/<netns>`, and `/sys/fs/bpf` (when loading or reading eBPF maps).
- Service state: `/etc/srv6-lab` (read-only configuration) and `/var/lib/srv6-lab` (`StateDirectory=srv6-lab`).

Because the package does not auto-enable or auto-start services, start them only after populating `/etc/srv6-lab/agent.toml` (mode `0600`). If SELinux blocks any capability or path access in enforcing mode, inspect denials and generate a minimal local policy module:

```sh
ausearch -m avc -ts recent -c te-agent
ausearch -m avc -ts recent -c te-agent | audit2allow -M veer-te-agent
semodule -i veer-te-agent.pp
```

Repeat with `-c te-probe` if running the standalone probe daemon. Always review the generated `.te` rules before loading them.
