# 60-Second Single-Machine Demo

Runs 3 isolated `veer` (`te-agent`) instances inside ephemeral Linux network namespaces (`srv6-lab-demo-a`, `srv6-lab-demo-b`, `srv6-lab-demo-c`), adds `+80 ms` latency **only** to `B → A`, and shows:

- `ping` only sees RTT jump (`~40 ms → ~120 ms`) — it cannot tell which direction degraded.
- `veer` keeps `A → B` on the direct path (`A -> B`, ~20 ms) and steers **only** `B → A` via relay `C` (`B -> C -> A`, ~30 ms).

## Requirements

- **Linux kernel `>= 6.12`** with SRv6 `next-csid` support (`CONFIG_IPV6_SEG6_LWTUNNEL`).
  - Works out of the box on **Debian 13**, **Fedora 41+**, and **Arch Linux**.
  - **Ubuntu 24.04** ships kernel `6.8` by default — install `linux-generic-hwe-24.04` first.
- `iproute2`, `curl`, `python3`, `openssl`, `ping`, and root privileges (`sudo`).
- `te-agent` binary built with `cargo build --release -p te-agent` (or installed from a release package, or pointed to via `TE_AGENT_BIN=/path/to/te-agent`).

## Run (Linux)

```bash
cargo build --release -p te-agent
sudo ./demo/run.sh
```

Everything is cleaned up automatically on exit or `Ctrl-C`.

## Run (macOS / Windows)

Docker Desktop's default LinuxKit kernel may not include `CONFIG_IPV6_SEG6_LWTUNNEL`. Use the provided Lima VM instead:

```bash
limactl start --name=veer-demo demo/lima.yaml
limactl shell veer-demo
```
