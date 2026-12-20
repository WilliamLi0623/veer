# 60-Second Single-Machine Demo

Runs 3 isolated `veerd` instances inside ephemeral Linux network namespaces (`srv6-lab-demo-a`, `srv6-lab-demo-b`, `srv6-lab-demo-c`), wires real SRv6 `next-csid` VRF forwarding (`vrf-c10`, `10.99.1.1 <-> 10.99.2.1`) over `veth` + `tc netem`, adds `+80 ms` latency **only** to `B -> A`, and shows:

- underlay `ping` only sees RTT jump (`~40 ms -> ~120 ms`), because it cannot tell which direction degraded.
- `veerd` keeps `A -> B` on the direct path (`A -> B`, `~20 ms`) and steers **only** `B -> A` via relay `C` (`B -> C -> A`, `~30 ms`), bringing real VRF SRv6 RTT from `~40 ms -> ~120 ms -> ~50 ms`.
- each direction prints both `direct_edge` (the EWMA estimate of the direct link) and `selected_path` (the sum of edge estimates along `active_hops`).

## Requirements

- **Linux kernel `>= 6.12`** with SRv6 `next-csid` support (`CONFIG_IPV6_SEG6_LWTUNNEL`).
  - Works out of the box on **Debian 13**, **Fedora 41+**, and **Arch Linux**.
  - **Ubuntu 24.04** ships kernel `6.8` by default; install `linux-generic-hwe-24.04` first.
- `iproute2`, `curl`, `python3`, `openssl`, `ping`, and root privileges (`sudo`).
- `veerd` binary built with `cargo build --release -p veerd` (or installed from a release package, or pointed to via `VEERD_BIN=/path/to/veerd`; legacy `TE_AGENT_BIN` / `te-agent` fallback is also supported).

## Run (Linux)

```bash
cargo build --release -p veerd
sudo ./demo/run.sh
```

Everything is cleaned up automatically on exit or `Ctrl-C`.

## Run (macOS / Windows)

Docker Desktop's default LinuxKit kernel may not include `CONFIG_IPV6_SEG6_LWTUNNEL`. Use the provided Lima VM instead:

```bash
limactl start --name=veer-demo demo/lima.yaml
limactl shell veer-demo
```
