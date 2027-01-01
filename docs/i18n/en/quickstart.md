**English** | [简体中文](../zh-CN/quickstart.md) | [繁體中文](../zh-TW/quickstart.md) | [日本語](../ja/quickstart.md) | [한국어](../ko/quickstart.md)

Back to [README](../../../README.md) | [Architecture](architecture.md) | [Runbook](runbook.md)

# Quickstart and configuration

This guide builds `veer`, configures an isolated `netns: srv6-lab` node, exposes telemetry, manages hot eBPF rules, and runs read-only RCA evaluations.

## Prerequisites

- **OS and kernel:** Linux `6.12+` (tested on Debian 13 `6.12.x` ARM64/x86_64 and Linux `7.0.x`) with `iproute2` `6.15+`.
- **Kernel settings:** Keep `net.netfilter.nf_hooks_lwtunnel = 0` inside the host and lab namespaces.
- **Build toolchain:** Rust stable toolchain with `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` targets; `clang` and `libbpf-dev` when building `ebpf/*.bpf.c`.
- **Placeholder values:** Replace `<NODE_MGMT_IP>`, `<MONITORING_MGMT_IP>`, and `<64-hex-char-psk>` with values from your private inventory outside Git.

## IPv4-only environments

Public IPv6, cloud VPC IPv6, and tenant IPv6 are **not** required to run `veer`.

| Scenario | Supported | Recommended backend |
| :--- | :--- | :--- |
| IPv4-only underlay (ISP / cloud VPC) with kernel IPv6 enabled | Yes | `srv6-usid` (default) |
| IPv4-only tenant / service traffic | Yes | `srv6-usid` or `sr-mpls` |
| Host booted with kernel IPv6 disabled (`ipv6.disable=1`) | Yes (requires MPLS kernel modules) | `sr-mpls` |

- **IPv4-only underlay (`srv6-usid`):** WireGuard and GRE underlays stay pure IPv4. `srv6-usid` carries private ULA SIDs (`fd7e:7e00::/32`) inside those tunnels (completely opaque to ISPs and cloud routers) and decapsulates IPv4 tenant traffic with `End.DT46`.
- **Kernel IPv6 disabled (`sr-mpls`):** Set `default_backend = "sr-mpls"` (MPLS over GRE over IPv4, `4 B` per label hop, zero IPv6 in the forwarding plane). Load `mpls_router` and `mpls_iptunnel`, add a GRE-over-WireGuard interface (`mgre-*`) on WireGuard hops (WireGuard forwards IPv4/IPv6 rather than raw MPLS frames), and set `manage_locator_routes = false`.
- **`v0.1.0` startup note:** Even in `sr-mpls` mode, `veerd` in `v0.1.0` still installs two `fd7e:7e00::/32` IPv6 guard rules at startup. Skipping IPv6 guard initialization automatically for pure `sr-mpls` nodes with `ipv6.disable=1` is planned for `v0.2.0`.

## Install from release packages

Cross-distro Linux packages (`amd64` and `arm64`) are defined in [`packaging/nfpm.yaml`](../../../packaging/nfpm.yaml):

```bash
# One-line signed install (all supported Linux distros; supports --repo-only / --dry-run)
curl -fsSL https://williamli0623.github.io/veer/install.sh | sh

# Debian / Ubuntu (signed APT repo)
curl -fsSL https://williamli0623.github.io/veer/veer-archive-keyring.gpg | sudo tee /usr/share/keyrings/veer-archive-keyring.gpg >/dev/null
curl -fsSL https://williamli0623.github.io/veer/apt/veer.list | sudo tee /etc/apt/sources.list.d/veer.list >/dev/null
sudo apt-get update && sudo apt-get install -y veer

# RHEL / Fedora / AlmaLinux / Rocky (signed DNF repo)
curl -fsSL https://williamli0623.github.io/veer/rpm/veer.repo | sudo tee /etc/yum.repos.d/veer.repo >/dev/null
sudo dnf install -y veer

# Alpine (signed APK repo)
wget -qO /etc/apk/keys/veer-release.rsa.pub https://williamli0623.github.io/veer/veer-release.rsa.pub
grep -qxF "https://williamli0623.github.io/veer/apk" /etc/apk/repositories || echo "https://williamli0623.github.io/veer/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add veer

# Arch Linux (signed Pacman repo)
curl -fsSL https://williamli0623.github.io/veer/veer-release.asc -o /tmp/veer-release.asc
sudo pacman-key --add /tmp/veer-release.asc && sudo pacman-key --lsign-key 84CD1E8FC84D9A738FE87774F76E50F057095219
curl -fsSL https://williamli0623.github.io/veer/arch/veer.conf | sudo tee /etc/pacman.d/veer.conf >/dev/null
grep -qxF "Include = /etc/pacman.d/veer.conf" /etc/pacman.conf || echo "Include = /etc/pacman.d/veer.conf" | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Sy --noconfirm veer/veer
```

Installed layout: `/usr/bin/te-{agent,probe,ebpf-ctl,rca}`, `/usr/lib/veer/*.bpf.o`, `/usr/lib/systemd/system/te-{agent,probe}.service`, and `/etc/veer/veerd.toml.example`. For enforcing SELinux hosts, see [`packaging/selinux/README.md`](../../../packaging/selinux/README.md).

## Build and test

```bash
# Run all workspace unit tests
cargo test --workspace

# Cross-compile static musl binaries
cargo build --release --target x86_64-unknown-linux-musl -p veerd -p veerctl
cargo build --release --target aarch64-unknown-linux-musl -p veerd -p veerctl

# Compile eBPF objects (on Linux with clang + libbpf-dev)
make -C ebpf clean all
```

## Minimal `veerd.toml`

`AgentConfig` uses `#[serde(deny_unknown_fields)]`, so unknown keys fail startup immediately.

```toml
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 0xd010

# Anti-flapping and fast keepalive
hysteresis_abs_ms = 3.0
hysteresis_rtt_pct = 0.10
confirm_ticks = 3
min_hold_s = 30
max_hold_s = 600
decay_s = 300
fast_probe_port = 52030
fast_probe_interval_ms = 20
fast_probe_timeout_ms = 80
fast_probe_reflector_ip = "10.99.1.2"

# Optional eBPF and observability integrations
ebpf_pin_dir = "/sys/fs/bpf/te_stage3/maps"
end_bpf_pin_path = "/sys/fs/bpf/tc/globals/end_bpf_stats"
victorialogs_url = "http://<MONITORING_MGMT_IP>:9428/insert/jsonline"
event_log_path = "/var/lib/srv6-lab/events.jsonl"
manage_fwmark_rules = true
manage_locator_routes = true

# Strictly read-only by default (keep false on production production nodes)
agent_write_enabled = false
write_min_interval_s = 30

[node_coords]
"1" = [43.46, -80.52]
"4" = [34.69, 135.50]

[probe]
node_id = 1
node_name = "node-a"
netns = "srv6-lab"
probe_port = 52010
probe_bind = "0.0.0.0"
metrics_bind = "<NODE_MGMT_IP>:9186"
psk_hex = "<64-hex-char-psk>"
probe_interval_ms = 100
mtu_interval_s = 60
lsa_interval_s = 1
lsa_ttl_s = 10
ewma_alpha = 0.2
so_timestamping = false
allow_nonzero_nf_hooks = false
allow_wildcard_metrics_bind = false

[[probe.adjacencies]]
peer_id = 2
peer_name = "node-b"
iface = "wg-b"
local_addr = "10.98.1.1"
remote_addr = "10.98.1.2"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = 300.0

[[policies]]
name = "to-node-d-c10"
endpoint = 4
color = 10
objective = "min-latency"
dst_prefix = "10.99.4.0/24"
table_id = 1010
max_loss_ratio = 0.02
use_residual_bw = false
```

## Configuration reference

### Top-level `AgentConfig` keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `default_backend` | string | `"srv6-usid"` | Data-plane backend: `"srv6-usid"`, `"srv6-full"`, or `"sr-mpls"`. |
| `route_proto` | u8 | `199` | Unassigned `rt_protos` owner ID. Rejects `<= 15`, `42` (`babel`), and `186..=192`. |
| `vrf_name` | string | `"vrf-c10"` | Primary tenant VRF interface inside `netns`. |
| `sr_dev` | string | `"sr0"` | Loopback/dummy device carrying SRv6 locator routes. |
| `usid_prefix` | string | *(config)* | `/32` locator prefix for `srv6-usid`. |
| `full_prefix` | string | *(config)* | Locator prefix for `srv6-full` and `service_chain_sids`. |
| `service_func` | u16 | `0xd010` | Default SRv6 function slot (`>= 0xD000`). |
| `hysteresis_abs_ms` | f64 | `3.0` | Minimum absolute delay gain (ms) before switching. |
| `hysteresis_rtt_pct` | f64 | `0.10` | Minimum relative RTT gain before switching. |
| `confirm_ticks` | u32 | `3` | Consecutive improving ticks required to switch. |
| `min_hold_s` / `max_hold_s` | u64 | `30` / `600` | Hold-down window bounds for exponential damping. |
| `decay_s` | u64 | `300` | Step-wise halving interval for hold-down decay. |
| `offload_compute_thread` | bool | `true` | Offload heavy gauge and CSPF work to the dedicated `veer-compute` thread. |
| `severe_hold_override` | bool | `false` | Opt-in single hold-down override per `max_hold_s` on severe active-path excursion; blocks immediate ping-pong. |
| `fast_probe_port` | u16 | `52030` | UDP port for Color 30 S-BFD keepalive probes. |
| `fast_probe_interval_ms` | u64 | `20` | Color 30 S-BFD transmit interval (ms). |
| `fast_probe_timeout_ms` | u64 | `80` | Color 30 S-BFD failover timeout (ms). |
| `fast_probe_reflector_ip` | IPv4 | `null` | Explicit VRF bind address for the S-BFD reflector socket. |
| `ebpf_pin_dir` | string | `null` | Pinned TCX BPF map directory (for example `/sys/fs/bpf/te_stage3/maps`). |
| `end_bpf_pin_path` | string | `null` | Pinned `End.BPF` stats map path. |
| `victorialogs_url` | string | `null` | Optional `http://` VictoriaLogs JSONL ingest endpoint (no CRLF or userinfo). |
| `event_log_path` | string | `null` | Optional local rotating JSONL event log (rotates at `1 MiB` to `.1`). |
| `node_coords` | map | `{}` | City-level `[lat, lon]` coordinates keyed by node ID string for `/v1/geomap`. |
| `manage_fwmark_rules` | bool | `true` | Automatically install `proto 199` IPv4 fwmark rules. |
| `manage_locator_routes` | bool | `true` | Automatically maintain static `proto 4` IPv6 locator routes. |
| `mpls_neighbors` | map | `{}` | Explicit `iface`, `gateway`, and `mtu` per peer ID for `sr-mpls`. |
| `mpls_adj_labels` / `mpls_node_labels` | map | `{}` | Explicit MPLS labels (`16..=1048575`). |
| `agent_write_enabled` | bool | `false` | Enables bounded-write HTTP API. Requires loopback `metrics_bind` and `>= 32 B` token. |
| `api_write_token` | string | `null` | Bearer token required for bounded-write endpoints (`len >= 32` when enabled). |
| `write_min_interval_s` | u64 | `30` | Minimum monotonic interval between committed bounded-write tunes. |

### `[[policies]]` keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | *(required)* | Unique policy identifier. |
| `endpoint` | u16 | *(required)* | Destination NodeID (must differ from headend). |
| `color` | u8 | *(required)* | TE Color (`10`, `20`, or `30`). |
| `objective` | string | *(required)* | `"min-latency"`, `"widest-path"`, or `"disjoint-pair"`. |
| `dst_prefix` | CIDR | *(required)* | Canonical IPv4 destination prefix (host bits must be zero). |
| `table_id` | u32 | *(required)* | Policy routing table ID (must be `> 255`). |
| `backend` | string | `null` | Optional per-policy override (`"srv6-usid"`, `"srv6-full"`, `"sr-mpls"`). |
| `min_capacity_mbps` | f64 | `null` | Soft capacity threshold for Color 20 pruning. |
| `max_loss_ratio` | f64 | `0.02` | Maximum one-way loss ratio before edge pruning. |
| `fast_probe_src` / `fast_probe_dst` | IPv4 | `null` | Explicit overlay source/destination IPs for Color 30 S-BFD. |
| `primary_probe_table` / `backup_probe_table` | u32 | `null` | Distinct routing tables (`> 255`) for S-BFD primary/backup probes. |
| `use_residual_bw` | bool | `false` | Use residual bandwidth in Color 20 (disabled by default to avoid oscillation). |
| `service_func` | u16 | `null` | Optional per-policy SRv6 function slot (`>= 0xD000`). |
| `service_chain_sids` | list | `[]` | Up to 4 extra IPv6 SIDs under `full_prefix` (`srv6-full` only). |

## Run and verify

```bash
# Start veerd inside isolated netns
/usr/local/bin/veerd --config /etc/veer/veerd.toml

# Verify health, paths, geomap, and metrics
curl -s http://<NODE_MGMT_IP>:9186/healthz
curl -s http://<NODE_MGMT_IP>:9186/v1/paths | jq .
curl -s http://<NODE_MGMT_IP>:9186/v1/geomap | jq '.nodes, .active_routes'
curl -s http://<NODE_MGMT_IP>:9186/metrics | grep '^te_policy_dataplane_in_sync'
```

## HTTP API endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/healthz` | Liveness check (`ok`). |
| `GET` / `HEAD` | `/metrics` | Prometheus exposition (`text/plain; version=0.0.4`). |
| `GET` / `HEAD` | `/v1/graph` (`/v1/graph.json`) | Directed gauge-fixed graph snapshot. |
| `GET` / `HEAD` | `/v1/geomap` (`/v1/geomap.json`) | City-level nodes, directed edges, and active SID stacks for Grafana Geomap. |
| `GET` / `HEAD` | `/v1/paths` (`/v1/policies`) | Current policy paths, MTUs, sync flags, and switch counters. |
| `GET` / `HEAD` | `/v1/events` | Last 64 path-switch and audit events (`application/x-ndjson`). |
| `POST` | `/v1/policies?dry_run=1` | *(requires `agent_write_enabled = true`)* Validates bounds, returns diff and single-use `dry_run_token` (`TTL 60 s`). |
| `POST` | `/v1/policies/tune` | *(requires `agent_write_enabled = true`)* Commits exact dry-run diff after Bearer auth, token match, and rate limit. |

## Hot eBPF rules (`veerctl ebpf`)

```bash
# Initialize default DSCP and probe-port mappings
veerctl ebpf init-defaults --default-color 20 --ef-color 10 --af11-color 30 --probe-port 52010 --sbfd-port 52030

# In versions after v0.8.1: configure the IPv6 SID map without changing colors or control ports
# (add --flex-prefixes fd7e:7e80 if Flex-Algo is configured: the given set replaces the map)
veerctl ebpf sid-sync --usid-prefix fd7e:7e00 --full-prefix fd7e:7e0f

# Manage LPM, DSCP, and 5-tuple flow rules without restarting veerd
veerctl ebpf lpm-set --prefix 10.97.4.2/32 --color 20 --rule-id 42
veerctl ebpf dscp-set --dscp 46 --color 10
veerctl ebpf flow-set --dst 10.97.4.2 --proto tcp --dport 443 --color 10 --rule-id 2
veerctl ebpf stats --prom
```

## Read-only RCA and guardrail CLI (`veerctl`)

```bash
# Evaluate the 12-case chaos RCA suite (target >= 75%)
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend local-claude

# Verify bounded-write guardrails against an isolated loopback test agent
export TE_WRITE_TOKEN="<random-48-char-token>"
cargo run --release -p veerctl -- test-guardrails \
  --agent-url http://127.0.0.1:19186 \
  --token-env TE_WRITE_TOKEN \
  --lifecycle \
  --wait-replay-s 3
```

## Next steps

- Follow the [operations runbook](runbook.md) for rolling upgrades, alert playbooks, and atomic `--rollback`.
