# Security Policy

## Supported Versions

Current practice: only the latest minor release line receives security fixes. There is no long-term support branch.

| Version | Supported |
| :--- | :--- |
| Latest minor release | Yes |
| Older minor releases | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Use GitHub's private vulnerability reporting form instead:
<https://github.com/WilliamLi0623/veer/security/advisories/new>

Include, where applicable:

- Affected component (`veerd`, `veerctl`, `ebpf/*.bpf.c`, or packaging scripts)
- Kernel version, architecture, and data-plane backend (`srv6-usid`, `srv6-full`, or `sr-mpls`)
- Reproduction steps or proof of concept (with all real IPs, keys, PSKs, and tokens redacted)
- Potential impact (for example, netns isolation escape, auth bypass, denial of service, or route hijacking)

## Never Post Publicly

- Cluster PSKs (`psk_hex`), Bearer write tokens (`api_write_token`), or private keys
- Production management IPs, public endpoints, or internal hostnames

## Security Design Highlights

- **Wire authentication:** In-band probes, LSAs, and S-BFD keepalives use BLAKE3-derived per-node keys with `boot_epoch` anti-replay checks.
- **Kernel & namespace isolation:** Forwarding, probes, and eBPF hooks are scoped to an identity-verified isolated `netns` (`NSFS_MAGIC` + `(st_dev, st_ino)` distinct from `/proc/1/ns/net` and `/proc/self/ns/net`, pinned fd preventing TOCTOU) using unassigned `proto 199`; `net.netfilter.nf_hooks_lwtunnel` remains `0`.
- **Execution mode write firewall:** Immutable per-process `--mode observe|simulate|apply` (CLI can only downgrade privilege) enforces a netlink and WireGuard write firewall in `Observe` and `Simulate` modes (`te_write_blocked_total == 0` invariant).
- **eBPF safety:** Userspace verifies map `type`, `key_size`, and `value_size` via `BPF_OBJ_GET_INFO_BY_FD` before element access. Tenant ingress classifiers drop spoofed SRv6 SRH, SID-block, and control-port packets. In `v0.8.1` and earlier the classifier does not inspect a frame with two or more VLAN tags (the kernel delivers it if they are priority tags, VLAN 0), a packet whose IP header lies outside the linear area of the buffer, or a routing header behind another extension header, and it does not apply the control-port check to IPv4 fragments; a tenant that can craft such frames can reach those destinations. Versions after `v0.8.1` close these cases, and drop tenant packets that carry another packet (IPIP, IPv6-in-IP, GRE, L2TP, MPLS-in-IP), which the filter cannot look into. By default all of them are dropped. `tenant_tunnels = "drop-local"` drops only those addressed to multicast, broadcast, `0.0.0.0`, an address this node delivers locally, or a neighbor's configured transport or MPLS gateway address. Not covered then: tunnels that end at any other address of any other node, or here after a DNAT rule in the node's namespace, and `seg6local` SIDs outside the configured blocks. The list is kept by `veerd`; while it is stopped, addresses added since are not on it. Tunnels over UDP (VXLAN, Geneve, FOU, GTP) look like any UDP packet and are not covered by either setting: do not end one in the node's namespace on an address that tenants reach. In `v0.8.1` the SID blocks are the two default ones, `fd7e:7e00::/32` and `fd7e:7e0f::/32`. In versions after `v0.8.1`, the SID blocks come from a configuration-driven IPv6 LPM SID-prefix map, which `veerd` (Apply mode, `ebpf_pin_dir` set) or `veerctl ebpf sid-sync` commits. Until then the two default blocks are dropped, as in `v0.8.1`, and custom and Flex-Algo blocks are not protected. On a node with `ebpf_pin_dir` set, `te_ebpf_sid_filter_degraded` is 1 while the classifier does not hold the configured blocks or does not apply `tenant_tunnels`, and 0 when it does.
- **Read-only by default:** `agent_write_enabled` defaults to `false`, and `veerctl init` generates `0600` configs defaulting to `execution_mode = "observe"`. Enabling bounded writes enforces loopback `metrics_bind`, `>= 32 B` Bearer authentication, strict allowlists, hard numeric bounds, single-use BLAKE3-bound dry-run tokens, and monotonic rate limiting.
- **Hardened LLM RCA:** `veerctl` (`te-rca`) runs `local-claude` with cleared environment allowlist, zero built-in tools (`--tools ""`), disabled settings/MCP loading, and a 45 s timeout; LLM output never directly mutates routes.
