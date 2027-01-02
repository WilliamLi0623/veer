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

- **Wire authentication:** In-band probes and LSAs are authenticated and carry `boot_epoch` anti-replay checks. On `veer/v2` they use BLAKE3-derived keys that are per node but derived from the cluster PSK and the node id, so any holder of the PSK can derive every node's key. On `veer/v3` probes are sent with a pairwise MAC and flooded LSAs with an Ed25519 signature of their origin. A receiver requires these only with `identity.mode = "enforce"` and only once it has itself moved to `veer/v3` (floods: 10 s later); before that, for example while it waits for `legacy-v2` nodes, it accepts well-formed `veer/v2` frames under the PSK from every active node of the registry. Point-to-point `veer/v2` frames are first required to name their direct ingress peer before any receive state is kept, while relayed LSA origins may differ from that peer. In `enforce`, a `veer/v2` frame arriving from a revoked direct peer is dropped. `veer/v2` frames from `legacy-v2` nodes and probes from a peer not yet heard on `veer/v3` in that boot epoch remain supported; in `observe`, valid `veer/v2` frames under the PSK remain accepted.
- **S-BFD keepalives:** probes and replies carry a 16-byte keyed BLAKE3 tag under one key per cluster, `derive_key("veer sbfd v1", psk)`, with no node or pair in it, whatever `identity.mode` is. There is no `boot_epoch`. The reflector answers every authenticated probe addressed to its node id and checks neither sequence nor time. The headend accepts a reply as new only if its sequence is above the last one accepted on that probe slot and its echoed send timestamp is at most 1 s old (reordered and extra copies are handled apart and do not advance the sequence). "Last heard from" is updated before these checks, for any authenticated reply to a probe sent since the slot was bound to its path. A captured reply replayed to the headend, also by someone without the PSK, can therefore keep a dead path from being seen as silent, keep the probe back-off of a silent path from starting, and delay the never-armed verdict on a path that answered fewer than 3 times. A holder of the PSK (including a node removed from the registry) who can deliver UDP into the headend's VRF can forge replies: with the headend's monotonic clock known to within 1 s (its probes carry it), it can keep a dead primary looking alive so that no failover happens while this goes on, make a dead backup look alive, or, with one reply carrying a very large sequence, make later genuine replies on that slot be rejected as replays until the slot is reset or bound again (a path change, the session becoming ready again after it lost its backup, or a `veerd` restart). Revoking a node does not change this key; replacing `psk_hex` on all nodes does.
- **Kernel & namespace isolation:** Forwarding, probes, and eBPF hooks are scoped to an identity-verified isolated `netns` (`NSFS_MAGIC` + `(st_dev, st_ino)` distinct from `/proc/1/ns/net` and `/proc/self/ns/net`, pinned fd preventing TOCTOU) using unassigned `proto 199`; `net.netfilter.nf_hooks_lwtunnel` remains `0`.
- **Execution mode write firewall:** Immutable per-process `--mode observe|simulate|apply` (CLI can only downgrade privilege) enforces a netlink and WireGuard write firewall in `Observe` and `Simulate` modes (`te_write_blocked_total == 0` invariant). In versions after `v0.8.1`, eBPF SID-prefix synchronization is also skipped in those modes and must be preseeded explicitly when a pinned classifier is enabled.
- **eBPF safety:** Userspace verifies map `type`, `key_size`, and `value_size` via `BPF_OBJ_GET_INFO_BY_FD` before element access. Tenant ingress classifiers drop spoofed SRv6 SRH, SID-block, and control-port packets. In `v0.8.1` and earlier the classifier does not inspect a frame with two or more VLAN tags (the kernel delivers it if they are priority tags, VLAN 0), an MPLS frame, a packet whose IP header lies outside the linear area of the buffer, or a routing header behind another extension header, and it does not apply the control-port check to IPv4 fragments; a tenant that can craft such frames can reach those destinations. Versions after `v0.8.1` close these cases, and drop tenant packets that carry another packet (IPIP, IPv6-in-IP, GRE, L2TP, MPLS-in-IP), which the filter cannot look into. By default all of them are dropped. `tenant_tunnels = "drop-local"` drops only those addressed to multicast, broadcast, `0.0.0.0`, an address this node delivers locally, or a neighbor's configured transport or MPLS gateway address. Not covered then: tunnels that end at any other address of any other node, or here after a DNAT rule in the node's namespace, and `seg6local` SIDs outside the configured blocks. The list is kept by `veerd`; while it is stopped, addresses added since are not on it. Tunnels over UDP (VXLAN, Geneve, FOU, GTP) look like any UDP packet and are not covered by either setting: do not end one in the node's namespace on an address that tenants reach. In `v0.8.1` the SID blocks are the two default ones, `fd7e:7e00::/32` and `fd7e:7e0f::/32`. In versions after `v0.8.1`, the SID blocks come from a configuration-driven IPv6 LPM SID-prefix map, which `veerd` (Apply mode, `ebpf_pin_dir` set) or `veerctl ebpf sid-sync` commits. Until then the two default blocks are dropped, as in `v0.8.1`, and custom and Flex-Algo blocks are not protected. On a node with `ebpf_pin_dir` set, `te_ebpf_sid_filter_degraded` is 1 while the classifier does not hold the configured blocks or does not apply `tenant_tunnels`, and 0 when it does.
- **Read-only by default:** `agent_write_enabled` defaults to `false`, and `veerctl init` generates `0600` configs defaulting to `execution_mode = "observe"`. Enabling bounded writes enforces loopback `metrics_bind`, `>= 32 B` Bearer authentication, strict allowlists, hard numeric bounds, single-use BLAKE3-bound dry-run tokens, and monotonic rate limiting.
- **Hardened LLM RCA:** `veerctl` (`te-rca`) runs `local-claude` with cleared environment allowlist, zero built-in tools (`--tools ""`), disabled settings/MCP loading, and a 45 s timeout; LLM output never directly mutates routes.
