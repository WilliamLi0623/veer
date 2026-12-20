# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Use GitHub's private vulnerability reporting form instead:
<https://github.com/WilliamLi0623/veer/security/advisories/new>

Include, where applicable:

- Affected component (`te-agent`, `te-probe`, `te-ebpf-ctl`, `te-rca`, or `ebpf/*.bpf.c`)
- Kernel version, architecture, and data-plane backend (`srv6-usid`, `srv6-full`, or `sr-mpls`)
- Reproduction steps or proof of concept (with all real IPs, keys, PSKs, and tokens redacted)
- Potential impact (for example, netns isolation escape, auth bypass, denial of service, or route hijacking)

## Never Post Publicly

- Cluster PSKs (`psk_hex`), Bearer write tokens (`api_write_token`), or private keys
- Production management IPs, public endpoints, or internal hostnames

## Security Design Highlights

- **Wire authentication:** In-band probes, LSAs, and S-BFD keepalives use BLAKE3-derived per-node keys with `boot_epoch` anti-replay checks.
- **Kernel & namespace isolation:** Forwarding, probes, and eBPF hooks are scoped to an isolated `netns` using unassigned `proto 199`; `net.netfilter.nf_hooks_lwtunnel` remains `0`.
- **eBPF safety:** Userspace verifies map `type`, `key_size`, and `value_size` via `BPF_OBJ_GET_INFO_BY_FD` before element access. Tenant ingress classifiers drop spoofed SRv6 SRH, SID-block, and control-port packets.
- **Read-only by default:** `agent_write_enabled` defaults to `false`. Enabling bounded writes enforces loopback `metrics_bind`, `>= 32 B` Bearer authentication, strict allowlists, hard numeric bounds, single-use BLAKE3-bound dry-run tokens, and monotonic rate limiting.
- **Hardened LLM RCA:** `te-rca` runs `local-claude` with cleared environment allowlist, zero built-in tools (`--tools ""`), disabled settings/MCP loading, and a 45 s timeout; LLM output never directly mutates routes.
