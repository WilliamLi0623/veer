## Summary

Describe the problem solved and the minimal changes made.

## Checklist

- [ ] Code is clean-room original under `MIT OR Apache-2.0` (zero copied AGPL code) and new source files include `SPDX-License-Identifier: MIT OR Apache-2.0`.
- [ ] `cargo test --workspace` passes.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes.
- [ ] Cross-builds (`x86_64` / `aarch64` musl) or `make -C ebpf` checked if relevant files changed.
- [ ] No real public/Tailscale IPs, keys, PSKs, tokens, or internal hostnames are included.
- [ ] Architecture, wire-format, or security-boundary changes are recorded in `DECISIONS.md`.
- [ ] Shell scripts remain LF and executable (`+x`).
