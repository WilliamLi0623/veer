# Post-Quantum WireGuard Interoperability & Native `veer-pqk/1`

`veer` keeps WireGuard data-plane tunnels inside the stock Linux `wireguard.ko` kernel module (no DKMS forks, no C dependencies). Post-quantum confidentiality against Harvest-Now-Decrypt-Later (HNDL) adversaries on WireGuard's `Noise_IKpsk2` handshake is achieved by periodically rotating the kernel peer's 256-bit `PresharedKey` (`WGPEER_A_PRESHARED_KEY`), adding **0 extra bytes per packet** and **0 extra data-plane CPU**.

## 1. Interim Deployment on `v0.6.x`: External Rosenpass

Operators who need post-quantum WireGuard PSKs immediately on `v0.6.x` can run external **Rosenpass** alongside `veerd` inside `netns: srv6-lab` with zero code changes:

- **Why coexistence is safe on `v0.6.x`**: `veerd v0.6.x` only writes `WGPEER_A_ENDPOINT` (when `nat_role != "disabled"` and `wg_write_enabled = true`) and ignores `WGPEER_A_PRESHARED_KEY` on both reads and writes (`crates/veer-dataplane/src/wg_netlink.rs`). Rosenpass only writes `WGPEER_A_PRESHARED_KEY`. Their Netlink write sets are disjoint.
- **Setup rules**:
  1. Run Rosenpass inside the same isolated network namespace (`ip netns exec srv6-lab rosenpass ...`) targeting the `wg-*` interfaces.
  2. Leave static `PresharedKey` unset in WireGuard interface configs so Rosenpass owns the PSK slot cleanly.
  3. Keep `veerd` `nat_role = "disabled"` on links where Rosenpass relies on fixed underlay endpoints.
- **Disclosed limitations of external Rosenpass**:
  - **C dependency (`liboqs`)**: Rosenpass links `liboqs` / Classic McEliece; `veer` does not bundle or depend on it.
  - **NAT roaming mismatch**: If `veerd` `wg_nat` updates a WireGuard peer's outer endpoint after NAT rebinding, external Rosenpass is unaware of the new endpoint and stops rotating PSKs until manually reconfigured.
  - **No `VerifiedRegistry` revocation coupling**: Revoking a node in `veer`'s admin-signed `registry.toml` does not automatically stop Rosenpass PSK exchange.
  - **Mutual exclusion with `v0.7.0` native PQ**: Never run external Rosenpass on the same WireGuard interface once `v0.7.0` `wg_pq_psk_enabled = true` is enabled (`veerctl doctor` check #17 and runtime `external_writer` detection guard against dual writers).

## 2. Native `veer-pqk/1` in `v0.7.0` (Planned, Default Off)

Starting in `v0.7.0` (see [`docs/plans/v0.7.0.md`](plans/v0.7.0.md) Section 2.2), `veerd` integrates a clean-room, pure-Rust hybrid **`ML-KEM-768 + X25519`** PSK rotator (`ml-kem = "=0.3.7"`, `Apache-2.0 OR MIT`, zero C dependencies, zero `dalek`) directly inside `veerd` behind `wg_pq_psk_enabled = false`:

- Runs over an isolated UDP port (`wg_pq_port = 52040`, magic `"VPQK"`) inside the WireGuard tunnel (immune to outer NAT/roaming) with `<= 1,232 B` fragments.
- Authenticates via existing `NodeIdentity::sign` + `VerifiedRegistry` (automatic revocation coupling, zero `registry.toml` schema changes, zero `veer/v3` wire changes) and binds both peers' WireGuard public keys into the KEM transcript.
- Uses M1-M4 two-phase commit triggered on `WGPEER_A_LAST_HANDSHAKE_TIME` advance plus an in-memory `{K_prev, K_cur, all-zero}` anti-deadlock ladder and immediate `zeroize` of Netlink buffers.
- Never persists PSKs to `wg_state_path`, logs, metrics, or `Debug`; `veerd --rollback` freezes rotation without single-sided PSK rollback.
- Upgrades `veer/v3` point-to-point `pair-MAC` keys to forward-secret hybrid PQ authentication (`veer/v3/pair-mac-pq`) with 0 extra wire bytes.
