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

## 2. Native `veer-pqk/1` in `v0.7.0` (Default Off)

Starting in `v0.7.0` (see [`docs/plans/v0.7.0.md`](plans/v0.7.0.md) Section 2.2), `veerd` integrates a clean-room, pure-Rust hybrid **`ML-KEM-768 + X25519`** PSK rotator (`ml-kem = "=0.3.7"`, `Apache-2.0 OR MIT`, zero C dependencies, zero `dalek`) directly inside `veerd` behind `wg_pq_psk_enabled = false`:

- Runs over an isolated UDP port (`wg_pq_port = 52040`, magic `"VPQK"`) inside the WireGuard tunnel (immune to outer NAT/roaming) with `<= 1,232 B` fragments.
- Authenticates via existing `NodeIdentity::sign` + `VerifiedRegistry` (automatic revocation coupling, zero `registry.toml` schema changes, zero `veer/v3` wire changes) and binds both peers' WireGuard public keys into the KEM transcript.
- Uses M1-M4 two-phase commit triggered on `WGPEER_A_LAST_HANDSHAKE_TIME` advance plus an in-memory `{K_prev, K_cur, all-zero}` anti-deadlock ladder and immediate `zeroize` of Netlink buffers (`encode_wg_set_psk_body`, `set_peer_psk`, `verify_peer_psk`).
- Never persists PSKs to `wg_state_path`, logs, metrics, or `Debug`; `veerd --rollback` freezes rotation without single-sided PSK rollback.
- Upgrades `veer/v3` point-to-point `pair-MAC` keys to forward-secret hybrid PQ authentication (`veer/v3/pair-mac-pq`) with 0 extra wire bytes.

### 2.1 PQ Stage 0 Real-Kernel Verification (`PQ0-1` .. `PQ0-5`)

Before implementing the rotator state machine, [`scripts/lab/stage0-pq.sh`](../scripts/lab/stage0-pq.sh) verified all 5 WireGuard kernel PSK invariants inside ephemeral `srv6-lab-pq-*` namespaces on both target kernels (`root_netns_byte_identical = true`):

- Linux `7.0.14-34-pve` (`x86_64`): [`bench/stage0/results/v0.7.0/dual-xeon-k7.0/summary.md`](../bench/stage0/results/v0.7.0/dual-xeon-k7.0/summary.md) (**5/5 PASS**)
- Linux `6.12.117+deb13-cloud-amd64` (`x86_64`): [`bench/stage0/results/v0.7.0/cloud-x86-k6.12/summary.md`](../bench/stage0/results/v0.7.0/cloud-x86-k6.12/summary.md) (**5/5 PASS**)

| Case | Linux `6.12 LTS` & `7.0` | Verified Result & Binding Decision |
| :--- | :--- | :--- |
| **`PQ0-1`** | **PASS** | Mid-session PSK update with 800 ms install skew delivered **200/200** UDP packets (0 loss; active keypairs unaffected) |
| **`PQ0-2`** | **PASS** | Mismatched PSK prevents new handshakes (`hs_a = 0`) while active session keypairs keep carrying **50/50** packets until `REJECT_AFTER_TIME` |
| **`PQ0-3`** | **PASS** | Responder `WGPEER_A_LAST_HANDSHAKE_TIME` (`tv_sec`) stays **frozen** under PSK mismatch on both kernels (both fresh and re-initiated) -> selects exact monotonic `tv_sec_frozen_135s` stall detector for both min and max sides |
| **`PQ0-4`** | **PASS** | `NETLINK_GENERIC` `WG_CMD_GET_DEVICE` returns exact `WGPEER_A_PRESHARED_KEY` under `CAP_NET_ADMIN` -> enables constant-time `verify_peer_psk` 2PC read-back |
| **`PQ0-5`** | **PASS** | Recreated WireGuard interface yields an all-zero 32 B PSK -> confirms reboot fallback to `all-zero` ladder rung |

### 2.2 Configuration, Doctor #17, Metrics & Operations (`PR 5`)

Enable native `veer-pqk/1` on `veerd` nodes running `identity.mode = "observe"` or `"enforce"` with PSK writes granted:

```toml
wg_psk_write_enabled = true # grants PSK writes only (allowed even with nat_role = "disabled")
wg_pq_psk_enabled = true   # default false; opt-in per node
wg_pq_port = 52040         # >= 1024, distinct from probe.probe_port and fast_probe_port
wg_pq_drain = false        # set true for one final M1..M4 commit to all-zero before decommissioning
```

- **Write gates:** `wg_endpoint_write_enabled` (NAT traversal endpoint writes) and `wg_psk_write_enabled` (PSK writes) are optional booleans; when unset each inherits `wg_write_enabled`, so `wg_write_enabled = true` keeps working and grants both (endpoint writes still require `nat_role != "disabled"`). An explicit value overrides the umbrella in either direction. Validation rejects `wg_endpoint_write_enabled = true` with `nat_role = "disabled"`, `wg_psk_write_enabled = true` without `wg_pq_psk_enabled = true`, and `wg_pq_psk_enabled = true` with PSK writes off. `wg_state_path` is required only when endpoint writes are on and `nat_role != "disabled"`. `execution_mode = "observe"`/`"simulate"` blocks both regardless of these keys.
- **Downgrading to `v0.7.0`:** `v0.7.0` rejects a config that sets either new key, and it requires `wg_write_enabled = true` for `wg_pq_psk_enabled = true`, so the recommended config above must be edited, not just trimmed. Delete both keys and set `wg_write_enabled = true`. `v0.7.0` also writes NAT endpoints under that one gate: if this node has endpoint writes off and `nat_role` other than `"disabled"`, set `nat_role = "disabled"` (which also stops its NAT-traversal signalling) or follow the alternatives in the [downgrade procedure](runbook.md#downgrading-from-v080-to-v070). Validate with `veerd.prev --config /etc/veer/veerd.toml --check-config` before swapping binaries.
- **Key schedule & authentication:** Each `WGPEER_A_LAST_HANDSHAKE_TIME` advance triggers an M1..M4 two-phase commit initiated by `min(node_id)`. Messages are fragmented to `<= 1,232 B`, verified in strict order (header -> overlay source IP -> `VerifiedRegistry` active lookup -> reassembly -> `(session_id, rot_seq)` dedup with cached M4 replay -> M1 rate limit 1/10s burst 2 -> Ed25519 / `K_confirm` -> `ML-KEM-768 + X25519`), and bound to both peers' WireGuard public keys.
- **Keygen pacing:** `min` starts at most 8 new rotations per 1 s tick (above 256 initiating peer transports, their count / 32 rounded up). With 32 or more PQ peer transports, each one's first rotation after `veerd` starts is additionally delayed by a fixed per-(node, peer, transport) jitter of under 4 s (observed on the 1 s tick). A deferred rotation stays queued for at most about 36 s, inside the 65 s commit window. The wire format and responders are unaffected.
- **Anti-deadlock ladder (`tv_sec_frozen_135s`):** If `tx_bytes` changed in the last 10 s (or no handshake has completed yet since boot) while `last_handshake_unix_s` stays unchanged for 135 s (monotonic time, immune to backward wall-clock steps and counter resets), `min` steps to `K_prev` at 135 s (or skips `prev` if absent and waits until 150 s) and to all-zero at 150 s; `max` steps to all-zero at 165 s. A peer operating on all-zero is reported under `te_wg_pq_psk_state{state="degraded_zero"}` and rotates back to `pq` on the next handshake change, unless a non-zero PSK that `veerd` did not write has latched `external_writer` (see below). Peers are only counted under `state="pq"` after at least one verified rotation commit.
- **Deployment prerequisites & disclosed downgrade trade-off:**
  - Leave static `PresharedKey` **unset** in WireGuard interface configs (`wg-quick` / `systemd-networkd`) when running native `veer-pqk/1` (`veerctl doctor` check #17 warns on non-zero PSKs with no handshake).
  - Re-creating a WireGuard interface under a running `veerd` (`wg-quick down/up`) is detected via `ifindex` change and all-zero kernel PSK inspection and recovers automatically without tripping `external_writer`. A rotation already in progress when the interface is re-created is completed on the new interface.
  - **Disclosed active-attacker trade-off:** By design, the availability-first anti-deadlock ladder steps to an all-zero PSK after ~165 s of continuous handshake blocking so nodes cannot permanently brick after an unannounced peer reboot. An on-path active attacker who blocks WireGuard handshakes for ~165 s can therefore force a temporary classical-only (`degraded_zero`) session until the next rekey; A fail-closed `wg_pq_strict` mode is **not** in `v0.8.0` or `v0.8.1`; it is deferred to the [`v0.9.0` backlog](plans/v0.9.0.md). There is no such key: a config that sets it is rejected at startup.
- **Safety & external-writer protection:** PSKs exist only in RAM (`zeroize` on drop, `LimitCORE=0` in systemd units) and are never written to `wg_state_path`, logs, metrics, `/v1/*`, or `Debug`. `veerd --rollback` freezes rotation without writing PSKs. If an external writer (such as Rosenpass) writes a different non-zero kernel PSK after the first rotation, `veerd` halts rotation (including ladder writes and the revert after a NACK) for that peer and increments `te_wg_pq_rotations_total{result="external_writer"}`. Once `veerd` has written the all-zero PSK, a non-zero kernel PSK seen by its 1 s device poll latches the same way, even if no rotation has completed since `veerd` started. The latch is not cleared by removing the foreign key: the link can then run again on the all-zero PSK, but the peer is counted in neither `pq` nor `degraded_zero` and gets no PQ protection from this side. Remove the external writer, then restart `veerd`. This also applies to a key removed shortly after it was written, and to an identical static `PresharedKey` re-applied on both sides. A PSK write that returns an error is read back and reconciled (held until a read succeeds, during which the ladder does not write for that peer), so `veerd`'s own unconfirmed writes are never treated as an external writer.
- **Diagnostics & observability:** `veerctl doctor` check #17 (`wg_pq_psk`) validates config gates, transport `wg_public_key` coverage, `wireguard` genl availability, aggregate zero-PSK peer count (constant-time check, no key output), static non-zero PSK without handshake, Netlink audit errors, and stalled peers (`age > 135 s`). Ten constant-cardinality Prometheus series are exported: `te_wg_pq_psk_state{state="pq|degraded_zero"}`, `te_wg_pq_rotations_total{result="ok|nack|timeout|bad_auth|external_writer"}`, `te_wg_pq_ladder_steps_total{rung="prev|zero"}`, and `te_wg_pq_kem_us_total`.
- **Clean decommission (`wg_pq_drain = true`):** Set on the fleet (or `min` node) to perform one final M1..M4 commit installing the all-zero PSK on both peers, then halt rotation without disrupting active WireGuard sessions.

### 2.2.1 Bounded model check

`crates/veerd/src/pqk_model.rs` drives two real rotators over a mock WireGuard kernel. It explores every schedule with at most `F` faults in `H` steps from 15 starting states (loss, delay and duplication of datagrams, whole or per fragment, `veerd` restart, reboot, interface reset, backward or colliding wall clock, foreign PSK write, netlink errors), checks the safety properties after each step, and requires every state reached to reconverge once faults stop (matching PSKs within 180 s, both sides `pq` within 200 s of model time). Delivering a delayed or duplicated datagram costs no extra fault. CI runs `F = 1, H = 14`, and also `F = 2, H = 14` when a `pqk*.rs` file changes (`cargo test -p veerd pqk1_model_check_deep -- --ignored`, about 3 minutes). This is bounded testing against a model of the kernel, not a proof; it does not cover more than two nodes, M1 pacing, registry revocation or pair-MAC agreement.

One known gap is excluded from the search; a test (`pqk1_model_known_gap_*`) pins its present failure:

- A rotation that starts over an unacknowledged one replaces `k_prev`. If it also loses its M3, recovery goes through the all-zero rungs instead of the 135 s `prev` rung.

### 2.3 0-Byte PQ `veer/v3` Pair-MAC & Dual-Kernel T2 Fault Suite (`PR 6`)

Once a peer's `TransportId::PRIMARY` (`tx_id = 1`) `veer-pqk/1` rotation commits a fresh hybrid epoch secret `S_e`, `veerd` automatically upgrades all point-to-point `veer/v3` frames (`Probe`, `MtuProbe`, `Csnp`, `StructureAck`) with **0 extra wire bytes**:

- **Hybrid key derivation:** `k_pq = blake3::derive_key("veer/v3/pair-mac-pq", classic_pair_key || S_e || min_id || max_id)` (never weaker than classical X25519+BLAKE3 `classic_pair_key`).
- **Dual-key transition & classic latch:** `min` switches transmit key after M4 `ok` (and immediately accepts the new key receive-only once M3 is sent so a lost M4 causes 0 `bad_sig`), `max` switches after valid M3. Receivers try `{k_pq_cur, k_pq_prev, k_pq_rx_pending, k_classic}` in order (`verify_v3_p2p_frame_keys`). After the first `k_pq`-verified frame from a peer, `k_classic` latches off to prevent downgrade. On `degraded_zero` (WireGuard PSK ladder fallback or live interface re-creation), `S_e` remains valid in RAM so `k_pq_cur` is kept for both TX and RX across all transports while `k_classic` is unlatched for RX; if the peer actually restarted, its authenticated `v3` `boot_epoch` advance drops older-epoch PQ keys and falls back to `k_classic` in both directions until the next rotation commits.
- **Telemetry:** Exports 3 constant-cardinality Prometheus series: `te_identity_pair_mac_total{key="pq_cur|pq_prev|classic"}`.
- **Real-kernel T2 suite:** [`scripts/test-wg-pq-psk-netns.sh`](../scripts/test-wg-pq-psk-netns.sh) validates all real-kernel scenarios (`PQ-1..PQ-9`: 10 steady rotations with 0 loss + `Noise_IKpsk2` re-handshake proof, 3 s install skew, M4 drop + cached replay with 0 `bad_sig`, M3 drop -> ladder rung `prev`, max & min single-side `veerd` restarts, max reboot, live `wg0` re-creation under running `veerd`, foreign PSK over the zero rung, min reboot -> max zero rung, `--rollback` PSK freeze, production non-fault-inject `veerd` + natural 120 s WireGuard `REKEY_AFTER_TIME`, and two-transport PQ resilience under primary blackhole + live primary re-creation) plus root-netns zero-contamination in dedicated `pq` shards of `kernel-t2.yml` on both Linux `7.0.x` and `6.12 LTS`.
