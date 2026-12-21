# Optional Module: Read-Only RCA & Bounded-Write Guardrails (`veerctl`)

> **Completely optional and off by default.** `veer`'s routing, telemetry, eBPF classification, and failover loops **never** depend on `veerctl` or any LLM. You do not need to build or run `veerctl` to use `veer`.

## What it does

- **`crates/veerctl` (read-only CLI):**
  - `heuristic` backend: deterministic anomaly classifier over multi-node edge/node/event snapshots.
  - `local-claude` backend: invokes an external `claude` CLI on anonymized raw JSON (`edges`, `nodes`, `events` — zero `case_id`, `node_name`, or `policy` labels) with cleared environment allowlist, `--tools ""`, `--setting-sources ""`, `--strict-mcp-config`, and a 45 s timeout.
  - Output is strictly informational JSON and is **never** wired directly to route mutations.
- **`PolicyGuard` (`crates/veerd/src/policy_guard.rs`):**
  - **Disabled by default (`agent_write_enabled = false`)**, leaving all HTTP endpoints strictly read-only.
  - When explicitly enabled for bounded parameter tuning (only hysteresis and loss thresholds, never topology/netns/protocol/security keys), `AgentConfig::validate()` requires:
    - loopback-only `metrics_bind`, and
    - `api_write_token` length `>= 32` bytes.
  - Every write requires Bearer authentication, strict `#[serde(deny_unknown_fields)]`, control-character-free `reason`, hard numeric bounds, `try_reserve()` channel reservation before committing, monotonic rate limiting (`write_min_interval_s`), and a single-use BLAKE3-bound `dry_run_token` (`TTL = 60 s`) from `POST /v1/policies?dry_run=1` before `POST /v1/policies/tune`.
  - Parameter tunes are in-memory only and do not persist across daemon restarts.

## Evaluation & Verification

On the 12-case anonymized chaos evaluation suite (`eval/rca-cases/`):

- `heuristic`: **`12/12` (`100.0%`)**
- `local-claude` (`claude-haiku-4-5-20251001`): **`11/12` (`91.7%`)** (one borderline `sub_hysteresis_jitter` case predicted `healthy`)

For structured telemetry inputs, the deterministic `heuristic` backend is faster, free, and at least as accurate; the LLM backend only provides optional natural-language synthesis.

```bash
# Run the deterministic heuristic evaluation
cargo run --release -p veerctl -- eval-suite --dir eval/rca-cases --backend heuristic

# Verify bounded-write guardrails against an isolated loopback test instance
export TE_WRITE_TOKEN="<random-48-char-token>"
cargo run --release -p veerctl -- test-guardrails \
  --agent-url http://127.0.0.1:19186 \
  --token-env TE_WRITE_TOKEN \
  --lifecycle \
  --wait-replay-s 3
```
