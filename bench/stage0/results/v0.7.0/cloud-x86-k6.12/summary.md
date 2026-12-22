# PQ Stage 0 Results (`cloud-x86-k6.12`)

- Kernel: `6.12.117+deb13-cloud-amd64` (`x86_64`)
- Root netns byte-identical before/after: `True`
- Result: `5/5` PASS

| Case | Status | Measured Metrics |
| :--- | :--- | :--- |
| `PQ0-1` | **PASS** | `{"install_skew_ms": 800, "lost": 0, "received": 200, "sent": 200}` |
| `PQ0-4` | **PASS** | `{"netlink_readback_match": true, "wg_cli_present": true}` |
| `PQ0-2` | **PASS** | `{"fresh_mismatch_hs_a": 0, "old_session_rx_during_mismatch": 50, "reinit_mismatch_hs_a": 0}` |
| `PQ0-3` | **PASS** | `{"responder_advances_under_mismatch": false, "responder_after_reinit": 1797914189, "responder_before_reinit": 1797914189, "responder_fresh_tv_sec": 0, "selected_max_stall_detector": "tv_sec_frozen_135s"}` |
| `PQ0-5` | **PASS** | `{"netlink_all_zero": true, "wg_cli_none": true}` |
