// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded-write guardrail engine for Stage 5 AI TE Agent API.
//!
//! Default: `agent_write_enabled = false` (100% read-only on production soak cluster).
//! Every write requires:
//!   1) Bearer token authentication (constant-time comparison).
//!   2) Strict `#[serde(deny_unknown_fields)]` (rejects scope/topology/security keys).
//!   3) Hard numeric bounds on tunable hysteresis/loss parameters only.
//!   4) Mandatory 2-step dry-run (`POST /v1/policies?dry_run=1`) issuing a single-use
//!      BLAKE3-bound `dry_run_token` (TTL 60 s) consumed by `POST /v1/policies/tune`.
//!   5) Rate limiting (`write_min_interval_s` between commits).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub const DRY_RUN_TTL_S: u64 = 60;
pub const MAX_PENDING_TOKENS: usize = 16;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuneRequest {
    pub policy: String,
    #[serde(default)]
    pub hysteresis_abs_ms: Option<f64>,
    #[serde(default)]
    pub hysteresis_rtt_pct: Option<f64>,
    #[serde(default)]
    pub confirm_ticks: Option<u32>,
    #[serde(default)]
    pub min_hold_s: Option<u64>,
    #[serde(default)]
    pub max_hold_s: Option<u64>,
    #[serde(default)]
    pub max_loss_ratio: Option<f64>,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitTuneRequest {
    pub dry_run_token: String,
    pub policy: String,
    #[serde(default)]
    pub hysteresis_abs_ms: Option<f64>,
    #[serde(default)]
    pub hysteresis_rtt_pct: Option<f64>,
    #[serde(default)]
    pub confirm_ticks: Option<u32>,
    #[serde(default)]
    pub min_hold_s: Option<u64>,
    #[serde(default)]
    pub max_hold_s: Option<u64>,
    #[serde(default)]
    pub max_loss_ratio: Option<f64>,
    pub reason: String,
}

impl CommitTuneRequest {
    pub fn as_tune(&self) -> TuneRequest {
        TuneRequest {
            policy: self.policy.clone(),
            hysteresis_abs_ms: self.hysteresis_abs_ms,
            hysteresis_rtt_pct: self.hysteresis_rtt_pct,
            confirm_ticks: self.confirm_ticks,
            min_hold_s: self.min_hold_s,
            max_hold_s: self.max_hold_s,
            max_loss_ratio: self.max_loss_ratio,
            reason: self.reason.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ParamDiff {
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyTuneSnapshot {
    pub hysteresis_abs_ms: f64,
    pub hysteresis_rtt_pct: f64,
    pub confirm_ticks: u32,
    pub min_hold_s: u64,
    pub max_hold_s: u64,
    pub max_loss_ratio: f64,
}

#[derive(Debug, Clone)]
pub struct TuneCommand {
    pub req: TuneRequest,
    pub diff_summary: String,
}

#[derive(Debug)]
pub struct GuardError {
    pub status: &'static str,
    pub reason: &'static str,
    pub message: String,
}

impl GuardError {
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "error": self.reason,
            "message": self.message,
        })
        .to_string()
    }
}

#[derive(Clone)]
struct PendingToken {
    token: String,
    diff_hash: [u8; 32],
    expires_unix_s: u64,
}

#[derive(Default)]
pub struct GuardCounters {
    pub commits: AtomicU64,
    pub rejects: Mutex<BTreeMap<&'static str, u64>>,
}

impl GuardCounters {
    pub fn inc_reject(&self, reason: &'static str) {
        let mut m = self.rejects.lock().unwrap();
        *m.entry(reason).or_insert(0) += 1;
    }

    pub fn snapshot_rejects(&self) -> BTreeMap<String, u64> {
        self.rejects
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect()
    }
}

struct GuardInner {
    policies: BTreeMap<String, PolicyTuneSnapshot>,
    pending: VecDeque<PendingToken>,
    last_commit_unix_s: Option<u64>,
    nonce: u64,
}

pub struct PolicyGuard {
    enabled: bool,
    token: Option<String>,
    min_interval_s: u64,
    inner: Mutex<GuardInner>,
    pub counters: GuardCounters,
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

fn canonical_diff_hash(req: &TuneRequest) -> [u8; 32] {
    let s = serde_json::to_string(req).expect("TuneRequest serialization is infallible");
    let mut h = blake3::Hasher::new();
    h.update(b"veer-policy-guard-v1:");
    h.update(s.as_bytes());
    *h.finalize().as_bytes()
}

fn validate_bounds(
    req: &TuneRequest,
    cur: &PolicyTuneSnapshot,
) -> Result<Vec<ParamDiff>, GuardError> {
    if req.reason.trim().is_empty()
        || req.reason.len() > 256
        || req.reason.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(GuardError {
            status: "400 Bad Request",
            reason: "invalid_reason",
            message: "reason must be non-empty, <= 256 bytes, and contain no control characters"
                .to_string(),
        });
    }
    let mut diffs = Vec::new();
    if let Some(v) = req.hysteresis_abs_ms {
        if !(v.is_finite() && (1.0..=20.0).contains(&v)) {
            return Err(GuardError {
                status: "403 Forbidden",
                reason: "out_of_bounds",
                message: format!("hysteresis_abs_ms {v} outside [1.0, 20.0]"),
            });
        }
        diffs.push(ParamDiff {
            field: "hysteresis_abs_ms".to_string(),
            before: format!("{:.3}", cur.hysteresis_abs_ms),
            after: format!("{v:.3}"),
        });
    }
    if let Some(v) = req.hysteresis_rtt_pct {
        if !(v.is_finite() && (0.02..=0.30).contains(&v)) {
            return Err(GuardError {
                status: "403 Forbidden",
                reason: "out_of_bounds",
                message: format!("hysteresis_rtt_pct {v} outside [0.02, 0.30]"),
            });
        }
        diffs.push(ParamDiff {
            field: "hysteresis_rtt_pct".to_string(),
            before: format!("{:.3}", cur.hysteresis_rtt_pct),
            after: format!("{v:.3}"),
        });
    }
    if let Some(v) = req.confirm_ticks {
        if !(1..=10).contains(&v) {
            return Err(GuardError {
                status: "403 Forbidden",
                reason: "out_of_bounds",
                message: format!("confirm_ticks {v} outside [1, 10]"),
            });
        }
        diffs.push(ParamDiff {
            field: "confirm_ticks".to_string(),
            before: cur.confirm_ticks.to_string(),
            after: v.to_string(),
        });
    }
    let new_min_hold = req.min_hold_s.unwrap_or(cur.min_hold_s);
    let new_max_hold = req.max_hold_s.unwrap_or(cur.max_hold_s);
    if let Some(v) = req.min_hold_s {
        if !(10..=120).contains(&v) {
            return Err(GuardError {
                status: "403 Forbidden",
                reason: "out_of_bounds",
                message: format!("min_hold_s {v} outside [10, 120]"),
            });
        }
        diffs.push(ParamDiff {
            field: "min_hold_s".to_string(),
            before: cur.min_hold_s.to_string(),
            after: v.to_string(),
        });
    }
    if let Some(v) = req.max_hold_s {
        if !(60..=1800).contains(&v) {
            return Err(GuardError {
                status: "403 Forbidden",
                reason: "out_of_bounds",
                message: format!("max_hold_s {v} outside [60, 1800]"),
            });
        }
        diffs.push(ParamDiff {
            field: "max_hold_s".to_string(),
            before: cur.max_hold_s.to_string(),
            after: v.to_string(),
        });
    }
    if new_min_hold > new_max_hold {
        return Err(GuardError {
            status: "403 Forbidden",
            reason: "out_of_bounds",
            message: format!("resulting min_hold_s ({new_min_hold}) > max_hold_s ({new_max_hold})"),
        });
    }
    if let Some(v) = req.max_loss_ratio {
        if !(v.is_finite() && (0.005..=0.10).contains(&v)) {
            return Err(GuardError {
                status: "403 Forbidden",
                reason: "out_of_bounds",
                message: format!("max_loss_ratio {v} outside [0.005, 0.10]"),
            });
        }
        diffs.push(ParamDiff {
            field: "max_loss_ratio".to_string(),
            before: format!("{:.4}", cur.max_loss_ratio),
            after: format!("{v:.4}"),
        });
    }
    if diffs.is_empty() {
        return Err(GuardError {
            status: "400 Bad Request",
            reason: "empty_change",
            message: "at least one tunable parameter must be specified".to_string(),
        });
    }
    Ok(diffs)
}

impl PolicyGuard {
    pub fn new(
        enabled: bool,
        token: Option<String>,
        min_interval_s: u64,
        policies: BTreeMap<String, PolicyTuneSnapshot>,
    ) -> Self {
        Self {
            enabled,
            token,
            min_interval_s,
            inner: Mutex::new(GuardInner {
                policies,
                pending: VecDeque::new(),
                last_commit_unix_s: None,
                nonce: 0,
            }),
            counters: GuardCounters::default(),
        }
    }

    fn reject(&self, err: GuardError) -> GuardError {
        self.counters.inc_reject(err.reason);
        err
    }

    fn check_auth(&self, auth_header: Option<&str>) -> Result<(), GuardError> {
        if !self.enabled {
            return Err(self.reject(GuardError {
                status: "403 Forbidden",
                reason: "disabled",
                message: "agent_write_enabled is false (read-only mode)".to_string(),
            }));
        }
        let Some(ref expected) = self.token else {
            return Err(self.reject(GuardError {
                status: "403 Forbidden",
                reason: "disabled",
                message: "api_write_token is not configured".to_string(),
            }));
        };
        let supplied = auth_header
            .and_then(|h| {
                h.strip_prefix("Bearer ")
                    .or_else(|| h.strip_prefix("bearer "))
            })
            .map(str::trim)
            .unwrap_or("");
        if supplied.is_empty() || !ct_eq(supplied, expected) {
            return Err(self.reject(GuardError {
                status: "401 Unauthorized",
                reason: "unauthorized",
                message: "missing or invalid Bearer token".to_string(),
            }));
        }
        Ok(())
    }

    pub fn dry_run(
        &self,
        auth_header: Option<&str>,
        body: &str,
        now_mono_s: u64,
    ) -> Result<String, GuardError> {
        self.check_auth(auth_header)?;
        let req: TuneRequest = serde_json::from_str(body).map_err(|e| {
            let (status, reason) = if e.to_string().contains("unknown field") {
                ("403 Forbidden", "forbidden_field")
            } else {
                ("400 Bad Request", "malformed_json")
            };
            self.reject(GuardError {
                status,
                reason,
                message: e.to_string(),
            })
        })?;

        let mut g = self.inner.lock().unwrap();
        let cur = g.policies.get(&req.policy).ok_or_else(|| {
            self.reject(GuardError {
                status: "400 Bad Request",
                reason: "unknown_policy",
                message: format!("unknown policy '{}'", req.policy),
            })
        })?;
        let diffs = validate_bounds(&req, cur).map_err(|e| self.reject(e))?;

        g.nonce += 1;
        let diff_hash = canonical_diff_hash(&req);
        let mut h = blake3::Hasher::new();
        h.update(&diff_hash);
        h.update(&now_mono_s.to_be_bytes());
        h.update(&g.nonce.to_be_bytes());
        let token_hex = h.finalize().to_hex()[..24].to_string();

        g.pending.retain(|p| p.expires_unix_s > now_mono_s);
        while g.pending.len() >= MAX_PENDING_TOKENS {
            g.pending.pop_front();
        }
        g.pending.push_back(PendingToken {
            token: token_hex.clone(),
            diff_hash,
            expires_unix_s: now_mono_s + DRY_RUN_TTL_S,
        });

        Ok(serde_json::json!({
            "dry_run": true,
            "policy": req.policy,
            "diff": diffs,
            "dry_run_token": token_hex,
            "expires_in_s": DRY_RUN_TTL_S,
        })
        .to_string())
    }

    pub fn commit(
        &self,
        auth_header: Option<&str>,
        body: &str,
        now_mono_s: u64,
    ) -> Result<(TuneCommand, String), GuardError> {
        self.check_auth(auth_header)?;
        let raw_val: serde_json::Value = serde_json::from_str(body).map_err(|e| {
            self.reject(GuardError {
                status: "400 Bad Request",
                reason: "malformed_json",
                message: e.to_string(),
            })
        })?;
        if raw_val
            .get("dry_run_token")
            .and_then(|v| v.as_str())
            .is_none_or(str::is_empty)
        {
            return Err(self.reject(GuardError {
                status: "403 Forbidden",
                reason: "missing_dry_run_token",
                message: "every write commit must present a dry_run_token from POST /v1/policies?dry_run=1".to_string(),
            }));
        }
        let creq: CommitTuneRequest = serde_json::from_str(body).map_err(|e| {
            let (status, reason) = if e.to_string().contains("unknown field") {
                ("403 Forbidden", "forbidden_field")
            } else {
                ("400 Bad Request", "malformed_json")
            };
            self.reject(GuardError {
                status,
                reason,
                message: e.to_string(),
            })
        })?;
        let req = creq.as_tune();
        let diff_hash = canonical_diff_hash(&req);

        let mut g = self.inner.lock().unwrap();
        if let Some(last) = g.last_commit_unix_s {
            if now_mono_s.saturating_sub(last) < self.min_interval_s {
                return Err(self.reject(GuardError {
                    status: "429 Too Many Requests",
                    reason: "rate_limited",
                    message: format!("minimum commit interval is {}s", self.min_interval_s),
                }));
            }
        }
        let cur = g
            .policies
            .get(&req.policy)
            .ok_or_else(|| {
                self.reject(GuardError {
                    status: "400 Bad Request",
                    reason: "unknown_policy",
                    message: format!("unknown policy '{}'", req.policy),
                })
            })?
            .clone();
        let diffs = validate_bounds(&req, &cur).map_err(|e| self.reject(e))?;

        g.pending.retain(|p| p.expires_unix_s > now_mono_s);
        let pos = g
            .pending
            .iter()
            .position(|p| ct_eq(&p.token, &creq.dry_run_token) && p.diff_hash == diff_hash)
            .ok_or_else(|| {
                self.reject(GuardError {
                    status: "403 Forbidden",
                    reason: "token_mismatch_or_expired",
                    message: "dry_run_token is invalid, expired, already used, or does not match exact diff".to_string(),
                })
            })?;
        // Single-use consumption!
        g.pending.remove(pos);

        if let Some(snap) = g.policies.get_mut(&req.policy) {
            if let Some(v) = req.hysteresis_abs_ms {
                snap.hysteresis_abs_ms = v;
            }
            if let Some(v) = req.hysteresis_rtt_pct {
                snap.hysteresis_rtt_pct = v;
            }
            if let Some(v) = req.confirm_ticks {
                snap.confirm_ticks = v;
            }
            if let Some(v) = req.min_hold_s {
                snap.min_hold_s = v;
            }
            if let Some(v) = req.max_hold_s {
                snap.max_hold_s = v;
            }
            if let Some(v) = req.max_loss_ratio {
                snap.max_loss_ratio = v;
            }
        }
        g.last_commit_unix_s = Some(now_mono_s);
        self.counters.commits.fetch_add(1, Ordering::Relaxed);

        let diff_summary = diffs
            .iter()
            .map(|d| format!("{}:{}->{}", d.field, d.before, d.after))
            .collect::<Vec<_>>()
            .join(",");
        let resp = serde_json::json!({
            "committed": true,
            "policy": req.policy,
            "diff": diffs,
        })
        .to_string();
        Ok((TuneCommand { req, diff_summary }, resp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_guard(enabled: bool) -> PolicyGuard {
        let mut m = BTreeMap::new();
        m.insert(
            "to-kix-c10".to_string(),
            PolicyTuneSnapshot {
                hysteresis_abs_ms: 3.0,
                hysteresis_rtt_pct: 0.10,
                confirm_ticks: 3,
                min_hold_s: 30,
                max_hold_s: 600,
                max_loss_ratio: 0.02,
            },
        );
        PolicyGuard::new(enabled, Some("secret-tok".to_string()), 30, m)
    }

    #[test]
    fn rejects_when_disabled_or_unauthorized() {
        let off = mk_guard(false);
        assert_eq!(
            off.dry_run(Some("Bearer secret-tok"), "{}", 100)
                .unwrap_err()
                .reason,
            "disabled"
        );
        let on = mk_guard(true);
        assert_eq!(
            on.dry_run(None, "{}", 100).unwrap_err().reason,
            "unauthorized"
        );
        assert_eq!(
            on.dry_run(Some("Bearer wrong"), "{}", 100)
                .unwrap_err()
                .reason,
            "unauthorized"
        );
    }

    #[test]
    fn rejects_forbidden_fields_and_out_of_bounds() {
        let g = mk_guard(true);
        let auth = Some("Bearer secret-tok");
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"to-kix-c10","netns":"prod-net","reason":"bad"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "forbidden_field"
        );
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"to-kix-c10","route_proto":186,"reason":"bad"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "forbidden_field"
        );
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"to-kix-c10","hysteresis_abs_ms":0.2,"reason":"too low"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "out_of_bounds"
        );
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"to-kix-c10","hysteresis_abs_ms":50.0,"reason":"too high"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "out_of_bounds"
        );
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"to-kix-c10","min_hold_s":100,"max_hold_s":80,"reason":"inverted"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "out_of_bounds"
        );
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"to-kix-c10","max_loss_ratio":0.5,"reason":"too loose"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "out_of_bounds"
        );
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"nope","hysteresis_abs_ms":4.0,"reason":"missing"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "unknown_policy"
        );
    }

    #[test]
    fn enforces_dry_run_single_use_expiry_tamper_and_rate_limit() {
        let g = mk_guard(true);
        let auth = Some("Bearer secret-tok");
        let req_json = r#"{"policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"damp jitter"}"#;

        // Missing token rejected
        assert_eq!(
            g.commit(auth, req_json, 100).unwrap_err().reason,
            "missing_dry_run_token"
        );

        // Dry run issues token
        let dr: serde_json::Value =
            serde_json::from_str(&g.dry_run(auth, req_json, 100).unwrap()).unwrap();
        let tok = dr["dry_run_token"].as_str().unwrap();

        // Tampered payload rejected
        let tampered = format!(
            r#"{{"dry_run_token":"{tok}","policy":"to-kix-c10","hysteresis_abs_ms":6.0,"reason":"damp jitter"}}"#
        );
        assert_eq!(
            g.commit(auth, &tampered, 105).unwrap_err().reason,
            "token_mismatch_or_expired"
        );

        // Exact match commits cleanly
        let ok_body = format!(
            r#"{{"dry_run_token":"{tok}","policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"damp jitter"}}"#
        );
        let (cmd, _) = g.commit(auth, &ok_body, 110).unwrap();
        assert_eq!(cmd.req.hysteresis_abs_ms, Some(5.0));
        assert_eq!(g.counters.commits.load(Ordering::Relaxed), 1);

        // Immediate retry rejected by rate limiter
        assert_eq!(
            g.commit(auth, &ok_body, 115).unwrap_err().reason,
            "rate_limited"
        );

        // After rate limit expires, replay of consumed token still rejected!
        assert_eq!(
            g.commit(auth, &ok_body, 200).unwrap_err().reason,
            "token_mismatch_or_expired"
        );

        // Expired token rejected
        let dr2: serde_json::Value =
            serde_json::from_str(&g.dry_run(auth, req_json, 300).unwrap()).unwrap();
        let tok2 = dr2["dry_run_token"].as_str().unwrap();
        let exp_body = format!(
            r#"{{"dry_run_token":"{tok2}","policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"damp jitter"}}"#
        );
        assert_eq!(
            g.commit(auth, &exp_body, 400).unwrap_err().reason,
            "token_mismatch_or_expired"
        );
    }

    #[test]
    fn rejects_control_chars_nonfinite_and_evicts_old_tokens() {
        let g = mk_guard(true);
        let auth = Some("Bearer secret-tok");
        assert_eq!(
            g.dry_run(
                auth,
                r#"{"policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"bad\nAUDIT forged"}"#,
                100
            )
            .unwrap_err()
            .reason,
            "invalid_reason"
        );
        let snap = PolicyTuneSnapshot {
            hysteresis_abs_ms: 3.0,
            hysteresis_rtt_pct: 0.1,
            confirm_ticks: 3,
            min_hold_s: 30,
            max_hold_s: 600,
            max_loss_ratio: 0.02,
        };
        let nan_req = TuneRequest {
            policy: "to-kix-c10".to_string(),
            hysteresis_abs_ms: Some(f64::NAN),
            hysteresis_rtt_pct: None,
            confirm_ticks: None,
            min_hold_s: None,
            max_hold_s: None,
            max_loss_ratio: None,
            reason: "nan check".to_string(),
        };
        assert_eq!(
            validate_bounds(&nan_req, &snap).unwrap_err().reason,
            "out_of_bounds"
        );
        let inf_req = TuneRequest {
            hysteresis_abs_ms: Some(f64::INFINITY),
            ..nan_req
        };
        assert_eq!(
            validate_bounds(&inf_req, &snap).unwrap_err().reason,
            "out_of_bounds"
        );

        // Queue eviction: issuing > MAX_PENDING_TOKENS evicts the oldest token.
        let req_json = r#"{"policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"evict"}"#;
        let first: serde_json::Value =
            serde_json::from_str(&g.dry_run(auth, req_json, 100).unwrap()).unwrap();
        let first_tok = first["dry_run_token"].as_str().unwrap().to_string();
        for i in 0..MAX_PENDING_TOKENS {
            let _ = g.dry_run(auth, req_json, 101 + i as u64).unwrap();
        }
        let body = format!(
            r#"{{"dry_run_token":"{first_tok}","policy":"to-kix-c10","hysteresis_abs_ms":5.0,"reason":"evict"}}"#
        );
        assert_eq!(
            g.commit(auth, &body, 120).unwrap_err().reason,
            "token_mismatch_or_expired"
        );
    }
}
