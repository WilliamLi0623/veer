use serde::Serialize;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use te_common::TeEvent;
use te_probe::clock::process_rss_bytes;
use te_probe::metrics::{render_graph_json, render_prometheus, TelemetrySnapshot};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize)]
pub struct PolicyPathSnapshot {
    pub name: String,
    pub endpoint: u16,
    pub color: u8,
    pub table_id: u32,
    pub dst_prefix: String,
    pub backend: String,
    pub active_hops: Vec<u16>,
    pub backup_hops: Vec<u16>,
    pub active_cost_ms: f64,
    pub route_mtu: u32,
    pub inner_mtu: u16,
    pub summary: String,
    pub switches: u64,
    pub frozen: bool,
    pub using_backup: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AgentSnapshot {
    pub telemetry: TelemetrySnapshot,
    pub paths: Vec<PolicyPathSnapshot>,
    pub events: VecDeque<TeEvent>,
    pub dataplane_verify_errors: u64,
    pub dataplane_apply_errors: u64,
}

pub fn render_agent_metrics(snap: &AgentSnapshot) -> String {
    let mut out = render_prometheus(&snap.telemetry);
    let _ = writeln!(
        out,
        "# HELP te_dataplane_verify_errors_total Read-back verification mismatches after route install.\n# TYPE te_dataplane_verify_errors_total counter\nte_dataplane_verify_errors_total {}",
        snap.dataplane_verify_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_dataplane_apply_errors_total Failed netlink route install attempts.\n# TYPE te_dataplane_apply_errors_total counter\nte_dataplane_apply_errors_total {}",
        snap.dataplane_apply_errors
    );
    if !snap.paths.is_empty() {
        let _ = writeln!(
            out,
            "# HELP te_policy_path_cost_ms Active path cost in ms per policy.\n# TYPE te_policy_path_cost_ms gauge"
        );
        for p in &snap.paths {
            let _ = writeln!(
                out,
                "te_policy_path_cost_ms{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {:.4}",
                snap.telemetry.node_id, p.color, p.endpoint, p.name, p.active_cost_ms
            );
        }
        let _ = writeln!(
            out,
            "# HELP te_policy_switch_total Total path switches per policy.\n# TYPE te_policy_switch_total counter"
        );
        for p in &snap.paths {
            let _ = writeln!(
                out,
                "te_policy_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}",
                snap.telemetry.node_id, p.color, p.endpoint, p.name, p.switches
            );
        }
        let _ = writeln!(
            out,
            "# HELP te_policy_using_backup 1 if Color 30 policy is currently running on backup path.\n# TYPE te_policy_using_backup gauge"
        );
        for p in &snap.paths {
            let _ = writeln!(
                out,
                "te_policy_using_backup{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}",
                snap.telemetry.node_id,
                p.color,
                p.endpoint,
                p.name,
                u8::from(p.using_backup)
            );
        }
    }
    let _ = process_rss_bytes();
    out
}

pub async fn serve_agent_http(
    listener: TcpListener,
    state: Arc<RwLock<AgentSnapshot>>,
) -> Result<(), String> {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONNS: usize = 8;
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if active.load(std::sync::atomic::Ordering::Relaxed) >= MAX_CONNS {
            drop(stream);
            continue;
        }
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active_c = Arc::clone(&active);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            struct Guard(Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let _guard = Guard(active_c);

            let mut req = [0u8; 2048];
            let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut req)).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let first = std::str::from_utf8(&req[..n])
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let raw_path = parts.next().unwrap_or("/");
            let (path, query) = raw_path
                .split_once('?')
                .unwrap_or((raw_path, ""));

            let (status, ctype, body) = match (method, path) {
                ("GET" | "HEAD", "/metrics") => {
                    let s = st.read().unwrap().clone();
                    ("200 OK", "text/plain; version=0.0.4; charset=utf-8", render_agent_metrics(&s))
                }
                ("GET" | "HEAD", "/v1/graph") | ("GET" | "HEAD", "/v1/graph.json") => {
                    let s = st.read().unwrap().clone();
                    ("200 OK", "application/json", render_graph_json(&s.telemetry))
                }
                ("GET" | "HEAD", "/v1/paths") | ("GET" | "HEAD", "/v1/policies") => {
                    let s = st.read().unwrap().clone();
                    let j = serde_json::to_string(&s.paths).unwrap_or_else(|_| "[]".to_string());
                    ("200 OK", "application/json", j)
                }
                ("GET" | "HEAD", "/v1/events") => {
                    let s = st.read().unwrap().clone();
                    let mut jsonl = String::new();
                    for ev in &s.events {
                        if let Ok(line) = serde_json::to_string(ev) {
                            jsonl.push_str(&line);
                            jsonl.push('\n');
                        }
                    }
                    ("200 OK", "application/x-ndjson", jsonl)
                }
                ("POST", "/v1/policies") if query.contains("dry_run=1") => {
                    let s = st.read().unwrap().clone();
                    let resp = serde_json::json!({
                        "dry_run": true,
                        "current_paths": s.paths,
                        "note": "Read-only dry-run validation; mutation API gated to Stage 5."
                    });
                    ("200 OK", "application/json", resp.to_string())
                }
                ("GET" | "HEAD", "/healthz") => ("200 OK", "text/plain; charset=utf-8", "ok\n".to_string()),
                _ => ("404 Not Found", "text/plain; charset=utf-8", "not found\n".to_string()),
            };
            let hdr = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                let _ = stream.write_all(hdr.as_bytes()).await;
                if method != "HEAD" {
                    let _ = stream.write_all(body.as_bytes()).await;
                }
            })
            .await;
        });
    }
}
