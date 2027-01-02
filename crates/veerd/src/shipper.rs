// SPDX-License-Identifier: MIT OR Apache-2.0
//! Non-blocking VictoriaLogs JSONL event shipper and decoupled local rotating file writer.
//! Hardened per Mythos Stage 4 review (closes C1, M3, M4, Minor):
//!   - Strict URL validation (no CRLF/whitespace/userinfo, numeric u16 port).
//!   - Sends `&_stream_fields=app,node&_time_field=ts_unix_ms` so VictoriaLogs indexes properly.
//!   - Strict HTTP status-line 2xx parsing.
//!   - Local JSONL logging runs on a dedicated OS thread with 1 MiB rotation and error counter
//!     so disk latency or HTTP blackholes never block the single-threaded Tokio reactor or S-BFD.

use serde::Serialize;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use veer_common::{SwitchTimingHistograms, TeEvent};

pub const EVENT_LOG_MAX_BYTES: u64 = 1_048_576; // 1 MiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub host_port: String,
    pub path: String,
}

pub fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("expected http:// URL, got '{url}'"))?;
    if rest
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
    {
        return Err(format!("URL '{url}' contains whitespace or CRLF"));
    }
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp.to_string(), format!("/{p}")),
        None => (rest.to_string(), "/insert/jsonline".to_string()),
    };
    if host_port.is_empty() || host_port.contains('@') {
        return Err(format!("URL '{url}' contains invalid host or userinfo"));
    }
    let (host, port_s) = host_port
        .rsplit_once(':')
        .ok_or_else(|| format!("missing host:port in '{url}'"))?;
    let port: u16 = port_s
        .parse()
        .map_err(|_| format!("invalid u16 port '{port_s}' in '{url}'"))?;
    if host.is_empty() || port == 0 {
        return Err(format!("invalid host:port in '{url}'"));
    }
    Ok(ParsedHttpUrl { host_port, path })
}

pub fn is_http_2xx_status_line(resp: &str) -> bool {
    let Some(first) = resp.lines().next() else {
        return false;
    };
    let mut parts = first.split_whitespace();
    let Some(ver) = parts.next() else {
        return false;
    };
    let Some(code_s) = parts.next() else {
        return false;
    };
    if !ver.starts_with("HTTP/1.") {
        return false;
    }
    matches!(code_s.parse::<u16>(), Ok(200..=299))
}

pub fn build_victorialogs_request(url: &ParsedHttpUrl, line: &str) -> String {
    let sep = if url.path.contains('?') { '&' } else { '?' };
    format!(
        "POST {}{sep}_msg_field=_msg&_time_field=ts_unix_ms&_stream_fields=app,node HTTP/1.1\r\nHost: {}\r\nContent-Type: application/stream+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{line}",
        url.path,
        url.host_port,
        line.len()
    )
}

#[derive(Serialize)]
struct VictoriaLogRecord<'a> {
    _msg: String,
    app: &'static str,
    ts_unix_ms: u64,
    node: &'a str,
    policy: &'a str,
    color: u8,
    backend: &'a str,
    reason: &'a str,
    old_hops: &'a [u16],
    new_hops: &'a [u16],
    old_sid_stack: &'a str,
    new_sid_stack: &'a str,
    old_cost_ms: Option<f64>,
    new_cost_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_age_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_wait_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    install_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detection_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    primary_replies_during_evidence_wait: Option<u64>,
}

pub fn format_victorialogs_jsonl(ev: &TeEvent) -> String {
    let msg = format!(
        "policy={} color={} reason={} {:?} -> {:?} ({} -> {})",
        ev.policy, ev.color, ev.reason, ev.old_hops, ev.new_hops, ev.old_summary, ev.new_summary
    );
    let rec = VictoriaLogRecord {
        _msg: msg,
        app: "veer",
        ts_unix_ms: ev.ts_unix_ms,
        node: &ev.node,
        policy: &ev.policy,
        color: ev.color,
        backend: &ev.backend,
        reason: &ev.reason,
        old_hops: &ev.old_hops,
        new_hops: &ev.new_hops,
        old_sid_stack: &ev.old_summary,
        new_sid_stack: &ev.new_summary,
        old_cost_ms: ev.old_cost_ms,
        new_cost_ms: ev.new_cost_ms,
        proof_age_ms: ev.proof_age_ms,
        evidence_wait_ms: ev.evidence_wait_ms,
        install_ms: ev.install_ms,
        detection_ms: ev.detection_ms,
        primary_replies_during_evidence_wait: ev.primary_replies_during_evidence_wait,
    };
    let mut line = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string());
    line.push('\n');
    line
}

#[derive(Default)]
pub struct ShipCounters {
    pub ok: AtomicU64,
    pub errors: AtomicU64,
    pub drops: AtomicU64,
    pub log_errors: AtomicU64,
}

#[derive(Clone)]
pub struct EventShipperHandle {
    http_tx: Option<mpsc::Sender<TeEvent>>,
    log_tx: Option<std::sync::mpsc::SyncSender<String>>,
    pub counters: Arc<ShipCounters>,
    switch_histograms: Arc<std::sync::Mutex<SwitchTimingHistograms>>,
}

impl EventShipperHandle {
    pub fn try_ship(&self, ev: TeEvent) {
        self.switch_histograms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observe_event(&ev);
        if let Some(ref ltx) = self.log_tx {
            let line = format_victorialogs_jsonl(&ev);
            if ltx.try_send(line).is_err() {
                self.counters.drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(ref htx) = self.http_tx {
            if htx.try_send(ev).is_err() {
                self.counters.drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn switch_histograms(&self) -> SwitchTimingHistograms {
        self.switch_histograms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn append_with_rotate(path: &str, line: &str) -> std::io::Result<()> {
    let p = Path::new(path);
    if let Ok(meta) = std::fs::metadata(p) {
        if meta.len() >= EVENT_LOG_MAX_BYTES {
            let backup = format!("{path}.1");
            let _ = std::fs::rename(p, backup);
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)?;
    f.write_all(line.as_bytes())
}

pub fn spawn_event_shipper(
    victorialogs_url: Option<String>,
    event_log_path: Option<String>,
) -> EventShipperHandle {
    let counters = Arc::new(ShipCounters::default());

    // Dedicated blocking OS thread for local rotating JSONL log (zero reactor stall — M3).
    let log_tx = event_log_path.map(|path| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(128);
        let c_log = Arc::clone(&counters);
        let _ = std::thread::Builder::new()
            .name("veer-evlog".to_string())
            .spawn(move || {
                while let Ok(line) = rx.recv() {
                    if append_with_rotate(&path, &line).is_err() {
                        c_log.log_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        tx
    });

    // Separate async task for VictoriaLogs HTTP POST (zero HOL blocking on local log — M3/Minor).
    let parsed_url = victorialogs_url.and_then(|u| parse_http_url(&u).ok());
    let http_tx = parsed_url.map(|url| {
        let (tx, mut rx) = mpsc::channel::<TeEvent>(128);
        let c_task = Arc::clone(&counters);
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let line = format_victorialogs_jsonl(&ev);
                let req = build_victorialogs_request(&url, &line);
                let res = tokio::time::timeout(Duration::from_secs(2), async {
                    let mut stream = TcpStream::connect(&url.host_port).await?;
                    stream.write_all(req.as_bytes()).await?;
                    let mut resp = [0u8; 256];
                    let n = stream.read(&mut resp).await?;
                    let head = std::str::from_utf8(&resp[..n]).unwrap_or("");
                    if is_http_2xx_status_line(head) {
                        Ok::<(), std::io::Error>(())
                    } else {
                        Err(std::io::Error::other("non-2xx response"))
                    }
                })
                .await;
                match res {
                    Ok(Ok(())) => {
                        c_task.ok.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        c_task.errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        tx
    });

    EventShipperHandle {
        http_tx,
        log_tx,
        counters,
        switch_histograms: Arc::new(std::sync::Mutex::new(SwitchTimingHistograms::default())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parse_validates_strictly() {
        let p = parse_http_url("http://127.0.0.1:9428/insert/jsonline").unwrap();
        assert_eq!(p.host_port, "127.0.0.1:9428");
        assert_eq!(p.path, "/insert/jsonline");
        assert!(parse_http_url("https://example.com").is_err());
        assert!(parse_http_url("http://noport/path").is_err());
        assert!(parse_http_url("http://127.0.0.1:99999/path").is_err());
        assert!(parse_http_url("http://user:pass@127.0.0.1:9428/path").is_err());
        assert!(parse_http_url("http://127.0.0.1:9428/path\r\nX-Inject: 1").is_err());
    }

    #[test]
    fn status_line_checks_strict_2xx() {
        assert!(is_http_2xx_status_line("HTTP/1.1 200 OK\r\n"));
        assert!(is_http_2xx_status_line("HTTP/1.1 204 No Content\r\n"));
        assert!(!is_http_2xx_status_line(
            "HTTP/1.1 500 Server Error\r\nX-Note: 200 OK\r\n"
        ));
        assert!(!is_http_2xx_status_line(""));
    }

    #[test]
    fn request_includes_stream_and_time_fields() {
        let u = parse_http_url("http://127.0.0.1:9428/insert/jsonline").unwrap();
        let req = build_victorialogs_request(&u, "{}\n");
        assert!(req.contains("_stream_fields=app,node"));
        assert!(req.contains("_time_field=ts_unix_ms"));
    }

    #[test]
    fn jsonl_contains_old_and_new_sid_stacks() {
        let ev = TeEvent {
            ts_unix_ms: 1797700000123,
            node: "wat".to_string(),
            policy: "to-kix-c10".to_string(),
            color: 10,
            backend: "srv6-usid".to_string(),
            reason: "hysteresis_confirmed".to_string(),
            old_hops: vec![1, 2, 4],
            new_hops: vec![1, 3, 4],
            old_summary: "fd7e:7e00:2:4:d010::".to_string(),
            new_summary: "fd7e:7e00:3:4:d010::".to_string(),
            old_cost_ms: Some(80.0),
            new_cost_ms: 75.5,
            proof_age_ms: Some(19.0),
            evidence_wait_ms: Some(5.0),
            install_ms: Some(0.25),
            detection_ms: Some(25.5),
            primary_replies_during_evidence_wait: Some(2),
        };
        let line = format_victorialogs_jsonl(&ev);
        assert!(line.ends_with('\n'));
        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["app"], "veer");
        assert_eq!(v["ts_unix_ms"], 1797700000123u64);
        assert_eq!(v["old_sid_stack"], "fd7e:7e00:2:4:d010::");
        assert_eq!(v["new_sid_stack"], "fd7e:7e00:3:4:d010::");
        assert_eq!(v["proof_age_ms"], 19.0);
        assert_eq!(v["evidence_wait_ms"], 5.0);
        assert_eq!(v["install_ms"], 0.25);
        assert_eq!(v["detection_ms"], 25.5);
        assert_eq!(v["primary_replies_during_evidence_wait"], 2);
    }
}
