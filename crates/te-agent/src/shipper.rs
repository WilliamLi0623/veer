// SPDX-License-Identifier: MIT OR Apache-2.0
//! Non-blocking bounded VictoriaLogs JSONL event shipper and local append-only writer.
//! Zero external HTTP crate dependencies — uses raw `tokio::net::TcpStream` with 2 s timeouts
//! so an unreachable monitoring host can NEVER stall forwarding or control-plane timers.

use serde::Serialize;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use te_common::TeEvent;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub host_port: String,
    pub path: String,
}

pub fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("expected http:// URL, got '{url}'"))?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp.to_string(), format!("/{p}")),
        None => (rest.to_string(), "/insert/jsonline".to_string()),
    };
    if host_port.is_empty() || !host_port.contains(':') {
        return Err(format!("missing host:port in '{url}'"));
    }
    Ok(ParsedHttpUrl { host_port, path })
}

#[derive(Serialize)]
struct VictoriaLogRecord<'a> {
    _time: String,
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
}

pub fn format_victorialogs_jsonl(ev: &TeEvent) -> String {
    let secs = ev.ts_unix_ms / 1000;
    let ms = ev.ts_unix_ms % 1000;
    let msg = format!(
        "policy={} color={} reason={} {:?} -> {:?} ({} -> {})",
        ev.policy, ev.color, ev.reason, ev.old_hops, ev.new_hops, ev.old_summary, ev.new_summary
    );
    let rec = VictoriaLogRecord {
        _time: format!("{secs}.{ms:03}"),
        _msg: msg,
        app: "sr-asymmetric-te",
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
}

#[derive(Clone)]
pub struct EventShipperHandle {
    tx: mpsc::Sender<TeEvent>,
    pub counters: Arc<ShipCounters>,
}

impl EventShipperHandle {
    pub fn try_ship(&self, ev: TeEvent) {
        if self.tx.try_send(ev).is_err() {
            self.counters.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub fn spawn_event_shipper(
    victorialogs_url: Option<String>,
    event_log_path: Option<String>,
) -> EventShipperHandle {
    let (tx, mut rx) = mpsc::channel::<TeEvent>(128);
    let counters = Arc::new(ShipCounters::default());
    let parsed_url = victorialogs_url.and_then(|u| parse_http_url(&u).ok());
    let c_task = Arc::clone(&counters);

    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let line = format_victorialogs_jsonl(&ev);
            if let Some(ref path) = event_log_path {
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                    let _ = f.write_all(line.as_bytes());
                }
            }
            if let Some(ref url) = parsed_url {
                let sep = if url.path.contains('?') { '&' } else { '?' };
                let req = format!(
                    "POST {}{sep}_msg_field=_msg&_time_field=_time HTTP/1.1\r\nHost: {}\r\nContent-Type: application/stream+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{line}",
                    url.path,
                    url.host_port,
                    line.len()
                );
                let res = tokio::time::timeout(Duration::from_secs(2), async {
                    let mut stream = TcpStream::connect(&url.host_port).await?;
                    stream.write_all(req.as_bytes()).await?;
                    let mut resp = [0u8; 256];
                    let n = stream.read(&mut resp).await?;
                    let head = std::str::from_utf8(&resp[..n]).unwrap_or("");
                    if head.contains(" 200 ") || head.contains(" 204 ") {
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
        }
    });

    EventShipperHandle { tx, counters }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parse_handles_insert_jsonline() {
        let p = parse_http_url("http://127.0.0.1:9428/insert/jsonline").unwrap();
        assert_eq!(p.host_port, "127.0.0.1:9428");
        assert_eq!(p.path, "/insert/jsonline");
        assert!(parse_http_url("https://example.com").is_err());
        assert!(parse_http_url("http://noport/path").is_err());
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
        };
        let line = format_victorialogs_jsonl(&ev);
        assert!(line.ends_with('\n'));
        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["app"], "sr-asymmetric-te");
        assert_eq!(v["old_sid_stack"], "fd7e:7e00:2:4:d010::");
        assert_eq!(v["new_sid_stack"], "fd7e:7e00:3:4:d010::");
    }
}
