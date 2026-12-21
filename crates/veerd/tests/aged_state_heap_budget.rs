// SPDX-License-Identifier: MIT OR Apache-2.0
//! O0 24-hour aged control-plane heap measurement test for `N = 50, T = 1` full mesh.
//! Uses a counting `#[global_allocator]` to catch 24-hour `BaselineWindow` / `PairClockState`
//! and `/metrics` render transient heap growth that short 35-95 s scale runs cannot observe.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use veer_common::scale::estimate_state_bytes_aged;
use veer_common::{EdgeKey, NodeId};
use veer_probe::gauge::{solve_gauge_warm_at, DirectedObservation, GaugeWarmState};
use veer_probe::metrics::{render_prometheus_scoped, Counters, TelemetrySnapshot};
use veer_probe::stats::IncomingEdgeStats;

struct CountingAlloc;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn record_alloc(size: usize) {
    let cur = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
    let mut peak = PEAK_BYTES.load(Ordering::Relaxed);
    while cur > peak {
        match PEAK_BYTES.compare_exchange_weak(peak, cur, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => peak = actual,
        }
    }
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                record_alloc(new_size - layout.size());
            } else {
                LIVE_BYTES.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

#[test]
fn aged_n50_t1_heap_footprint_matches_model() {
    const N: u16 = 50;
    const D: usize = (N - 1) as usize;
    const MINUTE_NS: i64 = 60 * 1_000_000_000;
    const HOUR_NS: i64 = 3600 * 1_000_000_000;

    let base_live = LIVE_BYTES.load(Ordering::Relaxed);
    PEAK_BYTES.store(base_live, Ordering::Relaxed);

    // 1. 49 incoming links aged across 24 hours (1,440 1-minute buckets each).
    let mut incoming: Vec<IncomingEdgeStats> = (0..D).map(|_| IncomingEdgeStats::new(0.2, 100)).collect();
    for (idx, st) in incoming.iter_mut().enumerate() {
        for m in 0..1440i64 {
            let now_ns = (m + 1) * MINUTE_NS;
            let seq = (m + 1) as u64;
            let tx_ns = now_ns - 10_000_000 - (idx as i64 * 10_000);
            st.record_probe(1, seq, tx_ns, now_ns, 1, 1, 0, 0);
        }
    }
    let after_incoming = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(base_live);

    // 2. 1,225 bidirectional pairs aged across 24 hours in GaugeWarmState.
    let mut obs = BTreeMap::new();
    let mut indep = BTreeMap::new();
    let mut node_names = BTreeMap::new();
    for u in 1..=N {
        let nu = NodeId::new(u).unwrap();
        node_names.insert(nu, format!("n{u}"));
        for v in 1..=N {
            if u == v {
                continue;
            }
            let nv = NodeId::new(v).unwrap();
            let k = EdgeKey::new(nu, nv);
            obs.insert(
                k,
                DirectedObservation {
                    raw_offset_ns: 10_000_000,
                    baseline_offset_ns: 10_000_000,
                    p95_offset_ns: 10_500_000,
                    jitter_ms: 0.2,
                    loss_short: 0.0,
                    loss_long: 0.0,
                    capacity_mbps: 1000.0,
                    residual_mbps: 900.0,
                    effective_mtu: 1420,
                    mtu_verified: true,
                    link_down: false,
                },
            );
            indep.insert(k, 20_000_000);
        }
    }
    let mut warm = GaugeWarmState::default();
    let mut last_sol = None;
    for h in 0..24i64 {
        let t_ns = (h + 1) * HOUR_NS;
        last_sol = solve_gauge_warm_at(&obs, &indep, &mut warm, t_ns);
    }
    let after_gauge = LIVE_BYTES
        .load(Ordering::Relaxed)
        .saturating_sub(base_live + after_incoming);

    // 3. 49 per-transport RX buffers (currently 9,024 B each before O4).
    let rx_bufs: Vec<Vec<u8>> = (0..D).map(|_| vec![0u8; 9024]).collect();
    let after_rx = LIVE_BYTES
        .load(Ordering::Relaxed)
        .saturating_sub(base_live + after_incoming + after_gauge);

    // 4. Full-export `/metrics` render (measuring transient peak).
    let snap = TelemetrySnapshot {
        node_id: 1,
        node_name: "n1".to_string(),
        boot_epoch: 1,
        node_names,
        solution: last_sol,
        counters: Counters::default(),
        transports: Vec::new(),
    };
    let live_before_render = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(base_live);
    PEAK_BYTES.store(base_live + live_before_render, Ordering::Relaxed);
    let rendered = render_prometheus_scoped(&snap, false);
    let cached: std::sync::Arc<str> = std::sync::Arc::from(rendered);
    let render_peak_total = PEAK_BYTES.load(Ordering::Relaxed).saturating_sub(base_live);
    let render_delta = render_peak_total.saturating_sub(live_before_render);

    let model = estimate_state_bytes_aged(N as usize, D, D, 0, false, false, true);
    let per_edge_kib = after_incoming as f64 / (D as f64 * 1024.0);
    let per_pair_b = after_gauge as f64 / ((N as usize * (N as usize - 1) / 2) as f64);
    eprintln!(
        "AGED_N50_HEAP incoming={:.1}KiB ({:.1}KiB/edge) gauge_plus_sol={:.1}KiB ({:.0}B/pair) rx_bufs={:.1}KiB render_peak_delta={:.1}KiB total_peak={:.2}MiB model_steady={:.2}MiB model_render_peak={:.2}MiB prom_bytes={}",
        after_incoming as f64 / 1024.0,
        per_edge_kib,
        after_gauge as f64 / 1024.0,
        per_pair_b,
        after_rx as f64 / 1024.0,
        render_delta as f64 / 1024.0,
        render_peak_total as f64 / (1024.0 * 1024.0),
        model.steady as f64 / (1024.0 * 1024.0),
        model.render_peak as f64 / (1024.0 * 1024.0),
        cached.len(),
    );

    // Keep buffers live until after peak check.
    assert_eq!(rx_bufs.len(), D);
    assert_eq!(incoming.len(), D);
    assert!(cached.len() > 1_000_000, "expected >1 MB full-export N=50 /metrics render");
    // Model must conservatively cover actual aged render peak (within 0.75x..1.5x before O3/O4).
    assert!(
        model.render_peak as f64 >= render_peak_total as f64 * 0.75
            && model.render_peak as f64 <= render_peak_total as f64 * 1.50,
        "aged model render_peak {} out of bounds vs measured {}",
        model.render_peak,
        render_peak_total
    );
}
