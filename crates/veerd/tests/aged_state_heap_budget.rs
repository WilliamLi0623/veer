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
use veer_probe::metrics::{Counters, TelemetrySnapshot};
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
    let mut incoming: Vec<IncomingEdgeStats> =
        (0..D).map(|_| IncomingEdgeStats::new(0.2, 100)).collect();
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
    let after_gauge_and_sol = LIVE_BYTES
        .load(Ordering::Relaxed)
        .saturating_sub(base_live + after_incoming);
    // Separate `GaugeWarmState` per-pair overhead from `obs`/`indep`/`last_sol`.
    let live_with_obs = LIVE_BYTES.load(Ordering::Relaxed);
    drop(obs);
    drop(indep);
    let obs_freed = live_with_obs.saturating_sub(LIVE_BYTES.load(Ordering::Relaxed));
    let gauge_plus_sol = after_gauge_and_sol.saturating_sub(obs_freed);

    // 3. 49 per-transport MTU-sized RX buffers (O4: max(1500, mtu + 64) = 1,500 B for WG 1420).
    let rx_bufs: Vec<Vec<u8>> = (0..D).map(|_| vec![0u8; 1500]).collect();
    let after_rx = rx_bufs.iter().map(|b| b.capacity()).sum::<usize>();

    // 4. Full-export `/metrics` render using O3 Step 2 64 KiB chunk rope (never allocates one
    //    contiguous multi-megabyte buffer; matches production `LazyApiCache` `/metrics` path).
    let snap = TelemetrySnapshot {
        node_id: 1,
        node_name: "n1".to_string(),
        boot_epoch: 1,
        node_names,
        solution: last_sol.map(std::sync::Arc::new),
        counters: Counters::default(),
        transports: Vec::new(),
    };
    let warm_only_snapshot_probe = std::mem::size_of_val(&warm);
    let _ = warm_only_snapshot_probe;

    const CHUNK_SZ: usize = 64 * 1024;
    struct RopeSink {
        chunks: Vec<Box<[u8]>>,
        cur: Vec<u8>,
        len: usize,
    }
    impl std::fmt::Write for RopeSink {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let mut rem = s.as_bytes();
            self.len += rem.len();
            while !rem.is_empty() {
                let space = CHUNK_SZ - self.cur.len();
                if rem.len() < space {
                    self.cur.extend_from_slice(rem);
                    break;
                }
                let (head, tail) = rem.split_at(space);
                self.cur.extend_from_slice(head);
                let full = std::mem::replace(&mut self.cur, Vec::with_capacity(CHUNK_SZ));
                self.chunks.push(full.into_boxed_slice());
                rem = tail;
            }
            Ok(())
        }
    }
    let live_before_render = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(base_live);
    PEAK_BYTES.store(base_live + live_before_render, Ordering::Relaxed);
    let mut rope = RopeSink {
        chunks: Vec::new(),
        cur: Vec::with_capacity(CHUNK_SZ),
        len: 0,
    };
    veer_probe::metrics::render_prometheus_scoped_to(&snap, false, &mut rope);
    if !rope.cur.is_empty() {
        rope.chunks.push(rope.cur.into_boxed_slice());
    }
    let cached = std::sync::Arc::new((rope.chunks, rope.len));
    let render_peak_total = PEAK_BYTES.load(Ordering::Relaxed).saturating_sub(base_live);
    let render_delta = render_peak_total.saturating_sub(live_before_render);
    for (i, ch) in cached.0.iter().enumerate() {
        assert!(
            ch.len() <= CHUNK_SZ,
            "O3 Step 2 chunk {i} exceeded 64 KiB: {}",
            ch.len()
        );
    }

    // Measure exact heap owned by `incoming`, `warm`, and the 1-time thread-local `FIT_SCRATCH`
    // separately via drop deltas so thread-local scratch reuse (34 KiB once) is not misattributed
    // per-edge or per-pair.
    let pairs = N as usize * (N as usize - 1) / 2;
    let prom_bytes = cached.1;
    assert_eq!(rx_bufs.len(), D);
    assert_eq!(incoming.len(), D);
    drop(cached);
    drop(snap);
    drop(rx_bufs);
    let live_before_incoming_drop = LIVE_BYTES.load(Ordering::Relaxed);
    drop(incoming);
    let incoming_owned =
        live_before_incoming_drop.saturating_sub(LIVE_BYTES.load(Ordering::Relaxed));
    let live_before_warm_drop = LIVE_BYTES.load(Ordering::Relaxed);
    drop(warm);
    let warm_only_live = live_before_warm_drop.saturating_sub(LIVE_BYTES.load(Ordering::Relaxed));
    let thread_local_retained = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(base_live);

    let model = estimate_state_bytes_aged(N as usize, D, D, 0, false, false, true);
    let per_edge_kib = incoming_owned as f64 / (D as f64 * 1024.0);
    let warm_per_pair_b = warm_only_live as f64 / (pairs as f64);
    eprintln!(
        "AGED_N50_HEAP_O3O4 incoming={:.1}KiB ({:.1}KiB/edge) warm_only={:.1}KiB ({:.0}B/pair) tls_scratch={:.1}KiB gauge_plus_sol={:.1}KiB rx_bufs={:.1}KiB render_peak_delta={:.1}KiB total_peak={:.2}MiB model_steady={:.2}MiB model_render_peak={:.2}MiB prom_bytes={}",
        incoming_owned as f64 / 1024.0,
        per_edge_kib,
        warm_only_live as f64 / 1024.0,
        warm_per_pair_b,
        thread_local_retained as f64 / 1024.0,
        gauge_plus_sol as f64 / 1024.0,
        after_rx as f64 / 1024.0,
        render_delta as f64 / 1024.0,
        render_peak_total as f64 / (1024.0 * 1024.0),
        model.steady as f64 / (1024.0 * 1024.0),
        model.render_peak as f64 / (1024.0 * 1024.0),
        prom_bytes,
    );

    assert!(
        prom_bytes > 1_000_000,
        "expected >1 MB full-export N=50 /metrics render"
    );
    // O4 Gates (docs/plans/v0.6.0.md §2.2 PR 5):
    assert!(
        per_edge_kib <= 28.0,
        "O4 aged BaselineWindow exceeded 28 KiB/edge: {per_edge_kib:.2} KiB"
    );
    // Whole GaugeWarmState (PairClockState BTreeMap + NodeClockModel + cached_pairs) <= 384 B/pair
    // (individual PairClockState stays 136 B inline even with H12/H19 slow EWMAs).
    assert!(
        warm_per_pair_b <= 384.0,
        "O4 aged GaugeWarmState exceeded 384 B/pair: {warm_per_pair_b:.1} B"
    );
    // PR 8 `recompute_fit` thread-local scratch cap: at most 1,440 x 24 B = 34,560 B (~33.75 KiB) once.
    assert!(
        thread_local_retained <= 36 * 1024,
        "recompute_fit thread-local scratch exceeded 36 KiB: {thread_local_retained} B"
    );
    // O3 Gate: render transient must stay <= 1.25x rendered payload (no doubling, no Arc::from copy).
    assert!(
        render_delta as f64 <= prom_bytes as f64 * 1.25,
        "O3 render_delta {render_delta} exceeded 1.25x prom_bytes {prom_bytes}"
    );
    // Combined O3+O4 Gate: N=50 full-export aged peak must drop >= 3.0 MiB below O0's 8.35 MiB baseline!
    assert!(
        render_peak_total <= 5_400_000,
        "O3+O4 aged N=50 render_peak {render_peak_total} B exceeded 5.15 MiB budget (O0 was 8.35 MiB)"
    );
    // Model accuracy check.
    assert!(
        model.render_peak as f64 >= render_peak_total as f64 * 0.75
            && model.render_peak as f64 <= render_peak_total as f64 * 1.50,
        "aged model render_peak {} out of bounds vs measured {}",
        model.render_peak,
        render_peak_total
    );
}
