//! Lock-free GlobalAlloc wrapper for measuring real heap allocations,
//! peak live bytes, and cumulative allocated bytes during benchmarks.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct TrackingAllocator;

static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static PEAK_BYTES: AtomicU64 = AtomicU64::new(0);
static WINDOW_BASE_BYTES: AtomicU64 = AtomicU64::new(0);
static WINDOW_PEAK_DELTA: AtomicU64 = AtomicU64::new(0);
static TOTAL_ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static TOTAL_ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct AllocSnapshot {
    pub live_bytes: u64,
    pub peak_delta_bytes: u64,
    pub total_alloc_bytes: u64,
    pub total_alloc_count: u64,
}

impl TrackingAllocator {
    pub fn reset_window() {
        let cur = LIVE_BYTES.load(Ordering::Relaxed);
        WINDOW_BASE_BYTES.store(cur, Ordering::Relaxed);
        WINDOW_PEAK_DELTA.store(0, Ordering::Relaxed);
        TOTAL_ALLOC_BYTES.store(0, Ordering::Relaxed);
        TOTAL_ALLOC_COUNT.store(0, Ordering::Relaxed);
    }

    pub fn snapshot() -> AllocSnapshot {
        AllocSnapshot {
            live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
            peak_delta_bytes: WINDOW_PEAK_DELTA.load(Ordering::Relaxed),
            total_alloc_bytes: TOTAL_ALLOC_BYTES.load(Ordering::Relaxed),
            total_alloc_count: TOTAL_ALLOC_COUNT.load(Ordering::Relaxed),
        }
    }
}

#[inline]
fn record_alloc(size: u64) {
    TOTAL_ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
    TOTAL_ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
    let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
    PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
    let base = WINDOW_BASE_BYTES.load(Ordering::Relaxed);
    if live > base {
        WINDOW_PEAK_DELTA.fetch_max(live - base, Ordering::Relaxed);
    }
}

#[inline]
fn record_dealloc(size: u64) {
    // Saturating-style subtract to avoid underflow on cross-thread timing.
    let mut cur = LIVE_BYTES.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(size);
        match LIVE_BYTES.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size() as u64);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        record_dealloc(layout.size() as u64);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            let old = layout.size() as u64;
            let new = new_size as u64;
            if new >= old {
                record_alloc(new - old);
            } else {
                record_dealloc(old - new);
            }
        }
        new_ptr
    }
}
