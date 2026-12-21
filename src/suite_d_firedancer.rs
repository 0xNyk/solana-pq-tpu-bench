//! Suite D: Firedancer fixed-MTU tile ring memory footprint & L2/L3 cache-pressure
//! microbenchmark across 1,232 B, 4,096 B, 8,192 B, and 12,288 B strides.

use crate::constants::{
    align_up, FD_DEDUP_RESOLV_SLOTS, FD_PACK_PENDING_SLOTS, FD_QUIC_VERIFY_SLOTS, FD_TXN_MAX_SZ,
    FD_VERIFY_DEDUP_LINKS, FD_VERIFY_DEDUP_SLOTS_PER_LINK,
};
use rayon::prelude::*;
use serde::Serialize;
use std::hint::black_box;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct SuiteDResult {
    pub mtu_label: String,
    pub mtu_bytes: usize,
    pub parsed_mtu_stride_bytes: usize,
    pub quic_verify_mb: f64,
    pub verify_dedup_3x_mb: f64,
    pub dedup_resolv_mb: f64,
    pub pack_pending_mb: f64,
    pub total_tpu_workspace_mb: f64,
    pub verify_dedup_seq_ns_per_slot_1t: f64,
    pub verify_dedup_rand_ns_per_slot_1t: f64,
    pub dedup_resolv_rand_ns_per_slot_1t: f64,
    pub dedup_resolv_rand_mslots_per_sec_8t: f64,
}

fn bench_ring(slots: usize, stride: usize, random: bool, threads: usize, passes: usize) -> (f64, f64) {
    let total_bytes = slots * stride;
    let mut ring = vec![0x5a_u8; total_bytes];

    // Deterministic LCG permutation for random-access cache-pressure traversal
    let mut indices: Vec<usize> = (0..slots).collect();
    if random {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for i in (1..slots).rev() {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            let j = (x as usize) % (i + 1);
            indices.swap(i, j);
        }
    }

    // Touch header (offset 0), mid-payload, and tail parsed fd_txn_t (offset stride - 64)
    let mid_off = (stride / 2) & !63;
    let tail_off = stride - 64;

    if threads == 1 {
        let mut acc = 0u64;
        let t0 = Instant::now();
        for p in 0..passes {
            for &idx in &indices {
                let base = idx * stride;
                let a = ring[base] as u64;
                let b = ring[base + mid_off] as u64;
                let c = ring[base + tail_off] as u64;
                acc = acc.wrapping_add(a + b + c);
                ring[base] = (a as u8).wrapping_add(p as u8);
            }
        }
        let elapsed_ns = t0.elapsed().as_nanos() as f64;
        black_box(acc);
        let ops = (slots * passes) as f64;
        let ns_per_slot = elapsed_ns / ops;
        let mslots_per_sec = (ops / (elapsed_ns / 1e9)) / 1e6;
        (ns_per_slot, mslots_per_sec)
    } else {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        let ring_ref: &[u8] = &ring;
        let t0 = Instant::now();
        let acc: u64 = pool.install(|| {
            (0..threads)
                .into_par_iter()
                .map(|tid| {
                    let mut local = 0u64;
                    let shift = (tid * 131) % slots;
                    for _ in 0..passes {
                        for k in 0..slots {
                            let idx = indices[(k + shift) % slots];
                            let base = idx * stride;
                            local = local
                                .wrapping_add(ring_ref[base] as u64)
                                .wrapping_add(ring_ref[base + mid_off] as u64)
                                .wrapping_add(ring_ref[base + tail_off] as u64);
                        }
                    }
                    local
                })
                .sum()
        });
        let elapsed_ns = t0.elapsed().as_nanos() as f64;
        black_box(acc);
        let ops = (slots * passes * threads) as f64;
        let ns_per_slot = elapsed_ns / ops;
        let mslots_per_sec = (ops / (elapsed_ns / 1e9)) / 1e6;
        (ns_per_slot, mslots_per_sec)
    }
}

pub fn run_suite_d() -> Vec<SuiteDResult> {
    let cases = [
        ("1,232 B (Legacy V0)", 1_232usize),
        ("4,096 B (Current FD)", 4_096usize),
        ("8,192 B (SIMD-0742)", 8_192usize),
        ("12,288 B (SIMD-0784)", 12_288usize),
    ];

    let mut out = Vec::new();
    for (label, mtu) in cases {
        let msg_stride = align_up(mtu + 64, 64);
        let parsed_stride = align_up(mtu + 64 + FD_TXN_MAX_SZ, 64);

        let quic_verify_mb = (FD_QUIC_VERIFY_SLOTS * msg_stride) as f64 / 1_000_000.0;
        let verify_dedup_3x_mb =
            (FD_VERIFY_DEDUP_LINKS * FD_VERIFY_DEDUP_SLOTS_PER_LINK * parsed_stride) as f64
                / 1_000_000.0;
        let dedup_resolv_mb = (FD_DEDUP_RESOLV_SLOTS * parsed_stride) as f64 / 1_000_000.0;
        let pack_pending_mb = (FD_PACK_PENDING_SLOTS * parsed_stride) as f64 / 1_000_000.0;
        let total_tpu_workspace_mb =
            quic_verify_mb + verify_dedup_3x_mb + dedup_resolv_mb + pack_pending_mb;

        let vd_slots = FD_VERIFY_DEDUP_LINKS * FD_VERIFY_DEDUP_SLOTS_PER_LINK; // 3,072
        let (vd_seq_ns, _) = bench_ring(vd_slots, parsed_stride, false, 1, 200);
        let (vd_rand_ns, _) = bench_ring(vd_slots, parsed_stride, true, 1, 200);
        let (dr_rand_ns, _) = bench_ring(FD_DEDUP_RESOLV_SLOTS, parsed_stride, true, 1, 40);
        let (_, dr_rand_8t_mslots) = bench_ring(FD_DEDUP_RESOLV_SLOTS, parsed_stride, true, 8, 25);

        out.push(SuiteDResult {
            mtu_label: label.to_string(),
            mtu_bytes: mtu,
            parsed_mtu_stride_bytes: parsed_stride,
            quic_verify_mb,
            verify_dedup_3x_mb,
            dedup_resolv_mb,
            pack_pending_mb,
            total_tpu_workspace_mb,
            verify_dedup_seq_ns_per_slot_1t: vd_seq_ns,
            verify_dedup_rand_ns_per_slot_1t: vd_rand_ns,
            dedup_resolv_rand_ns_per_slot_1t: dr_rand_ns,
            dedup_resolv_rand_mslots_per_sec_8t: dr_rand_8t_mslots,
        });
    }
    out
}
