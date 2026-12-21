//! Suite B: agave-block-production PR #105 parse-first vs version-first early reject.
//! Benchmarks p50/p95/p99 ns/packet and sustained Mpps across 1 and 8 Rayon threads.

use crate::constants::VERIFY_PACKET_CHUNK_SIZE;
use crate::tx_format::{
    build_invalid_version_tx, build_valid_tx, verify_gate_parse_first, verify_gate_version_first,
    SizeCapProfile, TxVersion,
};
use rayon::prelude::*;
use serde::Serialize;
use std::hint::black_box;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct SuiteBResult {
    pub scenario: String,
    pub packet_size_bytes: usize,
    pub cap_profile: String,
    pub threads: usize,
    pub parse_first_p50_ns: f64,
    pub parse_first_p95_ns: f64,
    pub parse_first_p99_ns: f64,
    pub parse_first_mpps: f64,
    pub version_first_p50_ns: f64,
    pub version_first_p95_ns: f64,
    pub version_first_p99_ns: f64,
    pub version_first_mpps: f64,
    pub speedup_x: f64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn measure_gate(
    packets: &[Vec<u8>],
    cap: SizeCapProfile,
    threads: usize,
    version_first: bool,
    rounds: usize,
) -> (f64, f64, f64, f64) {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("build rayon pool");

    let mut per_pkt_ns = Vec::with_capacity(rounds);
    let mut total_rejected: usize = 0;

    // Warmup
    pool.install(|| {
        let _: usize = packets
            .par_chunks(VERIFY_PACKET_CHUNK_SIZE)
            .map(|chunk| {
                let mut rej = 0usize;
                for pkt in chunk {
                    let ok = if version_first {
                        verify_gate_version_first(pkt, cap).is_some()
                    } else {
                        verify_gate_parse_first(pkt, cap).is_some()
                    };
                    if !ok {
                        rej += 1;
                    }
                }
                rej
            })
            .sum();
    });

    let t_all = Instant::now();
    for _ in 0..rounds {
        let t0 = Instant::now();
        let rejected: usize = pool.install(|| {
            packets
                .par_chunks(VERIFY_PACKET_CHUNK_SIZE)
                .map(|chunk| {
                    let mut rej = 0usize;
                    for pkt in chunk {
                        let ok = if version_first {
                            verify_gate_version_first(pkt, cap).is_some()
                        } else {
                            verify_gate_parse_first(pkt, cap).is_some()
                        };
                        if !ok {
                            rej += 1;
                        }
                    }
                    rej
                })
                .sum()
        });
        let elapsed_ns = t0.elapsed().as_nanos() as f64;
        total_rejected += black_box(rejected);
        per_pkt_ns.push(elapsed_ns / (packets.len() as f64));
    }
    let total_secs = t_all.elapsed().as_secs_f64();
    let total_pkts = (packets.len() * rounds) as f64;
    let mpps = (total_pkts / total_secs) / 1_000_000.0;
    black_box(total_rejected);

    per_pkt_ns.sort_by(|a, b| a.total_cmp(b));
    (
        percentile(&per_pkt_ns, 0.50),
        percentile(&per_pkt_ns, 0.95),
        percentile(&per_pkt_ns, 0.99),
        mpps,
    )
}

pub fn run_suite_b() -> Vec<SuiteBResult> {
    let batch_size = 8_192usize;
    let rounds = 40usize;

    // 4 adversarial flood profiles matching PR #105 review scenarios
    let scenarios: Vec<(&str, usize, &str, SizeCapProfile, Vec<Vec<u8>>)> = vec![
        (
            "oversized_legacy_2k_flood",
            2_048,
            "8KiB (SIMD-0742)",
            SizeCapProfile::Cap8KiB,
            (0..batch_size)
                .map(|i| build_valid_tx(TxVersion::Legacy, 2_048, 24, (i & 0xff) as u8))
                .collect(),
        ),
        (
            "oversized_v0_8k_flood",
            8_192,
            "8KiB (SIMD-0742)",
            SizeCapProfile::Cap8KiB,
            (0..batch_size)
                .map(|i| build_valid_tx(TxVersion::V0, 8_192, 32, (i & 0xff) as u8))
                .collect(),
        ),
        (
            "oversized_v1_4097_pre0742",
            4_097,
            "4KiB (Mainline)",
            SizeCapProfile::Cap4KiB,
            (0..batch_size)
                .map(|i| build_valid_tx(TxVersion::V1, 4_097, 32, (i & 0xff) as u8))
                .collect(),
        ),
        (
            "oversized_v1_8193_pre0784",
            8_193,
            "8KiB (SIMD-0742)",
            SizeCapProfile::Cap8KiB,
            (0..batch_size)
                .map(|i| build_valid_tx(TxVersion::V1, 8_193, 32, (i & 0xff) as u8))
                .collect(),
        ),
        (
            "invalid_version_8k_flood",
            8_192,
            "12KiB (SIMD-0784)",
            SizeCapProfile::Cap12KiB,
            (0..batch_size)
                .map(|i| build_invalid_version_tx(8_192, 0x85, (i & 0xff) as u8))
                .collect(),
        ),
    ];

    let mut out = Vec::new();
    for (name, pkt_size, cap_label, cap, packets) in &scenarios {
        for &threads in &[1usize, 8usize] {
            let (pf50, pf95, pf99, pf_mpps) =
                measure_gate(packets, *cap, threads, false, rounds);
            let (vf50, vf95, vf99, vf_mpps) =
                measure_gate(packets, *cap, threads, true, rounds);
            let speedup = if pf_mpps > 0.0 {
                vf_mpps / pf_mpps
            } else {
                0.0
            };
            out.push(SuiteBResult {
                scenario: (*name).to_string(),
                packet_size_bytes: *pkt_size,
                cap_profile: (*cap_label).to_string(),
                threads,
                parse_first_p50_ns: pf50,
                parse_first_p95_ns: pf95,
                parse_first_p99_ns: pf99,
                parse_first_mpps: pf_mpps,
                version_first_p50_ns: vf50,
                version_first_p95_ns: vf95,
                version_first_p99_ns: vf99,
                version_first_mpps: vf_mpps,
                speedup_x: speedup,
            });
        }
    }
    out
}
