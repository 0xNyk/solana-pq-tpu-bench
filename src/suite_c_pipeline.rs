//! Suite C: End-to-end mixed PQ traffic pipeline (real Ed25519, ML-DSA-44,
//! Falcon-512, SLH-DSA-128s verification on 8 Rayon threads + 200 ms slot shred packer).

use crate::constants::{
    DATA_SHRED_BODY_BYTES, DEFAULT_MAX_DATA_SHREDS_PER_SLOT, FEC_WIRE_MULTIPLIER,
    MAX_DATA_BYTES_PER_SLOT, SLOTS_PER_SECOND, TX_SIZE_ED25519_LEGACY, TX_SIZE_FALCON512_1SIG,
    TX_SIZE_MLDSA44_1SIG, TX_SIZE_MLDSA44_2SIG, TX_SIZE_MLDSA44_3SIG, TX_SIZE_SLHDSA128S_1SIG,
    VERIFY_PACKET_CHUNK_SIZE,
};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSk, Verifier as EdVerifier, VerifyingKey as EdVk};
use fips204::ml_dsa_44;
use fips204::traits::{Signer as FipsSigner, Verifier as FipsVerifier};
use pqcrypto_falcon::falcon512;
use rand::rngs::OsRng;
use rayon::prelude::*;
use serde::Serialize;
use fips205::slh_dsa_shake_128s;
use fips205::traits::{Signer as SlhSigner, Verifier as SlhVerifier};
use std::hint::black_box;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct SchemeMicrobench {
    pub scheme: String,
    pub crate_name: String,
    pub tx_wire_bytes: usize,
    pub verify_1t_us: f64,
    pub verify_1t_sigs_per_sec: f64,
    pub verify_8t_us_per_sig: f64,
    pub verify_8t_sigs_per_sec: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SuiteCMixResult {
    pub cap_profile: String,
    pub pq_share_pct: usize,
    pub avg_tx_bytes: f64,
    pub verify_8t_tx_per_sec: f64,
    pub verify_8t_mb_per_sec: f64,
    pub batch_p50_us_per_tx: f64,
    pub batch_p95_us_per_tx: f64,
    pub batch_p99_us_per_tx: f64,
    pub cpu_tx_per_200ms_slot: f64,
    pub shred_cap_tx_per_200ms_slot: f64,
    pub effective_tx_per_200ms_slot: f64,
    pub effective_tps: f64,
    pub data_shreds_per_slot_at_cpu_rate: f64,
    pub shred_cap_utilization_pct: f64,
    pub turbine_raw_wire_mbps: f64,
    pub bottleneck: String,
}

enum SignedTx {
    Ed25519 {
        vk: EdVk,
        msg: Vec<u8>,
        sig: ed25519_dalek::Signature,
        wire_bytes: usize,
    },
    Falcon512 {
        pk: falcon512::PublicKey,
        msg: Vec<u8>,
        sig: falcon512::DetachedSignature,
        wire_bytes: usize,
    },
    MlDsa44 {
        pk: ml_dsa_44::PublicKey,
        msg: Vec<u8>,
        sigs: Vec<[u8; ml_dsa_44::SIG_LEN]>,
        wire_bytes: usize,
    },
    SlhDsa128s {
        pk: slh_dsa_shake_128s::PublicKey,
        msg: Vec<u8>,
        sig: [u8; slh_dsa_shake_128s::SIG_LEN],
        wire_bytes: usize,
    },
}

impl SignedTx {
    #[inline]
    fn wire_bytes(&self) -> usize {
        match self {
            SignedTx::Ed25519 { wire_bytes, .. }
            | SignedTx::Falcon512 { wire_bytes, .. }
            | SignedTx::MlDsa44 { wire_bytes, .. }
            | SignedTx::SlhDsa128s { wire_bytes, .. } => *wire_bytes,
        }
    }

    #[inline]
    fn verify(&self) -> bool {
        match self {
            SignedTx::Ed25519 { vk, msg, sig, .. } => vk.verify(msg, sig).is_ok(),
            SignedTx::Falcon512 { pk, msg, sig, .. } => {
                falcon512::verify_detached_signature(sig, msg, pk).is_ok()
            }
            SignedTx::MlDsa44 { pk, msg, sigs, .. } => {
                sigs.iter().all(|s| pk.verify(msg, s, b""))
            }
            SignedTx::SlhDsa128s { pk, msg, sig, .. } => {
                pk.verify(msg, sig, b"")
            }
        }
    }
}

struct TxPools {
    ed: Vec<SignedTx>,
    falcon: Vec<SignedTx>,
    mldsa1: Vec<SignedTx>,
    mldsa2: Vec<SignedTx>,
    mldsa3: Vec<SignedTx>,
    slh: Vec<SignedTx>,
}

fn build_pools() -> TxPools {
    let mut rng = OsRng;
    let pool_n = 32usize;
    let msg_base = vec![0x42u8; 200];

    let mut ed = Vec::with_capacity(pool_n);
    for i in 0..pool_n {
        let mut msg = msg_base.clone();
        msg[0] = i as u8;
        let sk = EdSk::generate(&mut rng);
        let vk = sk.verifying_key();
        let sig = sk.sign(&msg);
        assert!(vk.verify(&msg, &sig).is_ok());
        ed.push(SignedTx::Ed25519 {
            vk,
            msg,
            sig,
            wire_bytes: TX_SIZE_ED25519_LEGACY,
        });
    }

    let mut falcon = Vec::with_capacity(pool_n);
    for i in 0..pool_n {
        let mut msg = msg_base.clone();
        msg[0] = i as u8;
        let (pk, sk) = falcon512::keypair();
        let sig = falcon512::detached_sign(&msg, &sk);
        assert!(falcon512::verify_detached_signature(&sig, &msg, &pk).is_ok());
        falcon.push(SignedTx::Falcon512 {
            pk,
            msg,
            sig,
            wire_bytes: TX_SIZE_FALCON512_1SIG,
        });
    }

    let mut mldsa1 = Vec::with_capacity(pool_n);
    let mut mldsa2 = Vec::with_capacity(pool_n);
    let mut mldsa3 = Vec::with_capacity(pool_n);
    for i in 0..pool_n {
        let mut msg = msg_base.clone();
        msg[0] = i as u8;
        let (pk, sk) = ml_dsa_44::try_keygen().expect("mldsa44 keygen");
        let sig = sk.try_sign(&msg, b"").expect("mldsa44 sign");
        assert!(pk.verify(&msg, &sig, b""));
        mldsa1.push(SignedTx::MlDsa44 {
            pk: pk.clone(),
            msg: msg.clone(),
            sigs: vec![sig],
            wire_bytes: TX_SIZE_MLDSA44_1SIG,
        });
        mldsa2.push(SignedTx::MlDsa44 {
            pk: pk.clone(),
            msg: msg.clone(),
            sigs: vec![sig, sig],
            wire_bytes: TX_SIZE_MLDSA44_2SIG,
        });
        mldsa3.push(SignedTx::MlDsa44 {
            pk,
            msg,
            sigs: vec![sig, sig, sig],
            wire_bytes: TX_SIZE_MLDSA44_3SIG,
        });
    }

    // SLH-DSA-128s signing is ~0.3-1s per sig; build 4 distinct real signed txs in parallel
    let slh: Vec<SignedTx> = (0..4usize)
        .into_par_iter()
        .map(|i| {
            let mut msg = msg_base.clone();
            msg[0] = i as u8;
            let (pk, sk) = slh_dsa_shake_128s::try_keygen().expect("slh-dsa keygen");
            let sig = sk.try_sign(&msg, b"", false).expect("slh-dsa sign");
            assert!(pk.verify(&msg, &sig, b""));
            SignedTx::SlhDsa128s {
                pk,
                msg,
                sig,
                wire_bytes: TX_SIZE_SLHDSA128S_1SIG,
            }
        })
        .collect();

    TxPools {
        ed,
        falcon,
        mldsa1,
        mldsa2,
        mldsa3,
        slh,
    }
}

fn bench_scheme(name: &str, crate_name: &str, pool: &[SignedTx], iters: usize) -> SchemeMicrobench {
    let tx_wire_bytes = pool[0].wire_bytes();

    // 1 thread
    let pool1 = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let t1 = Instant::now();
    let ok1: usize = pool1.install(|| {
        let mut ok = 0usize;
        for i in 0..iters {
            if pool[i % pool.len()].verify() {
                ok += 1;
            }
        }
        ok
    });
    let s1 = t1.elapsed().as_secs_f64();
    assert_eq!(ok1, iters);

    // 8 threads
    let pool8 = rayon::ThreadPoolBuilder::new()
        .num_threads(8)
        .build()
        .unwrap();
    let iters8 = iters * 4;
    let t8 = Instant::now();
    let ok8: usize = pool8.install(|| {
        (0..iters8)
            .into_par_iter()
            .filter(|&i| pool[i % pool.len()].verify())
            .count()
    });
    let s8 = t8.elapsed().as_secs_f64();
    assert_eq!(ok8, iters8);

    SchemeMicrobench {
        scheme: name.to_string(),
        crate_name: crate_name.to_string(),
        tx_wire_bytes,
        verify_1t_us: (s1 * 1_000_000.0) / (iters as f64),
        verify_1t_sigs_per_sec: (iters as f64) / s1,
        verify_8t_us_per_sig: (s8 * 1_000_000.0) / (iters8 as f64),
        verify_8t_sigs_per_sec: (iters8 as f64) / s8,
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn run_mix(
    pools: &TxPools,
    cap_profile: &str,
    allow_12k: bool,
    pq_share_pct: usize,
) -> SuiteCMixResult {
    let batch_len = 1_024usize;
    let rounds = 8usize;

    // Build deterministic reference slice of real signed txs for this mix
    let mut batch: Vec<&SignedTx> = Vec::with_capacity(batch_len);
    let mut pq_idx = 0usize;
    for i in 0..batch_len {
        let is_pq = (i % 100) < pq_share_pct;
        let tx = if !is_pq {
            &pools.ed[i % pools.ed.len()]
        } else {
            let k = pq_idx;
            pq_idx += 1;
            if !allow_12k {
                // 8 KiB profile (SIMD-0742): 50% ML-DSA-44 1-sig, 25% Falcon-512 1-sig, 25% ML-DSA-44 2-sig
                match k % 4 {
                    0 | 1 => &pools.mldsa1[k % pools.mldsa1.len()],
                    2 => &pools.falcon[k % pools.falcon.len()],
                    _ => &pools.mldsa2[k % pools.mldsa2.len()],
                }
            } else {
                // 12 KiB profile (SIMD-0784): 40% ML-DSA-44 1-sig, 20% Falcon-512, 20% ML-DSA-44 2-sig,
                // 15% ML-DSA-44 3-sig (11.5 KB), 5% SLH-DSA-128s recovery (8.28 KB)
                match k % 20 {
                    0..=7 => &pools.mldsa1[k % pools.mldsa1.len()],
                    8..=11 => &pools.falcon[k % pools.falcon.len()],
                    12..=15 => &pools.mldsa2[k % pools.mldsa2.len()],
                    16..=18 => &pools.mldsa3[k % pools.mldsa3.len()],
                    _ => &pools.slh[k % pools.slh.len()],
                }
            }
        };
        batch.push(tx);
    }

    let total_wire_bytes_per_batch: usize = batch.iter().map(|t| t.wire_bytes()).sum();
    let avg_tx_bytes = (total_wire_bytes_per_batch as f64) / (batch_len as f64);

    let pool8 = rayon::ThreadPoolBuilder::new()
        .num_threads(8)
        .build()
        .unwrap();

    // Warmup
    let warm_ok: usize = pool8.install(|| {
        batch
            .par_chunks(VERIFY_PACKET_CHUNK_SIZE)
            .map(|c| c.iter().filter(|t| t.verify()).count())
            .sum()
    });
    assert_eq!(warm_ok, batch_len);

    let mut per_tx_us_samples = Vec::with_capacity(rounds);
    let t_all = Instant::now();
    for _ in 0..rounds {
        let t0 = Instant::now();
        let ok: usize = pool8.install(|| {
            batch
                .par_chunks(VERIFY_PACKET_CHUNK_SIZE)
                .map(|c| c.iter().filter(|t| t.verify()).count())
                .sum()
        });
        let us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!(black_box(ok), batch_len);
        per_tx_us_samples.push(us / (batch_len as f64));
    }
    let total_secs = t_all.elapsed().as_secs_f64();
    let total_txs = (batch_len * rounds) as f64;
    let verify_8t_tx_per_sec = total_txs / total_secs;
    let verify_8t_mb_per_sec = (verify_8t_tx_per_sec * avg_tx_bytes) / 1_000_000.0;

    // 200 ms slot shred & Turbine packing math
    let cpu_tx_per_200ms_slot = verify_8t_tx_per_sec / SLOTS_PER_SECOND;
    let shred_cap_tx_per_200ms_slot = (MAX_DATA_BYTES_PER_SLOT as f64) / avg_tx_bytes;
    let effective_tx_per_200ms_slot = cpu_tx_per_200ms_slot.min(shred_cap_tx_per_200ms_slot);
    let effective_tps = effective_tx_per_200ms_slot * SLOTS_PER_SECOND;

    let data_shreds_per_slot_at_cpu_rate =
        (cpu_tx_per_200ms_slot * avg_tx_bytes) / (DATA_SHRED_BODY_BYTES as f64);
    let shred_cap_utilization_pct =
        100.0 * (data_shreds_per_slot_at_cpu_rate / (DEFAULT_MAX_DATA_SHREDS_PER_SLOT as f64));

    let effective_data_bytes_per_sec = effective_tps * avg_tx_bytes;
    let turbine_raw_wire_mbps =
        (effective_data_bytes_per_sec * FEC_WIRE_MULTIPLIER * 8.0) / 1_000_000.0;

    let bottleneck = if cpu_tx_per_200ms_slot > shred_cap_tx_per_200ms_slot {
        "Shred/Turbine (32,768 shreds/200ms)".to_string()
    } else {
        "CPU SigVerify (8 cores)".to_string()
    };

    per_tx_us_samples.sort_by(|a, b| a.total_cmp(b));

    SuiteCMixResult {
        cap_profile: cap_profile.to_string(),
        pq_share_pct,
        avg_tx_bytes,
        verify_8t_tx_per_sec,
        verify_8t_mb_per_sec,
        batch_p50_us_per_tx: percentile(&per_tx_us_samples, 0.50),
        batch_p95_us_per_tx: percentile(&per_tx_us_samples, 0.95),
        batch_p99_us_per_tx: percentile(&per_tx_us_samples, 0.99),
        cpu_tx_per_200ms_slot,
        shred_cap_tx_per_200ms_slot,
        effective_tx_per_200ms_slot,
        effective_tps,
        data_shreds_per_slot_at_cpu_rate,
        shred_cap_utilization_pct,
        turbine_raw_wire_mbps,
        bottleneck,
    }
}

pub fn run_suite_c() -> (Vec<SchemeMicrobench>, Vec<SuiteCMixResult>) {
    let pools = build_pools();

    let micro = vec![
        bench_scheme("Ed25519", "ed25519-dalek 2.2.0", &pools.ed, 4_000),
        bench_scheme("Falcon-512", "pqcrypto-falcon 0.4.1", &pools.falcon, 4_000),
        bench_scheme("ML-DSA-44 (1-sig)", "fips204 0.4.6", &pools.mldsa1, 2_000),
        bench_scheme("SLH-DSA-SHAKE-128s", "fips205 0.4.1", &pools.slh, 200),
    ];

    let mut mixes = Vec::new();
    for &pq_pct in &[0usize, 10, 25, 50, 100] {
        mixes.push(run_mix(&pools, "8KiB (SIMD-0742)", false, pq_pct));
    }
    for &pq_pct in &[10usize, 25, 50, 100] {
        mixes.push(run_mix(&pools, "12KiB (SIMD-0784)", true, pq_pct));
    }

    (micro, mixes)
}
