# Solana Post-Quantum TPU, QUIC Ingress, SigVerify & Ring-Footprint Benchmark Report

**Run timestamp:** 2026-12-21 10:36:09 CET (UTC+0100)
**Hardware:** Intel Xeon Processor, 8 physical cores (1 thread/core, 2 MiB L2/core, 320 MiB L3), 15 GiB RAM
**Toolchain:** `rustc 1.85.1 (4eb161250 2025-03-15)`, `cargo run --release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
**Crates:** `quinn 0.11.12`, `ed25519-dalek 2.2.0`, `fips204 0.4.6`, `fips205 0.4.1`, `pqcrypto-falcon 0.4.1`, `rayon 1.12.0`, `smallvec 1.15.1`, `bytes 1.11`
**Slot timing basis:** 200 ms slots (5 slots/sec), `DEFAULT_MAX_DATA_SHREDS_PER_SLOT = 32,768`, `963 B` usable body (`31.56 MB/slot`, 32:32 FEC = `2,524 Mbps` max raw Turbine egress)
**Raw receipts:** `results.json`, `results.csv`

---

## Executive Summary

Four empirical findings directly govern Solana's 8 KiB (SIMD-0742, `agave-block-production` PR #105/#106) vs 12 KiB (SIMD-0784) Post-Quantum transition:

1. **Agave `PacketAccumulator` hits a 100% coalescing cliff at 12 KiB and a 1,365.3x memory amplification DoS:** With `MAX_EXPECTED_TRANSACTION_CHUNKS = 8` (`streamer/src/nonblocking/quic.rs:90`), 11,500 B 3-signer ML-DSA-44 transactions span `10.9` QUIC datagrams and coalesce **100.0%** of packets at `27,408 tx/s` (`315.2 MB/s`). Raising the cap to `16` eliminates coalescing (`0.0%`) and lifts real `quinn` loopback throughput **3.14x** to `86,190 tx/s` (`991.2 MB/s`). Under a 9x 1-byte tiny-chunk flood across 10,000 queued streams (`90 KB` total payload), Agave retains **122.88 MB** (`1,365.3x` amplification at 12 KiB; `910.2x` at 8 KiB; `455.1x` at 4 KiB). Raising `MAX_EXPECTED_TRANSACTION_CHUNKS` alone only shifts the cliff to `cap + 1` chunks (`722.8x` at 17x 1-byte for `cap = 16`), proving `BytesMut` must also grow dynamically or shrink-to-fit on stream EOF.
2. **PR #105 version-first early reject is 59x-120x faster (1t) and 24x-34x faster (8t) under oversized floods:** Implementing `kostekIV`'s review comment on `agave-block-production` PR #105 (checking the version byte and `max_transaction_size` before `SanitizedTransactionView::try_new_sanitized`) cuts oversized V1 rejection latency from `514.8 ns` to `4.9 ns` on 1 thread (**102.2x** faster) and lifts 8-thread rejection throughput from `11.60 Mpps` to `378.00 Mpps` (**32.6x** faster).
3. **8 KiB mixed PQ traffic saturates the 32,768 data-shred/slot ceiling at 50% PQ share, while 5% SLH-DSA-128s pulls 12 KiB back to CPU-bound:** On 8 Xeon cores, 8 KiB mixed PQ (50% ML-DSA-44 1-sig, 25% Falcon-512, 25% ML-DSA-44 2-sig) verifies `99,616 tx/s` at 50% PQ share, exceeding the `32,768` data-shred/200 ms slot cap (`121.1%` utilization, capped at `82,280 eff tx/s` and `2,524 Mbps` Turbine egress). In the 12 KiB mix (adding 15% ML-DSA-44 3-sig and 5% SLH-DSA-128s recovery at `1,602.54 us`/sig 1t), 100% PQ drops to `28,023 tx/s` (`87.7%` shred cap, CPU-bound), demonstrating why PR #131's cost model and SIMD-0781 must price both witness bytes and per-scheme PQ verification CPU.
4. **Firedancer's fixed-MTU tile rings add +952.1 MB from 8 KiB to 12 KiB and degrade random-access latency 4.7x vs legacy:** Scaling `FD_TPU_MTU` from `1,232 B` -> `4,096 B` -> `8,192 B` -> `12,288 B` grows total TPU workspace from `383.1 MB` -> `1,043.1 MB` -> `1,995.1 MB` -> `2,947.2 MB`, pushes the 3x `verify_dedup` rings from `6.7 MB` -> `28.1 MB` -> `40.7 MB` (exceeding typical 32 MB L3 CCX slices), and increases single-thread random slot-touch latency on `verify_dedup` from `4.2 ns` to `19.7 ns` (**4.7x** slower).

---

## Suite A: Real `quinn` Loopback QUIC + Agave `PacketAccumulator`

Server and client configured identically to Agave (`CONNECTION_RECEIVE_WINDOW_BYTES = 8 MiB`, `max_concurrent_uni_streams = 512`, `initial_mtu = 1,200 B` with MTU discovery disabled so loopback datagrams match internet-realistic ~1,150 B QUIC stream chunks).

### A1. Normal PQ Traffic Over Real QUIC Loopback

| Case | Stream Cap | Chunk Cap | Tx Size | Conns | Sustained tx/s | Throughput | Avg Chunks/tx | Coalesced % | Avg Retained/tx |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `4KiB_cap_ed25519_250B_8conn` | 4,096 B | 8 | 250 B | 8 | 577,853 | 144.5 MB/s | 1.2 | 0.0% | 250 B |
| `4KiB_cap_mldsa1sig_2723B_8conn` | 4,096 B | 8 | 2,723 B | 8 | 47,627 | 129.7 MB/s | 3.2 | 0.0% | 2,723 B |
| `8KiB_cap_mldsa2sig_7620B_8conn_cap8` | 8,192 B | 8 | 7,620 B | 8 | 32,977 | 251.3 MB/s | 7.7 | 8.2% | 7,667 B |
| `8KiB_cap_mldsa2sig_7620B_8conn_cap12` | 8,192 B | 12 | 7,620 B | 8 | 35,512 | 270.6 MB/s | 7.5 | 0.0% | 7,620 B |
| `12KiB_cap_slhdsa_8280B_8conn_cap8` | 12,288 B | 8 | 8,280 B | 8 | 105,391 | 872.6 MB/s | 8.1 | 8.1% | 8,604 B |
| `12KiB_cap_slhdsa_8280B_8conn_cap12` | 12,288 B | 12 | 8,280 B | 8 | 33,406 | 276.6 MB/s | 8.2 | 0.0% | 8,280 B |
| `12KiB_cap_mldsa3sig_11500B_8conn_cap8` | 12,288 B | 8 | 11,500 B | 8 | 27,408 | 315.2 MB/s | 10.9 | **100.0%** | 12,288 B |
| `12KiB_cap_mldsa3sig_11500B_8conn_cap12` | 12,288 B | 12 | 11,500 B | 8 | 75,286 | 865.8 MB/s | 10.9 | 9.0% | 11,571 B |
| `12KiB_cap_mldsa3sig_11500B_8conn_cap16` | 12,288 B | 16 | 11,500 B | 8 | **86,190** | **991.2 MB/s** | 10.9 | **0.0%** | 11,500 B |
| `12KiB_cap_mldsa3sig_11500B_1conn_cap8` | 12,288 B | 8 | 11,500 B | 1 | 38,374 | 441.3 MB/s | 10.8 | 100.0% | 12,288 B |
| `12KiB_cap_mldsa3sig_11500B_32conn_cap8` | 12,288 B | 8 | 11,500 B | 32 | 17,288 | 198.8 MB/s | 10.8 | 100.0% | 12,288 B |

### A2. Tiny-Chunk Memory Amplification DoS (10,000 Queued Streams)

| Case | Stream Cap | Chunk Cap | Chunks/Stream | Total Payload | Retained Capacity | Peak Heap Delta | Amplification | Coalesced % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `dos_9x1B_4KiB_cap8` | 4,096 B | 8 | 9 x 1 B | 90,000 B | 40,960,000 B (40.96 MB) | 35.30 MB | **455.1x** | 100.0% |
| `dos_9x1B_8KiB_cap8` | 8,192 B | 8 | 9 x 1 B | 90,000 B | 81,920,000 B (81.92 MB) | 82.48 MB | **910.2x** | 100.0% |
| `dos_9x1B_12KiB_cap8` | 12,288 B | 8 | 9 x 1 B | 90,000 B | 122,880,000 B (122.88 MB) | 123.44 MB | **1,365.3x** | 100.0% |
| `dos_9x1B_12KiB_cap12` | 12,288 B | 12 | 9 x 1 B | 90,000 B | 90,000 B (0.09 MB) | 0.41 MB | **1.0x** | 0.0% |
| `dos_9x1B_12KiB_cap16` | 12,288 B | 16 | 9 x 1 B | 90,000 B | 90,000 B (0.09 MB) | 0.41 MB | **1.0x** | 0.0% |
| `dos_17x1B_12KiB_cap16` | 12,288 B | 16 | 17 x 1 B | 170,000 B | 122,880,000 B (122.88 MB) | 123.44 MB | **722.8x** | 100.0% |

---

## Suite B: PR #105 Parse-First vs Version-First Early Reject

Batch size `8,192` packets, `VERIFY_PACKET_CHUNK_SIZE = 128`, 40 timed rounds per scenario.

| Scenario | Pkt Size | Cap Profile | Threads | Parse-First p50 | Parse-First Mpps | Ver-First p50 | Ver-First Mpps | Speedup |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `oversized_legacy_2k_flood` | 2,048 B | 8 KiB | 1 | 288.6 ns | 3.45 | 4.8 ns | 204.70 | **59.3x** |
| `oversized_legacy_2k_flood` | 2,048 B | 8 KiB | 8 | 42.6 ns | 19.40 | 2.1 ns | 467.42 | **24.1x** |
| `oversized_v0_8k_flood` | 8,192 B | 8 KiB | 1 | 589.0 ns | 1.63 | 8.4 ns | 114.28 | **70.2x** |
| `oversized_v0_8k_flood` | 8,192 B | 8 KiB | 8 | 75.1 ns | 12.89 | 2.4 ns | 411.78 | **31.9x** |
| `oversized_v1_4097_pre0742` | 4,097 B | 4 KiB | 1 | 508.3 ns | 1.85 | 4.5 ns | 221.56 | **120.0x** |
| `oversized_v1_4097_pre0742` | 4,097 B | 4 KiB | 8 | 70.4 ns | 13.99 | 2.1 ns | 469.72 | **33.6x** |
| `oversized_v1_8193_pre0784` | 8,193 B | 8 KiB | 1 | 514.8 ns | 1.95 | 4.9 ns | 199.41 | **102.2x** |
| `oversized_v1_8193_pre0784` | 8,193 B | 8 KiB | 8 | 85.9 ns | 11.60 | 2.6 ns | 378.00 | **32.6x** |
| `invalid_version_8k_flood` | 8,192 B | 12 KiB | 1 | 5.0 ns | 195.70 | 5.0 ns | 188.77 | 1.0x |
| `invalid_version_8k_flood` | 8,192 B | 12 KiB | 8 | 2.2 ns | 443.79 | 2.1 ns | 462.10 | 1.0x |

---

## Suite C: Mixed PQ End-to-End SigVerify + 200 ms Slot Shred Packer

### C1. Standalone Real Cryptographic Verification (8-core Xeon)

| Scheme | Crate | Wire Size | 1-Thread Verify | 1-Thread sig/s | 8-Thread Verify | 8-Thread sig/s |
|---|---|---:|---:|---:|---:|---:|
| Ed25519 | `ed25519-dalek 2.2.0` | 250 B | 36.69 us | 27,257 | 4.69 us/sig | 213,020 |
| Falcon-512 | `pqcrypto-falcon 0.4.1` | 969 B | 40.76 us | 24,531 | 5.49 us/sig | 182,298 |
| ML-DSA-44 (1-sig) | `fips204 0.4.6` | 2,723 B | 100.58 us | 9,942 | 10.66 us/sig | 93,805 |
| SLH-DSA-SHAKE-128s | `fips205 0.4.1` | 8,280 B | 1,602.54 us | 624 | 206.79 us/sig | 4,836 |

### C2. Mixed PQ Pipeline Mapped to 200 ms Slot Shred Limits (32,768 data shreds/slot = 31.56 MB/slot)

- **8 KiB (SIMD-0742) PQ share breakdown:** 50% ML-DSA-44 1-sig (2,723 B), 25% Falcon-512 (969 B), 25% ML-DSA-44 2-sig (7,620 B).
- **12 KiB (SIMD-0784) PQ share breakdown:** 40% ML-DSA-44 1-sig (2,723 B), 20% Falcon-512 (969 B), 20% ML-DSA-44 2-sig (7,620 B), 15% ML-DSA-44 3-sig (11,500 B), 5% SLH-DSA-128s recovery (8,280 B).

| Cap Profile | PQ Share | Avg Tx Size | 8t Verify tx/s | 8t Wire MB/s | Effective TPS | Shred Cap Util | Turbine Wire (32:32 FEC) | Bottleneck |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 8 KiB (SIMD-0742) | 0% | 250 B | 197,483 | 49.4 MB/s | 197,483 | 31.3% | 790 Mbps | CPU SigVerify (8 cores) |
| 8 KiB (SIMD-0742) | 10% | 599 B | 159,390 | 95.4 MB/s | 159,390 | 60.5% | 1,526 Mbps | CPU SigVerify (8 cores) |
| 8 KiB (SIMD-0742) | 25% | 1,120 B | 118,704 | 133.0 MB/s | 118,704 | 84.3% | 2,128 Mbps | CPU SigVerify (8 cores) |
| 8 KiB (SIMD-0742) | 50% | 1,918 B | 99,616 | 191.0 MB/s | **82,280** | **121.1%** | **2,524 Mbps** | **Shred/Turbine (32,768 shreds/200ms)** |
| 8 KiB (SIMD-0742) | 100% | 3,509 B | 51,854 | 181.9 MB/s | **44,967** | **115.3%** | **2,524 Mbps** | **Shred/Turbine (32,768 shreds/200ms)** |
| 12 KiB (SIMD-0784) | 10% | 729 B | 86,141 | 62.8 MB/s | 86,141 | 39.8% | 1,005 Mbps | CPU SigVerify (8 cores) |
| 12 KiB (SIMD-0784) | 25% | 1,479 B | 64,000 | 94.6 MB/s | 64,000 | 60.0% | 1,514 Mbps | CPU SigVerify (8 cores) |
| 12 KiB (SIMD-0784) | 50% | 2,644 B | 45,251 | 119.7 MB/s | 45,251 | 75.8% | 1,915 Mbps | CPU SigVerify (8 cores) |
| 12 KiB (SIMD-0784) | 100% | 4,937 B | 28,023 | 138.4 MB/s | 28,023 | 87.7% | 2,214 Mbps | CPU SigVerify (8 cores) |

---

## Suite D: Firedancer Fixed-MTU Tile Ring Footprint & Cache Pressure

| MTU Profile | Parsed Stride | `quic_verify` | 3x `verify_dedup` | `dedup_resolv` | `pack` Pool | Total Workspace | `verify_dedup` Rand 1t | `dedup_resolv` Rand 1t | `dedup_resolv` Rand 8t |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,232 B (Legacy V0) | 2,176 B | 191.1 MB | 6.7 MB | 35.7 MB | 142.6 MB | **383.1 MB** | 4.2 ns | 17.1 ns | 382.7 Mslots/s |
| 4,096 B (Current FD) | 5,056 B | 613.4 MB | 15.5 MB | 82.8 MB | 331.3 MB | **1,043.1 MB** | 11.0 ns | 21.5 ns | 213.5 Mslots/s |
| 8,192 B (SIMD-0742) | 9,152 B | 1,217.4 MB | 28.1 MB | 149.9 MB | 599.7 MB | **1,995.1 MB** | 19.7 ns | 30.0 ns | 70.2 Mslots/s |
| 12,288 B (SIMD-0784) | 13,248 B | 1,821.4 MB | **40.7 MB** | 217.1 MB | 868.1 MB | **2,947.2 MB** | 19.7 ns | 32.4 ns | 144.9 Mslots/s |

---

## Concrete Upstream Recommendations

1. **`anza-xyz/agave-block-production` PR #105:** Move version-byte + `max_transaction_size(version)` ahead of `SanitizedTransactionView::try_new_sanitized` in `perf/src/sigverify.rs` (as `kostekIV` requested). This delivers a measured **24x-34x** 8-thread rejection speedup (`378-470 Mpps` vs `11.6-19.4 Mpps`) against oversized Legacy/V0/V1 floods.
2. **`anza-xyz/agave-block-production` PR #106 & SIMD-0784:** Raise `MAX_EXPECTED_TRANSACTION_CHUNKS` from `8` to `12` (for 8 KiB) or `16` (for 12 KiB) **and** replace the fixed `BytesMut::with_capacity(max_size)` unshrunk allocation with dynamic growth (e.g., doubling from `1,024 B` capped at `max_size`) or `shrink_to_fit` on EOF. Raising `MAX_EXPECTED_TRANSACTION_CHUNKS` alone removes normal PQ coalescing (3.14x faster 11.5 KB QUIC ingress), while dynamic sizing closes the `1,365.3x` (and shifted `722.8x`) tiny-chunk heap amplification vector.
3. **`anza-xyz/agave-block-production` PR #131 & SIMD-0781:** Replace the flat `SIGNATURE_COST` parity between Ed25519 and PQ signers with per-scheme CPU weights (ML-DSA-44 is `2.74x` slower than Ed25519 on 1t; SLH-DSA-128s is `43.7x` slower) plus convex witness-byte pricing once PQ share approaches the 50% shred-saturation knee (`32,768` data shreds per 200 ms slot).
4. **Firedancer & SIMD-0784:** Account for the `+952.1 MB` fixed-MTU workspace jump (`2.00 GB` -> `2.95 GB`) and `verify_dedup` growing past 32 MB L3 CCX slices (`40.7 MB`), or decouple oversized PQ witness payloads from fixed-MTU `fd_tpu_msg_t` slots.
