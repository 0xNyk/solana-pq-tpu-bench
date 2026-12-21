# solana-pq-tpu-bench

Reproducible 4-suite Rust benchmark measuring Solana validator TPU QUIC ingress, `PacketAccumulator` coalescing, `agave-block-production` PR #105 version-first SigVerify early reject, mixed Post-Quantum (PQ) SigVerify + 200 ms slot shred packing, and Firedancer fixed-MTU tile ring scaling under **8 KiB (SIMD-0742)** vs **12 KiB (SIMD-0784)** transactions.

## Suites

1. **Suite A (`src/suite_a_quic.rs`)**: Real `quinn` 0.11.12 loopback QUIC server/client configured with Agave constants (`8 MiB` connection receive window, `512` concurrent uni streams, `1,200 B` pinned MTU) feeding Agave's exact `PacketAccumulator` (`SmallVec<[Bytes; N]>` + unshrunk `BytesMut::with_capacity(max_size)` coalescing). Sweeps `max_stream_data_bytes` (`4,096 / 8,192 / 12,288 B`), `MAX_EXPECTED_TRANSACTION_CHUNKS` (`8 / 12 / 16`), and a 9x 1-byte tiny-chunk DoS flood tracked via a custom lock-free `GlobalAlloc`.
2. **Suite B (`src/suite_b_sigverify.rs`)**: Benchmarks `agave-block-production` PR #105 parse-first (`SanitizedTransactionView::try_new_sanitized` -> size check) vs `kostekIV`'s version-first O(1) early reject on 1 and 8 Rayon threads across oversized Legacy/V0, oversized V1 (4,097 B / 8,193 B), and invalid-version floods.
3. **Suite C (`src/suite_c_pipeline.rs`)**: Real cryptographic verification (`ed25519-dalek 2.2.0`, `pqcrypto-falcon 0.4.1`, `fips204 0.4.6` ML-DSA-44, `fips205 0.4.1` SLH-DSA-SHAKE-128s) on 8 Rayon threads across 0%, 10%, 25%, 50%, and 100% PQ mixes mapped to Solana's 200 ms slot shred ceiling (`32,768` data shreds/slot, `963 B` body = `31.56 MB/slot`, 32:32 FEC).
4. **Suite D (`src/suite_d_firedancer.rs`)**: Exact Firedancer TPU workspace memory model (`quic_verify`, 3x `verify_dedup`, `dedup_resolv`, `pack`) and real contiguous fixed-MTU ring traversal microbenchmark at `1,232`, `4,096`, `8,192`, and `12,288 B` strides.

## Quickstart

```bash
cargo test --release
cargo run --release
```

Outputs `results.json` and `results.csv` in the repository root. See `REPORT.md` for full empirical tables and upstream engineering recommendations for PR #105, PR #106, SIMD-0784, and SIMD-0781.
