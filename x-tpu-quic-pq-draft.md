# X Thread Draft: Solana PQ TPU / QUIC / SigVerify Benchmark (8 KiB vs 12 KiB)

## Post 1 (attach `tpu-quic-pq-card.png`, no links)

I built a 4-suite Rust benchmark to test Solana's validator TPU, QUIC ingress, and SigVerify under 8 KiB (SIMD-0742) vs 12 KiB (SIMD-0784) post-quantum traffic.

Four numbers stood out on an 8-core Xeon:

1. Agave QUIC `PacketAccumulator` (`MAX_EXPECTED_TRANSACTION_CHUNKS = 8`) hits 100% coalescing on 11.5 KB 3-signer ML-DSA-44 txs (27.4k tx/s). Raising the chunk cap to 16 jumps real `quinn` ingress 3.14x to 86.2k tx/s.
2. Worse, 9 x 1-byte tiny QUIC chunks per stream pin 12,288 B unshrunk in Agave: 1,365.3x heap amplification (122.88 MB retained for 90 KB of payload across 10k streams).
3. Checking the tx version byte before `SanitizedTransactionView` parsing (as @kostekIV flagged on agave-block-production PR #105) speeds up oversized V1 flood rejection 32.6x on 8 cores (11.6 Mpps to 378.0 Mpps).
4. At 50% PQ traffic under an 8 KiB cap, 8 cores verify 99.6k tx/s and slam into the 32,768 data-shred limit per 200 ms slot (2,524 Mbps Turbine egress with 32:32 FEC), capping effective throughput at 82.3k tx/s.

Full breakdown, Firedancer ring numbers, and raw receipts below.

## Reply 1 (breakdown + repo link placeholder)

A few more details from the run (real `quinn` loopback with 1,200 B MTU, real `ed25519-dalek`, `pqcrypto-falcon`, `fips204` ML-DSA-44, and `fips205` SLH-DSA-128s on 200 ms slots):

- Single-thread verify on this Xeon: Ed25519 36.7 us, Falcon-512 40.8 us, ML-DSA-44 100.6 us, SLH-DSA-128s 1,602.5 us.
- Adding 5% SLH-DSA-128s recovery txs to a 12 KiB mix keeps 100% PQ CPU-bound instead of shred-bound (28.0k tx/s on 8 cores, 87.7% shred cap). PR #131 still prices ML-DSA-44 equal to Ed25519, so the cost model needs both scheme CPU weights and SIMD-0781 byte pricing.
- Raising `MAX_EXPECTED_TRANSACTION_CHUNKS` alone only shifts the tiny-chunk cliff to cap+1 (17x 1-byte still hits 722.8x at cap=16). Agave needs dynamic `BytesMut` growth or shrink-to-fit on stream EOF.
- On Firedancer, raising fixed `FD_TPU_MTU` at 12 KiB vs 8 KiB adds +952.1 MB of TPU workspace (2.95 GB vs 2.00 GB) and pushes 3x `verify_dedup` rings to 40.7 MB, past a 32 MB L3 slice.

Repo + raw JSON/CSV receipts: <GITHUB_REPO_LINK_PLACEHOLDER>
