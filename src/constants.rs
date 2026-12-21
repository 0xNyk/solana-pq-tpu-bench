#![allow(dead_code)]
//! Primary-source constants verified against Agave, agave-block-production
//! (PRs #103, #105, #106, #131), Firedancer, and SIMDs 0385/0742/0759/0781/0782/0784.

/// Solana slot duration: 200 ms (5 slots per second).
pub const SLOT_DURATION_MS: u64 = 200;
pub const SLOTS_PER_SECOND: f64 = 1000.0 / (SLOT_DURATION_MS as f64);

/// Transaction wire size limits (bytes).
pub const PACKET_DATA_SIZE: usize = 1_232; // Legacy and V0
pub const MAX_V1_TRANSACTION_SIZE: usize = 4_096; // SIMD-0385 baseline
pub const MAX_V1_TRANSACTION_SIZE_SIMD_0742: usize = 8_192; // PR #103 / #106
pub const MAX_V1_TRANSACTION_SIZE_SIMD_0784: usize = 12_288; // Proposed 12 KiB cap

/// Agave QUIC streamer constants (streamer/src/quic.rs & nonblocking/quic.rs).
pub const CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 8 * 1024 * 1024; // 8 MiB
pub const QUIC_MAX_UNSTAKED_CONCURRENT_STREAMS: u32 = 128;
pub const QUIC_MAX_STAKED_CONCURRENT_STREAMS: u32 = 512;
pub const AGAVE_MAX_EXPECTED_TRANSACTION_CHUNKS: usize = 8;

/// SigVerify chunking (perf/src/sigverify.rs:13).
pub const VERIFY_PACKET_CHUNK_SIZE: usize = 128;

/// Shred and Turbine packing constants (cost-model/src/shred_limit.rs,
/// shred/wire-format/src/constants.rs).
pub const DEFAULT_MAX_DATA_SHREDS_PER_SLOT: usize = 32_768;
pub const DATA_SHRED_BODY_BYTES: usize = 963;
pub const MAX_DATA_BYTES_PER_SLOT: usize = DEFAULT_MAX_DATA_SHREDS_PER_SLOT * DATA_SHRED_BODY_BYTES; // 31,555,584 B
pub const FEC_WIRE_MULTIPLIER: f64 = 2.0; // 32:32 data:coding FEC per SIMD-0317

/// Realistic transaction wire sizes (bytes) from primary-source specs & Edgenet receipts.
pub const TX_SIZE_ED25519_LEGACY: usize = 250;
pub const TX_SIZE_FALCON512_1SIG: usize = 969;
pub const TX_SIZE_MLDSA44_1SIG: usize = 2_723;
pub const TX_SIZE_MLDSA44_2SIG: usize = 7_620;
pub const TX_SIZE_SLHDSA128S_1SIG: usize = 8_280; // 8,231-8,317 B range
pub const TX_SIZE_MLDSA44_3SIG: usize = 11_500;

/// Firedancer fixed-MTU tile ring constants (firedancer-io/firedancer).
pub const FD_TXN_MAX_SZ: usize = 854;
pub const FD_QUIC_VERIFY_SLOTS: usize = 147_456; // 16,384 depth + 131,072 reasm
pub const FD_VERIFY_DEDUP_LINKS: usize = 3;
pub const FD_VERIFY_DEDUP_SLOTS_PER_LINK: usize = 1_024;
pub const FD_DEDUP_RESOLV_SLOTS: usize = 16_384;
pub const FD_PACK_PENDING_SLOTS: usize = 65_524;

/// Align value up to a power-of-two boundary.
#[inline]
pub const fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}
