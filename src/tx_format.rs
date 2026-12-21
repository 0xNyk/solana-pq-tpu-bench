//! Canonical Solana transaction wire format encoder and structural parser.
//! Mirrors Agave's SanitizedTransactionView::try_new_sanitized parsing work
//! and Firedancer / kostekIV's O(1) version-first size check.

use crate::constants::{
    MAX_V1_TRANSACTION_SIZE, MAX_V1_TRANSACTION_SIZE_SIMD_0742,
    MAX_V1_TRANSACTION_SIZE_SIMD_0784, PACKET_DATA_SIZE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxVersion {
    Legacy,
    V0,
    V1,
    V2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeCapProfile {
    /// Mainline Agave pre-SIMD-0742: Legacy/V0 = 1,232 B; V1/V2 = 4,096 B.
    Cap4KiB,
    /// SIMD-0742 (PR #103/#105/#106): Legacy/V0 = 1,232 B; V1/V2 = 8,192 B.
    Cap8KiB,
    /// SIMD-0784 proposal: Legacy/V0 = 1,232 B; V1/V2 = 12,288 B.
    Cap12KiB,
}

impl SizeCapProfile {
    #[inline]
    pub fn max_transaction_size(self, version: TxVersion) -> usize {
        match version {
            TxVersion::Legacy | TxVersion::V0 => PACKET_DATA_SIZE,
            TxVersion::V1 | TxVersion::V2 => match self {
                SizeCapProfile::Cap4KiB => MAX_V1_TRANSACTION_SIZE,
                SizeCapProfile::Cap8KiB => MAX_V1_TRANSACTION_SIZE_SIMD_0742,
                SizeCapProfile::Cap12KiB => MAX_V1_TRANSACTION_SIZE_SIMD_0784,
            },
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct ParsedTxView {
    pub version: TxVersion,
    pub num_signatures: usize,
    pub num_account_keys: usize,
    pub num_instructions: usize,
    pub message_offset: usize,
    pub wire_len: usize,
}

/// Decode Solana compact-u16 (short_u16) length prefix.
#[inline]
fn decode_short_u16(data: &[u8], offset: &mut usize) -> Option<usize> {
    let b0 = *data.get(*offset)?;
    *offset += 1;
    if b0 < 0x80 {
        return Some(b0 as usize);
    }
    let b1 = *data.get(*offset)?;
    *offset += 1;
    if b1 < 0x80 {
        if b1 == 0 {
            return None; // non-canonical
        }
        return Some(((b0 & 0x7f) as usize) | ((b1 as usize) << 7));
    }
    let b2 = *data.get(*offset)?;
    *offset += 1;
    if b2 > 3 || b2 == 0 {
        return None;
    }
    Some(((b0 & 0x7f) as usize) | (((b1 & 0x7f) as usize) << 7) | ((b2 as usize) << 14))
}

#[inline]
fn encode_short_u16(val: usize, out: &mut Vec<u8>) {
    let mut rem = val;
    loop {
        let mut elem = (rem & 0x7f) as u8;
        rem >>= 7;
        if rem == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

/// O(1) version-first inspection (kostekIV review on PR #105 / Firedancer fd_txn_parse.c).
/// Inspects the leading version prefix or signature count to determine version
/// and immediately rejects oversized or unknown-version packets before structural parsing.
#[inline]
pub fn classify_version_fast(data: &[u8]) -> Option<TxVersion> {
    let first = *data.first()?;
    if first & 0x80 != 0 {
        // Versioned envelope prefix (V1 = 0x81, V2 = 0x82; V0 uses sig count then 0x80 msg byte).
        match first & 0x7f {
            1 => Some(TxVersion::V1),
            2 => Some(TxVersion::V2),
            _ => None, // Unknown/invalid version byte
        }
    } else {
        // Legacy or V0: first byte is compact-u16 signature count (1..=64).
        let num_sigs = first as usize;
        if num_sigs == 0 || num_sigs > 64 {
            return None;
        }
        let msg_start = 1 + num_sigs * 64;
        let msg_first = *data.get(msg_start)?;
        if msg_first & 0x80 != 0 {
            if (msg_first & 0x7f) == 0 {
                Some(TxVersion::V0)
            } else {
                None
            }
        } else {
            Some(TxVersion::Legacy)
        }
    }
}

/// Full structural parse mimicking Agave's SanitizedTransactionView::try_new_sanitized:
/// decodes signature frames, header, account key table, recent blockhash, and
/// validates every instruction program_id_index, account index slice, and data slice.
pub fn try_new_sanitized_view(data: &[u8]) -> Option<ParsedTxView> {
    if data.is_empty() {
        return None;
    }
    let first = data[0];
    let mut offset = 0usize;

    let (version, num_signatures) = if first & 0x80 != 0 {
        let ver = match first & 0x7f {
            1 => TxVersion::V1,
            2 => TxVersion::V2,
            _ => return None,
        };
        offset += 1;
        let num_sigs = decode_short_u16(data, &mut offset)?;
        if num_sigs == 0 || num_sigs > 64 {
            return None;
        }
        if ver == TxVersion::V1 {
            // V1 ed25519 signatures (64 B each)
            let sig_bytes = num_sigs.checked_mul(64)?;
            if offset + sig_bytes > data.len() {
                return None;
            }
            offset += sig_bytes;
        } else {
            // V2 typed signatures: 1 B scheme + 2 B len + payload
            for _ in 0..num_sigs {
                let _scheme = *data.get(offset)?;
                offset += 1;
                let sig_len = decode_short_u16(data, &mut offset)?;
                if sig_len == 0 || offset + sig_len > data.len() {
                    return None;
                }
                offset += sig_len;
            }
        }
        (ver, num_sigs)
    } else {
        let num_sigs = decode_short_u16(data, &mut offset)?;
        if num_sigs == 0 || num_sigs > 64 {
            return None;
        }
        let sig_bytes = num_sigs.checked_mul(64)?;
        if offset + sig_bytes > data.len() {
            return None;
        }
        offset += sig_bytes;
        let msg_byte = *data.get(offset)?;
        if msg_byte & 0x80 != 0 {
            if (msg_byte & 0x7f) != 0 {
                return None;
            }
            offset += 1;
            (TxVersion::V0, num_sigs)
        } else {
            (TxVersion::Legacy, num_sigs)
        }
    };

    let message_offset = offset;
    // Message header: 3 bytes (num_req_sigs, num_ro_signed, num_ro_unsigned)
    let num_req_sigs = *data.get(offset)? as usize;
    let num_ro_signed = *data.get(offset + 1)? as usize;
    let num_ro_unsigned = *data.get(offset + 2)? as usize;
    offset += 3;

    if num_req_sigs != num_signatures || num_ro_signed > num_req_sigs {
        return None;
    }

    // Account keys table (32 B per pubkey)
    let num_account_keys = decode_short_u16(data, &mut offset)?;
    if num_account_keys == 0
        || num_account_keys > 128
        || num_req_sigs + num_ro_unsigned > num_account_keys
    {
        return None;
    }
    let keys_bytes = num_account_keys.checked_mul(32)?;
    if offset + keys_bytes > data.len() {
        return None;
    }
    // Check uniqueness / touch key memory as sanitized view validation does
    let keys_slice = &data[offset..offset + keys_bytes];
    for i in 0..num_account_keys {
        let a = &keys_slice[i * 32..(i + 1) * 32];
        for j in (i + 1)..num_account_keys {
            let b = &keys_slice[j * 32..(j + 1) * 32];
            if a == b {
                return None;
            }
        }
    }
    offset += keys_bytes;

    // Recent blockhash (32 B)
    if offset + 32 > data.len() {
        return None;
    }
    offset += 32;

    // Instructions
    let num_instructions = decode_short_u16(data, &mut offset)?;
    if num_instructions > 64 {
        return None;
    }
    for _ in 0..num_instructions {
        let prog_idx = *data.get(offset)? as usize;
        offset += 1;
        if prog_idx >= num_account_keys {
            return None;
        }
        let acct_len = decode_short_u16(data, &mut offset)?;
        if offset + acct_len > data.len() {
            return None;
        }
        for &idx in &data[offset..offset + acct_len] {
            if (idx as usize) >= num_account_keys {
                return None;
            }
        }
        offset += acct_len;

        let ix_data_len = decode_short_u16(data, &mut offset)?;
        if offset + ix_data_len > data.len() {
            return None;
        }
        offset += ix_data_len;
    }

    if offset != data.len() {
        return None;
    }

    Some(ParsedTxView {
        version,
        num_signatures,
        num_account_keys,
        num_instructions,
        message_offset,
        wire_len: data.len(),
    })
}

/// PR #105 parse-first gate: parses full SanitizedTransactionView BEFORE checking size.
#[inline]
pub fn verify_gate_parse_first(data: &[u8], cap: SizeCapProfile) -> Option<ParsedTxView> {
    let view = try_new_sanitized_view(data)?;
    if data.len() > cap.max_transaction_size(view.version) {
        return None;
    }
    Some(view)
}

/// Version-first early-reject gate (kostekIV review / Firedancer):
/// checks version byte and max_transaction_size BEFORE structural parsing.
#[inline]
pub fn verify_gate_version_first(data: &[u8], cap: SizeCapProfile) -> Option<ParsedTxView> {
    let version = classify_version_fast(data)?;
    if data.len() > cap.max_transaction_size(version) {
        return None;
    }
    try_new_sanitized_view(data)
}

/// Build a structurally valid synthetic Solana transaction of exact target wire size
/// for benchmarking parse-first vs version-first rejection and QUIC framing.
pub fn build_valid_tx(version: TxVersion, target_size: usize, num_accounts: usize, seed: u8) -> Vec<u8> {
    let num_accounts = num_accounts.clamp(3, 64);
    let mut out = Vec::with_capacity(target_size);

    match version {
        TxVersion::Legacy => {
            encode_short_u16(1, &mut out);
            out.extend(std::iter::repeat_n(seed.wrapping_add(0x11), 64));
        }
        TxVersion::V0 => {
            encode_short_u16(1, &mut out);
            out.extend(std::iter::repeat_n(seed.wrapping_add(0x22), 64));
            out.push(0x80);
        }
        TxVersion::V1 => {
            out.push(0x81);
            encode_short_u16(1, &mut out);
            out.extend(std::iter::repeat_n(seed.wrapping_add(0x33), 64));
        }
        TxVersion::V2 => {
            out.push(0x82);
            encode_short_u16(1, &mut out);
            out.push(0x01); // ML-DSA-44 scheme tag
            let sig_payload = 64usize;
            encode_short_u16(sig_payload, &mut out);
            out.extend(std::iter::repeat_n(seed.wrapping_add(0x44), sig_payload));
        }
    }

    // Header
    out.push(1); // num_req_sigs
    out.push(0); // num_ro_signed
    out.push(1); // num_ro_unsigned

    // Unique account keys
    encode_short_u16(num_accounts, &mut out);
    for i in 0..num_accounts {
        let mut key = [0u8; 32];
        key[0] = seed;
        key[1] = (i & 0xff) as u8;
        key[2] = ((i >> 8) & 0xff) as u8;
        key[31] = 0xa5 ^ (i as u8);
        out.extend_from_slice(&key);
    }

    // Recent blockhash
    out.extend(std::iter::repeat_n(seed.wrapping_add(0x55), 32));

    // 1 instruction padded so total length == target_size
    encode_short_u16(1, &mut out);
    out.push((num_accounts - 1) as u8); // program_id_index
    encode_short_u16(2, &mut out); // 2 account indices
    out.push(0);
    out.push(1);

    // Compute exact ix_data_len accounting for short_u16 length encoding
    let cur = out.len();
    let pad = if target_size > cur + 2 {
        let candidate = target_size - cur - 2;
        if candidate >= 128 {
            candidate
        } else {
            target_size.saturating_sub(cur + 1)
        }
    } else {
        0
    };
    encode_short_u16(pad, &mut out);
    out.extend(std::iter::repeat_n(seed.wrapping_add(0x77), pad));
    out
}

/// Build an invalid-version flood packet of given length.
pub fn build_invalid_version_tx(target_size: usize, bad_version_byte: u8, seed: u8) -> Vec<u8> {
    let mut v = vec![seed; target_size.max(8)];
    v[0] = bad_version_byte;
    v
}
