#![forbid(unsafe_code)]
//! Length padding (Part II §7). Ciphertext length leaks plaintext length; padding
//! collapses distinct lengths into shared buckets.
//!
//! Records: 256-byte multiples up to 4 KiB, Padmé above.
//! Padding bytes are zero. The true length is never written in the clear: records
//! are self-delimiting CBOR, so the decoder reads the value and then requires the
//! remainder to be exactly the expected run of zeros.

use zeroize::Zeroizing;

use crate::error::{Result, VaultError};

pub const RECORD_BLOCK: usize = 256;
pub const RECORD_BLOCK_LIMIT: usize = 4096;

/// Padmé (Nikitin et al., PETS 2019): leaks O(log log L) bits, overhead ≤ ~12%.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = 63 - u64::from(len.leading_zeros()); // floor(log2 L)
    let s = 64 - u64::from(e.leading_zeros()); // floor(log2 E) + 1
    let z = e - s;
    let mask = (1u64 << z) - 1;
    (len + mask) & !mask
}

pub fn record_padded_len(len: usize) -> usize {
    if len <= RECORD_BLOCK_LIMIT {
        len.div_ceil(RECORD_BLOCK).max(1) * RECORD_BLOCK
    } else {
        padme(len as u64) as usize
    }
}

/// Copy `data` into a zero-padded buffer sized in one allocation.
pub fn pad_record(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let target = record_padded_len(data.len());
    let mut out = Zeroizing::new(Vec::with_capacity(target));
    out.extend_from_slice(data);
    out.resize(target, 0);
    out
}

/// Given a decrypted buffer and the length of the CBOR value decoded from its
/// start, require that the rest is exactly the canonical zero padding.
pub fn check_record_padding(buf: &[u8], value_len: usize) -> Result<()> {
    if buf.len() != record_padded_len(value_len) {
        return Err(VaultError::Malformed("padding length"));
    }
    let tail = buf.get(value_len..).ok_or(VaultError::Malformed("padding"))?;
    // Constant-time-ish OR fold; the buffer is already authenticated, so this is
    // about strictness, not secrecy.
    if tail.iter().fold(0u8, |acc, &b| acc | b) != 0 {
        return Err(VaultError::Malformed("non-zero padding"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_known_values() {
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(3), 3);
        assert_eq!(padme(5000), 5120);
        assert_eq!(padme(1 << 20), 1 << 20);
        // E = 20, S = 5, so rounding is to a multiple of 2^15.
        assert_eq!(padme((1 << 20) + 1), (1 << 20) + (1 << 15));
    }

    #[test]
    fn padme_overhead_bounded_and_monotone() {
        let mut prev = 0;
        for l in 2u64..200_000 {
            let p = padme(l);
            assert!(p >= l);
            assert!(p >= prev, "not monotone at {l}");
            assert!((p - l) as f64 / l as f64 <= 0.12 + 1e-9, "overhead too high at {l}");
            prev = p;
        }
    }

    #[test]
    fn record_buckets() {
        assert_eq!(record_padded_len(0), 256);
        assert_eq!(record_padded_len(1), 256);
        assert_eq!(record_padded_len(256), 256);
        assert_eq!(record_padded_len(257), 512);
        assert_eq!(record_padded_len(4096), 4096);
        assert_eq!(record_padded_len(4097), padme(4097) as usize);
    }

    #[test]
    fn padding_is_verified_strictly() {
        let p = pad_record(&[1, 2, 3]);
        assert_eq!(p.len(), 256);
        check_record_padding(&p, 3).unwrap();
        let mut bad = p.clone();
        bad[200] = 1;
        assert!(check_record_padding(&bad, 3).is_err(), "non-zero padding accepted");
        assert!(check_record_padding(&p[..255], 3).is_err(), "short padding accepted");
    }
}
