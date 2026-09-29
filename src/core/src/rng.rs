#![forbid(unsafe_code)]
//! OS CSPRNG access (Part II §9). `getrandom` maps to `BCryptGenRandom` on
//! Windows, `getrandom(2)` on Linux, and `crypto.getRandomValues` in the browser.
//! There is no fallback source: failure is fatal.

use crate::error::{Result, VaultError};

pub fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|_| VaultError::Random)
}

pub fn array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// Startup self-test: two 32-byte draws must be non-zero and distinct.
/// Catches a stubbed or broken RNG before any key is generated from it.
pub fn self_test() -> Result<()> {
    let a: [u8; 32] = array()?;
    let b: [u8; 32] = array()?;
    if a == [0u8; 32] || b == [0u8; 32] || a == b {
        return Err(VaultError::Random);
    }
    Ok(())
}

/// Unbiased index in `0..n` for `1 <= n <= 256`, by rejection sampling.
/// Modulo reduction alone would bias toward low indices (Part II §10).
pub fn uniform_index(n: usize) -> Result<usize> {
    if n == 0 || n > 256 {
        return Err(VaultError::InvalidInput("alphabet size"));
    }
    let limit = 256 - (256 % n); // accept only bytes below the largest multiple of n
    let mut pool = [0u8; 64];
    loop {
        fill(&mut pool)?;
        for &b in &pool {
            if (b as usize) < limit {
                return Ok(b as usize % n);
            }
        }
    }
}

/// UUIDv7: 48-bit Unix-millisecond timestamp, version 7, RFC 9562 variant, 74 random bits.
pub fn uuid_v7(now_ms: u64) -> Result<[u8; 16]> {
    let mut id: [u8; 16] = array()?;
    let ts = now_ms.to_be_bytes();
    id[..6].copy_from_slice(&ts[2..8]);
    id[6] = 0x70 | (id[6] & 0x0f);
    id[8] = 0x80 | (id[8] & 0x3f);
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_passes() {
        self_test().unwrap();
    }

    #[test]
    fn uniform_index_bounds_and_coverage() {
        for n in [1usize, 2, 3, 10, 26, 62, 94, 255, 256] {
            let mut seen = vec![false; n];
            for _ in 0..(n * 64) {
                let i = uniform_index(n).unwrap();
                assert!(i < n);
                seen[i] = true;
            }
            assert!(seen.iter().all(|&s| s), "n={n} not fully covered");
        }
        assert!(uniform_index(0).is_err());
        assert!(uniform_index(257).is_err());
    }

    #[test]
    fn uniform_index_is_not_modulo_biased() {
        // n = 94: plain `b % 94` would give indices 0..67 a 3/256 chance and
        // 68..93 a 2/256 chance — a ~50% relative bias. Rejection must flatten it.
        let n = 94;
        let draws = 200_000;
        let mut counts = vec![0u32; n];
        for _ in 0..draws {
            counts[uniform_index(n).unwrap()] += 1;
        }
        let low: f64 = counts[..68].iter().map(|&c| c as f64).sum::<f64>() / 68.0;
        let high: f64 = counts[68..].iter().map(|&c| c as f64).sum::<f64>() / 26.0;
        let ratio = low / high;
        assert!((0.95..1.05).contains(&ratio), "bias ratio {ratio}");
    }

    #[test]
    fn uuid_v7_layout() {
        let id = uuid_v7(0x0123_4567_89ab).unwrap();
        assert_eq!(&id[..6], &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
        assert_eq!(id[6] >> 4, 7);
        assert_eq!(id[8] >> 6, 0b10);
    }
}
