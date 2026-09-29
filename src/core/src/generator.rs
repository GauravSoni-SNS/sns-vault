#![forbid(unsafe_code)]
//! Password generator (Part II §10).
//!
//! Characters are drawn by rejection sampling over the combined alphabet.
//! "Must include one of each class" is satisfied by regenerating the whole
//! password, never by substituting characters into fixed positions — positional
//! substitution makes some positions predictable and quietly destroys entropy.

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::rng;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
/// No quotes, backslash or space: these break too many password forms.
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";

pub const MIN_LEN: u32 = 8;
pub const MAX_LEN: u32 = 128;
const MAX_ATTEMPTS: u32 = 1000;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenOptions {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true }
    }
}

impl GenOptions {
    fn classes(&self) -> Vec<&'static str> {
        let mut c = Vec::with_capacity(4);
        if self.lowercase {
            c.push(LOWER);
        }
        if self.uppercase {
            c.push(UPPER);
        }
        if self.digits {
            c.push(DIGITS);
        }
        if self.symbols {
            c.push(SYMBOLS);
        }
        c
    }

    /// Entropy in bits of a uniformly drawn password over the combined alphabet.
    /// (The regenerate-until-every-class-present rule removes a negligible sliver.)
    pub fn entropy_bits(&self) -> f64 {
        let n: usize = self.classes().iter().map(|s| s.len()).sum();
        if n == 0 {
            return 0.0;
        }
        f64::from(self.length) * (n as f64).log2()
    }
}

pub fn generate(opts: &GenOptions) -> Result<Zeroizing<String>> {
    if !(MIN_LEN..=MAX_LEN).contains(&opts.length) {
        return Err(VaultError::InvalidInput("length out of range"));
    }
    let classes = opts.classes();
    if classes.is_empty() {
        return Err(VaultError::InvalidInput("no character classes selected"));
    }
    if (opts.length as usize) < classes.len() {
        return Err(VaultError::InvalidInput("length shorter than class count"));
    }
    let alphabet: Vec<u8> = classes.iter().flat_map(|s| s.bytes()).collect();

    for _ in 0..MAX_ATTEMPTS {
        let mut out = Zeroizing::new(String::with_capacity(opts.length as usize));
        for _ in 0..opts.length {
            let i = rng::uniform_index(alphabet.len())?;
            out.push(char::from(alphabet[i]));
        }
        if classes.iter().all(|cls| out.bytes().any(|b| cls.as_bytes().contains(&b))) {
            return Ok(out);
        }
    }
    // Only reachable with pathological options; the probability for any valid
    // option set is astronomically small.
    Err(VaultError::Random)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_meets_constraints() {
        for _ in 0..500 {
            let p = generate(&GenOptions::default()).unwrap();
            assert_eq!(p.len(), 24);
            assert!(p.bytes().any(|b| b.is_ascii_lowercase()));
            assert!(p.bytes().any(|b| b.is_ascii_uppercase()));
            assert!(p.bytes().any(|b| b.is_ascii_digit()));
            assert!(p.bytes().any(|b| SYMBOLS.as_bytes().contains(&b)));
        }
    }

    #[test]
    fn classes_respected() {
        let o = GenOptions { length: 40, lowercase: false, uppercase: false, digits: true, symbols: false };
        let p = generate(&o).unwrap();
        assert!(p.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn invalid_options_rejected() {
        assert!(generate(&GenOptions { length: 7, ..Default::default() }).is_err());
        assert!(generate(&GenOptions { length: 129, ..Default::default() }).is_err());
        let none = GenOptions { length: 20, lowercase: false, uppercase: false, digits: false, symbols: false };
        assert!(generate(&none).is_err());
    }

    #[test]
    fn outputs_differ() {
        let a = generate(&GenOptions::default()).unwrap();
        let b = generate(&GenOptions::default()).unwrap();
        assert_ne!(*a, *b);
    }

    #[test]
    fn entropy_estimate() {
        let bits = GenOptions::default().entropy_bits();
        // 24 chars over 26+26+10+28 = 90 symbols ≈ 155.8 bits
        assert!((155.0..157.0).contains(&bits), "{bits}");
    }
}
