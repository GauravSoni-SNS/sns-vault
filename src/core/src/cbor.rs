#![forbid(unsafe_code)]
//! Strict canonical CBOR subset (RFC 8949 §4.2.1), schema-driven.
//!
//! Why hand-rolled rather than a general CBOR library: every envelope must hash
//! identically on every device (the L6 Merkle manifest depends on it), so the
//! decoder must *reject* non-canonical input, not merely accept canonical output.
//! General decoders are permissive by design. This one accepts exactly one byte
//! string per value and nothing else:
//!
//! - definite lengths only; indefinite-length items are rejected
//! - every integer and length in shortest form
//! - map keys are unsigned integers, strictly ascending, checked by the caller's schema
//! - lengths checked against remaining input *before* any allocation
//! - supported major types: 0 (uint), 2 (bytes), 3 (text), 4 (array), 5 (map), 7 (true/false)

use zeroize::Zeroizing;

use crate::error::{Result, VaultError};

const MAJOR_UINT: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_SIMPLE: u8 = 7;

// ---------------------------------------------------------------- writer

/// Canonical encoder. Construct with enough capacity that the buffer never
/// reallocates: a reallocation would leave an unzeroized copy of plaintext behind.
pub struct Writer {
    buf: Zeroizing<Vec<u8>>,
}

impl Writer {
    pub fn with_capacity(cap: usize) -> Self {
        Self { buf: Zeroizing::new(Vec::with_capacity(cap)) }
    }

    fn head(&mut self, major: u8, v: u64) {
        let m = major << 5;
        if v < 24 {
            self.buf.push(m | v as u8);
        } else if v <= 0xff {
            self.buf.push(m | 24);
            self.buf.push(v as u8);
        } else if v <= 0xffff {
            self.buf.push(m | 25);
            self.buf.extend_from_slice(&(v as u16).to_be_bytes());
        } else if v <= 0xffff_ffff {
            self.buf.push(m | 26);
            self.buf.extend_from_slice(&(v as u32).to_be_bytes());
        } else {
            self.buf.push(m | 27);
            self.buf.extend_from_slice(&v.to_be_bytes());
        }
    }

    pub fn uint(&mut self, v: u64) -> &mut Self {
        self.head(MAJOR_UINT, v);
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.head(MAJOR_BYTES, b.len() as u64);
        self.buf.extend_from_slice(b);
        self
    }
    pub fn text(&mut self, s: &str) -> &mut Self {
        self.head(MAJOR_TEXT, s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
        self
    }
    pub fn array(&mut self, n: usize) -> &mut Self {
        self.head(MAJOR_ARRAY, n as u64);
        self
    }
    pub fn map(&mut self, n: usize) -> &mut Self {
        self.head(MAJOR_MAP, n as u64);
        self
    }
    pub fn key(&mut self, k: u64) -> &mut Self {
        self.uint(k)
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }
    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

/// Upper bound on the encoded size of a head (initial byte + 8-byte argument).
pub const HEAD_MAX: usize = 9;

// ---------------------------------------------------------------- reader

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(VaultError::Malformed("length overflow"))?;
        let s = self.buf.get(self.pos..end).ok_or(VaultError::Malformed("truncated"))?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Read a head, enforcing shortest-form encoding and rejecting indefinite lengths.
    fn head(&mut self) -> Result<(u8, u64)> {
        let ib = self.byte()?;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        let v = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.byte()?);
                if v < 24 {
                    return Err(VaultError::Malformed("non-canonical integer"));
                }
                v
            }
            25 => {
                let b = self.take(2)?;
                let v = u64::from(u16::from_be_bytes([b[0], b[1]]));
                if v <= 0xff {
                    return Err(VaultError::Malformed("non-canonical integer"));
                }
                v
            }
            26 => {
                let b = self.take(4)?;
                let v = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                if v <= 0xffff {
                    return Err(VaultError::Malformed("non-canonical integer"));
                }
                v
            }
            27 => {
                let b = self.take(8)?;
                let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if v <= 0xffff_ffff {
                    return Err(VaultError::Malformed("non-canonical integer"));
                }
                v
            }
            _ => return Err(VaultError::Malformed("indefinite or reserved length")),
        };
        Ok((major, v))
    }

    fn expect(&mut self, want: u8) -> Result<u64> {
        let (major, v) = self.head()?;
        if major != want {
            return Err(VaultError::Malformed("unexpected type"));
        }
        Ok(v)
    }

    fn len_within(&self, v: u64, max: usize) -> Result<usize> {
        let n = usize::try_from(v).map_err(|_| VaultError::Malformed("length overflow"))?;
        if n > max {
            return Err(VaultError::Malformed("length exceeds limit"));
        }
        Ok(n)
    }

    pub fn uint(&mut self) -> Result<u64> {
        self.expect(MAJOR_UINT)
    }

    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let v = self.expect(MAJOR_BYTES)?;
        let n = self.len_within(v, max)?;
        self.take(n)
    }

    pub fn bytes_exact<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.bytes(N)?;
        <[u8; N]>::try_from(b).map_err(|_| VaultError::Malformed("wrong fixed length"))
    }

    pub fn text(&mut self, max: usize) -> Result<&'a str> {
        let v = self.expect(MAJOR_TEXT)?;
        let n = self.len_within(v, max)?;
        core::str::from_utf8(self.take(n)?).map_err(|_| VaultError::Malformed("invalid UTF-8"))
    }

    pub fn array(&mut self, max: usize) -> Result<usize> {
        let v = self.expect(MAJOR_ARRAY)?;
        // Each element is at least one byte, so a length beyond the remaining input
        // is a lie — reject it before the caller sizes anything from it.
        let n = self.len_within(v, max)?;
        if n > self.remaining().len() {
            return Err(VaultError::Malformed("array longer than input"));
        }
        Ok(n)
    }

    pub fn map(&mut self, max: usize) -> Result<usize> {
        let v = self.expect(MAJOR_MAP)?;
        self.len_within(v, max)
    }

    /// Read a map key and require it to equal `want`. Schemas encode every key
    /// in ascending order, so this enforces both presence and canonical ordering.
    pub fn key(&mut self, want: u64) -> Result<()> {
        if self.uint()? != want {
            return Err(VaultError::Malformed("unexpected or out-of-order map key"));
        }
        Ok(())
    }

    /// Open a map that must contain exactly keys `0..n`, in order.
    pub fn fixed_map(&mut self, n: usize) -> Result<()> {
        if self.map(n)? != n {
            return Err(VaultError::Malformed("wrong number of map entries"));
        }
        Ok(())
    }

    pub fn bool(&mut self) -> Result<bool> {
        match self.head()? {
            (MAJOR_SIMPLE, 20) => Ok(false),
            (MAJOR_SIMPLE, 21) => Ok(true),
            _ => Err(VaultError::Malformed("expected boolean")),
        }
    }

    /// Require the input to be fully consumed.
    pub fn finish(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(VaultError::Malformed("trailing bytes"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_shortest_form() {
        for (v, expect) in [
            (0u64, vec![0x00]),
            (23, vec![0x17]),
            (24, vec![0x18, 0x18]),
            (255, vec![0x18, 0xff]),
            (256, vec![0x19, 0x01, 0x00]),
            (65535, vec![0x19, 0xff, 0xff]),
            (65536, vec![0x1a, 0x00, 0x01, 0x00, 0x00]),
            (u64::MAX, vec![0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ] {
            let mut w = Writer::with_capacity(16);
            w.uint(v);
            assert_eq!(&w.into_bytes()[..], &expect[..], "encode {v}");
            let mut r = Reader::new(&expect);
            assert_eq!(r.uint().unwrap(), v, "decode {v}");
            r.finish().unwrap();
        }
    }

    /// AT-36 — non-canonical encodings of the same value are rejected.
    #[test]
    fn non_canonical_rejected() {
        for bad in [
            vec![0x18, 0x05],                         // 5 encoded in one extra byte
            vec![0x19, 0x00, 0x05],                   // 5 in two bytes
            vec![0x1a, 0x00, 0x00, 0x00, 0x05],       // 5 in four bytes
            vec![0x1b, 0, 0, 0, 0, 0, 0, 0, 5],       // 5 in eight bytes
            vec![0x1c],                               // reserved
            vec![0x1f],                               // indefinite
        ] {
            assert!(Reader::new(&bad).uint().is_err(), "accepted {bad:02x?}");
        }
        assert!(Reader::new(&[0x5f]).bytes(10).is_err(), "indefinite bytes accepted");
        assert!(Reader::new(&[0x9f]).array(10).is_err(), "indefinite array accepted");
    }

    #[test]
    fn limits_and_truncation() {
        assert!(Reader::new(&[0x45, 1, 2, 3]).bytes(10).is_err(), "truncated bytes accepted");
        assert!(Reader::new(&[0x43, 1, 2, 3]).bytes(2).is_err(), "over-limit bytes accepted");
        // Huge declared array length with no payload must fail before allocation.
        assert!(Reader::new(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).array(usize::MAX).is_err());
        assert!(Reader::new(&[0x62, 0xff, 0xfe]).text(10).is_err(), "invalid UTF-8 accepted");
        let r = Reader::new(&[0x01, 0x02]);
        assert!(r.finish().is_err());
    }

    #[test]
    fn keys_must_be_in_order() {
        let mut w = Writer::with_capacity(16);
        w.map(2).key(0).uint(1).key(1).uint(2);
        let good = w.into_bytes();
        let mut r = Reader::new(&good);
        r.fixed_map(2).unwrap();
        r.key(0).unwrap();
        r.uint().unwrap();
        r.key(1).unwrap();

        // Same content, keys swapped: must be rejected.
        let bad = [0xa2, 0x01, 0x02, 0x00, 0x01];
        let mut r = Reader::new(&bad);
        r.fixed_map(2).unwrap();
        assert!(r.key(0).is_err());
    }

    #[test]
    fn booleans() {
        let mut r = Reader::new(&[0xf4, 0xf5]);
        assert!(!r.bool().unwrap());
        assert!(r.bool().unwrap());
        assert!(Reader::new(&[0xf6]).bool().is_err(), "null accepted as bool");
    }
}
