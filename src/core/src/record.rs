#![forbid(unsafe_code)]
//! Password records and their encrypted envelopes (Part II §5).
//!
//! Plaintext: canonical CBOR map, integer keys 0..7, every key always present.
//! Envelope (`sns-record/1`): canonical CBOR map, integer keys 0..6.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{self, CIPHER_XCHACHA20_POLY1305, NONCE_LEN};
use crate::cbor::{Reader, Writer, HEAD_MAX};
use crate::error::{Result, VaultError};
use crate::{aad, padding};

pub mod limits {
    pub const TITLE: usize = 1024;
    pub const USERNAME: usize = 1024;
    pub const PASSWORD: usize = 4096;
    pub const URL: usize = 2048;
    pub const NOTES: usize = 64 * 1024;
    pub const TAGS: usize = 64;
    pub const TAG: usize = 64;
    /// Largest envelope ciphertext accepted. Bounds allocation on hostile input.
    pub const ENVELOPE_CT: usize = 256 * 1024;
}

const PLAINTEXT_FIELDS: usize = 8;
/// A guarded record carries one more field: the guarded blob (Part IX §3). An
/// ordinary record encodes exactly as it always did.
const PLAINTEXT_FIELDS_GUARDED: usize = 9;
/// Guarded blobs are small — a few wraps and a password — but bounded anyway.
const MAX_GUARDED_BLOB: usize = 160 * 1024;
const ENVELOPE_FIELDS: usize = 7;

/// Decrypted record. Lives only inside the core; zeroized on drop.
#[derive(Default, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct Record {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
    /// The guarded blob, when this item is guarded. Its password and notes then
    /// live only inside it, and the plain fields above are empty.
    #[serde(skip)]
    pub guarded: Vec<u8>,
}

/// Redacted: a derived `Debug` would print every field, including the password,
/// into any log, panic message or test failure that formats a `Record`.
impl core::fmt::Debug for Record {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Record([redacted])")
    }
}

/// Editable fields as received from the UI.
#[derive(Default, Zeroize, ZeroizeOnDrop, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordInput {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn check_len(s: &str, max: usize, what: &'static str) -> Result<()> {
    if s.len() > max {
        return Err(VaultError::InvalidInput(what));
    }
    Ok(())
}

impl Record {
    pub fn validate(&self) -> Result<()> {
        check_len(&self.title, limits::TITLE, "title too long")?;
        check_len(&self.username, limits::USERNAME, "username too long")?;
        check_len(&self.password, limits::PASSWORD, "password too long")?;
        check_len(&self.url, limits::URL, "url too long")?;
        check_len(&self.notes, limits::NOTES, "notes too long")?;
        if self.tags.len() > limits::TAGS {
            return Err(VaultError::InvalidInput("too many tags"));
        }
        for t in &self.tags {
            check_len(t, limits::TAG, "tag too long")?;
        }
        Ok(())
    }

    /// Canonical plaintext, padded. Sized up front so the buffer never reallocates
    /// (a reallocation would strand an unzeroized copy of the plaintext).
    pub fn encode_padded(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let strings = self.title.len()
            + self.username.len()
            + self.password.len()
            + self.url.len()
            + self.notes.len()
            + self.tags.iter().map(String::len).sum::<usize>();
        let guarded = !self.guarded.is_empty();
        if self.guarded.len() > MAX_GUARDED_BLOB {
            return Err(VaultError::InvalidInput("guarded blob too large"));
        }
        let heads = HEAD_MAX * (1 + 2 * PLAINTEXT_FIELDS_GUARDED + 1 + self.tags.len());
        let cap = padding::record_padded_len(strings + self.guarded.len() + heads);

        let mut w = Writer::with_capacity(cap);
        w.map(if guarded { PLAINTEXT_FIELDS_GUARDED } else { PLAINTEXT_FIELDS })
            .key(0).text(&self.title)
            .key(1).text(&self.username)
            .key(2).text(&self.password)
            .key(3).text(&self.url)
            .key(4).text(&self.notes)
            .key(5).array(self.tags.len());
        for t in &self.tags {
            w.text(t);
        }
        w.key(6).uint(self.created_at).key(7).uint(self.updated_at);
        if guarded {
            w.key(8).bytes(&self.guarded);
        }
        debug_assert!(w.len() <= cap);

        let raw = w.into_bytes();
        Ok(padding::pad_record(&raw))
    }

    pub fn decode_padded(buf: &[u8]) -> Result<Record> {
        let mut r = Reader::new(buf);
        let fields = r.map(PLAINTEXT_FIELDS_GUARDED)?;
        if fields != PLAINTEXT_FIELDS && fields != PLAINTEXT_FIELDS_GUARDED {
            return Err(VaultError::Malformed("record field count"));
        }
        r.key(0)?;
        let title = r.text(limits::TITLE)?.to_owned();
        r.key(1)?;
        let username = r.text(limits::USERNAME)?.to_owned();
        r.key(2)?;
        let password = r.text(limits::PASSWORD)?.to_owned();
        r.key(3)?;
        let url = r.text(limits::URL)?.to_owned();
        r.key(4)?;
        let notes = r.text(limits::NOTES)?.to_owned();
        r.key(5)?;
        let n = r.array(limits::TAGS)?;
        let mut tags = Vec::with_capacity(n);
        for _ in 0..n {
            tags.push(r.text(limits::TAG)?.to_owned());
        }
        r.key(6)?;
        let created_at = r.uint()?;
        r.key(7)?;
        let updated_at = r.uint()?;
        let guarded = if fields == PLAINTEXT_FIELDS_GUARDED {
            r.key(8)?;
            let g = r.bytes(MAX_GUARDED_BLOB)?.to_vec();
            if g.is_empty() {
                // A guarded field that is present must hold a blob. An empty one
                // is a non-canonical way of saying "not guarded".
                return Err(VaultError::Malformed("empty guarded field"));
            }
            g
        } else {
            Vec::new()
        };
        padding::check_record_padding(buf, r.position())?;
        Ok(Record { title, username, password, url, notes, tags, created_at, updated_at, guarded })
    }
}

/// Encrypt a record into an `sns-record/1` envelope.
pub fn seal(
    record_key: &[u8; 32],
    vault_id: &[u8; 16],
    record_id: &[u8; 16],
    revision: u64,
    key_generation: u16,
    record: &Record,
) -> Result<Vec<u8>> {
    seal_with_aad(record_key, &aad::record(vault_id, record_id, revision, key_generation), record_id, revision, key_generation, record)
}

/// [`seal`] under a caller-built AAD — a shared vault's item uses its own tag
/// and the shared vault's id ([`crate::shared`]). Same envelope.
pub(crate) fn seal_with_aad(
    record_key: &[u8; 32],
    aad: &[u8],
    record_id: &[u8; 16],
    revision: u64,
    key_generation: u16,
    record: &Record,
) -> Result<Vec<u8>> {
    let plaintext = record.encode_padded()?;
    let (nonce, ct) = aead::seal(record_key, aad, &plaintext)?;

    let mut w = Writer::with_capacity(ct.len() + 128);
    w.map(ENVELOPE_FIELDS)
        .key(0).uint(u64::from(aad::FORMAT_VERSION))
        .key(1).bytes(record_id)
        .key(2).uint(revision)
        .key(3).uint(u64::from(key_generation))
        .key(4).uint(CIPHER_XCHACHA20_POLY1305)
        .key(5).bytes(&nonce)
        .key(6).bytes(&ct);
    // Envelopes hold ciphertext only; no zeroization needed on this buffer.
    Ok(w.into_bytes().to_vec())
}

struct Envelope<'a> {
    format_version: u64,
    record_id: [u8; 16],
    revision: u64,
    key_generation: u64,
    cipher_id: u64,
    nonce: [u8; NONCE_LEN],
    ciphertext: &'a [u8],
}

fn parse(envelope: &[u8]) -> Result<Envelope<'_>> {
    let mut r = Reader::new(envelope);
    r.fixed_map(ENVELOPE_FIELDS)?;
    r.key(0)?;
    let format_version = r.uint()?;
    r.key(1)?;
    let record_id = r.bytes_exact::<16>()?;
    r.key(2)?;
    let revision = r.uint()?;
    r.key(3)?;
    let key_generation = r.uint()?;
    r.key(4)?;
    let cipher_id = r.uint()?;
    r.key(5)?;
    let nonce = r.bytes_exact::<NONCE_LEN>()?;
    r.key(6)?;
    let ciphertext = r.bytes(limits::ENVELOPE_CT)?;
    r.finish()?;
    Ok(Envelope { format_version, record_id, revision, key_generation, cipher_id, nonce, ciphertext })
}

/// Read the revision an envelope *claims*. Untrusted.
///
/// L1 has no authoritative revision source, so the local loader uses this. From L6
/// the expected revision comes from the signed manifest instead, and this function
/// must not be used on the load path. Keeping it separate makes that change a
/// one-line diff that a reviewer can see.
pub fn claimed_revision(envelope: &[u8]) -> Result<u64> {
    Ok(parse(envelope)?.revision)
}

/// Decrypt an envelope against the **expected** context.
///
/// The AAD is built from `expected_id`, `expected_revision` and
/// `expected_generation` — never from the envelope's own fields. A substituted or
/// rolled-back envelope therefore fails authentication even if an attacker also
/// rewrote its metadata to match.
pub fn open(
    record_key: &[u8; 32],
    vault_id: &[u8; 16],
    expected_id: &[u8; 16],
    expected_revision: u64,
    expected_generation: u16,
    envelope: &[u8],
) -> Result<Record> {
    let aad = aad::record(vault_id, expected_id, expected_revision, expected_generation);
    open_with_aad(record_key, &aad, expected_id, expected_revision, expected_generation, envelope)
}

/// [`open`] under a caller-built AAD (see [`seal_with_aad`]).
pub(crate) fn open_with_aad(
    record_key: &[u8; 32],
    aad: &[u8],
    expected_id: &[u8; 16],
    expected_revision: u64,
    expected_generation: u16,
    envelope: &[u8],
) -> Result<Record> {
    let env = parse(envelope)?;
    if env.format_version != u64::from(aad::FORMAT_VERSION) || env.cipher_id != CIPHER_XCHACHA20_POLY1305 {
        return Err(VaultError::UnsupportedVersion);
    }
    // Defence in depth: reject visible mismatches early. The AAD below is what
    // actually enforces this; these checks only give a clearer failure point.
    if &env.record_id != expected_id
        || env.revision != expected_revision
        || env.key_generation != u64::from(expected_generation)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let plaintext = aead::open(record_key, &env.nonce, aad, env.ciphertext)?;
    Record::decode_padded(&plaintext)
}

/// Render an object id as a canonical lowercase UUID, `8-4-4-4-12`.
///
/// The id itself is 16 raw bytes and is what the AAD binds; this is only how it
/// is spelled at the boundaries — the worker's storage keys and the server's API.
/// It is spelled as a UUID because the server stores it in a `uuid` column, and
/// two spellings of one id is how an object becomes unreachable on the way back.
pub fn id_to_text(id: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(36);
    for (i, &b) in id.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Parse an object id.
///
/// Canonical hyphenated form, and also the bare 32-hex spelling that earlier
/// builds wrote into local storage — a vault created before the change must
/// still open. Uppercase is refused in both: an id has exactly one spelling.
pub fn id_from_text(s: &str) -> Result<[u8; 16]> {
    let stripped: String;
    let b = match s.len() {
        32 => s.as_bytes(),
        36 => {
            let raw = s.as_bytes();
            if raw[8] != b'-' || raw[13] != b'-' || raw[18] != b'-' || raw[23] != b'-' {
                return Err(VaultError::InvalidInput("record id"));
            }
            stripped = s.chars().filter(|c| *c != '-').collect();
            stripped.as_bytes()
        }
        _ => return Err(VaultError::InvalidInput("record id")),
    };
    if b.len() != 32 {
        return Err(VaultError::InvalidInput("record id"));
    }
    let nib = |c: u8| -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(VaultError::InvalidInput("record id")),
        }
    };
    let mut out = [0u8; 16];
    for (i, pair) in b.chunks_exact(2).enumerate() {
        out[i] = (nib(pair[0])? << 4) | nib(pair[1])?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [0x5a; 32];
    const V: [u8; 16] = [0x01; 16];
    const A: [u8; 16] = [0xaa; 16];
    const B: [u8; 16] = [0xbb; 16];

    fn rec(title: &str, pw: &str) -> Record {
        Record {
            title: title.into(),
            username: "user".into(),
            password: pw.into(),
            url: "https://example.test".into(),
            notes: String::new(),
            tags: vec!["t1".into()],
            created_at: 1,
            updated_at: 2,
            guarded: Vec::new(),
        }
    }

    /// AT-36 — golden encoding. Any change to these bytes is a format break.
    #[test]
    fn golden_plaintext_encoding() {
        // Built field by field: `..Default::default()` would move out of a Drop type.
        let r = Record {
            title: "a".into(),
            username: String::new(),
            password: "p".into(),
            url: String::new(),
            notes: String::new(),
            tags: Vec::new(),
            created_at: 1,
            updated_at: 2,
            guarded: Vec::new(),
        };
        let padded = r.encode_padded().unwrap();
        let expect = [
            0xa8, 0x00, 0x61, 0x61, 0x01, 0x60, 0x02, 0x61, 0x70, 0x03, 0x60, 0x04, 0x60, 0x05, 0x80, 0x06, 0x01,
            0x07, 0x02,
        ];
        assert_eq!(&padded[..expect.len()], &expect);
        assert_eq!(padded.len(), 256);
        assert!(padded[expect.len()..].iter().all(|&b| b == 0));
    }

    #[test]
    fn plaintext_round_trip_is_byte_stable() {
        let r = rec("Bank", "hunter2");
        let a = r.encode_padded().unwrap();
        let back = Record::decode_padded(&a).unwrap();
        let b = back.encode_padded().unwrap();
        assert_eq!(*a, *b);
        assert_eq!(back.password, "hunter2");
    }

    #[test]
    fn envelope_round_trip() {
        let env = seal(&K, &V, &A, 3, 1, &rec("Mail", "pw")).unwrap();
        let back = open(&K, &V, &A, 3, 1, &env).unwrap();
        assert_eq!(back.title, "Mail");
    }

    /// AT-08 — substitution. The attacker serves B's envelope where A is expected,
    /// and in the second case also rewrites the envelope's id field to say "A".
    #[test]
    fn substitution_fails_even_with_rewritten_metadata() {
        let env_b = seal(&K, &V, &B, 1, 1, &rec("B", "b-secret")).unwrap();
        assert_eq!(open(&K, &V, &A, 1, 1, &env_b).unwrap_err(), VaultError::AuthenticationFailed);

        let mut p = parse(&env_b).unwrap();
        p.record_id = A;
        let forged = reencode(&p);
        assert_eq!(open(&K, &V, &A, 1, 1, &forged).unwrap_err(), VaultError::AuthenticationFailed);
    }

    /// AT-09 — rollback. An old revision relabelled as the current one must fail.
    #[test]
    fn rollback_fails_even_with_rewritten_revision() {
        let old = seal(&K, &V, &A, 3, 1, &rec("A", "old")).unwrap();
        assert_eq!(open(&K, &V, &A, 9, 1, &old).unwrap_err(), VaultError::AuthenticationFailed);

        let mut p = parse(&old).unwrap();
        p.revision = 9;
        let forged = reencode(&p);
        assert_eq!(open(&K, &V, &A, 9, 1, &forged).unwrap_err(), VaultError::AuthenticationFailed);
    }

    #[test]
    fn wrong_vault_and_generation_fail() {
        let env = seal(&K, &V, &A, 1, 1, &rec("A", "x")).unwrap();
        assert!(open(&K, &[0x02; 16], &A, 1, 1, &env).is_err(), "cross-vault envelope accepted");
        assert!(open(&K, &V, &A, 1, 2, &env).is_err(), "wrong generation accepted");
    }

    #[test]
    fn envelope_parsing_is_strict() {
        let env = seal(&K, &V, &A, 1, 1, &rec("A", "x")).unwrap();
        let mut trailing = env.clone();
        trailing.push(0);
        assert!(open(&K, &V, &A, 1, 1, &trailing).is_err(), "trailing byte accepted");
        assert!(open(&K, &V, &A, 1, 1, &env[..env.len() - 1]).is_err(), "truncated envelope accepted");
        assert!(open(&K, &V, &A, 1, 1, &[]).is_err());
    }

    #[test]
    fn limits_enforced() {
        let mut r = rec("x", "y");
        r.password = "p".repeat(limits::PASSWORD + 1);
        assert!(r.encode_padded().is_err());
        let mut r = rec("x", "y");
        r.tags = vec!["t".into(); limits::TAGS + 1];
        assert!(r.encode_padded().is_err());
    }

    #[test]
    fn object_ids_have_one_spelling() {
        let id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0, 1, 2, 3, 4, 5, 6, 0xff];
        let text = id_to_text(&id);
        assert_eq!(text, "01234567-89ab-cdef-0001-0203040506ff");
        assert_eq!(id_from_text(&text).unwrap(), id);

        // The bare spelling earlier builds wrote is still readable, so a vault
        // created before the change still opens.
        assert_eq!(id_from_text("0123456789abcdef00010203040506ff").unwrap(), id);

        assert!(id_from_text("0123").is_err());
        assert!(id_from_text(&"G".repeat(32)).is_err());
        assert!(id_from_text(&"A".repeat(32)).is_err(), "uppercase is non-canonical");
        assert!(id_from_text("01234567_89ab_cdef_0001_0203040506ff").is_err(), "separators are not free-form");
        assert!(id_from_text(&text.to_uppercase()).is_err(), "uppercase is non-canonical");
    }

    fn reencode(p: &Envelope<'_>) -> Vec<u8> {
        let mut w = Writer::with_capacity(p.ciphertext.len() + 128);
        w.map(ENVELOPE_FIELDS)
            .key(0).uint(p.format_version)
            .key(1).bytes(&p.record_id)
            .key(2).uint(p.revision)
            .key(3).uint(p.key_generation)
            .key(4).uint(p.cipher_id)
            .key(5).bytes(&p.nonce)
            .key(6).bytes(p.ciphertext);
        w.into_bytes().to_vec()
    }
}
