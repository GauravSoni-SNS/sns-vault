#![forbid(unsafe_code)]
//! Document encryption (Part II §6, Part VII).
//!
//! Documents use **STREAM** (Hoang–Reyhanitabar–Rogaway–Shrimpton) over
//! XChaCha20-Poly1305, the construction `age` and Tink use. Single-shot AEAD over
//! a whole file is forbidden: it needs the entire file in memory, cannot be
//! resumed, and cannot be range-read.
//!
//! ```text
//! chunk_size   = 1 MiB of plaintext
//! nonce_prefix = 19 bytes CSPRNG, unique per file revision
//! nonce(i)     = nonce_prefix || u32_be(i) || u8(is_final)          // 24 bytes
//! ct_i         = AEAD(FCK, nonce(i), pt_i, AAD(0x03, file_id, rev, i, is_final))
//! ```
//!
//! The final-chunk flag lives in **both** the nonce and the AAD, so truncation is
//! a decryption failure rather than a silent short read. The chunk counter does
//! the same for reordering.
//!
//! Each file has its own random content key (FCK) wrapped under the vault's
//! FileKEK. That is what makes a VEK rotation rewrite a few hundred bytes of
//! header per file instead of re-encrypting every byte of every document.
//!
//! Plaintext is padded to a Padmé boundary *before* chunking, so the stored size
//! reveals only a bucket. The true length lives in the encrypted metadata.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aead::{self, NONCE_LEN, TAG_LEN};
use crate::cbor::{Reader, Writer};
use crate::error::{Result, VaultError};
use crate::kdf::Key;
use crate::padding::padme;
use crate::secret::SecretKey;
use crate::{aad, rng};

/// Plaintext bytes per chunk.
pub const CHUNK_SIZE: usize = 1024 * 1024;
/// Ciphertext bytes per full chunk.
pub const CHUNK_CT_SIZE: usize = CHUNK_SIZE + TAG_LEN;
/// Random portion of the STREAM nonce.
const NONCE_PREFIX_LEN: usize = 19;
/// Largest document accepted (Part II §6).
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Wrapped FCK: 32-byte key + tag.
const WRAPPED_FCK_LEN: usize = 32 + TAG_LEN;

const HEADER_FIELDS: usize = 11;
const META_FIELDS: usize = 6;

pub mod limits {
    pub const FILENAME: usize = 512;
    pub const MIME: usize = 128;
    /// Bound on a header read from storage, so a hostile length cannot drive a
    /// large allocation before anything is authenticated.
    pub const HEADER_BYTES: usize = 64 * 1024;
    pub const ENCRYPTED_METADATA: usize = 16 * 1024;
}

/// Everything descriptive about a document. **All of it is encrypted** — the
/// store sees an opaque blob and a padded size, never a filename or a type.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMetadata {
    pub filename: String,
    pub mime_type: String,
    /// Length before padding.
    pub true_byte_length: u64,
    pub created_at: u64,
    pub modified_at: u64,
    /// BLAKE3-256 of the plaintext, hex. Lets a restore verify what it recovered.
    pub content_hash: String,
}

fn hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Compute the STREAM nonce for one chunk.
fn nonce_for(prefix: &[u8; NONCE_PREFIX_LEN], index: u32, is_final: bool) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    n[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + 4].copy_from_slice(&index.to_be_bytes());
    n[NONCE_LEN - 1] = u8::from(is_final);
    n
}

/// Padded plaintext length and the number of chunks it produces.
pub fn plan(true_len: u64) -> Result<(u64, u32)> {
    if true_len > MAX_FILE_BYTES {
        return Err(VaultError::InvalidInput("file exceeds the 2 GiB limit"));
    }
    let padded = padme(true_len).max(1);
    let chunks = padded.div_ceil(CHUNK_SIZE as u64);
    let chunks = u32::try_from(chunks).map_err(|_| VaultError::InvalidInput("too many chunks"))?;
    Ok((padded, chunks))
}

/// Derive a per-file content key and wrap it under the vault's FileKEK.
fn wrap_fck(file_kek: &Key, vault_id: &[u8; 16], file_id: &[u8; 16], key_generation: u16) -> Result<(SecretKey, Vec<u8>)> {
    let fck = SecretKey::random()?;
    let a = aad::wrapped_fck(vault_id, file_id, key_generation);
    let (nonce, ct) = aead::seal(file_kek.expose(), &a, fck.expose())?;
    let mut wrapped = Vec::with_capacity(NONCE_LEN + ct.len());
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&ct);
    Ok((fck, wrapped))
}

fn unwrap_fck(file_kek: &Key, vault_id: &[u8; 16], file_id: &[u8; 16], key_generation: u16, wrapped: &[u8]) -> Result<SecretKey> {
    if wrapped.len() != NONCE_LEN + WRAPPED_FCK_LEN {
        return Err(VaultError::Malformed("wrapped file key length"));
    }
    let (nonce_bytes, ct) = wrapped.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce_bytes.try_into().map_err(|_| VaultError::Malformed("nonce"))?;
    let a = aad::wrapped_fck(vault_id, file_id, key_generation);
    let plain = aead::open(file_kek.expose(), &nonce, &a, ct)?;
    SecretKey::from_slice(&plain)
}

// ------------------------------------------------------------------ writing

/// Streaming encryptor. Feed plaintext with [`Self::push`]; it emits ciphertext
/// chunks as they fill. [`Self::finish`] applies the padding and emits the rest.
pub struct FileWriter {
    fck: SecretKey,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    revision: u64,
    key_generation: u16,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    wrapped_fck: Vec<u8>,
    true_len: u64,
    padded_len: u64,
    chunk_count: u32,
    next_index: u32,
    buffer: Zeroizing<Vec<u8>>,
    fed: u64,
    hasher: blake3::Hasher,
    body_hasher: blake3::Hasher,
    finished: bool,
}

impl FileWriter {
    pub fn new(
        file_kek: &Key,
        vault_id: [u8; 16],
        file_id: [u8; 16],
        revision: u64,
        key_generation: u16,
        true_len: u64,
    ) -> Result<Self> {
        let (padded_len, chunk_count) = plan(true_len)?;
        let (fck, wrapped_fck) = wrap_fck(file_kek, &vault_id, &file_id, key_generation)?;
        Ok(Self {
            fck,
            vault_id,
            file_id,
            revision,
            key_generation,
            nonce_prefix: rng::array()?,
            wrapped_fck,
            true_len,
            padded_len,
            chunk_count,
            next_index: 0,
            buffer: Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)),
            fed: 0,
            hasher: blake3::Hasher::new(),
            body_hasher: blake3::Hasher::new(),
            finished: false,
        })
    }

    pub fn chunk_count(&self) -> u32 {
        self.chunk_count
    }

    fn seal_chunk(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>> {
        let index = self.next_index;
        if index >= self.chunk_count {
            return Err(VaultError::InvalidInput("more chunks than planned"));
        }
        let nonce = nonce_for(&self.nonce_prefix, index, is_final);
        let a = aad::file_chunk(&self.vault_id, &self.file_id, self.revision, self.key_generation, index, is_final);
        let ct = aead::seal_stream_chunk(self.fck.expose(), &nonce, &a, plaintext)?;
        self.body_hasher.update(&ct);
        self.next_index += 1;
        Ok(ct)
    }

    /// Feed plaintext. Returns any chunks that became complete.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        if self.finished {
            return Err(VaultError::InvalidInput("writer already finished"));
        }
        self.fed += data.len() as u64;
        if self.fed > self.true_len {
            return Err(VaultError::InvalidInput("more data than declared"));
        }
        self.hasher.update(data);

        let mut out = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let want = CHUNK_SIZE - self.buffer.len();
            let take = want.min(rest.len());
            self.buffer.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.buffer.len() == CHUNK_SIZE {
                // A full chunk is final only when it is the last one in the plan.
                let is_final = self.next_index + 1 == self.chunk_count;
                let chunk = core::mem::replace(&mut self.buffer, Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)));
                out.push(self.seal_chunk(&chunk, is_final)?);
            }
        }
        Ok(out)
    }

    /// Pad to the Padmé boundary, emit the remaining chunks, and build the header.
    pub fn finish(mut self, filename: &str, mime_type: &str, now_ms: u64) -> Result<FinishedFile> {
        if self.finished {
            return Err(VaultError::InvalidInput("writer already finished"));
        }
        if self.fed != self.true_len {
            return Err(VaultError::InvalidInput("fewer bytes than declared"));
        }
        self.finished = true;

        let mut chunks = Vec::new();
        let mut remaining_padding = self.padded_len - self.true_len;

        loop {
            let is_last = self.next_index + 1 == self.chunk_count;
            let target = if is_last {
                // The final chunk takes whatever is left of the padded length.
                usize::try_from(self.padded_len - (self.next_index as u64 * CHUNK_SIZE as u64))
                    .map_err(|_| VaultError::InvalidInput("chunk size"))?
            } else {
                CHUNK_SIZE
            };
            let need = target - self.buffer.len();
            let add = need.min(usize::try_from(remaining_padding).unwrap_or(usize::MAX));
            let grown = self.buffer.len() + add;
            self.buffer.resize(grown, 0);
            remaining_padding -= add as u64;

            let chunk = core::mem::replace(&mut self.buffer, Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)));
            chunks.push(self.seal_chunk(&chunk, is_last)?);
            if is_last {
                break;
            }
        }

        let content_hash: [u8; 32] = *self.hasher.finalize().as_bytes();
        let body_hash: [u8; 32] = *self.body_hasher.finalize().as_bytes();

        let metadata = FileMetadata {
            filename: filename.to_owned(),
            mime_type: mime_type.to_owned(),
            true_byte_length: self.true_len,
            created_at: now_ms,
            modified_at: now_ms,
            content_hash: hex32(&content_hash),
        };
        let header = encode_header(
            &self.fck,
            &self.vault_id,
            &self.file_id,
            self.revision,
            self.key_generation,
            &self.wrapped_fck,
            &self.nonce_prefix,
            self.chunk_count,
            &body_hash,
            &metadata,
        )?;

        Ok(FinishedFile { header, chunks, metadata })
    }
}

pub struct FinishedFile {
    pub header: Vec<u8>,
    /// Chunks produced by `finish`; earlier ones came from `push`.
    pub chunks: Vec<Vec<u8>>,
    pub metadata: FileMetadata,
}

#[allow(clippy::too_many_arguments)]
fn encode_header(
    fck: &SecretKey,
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    revision: u64,
    key_generation: u16,
    wrapped_fck: &[u8],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    chunk_count: u32,
    body_hash: &[u8; 32],
    meta: &FileMetadata,
) -> Result<Vec<u8>> {
    // Metadata is encrypted under the file's own key, bound to AAD(0x04).
    let mut mw = Writer::with_capacity(meta.filename.len() + meta.mime_type.len() + 256);
    mw.map(META_FIELDS)
        .key(0).text(&meta.filename)
        .key(1).text(&meta.mime_type)
        .key(2).uint(meta.true_byte_length)
        .key(3).uint(meta.created_at)
        .key(4).uint(meta.modified_at)
        .key(5).text(&meta.content_hash);
    let meta_plain = mw.into_bytes();

    let a = aad::file_header(vault_id, file_id, revision, key_generation);
    let (meta_nonce, meta_ct) = aead::seal(fck.expose(), &a, &meta_plain)?;

    let mut w = Writer::with_capacity(meta_ct.len() + 256);
    w.map(HEADER_FIELDS)
        .key(0).uint(u64::from(aad::FORMAT_VERSION))
        .key(1).bytes(file_id)
        .key(2).uint(revision)
        .key(3).uint(u64::from(key_generation))
        .key(4).bytes(wrapped_fck)
        .key(5).bytes(nonce_prefix)
        .key(6).uint(CHUNK_SIZE as u64)
        .key(7).uint(u64::from(chunk_count))
        .key(8).bytes(&meta_nonce)
        .key(9).bytes(&meta_ct)
        .key(10).bytes(body_hash);
    Ok(w.into_bytes().to_vec())
}

/// The key generation a stored document was sealed under, read from its header.
///
/// Peeked without any key, so it cannot be trusted on its own — and it does not
/// need to be. It is used to build the AAD for unwrapping that document's
/// content key, and a wrong value simply makes the unwrap fail.
pub fn header_generation(header: &[u8]) -> Result<u16> {
    if header.len() > limits::HEADER_BYTES {
        return Err(VaultError::Malformed("header too large"));
    }
    let mut r = Reader::new(header);
    r.fixed_map(HEADER_FIELDS)?;
    r.key(0)?;
    if r.uint()? != u64::from(aad::FORMAT_VERSION) {
        return Err(VaultError::UnsupportedVersion);
    }
    r.key(1)?;
    let _ = r.bytes_exact::<16>()?;
    r.key(2)?;
    let _ = r.uint()?;
    r.key(3)?;
    u16::try_from(r.uint()?).map_err(|_| VaultError::Malformed("key generation"))
}

/// The revision a stored document header claims. Same caveat as
/// [`header_generation`]: it is an input to the AAD, not a fact.
pub fn header_revision(header: &[u8]) -> Result<u64> {
    if header.len() > limits::HEADER_BYTES {
        return Err(VaultError::Malformed("header too large"));
    }
    let mut r = Reader::new(header);
    r.fixed_map(HEADER_FIELDS)?;
    r.key(0)?;
    if r.uint()? != u64::from(aad::FORMAT_VERSION) {
        return Err(VaultError::UnsupportedVersion);
    }
    r.key(1)?;
    let _ = r.bytes_exact::<16>()?;
    r.key(2)?;
    r.uint()
}

/// Move a document from one FileKEK to another without touching its body.
///
/// This is what makes a vault rotation cheap no matter how large the documents
/// are. The document keeps its own key generation: its chunks were sealed with
/// that generation in their AAD, and re-sealing gigabytes to change a number
/// would be work with no security value. What moves is the wrapping of the
/// content key — 48 bytes — from the old FileKEK to the new one.
///
/// A store that tries to serve an old wrapping after a rotation gets nowhere:
/// the old FileKEK is derived from a VEK that no longer exists, so the unwrap
/// fails rather than succeeding with stale material.
pub fn rewrap_header(
    old_kek: &Key,
    new_kek: &Key,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    revision: u64,
    key_generation: u16,
    header: &[u8],
) -> Result<Vec<u8>> {
    let reader = FileReader::open(old_kek, vault_id, file_id, revision, key_generation, header)?;

    let a = aad::wrapped_fck(&vault_id, &file_id, key_generation);
    let (nonce, ct) = aead::seal(new_kek.expose(), &a, reader.fck.expose())?;
    let mut wrapped = Vec::with_capacity(NONCE_LEN + ct.len());
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&ct);

    encode_header(
        &reader.fck,
        &vault_id,
        &file_id,
        revision,
        key_generation,
        &wrapped,
        &reader.nonce_prefix,
        reader.chunk_count,
        &reader.body_hash,
        &reader.metadata,
    )
}

// ------------------------------------------------------------------ reading

/// Streaming decryptor for one stored document.
pub struct FileReader {
    fck: SecretKey,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    revision: u64,
    key_generation: u16,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    chunk_count: u32,
    padded_len: u64,
    metadata: FileMetadata,
    body_hash: [u8; 32],
}

impl FileReader {
    /// Parse and authenticate a header. `file_id` is the caller's expected
    /// identity — the storage key — never a value taken from the header itself.
    pub fn open(
        file_kek: &Key,
        vault_id: [u8; 16],
        file_id: [u8; 16],
        expected_revision: u64,
        expected_generation: u16,
        header: &[u8],
    ) -> Result<Self> {
        if header.len() > limits::HEADER_BYTES {
            return Err(VaultError::Malformed("header too large"));
        }
        let mut r = Reader::new(header);
        r.fixed_map(HEADER_FIELDS)?;
        r.key(0)?;
        if r.uint()? != u64::from(aad::FORMAT_VERSION) {
            return Err(VaultError::UnsupportedVersion);
        }
        r.key(1)?;
        let claimed_id = r.bytes_exact::<16>()?;
        r.key(2)?;
        let claimed_revision = r.uint()?;
        r.key(3)?;
        let claimed_generation = r.uint()?;
        r.key(4)?;
        let wrapped_fck = r.bytes(NONCE_LEN + WRAPPED_FCK_LEN)?.to_vec();
        r.key(5)?;
        let nonce_prefix = r.bytes_exact::<NONCE_PREFIX_LEN>()?;
        r.key(6)?;
        if r.uint()? != CHUNK_SIZE as u64 {
            return Err(VaultError::UnsupportedVersion);
        }
        r.key(7)?;
        let chunk_count = u32::try_from(r.uint()?).map_err(|_| VaultError::Malformed("chunk count"))?;
        r.key(8)?;
        let meta_nonce = r.bytes_exact::<NONCE_LEN>()?;
        r.key(9)?;
        let meta_ct = r.bytes(limits::ENCRYPTED_METADATA)?;
        r.key(10)?;
        let body_hash = r.bytes_exact::<32>()?;
        r.finish()?;

        if claimed_id != file_id || claimed_revision != expected_revision || claimed_generation != u64::from(expected_generation) {
            return Err(VaultError::AuthenticationFailed);
        }

        let fck = unwrap_fck(file_kek, &vault_id, &file_id, expected_generation, &wrapped_fck)?;
        let a = aad::file_header(&vault_id, &file_id, expected_revision, expected_generation);
        let meta_plain = aead::open(fck.expose(), &meta_nonce, &a, meta_ct)?;
        let metadata = decode_metadata(&meta_plain)?;

        let (padded_len, planned) = plan(metadata.true_byte_length)?;
        if planned != chunk_count {
            // The header's own chunk count must agree with what the true length
            // implies; a mismatch means truncation dressed up as a short file.
            return Err(VaultError::Malformed("chunk count disagrees with length"));
        }

        Ok(Self {
            fck,
            vault_id,
            file_id,
            revision: expected_revision,
            key_generation: expected_generation,
            nonce_prefix,
            chunk_count,
            padded_len,
            metadata,
            body_hash,
        })
    }

    pub fn metadata(&self) -> &FileMetadata {
        &self.metadata
    }
    pub fn chunk_count(&self) -> u32 {
        self.chunk_count
    }
    pub fn body_hash(&self) -> &[u8; 32] {
        &self.body_hash
    }

    /// Decrypt one chunk, trimming padding from the last one.
    pub fn decrypt_chunk(&self, index: u32, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if index >= self.chunk_count {
            return Err(VaultError::InvalidInput("chunk index out of range"));
        }
        let is_final = index + 1 == self.chunk_count;
        let nonce = nonce_for(&self.nonce_prefix, index, is_final);
        let a = aad::file_chunk(&self.vault_id, &self.file_id, self.revision, self.key_generation, index, is_final);
        let mut plain = aead::open(self.fck.expose(), &nonce, &a, ciphertext)?;

        // Trim padding: real bytes end at true_byte_length.
        let start = index as u64 * CHUNK_SIZE as u64;
        let real_end = self.metadata.true_byte_length.saturating_sub(start);
        let keep = usize::try_from(real_end.min(plain.len() as u64)).unwrap_or(0);
        plain.truncate(keep);
        Ok(plain)
    }

    pub fn padded_len(&self) -> u64 {
        self.padded_len
    }
}

fn decode_metadata(buf: &[u8]) -> Result<FileMetadata> {
    let mut r = Reader::new(buf);
    r.fixed_map(META_FIELDS)?;
    r.key(0)?;
    let filename = r.text(limits::FILENAME)?.to_owned();
    r.key(1)?;
    let mime_type = r.text(limits::MIME)?.to_owned();
    r.key(2)?;
    let true_byte_length = r.uint()?;
    r.key(3)?;
    let created_at = r.uint()?;
    r.key(4)?;
    let modified_at = r.uint()?;
    r.key(5)?;
    let content_hash = r.text(64)?.to_owned();
    r.finish()?;
    if true_byte_length > MAX_FILE_BYTES {
        return Err(VaultError::Malformed("declared length out of range"));
    }
    Ok(FileMetadata { filename, mime_type, true_byte_length, created_at, modified_at, content_hash })
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: [u8; 16] = [0x31; 16];
    const F: [u8; 16] = [0x41; 16];

    fn kek() -> Key {
        SecretKey::from_slice(&[0x7c; 32]).unwrap()
    }

    fn write(data: &[u8]) -> (FinishedFile, Vec<Vec<u8>>) {
        let mut w = FileWriter::new(&kek(), V, F, 1, 1, data.len() as u64).unwrap();
        let mut chunks = w.push(data).unwrap();
        let done = w.finish("report.pdf", "application/pdf", 1_700_000_000_000).unwrap();
        chunks.extend(done.chunks.iter().cloned());
        (done, chunks)
    }

    fn read_all(f: &FinishedFile, chunks: &[Vec<u8>]) -> Vec<u8> {
        let r = FileReader::open(&kek(), V, F, 1, 1, &f.header).unwrap();
        let mut out = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            out.extend_from_slice(&r.decrypt_chunk(i as u32, c).unwrap());
        }
        out
    }

    #[test]
    fn round_trip_small_file() {
        let data = b"a short document".to_vec();
        let (f, chunks) = write(&data);
        assert_eq!(chunks.len(), 1);
        assert_eq!(read_all(&f, &chunks), data);
        let r = FileReader::open(&kek(), V, F, 1, 1, &f.header).unwrap();
        assert_eq!(r.metadata().filename, "report.pdf");
        assert_eq!(r.metadata().true_byte_length, data.len() as u64);
    }

    #[test]
    fn round_trip_multi_chunk() {
        // 2.5 MiB exercises full chunks plus a partial final chunk.
        let data: Vec<u8> = (0..2_621_440u32).map(|i| (i % 251) as u8).collect();
        let (f, chunks) = write(&data);
        assert!(chunks.len() >= 3, "expected multiple chunks, got {}", chunks.len());
        assert_eq!(read_all(&f, &chunks), data);
    }

    #[test]
    fn empty_file_round_trips() {
        let (f, chunks) = write(&[]);
        assert_eq!(read_all(&f, &chunks), Vec::<u8>::new());
    }

    /// AT-12 — truncation. Dropping the last chunk, and relabelling an earlier
    /// chunk as final, must both fail.
    #[test]
    fn truncation_fails() {
        let data: Vec<u8> = (0..2_200_000u32).map(|i| i as u8).collect();
        let (f, chunks) = write(&data);
        let r = FileReader::open(&kek(), V, F, 1, 1, &f.header).unwrap();

        // Serving chunk 1's ciphertext as if it were the final chunk.
        let last = (chunks.len() - 1) as u32;
        assert!(r.decrypt_chunk(last, &chunks[1]).is_err(), "a non-final chunk was accepted as final");

        // Serving the real final chunk in a non-final position.
        assert!(r.decrypt_chunk(0, &chunks[last as usize]).is_err(), "final chunk accepted as chunk 0");
    }

    /// AT-13 — reordering. Every chunk must fail in any position but its own.
    #[test]
    fn reordering_fails() {
        let data: Vec<u8> = (0..2_200_000u32).map(|i| i as u8).collect();
        let (f, chunks) = write(&data);
        let r = FileReader::open(&kek(), V, F, 1, 1, &f.header).unwrap();
        for (i, c) in chunks.iter().enumerate() {
            for j in 0..chunks.len() {
                let got = r.decrypt_chunk(j as u32, c);
                if i == j {
                    assert!(got.is_ok(), "chunk {i} failed in its own position");
                } else {
                    assert!(got.is_err(), "chunk {i} accepted at position {j}");
                }
            }
        }
    }

    #[test]
    fn bit_flips_in_a_chunk_fail() {
        let (f, chunks) = write(b"sensitive contents");
        let r = FileReader::open(&kek(), V, F, 1, 1, &f.header).unwrap();
        for bit in [0usize, 7, 64, 200] {
            let mut bad = chunks[0].clone();
            let byte = bit / 8 % bad.len();
            bad[byte] ^= 1 << (bit % 8);
            assert!(r.decrypt_chunk(0, &bad).is_err(), "bit {bit} flip accepted");
        }
    }

    #[test]
    fn cross_file_and_cross_vault_chunks_fail() {
        let (f1, c1) = write(b"file one");
        let mut w = FileWriter::new(&kek(), V, [0x42; 16], 1, 1, 8).unwrap();
        w.push(b"file two").unwrap();
        let f2 = w.finish("other.txt", "text/plain", 1).unwrap();

        let r1 = FileReader::open(&kek(), V, F, 1, 1, &f1.header).unwrap();
        assert!(r1.decrypt_chunk(0, &f2.chunks[0]).is_err(), "chunk from another file accepted");

        assert!(FileReader::open(&kek(), [0x99; 16], F, 1, 1, &f1.header).is_err(), "cross-vault header accepted");
        assert!(FileReader::open(&kek(), V, [0x42; 16], 1, 1, &f1.header).is_err(), "wrong file id accepted");
        assert!(FileReader::open(&kek(), V, F, 2, 1, &f1.header).is_err(), "wrong revision accepted");
        assert!(FileReader::open(&kek(), V, F, 1, 2, &f1.header).is_err(), "wrong generation accepted");
        assert!(FileReader::open(&SecretKey::from_slice(&[0x11; 32]).unwrap(), V, F, 1, 1, &f1.header).is_err());
        let _ = c1;
    }

    #[test]
    fn stored_size_is_padded_to_a_bucket() {
        for len in [1usize, 1000, 100_000, 1_500_000] {
            let data = vec![7u8; len];
            let (f, chunks) = write(&data);
            let stored: usize = chunks.iter().map(Vec::len).sum();
            let (padded, count) = plan(len as u64).unwrap();
            assert_eq!(chunks.len(), count as usize);
            assert_eq!(stored as u64, padded + u64::from(count) * TAG_LEN as u64);
            assert!(padded >= len as u64);
            assert_eq!(read_all(&f, &chunks), data);
        }
    }

    #[test]
    fn filename_and_type_are_not_in_the_clear() {
        let (f, chunks) = write(b"body");
        let mut stored = f.header.clone();
        for c in &chunks {
            stored.extend_from_slice(c);
        }
        for needle in ["report.pdf", "application/pdf"] {
            assert!(
                !stored.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{needle} found in stored bytes"
            );
        }
    }

    #[test]
    fn oversize_file_refused() {
        assert!(plan(MAX_FILE_BYTES + 1).is_err());
        assert!(FileWriter::new(&kek(), V, F, 1, 1, MAX_FILE_BYTES + 1).is_err());
    }

    #[test]
    fn declared_length_must_match_what_is_fed() {
        let mut w = FileWriter::new(&kek(), V, F, 1, 1, 10).unwrap();
        w.push(b"short").unwrap();
        assert!(w.finish("a", "text/plain", 1).is_err(), "under-feeding accepted");

        let mut w = FileWriter::new(&kek(), V, F, 1, 1, 4).unwrap();
        assert!(w.push(b"too much data").is_err(), "over-feeding accepted");
    }

    #[test]
    fn content_hash_matches_plaintext() {
        let data = b"hash me".to_vec();
        let (f, _) = write(&data);
        assert_eq!(f.metadata.content_hash, hex32(blake3::hash(&data).as_bytes()));
    }
}
