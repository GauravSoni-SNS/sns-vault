#![forbid(unsafe_code)]
//! `sns-backup/1` — a self-describing encrypted backup container (Part V §6).
//!
//! **Why this exists when there is already a server copy.** Sync is a copy, not
//! a backup. It replicates mistakes: delete a record and the deletion syncs;
//! lose an account and the copy goes with it. A backup is a point in time that
//! nothing else can reach, and its whole value is that restoring it does not
//! depend on the server, the account, or anything but this file and the
//! passphrase that was in force when it was written.
//!
//! ## Shape
//!
//! ```text
//! container = [ "SNSVBK", version, backup_id, vault_id, key_generation,
//!               kdf_params, salt_backup, nonce, ciphertext, checksum ]
//! ```
//!
//! Everything before `ciphertext` is public and has to be: it is what a restore
//! needs in order to derive the key. Everything of substance is inside the
//! ciphertext — the vault header, every record envelope, every document and its
//! body. So a stolen backup file leaks the vault id, when it was taken, and a
//! padded size. Not how many records it holds, not their ids, not one filename.
//!
//! ## The checksum is outside the seal, on purpose
//!
//! Poly1305 already authenticates the ciphertext, so a checksum inside the seal
//! would be decoration. Outside it does something the AEAD cannot: it
//! distinguishes *this file is damaged* from *this passphrase is wrong*. At
//! restore time, with someone's vault on the line, those are completely
//! different sentences and they must not be collapsed into one.
//!
//! ## Its own key, not the vault's
//!
//! The container is sealed under a key derived from the passphrase and the
//! container's own salt — never the vault's salt and never the VEK. A backup is
//! opened by somebody who may have nothing else left, so it must not need any
//! other input; and re-taking a backup must not touch the vault.

use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, NONCE_LEN};
use crate::cbor::{Reader, Writer};
use crate::error::{Result, VaultError};
use crate::kdf::{self, KdfParams, KDF_ALG_ARGON2ID, SALT_LEN};
use crate::{aad, rng};

pub const MAGIC: &str = "SNSVBK";
pub const BACKUP_FORMAT_VERSION: u16 = 1;

const CONTAINER_FIELDS: usize = 10;
const PAYLOAD_FIELDS: usize = 5;

/// Ceiling on a container this build will produce or open.
///
/// The spec allows a sidecar for document bodies; the web build inlines them,
/// so it declines rather than producing a file the browser cannot hold in
/// memory. Refusing with a reason beats an out-of-memory crash halfway through
/// writing someone's only backup.
pub const MAX_BACKUP_BYTES: usize = 256 * 1024 * 1024;

const MAX_OBJECTS: usize = 100_000;
const MAX_CHUNKS_PER_FILE: usize = 4096;

/// One password record, exactly as it is stored.
#[derive(Debug, Clone)]
pub struct BackedRecord {
    pub id: [u8; 16],
    pub revision: u64,
    pub envelope: Vec<u8>,
}

/// One document: its header and every ciphertext chunk of its body.
#[derive(Debug, Clone)]
pub struct BackedFile {
    pub id: [u8; 16],
    pub revision: u64,
    pub header: Vec<u8>,
    pub chunks: Vec<Vec<u8>>,
}

/// What a backup contains, in and out.
#[derive(Debug, Clone, Default)]
pub struct Contents {
    /// The vault header, verbatim.
    ///
    /// The specification lists `wrapped_vek` and `wrapped_vek_recovery` as
    /// separate fields; the header already holds both, plus the vault id, the
    /// generation, the KDF parameters and the salt. Storing it whole means a
    /// restored vault's header is byte-identical to the one that was backed up,
    /// rather than reassembled and hopefully equivalent.
    pub vault_header: Vec<u8>,
    pub records: Vec<BackedRecord>,
    pub files: Vec<BackedFile>,
    /// The signed manifest at capture time, if the vault had one. Empty is
    /// valid: a vault that has never synced has no manifest.
    pub manifest: Vec<u8>,
    pub created_at: u64,
}

/// What a restore learned before it managed to decrypt anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupInfo {
    pub backup_id: [u8; 16],
    pub vault_id: [u8; 16],
    pub key_generation: u16,
    pub kdf: KdfParams,
}

fn backup_key(passphrase: &[u8], salt: &[u8; SALT_LEN], p: &KdfParams, vault_id: &[u8; 16]) -> Result<kdf::Key> {
    let pass = kdf::normalize_passphrase(passphrase)?;
    let mk = kdf::master_key(&pass, salt, p)?;
    // A separate branch from the vault's own KEK. Identical passphrase and
    // identical salt would still give a different key, so a backup key can never
    // be mistaken for — or substituted with — a vault key.
    kdf::subkey(&mk, vault_id, kdf::labels::BACKUP, 1)
}

/// The public part of the container, which is also the AAD for the seal.
///
/// Binding it means none of it can be edited without the open failing: a file
/// cannot be relabelled as belonging to another vault, and its KDF parameters
/// cannot be weakened to make the passphrase cheaper to guess.
fn preamble(info: &BackupInfo, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut w = Writer::with_capacity(128);
    w.array(7)
        .text(MAGIC)
        .uint(u64::from(BACKUP_FORMAT_VERSION))
        .bytes(&info.backup_id)
        .bytes(&info.vault_id)
        .uint(u64::from(info.key_generation))
        .bytes(salt)
        .uint(u64::from(KDF_ALG_ARGON2ID));
    let body = w.into_bytes();

    let mut extra = [0u8; 10];
    extra[0..4].copy_from_slice(&info.kdf.mem_kib.to_be_bytes());
    extra[4..8].copy_from_slice(&info.kdf.iterations.to_be_bytes());
    extra[8] = info.kdf.parallelism;
    extra[9] = KDF_ALG_ARGON2ID;

    let mut out = aad::backup(&info.vault_id, &info.backup_id, u64::from(info.key_generation), info.key_generation, &extra);
    out.extend_from_slice(&body);
    out
}

fn encode_payload(c: &Contents) -> Result<Zeroizing<Vec<u8>>> {
    if c.records.len() > MAX_OBJECTS || c.files.len() > MAX_OBJECTS {
        return Err(VaultError::InvalidInput("too many objects for one backup"));
    }
    let mut w = Writer::with_capacity(64 * 1024);
    w.map(PAYLOAD_FIELDS);
    w.key(0).bytes(&c.vault_header);
    w.key(1).array(c.records.len());
    for r in &c.records {
        w.map(3).key(0).bytes(&r.id).key(1).uint(r.revision).key(2).bytes(&r.envelope);
    }
    w.key(2).array(c.files.len());
    for f in &c.files {
        if f.chunks.len() > MAX_CHUNKS_PER_FILE {
            return Err(VaultError::InvalidInput("document has too many chunks"));
        }
        w.map(4)
            .key(0).bytes(&f.id)
            .key(1).uint(f.revision)
            .key(2).bytes(&f.header)
            .key(3).array(f.chunks.len());
        for chunk in &f.chunks {
            w.bytes(chunk);
        }
    }
    w.key(3).bytes(&c.manifest);
    w.key(4).uint(c.created_at);
    Ok(w.into_bytes())
}

fn decode_payload(bytes: &[u8]) -> Result<Contents> {
    let mut r = Reader::new(bytes);
    r.fixed_map(PAYLOAD_FIELDS)?;
    r.key(0)?;
    let vault_header = r.bytes(64 * 1024)?.to_vec();

    r.key(1)?;
    let n = r.array(MAX_OBJECTS)?;
    let mut records = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        r.fixed_map(3)?;
        r.key(0)?;
        let id = r.bytes_exact::<16>()?;
        r.key(1)?;
        let revision = r.uint()?;
        r.key(2)?;
        let envelope = r.bytes(MAX_BACKUP_BYTES)?.to_vec();
        records.push(BackedRecord { id, revision, envelope });
    }

    r.key(2)?;
    let n = r.array(MAX_OBJECTS)?;
    let mut files = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        r.fixed_map(4)?;
        r.key(0)?;
        let id = r.bytes_exact::<16>()?;
        r.key(1)?;
        let revision = r.uint()?;
        r.key(2)?;
        let header = r.bytes(64 * 1024)?.to_vec();
        r.key(3)?;
        let count = r.array(MAX_CHUNKS_PER_FILE)?;
        let mut chunks = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            chunks.push(r.bytes(MAX_BACKUP_BYTES)?.to_vec());
        }
        files.push(BackedFile { id, revision, header, chunks });
    }

    r.key(3)?;
    let manifest = r.bytes(64 * 1024)?.to_vec();
    r.key(4)?;
    let created_at = r.uint()?;
    r.finish()?;

    Ok(Contents { vault_header, records, files, manifest, created_at })
}

/// Write a backup container.
///
/// `kdf_params` are the ones the container will be opened under. They are
/// independent of the vault's, so a backup can be made harder to brute-force
/// than the vault it came from — which is the right default for a file that may
/// sit on a USB stick for years.
pub fn write(passphrase: &[u8], contents: &Contents, kdf_params: KdfParams, now_ms: u64) -> Result<Vec<u8>> {
    kdf_params.validate()?;
    let vault_id = read_vault_id(&contents.vault_header)?;
    let key_generation = read_key_generation(&contents.vault_header)?;

    let info = BackupInfo {
        backup_id: rng::uuid_v7(now_ms)?,
        vault_id,
        key_generation,
        kdf: kdf_params,
    };
    let salt: [u8; SALT_LEN] = rng::array()?;

    let mut payload = encode_payload(contents)?;
    let key = backup_key(passphrase, &salt, &kdf_params, &vault_id)?;
    let a = preamble(&info, &salt);
    let (nonce, ciphertext) = aead::seal(key.expose(), &a, &payload)?;
    payload.zeroize();

    if ciphertext.len() > MAX_BACKUP_BYTES {
        return Err(VaultError::InvalidInput("this vault is too large to back up in one file"));
    }

    let mut w = Writer::with_capacity(ciphertext.len() + 256);
    w.array(CONTAINER_FIELDS)
        .text(MAGIC)
        .uint(u64::from(BACKUP_FORMAT_VERSION))
        .bytes(&info.backup_id)
        .bytes(&info.vault_id)
        .uint(u64::from(info.key_generation))
        .uint(u64::from(kdf_params.mem_kib))
        .uint(u64::from(kdf_params.iterations))
        .uint(u64::from(kdf_params.parallelism))
        .bytes(&salt)
        .bytes(&nonce);
    let head = w.into_bytes().to_vec();

    // The checksum covers the whole container except itself. It is what lets a
    // restore say "damaged" instead of "wrong passphrase".
    let mut hasher = blake3::Hasher::new();
    hasher.update(&head);
    hasher.update(&ciphertext);
    let checksum = *hasher.finalize().as_bytes();

    let mut out = Writer::with_capacity(head.len() + ciphertext.len() + 64);
    out.array(CONTAINER_FIELDS + 2).bytes(&head).bytes(&ciphertext).bytes(&checksum);
    Ok(out.into_bytes().to_vec())
}

/// The public part of a container, plus the sealed remainder.
pub struct Sealed<'a> {
    pub info: BackupInfo,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: &'a [u8],
}

/// Read the public part of a container, without the passphrase.
///
/// Used to tell somebody what they are about to restore — which vault, from
/// when — before asking them to type anything.
pub fn inspect(container: &[u8]) -> Result<Sealed<'_>> {
    if container.len() > MAX_BACKUP_BYTES {
        return Err(VaultError::Malformed("backup file too large"));
    }
    let mut r = Reader::new(container);
    if r.array(CONTAINER_FIELDS + 2)? != CONTAINER_FIELDS + 2 {
        return Err(VaultError::Malformed("not an sns-backup file"));
    }
    let head = r.bytes(64 * 1024)?;
    let ciphertext = r.bytes(MAX_BACKUP_BYTES)?;
    let checksum = r.bytes_exact::<32>()?;
    r.finish()?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(head);
    hasher.update(ciphertext);
    if *hasher.finalize().as_bytes() != checksum {
        // Said differently from a failed decryption, deliberately.
        return Err(VaultError::Malformed("this backup file is damaged"));
    }

    let mut h = Reader::new(head);
    if h.array(CONTAINER_FIELDS)? != CONTAINER_FIELDS {
        return Err(VaultError::Malformed("not an sns-backup file"));
    }
    if h.text(16)? != MAGIC {
        return Err(VaultError::Malformed("not an sns-backup file"));
    }
    if h.uint()? != u64::from(BACKUP_FORMAT_VERSION) {
        return Err(VaultError::UnsupportedVersion);
    }
    let backup_id = h.bytes_exact::<16>()?;
    let vault_id = h.bytes_exact::<16>()?;
    let key_generation = u16::try_from(h.uint()?).map_err(|_| VaultError::Malformed("key generation"))?;
    let mem_kib = u32::try_from(h.uint()?).map_err(|_| VaultError::KdfAboveCeiling)?;
    let iterations = u32::try_from(h.uint()?).map_err(|_| VaultError::KdfAboveCeiling)?;
    let parallelism = u8::try_from(h.uint()?).map_err(|_| VaultError::KdfAboveCeiling)?;
    let salt = h.bytes_exact::<SALT_LEN>()?;
    let nonce = h.bytes_exact::<NONCE_LEN>()?;
    h.finish()?;

    let kdf = KdfParams { mem_kib, iterations, parallelism };
    // Checked before any derivation is attempted with them.
    kdf.validate()?;

    Ok(Sealed { info: BackupInfo { backup_id, vault_id, key_generation, kdf }, salt, nonce, ciphertext })
}

/// Open a backup container.
///
/// A damaged file and a wrong passphrase produce different errors, and that
/// distinction is the reason the checksum sits outside the seal.
pub fn read(passphrase: &[u8], container: &[u8]) -> Result<Contents> {
    let s = inspect(container)?;
    let key = backup_key(passphrase, &s.salt, &s.info.kdf, &s.info.vault_id)
        .map_err(|_| VaultError::WrongPassphrase)?;
    let a = preamble(&s.info, &s.salt);
    let plain = aead::open(key.expose(), &s.nonce, &a, s.ciphertext).map_err(|_| VaultError::WrongPassphrase)?;
    let contents = decode_payload(&plain)?;

    // The container's claim about the vault must match what is actually inside
    // it. A mismatch means the file was assembled rather than written by us.
    if read_vault_id(&contents.vault_header)? != s.info.vault_id {
        return Err(VaultError::Malformed("backup contents do not match its label"));
    }
    Ok(contents)
}

/// Peek at a vault header's id without any key. Both fields below are bound into
/// the wrapped-VEK AAD, so a header with either altered will not unlock.
fn read_vault_id(header: &[u8]) -> Result<[u8; 16]> {
    Ok(crate::header::VaultHeader::decode(header)?.vault_id)
}

fn read_key_generation(header: &[u8]) -> Result<u16> {
    Ok(crate::header::VaultHeader::decode(header)?.key_generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Session;

    const P: KdfParams = KdfParams::FLOOR;
    const PASS: &[u8] = b"correct-horse-battery-staple";
    const NOW: u64 = 1_700_000_000_000;

    fn sample() -> Contents {
        let mut s = Session::create(PASS, P, NOW).unwrap();
        let mut records = Vec::new();
        for title in ["one", "two"] {
            let saved = s
                .save(
                    None,
                    &crate::record::RecordInput {
                        title: title.to_owned(),
                        username: "someone".to_owned(),
                        password: format!("{title}-secret"),
                        url: String::new(),
                        notes: String::new(),
                        tags: Vec::new(),
                    },
                    NOW,
                )
                .unwrap();
            records.push(BackedRecord { id: saved.id, revision: saved.revision, envelope: saved.envelope });
        }
        Contents {
            vault_header: s.header_bytes(),
            records,
            files: Vec::new(),
            manifest: Vec::new(),
            created_at: NOW,
        }
    }

    #[test]
    fn a_backup_round_trips() {
        let c = sample();
        let file = write(PASS, &c, P, NOW).unwrap();
        let back = read(PASS, &file).unwrap();

        assert_eq!(back.vault_header, c.vault_header);
        assert_eq!(back.records.len(), 2);
        for (a, b) in back.records.iter().zip(&c.records) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.revision, b.revision);
            assert_eq!(a.envelope, b.envelope);
        }
    }

    /// The point of a backup: it restores a working vault with nothing else.
    #[test]
    fn a_restored_backup_opens_and_still_holds_the_passwords() {
        let c = sample();
        let file = write(PASS, &c, P, NOW).unwrap();
        let back = read(PASS, &file).unwrap();

        let mut restored = Session::unlock(PASS, &back.vault_header).unwrap();
        for r in &back.records {
            restored.load(r.id, &r.envelope).unwrap();
        }
        assert_eq!(restored.search("").len(), 2);
        assert_eq!(restored.reveal(&back.records[0].id).unwrap(), "one-secret");
    }

    #[test]
    fn a_wrong_passphrase_is_refused() {
        let file = write(PASS, &sample(), P, NOW).unwrap();
        assert_eq!(read(b"a-different-passphrase", &file).err(), Some(VaultError::WrongPassphrase));
    }

    /// A damaged file and a wrong passphrase must not look the same. Someone
    /// restoring a backup needs to know whether to go and find a better copy or
    /// go and remember a better passphrase.
    #[test]
    fn a_damaged_file_says_damaged_not_wrong_passphrase() {
        let mut file = write(PASS, &sample(), P, NOW).unwrap();
        let middle = file.len() / 2;
        file[middle] ^= 0x01;
        assert_eq!(read(PASS, &file).err(), Some(VaultError::Malformed("this backup file is damaged")));
    }

    #[test]
    fn a_truncated_file_is_refused() {
        let mut file = write(PASS, &sample(), P, NOW).unwrap();
        file.truncate(file.len() - 20);
        assert!(read(PASS, &file).is_err());
        assert!(inspect(&file).is_err());
    }

    #[test]
    fn something_that_is_not_a_backup_is_refused() {
        assert!(inspect(b"not a backup at all").is_err());
        assert!(inspect(&[]).is_err());
    }

    /// Everything in the preamble is bound into the AAD, so relabelling the file
    /// breaks it rather than repurposing it.
    #[test]
    fn the_label_cannot_be_edited() {
        let file = write(PASS, &sample(), P, NOW).unwrap();
        let s = inspect(&file).unwrap();
        let (info, salt, nonce, ciphertext) = (s.info, s.salt, s.nonce, s.ciphertext);

        let key = backup_key(PASS, &salt, &info.kdf, &info.vault_id).unwrap();
        // Same key, same ciphertext, one field of the label changed.
        let mut lying = info;
        lying.vault_id = [0xaa; 16];
        let a = preamble(&lying, &salt);
        assert!(aead::open(key.expose(), &nonce, &a, ciphertext).is_err(), "the vault id is not bound");

        let mut weakened = info;
        weakened.kdf.mem_kib *= 4;
        let a = preamble(&weakened, &salt);
        assert!(aead::open(key.expose(), &nonce, &a, ciphertext).is_err(), "the KDF parameters are not bound");
    }

    /// The container tells a would-be reader almost nothing.
    #[test]
    fn the_container_leaks_no_content() {
        let mut c = sample();
        c.files.push(BackedFile {
            id: [7; 16],
            revision: 1,
            header: b"a document header".to_vec(),
            chunks: vec![b"chunk one".to_vec()],
        });
        let file = write(PASS, &c, P, NOW).unwrap();

        // The vault id is public by design; nothing else about the contents is.
        for needle in [&b"a document header"[..], &b"chunk one"[..], &c.records[0].envelope[..]] {
            assert!(
                !file.windows(needle.len()).any(|w| w == needle),
                "backup file contains plaintext structure it should have sealed",
            );
        }
    }

    #[test]
    fn documents_and_their_bodies_survive() {
        let mut c = sample();
        c.files.push(BackedFile {
            id: [7; 16],
            revision: 3,
            header: vec![1, 2, 3, 4],
            chunks: vec![vec![9; 100], vec![8; 50]],
        });
        let file = write(PASS, &c, P, NOW).unwrap();
        let back = read(PASS, &file).unwrap();

        assert_eq!(back.files.len(), 1);
        assert_eq!(back.files[0].revision, 3);
        assert_eq!(back.files[0].chunks.len(), 2);
        assert_eq!(back.files[0].chunks[0], vec![9; 100]);
        assert_eq!(back.files[0].chunks[1], vec![8; 50]);
    }

    /// A backup taken before a rotation must not open a vault that has since
    /// rotated — the envelopes inside it belong to the old generation, and the
    /// header inside it is the old header. It restores a *consistent* old vault,
    /// which is the correct behaviour, and it says which generation it is.
    #[test]
    fn a_backup_is_a_point_in_time_and_says_which() {
        let mut s = Session::create(PASS, P, NOW).unwrap();
        let saved = s
            .save(
                None,
                &crate::record::RecordInput {
                    title: "before".to_owned(),
                    username: String::new(),
                    password: "old-secret".to_owned(),
                    url: String::new(),
                    notes: String::new(),
                    tags: Vec::new(),
                },
                NOW,
            )
            .unwrap();
        let before = Contents {
            vault_header: s.header_bytes(),
            records: vec![BackedRecord { id: saved.id, revision: saved.revision, envelope: saved.envelope }],
            files: Vec::new(),
            manifest: Vec::new(),
            created_at: NOW,
        };
        let file = write(PASS, &before, P, NOW).unwrap();

        let rotated = s.rotate(PASS, P, NOW, &[]).unwrap();
        assert_eq!(rotated.key_generation, 2);

        let info = inspect(&file).unwrap().info;
        assert_eq!(info.key_generation, 1, "the backup does not report the generation it captured");

        // And it still restores, as the vault it was.
        let back = read(PASS, &file).unwrap();
        let mut old = Session::unlock(PASS, &back.vault_header).unwrap();
        old.load(back.records[0].id, &back.records[0].envelope).unwrap();
        assert_eq!(old.reveal(&back.records[0].id).unwrap(), "old-secret");
    }

    #[test]
    fn the_backup_key_is_not_the_vault_key() {
        let c = sample();
        let vault_id = read_vault_id(&c.vault_header).unwrap();
        let salt = [3u8; SALT_LEN];

        let bk = backup_key(PASS, &salt, &P, &vault_id).unwrap();
        let pass = kdf::normalize_passphrase(PASS).unwrap();
        let mk = kdf::master_key(&pass, &salt, &P).unwrap();
        let kek = kdf::subkey(&mk, &vault_id, kdf::labels::KEK, 1).unwrap();

        // Same passphrase, same salt, different key — the labels separate them.
        assert_ne!(bk.expose(), kek.expose());
        assert_ne!(bk.expose(), mk.expose());
    }
}
