//! Recovery and rotation, end to end through a real `Session` (Part V, Part II §8).
//!
//! These use the KDF floor rather than the desktop profile. Every test here runs
//! Argon2id at least twice, and at 256 MiB the suite would take minutes to say
//! the same things.

use sns_vault_core::kdf::KdfParams;
use sns_vault_core::record::RecordInput;
use sns_vault_core::recovery::RecoveryKey;
use sns_vault_core::session::Session;
use sns_vault_core::VaultError;

const P: KdfParams = KdfParams::FLOOR;
const PASS: &[u8] = b"correct-horse-battery-staple";
const NEW_PASS: &[u8] = b"a-different-long-passphrase";
const NOW: u64 = 1_700_000_000_000;

fn entry(title: &str, password: &str) -> RecordInput {
    RecordInput {
        title: title.to_owned(),
        username: "someone".to_owned(),
        password: password.to_owned(),
        url: String::new(),
        notes: String::new(),
        tags: Vec::new(),
    }
}

/// What a caller keeps in storage for one object: its id, its revision, and the
/// ciphertext envelope.
type Stored = ([u8; 16], u64, Vec<u8>);

/// A vault with two records, and the envelopes a caller would have stored.
fn seeded() -> (Session, Vec<Stored>) {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let mut stored = Vec::new();
    for (title, password) in [("one", "first-secret"), ("two", "second-secret")] {
        let saved = s.save(None, &entry(title, password), NOW).unwrap();
        stored.push((saved.id, saved.revision, saved.envelope));
    }
    (s, stored)
}

/// Reopen a vault from a header and a set of envelopes, as a fresh client would.
/// The (id, envelope) pairs a caller would have in storage.
fn stored_for(records: &[Stored]) -> Vec<([u8; 16], Vec<u8>)> {
    records.iter().map(|(id, _, e)| (*id, e.clone())).collect()
}

fn reopen(passphrase: &[u8], header: &[u8], records: &[Stored]) -> Session {
    let mut s = Session::unlock(passphrase, header).unwrap();
    for (id, _, envelope) in records {
        s.load(*id, envelope).unwrap();
    }
    s
}

#[test]
fn a_recovery_key_opens_a_vault_whose_passphrase_is_gone() {
    let (mut s, records) = seeded();
    let rk = s.set_recovery_key().unwrap();
    let words = rk.to_words().unwrap();
    let header = s.header_bytes();
    drop(s);

    // The passphrase is now assumed lost. The 24 words are all that is left.
    let recovering = Session::recover_begin(&words, &header).unwrap();
    let Ok((mut recovered, rotated)) = Session::recover_finish(recovering, NEW_PASS, P, NOW, &stored_for(&records), &[])
    else {
        panic!("recovery did not complete");
    };

    // The re-encrypted records come back out for the caller to store.
    assert_eq!(rotated.records.len(), 2);
    for r in &rotated.records {
        recovered.load(r.id, &r.envelope).unwrap();
    }

    let mut titles: Vec<String> = recovered
        .search("")
        .into_iter()
        .map(|s| s.title)
        .collect();
    titles.sort();
    assert_eq!(titles, vec!["one".to_string(), "two".to_string()]);
    assert_eq!(recovered.reveal(&records[0].0).unwrap(), "first-secret");
}

/// The rule that keeps recovery from being a back door: using it re-keys the
/// vault, and the old key material stops working.
#[test]
fn recovery_forces_a_rotation_that_retires_the_old_material() {
    let (mut s, records) = seeded();
    let rk = s.set_recovery_key().unwrap();
    let words = rk.to_words().unwrap();
    let old_header = s.header_bytes();
    let old_generation = s.key_generation();
    drop(s);

    let recovering = Session::recover_begin(&words, &old_header).unwrap();
    let Ok((_recovered, rotated)) = Session::recover_finish(recovering, NEW_PASS, P, NOW, &stored_for(&records), &[]) else {
        panic!("recovery did not complete");
    };

    assert_eq!(rotated.key_generation, old_generation + 1, "recovery did not rotate the vault");

    // The old passphrase is gone with the old header.
    assert_eq!(
        Session::unlock(PASS, &rotated.header).err(),
        Some(VaultError::WrongPassphrase),
    );

    // The recovery key that was just used no longer opens anything.
    assert!(
        Session::recover_begin(&words, &rotated.header).is_err(),
        "the used recovery key still opens the vault",
    );

    // And the records stored under the old generation no longer load.
    let mut after = Session::unlock(NEW_PASS, &rotated.header).unwrap();
    assert!(
        after.load(records[0].0, &records[0].2).is_err(),
        "an envelope from the previous generation was accepted",
    );
}

#[test]
fn the_new_recovery_key_from_a_rotation_works() {
    let (mut s, records) = seeded();
    let _ = s.set_recovery_key().unwrap();
    let rotated = s.rotate(PASS, P, NOW, &[]).unwrap();

    // After a rotation the stored envelopes are the rotated ones. Handing the
    // pre-rotation copies to a recovery must fail rather than quietly recover a
    // vault missing everything in it.
    let stale = stored_for(&records);
    let fresh = rotated.recovery_key.to_words().unwrap();
    let attempt = Session::recover_begin(&fresh, &rotated.header).unwrap();
    assert!(
        Session::recover_finish(attempt, NEW_PASS, P, NOW, &stale, &[]).is_err(),
        "a recovery accepted envelopes from the previous generation",
    );

    let current: Vec<([u8; 16], Vec<u8>)> =
        rotated.records.iter().map(|r| (r.id, r.envelope.clone())).collect();
    let recovering = Session::recover_begin(&fresh, &rotated.header).unwrap();
    let Ok((recovered, again)) = Session::recover_finish(recovering, NEW_PASS, P, NOW, &current, &[])
    else {
        panic!("recovery with the current envelopes did not complete");
    };
    assert_eq!(again.records.len(), 2);
    assert_eq!(recovered.search("").len(), 2);
}

#[test]
fn a_wrong_recovery_key_is_refused_without_saying_why() {
    let (mut s, _) = seeded();
    let _ = s.set_recovery_key().unwrap();
    let header = s.header_bytes();

    let other = RecoveryKey::generate().unwrap();
    let err = Session::recover_begin(&other.to_words().unwrap(), &header).err();
    assert!(matches!(err, Some(VaultError::InvalidInput(_))));
}

#[test]
fn a_vault_with_no_recovery_key_says_so_plainly() {
    let (s, _) = seeded();
    let header = s.header_bytes();
    let rk = RecoveryKey::generate().unwrap();
    assert_eq!(
        Session::recover_begin(&rk.to_words().unwrap(), &header).err(),
        Some(VaultError::InvalidInput("this vault has no recovery key")),
    );
}

#[test]
fn changing_the_passphrase_leaves_every_record_untouched() {
    let (mut s, records) = seeded();
    s.change_passphrase(NEW_PASS, P).unwrap();
    let header = s.header_bytes();
    let generation = s.key_generation();
    drop(s);

    // Same generation, so the envelopes stored before the change still open.
    let reopened = reopen(NEW_PASS, &header, &records);
    assert_eq!(reopened.key_generation(), generation);
    assert_eq!(reopened.reveal(&records[1].0).unwrap(), "second-secret");

    assert_eq!(Session::unlock(PASS, &header).err(), Some(VaultError::WrongPassphrase));
}

/// Changing the passphrase invalidates the recovery wrapping, because the
/// wrapping binds the KDF parameters. The session must not pretend otherwise.
#[test]
fn changing_the_passphrase_retires_the_recovery_key() {
    let (mut s, _) = seeded();
    let rk = s.set_recovery_key().unwrap();
    let words = rk.to_words().unwrap();
    assert!(s.has_recovery_key());

    s.change_passphrase(NEW_PASS, P).unwrap();
    assert!(!s.has_recovery_key(), "a stale recovery key was left in the header");
    assert!(Session::recover_begin(&words, &s.header_bytes()).is_err());

    // And a fresh one can be issued immediately.
    let rk2 = s.set_recovery_key().unwrap();
    assert!(Session::recover_begin(&rk2.to_words().unwrap(), &s.header_bytes()).is_ok());
}

#[test]
fn a_rotation_re_encrypts_every_record_and_keeps_its_revision() {
    let (mut s, records) = seeded();
    let before: Vec<Vec<u8>> = records.iter().map(|(_, _, e)| e.clone()).collect();
    let rotated = s.rotate(PASS, P, NOW, &[]).unwrap();

    assert_eq!(rotated.records.len(), 2);
    for r in &rotated.records {
        let old = records.iter().find(|(id, _, _)| id == &r.id).unwrap();
        assert_eq!(r.revision, old.1, "a rotation changed a revision");
        assert!(!before.contains(&r.envelope), "an envelope came back unchanged");
    }

    // The rotated envelopes open under the new header; the old ones do not.
    let rekeyed: Vec<Stored> =
        rotated.records.iter().map(|r| (r.id, r.revision, r.envelope.clone())).collect();
    let s2 = reopen(PASS, &rotated.header, &rekeyed);
    assert_eq!(s2.reveal(&records[0].0).unwrap(), "first-secret");
}

#[test]
fn rotating_twice_keeps_working() {
    let (mut s, _) = seeded();
    let first = s.rotate(PASS, P, NOW, &[]).unwrap();
    let second = s.rotate(PASS, P, NOW, &[]).unwrap();
    assert_eq!(second.key_generation, first.key_generation + 1);

    let rekeyed: Vec<Stored> =
        second.records.iter().map(|r| (r.id, r.revision, r.envelope.clone())).collect();
    let s2 = reopen(PASS, &second.header, &rekeyed);
    assert_eq!(s2.search("").len(), 2);
}

/// A rotation must not leave a document behind. If the caller did not supply a
/// stored header, the whole rotation fails rather than silently orphaning it.
#[test]
fn a_rotation_refuses_to_abandon_a_document() {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let (file_id, mut writer) = s.begin_file(NOW, 11).unwrap();
    writer.push(b"hello world").unwrap();
    let finished = writer.finish("notes.txt", "text/plain", NOW).unwrap();
    s.register_file(file_id, &finished);
    assert_eq!(s.file_count(), 1);

    assert_eq!(
        s.rotate(PASS, P, NOW, &[]).err(),
        Some(VaultError::InvalidInput("a document's header was not supplied for rotation")),
    );
}

/// And when it is supplied, the body is not re-encrypted — only the wrapping of
/// its content key moves. This is what makes rotating a vault full of large
/// documents affordable.
#[test]
fn a_rotation_rewraps_a_document_without_touching_its_body() {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let (file_id, mut writer) = s.begin_file(NOW, 11).unwrap();
    let mut chunks = writer.push(b"hello world").unwrap();
    let finished = writer.finish("notes.txt", "text/plain", NOW).unwrap();
    chunks.extend(finished.chunks.iter().cloned());
    let header = finished.header.clone();
    s.register_file(file_id, &finished);

    let rotated = s.rotate(PASS, P, NOW, &[(file_id, header.clone())]).unwrap();
    assert_eq!(rotated.files.len(), 1);
    assert_ne!(rotated.files[0].envelope, header, "the header was not rewrapped");

    // Reopen under the new generation and read the body back from the ORIGINAL
    // ciphertext chunks — untouched by the rotation.
    let mut s2 = Session::unlock(PASS, &rotated.header).unwrap();
    s2.load_file(file_id, &rotated.files[0].envelope, 1).unwrap();
    let reader = s2.open_file(&file_id, &rotated.files[0].envelope).unwrap();
    let mut out = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        out.extend_from_slice(&reader.decrypt_chunk(i as u32, chunk).unwrap());
    }
    out.truncate(11);
    assert_eq!(&out, b"hello world");
}
