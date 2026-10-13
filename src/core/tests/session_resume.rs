//! Resume after a page refresh (`Session::seal_resume` / `Session::resume`).
//!
//! The website keeps the vault open across a refresh by sealing the VEK under a
//! random key that only that tab holds. These tests pin down that the blob opens
//! the same vault with that key, and with nothing else.

use sns_vault_core::kdf::KdfParams;
use sns_vault_core::record::RecordInput;
use sns_vault_core::session::Session;
use sns_vault_core::VaultError;

const P: KdfParams = KdfParams::FLOOR;
const PASS: &[u8] = b"correct-horse-battery-staple";
const NOW: u64 = 1_700_000_000_000;
const TAB: [u8; 32] = [7u8; 32];

fn entry() -> RecordInput {
    RecordInput {
        title: "one".to_owned(),
        username: "someone".to_owned(),
        password: "first-secret".to_owned(),
        url: String::new(),
        notes: String::new(),
        tags: Vec::new(),
    }
}

#[test]
fn a_tab_reopens_its_vault_with_its_own_key() {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &entry(), NOW).unwrap();
    let header = s.header_bytes();
    let blob = s.seal_resume(&TAB).unwrap();

    let mut again = Session::resume(&TAB, &blob, &header).unwrap();
    // It is the same vault: it opens what the first session sealed.
    again.load(saved.id, &saved.envelope).unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again.vault_id_hex(), s.vault_id_hex());
}

#[test]
fn another_tabs_key_opens_nothing() {
    let s = Session::create(PASS, P, NOW).unwrap();
    let blob = s.seal_resume(&TAB).unwrap();
    let other = [8u8; 32];
    assert_eq!(Session::resume(&other, &blob, &s.header_bytes()).err(), Some(VaultError::WrongPassphrase));
}

#[test]
fn a_blob_does_not_open_another_vault() {
    let a = Session::create(PASS, P, NOW).unwrap();
    let b = Session::create(PASS, P, NOW).unwrap();
    let blob = a.seal_resume(&TAB).unwrap();
    assert_eq!(Session::resume(&TAB, &blob, &b.header_bytes()).err(), Some(VaultError::WrongPassphrase));
}

#[test]
fn an_altered_blob_is_refused() {
    let s = Session::create(PASS, P, NOW).unwrap();
    let header = s.header_bytes();
    let mut blob = s.seal_resume(&TAB).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 1;
    assert_eq!(Session::resume(&TAB, &blob, &header).err(), Some(VaultError::WrongPassphrase));
    assert_eq!(Session::resume(&TAB, &[], &header).err(), Some(VaultError::WrongPassphrase));
    assert_eq!(Session::resume(&TAB, &blob[..10], &header).err(), Some(VaultError::WrongPassphrase));
}

#[test]
fn a_blob_from_before_a_rotation_does_not_open_the_rotated_vault() {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let blob = s.seal_resume(&TAB).unwrap();
    let rotated = s.rotate(PASS, P, NOW, &[]).unwrap();
    assert_eq!(Session::resume(&TAB, &blob, &rotated.header).err(), Some(VaultError::WrongPassphrase));
    // A blob sealed after the rotation does open it.
    let fresh = s.seal_resume(&TAB).unwrap();
    assert!(Session::resume(&TAB, &fresh, &rotated.header).is_ok());
}

#[test]
fn the_resume_key_must_be_32_bytes() {
    let s = Session::create(PASS, P, NOW).unwrap();
    assert!(s.seal_resume(&[1u8; 16]).is_err());
}
