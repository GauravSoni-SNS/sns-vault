//! Guarded items through a real `Session` (Part IX), and the L7 migration of
//! vaults that predate them.
//!
//! The KDF floor is used throughout for speed; every test still runs Argon2id.

use sns_vault_core::device::DeviceKeys;
use sns_vault_core::guarded::{self, Guardian, Policy, Secret};
use sns_vault_core::header::VaultHeader;
use sns_vault_core::kdf::KdfParams;
use sns_vault_core::record::RecordInput;
use sns_vault_core::session::Session;
use sns_vault_core::VaultError;
use zeroize::Zeroizing;

const P: KdfParams = KdfParams::FLOOR;
const PASS: &[u8] = b"correct-horse-battery-staple";
const NOW: u64 = 1_700_000_000_000;

fn input(title: &str, password: &str, notes: &str) -> RecordInput {
    RecordInput {
        title: title.to_owned(),
        username: "someone@example.test".to_owned(),
        password: password.to_owned(),
        url: "https://bank.example.test".to_owned(),
        notes: notes.to_owned(),
        tags: Vec::new(),
    }
}

fn guardian() -> (DeviceKeys, Guardian) {
    let d = DeviceKeys::generate().unwrap();
    let g = Guardian::new(&d.sign_public(), &d.dh_public());
    (d, g)
}

/// What a guardian hands back after a person approves: Z for this item.
fn approve(dev: &DeviceKeys, s: &Session, id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let blob = s.guarded_blob(id).unwrap().expect("guarded");
    guarded::guardian_z(dev, &blob.e_pub).unwrap()
}

#[test]
fn guarding_an_item_takes_its_secret_out_of_the_vault() {
    let (_dev, g) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &input("Chase", "correct-bank-password", "pin 4321"), NOW).unwrap();

    let guarded = s.guard(&saved.id, Policy::Any(&[g]), NOW).unwrap();
    assert_eq!(guarded.revision, saved.revision + 1);

    // The ordinary reveal path refuses, and says why, rather than returning the
    // empty string that now sits in the plain field.
    let err = s.reveal(&saved.id).unwrap_err();
    assert!(matches!(err, VaultError::InvalidInput(m) if m.contains("guarded")));

    // The item is still listed, still named — that is what a guardian displays.
    let view = s.view(&saved.id).unwrap();
    assert!(view.guarded);
    assert_eq!(view.title, "Chase");
    assert_eq!(view.notes, "", "notes leaked out of the guarded blob");

    // And the stored envelope, reopened elsewhere, holds no plaintext secret.
    let mut other = Session::unlock(PASS, &s.header_bytes()).unwrap();
    other.load(saved.id, &guarded.envelope).unwrap();
    assert!(other.reveal(&saved.id).is_err());
}

#[test]
fn a_guardian_approval_opens_it_and_the_ratchet_kills_the_approval() {
    let (dev, g) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &input("Chase", "correct-bank-password", "pin 4321"), NOW).unwrap();
    s.guard(&saved.id, Policy::Any(&[g]), NOW).unwrap();

    let z = approve(&dev, &s, &saved.id);
    let secret = s.open_guarded(&saved.id, &g.id, &z).unwrap();
    assert_eq!(secret.password.as_str(), "correct-bank-password");
    assert_eq!(secret.notes.as_str(), "pin 4321");

    // Step 7: re-wrap at once. The Z just released now opens nothing.
    s.ratchet(&saved.id, &secret, Policy::Any(&[g]), NOW).unwrap();
    assert!(s.open_guarded(&saved.id, &g.id, &z).is_err(), "a released Z survived the ratchet (AT-56)");

    // A fresh approval for the new revision works.
    let z2 = approve(&dev, &s, &saved.id);
    assert!(s.open_guarded(&saved.id, &g.id, &z2).is_ok());
}

#[test]
fn editing_a_guarded_item_keeps_its_secret_and_refuses_to_overwrite_it() {
    let (dev, g) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &input("Chase", "correct-bank-password", ""), NOW).unwrap();
    s.guard(&saved.id, Policy::Any(&[g]), NOW).unwrap();

    // Renaming is fine, and the guarded secret survives it.
    s.save(Some(saved.id), &input("Chase — personal", "", ""), NOW).unwrap();
    assert_eq!(s.view(&saved.id).unwrap().title, "Chase — personal");
    let z = approve(&dev, &s, &saved.id);
    assert_eq!(s.open_guarded(&saved.id, &g.id, &z).unwrap().password.as_str(), "correct-bank-password");

    // Setting a new password through a plain edit is refused, not silently lost.
    let err = s.save(Some(saved.id), &input("Chase", "new-password", ""), NOW).err();
    assert!(matches!(err, Some(VaultError::InvalidInput(_))));
}

#[test]
fn unguarding_returns_an_item_to_standard_tier() {
    let (dev, g) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &input("Chase", "correct-bank-password", "pin"), NOW).unwrap();
    s.guard(&saved.id, Policy::Any(&[g]), NOW).unwrap();

    let z = approve(&dev, &s, &saved.id);
    let secret = s.open_guarded(&saved.id, &g.id, &z).unwrap();
    s.unguard(&saved.id, &secret, NOW).unwrap();
    assert_eq!(s.reveal(&saved.id).unwrap(), "correct-bank-password");
    assert!(!s.view(&saved.id).unwrap().guarded);
}

/// The reason GK exists instead of mixing the VEK into the wrap: a VEK rotation
/// must not strand every guarded item.
#[test]
fn guarded_items_survive_a_vault_key_rotation() {
    let (dev, g) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &input("Chase", "correct-bank-password", ""), NOW).unwrap();
    s.guard(&saved.id, Policy::Any(&[g]), NOW).unwrap();

    let rotated = s.rotate(PASS, P, NOW, &[]).unwrap();
    let mut after = Session::unlock(PASS, &rotated.header).unwrap();
    for r in &rotated.records {
        after.load(r.id, &r.envelope).unwrap();
    }
    let z = approve(&dev, &after, &saved.id);
    assert_eq!(after.open_guarded(&saved.id, &g.id, &z).unwrap().password.as_str(), "correct-bank-password");

    // And the manifest identity carried across the rotation too.
    assert_eq!(after.identity_public(), s.identity_public());
}

/// AT-61. Every guardian is gone. The recovery key brings the items back, as
/// standard items, because a recovered vault that still needed the lost
/// guardians would be only half recovered.
#[test]
fn recovery_downgrades_guarded_items_when_every_guardian_is_lost() {
    let (_lost, g) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let rk = s.set_recovery_key().unwrap();
    let words = rk.to_words().unwrap();
    let saved = s.save(None, &input("Chase", "correct-bank-password", "pin"), NOW).unwrap();
    let guarded = s.guard(&saved.id, Policy::Any(&[g]), NOW).unwrap();
    let header = s.header_bytes();
    drop(s);

    // The guardian's device is destroyed. Only the recovery key remains.
    let recovering = Session::recover_begin(&words, &header).unwrap();
    let Ok((recovered, rotated)) =
        Session::recover_finish(recovering, b"a-brand-new-passphrase", P, NOW, &[(saved.id, guarded.envelope)], &[])
    else {
        panic!("recovery did not complete");
    };
    assert_eq!(rotated.downgraded, 1, "the guarded item was not downgraded");
    assert_eq!(recovered.reveal(&saved.id).unwrap(), "correct-bank-password");
}

#[test]
fn dual_control_through_the_session_needs_both_guardians() {
    let (a_dev, a) = guardian();
    let (b_dev, b) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &input("Firm escrow", "escrow-root-password", ""), NOW).unwrap();
    s.guard(&saved.id, Policy::Dual(&a, &b), NOW).unwrap();

    let za = approve(&a_dev, &s, &saved.id);
    let zb = approve(&b_dev, &s, &saved.id);
    assert!(s.open_guarded(&saved.id, &a.id, &za).is_err(), "one approval opened a dual-control item");
    assert_eq!(s.open_guarded_dual(&saved.id, &za, &zb).unwrap().password.as_str(), "escrow-root-password");
}

#[test]
fn a_guardian_request_for_the_wrong_item_opens_nothing() {
    let (dev, g) = guardian();
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let one = s.save(None, &input("One", "first-password", ""), NOW).unwrap();
    let two = s.save(None, &input("Two", "second-password", ""), NOW).unwrap();
    s.guard(&one.id, Policy::Any(&[g]), NOW).unwrap();
    s.guard(&two.id, Policy::Any(&[g]), NOW).unwrap();

    // An approval for item one is not an approval for item two.
    let z_one = approve(&dev, &s, &one.id);
    assert!(s.open_guarded(&two.id, &g.id, &z_one).is_err());
}

/// L7 migration. A vault from before L7 has no identity key or guard key; its
/// first unlock creates them, says the header changed, and nothing else moves.
#[test]
fn an_older_vault_gains_its_secrets_on_first_unlock() {
    let s = Session::create(PASS, P, NOW).unwrap();
    let mut header = VaultHeader::decode(&s.header_bytes()).unwrap();
    // Strip it back to the L6 shape.
    header.secrets = None;
    let l6_bytes = header.encode();
    drop(s);

    let mut upgraded = Session::unlock(PASS, &l6_bytes).unwrap();
    assert!(upgraded.take_header_dirty(), "the migration did not ask to persist the header");
    assert!(!upgraded.take_header_dirty(), "the dirty flag did not clear");

    let persisted = upgraded.header_bytes();
    let again = Session::unlock(PASS, &persisted).unwrap();
    assert_eq!(again.identity_public(), upgraded.identity_public(), "the identity changed between unlocks");
}

/// A pre-L7 manifest was signed with the VEK-derived key. After the upgrade it
/// must still verify, or every existing vault reports its own server as hostile.
#[test]
fn a_vault_still_accepts_its_own_pre_l7_manifest_signer() {
    let s = Session::create(PASS, P, NOW).unwrap();
    let keys = s.manifest_verifiers().unwrap();
    assert_eq!(keys.len(), 2);
    let legacy = sns_vault_core::manifest::manifest_key(
        &sns_vault_core::secret::SecretKey::from_slice(&[0u8; 32]).unwrap(),
        &s.vault_id(),
        1,
    )
    .unwrap();
    // The identity key is first; a random other key is not among them.
    assert_eq!(keys[0].to_bytes(), s.identity_public());
    assert!(!keys.iter().any(|k| k.to_bytes() == legacy.verifying_key().to_bytes()));
}

#[test]
fn device_names_are_sealed_for_the_roster() {
    let s = Session::create(PASS, P, NOW).unwrap();
    let sealed = s.seal_device_name("Ravi's ThinkPad").unwrap();
    assert!(!sealed.windows(5).any(|w| w == b"Think"), "a device name reached the roster in the clear");
    assert_eq!(s.open_device_name(&sealed).unwrap(), "Ravi's ThinkPad");

    let other = Session::create(PASS, P, NOW).unwrap();
    assert!(other.open_device_name(&sealed).is_err(), "another vault read this vault's device name");
}

/// Found by the L7 drill: names were keyed from the VEK, so the first rotation
/// turned every device and guardian in the roster into "unknown device" — and a
/// revoked or offline one stayed that way for good.
#[test]
fn device_names_survive_a_vault_key_rotation() {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let sealed = s.seal_device_name("Guardian one").unwrap();
    let rotated = s.rotate(PASS, P, NOW, &[]).unwrap();
    let after = Session::unlock(PASS, &rotated.header).unwrap();
    assert_eq!(after.open_device_name(&sealed).unwrap(), "Guardian one");
}

#[test]
fn guarding_with_no_guardian_is_refused() {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let saved = s.save(None, &input("x", "y", ""), NOW).unwrap();
    assert!(s.guard(&saved.id, Policy::Any(&[]), NOW).is_err());
    // And the item is left exactly as it was.
    assert_eq!(s.reveal(&saved.id).unwrap(), "y");
    let _ = Secret { password: Zeroizing::new(String::new()), notes: Zeroizing::new(String::new()) };
}

/// How a device confirms it is you (a passkey's public key, an authenticator
/// secret) is sealed beside the vault. A blob must open only under the label it
/// was written for, only in its own vault, and must survive a key rotation.
#[test]
fn local_settings_are_sealed_bound_to_their_label() {
    let mut s = Session::create(PASS, P, NOW).unwrap();
    let sealed = s.seal_local_setting("presence.totp", b"JBSWY3DPEHPK3PXP").unwrap();
    assert!(!sealed.windows(6).any(|w| w == b"JBSWY3"), "a setting was stored in the clear");
    assert_eq!(&**s.open_local_setting("presence.totp", &sealed).unwrap(), b"JBSWY3DPEHPK3PXP");

    assert!(s.open_local_setting("presence.webauthn", &sealed).is_err(), "one setting opened as another");
    let other = Session::create(PASS, P, NOW).unwrap();
    assert!(other.open_local_setting("presence.totp", &sealed).is_err(), "another vault read this setting");
    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(s.open_local_setting("presence.totp", &tampered).is_err(), "an altered setting was accepted");

    let rotated = s.rotate(PASS, P, NOW, &[]).unwrap();
    let after = Session::unlock(PASS, &rotated.header).unwrap();
    assert_eq!(&**after.open_local_setting("presence.totp", &sealed).unwrap(), b"JBSWY3DPEHPK3PXP");
}
