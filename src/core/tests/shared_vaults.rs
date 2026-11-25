//! Shared vaults between two people's own vaults (docs/ORGANIZATIONS_PLAN.md, layer 2).
//!
//! Alice creates a shared vault and grants it to Bob; Bob opens what Alice
//! saved; Mallory, never granted, opens nothing; after Bob is removed and the
//! key rotated, Bob cannot open what is saved next, while Carol, re-granted,
//! can. All of it through the same `Session` the apps use.

use sns_vault_core::kdf::KdfParams;
use sns_vault_core::record::RecordInput;
use sns_vault_core::session::Session;

const P: KdfParams = KdfParams::FLOOR;
const NOW: u64 = 1_700_000_000_000;

fn vault(pass: &[u8]) -> Session {
    Session::create(pass, P, NOW).unwrap()
}

fn login(title: &str, password: &str) -> RecordInput {
    RecordInput {
        title: title.to_owned(),
        username: "office@example.test".to_owned(),
        password: password.to_owned(),
        url: "https://bank.example".to_owned(),
        notes: String::new(),
        tags: Vec::new(),
    }
}

#[test]
fn a_member_opens_what_another_member_shared() {
    let mut alice = vault(b"alice-test-passphrase-1");
    let mut bob = vault(b"bob-test-passphrase-22");
    let created = alice.shared_create("Accounts", NOW).unwrap();
    let saved = alice.shared_save(&created.id, None, &login("Bank", "s3cret!"), NOW).unwrap();

    let (generation, grant) = alice.shared_grant(&created.id, &bob.sharing_public_key().unwrap()).unwrap();
    bob.shared_load_key(&created.id, generation, &grant).unwrap();
    bob.shared_load_item(&created.id, &saved.id, saved.revision, generation, &saved.envelope).unwrap();

    assert_eq!(bob.shared_reveal(&created.id, &saved.id).unwrap(), "s3cret!");
    assert_eq!(bob.shared_open_name(&created.id, 1, &created.name).unwrap(), "Accounts");
    let list = bob.shared_search(&created.id, "").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].title, "Bank");
}

#[test]
fn someone_never_granted_opens_nothing() {
    let mut alice = vault(b"alice-test-passphrase-1");
    let mut mallory = vault(b"mallory-test-passphrase");
    let created = alice.shared_create("Accounts", NOW).unwrap();
    // Even with Alice's own grant in hand (the server has it), it is sealed to Alice.
    assert!(mallory.shared_load_key(&created.id, 1, &created.grant).is_err());
}

#[test]
fn edits_flow_back_and_revisions_move_forward() {
    let mut alice = vault(b"alice-test-passphrase-1");
    let mut bob = vault(b"bob-test-passphrase-22");
    let s = alice.shared_create("Accounts", NOW).unwrap();
    let first = alice.shared_save(&s.id, None, &login("Bank", "one"), NOW).unwrap();
    let (g, grant) = alice.shared_grant(&s.id, &bob.sharing_public_key().unwrap()).unwrap();
    bob.shared_load_key(&s.id, g, &grant).unwrap();
    bob.shared_load_item(&s.id, &first.id, first.revision, g, &first.envelope).unwrap();

    let edited = bob.shared_save(&s.id, Some(first.id), &login("Bank", "two"), NOW + 1).unwrap();
    assert_eq!(edited.revision, 2);
    alice.shared_load_item(&s.id, &edited.id, edited.revision, g, &edited.envelope).unwrap();
    assert_eq!(alice.shared_reveal(&s.id, &first.id).unwrap(), "two");
    // An old revision presented as the new one is refused.
    assert!(alice.shared_load_item(&s.id, &first.id, 2, g, &first.envelope).is_err());
}

#[test]
fn after_rotation_a_removed_member_cannot_open_new_items() {
    let mut alice = vault(b"alice-test-passphrase-1");
    let mut bob = vault(b"bob-test-passphrase-22");
    let mut carol = vault(b"carol-test-passphrase-3");
    let s = alice.shared_create("Accounts", NOW).unwrap();
    for who in [&mut bob, &mut carol] {
        let (g, grant) = alice.shared_grant(&s.id, &who.sharing_public_key().unwrap()).unwrap();
        who.shared_load_key(&s.id, g, &grant).unwrap();
    }

    // Bob is removed: new key generation, re-granted to Carol only.
    let (g2, _mine, resealed) = alice.shared_rotate(&s.id).unwrap();
    assert_eq!(g2, 2);
    assert!(resealed.is_empty());
    let after = alice.shared_save(&s.id, None, &login("New bank", "after-bob"), NOW + 5).unwrap();
    let (g, carol_grant) = alice.shared_grant(&s.id, &carol.sharing_public_key().unwrap()).unwrap();
    assert_eq!(g, 2);

    carol.shared_load_key(&s.id, g, &carol_grant).unwrap();
    carol.shared_load_item(&s.id, &after.id, after.revision, g, &after.envelope).unwrap();
    assert_eq!(carol.shared_reveal(&s.id, &after.id).unwrap(), "after-bob");

    // Bob still holds generation 1 only: the new item does not open.
    assert!(bob.shared_load_item(&s.id, &after.id, after.revision, g2, &after.envelope).is_err());
    // Nor does Carol's grant work for him.
    assert!(bob.shared_load_key(&s.id, g2, &carol_grant).is_err());
}

#[test]
fn rotation_reseals_existing_items_under_the_new_key() {
    let mut alice = vault(b"alice-test-passphrase-1");
    let mut carol = vault(b"carol-test-passphrase-3");
    let s = alice.shared_create("Accounts", NOW).unwrap();
    let item = alice.shared_save(&s.id, None, &login("Bank", "kept"), NOW).unwrap();
    let (g2, _, resealed) = alice.shared_rotate(&s.id).unwrap();
    assert_eq!(resealed.len(), 1);
    let (_, grant) = alice.shared_grant(&s.id, &carol.sharing_public_key().unwrap()).unwrap();
    carol.shared_load_key(&s.id, g2, &grant).unwrap();
    carol.shared_load_item(&s.id, &item.id, resealed[0].revision, g2, &resealed[0].envelope).unwrap();
    assert_eq!(carol.shared_reveal(&s.id, &item.id).unwrap(), "kept");
}

#[test]
fn the_sharing_key_survives_a_vault_key_rotation() {
    // Rotating one's own vault ("change all the locks") must not cut a person
    // off from every shared vault they belong to.
    let mut alice = vault(b"alice-test-passphrase-1");
    let before = alice.sharing_public_key().unwrap();
    let rotated = alice.rotate(b"alice-test-passphrase-1", P, NOW + 10, &[]).unwrap();
    drop(rotated);
    assert_eq!(alice.sharing_public_key().unwrap(), before);
}

#[test]
fn locking_wipes_shared_keys_and_items() {
    let mut alice = vault(b"alice-test-passphrase-1");
    let s = alice.shared_create("Accounts", NOW).unwrap();
    alice.shared_save(&s.id, None, &login("Bank", "x"), NOW).unwrap();
    alice.wipe();
    assert!(alice.shared_search(&s.id, "").is_err());
}
