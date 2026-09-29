//! Project Wycheproof vectors (AT-34, Part XVI §2).
//!
//! Known-answer vectors from the RFCs prove the happy path. Wycheproof exists to
//! catch the edge cases that a correct-looking implementation still gets wrong:
//! degenerate keys, all-zero nonces, oversized tags, malleable ciphertexts.
//!
//! The vectors are vendored under `tests/vectors/` rather than downloaded at test
//! time — a test that reaches the network is not reproducible, and a supply-chain
//! problem in the test corpus should be a reviewable diff.
//!
//! Source: <https://github.com/C2SP/wycheproof> `testvectors_v1/`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::Deserialize;
use sha2::Sha256;

#[derive(Deserialize)]
struct Suite<G> {
    algorithm: String,
    #[serde(rename = "testGroups")]
    groups: Vec<G>,
}

#[derive(Deserialize)]
struct AeadGroup {
    #[serde(rename = "ivSize")]
    iv_size: usize,
    #[serde(rename = "keySize")]
    key_size: usize,
    #[serde(rename = "tagSize")]
    tag_size: usize,
    tests: Vec<AeadTest>,
}

#[derive(Deserialize)]
struct AeadTest {
    #[serde(rename = "tcId")]
    tc_id: u32,
    comment: String,
    key: String,
    iv: String,
    aad: String,
    msg: String,
    ct: String,
    tag: String,
    result: String,
}

#[derive(Deserialize)]
struct HkdfGroup {
    tests: Vec<HkdfTest>,
}

#[derive(Deserialize)]
struct HkdfTest {
    #[serde(rename = "tcId")]
    tc_id: u32,
    comment: String,
    ikm: String,
    salt: String,
    info: String,
    size: usize,
    okm: String,
    result: String,
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn wycheproof_xchacha20_poly1305() {
    let raw = include_str!("vectors/xchacha20_poly1305_test.json");
    let suite: Suite<AeadGroup> = serde_json::from_str(raw).expect("parse vectors");
    assert_eq!(suite.algorithm, "XCHACHA20-POLY1305");

    let (mut run, mut skipped) = (0u32, 0u32);

    for g in &suite.groups {
        // Our construction is fixed at 256-bit keys, 192-bit nonces, 128-bit tags.
        // Vectors for other shapes describe a different primitive, not a failure.
        if g.key_size != 256 || g.iv_size != 192 || g.tag_size != 128 {
            skipped += u32::try_from(g.tests.len()).unwrap();
            continue;
        }

        for t in &g.tests {
            let key = unhex(&t.key);
            let iv = unhex(&t.iv);
            let aad = unhex(&t.aad);
            let msg = unhex(&t.msg);
            let mut ct_and_tag = unhex(&t.ct);
            ct_and_tag.extend_from_slice(&unhex(&t.tag));

            let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
            let nonce = XNonce::from_slice(&iv);
            let opened = cipher.decrypt(nonce, Payload { msg: &ct_and_tag, aad: &aad });

            match t.result.as_str() {
                "valid" => {
                    let pt = opened.unwrap_or_else(|_| {
                        panic!("tcId {} ({}) rejected a valid ciphertext", t.tc_id, t.comment)
                    });
                    assert_eq!(pt, msg, "tcId {} plaintext mismatch", t.tc_id);

                    // Encryption must reproduce the vector exactly.
                    let sealed = cipher
                        .encrypt(nonce, Payload { msg: &msg, aad: &aad })
                        .expect("encrypt");
                    assert_eq!(sealed, ct_and_tag, "tcId {} ciphertext mismatch", t.tc_id);
                }
                "invalid" => {
                    assert!(
                        opened.is_err(),
                        "tcId {} ({}) ACCEPTED an invalid ciphertext",
                        t.tc_id,
                        t.comment
                    );
                }
                other => panic!("tcId {}: unknown result {other}", t.tc_id),
            }
            run += 1;
        }
    }

    assert!(run >= 250, "only {run} XChaCha20-Poly1305 vectors ran");
    println!("XChaCha20-Poly1305: {run} vectors passed, {skipped} out-of-shape skipped");
}

#[test]
fn wycheproof_hkdf_sha256() {
    let raw = include_str!("vectors/hkdf_sha256_test.json");
    let suite: Suite<HkdfGroup> = serde_json::from_str(raw).expect("parse vectors");
    assert_eq!(suite.algorithm, "HKDF-SHA-256");

    let mut run = 0u32;
    for g in &suite.groups {
        for t in &g.tests {
            let ikm = unhex(&t.ikm);
            let salt = unhex(&t.salt);
            let info = unhex(&t.info);
            let expected = unhex(&t.okm);

            let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
            let mut okm = vec![0u8; t.size];
            let produced = hk.expand(&info, &mut okm);

            match t.result.as_str() {
                "valid" => {
                    produced.unwrap_or_else(|_| panic!("tcId {} ({}) failed", t.tc_id, t.comment));
                    assert_eq!(okm, expected, "tcId {} OKM mismatch", t.tc_id);
                }
                "invalid" => {
                    // Invalid HKDF cases are over-long outputs, which must be refused.
                    assert!(produced.is_err(), "tcId {} accepted an invalid request", t.tc_id);
                }
                other => panic!("tcId {}: unknown result {other}", t.tc_id),
            }
            run += 1;
        }
    }

    assert!(run >= 80, "only {run} HKDF vectors ran");
    println!("HKDF-SHA-256: {run} vectors passed");
}
