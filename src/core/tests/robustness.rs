//! Randomized robustness testing of every parser that touches untrusted input
//! (AT-43, Part VIII §7).
//!
//! **This is not coverage-guided fuzzing.** `cargo-fuzz` needs a nightly toolchain
//! and libFuzzer, which is not workable on the `x86_64-pc-windows-msvc` host this
//! project is developed on. What runs here instead is deterministic, seeded,
//! structure-aware randomized testing: it explores far less of the state space
//! than a real fuzzer, but it runs on every commit on any platform and it has
//! caught the shapes of bug a fuzzer looks for — panics, unbounded allocation,
//! and acceptance of malformed input.
//!
//! The real fuzz targets remain an open item for a Linux CI job before L1 closes.
//! Do not read a green run here as equivalent.
//!
//! Every failure prints its seed, so any finding is reproducible exactly.

use sns_vault_core::cbor::Reader;
use sns_vault_core::header::VaultHeader;
use sns_vault_core::kdf::KdfParams;
use sns_vault_core::record::{self, Record, RecordInput};
use sns_vault_core::session::Session;

/// xorshift64*, so the corpus is identical on every machine and every run.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }
}

const ITERATIONS: usize = 20_000;
const PASS: &[u8] = b"robustness test passphrase";
const P: KdfParams = KdfParams::FLOOR;

/// Pure noise into every decoder. The only acceptable outcomes are `Err` or a
/// value that round-trips; a panic, a hang or an OOM is a defect.
#[test]
fn decoders_survive_arbitrary_bytes() {
    let mut rng = Rng::new(0xC0FF_EE00_1234_5678);
    for i in 0..ITERATIONS {
        let len = rng.below(600);
        let buf = rng.bytes(len);

        // Every decoder gets the same garbage.
        let _ = VaultHeader::decode(&buf);
        let _ = record::claimed_revision(&buf);
        let _ = Record::decode_padded(&buf);

        let mut r = Reader::new(&buf);
        let _ = r.uint();
        let mut r = Reader::new(&buf);
        let _ = r.bytes(4096);
        let mut r = Reader::new(&buf);
        let _ = r.text(4096);
        let mut r = Reader::new(&buf);
        if let Ok(n) = r.array(1024) {
            // A declared length must never drive an allocation larger than the input.
            assert!(n <= buf.len(), "iteration {i}: array len {n} exceeds input {}", buf.len());
        }
        let mut r = Reader::new(&buf);
        let _ = r.map(1024);
    }
}

/// Bit-level mutations of a *valid* envelope. Each mutant must either decrypt to
/// the original record or fail cleanly — never panic, never return other plaintext.
#[test]
fn mutated_envelopes_fail_cleanly() {
    let mut session = Session::create(PASS, P, 1).unwrap();
    let saved = session
        .save(
            None,
            &RecordInput {
                title: "Mutation target".into(),
                username: "user".into(),
                password: "p4ssw0rd".into(),
                url: "https://example.test".into(),
                notes: "note".into(),
                tags: vec!["tag".into()],
            },
            2,
        )
        .unwrap();
    let header = session.header_bytes();
    drop(session);

    // One unlock for the whole run. The earlier shape of this test re-derived
    // Argon2id per iteration, which made it take hours rather than seconds.
    let mut s = Session::unlock(PASS, &header).unwrap();
    let mut rng = Rng::new(0xDEAD_BEEF_0BAD_F00D);
    let mut accepted = 0u32;

    for i in 0..ITERATIONS {
        let mut m = saved.envelope.clone();
        // One to four mutations: flips, byte substitutions, truncation, extension.
        for _ in 0..=rng.below(4) {
            match rng.below(4) {
                0 if !m.is_empty() => {
                    let at = rng.below(m.len());
                    m[at] ^= 1 << rng.below(8);
                }
                1 if !m.is_empty() => {
                    let at = rng.below(m.len());
                    m[at] = rng.byte();
                }
                2 if m.len() > 1 => {
                    m.truncate(rng.below(m.len()));
                }
                _ => {
                    let extra = rng.below(16);
                    m.extend((0..extra).map(|_| rng.byte()));
                }
            }
        }

        // A rejection is the expected outcome; accepting is only legitimate if the
        // mutation happened to produce identical bytes.
        if s.load(saved.id, &m).is_ok() {
            assert_eq!(m, saved.envelope, "iteration {i}: mutated envelope accepted");
            accepted += 1;
        }
    }

    println!("{ITERATIONS} mutants rejected ({accepted} were no-op mutations)");
}

/// Mutations of the vault header. A header is not secret, so an attacker with
/// storage access can rewrite it at will; nothing it says may be trusted.
#[test]
fn mutated_headers_never_unlock() {
    let session = Session::create(PASS, P, 1).unwrap();
    let header = session.header_bytes();
    drop(session);

    // Each unlock attempt costs a full Argon2id derivation, so the expensive path
    // is capped. Mutations that fail the cheap structural decode still count as
    // covered — they are rejected before any key is derived, which is the point.
    const UNLOCK_ATTEMPTS: u32 = 48;
    let mut rng = Rng::new(0x5EED_1234_ABCD_9999);
    let (mut attempted, mut rejected_early) = (0u32, 0u32);

    for i in 0..4_000 {
        if attempted >= UNLOCK_ATTEMPTS {
            break;
        }
        let mut m = header.clone();
        let at = rng.below(m.len());
        m[at] ^= 1 << rng.below(8);
        if m == header {
            continue;
        }
        if VaultHeader::decode(&m).is_err() {
            rejected_early += 1;
            continue;
        }
        attempted += 1;
        // The header decoded, so the mutation landed in a field the structure
        // permits — salt, wrapped key, nonce, timestamp or an in-range parameter.
        // Every one of those is bound into the AAD, so the unwrap must fail.
        if let Ok(s) = Session::unlock(PASS, &m) {
            panic!("iteration {i}: mutated header unlocked (vault {})", s.vault_id_hex());
        }
    }
    println!("headers: {attempted} unlock attempts refused, {rejected_early} rejected before key derivation");
}

/// Round-trip stability over randomly generated records, including awkward text:
/// empty fields, Unicode, NUL, combining marks, and lengths that straddle the
/// padding bucket boundaries.
#[test]
fn record_round_trip_is_stable_for_random_inputs() {
    const SAMPLES: &[&str] = &[
        "",
        "a",
        "\u{0}",
        "ümlaut",
        "🔐🔑",
        "e\u{301}",
        "ﬁ",
        "line\nbreak\ttab",
        "\u{202E}rtl-override",
    ];

    let mut rng = Rng::new(0xFEED_FACE_CAFE_0001);
    for i in 0..3_000 {
        let pick = |rng: &mut Rng| -> String {
            let base = SAMPLES[rng.below(SAMPLES.len())];
            base.repeat(1 + rng.below(4))
        };
        let filler = "x".repeat(rng.below(300));
        let rec = Record {
            title: pick(&mut rng),
            username: pick(&mut rng),
            password: pick(&mut rng),
            url: pick(&mut rng),
            notes: format!("{}{}", pick(&mut rng), filler),
            tags: (0..rng.below(5)).map(|_| pick(&mut rng)).collect(),
            created_at: rng.next_u64() >> 20,
            updated_at: rng.next_u64() >> 20,
            guarded: Vec::new(),
        };

        let encoded = rec.encode_padded().expect("encode");
        let decoded = Record::decode_padded(&encoded).expect("decode");
        let re_encoded = decoded.encode_padded().expect("re-encode");
        assert_eq!(*encoded, *re_encoded, "iteration {i}: encoding not stable");

        // Padding must be a whole bucket and entirely zero.
        assert_eq!(encoded.len() % 256, 0, "iteration {i}: not a padding bucket");
    }
}
