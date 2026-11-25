//! SNS Vault cryptographic core.
//!
//! This crate is the security boundary. Every key — master key, KEK, VEK, every
//! subkey — exists only inside it. Callers (the web worker today, the Tauri shell
//! later) receive ciphertext envelopes to persist and individual plaintext fields
//! to render. Nothing else crosses.
//!
//! Normative reference: `SNS_VAULT_MASTER_SPECIFICATION.md`, Part II.
//! Build ladder level: L1 (see `src/docs/ROADMAP_AND_PHASES.md` §1).

// Every module holding cryptographic logic carries `#![forbid(unsafe_code)]`.
// The crate root can only `deny`, because the wasm-bindgen glue in `wasm.rs`
// expands to `unsafe` blocks and has to opt out explicitly.
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

pub mod aad;
pub mod aead;
pub mod backup;
pub mod cbor;
pub mod device;
pub mod error;
pub mod file;
pub mod generator;
pub mod guarded;
pub mod header;
pub mod identity;
pub mod kdf;
pub mod manifest;
pub mod mem_lock;
pub mod padding;
pub mod record;
pub mod recovery;
pub mod rng;
pub mod sealbox;
pub mod secret;
pub mod session;
pub mod shared;

#[cfg(target_arch = "wasm32")]
mod wasm;

pub use error::VaultError;

/// Build-ladder level this core implements. Surfaced in the UI banner.
pub const LADDER_LEVEL: u8 = 6;

/// Highest data class this build may hold. Surfaced in the UI banner,
/// which must not be dismissable below L7.
pub const DATA_CLASS: &str = "LOW";
