#![forbid(unsafe_code)]

use core::fmt;

/// Every error message is a `&'static str`, so no error can ever carry secret
/// material out of the core — by construction, not by discipline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    /// The passphrase did not unwrap the vault key.
    WrongPassphrase,
    /// An AEAD tag failed: tampered, substituted, rolled back, or wrong key.
    AuthenticationFailed,
    /// Stored KDF parameters are below the pinned floor (Part II §3).
    KdfBelowFloor,
    /// Stored KDF parameters exceed the sanity ceiling (resource-exhaustion guard).
    KdfAboveCeiling,
    /// Passphrase fails the minimum policy.
    WeakPassphrase,
    /// Input bytes are not a valid, canonical encoding.
    Malformed(&'static str),
    /// Format or cipher version this build does not understand.
    UnsupportedVersion,
    /// The OS CSPRNG failed. Always fatal; never fall back.
    Random,
    /// Caller-supplied input violates a limit.
    InvalidInput(&'static str),
    /// No such record.
    NotFound,
    /// A sync integrity check failed (Part IV §3). The payload names the check —
    /// V1..V11, F1..F3 — because "sync failed" is not an actionable thing to show
    /// someone whose vault may be under attack.
    IntegrityFailed(&'static str),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassphrase => f.write_str("wrong passphrase"),
            Self::AuthenticationFailed => f.write_str("integrity check failed"),
            Self::KdfBelowFloor => f.write_str("vault key-derivation settings are below the safe minimum"),
            Self::KdfAboveCeiling => f.write_str("vault key-derivation settings are out of range"),
            Self::WeakPassphrase => f.write_str("passphrase must be at least 12 characters"),
            Self::Malformed(what) => write!(f, "malformed data: {what}"),
            Self::UnsupportedVersion => f.write_str("unsupported format version"),
            Self::Random => f.write_str("secure random number generator unavailable"),
            Self::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Self::NotFound => f.write_str("record not found"),
            Self::IntegrityFailed(check) => write!(f, "vault integrity check {check} failed"),
        }
    }
}

impl std::error::Error for VaultError {}

pub type Result<T> = core::result::Result<T, VaultError>;
