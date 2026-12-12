//! This crate's only hash, wrapped so the `sha2` dependency has one call site.
//!
//! RFC 6962 is defined over SHA-256 and nothing else, so — like the pqverify
//! verifier core — `translog` has exactly one cryptographic dependency. This
//! wrapper mirrors pqverify's own private `sha256` wrapper deliberately: it is
//! the SAME `sha2` crate and workspace version pqverify wraps internally, so a
//! BlockleOS build still contains one SHA-256 implementation, not two.
//!
//! The pqverify wrapper is not public (`mod sha256` in that crate), and making
//! it public would mean editing pqverify, which the phase invariant forbids;
//! duplicating the thin wrapper here is the Phase-4 kernel's precedent for a
//! consumer that needs a hash. Swapping in a hardware SHA engine on a part that
//! has one is a change to this file alone.

use sha2::{Digest, Sha256};

/// Length of a SHA-256 digest in bytes.
pub const LEN: usize = 32;

/// An incremental SHA-256.
///
/// Incremental so a large logged entry can be absorbed in fragments without
/// ever being held in RAM in full (see [`crate::leaf_hash_streaming`]).
pub struct Hasher(Sha256);

impl Hasher {
    /// Start a hash.
    #[must_use]
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    /// Absorb more bytes.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Absorb a single byte (the RFC 6962 `0x00`/`0x01` domain prefixes).
    pub fn update_u8(&mut self, value: u8) {
        self.0.update([value]);
    }

    /// Finish and return the digest.
    #[must_use]
    pub fn finish(self) -> [u8; LEN] {
        self.0.finalize().into()
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}
