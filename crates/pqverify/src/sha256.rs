//! The crate's only hash, wrapped so the dependency has exactly one call site.
//!
//! LMS is defined over SHA-256 and nothing else, which is why the verifier core
//! has one cryptographic dependency rather than a stack of them. Keeping the
//! `sha2` types behind this wrapper means swapping in a hardware SHA engine on
//! a part that has one is a change to this file alone.

use sha2::{Digest, Sha256};

/// Length of a SHA-256 digest in bytes. RFC 8554's `n` and `m` for every
/// parameter set this crate supports.
pub const LEN: usize = 32;

/// An incremental SHA-256.
///
/// Incremental rather than one-shot on purpose: the LMOTS public-key hash
/// absorbs up to 265 chain ends, and the message hash absorbs a firmware image.
/// Neither is ever held in RAM in full.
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

    /// Absorb a big-endian `u32` — RFC 8554's `u32str()`.
    pub fn update_u32(&mut self, value: u32) {
        self.0.update(value.to_be_bytes());
    }

    /// Absorb a big-endian `u16` — RFC 8554's `u16str()`.
    pub fn update_u16(&mut self, value: u16) {
        self.0.update(value.to_be_bytes());
    }

    /// Absorb a single byte — RFC 8554's `u8str()`.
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
