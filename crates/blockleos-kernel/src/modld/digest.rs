//! SHA-256 over the module payload, for the metadata self-consistency check.
//!
//! This is **not** the trust decision — the ML-DSA signature over the body is.
//! The signed metadata records the payload's SHA-256, and the loader recomputes
//! it and compares, so a payload that was altered after signing is caught and
//! named precisely ([`ModuleError::PayloadHashMismatch`]) instead of surfacing
//! as a confusing signature failure. Because the digest lives inside the signed
//! body, it is also authenticated: the check is defence in depth, not the
//! anchor.
//!
//! [`ModuleError::PayloadHashMismatch`]: crate::modld::error::ModuleError::PayloadHashMismatch
//!
//! The implementation is the `sha2` crate with its portable software backend —
//! the same crate, version, and `force-soft` configuration the boot stub and
//! the verifier core use, so a BlockleOS build links one SHA-256 and performs no
//! runtime CPU-feature detection on the kernel target.

use sha2::{Digest, Sha256};

/// SHA-256 digest length in bytes.
pub const LEN: usize = 32;

/// Compute the SHA-256 of `bytes`.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; LEN] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut digest = [0u8; LEN];
    digest.copy_from_slice(&out);
    digest
}
