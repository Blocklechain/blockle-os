//! Measurement: SHA-256 over a range of bytes, and what that does and does not
//! establish.
//!
//! This is the part of the boot stub people most often describe wrongly, so the
//! vocabulary is fixed here and used consistently everywhere else in the crate:
//!
//! * A **measurement** is a digest over a defined range of bytes, taken by some
//!   piece of software, at some point in execution. That is all it is.
//! * An **attestation** is a measurement signed by a key, so that a third party
//!   can tell who computed it.
//! * A **hardware root of trust** is what makes an attestation worth anything:
//!   immutable code that runs first and measures the next stage, plus a key the
//!   measured software cannot read. A TPM, or a secure element, or mask ROM
//!   plus OTP fuses.
//!
//! This module provides the first. [`crate::attest`] provides the second. The
//! third does not exist in this build, and [`crate::attest::TRUST_STATEMENT`]
//! says so at boot in as many words. A measurement a device computes over
//! itself, with a key the device can read, is checkable — you can confirm the
//! digest matches a build you have — but it cannot detect software that was
//! already tampered with when it ran, because that software chooses what to
//! report.
//!
//! ## Streaming, not buffering
//!
//! [`digest`] feeds the hash in [`CHUNK_LEN`] pieces rather than one call. It
//! makes no difference on x86, where the image is already in RAM and a slice is
//! a slice. It matters because the same function has to work on a Cortex-M0+
//! where the image is in flash and does not fit in RAM: there, the loop body
//! becomes a flash read into a small buffer, and the only thing that changes is
//! where the chunk comes from. Writing it as one `update` call now would mean
//! rewriting it later for the target that constrains the design.

use sha2::{Digest, Sha256};

/// Length of a SHA-256 digest, in bytes.
pub const DIGEST_LEN: usize = 32;

/// How much is absorbed per hash update.
///
/// 4 KiB: large enough that the per-call overhead is irrelevant, small enough
/// to be a plausible stack buffer on a part with single-digit kilobytes of RAM
/// once this loop reads from flash instead of a slice.
pub const CHUNK_LEN: usize = 4096;

/// A digest over a known range of a known address space.
///
/// The address and length travel with the digest because a digest alone is not
/// a measurement of anything in particular. `base` is what makes it possible to
/// say *which* bytes were hashed, and both fields are signed into the
/// attestation record in [`crate::attest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measurement {
    /// Address of the first byte hashed, in the address space the hashing code
    /// was running in.
    pub base: u64,
    /// Number of bytes hashed.
    pub len: u64,
    /// SHA-256 over those bytes.
    pub digest: [u8; DIGEST_LEN],
}

/// SHA-256 over `bytes`, recorded as having come from `base`.
///
/// `base` is reported, not checked: this function cannot verify that `bytes`
/// really lives at `base`, and callers on this platform get both from the same
/// linker symbols ([`crate::x86::image`]) so that they cannot disagree.
#[must_use]
pub fn digest(base: u64, bytes: &[u8]) -> Measurement {
    let mut hasher = Sha256::new();
    for chunk in bytes.chunks(CHUNK_LEN) {
        hasher.update(chunk);
    }
    Measurement {
        base,
        len: bytes.len() as u64,
        digest: hasher.finalize().into(),
    }
}

/// SHA-256 over `bytes`, with no claim about where they came from.
///
/// Used for the digests of the public key and the signature, which are
/// summaries printed so a human can compare two runs at a glance — not
/// measurements of a memory range.
#[must_use]
pub fn digest_of(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}
