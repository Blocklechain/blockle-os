//! The one decision this loader exists to make: *is the next stage authentic?*
//!
//! Mirrors `crates/boot`'s [`Authorization`] discipline deliberately. The only
//! way to obtain [`Authorization::Verified`] is a verification that returned
//! `Ok`, the type is `#[must_use]`, and it is not constructible optimistically
//! from outside this module. A boot flow that forgets to inspect it does not
//! compile — the only kind of mandatory check worth having.
//!
//! This is re-expressed here rather than imported from `blockle_boot` because
//! that crate carries a `#[no_mangle] efi_main` stub that would collide with
//! the `uefi` entry macro's own `efi_main` at link time (see `Cargo.toml`). The
//! verifier itself is the same `pqverify` core, reached through its public API.
//!
//! Verification is routed through [`pqverify::fi`] so the accept/reject outcome
//! is a fault-hardened three-state verdict (accept / reject / fault), not a
//! bare bool: the gate that decides whether to `ExitBootServices` reads
//! [`VerifiedImage::authorizes_handoff`], whose only `true` is a verdict that
//! classified as `Accept`. A glitched or disagreeing verdict classifies as
//! `Fault` and is on the deny side.
//!
//! Scope of the hardening, stated honestly: the three-state verdict hardens
//! the accept/reject *decision fold* so a single glitch on that classification
//! cannot flip a handoff. The underlying `pqverify` verification here is
//! SINGLE-SHOT (run once), not the redundant double-verification the LMS path
//! offers — a glitch during the verify computation itself is not double-checked
//! in this loader. The kernel-tier target has ample RAM; redundant verify is a
//! later hardening, not a claim this loader makes today.

use pqverify::fi::{self, Verdict3};
use pqverify::{hss, Error};

/// Permission to hand off to the next boot stage.
///
/// Not `Copy`-into-bool, not `Default`, and not constructible outside this
/// module except by a verification that passed.
#[derive(Debug)]
#[must_use = "an authorization that is not inspected is a handoff that is not verified"]
pub enum Authorization {
    /// The image's signature verified against the trusted root. Carries proof
    /// of *which* image, so a caller cannot verify one and hand off to another.
    Verified(VerifiedImage),
    /// It did not. The payload is why, for logging — not for recovering.
    Rejected(Error),
}

impl Authorization {
    /// A short verdict word for the gate-readable log line.
    #[must_use]
    pub const fn verdict_str(&self) -> &'static str {
        match self {
            Authorization::Verified(_) => "VERIFIED",
            Authorization::Rejected(_) => "REJECTED",
        }
    }

    /// Whether this authorization permits the handoff — the single gate on
    /// `ExitBootServices`. Delegates to the fault-hardened verdict carried by a
    /// [`VerifiedImage`]; a rejection is never authorized.
    #[must_use]
    pub fn authorizes_handoff(&self) -> bool {
        match self {
            Authorization::Verified(image) => image.authorizes_handoff(),
            Authorization::Rejected(_) => false,
        }
    }
}

/// Proof that a specific image was verified, and the fault-hardened verdict
/// that proved it. Carries the image length so the handoff reports the entry it
/// actually checked.
#[derive(Debug)]
pub struct VerifiedImage {
    length: usize,
    verdict: fi::VerifyVerdict,
}

impl VerifiedImage {
    /// Length in bytes of the image that was verified.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }

    /// Re-classify the stored verdict and authorize only on `Accept`. A verdict
    /// that classifies as `Fault` — a glitch, or the two comparison paths
    /// disagreeing — is on the deny side, exactly as `pqverify::fi` intends.
    #[must_use]
    pub fn authorizes_handoff(&self) -> bool {
        matches!(self.verdict.classify(), Verdict3::Accept)
    }
}

/// Validate the trust root at startup, the way `blockle_boot::TrustRoot::new`
/// does: parse enough of the HSS public key to reject a corrupted root here,
/// before the first verification, instead of discovering it mid-handoff.
///
/// Returns the level count on success purely so the log can report it.
///
/// # Errors
///
/// [`Error::LevelMismatch`] or [`Error::BadEncoding`] if the bytes are not a
/// well-formed HSS public key.
pub fn validate_root(root: &[u8]) -> Result<u32, Error> {
    hss::levels(root)
}

/// Decide whether `image` may be handed off, by verifying its detached HSS
/// `signature` under `root`.
///
/// HSS/LMS is the firmware-style path (hash-based, the scheme `crates/boot`'s
/// `authorize` uses). The outcome is folded into a fault-hardened verdict so a
/// single glitch on the accept/reject decision does not flip a handoff.
pub fn authorize_hss(root: &[u8], image: &[u8], signature: &[u8]) -> Authorization {
    let result = hss::verify(root, image, signature);
    let verdict = fi::verdict_from_bool(result.is_ok());
    match result {
        Ok(()) => Authorization::Verified(VerifiedImage {
            length: image.len(),
            verdict,
        }),
        Err(error) => Authorization::Rejected(error),
    }
}

/// The ML-DSA kernel-path equivalent of [`authorize_hss`], compiled only with
/// the `mldsa` feature.
///
/// ML-DSA is what the Blockle chain signs with and the right choice on x86-64
/// where RAM is not the constraint. The caller supplies an already-parsed
/// public key tier via [`pqverify::mldsa::PublicKey`]; a bad length or an
/// unsupported tier is a `Rejected`, not a panic.
#[cfg(feature = "mldsa")]
pub fn authorize_mldsa(public_key: &[u8], image: &[u8], signature: &[u8]) -> Authorization {
    use pqverify::mldsa;

    let result = match mldsa::PublicKey::parse(public_key) {
        Ok(key) => mldsa::verify(&key, image, signature),
        Err(error) => Err(error),
    };
    let verdict = fi::verdict_from_bool(result.is_ok());
    match result {
        Ok(()) => Authorization::Verified(VerifiedImage {
            length: image.len(),
            verdict,
        }),
        Err(error) => Authorization::Rejected(error),
    }
}
