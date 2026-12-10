//! The reasons a module load can be refused.
//!
//! Coarser than it could be, for the same reason [`pqverify::Error`] is: the
//! verifier does not hand an attacker a fine-grained oracle. But a module
//! loader refuses for a few structurally different reasons — a malformed
//! container, a signature that did not verify, a replayed counter, a payload
//! that does not match its authenticated digest — and an operator reading the
//! serial log wants to tell those apart. So this is a small enum that *wraps*
//! [`pqverify::Error`] for the cryptographic case rather than collapsing into
//! it.
//!
//! None of these is an "accept". The only accept in this crate is a
//! [`crate::modld::VerifiedModule`], which is not reachable through this type.

use pqverify::Error as VerifyError;

/// Why a module was refused.
///
/// `Copy` and allocation-free so it can be returned and printed from a kernel
/// with no heap. Every variant is a refusal; there is no success variant here
/// by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleError {
    /// The `BLKIMG1` container is malformed: bad magic, unknown version, a
    /// truncated or over-long record, or a missing mandatory record. Nothing
    /// cryptographic was attempted.
    BadContainer,

    /// The header's `key_kind` byte is not one of the ML-DSA tier codes
    /// (`3` = ML-DSA-44, `4` = ML-DSA-65, `5` = ML-DSA-87). The kernel trust
    /// root is ML-DSA, so a non-ML-DSA module cannot be checked against it.
    UnsupportedKeyKind(u8),

    /// The container names an ML-DSA tier different from the one the trust root
    /// was established with. A module blob does not get to pick its own
    /// strength — the same rule [`pqverify::mldsa::PublicKey::parse_as`] holds
    /// for keys.
    TierMismatch,

    /// The `MODULE_META` block inside the signed body is malformed: bad meta
    /// magic, an unknown meta version, an over-long name, an `init` offset that
    /// falls outside the payload, or a declared `payload_len` that does not
    /// match the bytes present.
    BadMetadata,

    /// The authenticated metadata and the bytes present disagree about the
    /// payload length.
    PayloadLenMismatch,

    /// The payload's SHA-256 does not match the digest recorded in the
    /// authenticated metadata. The signature verified over the body, so this is
    /// a payload that was altered after signing in a way the self-consistency
    /// digest catches.
    PayloadHashMismatch,

    /// The module's authenticated anti-rollback counter is below the kernel's
    /// floor. A correctly signed *older* module is still refused: that is the
    /// whole point of the counter.
    ///
    /// Carries the floor and the value seen, for the log. The *irreversibility*
    /// of the floor — that it cannot be wound back by an attacker with the
    /// device — is a hardware property (burned fuses / OTP); here the floor is
    /// a kernel-held value and its irreversibility is **needs-silicon**, modelled
    /// the way `blockle-rot`'s `SoftwareMock` models it.
    AntiRollback {
        /// The lowest counter the kernel will currently accept.
        floor: u32,
        /// The counter the module declared (authenticated).
        found: u32,
    },

    /// The header's advisory counter disagrees with the authenticated counter
    /// in the signed metadata. The signed one is authoritative; a mismatch means
    /// the unsigned header was tampered with and the container is rejected.
    CounterHeaderMismatch,

    /// The verifier rejected the signature, or could not attempt it. Carries the
    /// underlying [`pqverify::Error`] — `InvalidSignature` for a bad or
    /// wrong-key signature, `BadEncoding` for a wrong-length (e.g. absent)
    /// signature, `NotCompiledIn` if this build lacks the tier.
    Verify(VerifyError),

    /// The accept/reject decision did not classify as a clean `Accept`: a
    /// single-bit glitch on the fold, or the two comparison paths disagreeing,
    /// lands here. Never a reason to run the module.
    Faulted,
}

impl ModuleError {
    /// A short, non-allocating description, safe to print from the kernel
    /// console. Deliberately terse and free of attacker-useful detail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ModuleError::BadContainer => "malformed module container",
            ModuleError::UnsupportedKeyKind(_) => "unsupported key kind",
            ModuleError::TierMismatch => "module tier does not match trust root",
            ModuleError::BadMetadata => "malformed module metadata",
            ModuleError::PayloadLenMismatch => "payload length mismatch",
            ModuleError::PayloadHashMismatch => "payload digest mismatch",
            ModuleError::AntiRollback { .. } => "anti-rollback: counter below floor",
            ModuleError::CounterHeaderMismatch => "header counter does not match signed counter",
            ModuleError::Verify(_) => "signature did not verify",
            ModuleError::Faulted => "fault-hardened verdict denied the load",
        }
    }
}

impl From<VerifyError> for ModuleError {
    fn from(error: VerifyError) -> Self {
        ModuleError::Verify(error)
    }
}

impl core::fmt::Display for ModuleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}
