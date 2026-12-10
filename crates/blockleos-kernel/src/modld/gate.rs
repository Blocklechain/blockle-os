//! The one decision every module load routes through.
//!
//! This mirrors the `#[must_use] Authorization` discipline that `crates/boot`
//! (`VerifiedImage` gating the jump) and `crates/uefi-loader`
//! (`VerifiedImage::authorizes_handoff`) already use, applied to module loading:
//!
//! * [`authorize_module`] is the sole producer of a [`VerifiedModule`].
//! * [`VerifiedModule`] has no public constructor, no `Default`, and no
//!   `From<bool>`; the only way to obtain one is a verification that returned
//!   `Ok`.
//! * [`LoadPermission`] is `#[must_use]`, so a load flow that drops the verdict
//!   on the floor is a compile warning (denied in CI).
//! * The accept/reject outcome is folded through [`pqverify::fi`] into a
//!   fault-hardened three-state verdict; [`VerifiedModule::authorizes_load`]
//!   returns `true` only for [`Verdict3::Accept`], so a glitch or a
//!   disagreement between the two comparison paths classifies as `Fault` and is
//!   on the deny side.
//!
//! The executable-mapping step lives in [`super::loader::map_and_run`], which
//! takes a [`VerifiedModule`] **by value**. A load path that skipped
//! [`authorize_module`] has no token to pass and does not type-check — the same
//! build-time guarantee the boot stub gets from `VerifiedImage`.
//!
//! The verifier here is `pqverify`'s public ML-DSA API, consumed unmodified.
//! The trust root is the kernel's ML-DSA public key, established by the verified
//! boot chain before `kmain`. On this `x86_64-unknown-none` target RAM is not
//! the constraint, so ML-DSA — what the Blockle chain signs with — is the normal
//! configuration; the LMS reason from the microcontroller profile does not apply.
//!
//! **Honesty:** this all runs under QEMU-TCG for functional correctness only.
//! No timing, cycle, or energy figure is produced here or anywhere in this lane.
//! The demo trust root is software-modelled (see
//! [`crate::modld::container::FLAG_SOFTWARE_MODELLED_ROT`]); "verified before it
//! ran" bottoms out in firmware integrity, which is **needs-silicon**.

use pqverify::fi::{self, Verdict3, VerifyVerdict};
use pqverify::mldsa::{self, PublicKey, Tier};

use crate::modld::container::Parsed;
use crate::modld::digest;
use crate::modld::error::ModuleError;

/// The context string that binds a signature to "a BlockleOS kernel module".
///
/// Distinct from [`pqverify::mldsa::CHAIN_TX_CONTEXT`] (`b"BlklTxV1"`): a chain
/// transaction signature does **not** verify as a module and vice versa, which
/// is the whole point of a FIPS 204 context string. It is supplied at verify
/// time via [`pqverify::mldsa::verify_with_context`], so no change to `pqverify`
/// is needed to introduce it.
pub const MODULE_CONTEXT: &[u8] = b"BlosMod1";

/// `key_kind` byte values for the ML-DSA tiers, matching the container header.
pub mod key_kind {
    /// ML-DSA-44.
    pub const MLDSA_44: u8 = 3;
    /// ML-DSA-65.
    pub const MLDSA_65: u8 = 4;
    /// ML-DSA-87.
    pub const MLDSA_87: u8 = 5;
}

/// Map a container `key_kind` byte to a `pqverify` tier, or `None` if it is not
/// an ML-DSA tier code.
#[must_use]
pub const fn tier_for_key_kind(code: u8) -> Option<Tier> {
    match code {
        key_kind::MLDSA_44 => Some(Tier::MlDsa44),
        key_kind::MLDSA_65 => Some(Tier::MlDsa65),
        key_kind::MLDSA_87 => Some(Tier::MlDsa87),
        _ => None,
    }
}

/// The kernel's module trust root: the ML-DSA public key module signatures are
/// checked against, plus the anti-rollback floor.
///
/// `&'static` on purpose. A root that something later in the boot could replace
/// is not a root; on a product it is anchored by the measured-boot chain, and
/// for the PVH bring-up it is compiled in (as `crates/boot`'s
/// `DEVELOPMENT_SEED` identity and the UEFI loader's `TRUST_ROOT_PUB` are).
pub struct TrustRoot {
    public_key: &'static [u8],
    tier: Tier,
    rollback_floor: u32,
}

impl TrustRoot {
    /// Build a trust root, inferring the tier from the key length.
    ///
    /// # Errors
    ///
    /// [`ModuleError::Verify`] wrapping the `pqverify` parse error if the bytes
    /// are not a valid ML-DSA public key of a compiled-in tier. Checked at
    /// startup so a kernel with a corrupted root says so immediately.
    pub fn new(public_key: &'static [u8], rollback_floor: u32) -> Result<Self, ModuleError> {
        let key = PublicKey::parse(public_key)?;
        Ok(Self {
            public_key,
            tier: key.tier(),
            rollback_floor,
        })
    }

    /// Build a trust root pinned to a named tier (policy chooses the strength).
    ///
    /// Prefer this on a device whose policy fixes the tier: a key blob then
    /// cannot select its own strength, exactly as
    /// [`pqverify::mldsa::PublicKey::parse_as`] enforces for keys.
    ///
    /// # Errors
    ///
    /// [`ModuleError::Verify`] if the key is the wrong length for `tier` or the
    /// tier was not compiled in.
    pub fn new_with_tier(
        public_key: &'static [u8],
        tier: Tier,
        rollback_floor: u32,
    ) -> Result<Self, ModuleError> {
        let _ = PublicKey::parse_as(tier, public_key)?;
        Ok(Self {
            public_key,
            tier,
            rollback_floor,
        })
    }

    /// The raw public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.public_key
    }

    /// The tier this root verifies.
    #[must_use]
    pub const fn tier(&self) -> Tier {
        self.tier
    }

    /// The lowest anti-rollback counter the kernel will accept.
    #[must_use]
    pub const fn rollback_floor(&self) -> u32 {
        self.rollback_floor
    }
}

/// Permission to map-executable and run a module.
///
/// Not `Default`, not `From<bool>`, and not constructible outside this module
/// except by [`authorize_module`] on a verify `Ok`. `#[must_use]` so an ignored
/// verdict is a compile warning.
#[derive(Debug)]
#[must_use = "an unused module authorization is a module that was not verified"]
pub enum LoadPermission {
    /// The module's signature verified against the trust root and every
    /// post-verification check passed. Carries the proof token.
    Verified(VerifiedModule),
    /// It did not. The payload is why, for the log — not for recovering.
    Rejected(ModuleError),
}

impl LoadPermission {
    /// A short verdict word for the gate-readable log line.
    #[must_use]
    pub const fn verdict_str(&self) -> &'static str {
        match self {
            LoadPermission::Verified(_) => "VERIFIED",
            LoadPermission::Rejected(_) => "REJECTED",
        }
    }

    /// Whether this permission authorizes the load. Delegates to the
    /// fault-hardened verdict; a rejection is never authorized.
    #[must_use]
    pub fn authorizes_load(&self) -> bool {
        match self {
            LoadPermission::Verified(module) => module.authorizes_load(),
            LoadPermission::Rejected(_) => false,
        }
    }
}

/// Proof that a specific module was verified, and the fault-hardened verdict
/// that proved it.
///
/// Carries the payload length so [`super::loader::map_and_run`] can confirm the
/// image it is handed is the one that was verified, not a different one.
#[derive(Debug)]
pub struct VerifiedModule {
    payload_len: usize,
    verdict: VerifyVerdict,
}

impl VerifiedModule {
    /// Length of the payload that was verified.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Re-classify the stored verdict and authorize only on
    /// [`Verdict3::Accept`]. A `Fault` — a glitch, or the two comparison paths
    /// disagreeing — is on the deny side, the same rule `uefi-loader` applies.
    #[must_use]
    pub fn authorizes_load(&self) -> bool {
        verdict_authorizes(self.verdict)
    }

    /// The raw verdict, for a gate-readable log line only. Not a decision — use
    /// [`Self::authorizes_load`] to decide.
    #[must_use]
    pub const fn verdict(&self) -> VerifyVerdict {
        self.verdict
    }

    /// Construct a token carrying a caller-chosen verdict, for the
    /// glitched-verdict negative control only.
    ///
    /// Gated behind `modld-selftest` so a shipping kernel (built without that
    /// feature) has **no** way to build a [`VerifiedModule`] except through
    /// [`authorize_module`] on a verify `Ok`. The self-test uses it to prove
    /// that a token whose verdict was corrupted to `Fault` is denied by
    /// [`Self::authorizes_load`] and therefore refused by `map_and_run`.
    #[cfg(any(test, feature = "modld-selftest"))]
    #[must_use]
    pub fn with_injected_verdict_for_selftest(payload_len: usize, verdict: VerifyVerdict) -> Self {
        Self {
            payload_len,
            verdict,
        }
    }
}

/// The single place that turns a fault-hardened verdict into a yes/no.
///
/// Factored out so [`VerifiedModule::authorizes_load`] and the glitched-verdict
/// self-test check the exact same predicate, and so a reader can confirm by eye
/// that only [`Verdict3::Accept`] authorizes and that `Fault` is denied.
#[must_use]
pub fn verdict_authorizes(verdict: VerifyVerdict) -> bool {
    matches!(verdict.classify(), Verdict3::Accept)
}

/// Decide whether `container` may be loaded under `root`.
///
/// The one gate. Order of checks:
///
/// 1. the container's `key_kind` names an ML-DSA tier, and it matches the root's;
/// 2. the body splits into well-formed metadata and a payload of the declared
///    length (structural; a malformed unsigned blob is a cheap reject);
/// 3. the ML-DSA signature verifies over the signed body with [`MODULE_CONTEXT`]
///    — this is the trust decision, folded into a fault-hardened verdict;
/// 4. (now authenticated) the header's advisory counter equals the signed
///    counter, and the signed counter is at or above the rollback floor;
/// 5. the payload's SHA-256 matches the authenticated digest.
///
/// Only if all pass is a [`VerifiedModule`] constructed. Any failure is a
/// [`LoadPermission::Rejected`] naming why.
#[must_use]
pub fn authorize_module(root: &TrustRoot, container: &Parsed<'_>) -> LoadPermission {
    // 1. tier agreement — a module blob does not pick its own strength.
    let tier = match tier_for_key_kind(container.key_kind()) {
        Some(tier) => tier,
        None => {
            return LoadPermission::Rejected(ModuleError::UnsupportedKeyKind(container.key_kind()))
        }
    };
    if tier != root.tier() {
        return LoadPermission::Rejected(ModuleError::TierMismatch);
    }

    // 2. structural decode of the signed body.
    let image = match container.image() {
        Ok(image) => image,
        Err(error) => return LoadPermission::Rejected(error),
    };

    // 3. the trust decision.
    let key = match PublicKey::parse_as(tier, root.as_bytes()) {
        Ok(key) => key,
        Err(error) => return LoadPermission::Rejected(ModuleError::Verify(error)),
    };
    let result = mldsa::verify_with_context(
        &key,
        container.signed_bytes(),
        container.signature(),
        MODULE_CONTEXT,
    );
    let verdict = fi::verdict_from_bool(result.is_ok());
    if let Err(error) = result {
        return LoadPermission::Rejected(ModuleError::Verify(error));
    }

    // From here the body — metadata included — is authenticated.
    let meta = image.meta();

    // 4. anti-rollback, against the *signed* counter.
    if container.header_security_counter() != meta.security_counter() {
        return LoadPermission::Rejected(ModuleError::CounterHeaderMismatch);
    }
    if meta.security_counter() < root.rollback_floor() {
        return LoadPermission::Rejected(ModuleError::AntiRollback {
            floor: root.rollback_floor(),
            found: meta.security_counter(),
        });
    }

    // 5. payload self-consistency against the authenticated digest.
    let computed = digest::sha256(image.payload());
    if meta.payload_sha256() != computed.as_slice() {
        return LoadPermission::Rejected(ModuleError::PayloadHashMismatch);
    }

    LoadPermission::Verified(VerifiedModule {
        payload_len: image.payload().len(),
        verdict,
    })
}

/// The redundant, double-verify variant for the highest-assurance modules.
///
/// Routes the signature check through
/// [`pqverify::mldsa::verify_redundant_with_context`], which verifies twice with
/// a caller-entropy-derived jitter between the passes and treats a disagreement
/// as a `Fault`, not a reject. RAM is ample on this target, so this is a policy
/// choice per module, not a constraint. Every non-signature check is identical
/// to [`authorize_module`].
///
/// # Errors
///
/// Returns a [`LoadPermission::Rejected`] on any failure, exactly as
/// [`authorize_module`].
#[must_use]
pub fn authorize_module_redundant<E: fi::FaultEntropy + ?Sized>(
    root: &TrustRoot,
    container: &Parsed<'_>,
    entropy: &mut E,
) -> LoadPermission {
    let tier = match tier_for_key_kind(container.key_kind()) {
        Some(tier) => tier,
        None => {
            return LoadPermission::Rejected(ModuleError::UnsupportedKeyKind(container.key_kind()))
        }
    };
    if tier != root.tier() {
        return LoadPermission::Rejected(ModuleError::TierMismatch);
    }

    let image = match container.image() {
        Ok(image) => image,
        Err(error) => return LoadPermission::Rejected(error),
    };

    let key = match PublicKey::parse_as(tier, root.as_bytes()) {
        Ok(key) => key,
        Err(error) => return LoadPermission::Rejected(ModuleError::Verify(error)),
    };
    let result = mldsa::verify_redundant_with_context(
        &key,
        container.signed_bytes(),
        container.signature(),
        MODULE_CONTEXT,
        entropy,
    );
    let verdict = fi::verdict_from_bool(result.is_ok());
    if let Err(error) = result {
        return LoadPermission::Rejected(ModuleError::Verify(error));
    }

    let meta = image.meta();
    if container.header_security_counter() != meta.security_counter() {
        return LoadPermission::Rejected(ModuleError::CounterHeaderMismatch);
    }
    if meta.security_counter() < root.rollback_floor() {
        return LoadPermission::Rejected(ModuleError::AntiRollback {
            floor: root.rollback_floor(),
            found: meta.security_counter(),
        });
    }

    let computed = digest::sha256(image.payload());
    if meta.payload_sha256() != computed.as_slice() {
        return LoadPermission::Rejected(ModuleError::PayloadHashMismatch);
    }

    LoadPermission::Verified(VerifiedModule {
        payload_len: image.payload().len(),
        verdict,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn verdict_only_accept_authorizes() {
        assert!(verdict_authorizes(VerifyVerdict::accept()));
        assert!(!verdict_authorizes(VerifyVerdict::reject()));
        // The glitched-verdict control: a faulted verdict is denied.
        assert!(!verdict_authorizes(VerifyVerdict::fault()));
        // A single-word corruption of accept is not accept.
        let (a, b) = VerifyVerdict::accept().raw_words();
        assert!(!verdict_authorizes(VerifyVerdict::from_words(a ^ 1, b)));
    }

    #[test]
    fn injected_fault_verdict_denies_load() {
        let token = VerifiedModule::with_injected_verdict_for_selftest(128, VerifyVerdict::fault());
        assert!(!token.authorizes_load());
    }

    #[test]
    fn tier_mapping() {
        assert_eq!(tier_for_key_kind(3), Some(Tier::MlDsa44));
        assert_eq!(tier_for_key_kind(4), Some(Tier::MlDsa65));
        assert_eq!(tier_for_key_kind(5), Some(Tier::MlDsa87));
        assert_eq!(tier_for_key_kind(2), None); // HSS is not a module tier
        assert_eq!(tier_for_key_kind(0), None);
    }
}
