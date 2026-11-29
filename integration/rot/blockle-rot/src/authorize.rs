//! The combined boot decision, and the confirm-then-advance path.
//!
//! # The sequence
//!
//! ```text
//!   read OTP header            fixed patterns, double-read       -> Policy
//!   read key slot              double-read, state + lock checks  -> SlotRecord
//!   hash flash key, compare    fi::checked_bytes_eq              -> verdict A
//!   read security counter      double-read, cross-checked        -> CounterReading
//!   compare image vs device    checked_counter_ge                -> verdict B
//!   verify image signature     caller's closure, pqverify        -> verdict C
//!   combine A, B, C            verdict::unanimous                -> verdict D
//!   commit on D                fi::commit_on_accept              -> Commitment
//!   take with D                fi::Commitment::take              -> entry point
//! ```
//!
//! Every arrow produces **data**. There is no `if` anywhere in that column that
//! authorises anything, and that is the design: the rollback check is complete
//! before the signature's result is acted on, because *nothing* is acted on
//! until the last two lines, which are the verifier core's hardened commit
//! gate.
//!
//! # Why not simply check the counter first and return early
//!
//! Returning early on a rollback is correct and this crate does it as a cheap
//! pre-screen — see [`prescreen_rollback`]. What it cannot be is the *only*
//! check, for two reasons:
//!
//! * An early return is a branch. One branch, on one bit, at a fixed offset
//!   from reset, on a device the attacker is holding. Skipping it is the
//!   cheapest glitch in the whole sequence, and if it is the only thing
//!   enforcing anti-rollback then skipping it is a complete bypass.
//! * The image's counter is attacker-controlled until the signature has
//!   verified. A pre-screen can therefore only ever **reject**: a value it
//!   accepts means nothing yet. `pqverify::fi::claimed_hss_leaf_index`'s
//!   documentation makes the same point about leaf indices — "reject on it,
//!   never accept on it".
//!
//! So the pre-screen saves the tens of millions of instructions an LMS
//! verification costs on an image that will be refused anyway, and the
//! authoritative check is the verdict that goes into the combination.
//!
//! # What a caller must still get right
//!
//! Two things, neither of which this crate can check:
//!
//! 1. **The image's security counter must be inside the signed region.** See
//!    [`crate::SignedCounter`].
//! 2. **The signature closure must verify over the same bytes the counter came
//!    from.** If the closure verifies a header and the counter was read from a
//!    trailer, the two checks are about different objects.

use pqverify::fi::{self, Commitment, FaultEntropy, VerifyVerdict};

use crate::anchor::{AnchoredKey, KeyAnchors, RootKeyRecord};
use crate::counter::{
    check_rollback, CounterPolicy, RollbackCheck, SecurityCounter, SecurityCounterWrite,
    SignedCounter,
};
use crate::layout::Policy;
use crate::otp::BackendClass;
use crate::verdict;
use crate::RotError;

/// What the device decided, and on what evidence.
///
/// Returned inside a [`Commitment`], so holding one of these is not the same as
/// being authorised: the commitment has to be taken with the same verdict
/// before anything can act on it.
#[derive(Debug, Clone, Copy)]
pub struct BootAuthorization {
    backend_class: BackendClass,
    slot: u32,
    device_counter: u32,
    image_counter: u32,
    counter_anomaly: bool,
    remaining_advances: Option<u32>,
    slot_locked: Option<bool>,
}

impl BootAuthorization {
    /// What kind of thing answered the reads.
    ///
    /// [`BackendClass::SoftwareMock`] here means **this boot was authorised
    /// against a software mock and has no root of trust.** A product's boot log
    /// should print it, and a product's release test should fail on it. It is
    /// carried through to this struct rather than left in a type parameter so
    /// that checking is a field access and not a build-configuration audit.
    #[must_use]
    pub const fn backend_class(self) -> BackendClass {
        self.backend_class
    }

    /// Whether the anchor this boot was authorised against can be a trust
    /// anchor at all.
    #[must_use]
    pub const fn is_trust_anchor(self) -> bool {
        self.backend_class.is_trust_anchor()
    }

    /// Which key slot verified the image.
    #[must_use]
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// The device's rollback floor at the time of the check.
    #[must_use]
    pub const fn device_counter(self) -> u32 {
        self.device_counter
    }

    /// The image's counter — the value [`crate::confirm_and_advance`] would
    /// raise the floor to.
    #[must_use]
    pub const fn image_counter(self) -> u32 {
        self.image_counter
    }

    /// Whether the stored counter encoding was damaged. See
    /// [`crate::thermometer`].
    #[must_use]
    pub const fn counter_anomaly(self) -> bool {
        self.counter_anomaly
    }

    /// Advances the counter hardware has left, where known.
    #[must_use]
    pub const fn remaining_advances(self) -> Option<u32> {
        self.remaining_advances
    }

    /// Whether the key slot is locked, where the backend can tell.
    #[must_use]
    pub const fn slot_locked(self) -> Option<bool> {
        self.slot_locked
    }
}

/// An authorisation that still has to be taken.
///
/// Wraps `pqverify::fi`'s [`Commitment`] together with a **second copy of the
/// verdict**, which is the point of the type. `Commitment::take` re-validates
/// the verdict it is handed, so handing it `commitment.verdict()` — the copy
/// the commitment already holds — checks a value against itself and buys
/// nothing. Keeping the caller's copy in a separate field means `take` compares
/// two independently stored copies, which is the arrangement `fi` is built for.
///
/// `#[must_use]`, because a commitment that is constructed and dropped is a
/// boot that was authorised and then not performed — harmless, but almost
/// certainly a mistake at the call site.
#[must_use = "an authorisation does nothing until it is taken"]
#[derive(Debug)]
pub struct BootCommitment<R> {
    commitment: Commitment<(R, BootAuthorization)>,
    verdict: VerifyVerdict,
}

impl<R> BootCommitment<R> {
    /// Take the authorisation, re-checking the verdict a third time.
    ///
    /// # Errors
    ///
    /// [`RotError::Fault`], and only that. By the time a `BootCommitment`
    /// exists the combined verdict has already accepted twice, so a failure
    /// here means the verdict changed between the decision and this call —
    /// another core, a DMA engine, a debug probe. It is never a rejected image.
    /// (`fi`'s module documentation is explicit that this re-check does **not**
    /// defend against a RAM glitch on a value the compiler owns; it defends
    /// against corruption the optimiser cannot see through.)
    pub fn take(self) -> Result<(R, BootAuthorization), RotError> {
        self.commitment
            .take(self.verdict)
            .map_err(|_| RotError::Fault)
    }

    /// The combined verdict, for a log line. Reading it authorises nothing.
    pub const fn verdict(&self) -> VerifyVerdict {
        self.verdict
    }
}

/// A rollback pre-screen, before spending cycles on a signature.
///
/// Reads the device counter and compares. Returns `Ok(())` if the image is
/// **not** older, which means nothing yet: the image's counter is
/// attacker-controlled until the signature has verified, so this is a filter
/// and not a check. The authoritative comparison is the verdict
/// [`authorize_boot`] combines.
///
/// Worth calling because an LMS verification is tens of millions of
/// instructions (`bench/RESULTS.md` has the measured counts per target) and a
/// rollback attempt costs none of them if it is refused first.
///
/// # Errors
///
/// [`RotError::Rollback`] if the image is older, [`RotError::Fault`] if the
/// check could not be trusted, plus whatever the backend returns.
pub fn prescreen_rollback<C>(
    counter: &C,
    image_counter: SignedCounter,
    policy: CounterPolicy,
    entropy: &mut dyn FaultEntropy,
) -> Result<(), RotError>
where
    C: SecurityCounter + ?Sized,
{
    check_rollback(counter, image_counter, policy, entropy)?.to_result()
}

/// What [`authorize_boot`] needs to know about the image.
#[derive(Debug, Clone, Copy)]
pub struct BootRequest<'a> {
    /// Which key slot the image claims signed it.
    ///
    /// Attacker-controlled if it comes from an unsigned header field, which is
    /// why it is bounds-checked and why a slot that is empty, revoked or
    /// malformed is an error. The worst an attacker can do by changing it is
    /// point the device at a slot whose key did not sign the image, which fails
    /// the signature check.
    pub slot: u32,

    /// The image's security counter, from the region the signature covers.
    pub image_counter: SignedCounter,

    /// The root public key as it sits in flash.
    pub root_key: RootKeyRecord<'a>,

    /// Which comparison to apply. [`CounterPolicy::BootAtLeast`] for a boot.
    pub counter_policy: CounterPolicy,
}

/// Check the anchor, check the counter, verify the signature, and combine the
/// three into one authorisation.
///
/// `verify_signature` is handed the [`AnchoredKey`] and must return a verdict
/// for the image. The natural implementation is
/// `fi::verify_lms_redundant(..)`, which already returns a
/// [`VerifyVerdict`]; a caller using the plain `lms::verify` should convert
/// with `fi::verdict_from_bool` and read that function's documentation about
/// what a single `bool` from a verifier does and does not give them.
///
/// `on_accept` computes the thing being authorised — an entry point, a region
/// descriptor — and is run inside `fi::commit_on_accept`. It must be something
/// that can be thrown away: the commit gate can detect a fault after the fact
/// but cannot undo anything, so the irreversible step (the jump) belongs after
/// [`Commitment::take`] returns, not inside this closure. That is `fi`'s rule
/// and it is restated here because this is the function most callers will use.
///
/// ## The order of the three checks
///
/// Anchor, then counter, then signature. The first two are cheap reads and
/// comparisons; the third is the expensive one. More importantly, the signature
/// cannot be verified without the key the anchor check validates, so the
/// sequencing is enforced by the data flow rather than by a comment: the
/// closure's only argument is the [`AnchoredKey`].
///
/// ## What is combined, and what happens on disagreement
///
/// [`verdict::unanimous`] over the three verdicts. All three accept is an
/// accept. Any one of them rejecting cleanly is a reject. Anything else — a
/// corrupted verdict, a comparison that faulted, two verdicts that are not
/// legal encodings — is a fault, and a fault denies. There is no combination of
/// three verdicts that authorises a boot without all three having been computed
/// and all three having accepted.
///
/// # Errors
///
/// * [`RotError::NotProvisioned`], [`RotError::Revoked`],
///   [`RotError::Malformed`], [`RotError::Locked`] from the anchor check;
/// * [`RotError::CounterReserved`] from the counter read;
/// * [`RotError::Rollback`] if the image is older than the device's floor;
/// * [`RotError::AnchorMismatch`] if the flash key is not the provisioned one;
/// * [`RotError::SignatureRejected`] if the signature verdict rejects;
/// * [`RotError::Fault`] if any redundant check disagreed.
///
/// The three verdict-derived errors are distinguished by re-classifying the
/// individual verdicts **after** the combination has already denied, so the
/// attribution is for the log and plays no part in the decision.
pub fn authorize_boot<A, C, R, F, G>(
    anchors: &A,
    counter: &C,
    request: &BootRequest<'_>,
    policy: Policy,
    entropy: &mut dyn FaultEntropy,
    verify_signature: F,
    on_accept: G,
) -> Result<BootCommitment<R>, RotError>
where
    A: KeyAnchors + ?Sized,
    C: SecurityCounter + ?Sized,
    F: FnOnce(&AnchoredKey<'_>) -> VerifyVerdict,
    G: FnOnce() -> R,
{
    // 1. The anchor. An error here means the slot cannot be used at all, which
    //    is not something a verdict can express.
    let anchored =
        crate::anchor::verify_root_key(anchors, request.slot, request.root_key, policy, entropy)?;

    // 2. The counter. Read and compared *before* the signature is verified,
    //    and the result kept as data.
    let rollback = check_rollback(
        counter,
        request.image_counter,
        request.counter_policy,
        entropy,
    )?;

    // 3. The signature, over the key the anchor check validated.
    let signature = verify_signature(&anchored);

    // 4. The combination. Three verdicts in, one out, with no accept
    //    fall-through and an empty-input guard that faults.
    let combined = verdict::unanimous(&[anchored.verdict(), rollback.verdict(), signature]);

    let authorization = BootAuthorization {
        // The runtime answer, not the associated constant: a backend reached
        // over the C ABI carries its class in a struct field, and a port that
        // does not set it reports the conservative value. See
        // `OtpBackend::class`.
        backend_class: anchors.class(),
        slot: request.slot,
        device_counter: rollback.device_counter(),
        image_counter: rollback.image_counter(),
        counter_anomaly: rollback.anomaly(),
        remaining_advances: rollback.remaining_advances(),
        slot_locked: anchored.locked(),
    };

    // 5. The commit gate. `commit_on_accept` jitters, classifies (which itself
    //    requires both of `fi`'s accept predicates), re-checks before and after
    //    running the closure, and hands back a `Commitment` that checks a third
    //    time on `take`.
    match fi::commit_on_accept(combined, entropy, || (on_accept(), authorization)) {
        Ok(commitment) => Ok(BootCommitment {
            commitment,
            verdict: combined,
        }),
        // The combination denied. Work out which input said no, for the log
        // only — the decision has already been made and this cannot change it.
        Err(_) => Err(attribute(&anchored, &rollback, signature, combined)),
    }
}

/// Which of the three inputs to blame, for a log line.
///
/// Called only after the combined verdict has already failed the commit gate.
/// The order is deliberate: a fault anywhere outranks every policy rejection,
/// because "something interfered with this decision" is the more serious report
/// and must not be filed as "the customer tried to install an old version".
fn attribute(
    anchored: &AnchoredKey<'_>,
    rollback: &RollbackCheck,
    signature: VerifyVerdict,
    combined: VerifyVerdict,
) -> RotError {
    use fi::Verdict3;

    let states = [
        anchored.verdict().classify(),
        rollback.verdict().classify(),
        signature.classify(),
        combined.classify(),
    ];
    if states.contains(&Verdict3::Fault) {
        return RotError::Fault;
    }

    // Exactly one of the three should be a reject at this point. If more than
    // one is, the first in this order is reported; the order puts the
    // provisioning failure first because it is the one that says the device's
    // chain of trust is wrong rather than the image being wrong.
    if anchored.verdict().classify() == Verdict3::Reject {
        return RotError::AnchorMismatch;
    }
    if rollback.verdict().classify() == Verdict3::Reject {
        return RotError::Rollback;
    }
    if signature.classify() == Verdict3::Reject {
        return RotError::SignatureRejected;
    }

    // Every input accepted and the combination still denied. That is either a
    // fault the classification above did not see or a bug in `unanimous`, and
    // in both cases the honest report is a fault.
    RotError::Fault
}

/// What [`confirm_and_advance`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvanceOutcome {
    /// The counter was raised. Carries the new value.
    Advanced(u32),
    /// The counter was already at or above the image's value. Nothing was
    /// programmed, and that is a success: the confirm path is idempotent
    /// because it runs after a reboot and will be run twice by somebody.
    AlreadyCurrent(u32),
}

/// Raise the device's rollback floor to the running image's counter, after the
/// image has confirmed itself.
///
/// # Call this from the application, not the bootloader
///
/// The whole value of a security counter is that it is raised **only** once an
/// image is known to work. Raising it in the bootloader, immediately after a
/// successful verification, means a new image that boots and then fails — a bad
/// radio stack, a watchdog loop, a peripheral that is not populated on this
/// board revision — has permanently blocked every older image including the one
/// that worked. The device is a brick with an impeccable security posture.
///
/// So the only shape this crate supports is: the new image runs, satisfies a
/// product-specific criterion ("the radio associated", "the sensor reported",
/// "the operator pressed confirm"), and *then* calls this. What the criterion
/// is cannot be decided here, and a crate that picked one would be wrong on
/// most devices.
///
/// ## The window this leaves open
///
/// Between installing a fix and confirming it, the old image is still
/// acceptable to the device, so the rollback the fix exists to prevent is still
/// possible. That window is real and it is the price of not bricking devices.
/// Shortening it is a product decision — confirm earlier, confirm
/// automatically, confirm on the first successful network check-in — and the
/// shortest safe window is the one whose criterion the product can actually
/// evaluate.
///
/// ## Why it takes a `BootAuthorization`
///
/// The value it advances to is the one that was *checked at boot*, not a number
/// the caller supplies. An API that took a bare `u32` would let an application
/// bug or a compromised application raise the floor to an arbitrary value and
/// brick the device, and that is the one irreversible operation in this crate.
///
/// # Errors
///
/// [`RotError::Rollback`] if the authorisation's image counter is below the
/// current floor (the counter advanced between boot and confirm, which should
/// not happen and is not something to paper over), [`RotError::CounterExhausted`]
/// if the hardware cannot represent the value, [`RotError::Malformed`] if the
/// stored encoding is damaged, [`RotError::Locked`], [`RotError::Backend`].
pub fn confirm_and_advance<C>(
    counter: &mut C,
    authorization: &BootAuthorization,
    entropy: &mut dyn FaultEntropy,
) -> Result<AdvanceOutcome, RotError>
where
    C: SecurityCounterWrite + ?Sized,
{
    let current = crate::counter::read_checked(counter, entropy)?;
    let target = authorization.image_counter();

    if target < current.value() {
        return Err(RotError::Rollback);
    }
    if target == current.value() {
        return Ok(AdvanceOutcome::AlreadyCurrent(current.value()));
    }

    counter.advance(target)?;

    // Read back. A fuse that did not take is the failure this operation has to
    // detect, and the only way to detect it is to look.
    let after = crate::counter::read_checked(counter, entropy)?;
    if after.value() != target {
        return Err(RotError::Backend);
    }
    Ok(AdvanceOutcome::Advanced(target))
}
