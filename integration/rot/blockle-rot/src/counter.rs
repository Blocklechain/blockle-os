//! The anti-rollback security counter: the interface, the fail-closed
//! comparison, and the OTP-backed implementation.
//!
//! # The problem, stated once
//!
//! **A valid old signed image is still a valid signature.** Every mitigation in
//! `pqverify` — the RFC 8554 vectors, the doubled Merkle recomputation, the
//! three-path comparison, the glitch-resistant verdict encoding — is answering
//! the question "was this image signed by the holder of the root key". Last
//! year's firmware was. So was the version with the remote-code-execution bug
//! that this year's release fixed.
//!
//! Without a monotonic counter, an attacker with physical access reflashes that
//! version, every signature check passes honestly, and the device boots a known
//! vulnerable image. No amount of verifier quality closes this: the verifier is
//! being asked the wrong question, and it is answering correctly.
//!
//! The counter is the second question. The image carries a version number in
//! its **signed** header; the device carries a floor in memory that cannot go
//! backwards; the image's number must be at least the floor. An attacker who
//! can rewrite the floor does not need to attack the signature, which is why
//! the floor lives in one-time-programmable memory and not in flash.
//!
//! # Where in the sequence this goes
//!
//! Before the signature result is acted on. Concretely, in
//! [`crate::authorize_boot`]:
//!
//! 1. the counter is read from OTP, twice, and the reads cross-checked;
//! 2. the image's claimed counter is compared against it, producing a
//!    [`VerifyVerdict`] — not a `bool`;
//! 3. the signature is verified, producing another verdict;
//! 4. the two are combined by [`crate::verdict::unanimous`], which accepts only
//!    if both accept and treats any disagreement or corruption as a fault;
//! 5. only the combined verdict can authorise anything, and it does so through
//!    `pqverify::fi::commit_on_accept`, which re-checks it twice more.
//!
//! Step 2 happens before step 3 completes, and no step before 5 can authorise
//! a boot, because until step 5 every result is **data**, not control flow.
//! That is what "checked before the signature result is acted on" has to mean
//! in a design that is also resistant to a glitch on the branch: there is no
//! `if signature_ok { if counter_ok { boot() } }` to reorder, because there is
//! no such `if` anywhere in this crate.
//!
//! # Why the image's counter must be inside the signature
//!
//! If the version field is outside the signed region, an attacker edits it to a
//! large number and the rollback check passes on an old image. The counter then
//! protects nothing while appearing to work, which is worse than its absence.
//!
//! This is an obligation on the **image format**, and no API can enforce it
//! from inside: the code here is handed a `u32` and cannot tell where it came
//! from. What this crate does instead is make the obligation impossible to
//! satisfy by accident — the value arrives as [`SignedCounter`], whose only
//! constructor is named [`SignedCounter::from_signed_region`] and whose
//! documentation is the obligation. A reviewer grepping for that name finds
//! every place the claim is made.
//!
//! # Why not the LMS leaf index
//!
//! `pqverify::fi::claimed_hss_leaf_index` reads `q`, the one-time-key index an
//! HSS signature used, and its documentation suggests refusing an index below a
//! counter as a cheap pre-verification policy. That is a useful cheap filter
//! and it is **not** a security counter, for two reasons:
//!
//! * `q` restarts at zero when the signing key is rotated, so a device that
//!   treats `q` as its floor refuses every image signed by the new key — or, if
//!   the floor is reset on rotation, accepts every old image signed by the old
//!   one.
//! * `q` advances per *signature*, not per *release*. Re-signing a build, a
//!   test signature, or a staging artefact moves it. Version policy would then
//!   be a function of how many times the signing service was used, which is not
//!   a property anybody intends to ship.
//!
//! So the security counter is an independent field in the signed header, and
//! the leaf-index filter is a separate, optional, cheaper gate in front of it.

use pqverify::fi::{FaultEntropy, VerifyVerdict};

use crate::layout::{Layout, Policy, POLICY_STRICT_COUNTER};
use crate::otp::{BackendClass, OtpBackend, Region};
use crate::thermometer;
use crate::verdict::assemble;
use crate::RotError;

/// The largest counter value this crate treats as a real version.
pub const COUNTER_MAX: u32 = u32::MAX.saturating_sub(1);

/// The smallest reserved counter value. `u32::MAX` and above — which is to say
/// `u32::MAX` — is never a version.
///
/// ## Why reserve anything
///
/// An all-ones read is what a stuck bus, an unpowered OTP controller, or a port
/// with the polarity inverted produces. If `0xFFFF_FFFF` were a legal counter
/// value, that condition would present as "this device's floor is the highest
/// possible version", the device would refuse every image including the one
/// installed on it, and the diagnostic would be a rollback rejection. Reserving
/// the value makes it [`RotError::CounterReserved`] instead, which names the
/// actual fault.
///
/// The cost is one unreachable version number out of four billion.
pub const COUNTER_RESERVED_MAX: u32 = u32::MAX;

/// Whether a value is usable as a counter.
#[must_use]
pub const fn is_usable_counter(value: u32) -> bool {
    value <= COUNTER_MAX
}

/// A counter value taken from a region covered by the image signature.
///
/// # The obligation
///
/// Constructing this type is a claim: **this number is inside the bytes the
/// signature was computed over.** If it is not — if it comes from an unsigned
/// header field, a trailer the signature skips, a filename, or a TLV outside
/// the protected region — then the rollback check is decorative, because the
/// attacker who supplied the old image also supplied the number it is being
/// judged by.
///
/// For MCUboot that means the value must come from the image's protected TLV
/// area, not from the unprotected one. `MCUBOOT.md` in this directory has the
/// specifics, including the one TLV-area distinction that decides whether this
/// whole mechanism works.
///
/// # Why a newtype rather than a comment
///
/// It cannot enforce the obligation; nothing inside this crate can see where a
/// `u32` came from. What it does is make the claim explicit at the call site
/// and greppable across a codebase, so that a reviewer auditing "is the version
/// field signed" has a finite list of places to look at instead of every
/// integer in the bootloader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedCounter(u32);

impl SignedCounter {
    /// Assert that `value` was read from a region the image signature covers.
    ///
    /// Read the type-level documentation before calling this. It is the one
    /// place in this crate where correctness depends on something the compiler
    /// cannot check.
    #[must_use]
    pub const fn from_signed_region(value: u32) -> Self {
        Self(value)
    }

    /// The value.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}

/// What a counter read produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterReading {
    value: u32,
    remaining: Option<u32>,
    anomaly: bool,
}

impl CounterReading {
    /// A reading from a backend that knows only the value — a secure element
    /// with an opaque counter, for instance.
    #[must_use]
    pub const fn plain(value: u32) -> Self {
        Self {
            value,
            remaining: None,
            anomaly: false,
        }
    }

    /// A full reading.
    #[must_use]
    pub const fn new(value: u32, remaining: Option<u32>, anomaly: bool) -> Self {
        Self {
            value,
            remaining,
            anomaly,
        }
    }

    /// The device's rollback floor.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.value
    }

    /// How many more advances the hardware can represent, where the backend
    /// knows. `None` means unknown, not unlimited.
    #[must_use]
    pub const fn remaining(self) -> Option<u32> {
        self.remaining
    }

    /// Whether the backend reported its stored encoding as damaged. See
    /// [`crate::thermometer`]; the value is still safe to compare against, and
    /// the device wants flagging.
    #[must_use]
    pub const fn anomaly(self) -> bool {
        self.anomaly
    }
}

/// Reading the device's rollback floor.
///
/// ## Why reads take `&self` and an entropy source
///
/// `&self` because the boot path must not be able to advance the counter. That
/// capability is a separate trait, [`SecurityCounterWrite`], and a bootloader
/// that is handed only a `&C` **cannot** burn a fuse no matter what it does —
/// which is a property of the types rather than a rule in a document. Advancing
/// a counter before an image has proven itself bricks the device; see
/// [`SecurityCounterWrite::advance`].
///
/// The entropy source is passed in rather than stored because several readers
/// — the counter, the key anchors, the image verifier — should draw from one
/// source, and because a trait that stores one would force each reader to own
/// a copy. It is `&mut dyn` rather than a generic so that this trait stays a
/// two-line thing to implement. The crate has no RNG of its own and will not
/// grow one: `pqverify::fi::NoEntropy` exists for the earliest boot stages and
/// documents that it supplies no timing resistance.
pub trait SecurityCounter {
    /// What is storing the counter. See [`BackendClass`]: a counter in RAM is
    /// not anti-rollback, it is a comment.
    const CLASS: BackendClass;

    /// What is storing the counter, as answered at runtime. Defaults to
    /// [`SecurityCounter::CLASS`]; see [`crate::OtpBackend::class`] for the one
    /// case that overrides it.
    fn class(&self) -> BackendClass {
        Self::CLASS
    }

    /// Read the counter.
    ///
    /// Must be repeatable: this crate reads twice and compares. A backend whose
    /// read has a side effect will be reported as a fault.
    ///
    /// # Errors
    ///
    /// [`RotError::Backend`] for a hardware failure, [`RotError::Malformed`] or
    /// [`RotError::NotProvisioned`] for a region that does not decode,
    /// [`RotError::CounterReserved`] for a value in the reserved range.
    fn read(&self, entropy: &mut dyn FaultEntropy) -> Result<CounterReading, RotError>;
}

/// Advancing the device's rollback floor. A separate capability from reading
/// it, deliberately.
pub trait SecurityCounterWrite: SecurityCounter {
    /// Raise the counter to `value`.
    ///
    /// # This is the operation that bricks devices
    ///
    /// Advance too early — in the bootloader, right after a signature check —
    /// and a new image that boots once and then fails has just made every
    /// older image unbootable, including the one that worked. The device is a
    /// brick, in the field, with a correct security posture.
    ///
    /// Advance too late, or never, and the window between installing a fix and
    /// burning the fuse is a window in which the fix can be rolled back.
    ///
    /// There is no setting of this dial that is safe in both directions, so
    /// this crate does not choose: `advance` is never called from any path in
    /// [`crate::authorize_boot`], and the only shape it supports is a **confirm**
    /// — the new image runs, proves itself by whatever product-specific
    /// criterion applies, and then calls [`crate::confirm_and_advance`]. The
    /// criterion is the product's, because "proves itself" means something
    /// different for a thermostat and for a pacemaker.
    ///
    /// # Errors
    ///
    /// [`RotError::Rollback`] if `value` is below the current counter — an
    /// advance is monotone and a backwards advance is refused, not clamped;
    /// [`RotError::CounterExhausted`] if the encoding cannot represent `value`;
    /// [`RotError::Locked`] if the field is locked; [`RotError::Backend`] for a
    /// programming failure.
    fn advance(&mut self, value: u32) -> Result<(), RotError>;
}

/// Read the counter twice and require the two reads to agree.
///
/// Returns the first reading. The second exists only to be compared, and the
/// comparison goes through `pqverify::fi::checked_bytes_eq` over the encoded
/// values rather than `==`, so a fault on the comparison itself is a fault and
/// not an accept.
///
/// `pqverify::fi::jitter` separates the two reads, so they are not a fixed
/// number of cycles apart — with `NoEntropy` that separation is absent and the
/// comparison still happens.
///
/// ## What two reads buy, and what they do not
///
/// They make a *single* disturbance of the read path detectable: a bus glitch,
/// a sense-amplifier upset, a controller that returns stale data once. They do
/// nothing against a backend that lies consistently, an attacker holding the
/// bus who answers both reads identically, or an OTP region that has genuinely
/// been reprogrammed. That is the same bargain the verifier core strikes, and
/// `pqverify::fi`'s module documentation is blunt about it: this converts a
/// single well-placed fault into a hard failure rather than making faults
/// impossible.
///
/// # Errors
///
/// [`RotError::Fault`] if the two reads disagree; [`RotError::CounterReserved`]
/// if the value is in the reserved range; whatever the backend returns.
pub fn read_checked<C>(
    counter: &C,
    entropy: &mut dyn FaultEntropy,
) -> Result<CounterReading, RotError>
where
    C: SecurityCounter + ?Sized,
{
    let first = counter.read(entropy)?;
    pqverify::fi::jitter(entropy);
    let second = counter.read(entropy)?;

    if !is_usable_counter(first.value()) || !is_usable_counter(second.value()) {
        return Err(RotError::CounterReserved);
    }

    // Compare the big-endian encodings through the hardened comparison rather
    // than with `==`. Four bytes, two independent folds, a reference pass and a
    // positional witness: the same function the signature's root comparison
    // goes through, for the same reason.
    let left = first.value().to_be_bytes();
    let right = second.value().to_be_bytes();
    match pqverify::fi::checked_bytes_eq(&left, &right).classify() {
        pqverify::fi::Verdict3::Accept => {}
        // Two different values from one immutable field, or a comparison that
        // faulted. Neither is a version problem.
        _ => return Err(RotError::Fault),
    }

    // The anomaly flag is ORed rather than taken from the first read: a backend
    // that reports damage on either read has a damaged field.
    Ok(CounterReading::new(
        first.value(),
        first.remaining(),
        first.anomaly() || second.anomaly(),
    ))
}

/// Which comparison the rollback check applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterPolicy {
    /// `image >= device`. **The boot policy.**
    ///
    /// Equality has to be accepted, or a device cannot boot the image already
    /// installed on it: the counter is raised *to* the installed image's value,
    /// so from then on they are equal. A "strictly greater" boot rule is a
    /// device that boots once.
    ///
    /// Re-flashing the same version is also not a rollback. It is the same
    /// code, with the same fixes, and refusing it buys nothing while breaking
    /// every recovery and manufacturing-rework flow.
    BootAtLeast,

    /// `image > device`. The **staging** policy, for authorising an incoming
    /// update rather than a boot.
    ///
    /// Use when the question is "should this update be installed", where
    /// accepting an equal counter means re-installing what is already there —
    /// harmless, but usually a sign something upstream is confused. Never use
    /// it for a boot decision.
    UpdateStrictlyGreater,
}

/// Compare an image's counter against the device's, fail-closed.
///
/// # Why this is not `>=`
///
/// `if image_counter >= device_counter { boot() }` is one comparison and one
/// branch, reached a fixed number of cycles after reset, on a device the
/// attacker is holding. It is a strictly easier target than the signature
/// branch next to it — it comes first, it does not depend on the image
/// contents, and the equipment to glitch it is the same equipment. A verifier
/// hardened to `pqverify::fi`'s standard whose rollback check is a plain `>=`
/// has a hardened front door and an unlocked side door.
///
/// So the comparison is built the way `fi::checked_bytes_eq` is built: two
/// representations with **opposite failure defaults**, plus a reference
/// computation, and unanimity required.
///
/// ## Representation 1 — arithmetic, accept-by-default
///
/// `image.overflowing_sub(device)`: no borrow means `image >= device`. Reads
/// "satisfied" when its flag is clear, which is also what it is if the
/// subtraction never happened. On its own, worthless under glitching.
///
/// ## Representation 2 — positional bitwise, reject-by-default
///
/// A most-significant-first scan over all 32 bit positions, latching "greater"
/// or "less" at the first difference, **and counting the positions it visited**.
/// Its answer only means anything if it visited all 32, so a skipped or
/// shortened loop cannot produce a satisfied result.
///
/// ## Representation 3 — the reference comparison
///
/// Plain `>=` on values re-read through `core::hint::black_box`, so the
/// optimiser cannot fold it into representation 1. A third instruction stream
/// whose answer must agree, which is what catches a fault that forges both
/// accumulators.
///
/// ## Assembly
///
/// Unanimity in both directions, through [`crate::verdict::assemble`]: all
/// three satisfied is an accept, all three unsatisfied is an honest rollback
/// rejection, and anything else — including representation 2 reporting an
/// incomplete scan — is `(0, 0)`, a fault. There is no input to this function
/// that accepts by accident.
///
/// ## Reserved values
///
/// A reserved value on either side returns a fault, regardless of the
/// arithmetic. [`read_checked`] catches it earlier with a better error; this is
/// the backstop for a direct call.
pub fn checked_counter_ge(image: u32, device: u32, policy: CounterPolicy) -> VerifyVerdict {
    if !is_usable_counter(image) || !is_usable_counter(device) {
        return VerifyVerdict::fault();
    }

    // The "at least" question both representations answer. For the strict
    // policy the device's floor is raised by one, which turns `>= device + 1`
    // into `> device` without a second comparison to keep in sync. `device` is
    // at most COUNTER_MAX here, so the addition cannot overflow; `checked_add`
    // because the lint is on and because a wrapped floor would be zero, the
    // most permissive value there is.
    let threshold = match policy {
        CounterPolicy::BootAtLeast => device,
        CounterPolicy::UpdateStrictlyGreater => match device.checked_add(1) {
            Some(raised) => raised,
            None => return VerifyVerdict::fault(),
        },
    };

    // --- representation 1: arithmetic, accept-by-default --------------------
    let (_, borrow) = image.overflowing_sub(threshold);
    let rep_arith_ge = !borrow;

    // --- representation 2: positional bitwise, reject-by-default ------------
    let mut greater = false;
    let mut less = false;
    let mut visited: u32 = 0;
    let mut bit: u32 = COUNTER_BITS;
    while bit > 0 {
        bit = bit.saturating_sub(1);
        let image_bit = (image >> bit) & 1;
        let threshold_bit = (threshold >> bit) & 1;
        // Latch only at the first difference; after that both flags are frozen.
        let undecided = !greater && !less;
        greater = greater || (undecided && image_bit == 1 && threshold_bit == 0);
        less = less || (undecided && image_bit == 0 && threshold_bit == 1);
        visited = visited.wrapping_add(1);
    }
    let scanned_all = visited == COUNTER_BITS;
    let rep_bitwise_ge = scanned_all && !less;
    let rep_bitwise_lt = scanned_all && less;

    // --- representation 3: the reference comparison -------------------------
    // Through a barrier, so this is a separate instruction sequence and not a
    // copy of representation 1 that the optimiser proved equivalent. This is
    // the same failure `fi::VerifyVerdict::accepts_alt` documents: LLVM deleted
    // a redundant second predicate there, and the fix was to make the second
    // one not provably implied by the first.
    let reference_ge = core::hint::black_box(image) >= core::hint::black_box(threshold);

    let satisfied = scanned_all && rep_arith_ge && rep_bitwise_ge && reference_ge;
    let rolled_back = scanned_all && !rep_arith_ge && rep_bitwise_lt && !reference_ge;

    assemble(satisfied, rolled_back && !satisfied)
}

/// Bits in a counter. The comparison scans every one of them, and the count is
/// the positional witness that it did.
pub const COUNTER_BITS: u32 = 32;

/// The result of a rollback check: the verdict, and the numbers behind it.
///
/// The numbers are carried separately from the verdict so a caller can log
/// "refused image 3 at counter 7, device floor is 9" without re-reading the
/// OTP, and so the verdict itself stays a bare redundant encoding with nothing
/// attached that a fault could use to influence it.
#[derive(Debug, Clone, Copy)]
pub struct RollbackCheck {
    verdict: VerifyVerdict,
    device: u32,
    image: u32,
    anomaly: bool,
    remaining: Option<u32>,
}

impl RollbackCheck {
    /// The verdict. Accept means the image is not older than the device's
    /// floor; reject means it is; fault means the check could not be trusted.
    pub const fn verdict(self) -> VerifyVerdict {
        self.verdict
    }

    /// The device's floor, as read from the trust anchor.
    #[must_use]
    pub const fn device_counter(self) -> u32 {
        self.device
    }

    /// The image's claimed counter.
    #[must_use]
    pub const fn image_counter(self) -> u32 {
        self.image
    }

    /// Whether the stored counter encoding was reported damaged.
    #[must_use]
    pub const fn anomaly(self) -> bool {
        self.anomaly
    }

    /// Advances the hardware has left, where known.
    #[must_use]
    pub const fn remaining_advances(self) -> Option<u32> {
        self.remaining
    }

    /// The verdict as a result.
    ///
    /// # Errors
    ///
    /// [`RotError::Rollback`] for an honest rejection, [`RotError::Fault`] for
    /// a verdict that is not one of the two legal encodings.
    pub fn to_result(self) -> Result<(), RotError> {
        crate::verdict::to_result(self.verdict, RotError::Rollback)
    }
}

/// Read the device counter and compare the image's against it.
///
/// This is the anti-rollback check as a caller uses it. The returned
/// [`RollbackCheck`] holds a verdict, not a decision: nothing has been
/// authorised, and the verdict is combined with the signature's in
/// [`crate::authorize_boot`].
///
/// # Errors
///
/// [`RotError::CounterReserved`] for a reserved value on either side,
/// [`RotError::Fault`] if the double read disagreed, plus whatever the backend
/// returns. Note that a *rollback* is not an error here — it is a reject
/// verdict inside the returned value, because an error would be a control-flow
/// decision made at the point of the check, which is exactly the branch this
/// design moves to one place at the end.
pub fn check_rollback<C>(
    counter: &C,
    image_counter: SignedCounter,
    policy: CounterPolicy,
    entropy: &mut dyn FaultEntropy,
) -> Result<RollbackCheck, RotError>
where
    C: SecurityCounter + ?Sized,
{
    if !is_usable_counter(image_counter.value()) {
        // A signing tool emitted a value outside the usable range. Refuse
        // loudly rather than comparing it: the reserved values exist to detect
        // broken hardware, and letting one through as data would blunt that.
        return Err(RotError::CounterReserved);
    }

    let reading = read_checked(counter, entropy)?;
    let verdict = checked_counter_ge(image_counter.value(), reading.value(), policy);

    Ok(RollbackCheck {
        verdict,
        device: reading.value(),
        image: image_counter.value(),
        anomaly: reading.anomaly(),
        remaining: reading.remaining(),
    })
}

// ---------------------------------------------------------------------------
// The OTP-backed counter
// ---------------------------------------------------------------------------

/// A security counter stored in a thermometer-coded OTP field.
///
/// Holds a shared reference to the backend, so a bootloader can hold one of
/// these and a [`crate::anchor::OtpAnchors`] at the same time, and so that
/// nothing reachable from the boot path can program a fuse. The writable form
/// is [`OtpCounterMut`].
#[derive(Debug)]
pub struct OtpCounter<'a, B> {
    backend: &'a B,
    layout: Layout,
    image: u32,
    strict: bool,
}

impl<'a, B: OtpBackend> OtpCounter<'a, B> {
    /// Open image `image`'s counter.
    ///
    /// `policy` comes from the OTP header — see [`crate::validate_header`] —
    /// and decides whether a damaged thermometer field is decoded
    /// conservatively or refused.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] if `image` is outside the layout or the
    /// backend is smaller than the layout needs.
    pub fn open(
        backend: &'a B,
        layout: Layout,
        image: u32,
        policy: Policy,
    ) -> Result<Self, RotError> {
        layout.check_capacity(backend.capacity())?;
        // Validates the index, and its result is discarded: the point is the
        // bounds check, so that an out-of-range image index fails here rather
        // than at the first read.
        let _ = layout.counter_offset(image)?;
        Ok(Self {
            backend,
            layout,
            image,
            strict: policy.has(POLICY_STRICT_COUNTER),
        })
    }

    fn read_field(&self, entropy: &mut dyn FaultEntropy) -> Result<CounterReading, RotError> {
        let offset = self.layout.counter_offset(self.image)?;
        let len = self.layout.counter_len();
        let Ok(len) = usize::try_from(len) else {
            return Err(RotError::BufferSize);
        };

        let mut first = [0u8; MAX_COUNTER_FIELD];
        let mut second = [0u8; MAX_COUNTER_FIELD];
        let Some(first) = first.get_mut(..len) else {
            return Err(RotError::BufferSize);
        };
        let Some(second) = second.get_mut(..len) else {
            return Err(RotError::BufferSize);
        };

        crate::otp::read_twice(self.backend, offset, first, second, entropy)?;

        let reading = if self.strict {
            thermometer::decode_strict(first)?
        } else {
            thermometer::decode_conservative(first)?
        };

        Ok(CounterReading::new(
            reading.value(),
            Some(reading.remaining()),
            reading.anomaly(),
        ))
    }
}

impl<B: OtpBackend> SecurityCounter for OtpCounter<'_, B> {
    const CLASS: BackendClass = B::CLASS;

    fn class(&self) -> BackendClass {
        self.backend.class()
    }

    fn read(&self, entropy: &mut dyn FaultEntropy) -> Result<CounterReading, RotError> {
        self.read_field(entropy)
    }
}

/// A security counter in OTP that can also be advanced.
///
/// Separate type, and the only one with the capability. Construct it in the
/// confirm path; do not construct it in the bootloader.
#[derive(Debug)]
pub struct OtpCounterMut<'a, B> {
    backend: &'a mut B,
    layout: Layout,
    image: u32,
    strict: bool,
}

impl<'a, B: OtpBackend> OtpCounterMut<'a, B> {
    /// Open image `image`'s counter for advancing.
    ///
    /// # Errors
    ///
    /// As [`OtpCounter::open`].
    pub fn open(
        backend: &'a mut B,
        layout: Layout,
        image: u32,
        policy: Policy,
    ) -> Result<Self, RotError> {
        layout.check_capacity(backend.capacity())?;
        let _ = layout.counter_offset(image)?;
        Ok(Self {
            backend,
            layout,
            image,
            strict: policy.has(POLICY_STRICT_COUNTER),
        })
    }

    /// Borrow the read-only view.
    #[must_use]
    pub fn as_read(&self) -> OtpCounter<'_, B> {
        OtpCounter {
            backend: self.backend,
            layout: self.layout,
            image: self.image,
            strict: self.strict,
        }
    }
}

impl<B: OtpBackend> SecurityCounter for OtpCounterMut<'_, B> {
    const CLASS: BackendClass = B::CLASS;

    fn class(&self) -> BackendClass {
        self.backend.class()
    }

    fn read(&self, entropy: &mut dyn FaultEntropy) -> Result<CounterReading, RotError> {
        self.as_read().read_field(entropy)
    }
}

impl<B: OtpBackend> SecurityCounterWrite for OtpCounterMut<'_, B> {
    fn advance(&mut self, value: u32) -> Result<(), RotError> {
        let offset = self.layout.counter_offset(self.image)?;
        let len = self.layout.counter_len();
        let Ok(len) = usize::try_from(len) else {
            return Err(RotError::BufferSize);
        };

        let mut current = [0u8; MAX_COUNTER_FIELD];
        let Some(current) = current.get_mut(..len) else {
            return Err(RotError::BufferSize);
        };
        self.backend.read(offset, current)?;

        let reading = if self.strict {
            thermometer::decode_strict(current)?
        } else {
            thermometer::decode_conservative(current)?
        };

        // Monotone, and refused rather than clamped. A silently clamped
        // backwards advance is a counter that reports success while doing
        // nothing, which is the kind of thing that is discovered years later.
        if value < reading.value() {
            return Err(RotError::Rollback);
        }
        if value > reading.width() {
            return Err(RotError::CounterExhausted);
        }
        if value == reading.value() {
            // Already there. Not an error — the confirm path is idempotent on
            // purpose, because it runs after a reboot and may run twice.
            return Ok(());
        }
        // A damaged field is not somewhere to add bits. The repair has to come
        // first, and it is deliberately not something this function does on its
        // own initiative: see `thermometer::repair_pattern`.
        if reading.anomaly() {
            return Err(RotError::Malformed);
        }

        let mut target = [0u8; MAX_COUNTER_FIELD];
        let Some(target) = target.get_mut(..len) else {
            return Err(RotError::BufferSize);
        };
        thermometer::encode(value, target)?;

        // The target pattern is a superset of the current one for any value at
        // or above the current, so this adds bits and clears none — which is
        // the only thing OTP can do.
        self.backend.program(Region::Counters, offset, target)
    }
}

/// Largest counter field this crate's stack buffers hold, in bytes.
///
/// [`crate::layout::MAX_COUNTER_WORDS`] words of four bytes. A fixed array
/// because there is no allocator, and the const assertion keeps the two in
/// step.
pub const MAX_COUNTER_FIELD: usize = 32;

#[allow(clippy::panic)]
const _: () = {
    assert!(MAX_COUNTER_FIELD >= 4);
    assert!(crate::layout::MAX_COUNTER_WORDS <= 8);
    // 8 words of 4 bytes.
    assert!(MAX_COUNTER_FIELD == 32);
    assert!(COUNTER_BITS == 32);
};
