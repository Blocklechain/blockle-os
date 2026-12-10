//! STM32F405 chain-of-trust wiring: the BRoT root at the OTP area, software-modelled.
//!
//! # What this module is
//!
//! Phase 2 proved the verifier boots on the real STM32F405 map. Phase 3's
//! chain-of-trust question is narrower and this module answers the
//! root-of-trust half of it: **where does a stage-0 stub read its root from,
//! and how is the in-flash key bound to it.** The answer is the
//! [`crate::layout`] `BRoT` image placed at the part's OTP area, read through
//! the double-read path, and compared against the in-flash key with
//! `pqverify::fi`'s hardened comparison — so an anchor verdict is the same kind
//! of object a signature verdict is, and [`crate::authorize_boot`] combines
//! them with no early `if`.
//!
//! This module adds **no new primitive**. It is the part-specific gluing of the
//! primitives the crate already has — [`crate::provision_header`],
//! [`crate::OtpAnchors`], [`crate::OtpCounter`], [`crate::authorize_boot`] — to
//! the STM32F405's address map and the HSS firmware key kind, expressed once so
//! a stage-0 stub and a provisioning tool cannot disagree about it. Everything
//! here is generic over [`crate::OtpBackend`]: it never names a concrete
//! backend, so it compiles for `thumbv7em-none-eabihf` unchanged and a test
//! supplies the software-modelled backend.
//!
//! # THIS IS A SOFTWARE-MODELLED ROOT, AND IT SAYS SO
//!
//! On real silicon the root lives in fuses that cannot be un-burned. Under
//! emulation there is no fuse: QEMU's `netduinoplus2` / `stm32f405_soc` model
//! has no irreversibility, no lock bits, and is not expected to back
//! [`OTP_BASE`] with a distinct OTP peripheral at all. So under emulation the
//! `BRoT` image is supplied through a [`crate::OtpBackend`] whose bytes live in
//! RAM or in a reserved flash sector — a backend whose
//! [`crate::OtpBackend::CLASS`] is [`crate::BackendClass::SoftwareMock`].
//!
//! The honesty is not a comment, it is the type system: that `SoftwareMock`
//! value propagates through [`crate::BootAuthorization::backend_class`] and into
//! the boot log, [`crate::BackendClass::is_trust_anchor`] returns `false` for
//! it, and a release test fails on seeing it. The anti-rollback *logic* — the
//! thermometer decode, the `>=` check as a fault-hardened verdict, the
//! unanimous combination — runs and is tested here. What the model cannot
//! provide is that the bits are physically one-way, and that stays
//! **needs-silicon** (see the crate `README` and `docs/phase3-boot-image.md`).
//!
//! ## The address, and the substitution rule
//!
//! The STM32F405 datasheet places the one-time-programmable area at
//! [`OTP_BASE`] = `0x1FFF_7800` (512 data bytes + 16 lock bytes). That address
//! is recorded here as the part fact it is. Whether this QEMU build backs it
//! with a readable, distinct region is a **confirm-on-first-boot** question: if
//! it does not read, the modelled region is placed in a reserved
//! write-protected flash sector and the address substitution is documented in
//! the stub, exactly as Phase 2 treats every QEMU-model constant. This module
//! is address-agnostic by construction — a [`crate::OtpBackend`] addresses from
//! offset zero — so the substitution is a backend-construction choice and does
//! not change any logic here.

use pqverify::fi::{FaultEntropy, VerifyVerdict};

use crate::anchor::anchor_digest;
use crate::layout::{Layout, Policy, POLICY_REQUIRE_SLOT_LOCK};
use crate::{
    authorize_boot, validate_header, AnchoredKey, BootCommitment, BootRequest, CounterPolicy,
    KeyAnchorsWrite, KeyKind, OtpAnchors, OtpAnchorsMut, OtpBackend, OtpCounter, OtpCounterMut,
    RootKeyRecord, RotError, SecurityCounterWrite, SignedCounter,
};

/// The STM32F405 one-time-programmable area base address (datasheet §).
///
/// 512 data bytes plus 16 lock bytes. The `BRoT` image ([`Layout::DEFAULT`],
/// 104 bytes) fits with room to spare. This is a **part fact**, not an address
/// this module reads from: a [`crate::OtpBackend`] is addressed from offset
/// zero, and whether this exact address is readable under a given QEMU build is
/// a confirm-on-first-boot question — see the module docs' substitution rule.
pub const OTP_BASE: u32 = 0x1FFF_7800;

/// Size of the STM32F405 OTP data area, in bytes.
pub const OTP_DATA_LEN: u32 = 512;

/// Number of OTP lock bytes that follow the data area.
///
/// One lock byte per 32-byte OTP block. Their physical one-way behaviour is
/// **needs-silicon**; a software-modelled backend models locking with a flag,
/// not with these bytes.
pub const OTP_LOCK_BYTES: u32 = 16;

/// Flash base of the stage-0 stub: sector 0, 16 KiB, option-byte
/// write-protected on real silicon.
///
/// The stub is the hardware anchor of the chain — the thing an attacker must
/// not be able to replace. Its write protection (WRP) is **needs-silicon**;
/// QEMU does not enforce it.
pub const STAGE0_STUB_BASE: u32 = 0x0800_0000;

/// Size of the stage-0 stub's flash sector, in bytes (16 KiB).
pub const STAGE0_STUB_LEN: u32 = 16_384;

/// Flash base of the reflashable stage-1 image: the 128 KiB sector boundary.
///
/// This is the entry point a successful authorisation hands back — the address
/// a stage-0 stub loads `MSP`/`VTOR` from before branching. Only a
/// [`BootCommitment`] that `take()` accepted reaches that branch.
pub const STAGE1_SLOT_BASE: u32 = 0x0802_0000;

/// Which independently-counted image the stage-1 slot is, for the anti-rollback
/// counter.
///
/// Image 0 of [`Layout::DEFAULT`]'s four. The other three counters exist so a
/// product can add independently-versioned images without re-provisioning; this
/// demo uses one.
pub const STAGE1_IMAGE_INDEX: u32 = 0;

/// The key scheme the STM32F405 firmware path uses: HSS (RFC 8554 §6.1).
///
/// A 60-byte HSS public key — small enough that the in-flash record is cheap to
/// hash, and the scheme the Phase 2 bring-up vectors are in. The anchor stores
/// the 32-byte **digest** of the key record regardless (see [`crate::layout`]),
/// so switching to an ML-DSA kind on a larger part is a provisioning change, not
/// a layout change.
pub const ROOT_KEY_KIND: KeyKind = KeyKind::Hss;

/// The `BRoT` layout this wiring provisions and reads: the default profile.
///
/// Two key slots (slot 1 is for rotation), four image counters, one 32-bit
/// thermometer counter word each — 104 bytes, placed at [`OTP_BASE`].
pub const BROT_LAYOUT: Layout = Layout::DEFAULT;

/// A one-line, honest description of what is answering the reads under
/// emulation.
///
/// Returned for a boot log alongside [`crate::BootAuthorization::backend_class`]
/// so a reader never has to infer the model's status.
#[must_use]
pub const fn honesty_note() -> &'static str {
    "root-of-trust is SOFTWARE-MODELLED (no fuse under emulation); not a hardware anchor"
}

/// The policy a field-provisioned STM32F405 part carries: require the key slot
/// to be locked.
///
/// [`POLICY_REQUIRE_SLOT_LOCK`] catches the most common factory escape — a part
/// programmed correctly and shipped with the lock step skipped, so the digest is
/// right and still writable. A device provisioned with this bit refuses to boot
/// against an unlocked slot. On the software model "locked" is a flag, not a
/// fuse; the enforcement *logic* is what runs here.
#[must_use]
pub fn field_policy() -> Policy {
    Policy::PERMISSIVE.with(POLICY_REQUIRE_SLOT_LOCK)
}

/// The signature verdict for an HSS-signed firmware image, as a
/// [`VerifyVerdict`].
///
/// This is the closure body a stage-0 stub hands to [`authorize_boot`]: it runs
/// `pqverify`'s HSS verification over the slot's payload and detached signature
/// and folds the `Ok`/`Err` into the crate's verdict encoding with
/// [`pqverify::fi::verdict_from_bool`], so the signature result is the same kind
/// of object the anchor and rollback verdicts are and can be combined without a
/// branch.
///
/// It introduces **no new cryptography**: it only calls the verify-only core.
#[must_use]
pub fn hss_image_verdict(
    key: RootKeyRecord<'_>,
    message: &[u8],
    signature: &[u8],
) -> VerifyVerdict {
    let accepted = pqverify::hss::verify(key.bytes(), message, signature).is_ok();
    pqverify::fi::verdict_from_bool(accepted)
}

/// Seed a backend with a provisioned `BRoT` image for the STM32F405 chain.
///
/// The factory step, modelled: program the header (magic, version, `policy`),
/// provision key `slot` with the digest of `root_key` for [`ROOT_KEY_KIND`],
/// raise image 0's rollback floor to `initial_floor`, and — if `policy` carries
/// [`POLICY_REQUIRE_SLOT_LOCK`] — lock the slot last, after everything that
/// writes it has run.
///
/// Order matters and is the crate's: the header first (so a part is recognisable
/// as provisioned), then the digest-then-status provisioning inside
/// [`crate::OtpAnchorsMut::provision`], then the counter, then the lock. On a
/// software model this all succeeds; on silicon each step can fail independently
/// and the crate's read-back-after-program checks catch a fuse that did not take.
///
/// This is a modelling convenience for bring-up and tests. A real provisioning
/// tool runs on a bench and locks with the part's lock bits; see the crate
/// `README` and `PORTING.md`.
///
/// # Errors
///
/// [`RotError::AlreadyProvisioned`] if the backend is already seeded,
/// [`RotError::CounterExhausted`] if `initial_floor` exceeds the counter width,
/// [`RotError::Unsupported`] if `policy` requires a lock the backend cannot
/// perform, plus whatever the backend returns from a read, program, or lock.
pub fn provision_brot<B: OtpBackend>(
    backend: &mut B,
    slot: u32,
    root_key: RootKeyRecord<'_>,
    initial_floor: u32,
    policy: Policy,
) -> Result<(), RotError> {
    crate::provision_header(backend, BROT_LAYOUT, policy)?;

    {
        let mut anchors = OtpAnchorsMut::open(backend, BROT_LAYOUT)?;
        let digest = anchor_digest(slot, root_key);
        anchors.provision(slot, &digest, root_key.kind())?;
    }

    {
        let mut counter = OtpCounterMut::open(backend, BROT_LAYOUT, STAGE1_IMAGE_INDEX, policy)?;
        // `advance` is idempotent at or below the current floor, so a zero
        // initial floor is a no-op rather than an error.
        counter.advance(initial_floor)?;
    }

    if policy.has(POLICY_REQUIRE_SLOT_LOCK) {
        let mut anchors = OtpAnchorsMut::open(backend, BROT_LAYOUT)?;
        anchors.lock(slot)?;
    }

    Ok(())
}

/// Read the device policy from the `BRoT` header at the OTP area.
///
/// A thin wrapper over [`validate_header`] pinned to [`BROT_LAYOUT`], so a
/// stage-0 stub names the layout in one place. The policy it returns drives both
/// the slot-lock requirement and the counter's strict-vs-conservative decode.
///
/// # Errors
///
/// [`RotError::NotProvisioned`] for an all-zero (unprovisioned) header,
/// [`RotError::Malformed`] for a wrong magic, an unimplemented layout version, a
/// non-zero reserved word, or an unknown policy flag, plus whatever the backend
/// returns.
pub fn read_policy<B>(backend: &B, entropy: &mut dyn FaultEntropy) -> Result<Policy, RotError>
where
    B: OtpBackend + ?Sized,
{
    validate_header(backend, BROT_LAYOUT, entropy)
}

/// The stage-0 anchor-and-authorise decision, wired for the STM32F405 chain.
///
/// This is the whole of what a stage-0 stub calls after it has initialised RAM
/// and opened the backend. In order:
///
/// 1. read the `BRoT` header through the double-read path, yielding the device
///    [`Policy`];
/// 2. open the read-only key anchors and image-0 counter over the same backend;
/// 3. hand everything to [`authorize_boot`], which checks the anchor (hash the
///    in-flash `root_key`, fault-hardened-compare against the slot digest),
///    checks the rollback counter, verifies the signature through
///    `verify_signature`, and combines the three verdicts unanimously with **no
///    early `if`**.
///
/// The returned [`BootCommitment`] is `#[must_use]` and authorises nothing until
/// `take()` re-checks the verdict a third time. `on_accept` computes the thing
/// being authorised — here, the stage-1 entry point [`STAGE1_SLOT_BASE`] — and
/// must be cheap and throw-away: the irreversible jump belongs after `take()`
/// returns, never inside the closure.
///
/// `backend` is borrowed shared, so the stub cannot advance the counter from
/// this path — raising the floor is the application's job through
/// [`crate::confirm_and_advance`], and the read-only borrow is how the type
/// system enforces it.
///
/// # Errors
///
/// [`RotError::NotProvisioned`], [`RotError::Malformed`], [`RotError::Revoked`],
/// [`RotError::Locked`] from the header or anchor stage;
/// [`RotError::AnchorMismatch`] if the in-flash key does not match the slot
/// digest; [`RotError::Rollback`] if the image counter is below the device
/// floor; [`RotError::SignatureRejected`] if `verify_signature` rejects;
/// [`RotError::Fault`] if any redundant check disagreed; plus whatever the
/// backend returns.
pub fn authorize_stage1<B, F, G, R>(
    backend: &B,
    slot: u32,
    image_counter: SignedCounter,
    root_key: RootKeyRecord<'_>,
    entropy: &mut dyn FaultEntropy,
    verify_signature: F,
    on_accept: G,
) -> Result<BootCommitment<R>, RotError>
where
    B: OtpBackend,
    F: FnOnce(&AnchoredKey<'_>) -> VerifyVerdict,
    G: FnOnce() -> R,
{
    let policy = validate_header(backend, BROT_LAYOUT, entropy)?;
    let anchors = OtpAnchors::open(backend, BROT_LAYOUT)?;
    let counter = OtpCounter::open(backend, BROT_LAYOUT, STAGE1_IMAGE_INDEX, policy)?;

    let request = BootRequest {
        slot,
        image_counter,
        root_key,
        // The boot comparison, never the staging one: the installed image's
        // counter equals the device floor, so `>=` has to be accepted or the
        // device cannot boot what is on it.
        counter_policy: CounterPolicy::BootAtLeast,
    };

    authorize_boot(
        &anchors,
        &counter,
        &request,
        policy,
        entropy,
        verify_signature,
        on_accept,
    )
}

// Compile-time cross-checks tying this module's constants to the layout and to
// the part's OTP capacity. A number here drifting from the layout is a build
// failure, not a silent wrong offset.
#[allow(clippy::panic)]
const _: () = {
    // The BRoT image must fit the STM32F405 OTP data area with room to spare.
    assert!(BROT_LAYOUT.total_len() <= OTP_DATA_LEN);
    // The stage-1 image this chain authorises is one of the layout's images.
    assert!(STAGE1_IMAGE_INDEX < BROT_LAYOUT.images());
    // The HSS firmware key kind is the 60-byte one the anchor binds.
    assert!(ROOT_KEY_KIND.key_len() == 60);
    // The stub lives below the stage-1 slot, and its sector does not overlap it.
    assert!(STAGE0_STUB_BASE < STAGE1_SLOT_BASE);
    assert!(STAGE0_STUB_LEN == 16_384);
};
