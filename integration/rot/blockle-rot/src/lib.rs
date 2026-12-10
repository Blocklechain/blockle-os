//! # blockle-rot — anti-rollback and root-of-trust provisioning
//!
//! A perfect signature verifier does not give you verified boot. Two things
//! defeat it, and both of them are outside the verifier:
//!
//! 1. **Rollback.** A valid *old* signed image is still a valid signature. With
//!    no monotonic counter, an attacker reflashes last year's vulnerable
//!    firmware and every cryptographic check passes honestly.
//! 2. **Provisioning.** The root public key's integrity *is* the chain of
//!    trust, and the moment it is established is a step on a production line.
//!    A key written to flash with the fuse step skipped is a key an attacker
//!    can replace.
//!
//! This crate is those two problems, as a portable interface a silicon vendor
//! can implement for their part, plus the fail-closed logic that uses it.
//!
//! The verifier itself is [`pqverify`]; this crate does not reimplement any of
//! it, and every decision here is expressed in `pqverify::fi`'s
//! glitch-resistant verdict encoding so that a rollback verdict and a signature
//! verdict are the same kind of object.
//!
//! ## The interface, in one place
//!
//! | You implement | You get |
//! |---|---|
//! | [`OtpBackend`] — five methods over byte-addressable OTP | [`OtpCounter`], [`OtpAnchors`], and both write halves |
//! | [`SecurityCounter`] + [`KeyAnchors`] directly | the same, for a secure element with no byte addressing |
//!
//! Either way the boot path is [`authorize_boot`] and the confirm path is
//! [`confirm_and_advance`]. `PORTING.md` next to this file is the step-by-step
//! version, including the first test to run and what it catches.
//!
//! ## What is stored where
//!
//! * the **hash** of the root key record in OTP, 32 bytes per slot — not the
//!   key, because 1312 bytes of ML-DSA public key does not fit the OTP regions
//!   on the parts this exists to serve;
//! * the **key** in flash, hashed and compared against the OTP digest at every
//!   boot;
//! * the **security counter** in a thermometer-coded OTP field, because a
//!   binary counter in fuses cannot count past one.
//!
//! [`layout`] has the byte map and the argument for each choice.
//!
//! ## Read capability and write capability are different types
//!
//! [`SecurityCounter`] reads; [`SecurityCounterWrite`] advances. A bootloader
//! handed only the first **cannot burn a fuse**, whatever it does, because the
//! type it holds has no method that does. Advancing a counter before an image
//! has proven itself bricks the device, so this is a property worth having in
//! the type system rather than in a comment. [`KeyAnchors`] and
//! [`KeyAnchorsWrite`] split the same way.
//!
//! ## There is a software mock, and it is not a root of trust
//!
//! [`mock::MockOtp`] makes every path here testable on a host. It is a byte
//! array in RAM: anything can write it, nothing is irreversible, it does not
//! survive a reset, and it has no glitch resistance. Its
//! [`OtpBackend::CLASS`] is [`BackendClass::SoftwareMock`] and that value
//! propagates into [`BootAuthorization::backend_class`], so a product can fail
//! a release test on seeing it. `mock`'s module documentation is the full list
//! of what it does and does not prove.
//!
//! ## Operating rules, same as the verifier core's
//!
//! * `no_std`, no `alloc`. There is no allocator on the target.
//! * No panicking paths. Every fallible step returns [`RotError`]; the lints
//!   below are denied, so a panicking construct is a build failure.
//! * Caller-provided entropy. This crate has no RNG and will not grow one.
//! * Builds for `thumbv6m-none-eabi`, `thumbv7em-none-eabihf` and
//!   `x86_64-unknown-none`, like everything else that goes on a device.
//!
//! ## What has not been measured
//!
//! No figure for this crate's code size, stack use, or boot-time cost appears
//! anywhere in it. The bench harness in the root workspace measures
//! `pqverify`; it has not been extended to this crate, so there is nothing to
//! quote and nothing is quoted. The one cost stated qualitatively — that the
//! anchor check is a single SHA-256 over a key record, which for LMS is two
//! compression blocks — is arithmetic from the record's length, not a reading,
//! and is labelled as such where it appears.
//!
//! No glitch campaign has been run against any device. What is tested is the
//! logic: the fault paths are reachable from the mock and asserted. That is a
//! claim about this code, not about silicon.

#![no_std]
#![forbid(unsafe_code)]
// The no-panic contract, mechanically enforced — the same list the verifier
// core holds itself to. Removing any of these lines is a change to this crate's
// safety story.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::missing_panics_doc,
    clippy::as_conversions
)]
#![deny(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(
    // `layout::Layout`, `counter::CounterPolicy` and friends read better than
    // `layout::Map` or `counter::Policy` at a call site that mentions several
    // of them.
    clippy::module_name_repetitions,
    // The docs name parts, standards and products — MCUboot, Cortex-M0+,
    // ML-DSA, RFC 8554 — which clippy reads as unbackticked identifiers. They
    // are prose.
    clippy::doc_markdown
)]

pub mod anchor;
pub mod authorize;
pub mod counter;
pub mod error;
pub mod layout;
pub mod otp;
pub mod stm32f405;
pub mod thermometer;
pub mod verdict;

// Compiled for the unit tests without the feature, so `cargo test` needs no
// extra flags, and behind the feature for an integration test or a host demo.
// Off by default in a production build, which is the point.
#[cfg(any(test, feature = "mock"))]
pub mod mock;

#[cfg(test)]
mod tests;

pub use anchor::{
    anchor_digest, find_root_key, provision_header, validate_header, verify_root_key, AnchoredKey,
    KeyAnchors, KeyAnchorsWrite, KeyKind, OtpAnchors, OtpAnchorsMut, RootKeyRecord, SlotRecord,
    SlotState,
};
pub use authorize::{
    authorize_boot, confirm_and_advance, prescreen_rollback, AdvanceOutcome, BootAuthorization,
    BootCommitment, BootRequest,
};
pub use counter::{
    check_rollback, checked_counter_ge, read_checked, CounterPolicy, CounterReading, OtpCounter,
    OtpCounterMut, RollbackCheck, SecurityCounter, SecurityCounterWrite, SignedCounter,
    COUNTER_MAX, COUNTER_RESERVED_MAX,
};
pub use error::RotError;
pub use layout::{Layout, Policy};
pub use otp::{BackendClass, InvertedOtp, InvertedPolarity, OtpBackend, Region};

/// The version of the OTP layout and the C ABI this build implements.
///
/// Bumped together, because a C caller linking an older header against a newer
/// library and a device provisioned under an older layout are the same class of
/// problem: two halves that disagree about where a digest is. The C side
/// reports it from `blockle_rot_abi_version()`.
pub const ABI_VERSION: u32 = 1;
