//! # pqverify — the BlockleOS post-quantum signature verifier core
//!
//! `pqverify` verifies post-quantum signatures on devices that have no heap, no
//! operating system, and in the smallest case about two kilobytes of RAM. It is
//! the component every later BlockleOS phase and the microcontroller
//! firmware-security product both link against.
//!
//! It **verifies only**. There is no key generation and no signing anywhere in
//! this crate, and none will be added — see [Why no signing](#why-no-signing).
//!
//! ## What is implemented
//!
//! | Module      | Scheme                                   | Status |
//! |-------------|------------------------------------------|--------|
//! | [`lms`]     | LMS, RFC 8554 / NIST SP 800-208          | implemented; verified against the RFC 8554 Appendix F vectors |
//! | [`hss`]     | HSS (hierarchical LMS), RFC 8554 §6      | implemented; verified against the RFC 8554 Appendix F vectors |
//! | [`mldsa`]   | ML-DSA, FIPS 204, via the `fips204` crate | wrapper stub, off by default, behind the `mldsa` feature |
//!
//! ## Why LMS and not only ML-DSA
//!
//! ML-DSA-44 needs a 1312-byte public key, a 2420-byte signature, and several
//! kilobytes of working RAM to verify. An ATmega328 has 2 KB of RAM in total; a
//! Cortex-M0+ often has 8 KB. For a large share of the microcontrollers in the
//! field, ML-DSA verification is not merely tight — there is no arrangement of
//! the algorithm that fits.
//!
//! LMS is hash-based. Verification needs SHA-256 and nothing else, it holds a
//! few hundred bytes of state, and the signature is consumed strictly in order,
//! so it can be read out of flash rather than buffered in RAM. That is what
//! makes a post-quantum verified boot reach 8-bit parts at all.
//!
//! Concretely, [`lms::verify`] allocates nothing, asks the caller for no
//! scratch buffer, and holds at most two SHA-256 states plus a handful of
//! 32-byte values live at once. ([`lms::verify_streaming`], the entry point
//! meant for hardware, takes those [`lms::SCRATCH_LEN`] bytes from the caller
//! instead.) Stack high-water marks and executed-instruction counts per
//! verification are measured per target in `bench/RESULTS.md` and are not
//! restated here; cycles and energy are not measured on any target, and no
//! number is published for them.
//!
//! ## Why no signing
//!
//! LMS is a *stateful* signature scheme: each one-time key may be used exactly
//! once, and reusing a leaf index leaks enough to forge. That makes signing a
//! problem of durable, monotonic state, which belongs in an HSM-backed signing
//! service — not in a bootloader and not in this crate. Verification is
//! stateless and therefore safe to put on the device. Key generation and
//! signing are explicitly out of scope.
//!
//! ## Operating rules this crate holds itself to
//!
//! * `no_std`, and no `alloc`. There is no allocator on the target.
//! * No panicking paths. A panic in a bootloader is a bricked device, and a
//!   bricked device is a return. Every fallible step returns [`Error`]. The
//!   lints below are denied, not warned, so a panicking construct is a build
//!   failure rather than a review comment.
//! * Caller-provided buffers. If a future API needs working memory larger than
//!   a few hashes, the caller supplies it; this crate never decides how much
//!   memory the device can spare.

#![no_std]
#![forbid(unsafe_code)]
// The no-panic contract, mechanically enforced. Removing any of these lines is
// a change to the crate's safety story and needs to be argued for, not done in
// passing to get a build green.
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
    // `lms::LmsParams` and friends read better than `lms::Params` at a call
    // site that also mentions LM-OTS parameters.
    clippy::module_name_repetitions,
    // The docs name products and part numbers — BlockleOS, ATmega328,
    // Cortex-M0+ — which clippy reads as unbackticked identifiers. They are
    // prose, not code, and `BlockleOS` in a sentence is worse than BlockleOS.
    clippy::doc_markdown
)]

pub mod error;
pub mod fi;
pub mod hss;
pub mod lms;
pub mod mldsa;

mod conv;
mod sha256;

pub use error::Error;

/// A verification result. `Ok(())` means the signature is valid under the
/// supplied public key for the supplied message, and nothing weaker.
///
/// There is deliberately no "probably", no score, and no partial success. A
/// caller that boots on anything other than `Ok(())` has no verified boot.
pub type Verified = Result<(), Error>;
