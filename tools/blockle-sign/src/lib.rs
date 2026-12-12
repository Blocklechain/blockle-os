//! `blockle-sign` — host-side signer and OTP provisioning tool for BlockleOS
//! verified boot.
//!
//! # What this produces
//!
//! The device-side lanes of Phase 3 (the STM32F405 two-stage stub, and the
//! x86-64 UEFI loader) need three kinds of input, and this tool emits all three
//! in formats both lanes parse the same way:
//!
//! 1. **A software-modelled BRoT OTP region** ([`provision`]) — the root-of-
//!    trust anchor, 104 bytes in the `blockle-rot` default layout, holding the
//!    SHA-256 digest of the root key record in slot 0. The digest is computed
//!    with [`blockle_rot::anchor_digest`], the exact function the device runs,
//!    so the anchor compare on the device cannot disagree with what was burned.
//!
//! 2. **A root-key sector blob** — the raw HSS public key as it sits in the
//!    device's write-protected flash sector. The stub hashes this into a
//!    [`blockle_rot::RootKeyRecord`] and compares it against the OTP slot digest.
//!    The UEFI loader can compile the same bytes in as its `TrustRoot`.
//!
//! 3. **Signed images** ([`image`]) — a payload plus a *detached* signature in
//!    a small TLV container, carrying the image's claimed anti-rollback counter
//!    and key kind. The device verifies the signature over the payload with
//!    [`pqverify::hss::verify`].
//!
//! # The two signing sources
//!
//! * **`vectors` (primary, zero new crypto).** The signed image IS the official
//!   RFC 8554 Appendix F Test Case 1 payload, signature, and public key — the
//!   exact bytes `crates/pqverify/tests/vectors/` already carries and Phase 2
//!   already embeds. Packaging a known-answer the verifier is *required* to
//!   accept introduces no crypto this project has not already committed to.
//!   Test Case 2's key and a one-bit flip supply the wrong-key and tampered
//!   negatives.
//!
//! * **`keygen` / `sign` (optional, fresh images).** A real but
//!   **not-for-shipping** RFC 8554 LMS/HSS signer ([`signer`]). It is here, in a
//!   host-only crate outside the device TCB, and never in `pqverify`, precisely
//!   because signing LMS safely is a durable-monotonic-state problem for an
//!   HSM-backed service, not a thing to put next to a verifier. See
//!   [`signer`]'s module docs.
//!
//! * **Phase 4 kernel modules (`module` / `mldsa_signer`, emulated).** The
//!   `module` subcommands emit **ML-DSA-signed kernel modules/drivers** in the
//!   `BLKIMG1` container extended with a fixed-layout [`module::ModuleMeta`]
//!   record, plus the kernel **trust root** (a public key and its digest). The
//!   ML-DSA signing comes from the `fips204` crate directly (host, `std`) — the
//!   same crate `pqverify` wraps — and every container is self-verified at pack
//!   time through [`pqverify::mldsa::verify_with_context`], the exact code the
//!   kernel runs. The signer is **not-for-shipping** and the kernel it feeds is
//!   QEMU-emulated; no cycle/energy figure is emitted. See [`module`] and
//!   [`module_demo`].
//!
//! # Honesty
//!
//! Everything this tool emits that models one-time-programmable memory, fuses,
//! or an anti-rollback counter is **software-modelled**. The OTP region is a
//! file; nothing about it is irreversible, locked, or silicon-backed. The
//! artifacts and the manifest say so in as many words, and this tool never
//! emits a cycle, timing, or energy figure — those are needs-silicon and are
//! not this tool's to claim.

pub mod image;
pub mod manifest;
pub mod mldsa_signer;
pub mod module;
pub mod module_demo;
pub mod provision;
pub mod signer;
pub mod vectors;

/// The directory under `crates/` that holds the committed RFC 8554 vectors,
/// relative to the repository root. The `vectors` subcommand resolves them from
/// here by default.
pub const DEFAULT_VECTOR_DIR: &str = "crates/pqverify/tests/vectors";

/// A short, machine-greppable label stamped into every software-modelled
/// artifact's manifest entry. A build or release check can assert its presence
/// and refuse to treat the emulated anchor as hardware.
pub const SOFTWARE_MODELLED_LABEL: &str = "software-modelled (NOT a hardware root of trust)";
