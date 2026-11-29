//! # blockle-boot — the BlockleOS boot stub
//!
//! Two things live here.
//!
//! The first is **the verify-then-jump skeleton**: [`authorize`], the one
//! decision function every later phase routes through, and the Cortex-M entry
//! that will call it. That part is still a skeleton — no part has been chosen,
//! so there is no memory map and no next stage to jump to.
//!
//! The second is **a boot path that runs**. `src/bin/pvh_stub.rs` is an x86-64
//! image that boots under `qemu-system-x86_64 -kernel`, enters long mode from
//! 32-bit protected mode, measures its own loaded bytes with SHA-256, derives
//! an ML-DSA-44 identity, signs the measurement, verifies the signature back
//! through [`pqverify`], and prints all of it over a 16550 UART. `make -C
//! crates/boot run` does that; `make -C crates/boot verify` does it and checks
//! the result against a digest computed independently on the host.
//!
//! **That image produces a signed self-measurement, not a hardware-rooted
//! attestation.** The signing seed is a constant in its own `.rodata` and
//! nothing measured the image before it ran. [`attest::TRUST_STATEMENT`] is the
//! full version and is printed at every boot, next to the signature, where it
//! cannot be separated from the thing it qualifies.
//!
//! ## The one thing this crate is for
//!
//! A boot stub's whole job is to answer a single question — *is the next stage
//! authentic?* — and then either jump to it or refuse. Everything else
//! (consoles, memory maps, measurements) is support. So the decision lives in
//! one small function with one return type that has no "maybe", and the
//! platform code is arranged around it rather than the other way round.
//!
//! [`authorize`] returns [`Authorization`], which has two variants, no
//! `Default`, no `From<bool>`, and no way to construct the permissive one
//! except by a verification that succeeded. A boot flow that forgets to check
//! it does not compile, which is the only kind of mandatory check worth having.
//!
//! ## Targets and entry points
//!
//! | Target | Role | Entry |
//! |---|---|---|
//! | `thumbv6m-none-eabi` | Cortex-M0+ firmware verifier | [`reset`] |
//! | `thumbv7em-none-eabihf` | Cortex-M4F firmware verifier | [`reset`] |
//! | `x86_64-unknown-none` | BlockleOS first stage, PVH | `_blockle_start32` → `blockle_boot_main` |
//! | `x86_64-unknown-none` | BlockleOS first stage, UEFI | [`efi_main`] (stub) |
//!
//! The library builds for all of them with no linker script, because a library
//! does not link. The bootable image is a separate `[[bin]]` behind
//! `required-features`, so `cargo build -p blockle-boot --target <any>` still
//! type-checks every target without needing a memory map for a part nobody has
//! chosen.
//!
//! ## Why LMS for firmware and ML-DSA for the kernel
//!
//! [`authorize`] uses HSS/LMS. The attestation path uses ML-DSA-44. That is not
//! an inconsistency: ML-DSA-44 needs a 1312-byte public key and several
//! kilobytes of working RAM, which does not fit on the 8 KB Cortex-M0+ parts
//! the firmware product targets, and LMS verification needs SHA-256 and a few
//! hundred bytes. On x86-64, where RAM is not the constraint, ML-DSA is the
//! right choice because it is what the Blockle chain signs with. See
//! `pqverify::mldsa` for the numbers.

#![no_std]
#![deny(missing_docs)]
// The no-panic contract, mechanically enforced — the same rule `pqverify` holds
// itself to, for the same reason. A panic in a bootloader is a bricked device.
// `unsafe` is not forbidden here as it is in `pqverify`: port I/O, linker
// symbols and control registers cannot be reached any other way. Every `unsafe`
// block in this crate carries a `SAFETY:` comment naming what the caller is
// asserting.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::pedantic)]
#![allow(
    // Prose names products and parts — BlockleOS, Cortex-M0+, ML-DSA — which
    // clippy reads as unbackticked identifiers.
    clippy::doc_markdown,
    // `attest::Error` alongside `pqverify::Error` reads better at a call site
    // than a bare `Error` would.
    clippy::module_name_repetitions
)]

use pqverify::{hss, Error};

pub mod arch;
pub mod attest;
pub mod fmt;
pub mod measure;

#[cfg(target_arch = "x86_64")]
pub mod x86;

/// Permission to execute the next boot stage.
///
/// The only way to obtain [`Authorization::Verified`] is [`authorize`] returning
/// it after a signature check passed. It is deliberately not `Copy`-into-bool,
/// not `Default`, and not constructible from outside this crate: a boot flow
/// cannot acquire one by being written optimistically.
#[derive(Debug)]
#[must_use = "an authorization that is not inspected is a boot that is not verified"]
pub enum Authorization {
    /// The next stage's signature verified against the trusted root.
    Verified(VerifiedImage),
    /// It did not. The payload is why, for logging — not for recovering.
    Rejected(Error),
}

/// Proof that a specific image was verified. Carries its length so a caller
/// cannot verify one image and jump to another.
#[derive(Debug)]
pub struct VerifiedImage {
    length: usize,
}

impl VerifiedImage {
    /// Length in bytes of the image that was verified.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }
}

/// The trusted root for the next stage.
///
/// On a real part this is an HSS public key in a write-once region — OTP, a
/// locked flash sector, or mask ROM. It is `&'static` because a root that can
/// be replaced at runtime by the thing it is supposed to be authorising is not
/// a root.
pub struct TrustRoot {
    hss_public_key: &'static [u8],
}

impl TrustRoot {
    /// Wrap a trusted HSS public key.
    ///
    /// # Errors
    ///
    /// [`Error::LevelMismatch`] or [`Error::BadEncoding`] if the bytes are not
    /// a well-formed HSS public key. Checked here, at startup, so a device with
    /// a corrupted root says so immediately instead of discovering it during
    /// the first update.
    pub fn new(hss_public_key: &'static [u8]) -> Result<Self, Error> {
        let _ = hss::levels(hss_public_key)?;
        Ok(Self { hss_public_key })
    }

    /// The raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.hss_public_key
    }
}

/// Decide whether `image` may be executed.
///
/// LMS/HSS rather than ML-DSA, because this function has to work on the
/// smallest target in the table above, and ML-DSA's 1312-byte public key plus
/// multi-kilobyte working set does not fit there. See `pqverify::mldsa` for the
/// numbers.
///
/// The image is passed as a slice here. On a part where the image does not fit
/// in RAM this becomes the chunked form (`pqverify::hss::verify_chunked`) with
/// chunks read from flash; the signature of this function will change to take a
/// reader when that lands, which is why callers should treat
/// [`Authorization`] — not the argument list — as the stable surface.
pub fn authorize(root: &TrustRoot, image: &[u8], signature: &[u8]) -> Authorization {
    match hss::verify(root.as_bytes(), image, signature) {
        Ok(()) => Authorization::Verified(VerifiedImage {
            length: image.len(),
        }),
        Err(error) => Authorization::Rejected(error),
    }
}

/// Cortex-M reset handler.
///
/// **Stub.** Diverges without doing anything. The real body — set up the vector
/// table, locate the image and its signature, call [`authorize`], then either
/// jump or spin for the watchdog — is Phase 3, once a part is chosen and there
/// is a memory map to write it against.
///
/// `extern "C"` and `#[no_mangle]` so the reset vector in [`arch`] can name it.
#[no_mangle]
pub extern "C" fn reset() -> ! {
    hang()
}

/// UEFI entry point for the x86-64 kernel target.
///
/// **Stub.** Returns `EFI_UNSUPPORTED` (`0x8000_0000_0000_0003`) rather than
/// pretending to boot.
///
/// The working x86-64 boot path is PVH, not UEFI — see the note in [`arch`] for
/// why a stub whose point is to set up a stack and page tables should not start
/// from firmware that has already done both. Phase 4 fills this in, because a
/// kernel that wants to run on a PC does need to come up under firmware.
///
/// Takes the image handle and system table as untyped pointers on purpose: this
/// crate does not depend on a UEFI crate, and inventing partial bindings here
/// would be a worse starting point than none.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub extern "efiapi" fn efi_main(
    _image_handle: *mut core::ffi::c_void,
    _system_table: *mut core::ffi::c_void,
) -> usize {
    0x8000_0000_0000_0003
}

/// Stop, and stay stopped.
///
/// A bootloader that cannot verify the next stage has exactly two acceptable
/// behaviours: stop, or enter a recovery path that is itself verified. It must
/// never continue. Spinning lets the watchdog reset the part, which is the
/// correct outcome — a device that reboots into a refusal is recoverable by
/// reflashing, whereas one that ran unverified code may not be recoverable at
/// all.
pub fn hang() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
