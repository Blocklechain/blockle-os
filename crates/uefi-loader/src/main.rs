//! # blockle-boot-uefi — the BlockleOS Phase-3 x86-64 UEFI loader
//!
//! Boot this file's build output (`blockle-boot-uefi.efi`) under QEMU + OVMF and
//! it will, as a UEFI application:
//!
//! 1. come up on the stack and identity map the firmware already built — no
//!    mode switch, that is the PVH stub's job (`crates/boot`), and the reason
//!    PVH was done first;
//! 2. locate the next-stage image and its **detached** signature — the embedded
//!    RFC 8554 Appendix F Test Case 1 vector by default, or a file on the ESP
//!    with `--features esp`;
//! 3. validate the compiled-in trust root, then verify the image through the
//!    `pqverify` core — the verifier, reached only through its public API, never
//!    a signer;
//! 4. run the two negative controls Phase 2 uses — a tampered image and the
//!    wrong key — and require both to be **refused**;
//! 5. only on a verified image, call `ExitBootServices` and report the handoff
//!    to the verified entry (Phase 3 reports the verdict + verified entry; a
//!    real kernel load is Phase 4). A rejection stops with a logged reason and
//!    transfers nothing.
//!
//! Every line is gate-readable on the serial port: the verdict block, then
//! `RESULT=PASS`/`RESULT=FAIL` and an `END` sentinel, matching the Phase-2 gate
//! contract (`ci-phase2/run-qemu.sh`).
//!
//! ## What this does and does not establish (read before trusting it)
//!
//! This is a **reference / emulated** bring-up image, not a product and not a
//! hardware-rooted boot.
//!
//! * Under QEMU-TCG this measures **functional correctness and image size**
//!   only. No cycle, wall-clock, or energy figure is produced or implied — the
//!   emulator has no pipeline, bus, or power model.
//! * UEFI **Secure Boot** (PK/KEK/db) is *not* the mechanism. BlockleOS brings
//!   its own `pqverify` gate; whether to also enrol in Secure Boot on a real
//!   platform is a separate decision this loader does not make.
//! * OVMF itself is **unmeasured** here. Without a hardware root (TPM/PCR
//!   measured boot, or the platform measuring the loader) the loader closes the
//!   gap *for the next stage*, not for itself. "Verified before it ran" still
//!   bottoms out in firmware integrity, which is a silicon question.
//! * There is no OTP / anti-rollback anchor in this loader. That half of
//!   Phase 3 is the STM32F405 stub's (software-modelled, `BackendClass::
//!   SoftwareMock`); the UEFI path is purely locate -> verify -> hand off.

#![no_std]
#![no_main]
// The same no-panic ethos as the rest of the tree, restated because a `[[bin]]`
// is its own crate. Not `deny` on every lint `crates/boot` denies, because this
// loader uses alloc-backed `log`/`String` formatting for its
// pre-ExitBootServices log lines, which the strict indexing/arithmetic denials
// would fight; the post-ExitBootServices path, where there is no allocator,
// goes through `serial` and uses only fixed buffers.
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod decision;
mod payload;
mod serial;

#[cfg(feature = "esp")]
mod esp;

// Phase-4 kernel handoff (off by default). These modules complete the step
// Phase 3 deferred: loading a verified kernel ELF and jumping to it. They are
// compiled only under `--features kernel-handoff`, so the default Phase-3 gate
// build is byte-for-byte unchanged — it still verifies, reports the verdict, and
// hands off nothing.
#[cfg(feature = "kernel-handoff")]
mod bootinfo;
#[cfg(feature = "kernel-handoff")]
mod elf;
#[cfg(feature = "kernel-handoff")]
mod handoff;

use alloc::string::String;
use core::arch::asm;

// Fully-qualified `uefi::*` paths throughout, rather than `use uefi::prelude::*`,
// so the flow does not depend on exactly what this `uefi` version's prelude
// re-exports — only on the stable item paths named here.
use uefi::boot;

use decision::Authorization;

/// UEFI application entry. The `uefi` crate's `#[entry]` macro emits the
/// `efi_main` symbol and installs the global system table before calling this,
/// so the `uefi::boot` free functions are usable immediately.
#[uefi::entry]
fn main() -> uefi::Status {
    // Sets up the allocator, the `log` logger (whose output OVMF mirrors to the
    // serial port), and the panic handler. If it fails there is no logger, so
    // report over the raw UART and stop.
    if uefi::helpers::init().is_err() {
        serial::write_line("BLOCKLE-UEFI: uefi::helpers::init failed");
        terminal(false);
    }

    run()
}

/// The whole flow. Diverges: a verified image hands off and never returns to
/// firmware; a rejection stops. Both ends print the gate markers.
fn run() -> ! {
    preamble();

    // --- locate the image + detached signature --------------------------
    let (image, signature, source) = locate();

    log::info!("[1] located next-stage image");
    log::info!("    source       = {source}");
    log::info!("    payload.len  = {} bytes", image.len());
    log::info!("    payload.sha256 = {}", sha256_hex(image));
    log::info!("    signature.len = {} bytes", signature.len());

    // --- validate the trust root --------------------------------------
    log::info!("[2] validating the compiled-in HSS trust root");
    let root = payload::TRUST_ROOT_PUB;
    match decision::validate_root(root) {
        Ok(levels) => log::info!("    root ok       = HSS, {levels} level(s), {} bytes", root.len()),
        Err(error) => {
            log::error!("    root INVALID  = {} (corrupted root; refusing)", error.as_str());
            terminal(false);
        }
    }

    // --- verify the image (the positive) --------------------------------
    log::info!("[3] verifying the image through pqverify (HSS firmware path)");
    let authorization = decision::authorize_hss(root, image, signature);
    report_verdict("image under the trusted root", &authorization);

    // --- the negative controls -----------------------------------------
    //
    // A verifier that returns Ok unconditionally passes every positive test.
    // The only evidence it is doing anything is that it refuses these.
    log::info!("[4] negative controls (each MUST be refused)");

    let tampered = payload::tampered_image();
    let tampered_auth = decision::authorize_hss(root, &tampered, signature);
    let tampered_refused = matches!(tampered_auth, Authorization::Rejected(_));
    report_control("tampered image (one bit flipped)", tampered_refused, &tampered_auth);

    let wrong_key_auth = decision::authorize_hss(payload::WRONG_ROOT_PUB, image, signature);
    let wrong_key_refused = matches!(wrong_key_auth, Authorization::Rejected(_));
    report_control("valid signature under the wrong key", wrong_key_refused, &wrong_key_auth);

    // ML-DSA kernel path, when compiled in. There is no ML-DSA *signed fixture*
    // embedded in this crate (the chain's signer is not in this repo), so this
    // is a negative-only control: it proves the ML-DSA verifier links and
    // refuses, and claims nothing it did not check.
    #[cfg(feature = "mldsa")]
    let mldsa_ok = {
        log::info!("[4b] ML-DSA kernel path present (negative control only; no signed fixture)");
        let garbage_key = [0_u8; pqverify::mldsa::ML_DSA_44_PUBLIC_KEY_LEN];
        let garbage_sig = [0_u8; 8];
        let a = decision::authorize_mldsa(&garbage_key, image, &garbage_sig);
        let refused = matches!(a, Authorization::Rejected(_));
        report_control("ML-DSA garbage input", refused, &a);
        refused
    };
    #[cfg(not(feature = "mldsa"))]
    let mldsa_ok = true;

    // --- the gate -------------------------------------------------------
    //
    // ExitBootServices is reached only on a verified image whose fault-hardened
    // verdict authorises the handoff, AND with both negative controls refused.
    // A verifier that accepted a tampered image would be broken, so the loader
    // must not hand off in that case either.
    let positive_ok = authorization.authorizes_handoff();
    let verified_len = match &authorization {
        Authorization::Verified(v) => v.length(),
        Authorization::Rejected(_) => 0,
    };
    let all_ok = positive_ok && tampered_refused && wrong_key_refused && mldsa_ok;

    report_block(&authorization, image.len(), source);

    if !all_ok {
        log::error!("[5] handoff REFUSED: not all checks passed; transferring nothing");
        terminal(false);
    }

    // --- Phase-4 kernel handoff (feature-gated; Phase-3 default unchanged) ---
    //
    // Reached only with the positive verified AND every negative control
    // refused — the verify-before-handoff ordering Phase 3 established, which
    // this does not touch. If the verified `image` is a loadable x86-64 kernel
    // ELF, load its PT_LOAD segments while boot services still exist, consume
    // the memory map from ExitBootServices into a BootInfo, and jump to the
    // kernel entry. That DIVERGES and never returns. If the verified image is
    // not a kernel ELF (the default build's RFC 8554 known-answer vector is
    // not), the Phase-3 verdict-report path below runs unchanged.
    #[cfg(feature = "kernel-handoff")]
    {
        match handoff::try_kernel_handoff(image) {
            handoff::Handoff::NotKernel => {
                log::info!(
                    "[5] verified image is not a kernel ELF; reporting the Phase-3 verdict (no handoff)"
                );
            }
            handoff::Handoff::Failed(why) => {
                log::error!("[5] kernel handoff FAILED after a good verification: {why}");
                terminal(false);
            }
        }
    }

    log::info!("[5] handoff AUTHORIZED: image verified, negatives refused");
    log::info!("    calling ExitBootServices, then handing off to the verified entry");

    // After this point there is no boot-services console and no allocator. Only
    // the raw serial writer (fixed buffers) may be used.
    //
    // SAFETY: the loader has finished every use of boot services; nothing below
    // allocates, logs through the firmware console, or calls a boot service.
    // The returned memory map is unused because Phase 3 reports the verdict
    // rather than loading a kernel; Phase 4 consumes it.
    // uefi 0.33.0: `exit_boot_services(memory_type: MemoryType) -> MemoryMapOwned`.
    // The memory map it returns is allocated as LOADER_DATA; Phase 3 does not
    // consume the map (it reports the verdict rather than loading a kernel, that
    // is Phase 4), so the returned value is discarded.
    let _ = unsafe { boot::exit_boot_services(boot::MemoryType::LOADER_DATA) };

    serial::write_line("");
    serial::write_line("BLOCKLE-UEFI: ExitBootServices complete.");
    serial::write_str("BLOCKLE-UEFI: handing off to verified entry (payload.len=");
    serial::write_dec(verified_len);
    serial::write_line(" bytes).");
    serial::write_line("BLOCKLE-UEFI: Phase 3 reports the verdict + verified entry; real kernel load is Phase 4.");

    terminal(true);
}

/// The honesty preamble, printed before any work — the claims this loader does
/// and does not make.
fn preamble() {
    log::info!("blockle-boot-uefi: BlockleOS Phase-3 x86-64 UEFI loader");
    log::info!("  target        = x86_64-unknown-uefi (PE/COFF EFI application)");
    log::info!("  role          = locate -> verify (pqverify) -> ExitBootServices -> hand off");
    log::info!("  REFERENCE/EMULATED. Functional correctness + size only under QEMU-TCG.");
    log::info!("  NOT a hardware root: OVMF is unmeasured here; UEFI Secure Boot is NOT the");
    log::info!("  mechanism (pqverify is the gate); cycles/wall-clock/energy are NOT measured.");
}

/// Locate the image and its detached signature. Returns the bytes plus a label
/// for the log naming where they came from.
///
/// Default: the embedded RFC 8554 Appendix F TC1 vector. With `--features esp`:
/// a file on the EFI System Partition, falling back to the embedded vector on
/// any error so a missing file degrades to the known-good demo.
fn locate() -> (&'static [u8], &'static [u8], &'static str) {
    #[cfg(feature = "esp")]
    {
        match esp::load() {
            Some((image, signature)) => {
                // Leak into 'static: these live for the rest of the (diverging)
                // boot, and there is nothing to free them for.
                let image: &'static [u8] = alloc::boxed::Box::leak(image.into_boxed_slice());
                let signature: &'static [u8] =
                    alloc::boxed::Box::leak(signature.into_boxed_slice());
                return (image, signature, "ESP:\\payload.bin + payload.sig");
            }
            None => {
                log::warn!("    esp: no readable payload on the ESP; using the embedded vector");
            }
        }
    }

    (
        payload::IMAGE,
        payload::SIGNATURE,
        "embedded RFC 8554 Appendix F Test Case 1 (known-answer)",
    )
}

/// Log the verdict for the positive check.
fn report_verdict(what: &str, authorization: &Authorization) {
    match authorization {
        Authorization::Verified(image) => {
            log::info!("    verdict      = VERIFIED  ({what}, {} bytes)", image.length());
        }
        Authorization::Rejected(error) => {
            log::error!("    verdict      = REJECTED  ({what}: {})", error.as_str());
        }
    }
}

/// Log one negative control: it passes the *control* when it is refused.
fn report_control(what: &str, refused: bool, authorization: &Authorization) {
    let tag = if refused { "[ ok ] refused" } else { "[FAIL] ACCEPTED" };
    match authorization {
        Authorization::Verified(_) => log::info!("    {tag}: {what} -> VERIFIED (should be refused!)"),
        Authorization::Rejected(error) => {
            log::info!("    {tag}: {what} -> REJECTED ({})", error.as_str());
        }
    }
}

/// The machine-readable verdict block, one `key=value` per line, for a gate
/// that wants structured fields rather than prose.
fn report_block(authorization: &Authorization, payload_len: usize, source: &str) {
    log::info!("----- BEGIN BLOCKLE-OS UEFI VERDICT -----");
    log::info!("loader=blockle-boot-uefi");
    log::info!("scheme=hss");
    log::info!("source={source}");
    log::info!("payload.len={payload_len}");
    log::info!("payload.sha256={}", sha256_hex(payload::IMAGE));
    log::info!("verdict={}", authorization.verdict_str());
    log::info!("handoff_authorized={}", authorization.authorizes_handoff());
    log::info!("backend_class=NotApplicable (no OTP anchor in the UEFI loader; see the STM32 stub)");
    log::info!("----- END BLOCKLE-OS UEFI VERDICT -----");
}

/// SHA-256 of `bytes` as a lowercase hex string. Pre-ExitBootServices only
/// (uses the allocator for the string).
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(nibble(byte >> 4));
        out.push(nibble(byte & 0x0f));
    }
    out
}

/// One lowercase hex digit. Inputs are masked to 0..=15 by the caller.
fn nibble(value: u8) -> char {
    if value < 10 {
        (b'0' + value) as char
    } else {
        (b'a' + value - 10) as char
    }
}

/// Print the gate markers and stop. `pass` decides `RESULT=PASS`/`RESULT=FAIL`.
///
/// Markers go over the raw serial writer so they are emitted identically before
/// and after `ExitBootServices` (after it there is no firmware console). On a
/// `qemu-exit` build the process also exits with a status a shell can read; on
/// hardware, or without that device, control falls through to the hlt loop —
/// the correct end for a boot path with nothing to hand over to.
fn terminal(pass: bool) -> ! {
    if pass {
        serial::write_line("RESULT=PASS");
    } else {
        serial::write_line("RESULT=FAIL");
    }
    serial::write_line("END");

    #[cfg(feature = "qemu-exit")]
    {
        let status = if pass {
            serial::qemu::Status::Success
        } else {
            serial::qemu::Status::Failure
        };
        // SAFETY: a `qemu-exit` build asserts it runs under QEMU with
        // `isa-debug-exit` at iobase 0xf4; nothing else owns that port. If the
        // device is absent the write is a no-op and the hlt loop below runs.
        unsafe { serial::qemu::exit(status) };
    }

    hang()
}

/// Stop, and stay stopped. A loader that has finished has nothing to return to.
fn hang() -> ! {
    loop {
        // SAFETY: `hlt` in ring 0 halts until the next interrupt; interrupts
        // are the firmware's, and with nothing left to do this just parks the
        // CPU instead of spinning hot.
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
