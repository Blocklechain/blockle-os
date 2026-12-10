//! STM32F405RGT6 (Cortex-M4F) Phase-2 verified-boot bring-up image.
//!
//! This image is the answer to the one question `netduinoplus2` lets us ask
//! that the generic bench board cannot: **does the verifier boot and verify on
//! the STM32F405's real flash/SRAM map, and does it refuse an image it should?**
//! It is a measurement/reference image, not a product and not the Phase-3 boot
//! stub — it does not jump to a next stage; it reports and halts.
//!
//! What it does, in order:
//!
//! 1. Boots from the 0x00000000 flash alias into [`reset`] (see `memory.x`),
//!    initialises `.bss`/`.data`, and prints a header identifying the part,
//!    the QEMU machine, and the memory map it was linked against.
//! 2. Verifies the RFC 8554 Appendix F Test Case 1 signature through the
//!    *unmodified* Phase-1 verifier (`pqverify::hss::verify` — the one-shot
//!    path the plan recommends for this part, since internal flash is XIP so a
//!    slice over the image is free), inside the paint-and-scan watermark and
//!    between the two instruction-count markers.
//! 3. Confirms a *tampered* image is refused, and that the image under the
//!    *wrong trust root* is refused — the headline correctness property.
//! 4. Reports the stack high-water mark and the flash section sizes, then
//!    exits via semihosting so a runner can tell success from a timeout.
//!
//! Cycles, wall-clock time, and energy are deliberately **not** reported: QEMU
//! models none of the STM32F4 pipeline, flash wait states, or the ART
//! accelerator, so any such figure would describe the emulator. Those are the
//! `needs_silicon` rows. What is reported here — flash size, stack high-water,
//! and (via the external TCG plugin on the markers) executed instructions — are
//! properties of the compiled code and its input, so they transfer to silicon.
//!
//! The verifier core is reached only through its public `pqverify::hss` API and
//! is neither modified nor forked, per the repo's phase rule.

#![no_std]
#![no_main]
// This crate pokes at raw memory (the stack watermark, the linker symbols) by
// design, exactly as the bench firmware does; `forbid(unsafe_code)` belongs on
// the verifier, not on the instrument. Nothing in this crate links into a
// product image, and the verifier's own no-panic/no-unsafe contract is
// untouched by anything here.

mod measure;
mod semihost;
mod vectors;

use semihost as out;

/// The target triple this image was built for, recorded by `build.rs`.
const TARGET: &str = env!("BOARD_TARGET");

extern "C" {
    static _sbss: u8;
    static _ebss: u8;
    static _sdata: u8;
    static _edata: u8;
    static _sidata: u8;

    // Flash section bounds, for the self-reported size figures. The
    // authoritative flash total is read from the linked ELF by a driver (it is
    // board-independent and transfers verbatim to silicon); these runtime
    // figures are a cross-check that the image laid out the way the script
    // intended.
    static _stext: u8;
    static _etext: u8;
    static _srodata: u8;
    static _erodata: u8;
}

/// The verification under measurement: the good Test Case 1 image under its own
/// trust root. One-shot `hss::verify` over the in-flash message, which is the
/// path the plan recommends for an XIP part.
///
/// `#[inline(never)]` is load-bearing: if this were inlined into
/// [`measure::measure`], its stack frame would be allocated above the watermark
/// ceiling and the reported high-water mark would be a silent undercount. See
/// [`measure::Measurement::headroom_bytes`].
#[inline(never)]
extern "C" fn verify_good() -> u32 {
    vectors::pin();
    match pqverify::hss::verify(vectors::TRUST_ROOT_PUB, vectors::IMAGE_MSG, vectors::IMAGE_SIG) {
        // A verification that returned the wrong answer would still have a
        // stack and instruction cost, and reporting that as the success path
        // would be a lie by omission. A reader fails the row on any non-zero.
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

/// Reset handler. Named `reset` to match `ENTRY(reset)` in `memory.x`; its
/// address is the second word of the vector table, fetched by the core from the
/// 0x00000000 flash alias at reset.
///
/// # Safety
///
/// Called exactly once, by the hardware, with interrupts off and nothing
/// initialised. It initialises `.bss`/`.data` before any Rust that could read
/// them, then diverges.
#[no_mangle]
pub unsafe extern "C" fn reset() -> ! {
    // .bss = 0
    let bss = core::ptr::addr_of!(_sbss) as *mut u8;
    let bss_len = (core::ptr::addr_of!(_ebss) as usize).wrapping_sub(bss as usize);
    core::ptr::write_bytes(bss, 0, bss_len);

    // .data <- its flash copy at _sidata
    let data = core::ptr::addr_of!(_sdata) as *mut u8;
    let data_len = (core::ptr::addr_of!(_edata) as usize).wrapping_sub(data as usize);
    core::ptr::copy_nonoverlapping(core::ptr::addr_of!(_sidata), data, data_len);

    run()
}

/// The bring-up flow proper, in safe-ish Rust once the runtime is up.
fn run() -> ! {
    out::line("BOARD-STM32F4 1");
    out::kv_str("target", TARGET);
    out::kv_str("part", "STM32F405RGT6");
    out::kv_str("qemu_machine", "netduinoplus2");
    out::kv_str("map", "flash@0x08000000/1024K alias@0x00000000 sram@0x20000000/128K");
    out::kv_str("verifier", "pqverify::hss (RFC 8554, unmodified)");
    out::kv_str("vector", "rfc8554_appendix_f_tc1_hss_2level");
    out::kv_str("path", "one-shot hss::verify over XIP image");

    // --- headline: verify the good image, watermarked and instruction-marked
    // SAFETY: `memory.x` guarantees `[_paint_floor, SP)` is stack and nothing
    // else, which is the precondition `measure` documents.
    let m = unsafe { measure::measure(verify_good) };
    measure::report(&m);

    let good_ok = m.status == 0 && !m.saturated;
    // The boot decision the Phase-3 stub will make, shown here without taking
    // it: status 0 is the only value that may boot; anything else halts. (The
    // real decision point is `blockle_boot::authorize` returning the
    // unconstructible-except-on-Ok `Authorization::Verified`; that lives in the
    // boot crate and is wired in Phase 3 — see README.)
    out::kv_str("verdict_good", if good_ok { "AUTHORIZED" } else { "REFUSED" });

    // --- correctness: a tampered image must be refused -------------------
    // Flip one byte of a stack copy of the image. 162 bytes fits a small fixed
    // buffer with room to spare; the copy and the verify run *after* the stop
    // marker, so neither touches the measured figures above.
    let mut tampered = [0u8; 256];
    let msg = vectors::IMAGE_MSG;
    let n = if msg.len() < tampered.len() { msg.len() } else { tampered.len() };
    if let (Some(dst), Some(src)) = (tampered.get_mut(..n), msg.get(..n)) {
        dst.copy_from_slice(src);
    }
    if let Some(b) = tampered.get_mut(0) {
        *b ^= 0x01;
    }
    let tampered_status = match pqverify::hss::verify(
        vectors::TRUST_ROOT_PUB,
        tampered.get(..n).unwrap_or(&[]),
        vectors::IMAGE_SIG,
    ) {
        Ok(()) => 0, // must NOT happen
        Err(e) => e.code(),
    };
    out::kv_u64("reject_tampered_status", u64::from(tampered_status));

    // --- correctness: the image under the wrong trust root must be refused
    let wrongkey_status = match pqverify::hss::verify(
        vectors::WRONG_ROOT_PUB,
        vectors::IMAGE_MSG,
        vectors::IMAGE_SIG,
    ) {
        Ok(()) => 0, // must NOT happen
        Err(e) => e.code(),
    };
    out::kv_u64("reject_wrongkey_status", u64::from(wrongkey_status));

    // The whole correctness verdict in one line a reader can grep: accept the
    // good image, refuse both bad ones. A refusal is any non-zero status.
    let correct = good_ok && tampered_status != 0 && wrongkey_status != 0;
    out::kv_str("verdict", if correct { "PASS" } else { "FAIL" });
    // Also emit the gate's preferred explicit key (ci-phase2/run-qemu.sh step 4),
    // so the CI boot gate ENFORCES the full correctness verdict (good accepted,
    // both bad images refused) instead of falling back to the good-path-only check.
    out::kv_str("RESULT", if correct { "PASS" } else { "FAIL" });

    // --- flash self-report (ELF is authoritative) ------------------------
    let text = (core::ptr::addr_of!(_etext) as usize)
        .wrapping_sub(core::ptr::addr_of!(_stext) as usize);
    let rodata = (core::ptr::addr_of!(_erodata) as usize)
        .wrapping_sub(core::ptr::addr_of!(_srodata) as usize);
    let data = (core::ptr::addr_of!(_edata) as usize)
        .wrapping_sub(core::ptr::addr_of!(_sdata) as usize);
    out::kv_u64("text_bytes", text as u64);
    out::kv_u64("rodata_bytes", rodata as u64);
    out::kv_u64("data_bytes", data as u64);
    out::kv_u64("flash_image_bytes", (text + rodata + data) as u64);

    out::line("END");
    out::exit()
}

// --- vector table ----------------------------------------------------------
//
// Word 0 (initial SP) is emitted by the linker script as `LONG(_stack_top)`.
// Word 1 is the reset handler; words 2-3 are NMI and HardFault. The handlers
// are not decoration — a fault during bring-up prints a line a reader can see
// instead of the run hanging until a timeout.

/// Reset vector slot (word 1 of the table).
#[no_mangle]
#[link_section = ".vector_table.reset_vector"]
pub static RESET_VECTOR: unsafe extern "C" fn() -> ! = reset;

/// NMI and HardFault slots (words 2-3 of the table).
#[no_mangle]
#[link_section = ".vector_table.exceptions"]
pub static EXCEPTIONS: [unsafe extern "C" fn() -> !; 2] = [fault_nmi, fault_hard];

/// NMI handler. Public only because the vector table names it.
extern "C" fn fault_nmi() -> ! {
    out::line("status=nmi");
    out::line("END");
    out::exit()
}

/// HardFault handler.
extern "C" fn fault_hard() -> ! {
    out::line("status=hardfault");
    out::line("END");
    out::exit()
}

/// Panic handler. Reached only if an overflow check or a slice bound fires
/// inside *this* harness — the verifier core is lint-enforced panic-free. If
/// this line ever appears, it is a real finding and the run is a failure, not a
/// measurement.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    out::line("status=panic");
    out::line("END");
    out::exit()
}
