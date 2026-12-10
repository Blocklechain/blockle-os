//! STM32F405RGT6 (Cortex-M4F) Phase-3 two-stage signed-boot chain.
//!
//! This is the chain-of-trust image docs/phase3-boot-image.md §4 plans: a
//! write-protected **stage 0** stub that reads a root-of-trust digest from a
//! software-modeled OTP region, verifies the signed image in the slot through
//! the unmodified `pqverify` core *and* an anti-rollback counter, and jumps to a
//! verified **stage 1** image only on success. It boots on QEMU's faithful
//! STM32F405 model (`netduinoplus2`) and reports a `RESULT=PASS/FAIL` verdict
//! over semihosting, which `ci-phase2/run-qemu.sh` reads.
//!
//! What the stub does, in order (plan §4):
//!
//! 1. Boots from the 0x00000000 flash alias into [`stage0_reset`] (see the stub
//!    linker script), initialises `.bss`/`.data`.
//! 2. Opens the OTP backend — SOFTWARE-MODELED; see "On the OTP model" below —
//!    reads the `BRoT` header into a [`Policy`], and provisions slot 0 with the
//!    SHA-256 digest of the HSS root-key record plus the device's rollback
//!    counter. `backend_class=SoftwareMock` is logged.
//! 3. Routes the boot decision through `blockle_rot::authorize_boot`, which
//!    combines three fault-injection-hardened verdicts with no early `if`:
//!    the **anchor** (in-flash key hashed and compared against the OTP digest),
//!    the **rollback** counter (image ≥ device floor), and the **signature**
//!    (`pqverify::hss::verify` over the slot). A good RFC-vector image is
//!    AUTHORIZED; a tampered image, a wrong-key image, and a rolled-back image
//!    are each REFUSED.
//! 4. `take()`s the `#[must_use]` `BootCommitment` (a flow that forgets to
//!    inspect it does not compile) — on `Verified`, performs the Cortex-M
//!    handoff ([`handoff::jump_to_slot`]); on any refusal, declares `RESULT=FAIL`
//!    and halts. Stage 1 prints its banner **only after** stage 0 authorised it,
//!    so the handoff is real, not described.
//!
//! ## On the OTP model (honesty — plan §2)
//!
//! The datasheet puts the STM32F405 OTP area at 0x1FFF7800, and the plan anchors
//! the root there as the `blockle-rot` `BRoT` layout. **QEMU models no fuse**:
//! no irreversibility, no lock bits, and `netduinoplus2`/`stm32f405_soc` is not
//! expected to back 0x1FFF7800 with a distinct OTP peripheral at all. So under
//! emulation the root is provided through a `blockle_rot::OtpBackend` whose bytes
//! live in RAM — `mock::MockOtp`, whose `BackendClass::SoftwareMock` propagates
//! into the boot log. The emulated OTP CANNOT masquerade as a hardware anchor.
//! The anti-rollback *logic* (thermometer decode, the `>=` fault-hardened
//! verdict, unanimous combination) runs and is exercised here; physical
//! one-wayness of the fuses, option-byte WRP on sector 0, and the counter's
//! physical monotonicity are **needs-silicon** (README / plan §6).
//!
//! Cycles, wall-clock time, and energy are deliberately **not** reported: QEMU
//! models none of the STM32F4 pipeline, flash wait states, or the ART
//! accelerator, so any such figure would describe the emulator.
//!
//! The verifier core is reached only through its public `pqverify` API and is
//! neither modified nor forked, per the repo's phase rule.

#![no_std]
#![no_main]
// This image pokes at raw memory and control registers (the vector tables, the
// handoff, the linker symbols) by design, exactly as the Phase-2 board image
// does. `forbid(unsafe_code)` belongs on the verifier core, not on the boot
// stub; the verifier's own no-panic/no-unsafe contract is untouched by anything
// here.

mod handoff;
mod semihost;
mod vectors;

use semihost as out;

use blockle_rot::{
    anchor_digest, authorize_boot, validate_header, AnchoredKey, BootRequest, CounterPolicy,
    KeyAnchors, KeyAnchorsWrite, KeyKind, Layout, OtpAnchors, OtpAnchorsMut, OtpCounter,
    OtpCounterMut, Policy, RootKeyRecord, RotError, SecurityCounterWrite, SignedCounter,
};
use blockle_rot::mock::{DefaultMockOtp, MockOtp};
use pqverify::fi::{NoEntropy, VerifyVerdict};
use pqverify::hss;

/// The target triple this image was built for, recorded by `build.rs`.
const TARGET: &str = env!("BOOT_TARGET");

/// The reflashable image slot. Must equal `_slot_base` in the stub linker
/// script; it is the stage-1 vector-table base the handoff reads MSP and the
/// reset handler from.
const SLOT_BASE: u32 = 0x0802_0000;

/// The device's rollback floor provisioned into the software-modeled OTP. The
/// good image carries exactly this counter (so it may boot), the rolled-back
/// image carries one less (so it must not).
const DEVICE_COUNTER: u32 = 4;

/// The good image's security counter (equal to the floor — the installed image
/// must always be bootable; see `blockle_rot::CounterPolicy::BootAtLeast`).
const GOOD_IMAGE_COUNTER: u32 = 4;

/// A rolled-back image's counter: strictly below the device floor.
const ROLLBACK_IMAGE_COUNTER: u32 = 3;

extern "C" {
    // Stage-0 flash extent, for the self-reported "does the stub fit sector 0?"
    // figure. The ELF is authoritative (a driver reads it); these runtime values
    // cross-check that the image laid out the way the script intended.
    static _stage0_flash_start: u8;
    static _stage0_flash_end: u8;
}

// ---------------------------------------------------------------------------
// Stage 0 — the verified-boot stub (sector 0, 0x08000000, write-protected on
// silicon). This is `crates/boot`'s role, implemented here for the STM32F405
// so the lane stays self-contained and does not collide with the boot crate's
// own `reset`/vector-table symbols.
// ---------------------------------------------------------------------------

/// Stage-0 reset handler. Named by `ENTRY(stage0_reset)` in the stub script;
/// its address is word 1 of the stage-0 vector table, fetched by the core from
/// the 0x00000000 flash alias at reset.
///
/// # Safety
///
/// Called exactly once, by the hardware, with interrupts off and nothing
/// initialised. It initialises `.bss`/`.data` before any Rust that reads them.
#[no_mangle]
pub unsafe extern "C" fn stage0_reset() -> ! {
    // SAFETY: linker symbols bound the regions; this runs once before any Rust
    // that reads `.bss`/`.data`. The body is an unsafe context (the fn is
    // unsafe), so no inner `unsafe` block is needed.

    // .bss = 0
    let bss = core::ptr::addr_of!(_sbss) as *mut u8;
    let bss_len = (core::ptr::addr_of!(_ebss) as usize).wrapping_sub(bss as usize);
    core::ptr::write_bytes(bss, 0, bss_len);

    // .data <- its flash copy at _sidata
    let data = core::ptr::addr_of!(_sdata) as *mut u8;
    let data_len = (core::ptr::addr_of!(_edata) as usize).wrapping_sub(data as usize);
    core::ptr::copy_nonoverlapping(core::ptr::addr_of!(_sidata), data, data_len);

    stage0_run()
}

extern "C" {
    static _sbss: u8;
    static _ebss: u8;
    static _sdata: u8;
    static _edata: u8;
    static _sidata: u8;
}

/// The stage-0 flow proper, in safe-ish Rust once the runtime is up.
fn stage0_run() -> ! {
    out::line("BOOT-STM32F4 1");
    out::kv_str("stage", "0 (verified-boot stub, sector 0 @0x08000000)");
    out::kv_str("target", TARGET);
    out::kv_str("part", "STM32F405RGT6");
    out::kv_str("qemu_machine", "netduinoplus2");
    out::kv_str("map", "flash@0x08000000/1024K alias@0x00000000 sram@0x20000000/128K");
    out::kv_str("slot", "0x08020000 (stage-1 reflashable image)");
    out::kv_str("verifier", "pqverify::hss (RFC 8554, unmodified)");
    out::kv_str("vector", "rfc8554_appendix_f_tc1_hss_2level");
    // The honesty label: the OTP is software-modeled. Printed where it cannot be
    // separated from the decisions taken against it.
    out::kv_str("otp_region", "0x1FFF7800 (SOFTWARE-MODELED; QEMU backs no fuse)");

    // Report the stage-0 flash extent, so a reader sees whether the stub fits
    // sector 0's 16 KiB. This is a property of the compiled code and transfers
    // to silicon; it is REPORTED, never a hard gate here.
    let stage0_bytes = (core::ptr::addr_of!(_stage0_flash_end) as usize)
        .wrapping_sub(core::ptr::addr_of!(_stage0_flash_start) as usize);
    out::kv_u64("stage0_flash_bytes", stage0_bytes as u64);
    out::kv_str(
        "stage0_fits_sector0_16k",
        if stage0_bytes <= 16 * 1024 { "yes" } else { "no (reported, not enforced)" },
    );

    // --- provision the software-modeled OTP, then read its policy ----------
    let otp = match provision() {
        Ok(otp) => otp,
        Err(err) => {
            out::kv_str("provision", describe_err(err));
            return fail("the software-modeled OTP could not be provisioned");
        }
    };
    let policy = match validate_header(&otp, Layout::DEFAULT, &mut NoEntropy) {
        Ok(policy) => policy,
        Err(err) => {
            out::kv_str("otp_header", describe_err(err));
            return fail("the BRoT OTP header did not validate");
        }
    };
    // The class comes from the anchors view, propagated from the backend. For
    // the mock it is SoftwareMock, which a release test fails on.
    let backend_class = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors.class().as_str(),
        Err(_) => "unavailable",
    };
    out::kv_str("backend_class", backend_class);
    out::kv_u64("device_counter", u64::from(DEVICE_COUNTER));
    let _ = policy; // validated; the authorize path re-reads it per call.

    // --- the four authorize_boot decisions ---------------------------------
    // Each routes anchor + rollback + signature through the hardened verdict
    // combination. Only the good image produces a Verified commitment.
    let good_record = make_record(KeyKind::Hss, vectors::TRUST_ROOT_PUB);
    let wrong_record = make_record(KeyKind::Hss, vectors::WRONG_ROOT_PUB);

    // Good image: the frozen RFC vector under the provisioned key, at the floor.
    let good = good_record
        .and_then(|rec| try_authorize(&otp, rec, GOOD_IMAGE_COUNTER, vectors::IMAGE_MSG, vectors::IMAGE_SIG));
    out::kv_str("verdict_good", describe(&good));

    // Tampered image: anchor OK, but one flipped byte in the payload fails the
    // signature. A stack copy of the 162-byte message with bit 0 of byte 0
    // flipped; 256 bytes of buffer is ample.
    let mut tampered = [0u8; 256];
    let msg = vectors::IMAGE_MSG;
    let n = if msg.len() < tampered.len() { msg.len() } else { tampered.len() };
    if let (Some(dst), Some(src)) = (tampered.get_mut(..n), msg.get(..n)) {
        dst.copy_from_slice(src);
    }
    if let Some(b) = tampered.get_mut(0) {
        *b ^= 0x01;
    }
    let tampered_slice = tampered.get(..n).unwrap_or(&[]);
    let tampered_res = good_record
        .and_then(|rec| try_authorize(&otp, rec, GOOD_IMAGE_COUNTER, tampered_slice, vectors::IMAGE_SIG));
    out::kv_str("reject_tampered", describe(&tampered_res));

    // Wrong-key image: the Test Case 2 key presented as the slot's root. Its
    // record hashes to a different digest than slot 0 holds, so the anchor
    // compare refuses it before the signature is even reached.
    let wrongkey_res = wrong_record
        .and_then(|rec| try_authorize(&otp, rec, GOOD_IMAGE_COUNTER, vectors::IMAGE_MSG, vectors::IMAGE_SIG));
    out::kv_str("reject_wrongkey", describe(&wrongkey_res));

    // Rolled-back image: correct key, correct signature, but a counter below the
    // device floor. The rollback verdict rejects.
    let rollback_res = good_record
        .and_then(|rec| try_authorize(&otp, rec, ROLLBACK_IMAGE_COUNTER, vectors::IMAGE_MSG, vectors::IMAGE_SIG));
    out::kv_str("reject_rollback", describe(&rollback_res));

    // --- the combined correctness verdict ----------------------------------
    // Accept the good image; refuse all three bad ones. A refusal is any Err.
    let good_ok = good.is_ok();
    let bad_all_refused =
        tampered_res.is_err() && wrongkey_res.is_err() && rollback_res.is_err();

    if good_ok && bad_all_refused {
        // The handoff is real: on Authorization::Verified the stub sets
        // VTOR/MSP and branches to stage 1, which prints RESULT=PASS and the
        // END sentinel. This arm is the ONLY place the branch exists.
        let entry = match good {
            Ok(entry) => entry,
            // Unreachable given good_ok, but a bootloader does not unwrap.
            Err(_) => return fail("internal: good verdict lost"),
        };
        out::kv_str("handoff", "stage0 -> stage1 (VTOR/MSP/branch, interrupts off)");
        out::kv_hex("handoff_entry", entry as usize);
        // SAFETY: `entry` is `SLOT_BASE`, the stage-1 vector-table base placed
        // by the linker; its word 0 is a valid MSP (_estack) and word 1 a valid
        // reset handler (`stage1_reset`). Reached only via a taken, Verified
        // `BootCommitment`.
        unsafe { handoff::jump_to_slot(entry) }
    }

    // A bad image authorised, or the good one did not: a correctness failure.
    // Stage 0 refuses the handoff, declares FAIL, and halts (on silicon the
    // watchdog resets into the refusal; the device is reflashable).
    fail("verified-boot correctness check failed (see verdict lines above)")
}

/// Provision the software-modeled OTP with the `BRoT` header, slot-0 root-key
/// digest, and the device rollback counter — the state a factory would burn.
///
/// Everything here is `blockle_rot`'s already-host-tested provisioning path;
/// this crate only drives it. The backend is `MockOtp` (RAM), so none of this
/// is irreversible — that is the whole point of `BackendClass::SoftwareMock`.
fn provision() -> Result<DefaultMockOtp, RotError> {
    let layout = Layout::DEFAULT;
    let mut otp: DefaultMockOtp = MockOtp::erased();

    blockle_rot::provision_header(&mut otp, layout, Policy::PERMISSIVE)?;

    let root = RootKeyRecord::new(KeyKind::Hss, vectors::TRUST_ROOT_PUB)?;
    let digest = anchor_digest(0, root);
    {
        let mut anchors = OtpAnchorsMut::open(&mut otp, layout)?;
        anchors.provision(0, &digest, KeyKind::Hss)?;
    }
    {
        let mut counter = OtpCounterMut::open(&mut otp, layout, 0, Policy::PERMISSIVE)?;
        counter.advance(DEVICE_COUNTER)?;
    }
    Ok(otp)
}

/// Build a root-key record, mapping the fixed-length check to a `RotError`.
fn make_record(kind: KeyKind, bytes: &'static [u8]) -> Result<RootKeyRecord<'static>, RotError> {
    RootKeyRecord::new(kind, bytes)
}

/// Run one combined boot decision against the provisioned OTP.
///
/// Opens the (read-only) anchors and counter views, then routes anchor +
/// rollback + signature through `authorize_boot`. The signature closure verifies
/// `(msg, sig)` under the anchored key — twice, combined with
/// `fi::verify_bool_redundant` so a glitch has to land identically in two
/// separate `hss::verify` runs. On success the `#[must_use]` `BootCommitment` is
/// `take()`n (a flow that forgets to inspect it does not compile) and the slot
/// entry returned; on any refusal the attributed `RotError` is returned.
fn try_authorize(
    otp: &DefaultMockOtp,
    root: RootKeyRecord<'_>,
    image_counter: u32,
    msg: &[u8],
    sig: &[u8],
) -> Result<u32, RotError> {
    let layout = Layout::DEFAULT;
    let policy = Policy::PERMISSIVE;

    let anchors = OtpAnchors::open(otp, layout)?;
    let counter = OtpCounter::open(otp, layout, 0, policy)?;

    let request = BootRequest {
        slot: 0,
        image_counter: SignedCounter::from_signed_region(image_counter),
        root_key: root,
        counter_policy: CounterPolicy::BootAtLeast,
    };

    let commitment = authorize_boot(
        &anchors,
        &counter,
        &request,
        policy,
        &mut NoEntropy,
        // The signature closure, over the key the anchor check validated.
        |anchored: &AnchoredKey<'_>| -> VerifyVerdict {
            let key = anchored.key().bytes();
            let first = hss::verify(key, msg, sig).is_ok();
            let second = hss::verify(key, msg, sig).is_ok();
            pqverify::fi::verify_bool_redundant(first, second)
        },
        // on_accept: the thing being authorised — the slot entry point. Run
        // inside the commit gate; the irreversible jump happens only after
        // `take()` returns, per `fi`'s rule.
        || SLOT_BASE,
    )?;

    let (entry, _authorization) = commitment.take()?;
    Ok(entry)
}

/// A short, greppable label for a boot outcome.
fn describe(result: &Result<u32, RotError>) -> &'static str {
    match result {
        Ok(_) => "AUTHORIZED",
        Err(err) => match err {
            RotError::AnchorMismatch => "REFUSED(anchor-mismatch)",
            RotError::SignatureRejected => "REFUSED(signature)",
            RotError::Rollback => "REFUSED(rollback)",
            RotError::Revoked => "REFUSED(revoked)",
            RotError::NotProvisioned => "REFUSED(not-provisioned)",
            RotError::Fault => "REFUSED(fault)",
            _ => "REFUSED(other)",
        },
    }
}

/// A one-line error label, for the provisioning/header paths.
fn describe_err(err: RotError) -> &'static str {
    describe(&Err(err))
}

/// Declare a stage-0 failure and halt. Prints the FAIL verdict and the END
/// sentinel the gate reads, then stops the machine via semihosting.
fn fail(reason: &str) -> ! {
    out::kv_str("reason", reason);
    out::kv_str("verdict", "FAIL");
    out::kv_str("RESULT", "FAIL");
    out::line("END");
    out::exit()
}

// ---------------------------------------------------------------------------
// Stage 1 — the reflashable image at the slot (0x08020000), with its OWN vector
// table. On silicon a separately-linked image; here it shares the ELF so one
// `qemu -kernel` load exercises the whole chain. It runs ONLY after stage 0's
// handoff, which happens only on Authorization::Verified — so its banner is the
// proof the handoff is real.
// ---------------------------------------------------------------------------

/// Stage-1 reset handler. Its address is word 1 of the stage-1 vector table at
/// 0x08020000, branched to by the stage-0 handoff.
///
/// # Safety
///
/// Reached only via [`handoff::jump_to_slot`] with MSP already reloaded and
/// interrupts disabled. It uses only the stack and read-only data, so it does
/// not re-initialise `.bss`/`.data` (the runtime the stub set up is still live);
/// a separately-linked image on silicon would run its own startup here.
#[no_mangle]
#[link_section = ".stage1.text"]
pub unsafe extern "C" fn stage1_reset() -> ! {
    out::line("STAGE1 1");
    out::kv_str("stage", "1 (reflashable image @0x08020000)");
    out::kv_str("reached_via", "stage-0 verified handoff (VTOR/MSP/branch)");
    // Stage 1 only runs because stage 0 authorised the good image AND refused
    // all three bad ones (stage 0 gates the handoff on that). Its execution is
    // the evidence; it declares the verdict the gate reads.
    out::kv_str("verdict", "PASS");
    out::kv_str("RESULT", "PASS");
    out::line("END");
    out::exit()
}

// ---------------------------------------------------------------------------
// Vector tables and fault handlers
// ---------------------------------------------------------------------------

/// Stage-0 reset vector (word 1 of the stage-0 table at 0x08000000).
#[no_mangle]
#[link_section = ".stage0.vectors.reset"]
pub static STAGE0_RESET_VECTOR: unsafe extern "C" fn() -> ! = stage0_reset;

/// Stage-0 NMI and HardFault slots (words 2-3).
#[no_mangle]
#[link_section = ".stage0.vectors.exceptions"]
pub static STAGE0_EXCEPTIONS: [unsafe extern "C" fn() -> !; 2] = [fault_nmi, fault_hard];

/// Stage-1 reset vector (word 1 of the stage-1 table at 0x08020000). The handoff
/// reads this word and branches to it.
#[no_mangle]
#[link_section = ".stage1.vectors.reset"]
pub static STAGE1_RESET_VECTOR: unsafe extern "C" fn() -> ! = stage1_reset;

/// NMI handler. Public only because the vector table names it.
extern "C" fn fault_nmi() -> ! {
    out::line("status=nmi");
    out::line("END");
    out::exit()
}

/// HardFault handler. A fault during the stub prints a line a reader can see
/// instead of the run hanging until a timeout.
extern "C" fn fault_hard() -> ! {
    out::line("status=hardfault");
    out::line("END");
    out::exit()
}

/// Panic handler. Reached only if an overflow check or a slice bound fires
/// inside *this* harness — the verifier core is lint-enforced panic-free. If
/// this line appears, it is a real finding and the run is a failure.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    out::line("status=panic");
    out::line("END");
    out::exit()
}
