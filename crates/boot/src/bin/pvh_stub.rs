//! # The BlockleOS boot stub, as a bootable x86-64 image
//!
//! `qemu-system-x86_64 -kernel` this file's build output and it will:
//!
//! 1. enter at `_blockle_start32` in 32-bit protected mode with paging off,
//! 2. zero `.bss`, build a 4 GiB identity map, enter long mode, set up a stack,
//!    and call into Rust (all in `blockle_boot::arch`),
//! 3. bring up a 16550 UART so there is somewhere to say what happened,
//! 4. SHA-256 its own loaded bytes, located from linker symbols,
//! 5. derive an ML-DSA-44 identity from a seed baked into the image,
//! 6. sign a fixed-layout record binding the measurement to that identity,
//! 7. verify the signature back through `pqverify` — the verifier core, not the
//!    signer's own code — and require a one-bit mutation to be rejected,
//! 8. verify an RFC 8554 Appendix F HSS vector, to show the LMS path running on
//!    bare metal too,
//! 9. report a measured lower bound on stack used, and
//! 10. print the trust statement and stop.
//!
//! Every one of those steps prints what it did. Step 10 prints what none of it
//! proves, which is the step that most often goes missing.
//!
//! ## This is not an attestation
//!
//! The signing seed is a 32-byte ASCII constant in this image's `.rodata`, and
//! the log prints its address. Anyone who can read the image can rederive the
//! private key. There is no TPM, no secure element, and nothing measured this
//! image before it ran. See `blockle_boot::attest::TRUST_STATEMENT`, which is
//! printed verbatim at the end of every boot.
//!
//! ## Exit status
//!
//! Under QEMU with `-device isa-debug-exit,iobase=0xf4`, the stub exits 33 when
//! every check passed and 35 when any did not, which is what makes `make -C
//! crates/boot verify` a test rather than a screenshot. Without that device the
//! writes go nowhere and the stub halts, which is what a bootloader does.

#![no_std]
#![no_main]
// The same no-panic contract as the library. A `[[bin]]` is its own crate, so
// the lints have to be restated; leaving them off here would mean the one crate
// that actually runs on the metal is the one not checked.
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

// This image is a PVH kernel. Building it for anything else produces something
// that cannot run, so say so at compile time rather than at `-kernel` time.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
compile_error!(
    "blockle-boot-pvh is an x86-64 bare-metal PVH image. \
     Build it with --target x86_64-unknown-none; see crates/boot/Makefile."
);

use blockle_boot::attest::{self, Identity, Record, DEVELOPMENT_SEED, TRUST_STATEMENT};
use blockle_boot::fmt::{
    write_dec_u64, write_field_hex, write_hex, write_hex_u64, write_line, write_str, Sink,
};
use blockle_boot::measure;
use blockle_boot::x86::qemu::{self, Status};
use blockle_boot::x86::uart::{Uart16550, COM1};
use blockle_boot::x86::{image, stack};

/// RFC 8554 Appendix F, Test Case 1 — a two-level HSS key, message, and
/// signature.
///
/// Included from `pqverify`'s own fixture directory rather than copied, so
/// there is exactly one set of official vector bytes in the repository and no
/// opportunity for a stale duplicate to pass while the real one fails. The
/// provenance of these files is documented in
/// `crates/pqverify/tests/vectors/README.md`.
///
/// They are here because `cargo test` proves the verifier works on an
/// aarch64 host with `std`. That is not the claim that matters: the claim is
/// that it works with no allocator, no OS, and no host-compiler assumptions.
/// Verifying an official vector inside the boot path is the cheapest honest
/// evidence for that — 2.9 KiB of `.rodata`, and it runs where the product
/// runs.
const RFC8554_TC1_PUB: &[u8] = include_bytes!("../../../pqverify/tests/vectors/tc1_pub.bin");
const RFC8554_TC1_MSG: &[u8] = include_bytes!("../../../pqverify/tests/vectors/tc1_msg.bin");
const RFC8554_TC1_SIG: &[u8] = include_bytes!("../../../pqverify/tests/vectors/tc1_sig.bin");

/// Tally of checks, so the exit status reflects all of them rather than the
/// last one.
///
/// A boot path that returns early on the first failure tells you less: the
/// interesting output is often "the signature verified but the negative control
/// also verified", and you only see that by running both.
struct Checks {
    passed: u32,
    failed: u32,
}

impl Checks {
    const fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
        }
    }

    /// Record and print the outcome of one check.
    fn record(&mut self, console: &mut impl Sink, name: &str, ok: bool, detail: &str) {
        if ok {
            self.passed = self.passed.saturating_add(1);
            write_str(console, "  [ ok ]  ");
        } else {
            self.failed = self.failed.saturating_add(1);
            write_str(console, "  [FAIL]  ");
        }
        write_str(console, name);
        if !detail.is_empty() {
            write_str(console, "  (");
            write_str(console, detail);
            write_str(console, ")");
        }
        write_str(console, "\n");
    }
}

/// Rust entry point. Called by `_blockle_start64` once there is a stack.
///
/// `start_info` is the physical address of the loader's `hvm_start_info`, from
/// `%ebx` at handover. This stub reports it and does not parse it; a kernel
/// would read the memory map and command line out of it, and would have to
/// treat every field as untrusted input from outside the measurement.
///
/// `#[no_mangle]` and `extern "C"` because the entry assembly calls it by name;
/// the symbol is `blockle_boot::arch::X86_64_RUST_ENTRY_SYMBOL`.
#[no_mangle]
pub extern "C" fn blockle_boot_main(start_info: u64) -> ! {
    // SAFETY: COM1 is the conventional 16550 base on PC-class hardware and in
    // QEMU, nothing else in this image drives it, and this is the only
    // `Uart16550` constructed on the normal path. Boot code runs in ring 0, so
    // port I/O is permitted.
    let mut console = unsafe { Uart16550::new(COM1) };
    let mut checks = Checks::new();

    banner(&mut console, start_info);

    // --- 1. Measure this image ------------------------------------------
    //
    // First, before anything else writes anywhere. Nothing in the boot path
    // writes to .text, .rodata or .data, but taking the measurement before the
    // rest of the flow runs means that stays true by construction rather than
    // by review.
    write_line(&mut console, "[1] measuring this image");
    let Some(bounds) = image::bounds() else {
        write_line(
            &mut console,
            "  [FAIL]  linker symbols out of order; wrong linker script?",
        );
        // SAFETY: see the `qemu::exit` call at the end of this function.
        unsafe { qemu::exit(Status::Failure) }
    };
    // SAFETY: the entry assembly identity-maps the first 4 GiB before any Rust
    // runs, and the linker script's ASSERT keeps the image inside that range,
    // so every byte of [__image_start, __image_end) is mapped and readable.
    // Nothing writes to that range: it is the entry code, .text, .rodata and
    // .data, and the stack and page tables are in .bss, outside it.
    let image_bytes = unsafe { image::as_slice(bounds) };
    let measurement = measure::digest(bounds.base, image_bytes);

    write_str(&mut console, "  image.base   = ");
    write_hex_u64(&mut console, measurement.base);
    write_str(&mut console, "\n  image.len    = ");
    write_dec_u64(&mut console, measurement.len);
    write_line(&mut console, " bytes");
    write_str(&mut console, "  image.sha256 = ");
    write_hex(&mut console, &measurement.digest);
    write_line(&mut console, "");
    checks.record(
        &mut console,
        "image located and hashed",
        measurement.len > 0,
        "",
    );

    // --- 2. Derive the identity -----------------------------------------
    write_line(&mut console, "\n[2] deriving the ML-DSA-44 identity");
    write_str(&mut console, "  seed         = ");
    write_hex(&mut console, &DEVELOPMENT_SEED);
    write_line(&mut console, "");
    write_str(&mut console, "  seed address = ");
    write_hex_u64(&mut console, DEVELOPMENT_SEED.as_ptr() as u64);
    write_line(
        &mut console,
        "   <-- inside the measured image, in cleartext",
    );

    let identity = Identity::from_seed(&DEVELOPMENT_SEED);
    let public_key = identity.public_key();
    write_str(&mut console, "  pubkey.len   = ");
    write_dec_u64(&mut console, public_key.len() as u64);
    write_line(&mut console, " bytes");
    write_str(&mut console, "  pubkey.sha256= ");
    write_hex(&mut console, &measure::digest_of(public_key));
    write_line(&mut console, "");

    // --- 3. Build and sign the record -----------------------------------
    write_line(&mut console, "\n[3] signing the measurement");
    let record = match Record::new(&measurement, public_key) {
        Ok(record) => record,
        Err(error) => {
            checks.record(&mut console, "record built", false, error.as_str());
            // SAFETY: see the `qemu::exit` call at the end of this function.
            unsafe { qemu::exit(Status::Failure) }
        }
    };
    let signature = match identity.sign(&record) {
        Ok(signature) => signature,
        Err(error) => {
            checks.record(&mut console, "record signed", false, error.as_str());
            // SAFETY: see the `qemu::exit` call at the end of this function.
            unsafe { qemu::exit(Status::Failure) }
        }
    };
    write_str(&mut console, "  context      = \"");
    write_str(
        &mut console,
        core::str::from_utf8(attest::CONTEXT).unwrap_or("?"),
    );
    write_line(&mut console, "\"");
    write_str(&mut console, "  variant      = ");
    write_line(
        &mut console,
        "FIPS 204 deterministic (rnd = 32 zero bytes); no RNG on this platform",
    );
    write_str(&mut console, "  sig.sha256   = ");
    write_hex(&mut console, &measure::digest_of(&signature));
    write_line(&mut console, "");
    checks.record(&mut console, "measurement signed", true, "");

    // --- 4. Verify, through the verifier core, both ways ----------------
    write_line(
        &mut console,
        "\n[4] verifying through pqverify (the verifier core, not the signer)",
    );
    let positive = attest::verify(public_key, &record, &signature);
    checks.record(
        &mut console,
        "valid signature accepted",
        positive.is_ok(),
        match positive {
            Ok(()) => "",
            Err(error) => error.as_str(),
        },
    );

    // Negative controls. A verifier that returns Ok unconditionally passes
    // every positive test ever written, including the RFC's own vectors, so the
    // only evidence that this one is doing anything is that it refuses.
    let mutated_record = record.with_flipped_digest_bit();
    checks.record(
        &mut console,
        "one bit flipped in the measurement -> rejected",
        attest::verify(public_key, &mutated_record, &signature).is_err(),
        "",
    );

    let mut mutated_signature = signature;
    if let Some(byte) = mutated_signature.get_mut(0) {
        *byte ^= 0x01;
    }
    checks.record(
        &mut console,
        "one bit flipped in the signature -> rejected",
        attest::verify(public_key, &record, &mutated_signature).is_err(),
        "",
    );

    let mut mutated_key = *public_key;
    if let Some(byte) = mutated_key.get_mut(0) {
        *byte ^= 0x01;
    }
    checks.record(
        &mut console,
        "one bit flipped in the public key -> rejected",
        attest::verify(&mutated_key, &record, &signature).is_err(),
        "",
    );

    checks.record(
        &mut console,
        "truncated signature -> rejected",
        attest::verify(public_key, &record, &[]).is_err(),
        "",
    );

    // --- 5. The LMS path, on an official vector, on the metal -----------
    write_line(
        &mut console,
        "\n[5] RFC 8554 Appendix F test case 1 (HSS/LMS), verified here",
    );
    checks.record(
        &mut console,
        "official HSS vector accepted",
        pqverify::hss::verify(RFC8554_TC1_PUB, RFC8554_TC1_MSG, RFC8554_TC1_SIG).is_ok(),
        "",
    );
    checks.record(
        &mut console,
        "official HSS vector with a different message -> rejected",
        pqverify::hss::verify(
            RFC8554_TC1_PUB,
            b"not the vector's message",
            RFC8554_TC1_SIG,
        )
        .is_err(),
        "",
    );

    // --- 6. The machine-readable block ----------------------------------
    //
    // Everything above is for a person. This is for `tools/check_boot.py`: one
    // field per line, `name=<hex>`, no wrapping, so the host can recompute the
    // digest from the ELF and compare it against what the device reported.
    write_line(&mut console, "\n----- BEGIN BLOCKLE-OS ATTESTATION -----");
    write_field_hex(&mut console, "record", record.as_bytes());
    write_field_hex(&mut console, "pubkey", public_key);
    write_field_hex(&mut console, "signature", &signature);
    write_line(&mut console, "----- END BLOCKLE-OS ATTESTATION -----");

    // --- 7. Measured, not estimated -------------------------------------
    write_line(&mut console, "\n[6] measured on this run");
    // SAFETY: this is the only stack in this image, the one the entry assembly
    // set up from the symbols `stack::used_bytes` reads, and it was zeroed by
    // the same code before any Rust ran.
    let used = unsafe { stack::used_bytes() };
    match (used, stack::reserved_bytes()) {
        (Some(used), Some(reserved)) => {
            write_str(&mut console, "  boot stack used (lower bound) = ");
            write_dec_u64(&mut console, used as u64);
            write_str(&mut console, " of ");
            write_dec_u64(&mut console, reserved as u64);
            write_line(&mut console, " bytes reserved");
            write_line(
                &mut console,
                "    method: .bss was zeroed before use; this is the distance from\n\
                 \x20   the bottom of the stack to the first non-zero byte. A frame that\n\
                 \x20   only stored zeros is indistinguishable from untouched stack, so\n\
                 \x20   the true high-water mark can be higher. One run, one build.",
            );
        }
        _ => write_line(
            &mut console,
            "  boot stack: symbols out of order, not measured",
        ),
    }
    write_line(
        &mut console,
        "  cycles / wall time: NOT MEASURED. This runs under QEMU TCG emulation,\n\
         \x20   which says nothing about cycles on real silicon. See bench/.",
    );

    // --- 8. What none of this proves ------------------------------------
    write_line(
        &mut console,
        "\n----- WHAT THIS DOES AND DOES NOT ESTABLISH -----",
    );
    write_line(&mut console, TRUST_STATEMENT);
    write_line(
        &mut console,
        "-------------------------------------------------",
    );

    write_str(&mut console, "\nchecks passed: ");
    write_dec_u64(&mut console, u64::from(checks.passed));
    write_str(&mut console, ", failed: ");
    write_dec_u64(&mut console, u64::from(checks.failed));
    write_line(&mut console, "");

    let status = if checks.failed == 0 {
        write_line(&mut console, "boot stub: complete");
        Status::Success
    } else {
        write_line(&mut console, "boot stub: FAILED");
        Status::Failure
    };

    // SAFETY: the Makefile runs this image with
    // `-device isa-debug-exit,iobase=0xf4`, which is what owns this port. On
    // hardware, or under a QEMU without that device, the write goes nowhere and
    // `qemu::exit` falls through to `hang()` — which is the correct end for a
    // boot path with nothing to hand over to.
    unsafe { qemu::exit(status) }
}

/// Everything that identifies the build, printed before any of the work.
///
/// A boot log without a version is a boot log you cannot correlate with
/// anything. The target triple is in here because this image's digest depends
/// on the compiler and the flags, so "which build is this" is part of reading
/// the measurement.
fn banner(console: &mut impl Sink, start_info: u64) {
    write_line(
        console,
        "\n================================================",
    );
    write_line(console, " BlockleOS boot stub");
    write_str(console, " crate ");
    write_str(console, env!("CARGO_PKG_NAME"));
    write_str(console, " ");
    write_line(console, env!("CARGO_PKG_VERSION"));
    write_line(console, " target x86_64-unknown-none, boot protocol PVH");
    write_str(console, " hvm_start_info at ");
    write_hex_u64(console, start_info);
    write_line(console, "  (reported, not parsed)");
    write_line(
        console,
        "================================================\n",
    );
    write_line(
        console,
        "Reached 64-bit Rust from 32-bit protected mode: .bss zeroed, 4 GiB\n\
         identity map built with 2 MiB pages, long mode entered, stack set up.\n",
    );
}

/// Where a panic goes.
///
/// There should be none: the library and this binary both deny the lints that
/// produce panicking constructs. This exists because `no_std` requires it, and
/// because "there should be none" is not the same as "there are none" —
/// arithmetic in a dependency, or a future edit here, can still get there.
///
/// It brings up its own UART rather than reusing one, because by definition the
/// state of everything else is unknown at this point. It does **not** exit QEMU
/// with success: a panic must never be able to make `make verify` pass.
#[panic_handler]
fn on_panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: a panic means the normal flow is abandoned, so the `Uart16550`
    // constructed in `blockle_boot_main` is no longer being used. Re-taking
    // COM1 here is the last useful action available.
    let mut console = unsafe { Uart16550::new(COM1) };
    write_line(
        &mut console,
        "\n!!! boot stub PANICKED. A bootloader must not do this. Halting.",
    );
    // SAFETY: as the `qemu::exit` in `blockle_boot_main`, and with the failing
    // status so no harness can read a panic as a pass.
    unsafe { qemu::exit(Status::Failure) }
}
