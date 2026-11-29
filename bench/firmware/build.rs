//! Turns the target triple into cfgs and a memory map.
//!
//! Two jobs.
//!
//! **Cfgs.** `cfg(target_arch = "arm")` cannot tell a Cortex-M0+ from a
//! Cortex-M4, and the difference matters here: ARMv6-M has no DWT cycle counter
//! in the architecture, so the M0+ build must not even try to read one. Reading
//! `TARGET` in a build script is the stable way to make that distinction;
//! `cfg(target_feature = "v7")` is not guaranteed stable for ARM.
//!
//! **Memory map.** The two Cortex-M targets are measured on different emulated
//! boards, because an ML-DSA-44 verification needs more stack than the 64 KiB
//! the only ARMv6-M board QEMU models has. So `link/thumb.ld.in` is a template
//! and the flash and RAM sizes are substituted here per target. A board with
//! more RAM does not change any measured quantity — the Cortex-M4 HSS stack
//! figure is byte-identical on `lm3s6965evb` and `mps2-an386` — it only decides
//! whether the larger operations can be watermarked at all instead of faulting.

use std::path::PathBuf;

/// Flash and SRAM sizes, as linker-script length expressions, for each target.
///
/// These are the emulated boards' real sizes, not padding chosen to make
/// something fit. `bench/src/firmware.rs` names the matching QEMU machine, and
/// the two have to agree: an image linked for 4 MiB of SRAM and run on a 64 KiB
/// board would fault on its first stack push.
fn memory_map(target: &str) -> Option<(&'static str, &'static str)> {
    if target.starts_with("thumbv6") {
        // qemu -machine lm3s6965evb: Stellaris LM3S6965, 256 KiB flash, 64 KiB SRAM.
        Some(("256K", "64K"))
    } else if target.starts_with("thumbv7") {
        // qemu -machine mps2-an386: ARM MPS2 AN386, 4 MiB ZBT SRAM at 0 used as
        // code memory, 4 MiB SRAM at 0x20000000.
        Some(("4M", "4M"))
    } else {
        None
    }
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(armv6m)");
    println!("cargo:rustc-check-cfg=cfg(armv7m)");
    println!("cargo:rustc-check-cfg=cfg(kernel_x86)");

    let target = std::env::var("TARGET").unwrap_or_default();

    if target.starts_with("thumbv6") {
        println!("cargo:rustc-cfg=armv6m");
    } else if target.starts_with("thumbv7") {
        println!("cargo:rustc-cfg=armv7m");
    } else if target.starts_with("x86_64") {
        println!("cargo:rustc-cfg=kernel_x86");
    }

    // So the firmware can state, in its own output, which triple it was built
    // for. The driver cross-checks this against the triple it asked for; a
    // mismatch would mean the table is attributing a number to the wrong part.
    println!("cargo:rustc-env=BENCH_TARGET={target}");

    if let Some((flash, ram)) = memory_map(&target) {
        let template = std::fs::read_to_string("link/thumb.ld.in")
            .expect("link/thumb.ld.in is part of this crate and must be readable");
        let script = template
            .replace("@FLASH_LEN@", flash)
            .replace("@RAM_LEN@", ram);

        let out_dir = PathBuf::from(
            std::env::var("OUT_DIR").expect("cargo always sets OUT_DIR for a build script"),
        );
        let path = out_dir.join("link-generated.ld");
        std::fs::write(&path, script).expect("writing the generated linker script");

        // `-bins` rather than the crate-wide form: only the firmware binaries
        // are linked, and applying a Cortex-M memory map to anything else would
        // be nonsense.
        println!("cargo:rustc-link-arg-bins=-T{}", path.display());
        println!("cargo:rustc-env=BENCH_FLASH_LEN={flash}");
        println!("cargo:rustc-env=BENCH_RAM_LEN={ram}");
    } else {
        println!("cargo:rustc-env=BENCH_FLASH_LEN=n/a");
        println!("cargo:rustc-env=BENCH_RAM_LEN=n/a");
    }

    println!("cargo:rerun-if-changed=link/thumb.ld.in");
    println!("cargo:rerun-if-changed=link/x86_64.ld");
    println!("cargo:rerun-if-changed=build.rs");
}
