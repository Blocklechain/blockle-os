//! Point the linker at the STM32F405 stub memory map, and record the target.
//!
//! The per-part stub linker script lives in `link/stm32f405-stub.ld` (the board
//! crate's `memory.x` is its template). It is passed with an absolute path so
//! the linker finds it regardless of its working directory, and scoped to
//! binaries with `-bins` so only the boot image is linked with this map.
//!
//! This is the Phase-3 analogue of `crates/board-stm32f4/build.rs`; the one
//! difference is the script name, because this image carves flash into a
//! write-protected stage-0 stub and a reflashable stage-1 slot rather than
//! laying down a single blob.

use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("cargo always sets CARGO_MANIFEST_DIR"),
    );
    let script = manifest_dir.join("link").join("stm32f405-stub.ld");

    println!("cargo:rustc-link-arg-bins=-T{}", script.display());

    // So the image can state, in its own semihosting output, which triple it
    // was built for — the same self-identification the board image prints.
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=BOOT_TARGET={target}");

    println!("cargo:rerun-if-changed=link/stm32f405-stub.ld");
    println!("cargo:rerun-if-changed=build.rs");
}
