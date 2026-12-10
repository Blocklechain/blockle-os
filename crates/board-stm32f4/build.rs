//! Point the linker at the STM32F405 memory map, and record the build target.
//!
//! The script lives in the crate root (`memory.x`) rather than in OUT_DIR,
//! because — unlike `bench/firmware`, which templates flash/RAM sizes per
//! board — this crate targets exactly one part, so the map is a concrete file
//! with nothing to substitute. It is passed with an absolute path so the linker
//! finds it regardless of its working directory.

use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("cargo always sets CARGO_MANIFEST_DIR"),
    );
    let script = manifest_dir.join("memory.x");

    // `-bins`: only the board binary is linked with this map. Nothing else in
    // this crate links, but scoping it to binaries keeps the intent explicit.
    println!("cargo:rustc-link-arg-bins=-T{}", script.display());

    // So the image can state, in its own semihosting output, which triple it
    // was built for — the same self-identification the bench firmware prints.
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=BOARD_TARGET={target}");

    println!("cargo:rerun-if-changed=memory.x");
    println!("cargo:rerun-if-changed=build.rs");
}
