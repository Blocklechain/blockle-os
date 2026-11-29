//! x86-64 platform support for the boot stub.
//!
//! Everything in here is the support cast: a console, a way to find the image's
//! own bytes, a way to measure the stack, and a way to exit QEMU. The decision
//! this platform exists to serve lives in [`crate::authorize`], and the
//! attestation flow in [`crate::attest`]; neither of them knows what a port is.
//!
//! The split is on purpose. The Cortex-M targets will get a `cortex_m` module
//! with a different console (a memory-mapped UART), a different way to find the
//! image (flash addresses from a part's linker script), and no QEMU exit at
//! all — and none of that should require touching the measurement or the
//! signing code.

pub mod image;
pub mod port;
pub mod stack;
pub mod uart;

#[cfg(feature = "qemu-exit")]
pub mod qemu;
