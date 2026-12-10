//! The kernel serial console.
//!
//! Reused wholesale from the boot stub: the 16550 driver, the `core::fmt`-free
//! byte formatters, and the `Sink` trait are all in `blockle_boot` and proven
//! on the metal there. A kernel console is the same device with the same
//! constraints (no allocator, must work before anything else, a missing UART
//! must not hang), so re-exporting is the honest move — there is nothing a
//! second copy would do differently.

pub use blockle_boot::fmt::{
    write_dec_u64, write_field_hex, write_hex, write_hex_u64, write_line, write_str, Sink,
};
pub use blockle_boot::x86::uart::{Uart16550, COM1};

/// Construct the COM1 console.
///
/// # Safety
///
/// COM1 is the conventional 16550 base in QEMU and on PC-class hardware, and
/// nothing else in this image drives it. The caller must not construct a second
/// `Uart16550` for the same port. Boot code runs in ring 0, so port I/O is
/// permitted.
#[must_use]
pub unsafe fn com1() -> Uart16550 {
    // SAFETY: forwarded to the caller — COM1 is a 16550 this image owns and
    // drives nowhere else.
    unsafe { Uart16550::new(COM1) }
}
