//! x86 port I/O.
//!
//! `in` and `out` are instructions against a separate 16-bit address space, not
//! memory accesses, so there is no Rust expression for them and no way to reach
//! them except inline assembly. This module is the whole of that assembly in
//! the crate: two instructions, wrapped once.

use core::arch::asm;

/// Write a byte to an I/O port.
///
/// # Safety
///
/// Port I/O is a write to a device register. The caller is asserting that
/// `port` is a register it is allowed to write and that `value` means what it
/// intends there. Nothing in the type system can check this: the same
/// instruction that writes a character to a UART can, at a different port,
/// reset the machine or reprogram the interrupt controller.
///
/// Also requires CPL 0 (or IOPL permitting), which holds for everything in this
/// crate — boot code runs in ring 0 by construction.
pub unsafe fn write_u8(port: u16, value: u8) {
    // SAFETY: the caller has asserted the port is safe to write. `nomem`
    // because this touches no memory the compiler models; `nostack` because it
    // uses no stack; `preserves_flags` because `out` does not write flags.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Read a byte from an I/O port.
///
/// # Safety
///
/// As [`write_u8`]. Reads are not automatically harmless: on some devices
/// reading a register has side effects — it clears an interrupt, pops a FIFO,
/// or advances an index.
#[must_use]
pub unsafe fn read_u8(port: u16) -> u8 {
    let value: u8;
    // SAFETY: as above. The read is from a device register the caller has
    // asserted is safe to read.
    unsafe {
        asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}
