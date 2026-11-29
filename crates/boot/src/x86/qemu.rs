//! Exiting QEMU with a status, so the demo is also a test.
//!
//! A bootloader has nowhere to exit to, so the normal end of this stub is
//! [`crate::hang`]. That makes it a demo you watch. For `make verify` to be a
//! check rather than a screenshot, the boot has to end with a status a shell
//! can read, and under QEMU there is a device for exactly that: write a byte to
//! `isa-debug-exit`'s port and the process exits with `(value << 1) | 1`.
//!
//! This is a QEMU-only facility and it is named that way. It is reachable only
//! when the image is built with the `qemu-exit` feature, so no hardware build
//! can contain a path that writes to a port because a test wanted an exit code.
//! On hardware the same completion goes to [`crate::hang`] and the watchdog.

use crate::x86::port;

/// Default `iobase` for QEMU's `isa-debug-exit` device.
///
/// Must match the `-device isa-debug-exit,iobase=...` argument; see
/// `crates/boot/Makefile`.
pub const DEBUG_EXIT_PORT: u16 = 0x00F4;

/// Values this stub writes. QEMU exits with `(value << 1) | 1`, so these become
/// process statuses 33 and 35.
///
/// Two distinct codes rather than one, because "the attestation flow completed"
/// and "the attestation flow ran and rejected something" must not look the same
/// to CI. A QEMU exit of 0 would mean the harness never got here at all.
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum Status {
    /// Every step succeeded, including the negative controls.
    Success = 0x10,
    /// A step that must succeed did not. Details are on the serial log.
    Failure = 0x11,
}

/// Ask QEMU to exit, then stop.
///
/// Diverges either way: if the device is not present the `out` goes nowhere and
/// control falls through to [`crate::hang`], which is the correct behaviour for
/// a boot path that has finished and has nothing to hand over to.
///
/// # Safety
///
/// Writes to [`DEBUG_EXIT_PORT`]. The caller is asserting it is running under
/// QEMU with `isa-debug-exit` at that `iobase`, and that no other device owns
/// the port. On real hardware port 0xF4 belongs to nobody in particular, which
/// is not the same as belonging to us.
pub unsafe fn exit(status: Status) -> ! {
    // SAFETY: the caller has asserted the port is QEMU's debug-exit device.
    unsafe { port::write_u8(DEBUG_EXIT_PORT, status as u8) };
    crate::hang()
}
