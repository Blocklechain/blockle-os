//! A raw 16550 COM1 writer, for the one window where the `uefi` logger cannot
//! be used: after `ExitBootServices`.
//!
//! Before `ExitBootServices` the loader logs through the `uefi` crate's logger,
//! which writes to the UEFI console; OVMF mirrors that console to the 16550
//! serial port, so `-serial stdio` makes every line gate-readable. After
//! `ExitBootServices` the boot-services console is gone and the logger is
//! disabled by the `uefi` crate itself — but the firmware left the 16550 at the
//! conventional `0x3F8` exactly as it was, so a few `out` instructions still
//! reach the same serial line the gate is reading. That is how the handoff
//! banner and the final `RESULT=` line are emitted once no boot service exists.
//!
//! This is the same device, port, and polled-with-a-bounded-wait shape as
//! `crates/boot/src/x86/uart.rs`; it is re-expressed here (rather than depending
//! on `blockle_boot`) to avoid that crate's `efi_main` symbol, see `Cargo.toml`.

use core::arch::asm;

/// COM1 base I/O port — the conventional first serial port on PC-class hardware
/// and what QEMU's `-serial` attaches to.
const COM1: u16 = 0x03F8;

/// Line status register offset; bit 5 is transmit-holding-register-empty.
const REG_LINE_STATUS: u16 = 5;
const LSR_THR_EMPTY: u8 = 0x20;

/// Bounded wait for the transmitter, so a missing UART loses a byte instead of
/// hanging the machine — the same failure conversion `crates/boot` makes.
const SPIN_LIMIT: u32 = 100_000;

/// Write one byte to the given port.
///
/// # Safety
///
/// The caller asserts `port` is an I/O port it owns and may write. Boot code
/// runs in ring 0, where `out` is permitted.
unsafe fn out_u8(port: u16, value: u8) {
    // SAFETY: forwarded from the caller; `out dx, al` has no effect beyond the
    // named port.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

/// Read one byte from the given port.
///
/// # Safety
///
/// As [`out_u8`]; reading the 16550 line-status register has no side effect
/// beyond clearing error bits this code does not consult.
unsafe fn in_u8(port: u16) -> u8 {
    let value: u8;
    // SAFETY: forwarded from the caller.
    unsafe {
        asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    value
}

fn transmitter_ready() -> bool {
    // SAFETY: COM1 + the line-status offset is a 16550 register; reading it is
    // side-effect free for this driver's purposes.
    let status = unsafe { in_u8(COM1.saturating_add(REG_LINE_STATUS)) };
    status & LSR_THR_EMPTY != 0
}

/// Write one byte to COM1, waiting a bounded time for the transmitter.
pub fn put(byte: u8) {
    let mut spins = SPIN_LIMIT;
    while spins > 0 && !transmitter_ready() {
        spins = spins.saturating_sub(1);
        core::hint::spin_loop();
    }
    // SAFETY: COM1 is the 16550 transmit register; writing a byte to it is the
    // device's entire purpose, and after ExitBootServices nothing else drives
    // it.
    unsafe { out_u8(COM1, byte) };
}

/// Write a string, translating `\n` to `\r\n` so a serial terminal does not
/// staircase.
pub fn write_str(text: &str) {
    for byte in text.as_bytes() {
        if *byte == b'\n' {
            put(b'\r');
        }
        put(*byte);
    }
}

/// Write a string followed by a newline.
pub fn write_line(text: &str) {
    write_str(text);
    write_str("\n");
}

/// Write a usize in decimal, allocation-free.
pub fn write_dec(mut value: usize) {
    if value == 0 {
        put(b'0');
        return;
    }
    let mut digits = [0_u8; 20];
    let mut count = 0_usize;
    while value > 0 {
        if let Some(slot) = digits.get_mut(count) {
            // `value % 10` is 0..=9, so `as u8` cannot truncate.
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = b'0'.wrapping_add((value % 10) as u8);
            }
        }
        count = count.saturating_add(1);
        value /= 10;
    }
    for index in (0..count).rev() {
        if let Some(digit) = digits.get(index) {
            put(*digit);
        }
    }
}

/// Write a `u64` in lowercase hexadecimal, allocation-free, with no leading
/// zeros and no `0x` prefix (the caller prints the prefix). Used by the Phase-4
/// kernel handoff to report load addresses after `ExitBootServices`, where the
/// allocator and the `log` facade are gone. Only compiled for that path so the
/// default Phase-3 gate build carries no unused code.
#[cfg(feature = "kernel-handoff")]
pub fn write_hex(mut value: u64) {
    if value == 0 {
        put(b'0');
        return;
    }
    // 16 nibbles is the most a u64 needs.
    let mut digits = [0_u8; 16];
    let mut count = 0_usize;
    while value > 0 {
        // `value & 0xf` is 0..=15, so `as u8` cannot truncate.
        #[allow(clippy::cast_possible_truncation)]
        let nibble = (value & 0xf) as u8;
        if let Some(slot) = digits.get_mut(count) {
            *slot = if nibble < 10 {
                b'0'.wrapping_add(nibble)
            } else {
                b'a'.wrapping_add(nibble - 10)
            };
        }
        count = count.saturating_add(1);
        value >>= 4;
    }
    for index in (0..count).rev() {
        if let Some(digit) = digits.get(index) {
            put(*digit);
        }
    }
}

/// QEMU's `isa-debug-exit` port and exit values, compiled only with the
/// `qemu-exit` feature so no I/O-port exit path exists in a build a test did not
/// ask for. QEMU exits with `(value << 1) | 1`, so these become process
/// statuses 33 and 35.
#[cfg(feature = "qemu-exit")]
pub mod qemu {
    use super::out_u8;

    const DEBUG_EXIT_PORT: u16 = 0x00F4;

    /// Exit status written to the debug-exit device.
    #[derive(Clone, Copy)]
    #[repr(u8)]
    pub enum Status {
        /// Every check passed, including the negative controls.
        Success = 0x10,
        /// A check that had to pass did not.
        Failure = 0x11,
    }

    /// Ask QEMU to exit with `status`. If the device is absent the `out` goes
    /// nowhere and the caller should fall through to a hang.
    ///
    /// # Safety
    ///
    /// Writes [`DEBUG_EXIT_PORT`]. The caller asserts the image is running
    /// under QEMU with `isa-debug-exit` at that `iobase` and nothing else owns
    /// the port.
    pub unsafe fn exit(status: Status) {
        // SAFETY: forwarded from the caller.
        unsafe { out_u8(DEBUG_EXIT_PORT, status as u8) };
    }
}
