//! 16550 UART driver — the boot console.
//!
//! A boot stub needs exactly one output device and it needs it to work before
//! anything else does. The 16550 is that device on x86: eight byte-wide
//! registers at a fixed I/O port, no enumeration, no memory mapping, no
//! interrupt wiring, usable within a dozen instructions of entry. Both QEMU and
//! essentially every PC-class machine present one at 0x3F8.
//!
//! ## Why it never returns an error
//!
//! [`Uart16550`] implements [`crate::fmt::Sink`], whose `put` cannot fail. That
//! is not optimism; it is the only honest shape for this device. There is no
//! error a bootloader could do anything with — the console *is* the error
//! reporting path, so "reporting a console failure" has nowhere to go.
//!
//! The one thing that must not happen is a hang. The transmit-holding-register
//! -empty bit in the line status register will never set if the UART is absent,
//! and a naive `while !ready {}` on a machine without one is a device that
//! appears to brick on first boot. [`Uart16550::put`] bounds its wait and then
//! writes anyway, dropping the byte rather than the boot. See
//! [`SPIN_LIMIT`].

use crate::fmt::Sink;
use crate::x86::port;

/// COM1. The conventional first serial port on PC-class hardware, and what
/// QEMU's `-serial` attaches to by default.
pub const COM1: u16 = 0x03F8;

/// How many line-status reads to wait for the transmitter before giving up on
/// a byte.
///
/// Sized to be far longer than a real UART ever needs — at 115200 baud a
/// character takes about 87 microseconds, which is a few thousand reads of a
/// port on anything modern — and short enough that a missing UART costs
/// microseconds per byte instead of forever. The failure mode this converts is
/// "the device hangs before printing anything" into "the device boots with no
/// log", which is the one a technician can diagnose.
const SPIN_LIMIT: u32 = 100_000;

// Register offsets from the base port. Named rather than inlined because
// `base + 3` is not self-explanatory and getting one of them wrong gives a
// console that mostly works.
const REG_DATA: u16 = 0; // transmit/receive buffer (DLAB=0), divisor low (DLAB=1)
const REG_INT_ENABLE: u16 = 1; // interrupt enable (DLAB=0), divisor high (DLAB=1)
const REG_FIFO_CTRL: u16 = 2;
const REG_LINE_CTRL: u16 = 3;
const REG_MODEM_CTRL: u16 = 4;
const REG_LINE_STATUS: u16 = 5;

/// Line status bit 5: transmit holding register empty.
const LSR_THR_EMPTY: u8 = 0x20;

/// A polled 16550 at a fixed I/O port.
///
/// Polled, not interrupt-driven: there is no interrupt descriptor table at this
/// point in boot, and installing one so the console can be asynchronous would
/// be a larger and more fragile thing than the console.
pub struct Uart16550 {
    base: u16,
}

impl Uart16550 {
    /// Take the UART at `base` and configure it for 115200 8N1.
    ///
    /// # Safety
    ///
    /// `base` must be the base port of a 16550-compatible UART that nothing
    /// else is driving. Constructing two of these for the same port, or naming
    /// a port that belongs to another device, writes device registers that this
    /// code does not own.
    ///
    /// Initialising rather than assuming: QEMU's UART happens to be usable
    /// without setup, and real firmware leaves it in whatever state its own
    /// console code wanted. Writing the divisor and line control costs six
    /// `out` instructions and removes the firmware from the picture.
    #[must_use]
    pub unsafe fn new(base: u16) -> Self {
        let uart = Self { base };
        // SAFETY: the caller has asserted `base` is a 16550 it owns. The
        // sequence below is the standard 16550 setup and touches only that
        // device's eight registers.
        unsafe {
            // No interrupts: this console is polled.
            uart.write_reg(REG_INT_ENABLE, 0x00);
            // DLAB on, so the next two writes address the divisor latch.
            uart.write_reg(REG_LINE_CTRL, 0x80);
            // Divisor 1 of the 115200 Hz base clock == 115200 baud.
            uart.write_reg(REG_DATA, 0x01);
            uart.write_reg(REG_INT_ENABLE, 0x00);
            // DLAB off; 8 data bits, no parity, 1 stop bit.
            uart.write_reg(REG_LINE_CTRL, 0x03);
            // Enable and clear both FIFOs, 14-byte trigger level.
            uart.write_reg(REG_FIFO_CTRL, 0xC7);
            // DTR, RTS, and OUT2. OUT2 gates the interrupt line on a PC and is
            // set here only because leaving it clear is the kind of difference
            // that makes a driver work in QEMU and not on hardware.
            uart.write_reg(REG_MODEM_CTRL, 0x0B);
        }
        uart
    }

    /// The base I/O port this instance drives.
    #[must_use]
    pub const fn base(&self) -> u16 {
        self.base
    }

    /// # Safety
    /// `offset` must be one of this UART's register offsets.
    unsafe fn write_reg(&self, offset: u16, value: u8) {
        // `saturating_add` rather than `+`: the crate denies arithmetic that
        // could panic, and a u16 port address plus a small offset is exactly
        // the kind of addition that is obviously fine right up until someone
        // passes a base near 0xFFFF.
        // SAFETY: forwarded from the caller.
        unsafe { port::write_u8(self.base.saturating_add(offset), value) }
    }

    /// # Safety
    /// `offset` must be one of this UART's register offsets.
    unsafe fn read_reg(&self, offset: u16) -> u8 {
        // SAFETY: forwarded from the caller.
        unsafe { port::read_u8(self.base.saturating_add(offset)) }
    }

    /// Whether the transmitter can accept a byte right now.
    fn transmitter_ready(&self) -> bool {
        // SAFETY: `REG_LINE_STATUS` is one of this UART's registers, and
        // reading the 16550 line status register has no side effects beyond
        // clearing the error bits this driver does not consult.
        let status = unsafe { self.read_reg(REG_LINE_STATUS) };
        status & LSR_THR_EMPTY != 0
    }
}

impl Sink for Uart16550 {
    /// Write one byte, waiting a bounded time for the transmitter.
    ///
    /// If the wait expires the byte is written anyway. On a working UART that
    /// branch is never taken; on a missing one it means the boot continues and
    /// loses its log, rather than spinning forever in a loop whose exit
    /// condition depends on hardware that is not there.
    fn put(&mut self, byte: u8) {
        let mut spins = SPIN_LIMIT;
        while spins > 0 && !self.transmitter_ready() {
            spins = spins.saturating_sub(1);
            core::hint::spin_loop();
        }
        // SAFETY: `REG_DATA` is this UART's transmit register and writing a
        // byte to it is the device's entire purpose.
        unsafe { self.write_reg(REG_DATA, byte) }
    }
}
