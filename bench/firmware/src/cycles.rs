//! The ARMv7-M DWT cycle counter, where one exists.
//!
//! # Why this is allowed to return `None`
//!
//! Three distinct situations, and the output distinguishes them rather than
//! collapsing them into a zero:
//!
//! * **ARMv6-M** (Cortex-M0, M0+). The Data Watchpoint and Trace unit's cycle
//!   counter is not part of the architecture. There is nothing to read, so this
//!   build does not contain the probe.
//! * **ARMv7-M with `DWT_CTRL.NOCYCCNT` set.** The unit exists but the vendor
//!   left the cycle counter out. Detected by reading bit 25 of `DWT_CTRL`.
//! * **A runner that does not implement the registers.** Reads return zero, the
//!   delta is zero across thousands of SHA-256 compressions, and the figure is
//!   discarded as nonsense rather than published as "0 cycles".
//!
//! # Why a non-zero reading from QEMU still is not a cycle count
//!
//! QEMU is a functional emulator. It translates guest instructions to host
//! instructions and has no model of the pipeline, the flash accelerator, the
//! wait states, or the bus. Even if `DWT_CYCCNT` advanced under it, the number
//! would describe QEMU's bookkeeping and not a Cortex-M4. The driver therefore
//! treats DWT figures from an emulated run as diagnostic only and prints "not
//! measured" in the cycles column; the figure it *does* publish from an
//! emulated run is an executed-instruction count, which is a property of the
//! compiled code rather than of the emulator.
//!
//! This probe is kept because the same firmware runs on real silicon unchanged,
//! and on real silicon the number is exactly what the table wants.

/// Human-readable reason the cycle figure is or is not available, emitted with
/// the run so the driver never has to guess.
#[cfg(armv7m)]
pub const REASON: &str = "armv7m-dwt-probed";
#[cfg(armv6m)]
pub const REASON: &str = "armv6m-has-no-dwt-cycle-counter";
#[cfg(kernel_x86)]
pub const REASON: &str = "x86-64-image-is-linked-not-executed";

#[cfg(armv7m)]
mod armv7m {
    /// Debug Exception and Monitor Control Register. Bit 24 is `TRCENA`, which
    /// must be set before the DWT is accessible.
    const DEMCR: *mut u32 = 0xE000_EDFC as *mut u32;
    /// DWT control. Bit 0 is `CYCCNTENA`; bit 25 is `NOCYCCNT`.
    const DWT_CTRL: *mut u32 = 0xE000_1000 as *mut u32;
    /// The cycle counter itself.
    const DWT_CYCCNT: *mut u32 = 0xE000_1004 as *mut u32;

    const TRCENA: u32 = 1 << 24;
    const NOCYCCNT: u32 = 1 << 25;
    const CYCCNTENA: u32 = 1;

    /// Set once by [`enable`]; `read` returns `None` unless the counter was
    /// found to exist.
    static mut PRESENT: bool = false;

    pub fn enable() {
        unsafe {
            DEMCR.write_volatile(DEMCR.read_volatile() | TRCENA);
            let control = DWT_CTRL.read_volatile();
            if control & NOCYCCNT != 0 {
                PRESENT = false;
                return;
            }
            DWT_CYCCNT.write_volatile(0);
            DWT_CTRL.write_volatile(control | CYCCNTENA);
            PRESENT = true;
        }
    }

    #[inline(always)]
    pub fn read() -> Option<u32> {
        unsafe {
            if PRESENT {
                Some(DWT_CYCCNT.read_volatile())
            } else {
                None
            }
        }
    }
}

/// Turn the counter on, if there is one.
pub fn enable() {
    #[cfg(armv7m)]
    armv7m::enable();
}

/// Read the counter.
///
/// `#[inline(always)]`: this is called from inside [`crate::measure`] between
/// the paint and the run, and a call frame there would be counted as stack the
/// operation used.
#[inline(always)]
#[must_use]
pub fn read() -> Option<u32> {
    #[cfg(armv7m)]
    {
        armv7m::read()
    }
    #[cfg(not(armv7m))]
    {
        None
    }
}
