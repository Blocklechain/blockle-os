//! Measuring how much boot stack was actually used.
//!
//! ML-DSA-44 is the largest thing on this stub's stack by a wide margin —
//! `fips204` holds expanded key material and signing temporaries by value, as
//! arrays of polynomial coefficients — and "tens of kilobytes" is the kind of
//! figure that gets quoted, estimated, and then wrong. This module measures it
//! instead.
//!
//! ## Method, and what the number means
//!
//! The entry assembly zeroes the whole of `.bss`, which includes the boot
//! stack, before any Rust runs. After the work is done, [`used_bytes`] scans
//! upward from the bottom of the stack for the first non-zero byte. Everything
//! above it has been written; everything below it has not.
//!
//! That is a **lower bound**, not the figure, and the difference matters:
//!
//! * A frame that only ever stored zeros into some of its bytes is
//!   indistinguishable from untouched stack, so the true high-water mark can be
//!   deeper than this reports.
//! * It is a measurement of one run of one build with one input. Different
//!   optimisation settings, a different `fips204` version, or an ML-DSA signing
//!   attempt that takes more rejection-sampling rounds will all move it.
//!
//! It is still worth having: it is a real number from a real run, it is a floor
//! rather than a guess, and it is enough to tell whether the 1 MiB reservation
//! in `src/arch.rs` is comfortable or marginal. Nothing in this crate publishes
//! a stack figure that did not come from here.

use core::ptr::addr_of;

extern "C" {
    /// Lowest address of the boot stack. Defined in `src/arch.rs`.
    static __blockle_stack_bottom: u8;
    /// One past the highest address of the boot stack — the value loaded into
    /// `%rsp`. Defined in `src/arch.rs`.
    static __blockle_stack_top: u8;
}

/// Total size of the reserved boot stack, in bytes.
#[must_use]
pub fn reserved_bytes() -> Option<usize> {
    // Assembler-defined address symbols. `addr_of!` takes their addresses
    // without reading them, so no `unsafe` is required here; the reads in
    // `used_bytes` are a different matter.
    let bottom = addr_of!(__blockle_stack_bottom) as usize;
    let top = addr_of!(__blockle_stack_top) as usize;
    top.checked_sub(bottom)
}

/// A lower bound on the boot stack used so far, in bytes.
///
/// Returns `None` if the stack symbols are not ordered, which can only mean the
/// assembly in `src/arch.rs` was changed without updating them.
///
/// # Safety
///
/// Reads the stack below the current frame. That memory is mapped — it is part
/// of this image's `.bss` and the identity map covers it — and the read is
/// bounded by the two symbols above. The caller must not be running on a
/// *different* stack than the one those symbols describe; in this stub there is
/// only ever the one, set up by the entry assembly.
#[must_use]
pub unsafe fn used_bytes() -> Option<usize> {
    // Addresses only, as in `reserved_bytes`.
    let bottom = addr_of!(__blockle_stack_bottom);
    let top = addr_of!(__blockle_stack_top);
    let size = (top as usize).checked_sub(bottom as usize)?;

    // SAFETY: the caller has asserted this is the live boot stack. The range is
    // this image's own `.bss`, mapped by the identity map the entry assembly
    // built, and `size` is a non-negative difference of two symbols in the same
    // reservation.
    let stack = unsafe { core::slice::from_raw_parts(bottom, size) };

    // Scan up from the bottom. The stack grows down, so the first non-zero byte
    // from the bottom is the deepest point anything has written.
    let untouched = stack.iter().take_while(|byte| **byte == 0).count();
    size.checked_sub(untouched)
}
