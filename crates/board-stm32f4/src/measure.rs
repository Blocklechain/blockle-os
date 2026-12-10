//! Stack high-water watermark and the instruction-count markers.
//!
//! This is the same paint-0xC0DEFACE-and-scan technique the bench firmware
//! uses, reproduced here so the figure is measured on the STM32F405's real map
//! rather than inferred. The stack high-water mark and the instruction count
//! are properties of the compiled code and its input, so they are byte-for-byte
//! the same here as on the `mps2-an386` ruler board for any operation that fits
//! both — which is what lets a `netduinoplus2` (real-map) number and an
//! `mps2-an386` (headroom) number describe the same verifier.
//!
//! See `src/main.rs` for why the loops below are inlined and why the operation
//! is reached through an opaque pointer.

use crate::semihost as out;

/// The stack paint pattern. A value no plausible piece of verifier state equals
/// by accident: not zero, not 0xFF, not an ASCII run, not a small integer. A
/// collision would have to be an exact 32-bit match at the single lowest
/// touched word, which would make the reported high-water mark too small —
/// hence a deliberately odd constant.
pub const PATTERN: u32 = 0xC0DE_FACE;

extern "C" {
    /// Lowest address the paint loop may write — the end of `.bss`, so
    /// everything above it is stack and nothing else (set by `memory.x`).
    static _paint_floor: u8;
    /// Top of stack: the value the vector table loads into SP.
    static _stack_top: u8;
}

/// The result of one measured run.
pub struct Measurement {
    /// The operation's own status: 0 for a successful verification, otherwise
    /// the `pqverify::Error` code.
    pub status: u32,
    /// Stack pointer at the moment the window was painted.
    pub paint_hi: usize,
    /// Lowest address found dirty after the run.
    pub dirty_lo: usize,
    /// `paint_hi - dirty_lo`: the high-water mark.
    pub stack_bytes: usize,
    /// Size of the painted window, for context.
    pub window_bytes: usize,
    /// Stack consumed *above* the measurement ceiling (`_stack_top - paint_hi`):
    /// the reset and harness frames. The rig's own self-check — tens of
    /// kilobytes here would mean the operation was inlined above the ceiling and
    /// the figure is a flattering undercount that must be rejected.
    pub headroom_bytes: usize,
    /// True if the window was exhausted, making `stack_bytes` a lower bound.
    pub saturated: bool,
}

/// Start of the measured region. The TCG instruction counter switches on when
/// this symbol's first instruction executes. The name matches the one
/// `bench/qemu-plugin/insncount.c` and the bench driver look up in the ELF, so
/// the existing plugin counts this image unchanged.
///
/// `#[inline(never)]` with a body the optimiser cannot merge with
/// [`bench_marker_stop`]: identical-code folding would collapse two empty
/// functions into one symbol and the counter would never switch off.
#[inline(never)]
#[no_mangle]
pub extern "C" fn bench_marker_start() {
    // The default asm options make this a full optimisation barrier, which is
    // the entire point of a marker. A barrier the compiler may move is not one.
    unsafe { core::arch::asm!("nop") }
}

/// End of the measured region.
#[inline(never)]
#[no_mangle]
pub extern "C" fn bench_marker_stop() {
    unsafe { core::arch::asm!("nop", "nop") }
}

/// Current stack pointer.
#[inline(always)]
#[must_use]
pub fn stack_pointer() -> usize {
    let value: usize;
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Paint, run, scan.
///
/// The paint and scan loops are inlined into this function on purpose: if
/// painting were a call, its own frame would sit below the recorded stack
/// pointer, inside the region it was about to fill. `write_volatile`/
/// `read_volatile` keep the loops from being lowered to `memset`/`memcmp`
/// calls, which would do the same thing.
///
/// # Safety
///
/// The caller must guarantee `[_paint_floor, SP)` is stack and nothing else.
/// `memory.x` is what guarantees it.
#[inline(never)]
pub unsafe fn measure(op: extern "C" fn() -> u32) -> Measurement {
    let floor = core::ptr::addr_of!(_paint_floor) as usize;
    let paint_hi = stack_pointer() & !0b11;

    // Reach the operation through an opaque pointer so LTO cannot devirtualise
    // and inline it into this function's prologue, above the ceiling, where the
    // watermark cannot see its frame. The operations are `#[inline(never)]` as
    // the other half of the same defence.
    let op = core::hint::black_box(op);

    // --- paint ----------------------------------------------------------
    let mut address = floor;
    while address < paint_hi {
        (address as *mut u32).write_volatile(PATTERN);
        address = address.wrapping_add(4);
    }

    // --- run ------------------------------------------------------------
    bench_marker_start();
    let status = op();
    bench_marker_stop();

    // --- scan -----------------------------------------------------------
    let mut dirty_lo = paint_hi;
    let mut probe = floor;
    while probe < paint_hi {
        if (probe as *const u32).read_volatile() != PATTERN {
            dirty_lo = probe;
            break;
        }
        probe = probe.wrapping_add(4);
    }

    Measurement {
        status,
        paint_hi,
        dirty_lo,
        stack_bytes: paint_hi.wrapping_sub(dirty_lo),
        window_bytes: paint_hi.wrapping_sub(floor),
        headroom_bytes: (core::ptr::addr_of!(_stack_top) as usize).wrapping_sub(paint_hi),
        saturated: dirty_lo == floor,
    }
}

/// Emit a measurement as `key=value` lines.
pub fn report(m: &Measurement) {
    out::kv_u64("status", u64::from(m.status));
    out::kv_hex("paint_hi", m.paint_hi);
    out::kv_hex("dirty_lo", m.dirty_lo);
    out::kv_u64("stack_bytes", m.stack_bytes as u64);
    out::kv_u64("window_bytes", m.window_bytes as u64);
    out::kv_u64("headroom_bytes", m.headroom_bytes as u64);
    out::kv_u64("saturated", u64::from(m.saturated));
    out::kv_hex("stack_top", core::ptr::addr_of!(_stack_top) as usize);
}
