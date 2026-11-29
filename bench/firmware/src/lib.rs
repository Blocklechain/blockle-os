//! On-target measurement harness for the BlockleOS verifier.
//!
//! This crate is not a product. It exists so that the numbers in the BlockleOS
//! size and stack table are *measured on the instruction set they claim to
//! describe*, rather than inferred from a build on a laptop.
//!
//! # What it measures and how
//!
//! ## Stack high-water mark
//!
//! The standard embedded technique, with no shortcuts:
//!
//! 1. The linker script reserves everything between `_paint_floor` and
//!    `_stack_top` for the stack, and asserts the window is at least 16 KiB.
//! 2. [`measure`] reads the live stack pointer, then fills every word from
//!    `_paint_floor` up to that stack pointer with [`PATTERN`].
//! 3. The verify operation runs. Every byte of stack it uses is below the
//!    stack pointer recorded in step 2, so it lands inside the painted window.
//! 4. The window is scanned upward from `_paint_floor` for the first word that
//!    is no longer [`PATTERN`]. The distance from there to the recorded stack
//!    pointer is the high-water mark.
//!
//! The paint and scan loops are `#[inline(always)]` inside [`measure`] on
//! purpose. If painting were a function call, its own frame would sit below the
//! recorded stack pointer, inside the region it was about to fill, and would
//! either be corrupted or force an unpainted gap at the top of the window — and
//! an unpainted gap at the top means the measurement silently *undercounts* by
//! the size of that gap. Inlining removes the gap entirely.
//!
//! Two honest caveats, both reported in the output rather than left implicit:
//!
//! * The figure includes the harness's own scaffolding below the recorded stack
//!   pointer: the `extern "C"` operation wrapper's frame and the two marker
//!   calls. The `fw-baseline` image measures exactly that scaffolding with no
//!   verification in it, so the table can show it and a reader can subtract it.
//! * If the first dirty word is `_paint_floor` itself, the operation used at
//!   least the whole window and the true maximum is unknown. That is reported
//!   as `saturated=1` and the driver prints "not measured" for the row rather
//!   than a lower bound dressed up as a maximum.
//!
//! ## Cycles
//!
//! Attempted via the ARMv7-M DWT cycle counter (`DWT_CYCCNT`). Two reasons it
//! may be unavailable, both detected at run time and reported:
//!
//! * ARMv6-M (Cortex-M0/M0+) has no DWT cycle counter in the architecture. The
//!   M0+ build does not contain the probe at all.
//! * A given runner may not implement the DWT registers. QEMU is an emulator,
//!   not a cycle model, so even when the counter reads back non-zero the number
//!   describes the emulator and not silicon. The driver therefore refuses to
//!   publish DWT figures taken under QEMU as cycle counts; see
//!   `bench/src/measure/cycles.rs`.
//!
//! What *is* published from a QEMU run is an **executed-instruction count**,
//! counted by a TCG plugin between the two marker symbols this crate exports.
//! An instruction count is a property of the compiled code and the input, not
//! of the emulator, so it transfers; cycles do not.
//!
//! ## Flash
//!
//! Measured by the driver from the linked ELF, not from this crate.

#![no_std]
#![no_main]
// This crate pokes at raw memory by design; `forbid(unsafe_code)` belongs on
// the verifier, not on the instrument. The verifier's own no-panic and no-unsafe
// contract is unaffected by anything here — nothing in this crate is linked
// into a product image.
#![allow(clippy::missing_safety_doc)]

pub mod cycles;
pub mod out;
pub mod vectors;

/// The stack paint pattern.
///
/// Chosen to be a value no plausible piece of verifier state equals by
/// accident: not zero, not `0xFF`, not an ASCII run, and not a small integer.
/// A collision would have to be an exact 32-bit match *at the single lowest
/// touched word*, which would make the reported high-water mark too small —
/// hence a deliberately odd constant rather than `0xAAAAAAAA`.
pub const PATTERN: u32 = 0xC0DE_FACE;

/// The target triple this image was built for, from the build script.
pub const TARGET: &str = env!("BENCH_TARGET");

extern "C" {
    /// Lowest address the paint loop may write — defined by the linker script
    /// as the end of `.bss`, so everything above it is stack and nothing else.
    static _paint_floor: u8;
    /// Top of the stack, the value loaded into SP by the vector table.
    static _stack_top: u8;

    static _sbss: u8;
    static _ebss: u8;
    static _sdata: u8;
    static _edata: u8;
    static _sidata: u8;
}

/// The result of one measured run.
pub struct Measurement {
    /// The operation's own status: 0 for a successful verification.
    pub status: u32,
    /// Stack pointer at the moment the window was painted.
    pub paint_hi: usize,
    /// Lowest address found dirty after the run.
    pub dirty_lo: usize,
    /// `paint_hi - dirty_lo`: the high-water mark.
    pub stack_bytes: usize,
    /// Size of the painted window, for context.
    pub window_bytes: usize,
    /// Stack consumed *above* the measurement ceiling, i.e. `_stack_top -
    /// paint_hi`.
    ///
    /// This is the rig's own self-check, and it exists because of a bug this
    /// harness actually shipped once. The measurement ceiling is the stack
    /// pointer at the moment of painting, so anything the compiler allocated
    /// *before* that point is invisible to the watermark. If the optimiser
    /// inlines the operation into [`measure`], the operation's entire frame
    /// moves into `measure`'s prologue — above the ceiling — and the reported
    /// high-water mark silently becomes a small fraction of the truth. It is
    /// the most dangerous possible failure of a stack rig: plausible, stable,
    /// reproducible, and wrong in the flattering direction.
    ///
    /// Two defences, because one was not enough. The operation functions are
    /// `#[inline(never)]` and the function pointer passes through
    /// [`core::hint::black_box`] before it is called, so the inlining cannot
    /// happen; and this field reports the headroom so the driver can *verify*
    /// it did not happen rather than trust that it could not. A few hundred
    /// bytes here is the reset and `start` frames; tens of kilobytes means the
    /// figure is an undercount and must be rejected.
    pub headroom_bytes: usize,
    /// True if the window was exhausted, which makes `stack_bytes` a lower
    /// bound rather than a measurement.
    pub saturated: bool,
    /// DWT cycle delta, or `None` where no counter exists.
    pub dwt_cycles: Option<u32>,
}

/// Start of the measured region. The TCG instruction counter switches on when
/// this symbol's first instruction executes.
///
/// `#[inline(never)]` and a body the optimiser cannot merge with
/// [`bench_marker_stop`]: identical-code folding would collapse two empty
/// functions into one symbol and the counter would never switch off.
#[inline(never)]
#[no_mangle]
pub extern "C" fn bench_marker_start() {
    // Not `nomem`/`nostack`: the default options make this asm a full
    // optimisation barrier, which is the entire point of a marker. A barrier
    // the compiler is allowed to move is not a marker.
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
    #[cfg(target_arch = "arm")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Paint, run, scan. See the module docs for why the loops are inlined here
/// instead of being functions.
///
/// # Safety
///
/// The caller must guarantee that `[_paint_floor, SP)` is stack and nothing
/// else. The linker script is what guarantees it.
#[inline(never)]
pub unsafe fn measure(op: extern "C" fn() -> u32) -> Measurement {
    let floor = core::ptr::addr_of!(_paint_floor) as usize;
    let paint_hi = stack_pointer() & !0b11;

    // The operation is reached through an opaque function pointer. Without the
    // barrier, LTO sees exactly one call site with a constant callee,
    // devirtualises it, and inlines the operation into this function — which
    // moves the operation's stack frame into this function's *prologue*, above
    // `paint_hi`, where the watermark cannot see it. `#[inline(never)]` on the
    // operations is the other half of the same defence.
    let op = core::hint::black_box(op);

    // --- paint ----------------------------------------------------------
    // `write_volatile` so this cannot be elided or turned into a call to
    // `memset` (which would put a frame below SP, inside the window).
    let mut address = floor;
    while address < paint_hi {
        (address as *mut u32).write_volatile(PATTERN);
        address = address.wrapping_add(4);
    }

    // --- run ------------------------------------------------------------
    let before = cycles::read();
    bench_marker_start();
    let status = op();
    bench_marker_stop();
    let after = cycles::read();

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
        dwt_cycles: match (before, after) {
            (Some(b), Some(a)) => Some(a.wrapping_sub(b)),
            _ => None,
        },
    }
}

/// Initialise `.data` and `.bss`, then hand control to the measurement.
///
/// # Safety
///
/// Called exactly once, from the reset vector, with interrupts off.
pub unsafe fn start(op_name: &str, op: extern "C" fn() -> u32) -> ! {
    // .bss = 0
    let bss = core::ptr::addr_of!(_sbss) as *mut u8;
    let bss_len = (core::ptr::addr_of!(_ebss) as usize).wrapping_sub(bss as usize);
    core::ptr::write_bytes(bss, 0, bss_len);

    // .data <- flash
    #[cfg(target_arch = "arm")]
    {
        let data = core::ptr::addr_of!(_sdata) as *mut u8;
        let data_len = (core::ptr::addr_of!(_edata) as usize).wrapping_sub(data as usize);
        core::ptr::copy_nonoverlapping(core::ptr::addr_of!(_sidata), data, data_len);
    }

    cycles::enable();

    out::line("BENCHFW 1");
    out::kv_str("target", TARGET);
    out::kv_str("op", op_name);

    let m = measure(op);

    out::kv_u64("status", u64::from(m.status));
    out::kv_hex("paint_hi", m.paint_hi);
    out::kv_hex("dirty_lo", m.dirty_lo);
    out::kv_u64("stack_bytes", m.stack_bytes as u64);
    out::kv_u64("window_bytes", m.window_bytes as u64);
    out::kv_u64("headroom_bytes", m.headroom_bytes as u64);
    out::kv_u64("saturated", u64::from(m.saturated));
    out::kv_hex("stack_top", core::ptr::addr_of!(_stack_top) as usize);
    match m.dwt_cycles {
        Some(c) => out::kv_u64("dwt_cycles", u64::from(c)),
        None => out::kv_str("dwt_cycles", "unavailable"),
    }
    out::kv_str("dwt_reason", cycles::REASON);
    out::line("END");

    out::exit()
}

/// Declares the reset vector / entry point and wires it to one operation.
///
/// Each measured operation is its own binary. That is what lets the driver
/// report a per-operation `.text` delta: the only difference between
/// `fw-baseline` and `fw-hss-tc1` is the body of the operation, so the
/// difference in linked `.text` is the flash cost of that operation.
#[macro_export]
macro_rules! bench_main {
    ($name:expr, $op:ident) => {
        /// Entry point. Named `reset` to match `ENTRY(reset)` in thumb.ld.
        #[no_mangle]
        pub unsafe extern "C" fn reset() -> ! {
            $crate::start($name, $op)
        }

        /// The x86-64 kernel target's conventional entry symbol. This image is
        /// linked but not booted — see link/x86_64.ld for why.
        #[cfg(kernel_x86)]
        #[no_mangle]
        pub unsafe extern "C" fn _start() -> ! {
            $crate::start($name, $op)
        }

        #[cfg(target_arch = "arm")]
        #[no_mangle]
        #[link_section = ".vector_table.reset_vector"]
        pub static RESET_VECTOR: unsafe extern "C" fn() -> ! = reset;

        /// NMI and HardFault. Present so that a fault — most plausibly the DWT
        /// probe touching a region the runner does not implement — prints a
        /// line the driver can read instead of hanging until the timeout with
        /// no explanation.
        #[cfg(target_arch = "arm")]
        #[no_mangle]
        #[link_section = ".vector_table.exceptions"]
        pub static EXCEPTIONS: [unsafe extern "C" fn() -> !; 2] =
            [$crate::fault_nmi, $crate::fault_hard];

        #[panic_handler]
        fn panic(_info: &core::panic::PanicInfo) -> ! {
            // Reached only if an overflow check or a slice bound fires inside
            // the harness. The verifier core is lint-enforced panic-free; if
            // this line ever appears in the driver's output it is a real
            // finding and the driver reports the row as failed, not as a
            // measurement.
            $crate::out::line("status=panic");
            $crate::out::line("END");
            $crate::out::exit()
        }
    };
}

/// NMI handler. Public only because the vector table in [`bench_main`] needs to
/// name it.
pub extern "C" fn fault_nmi() -> ! {
    out::line("status=nmi");
    out::line("END");
    out::exit()
}

/// HardFault handler.
pub extern "C" fn fault_hard() -> ! {
    out::line("status=hardfault");
    out::line("END");
    out::exit()
}
