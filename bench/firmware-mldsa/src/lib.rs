//! On-target stack high-water measurement for pqverify's ML-DSA verifiers.
//!
//! Runs on QEMU's mps2-an386 (Cortex-M4) and mps2-an385 (Cortex-M3), which
//! model 4 MiB of SRAM — enough that the paint window cannot saturate. The
//! existing bench/firmware harness targets lm3s6965evb (64 KiB), which ML-DSA
//! overflows outright; this image exists to turn "overflowed" into a number.
//!
//! Method is the standard one: read SP, paint every word below it with a
//! pattern, run one verification, scan upward for the first word that is no
//! longer the pattern. The paint and scan loops are inlined so that no callee
//! frame lands inside the region being painted.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::ptr::addr_of;

const PATTERN: u32 = 0xA5A5_5A5A;
/// Bytes below the recorded SP to paint. ML-DSA-87 is expected under 256 KiB;
/// 2 MiB leaves a wide margin and still fits the 4 MiB window.
const PAINT: usize = 2 * 1024 * 1024;

extern "C" {
    static _paint_floor: u8;
    static mut _sbss: u8;
    static mut _ebss: u8;
    static mut _sdata: u8;
    static mut _edata: u8;
    static _sidata: u8;
}

// ------------------------------------------------------------- semihosting

#[inline(never)]
pub fn write0(s: &[u8]) {
    // SYS_WRITE0 (0x04) takes a NUL-terminated string. Callers pass one.
    unsafe {
        asm!("bkpt #0xab", in("r0") 0x04, in("r1") s.as_ptr(), options(nostack));
    }
}

pub fn exit_ok() -> ! {
    unsafe {
        // SYS_EXIT_EXTENDED is not universally modelled; SYS_EXIT with
        // ApplicationExit is what qemu-system-arm honours.
        asm!("bkpt #0xab", in("r0") 0x18, in("r1") 0x20026, options(nostack));
    }
    loop {}
}

/// Print `label=<decimal>` without a formatter (no core::fmt, no alloc).
pub fn print_kv(label: &str, value: usize) {
    let mut buf = [0u8; 96];
    let mut n = 0;
    for b in label.bytes() {
        buf[n] = b;
        n += 1;
    }
    buf[n] = b'=';
    n += 1;
    let mut digits = [0u8; 20];
    let mut d = 0;
    let mut v = value;
    if v == 0 {
        digits[0] = b'0';
        d = 1;
    }
    while v > 0 {
        digits[d] = b'0' + (v % 10) as u8;
        v /= 10;
        d += 1;
    }
    while d > 0 {
        d -= 1;
        buf[n] = digits[d];
        n += 1;
    }
    buf[n] = b'\n';
    n += 1;
    buf[n] = 0;
    write0(&buf[..=n]);
}

// ------------------------------------------------------------- measurement

#[inline(always)]
pub fn sp_now() -> usize {
    let sp: usize;
    unsafe { asm!("mov {}, sp", out(reg) sp, options(nomem, nostack)) };
    sp
}

/// Paint, run `op`, scan. `op` must be `extern "C"` so it gets a real frame
/// below the recorded SP rather than being inlined into this function.
#[inline(always)]
pub fn measure(label: &str, op: extern "C" fn() -> u32) {
    let floor = unsafe { addr_of!(_paint_floor) as usize };
    let sp = sp_now();
    // Keep a few words of headroom: the recorded SP is approximate, and
    // painting at or above it would overwrite this frame.
    let top = sp - 64;
    let bottom = if top - floor > PAINT { top - PAINT } else { floor };

    let mut a = bottom;
    while a < top {
        unsafe { (a as *mut u32).write_volatile(PATTERN) };
        a += 4;
    }

    let result = op();

    let mut lowest = bottom;
    while lowest < top {
        if unsafe { (lowest as *const u32).read_volatile() } != PATTERN {
            break;
        }
        lowest += 4;
    }

    write0(b"--\0");
    write0(label.as_bytes());
    print_kv("result", result as usize);
    print_kv("stack_bytes", top - lowest);
    print_kv("saturated", usize::from(lowest == bottom));
}

// ----------------------------------------------------------------- vectors

static MLDSA44_PUB: &[u8] = include_bytes!("../vectors/mldsa44_pub.bin");
static MLDSA44_MSG: &[u8] = include_bytes!("../vectors/mldsa44_msg.bin");
static MLDSA44_SIG: &[u8] = include_bytes!("../vectors/mldsa44_sig.bin");
static MLDSA65_PUB: &[u8] = include_bytes!("../vectors/mldsa65_pub.bin");
static MLDSA65_MSG: &[u8] = include_bytes!("../vectors/mldsa65_msg.bin");
static MLDSA65_SIG: &[u8] = include_bytes!("../vectors/mldsa65_sig.bin");
static MLDSA87_PUB: &[u8] = include_bytes!("../vectors/mldsa87_pub.bin");
static MLDSA87_MSG: &[u8] = include_bytes!("../vectors/mldsa87_msg.bin");
static MLDSA87_SIG: &[u8] = include_bytes!("../vectors/mldsa87_sig.bin");

pub fn pin() {
    core::hint::black_box(MLDSA44_PUB);
    core::hint::black_box(MLDSA65_PUB);
    core::hint::black_box(MLDSA87_PUB);
}

pub extern "C" fn op_baseline() -> u32 {
    pin();
    core::hint::black_box(0)
}

pub extern "C" fn op_44() -> u32 {
    pin();
    match pqverify::mldsa::verify_ml_dsa_44(MLDSA44_PUB, MLDSA44_MSG, MLDSA44_SIG) {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

pub extern "C" fn op_65() -> u32 {
    pin();
    match pqverify::mldsa::verify_ml_dsa_65(MLDSA65_PUB, MLDSA65_MSG, MLDSA65_SIG) {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

pub extern "C" fn op_87() -> u32 {
    pin();
    match pqverify::mldsa::verify_ml_dsa_87(MLDSA87_PUB, MLDSA87_MSG, MLDSA87_SIG) {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}


/// Boot, run exactly one measured operation, report, exit.
#[macro_export]
macro_rules! fw_main {
    ($label:expr, $op:path) => {
        #[no_mangle]
        pub unsafe extern "C" fn reset() -> ! {
            $crate::boot_and_measure($label, $op)
        }

        #[link_section = ".vector_table.reset_vector"]
        #[no_mangle]
        pub static RESET_VECTOR: unsafe extern "C" fn() -> ! = reset;

        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo) -> ! {
            $crate::panic_exit()
        }
    };
}

/// Public so the generated `reset` can call it.
#[inline(always)]
pub unsafe fn boot_and_measure(label: &str, op: extern "C" fn() -> u32) -> ! {
    let sdata = addr_of!(_sdata) as *mut u8;
    let edata = addr_of!(_edata) as *const u8 as usize;
    let sidata = addr_of!(_sidata) as *const u8;
    core::ptr::copy_nonoverlapping(sidata, sdata, edata - (sdata as usize));
    let sbss = addr_of!(_sbss) as *mut u8;
    let ebss = addr_of!(_ebss) as *const u8 as usize;
    core::ptr::write_bytes(sbss, 0, ebss - (sbss as usize));

    write0(b"MLDSAFW 2\n\0");
    write0(concat!("target=", env!("FW_TARGET"), "\n\0").as_bytes());
    measure(label, op);
    write0(b"done\n\0");
    exit_ok()
}

pub fn panic_exit() -> ! {
    write0(b"PANIC\n\0");
    exit_ok()
}
