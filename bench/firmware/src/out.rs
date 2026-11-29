//! Output channel: ARM semihosting, one character at a time.
//!
//! `SYS_WRITEC` (op 0x03) is used rather than `SYS_WRITE0` or `SYS_WRITE`
//! because it needs no NUL-terminated buffer and no open file handle, which
//! means no static buffers and no allocation in a crate that has neither. The
//! whole output of a run is a couple of hundred bytes, so the per-character
//! trap cost is irrelevant — and it is paid entirely *outside* the measured
//! region, before the paint and after the scan.
//!
//! The format is deliberately `key=value` lines bracketed by `BENCHFW 1` and
//! `END`. The driver parses it strictly: a run that does not produce `END` is
//! treated as a failed run and reported as "not measured", never patched up
//! with a partial reading.

/// Write one byte to the debug console.
#[inline(never)]
pub fn putc(byte: u8) {
    #[cfg(target_arch = "arm")]
    unsafe {
        let buffer = byte;
        semihost(0x03, core::ptr::addr_of!(buffer) as usize);
    }
    #[cfg(not(target_arch = "arm"))]
    {
        // The x86-64 image is linked for its size and never executed; see
        // link/x86_64.ld. `black_box` keeps the call graph intact so the
        // `.text` figure covers the same code the Cortex-M images contain.
        core::hint::black_box(byte);
    }
}

/// Write a string.
pub fn str(text: &str) {
    for byte in text.as_bytes() {
        putc(*byte);
    }
}

/// Write a string followed by a newline.
pub fn line(text: &str) {
    str(text);
    putc(b'\n');
}

/// `key=value` where value is text.
pub fn kv_str(key: &str, value: &str) {
    str(key);
    putc(b'=');
    line(value);
}

/// `key=value` where value is decimal.
pub fn kv_u64(key: &str, value: u64) {
    str(key);
    putc(b'=');
    u64_dec(value);
    putc(b'\n');
}

/// `key=0x…` where value is hexadecimal.
pub fn kv_hex(key: &str, value: usize) {
    str(key);
    putc(b'=');
    str("0x");
    usize_hex(value);
    putc(b'\n');
}

fn u64_dec(mut value: u64) {
    // 20 digits is the width of u64::MAX, so the buffer cannot overflow and
    // there is no bounds check to fail.
    let mut digits = [0u8; 20];
    let mut index = digits.len();
    loop {
        index = index.saturating_sub(1);
        let digit = (value % 10) as u8;
        if let Some(slot) = digits.get_mut(index) {
            *slot = b'0' + digit;
        }
        value /= 10;
        if value == 0 || index == 0 {
            break;
        }
    }
    for byte in digits.iter().skip(index) {
        putc(*byte);
    }
}

fn usize_hex(value: usize) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let width = core::mem::size_of::<usize>() * 2;
    let mut shift = width * 4;
    while shift >= 4 {
        shift -= 4;
        let nibble = ((value >> shift) & 0xF) as usize;
        if let Some(c) = DIGITS.get(nibble) {
            putc(*c);
        }
    }
}

/// Stop the machine.
///
/// Semihosting `SYS_EXIT` (0x18) with `ADP_Stopped_ApplicationExit`, which is
/// what makes QEMU terminate with status 0 so the driver can tell a completed
/// run from a timeout.
pub fn exit() -> ! {
    #[cfg(target_arch = "arm")]
    unsafe {
        semihost(0x18, 0x2_0026);
    }
    loop {
        #[cfg(target_arch = "arm")]
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

/// The ARM semihosting call: `bkpt #0xAB` with the operation in r0 and the
/// argument (or a pointer to an argument block) in r1.
#[cfg(target_arch = "arm")]
#[inline(always)]
unsafe fn semihost(operation: u32, argument: usize) -> usize {
    let result: usize;
    core::arch::asm!(
        "bkpt #0xAB",
        inlateout("r0") operation as usize => result,
        in("r1") argument,
        options(nostack, preserves_flags),
    );
    result
}
