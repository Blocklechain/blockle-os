//! Output channel: ARM semihosting, one character at a time.
//!
//! The same transport the Phase-2 board image uses (`SYS_WRITEC`, op 0x03): it
//! needs no NUL-terminated buffer and no open file handle, so a crate with
//! neither an allocator nor static buffers can still print. The whole output of
//! a run is a few hundred bytes.
//!
//! The format is `key=value` lines; the run is bracketed so its end is
//! unambiguous, and `ci-phase2/run-qemu.sh` reads the verdict from a
//! `RESULT=PASS`/`RESULT=FAIL` line plus the `END` sentinel, never from a
//! timeout or an exit code.
//!
//! These are plain functions in `.text` (stage 0's flash region). Stage 1 calls
//! them across the stage boundary, which is fine in this single-ELF emulated
//! demo; a separately-linked stage-1 image on silicon would carry its own copy.

/// Write one byte to the debug console via semihosting `SYS_WRITEC`.
#[inline(never)]
pub fn putc(byte: u8) {
    // SAFETY: `bkpt #0xAB` with r0=SYS_WRITEC and r1=&byte is the documented
    // semihosting write-character call; the pointer is to a live local.
    unsafe {
        let buffer = byte;
        semihost(0x03, core::ptr::addr_of!(buffer) as usize);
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

/// `key=value` where the value is text.
pub fn kv_str(key: &str, value: &str) {
    str(key);
    putc(b'=');
    line(value);
}

/// `key=value` where the value is decimal.
pub fn kv_u64(key: &str, value: u64) {
    str(key);
    putc(b'=');
    u64_dec(value);
    putc(b'\n');
}

/// `key=0x…` where the value is hexadecimal.
pub fn kv_hex(key: &str, value: usize) {
    str(key);
    putc(b'=');
    str("0x");
    usize_hex(value);
    putc(b'\n');
}

fn u64_dec(mut value: u64) {
    // 20 digits is the width of u64::MAX, so the buffer cannot overflow.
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
        let nibble = (value >> shift) & 0xF;
        if let Some(c) = DIGITS.get(nibble) {
            putc(*c);
        }
    }
}

/// Stop the machine so a runner can tell a completed run from a timeout.
///
/// Semihosting `SYS_EXIT` (0x18) with `ADP_Stopped_ApplicationExit`, which is
/// what makes QEMU terminate with status 0.
pub fn exit() -> ! {
    // SAFETY: SYS_EXIT is a pure control request; it does not return.
    unsafe {
        semihost(0x18, 0x2_0026);
    }
    loop {
        // SAFETY: `wfi` is a hint with no memory effects.
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
    }
}

/// The ARM semihosting call: `bkpt #0xAB` with the operation in r0 and the
/// argument (or a pointer to an argument block) in r1.
///
/// # Safety
///
/// The caller must supply an `operation`/`argument` pair that is a valid
/// semihosting request; a pointer argument must point at a live, correctly
/// sized block for the duration of the call.
#[inline(always)]
unsafe fn semihost(operation: u32, argument: usize) -> usize {
    // SAFETY: delegated to the caller per the doc comment above. The body is an
    // unsafe context (the fn is unsafe), so no inner block is needed.
    let result: usize;
    core::arch::asm!(
        "bkpt #0xAB",
        inlateout("r0") operation as usize => result,
        in("r1") argument,
        options(nostack, preserves_flags),
    );
    result
}
