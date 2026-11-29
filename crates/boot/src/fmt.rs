//! Byte output without `core::fmt`.
//!
//! The boot stub prints a few kilobytes of hex and a handful of numbers. That
//! does not need the formatting machinery, and there are two reasons not to use
//! it.
//!
//! The first is the crate's no-panic rule. `core::fmt` is a large body of
//! generic code reached through `Display`/`Debug` impls and a `Formatter` that
//! handles width, fill, precision and alignment. None of the paths this crate
//! would take should panic, but "should not" is an argument, and the point of
//! denying the panic lints is to replace arguments with a build failure. The
//! functions below have no branch that can fail: no indexing, no unchecked
//! arithmetic, no `Result` to drop.
//!
//! The second is size. A bootloader's text budget is real, and `write!` pulls
//! in formatting code and its panic strings — which on a Cortex-M0+ competes
//! directly with the verifier it exists to run.
//!
//! The cost is that there is no `{:>8}` and no `Debug`. For a boot console that
//! prints fixed fields, that has not been missed.

/// Somewhere bytes can be written, which cannot fail.
///
/// Infallible on purpose. A boot console is a memory-mapped register or an I/O
/// port: if it is not there, the write is lost, and there is nothing to do
/// about it and nobody to tell. An implementation that could block forever —
/// waiting on a transmit-holding register that never empties, say — must bound
/// its own wait rather than propagate an error. See [`crate::x86::uart`].
pub trait Sink {
    /// Write one byte.
    fn put(&mut self, byte: u8);
}

/// Write a string, translating `\n` to `\r\n`.
///
/// The translation is here rather than in the caller because every terminal on
/// the other end of a serial line wants CRLF, and a boot log with staircased
/// lines is a boot log people stop reading.
pub fn write_str(sink: &mut impl Sink, text: &str) {
    for byte in text.as_bytes() {
        if *byte == b'\n' {
            sink.put(b'\r');
        }
        sink.put(*byte);
    }
}

/// Write a string followed by a newline.
pub fn write_line(sink: &mut impl Sink, text: &str) {
    write_str(sink, text);
    write_str(sink, "\n");
}

/// One lowercase hex digit for the low nibble of `value`.
///
/// No lookup table, so there is no index; `wrapping_*` rather than `+`/`-`, so
/// there is no arithmetic the compiler has to insert a panic for. The inputs
/// are bounded by the mask, so no wrap actually occurs: the low branch tops out
/// at `b'0' + 9` and the high branch at `b'a' + 5`.
const fn hex_digit(value: u8) -> u8 {
    let nibble = value & 0x0f;
    if nibble < 10 {
        b'0'.wrapping_add(nibble)
    } else {
        b'a'.wrapping_add(nibble).wrapping_sub(10)
    }
}

/// Write `bytes` as lowercase hex, two characters per byte, no separators.
///
/// One unbroken line per field, deliberately. Wrapped hex looks tidier and is
/// much worse to work with: `make verify` reads this output with a
/// line-oriented parser, and a 2420-byte signature split across 76 lines turns
/// a one-line extraction into a stateful one.
pub fn write_hex(sink: &mut impl Sink, bytes: &[u8]) {
    for byte in bytes {
        sink.put(hex_digit(*byte >> 4));
        sink.put(hex_digit(*byte));
    }
}

/// Write `value` as `0x`-prefixed, zero-padded, 16-digit hex.
///
/// Fixed width, so addresses line up in the log and a parser can find the field
/// without counting.
///
/// Via `to_be_bytes` rather than a shift-and-mask loop: eight bytes big-endian
/// *is* the zero-padded hex, in order, and it keeps the whole module free of
/// integer casts — the shifting version needs a `u64 as u8` that is provably
/// fine and still has to be argued for.
pub fn write_hex_u64(sink: &mut impl Sink, value: u64) {
    write_str(sink, "0x");
    write_hex(sink, &value.to_be_bytes());
}

/// Write `value` in decimal.
///
/// Digits come out least-significant first into a fixed 20-byte buffer — 20
/// being the length of `u64::MAX` — and are then emitted in reverse. No
/// allocation, and `get`/`get_mut` rather than `[]` so there is no slicing the
/// compiler needs a bounds-check panic for.
#[allow(
    // `clippy::arithmetic_side_effects` is denied crate-wide, and `/` and `%`
    // are flagged by it because division can panic on a zero divisor. Both
    // divisors here are the literal 10. This is the one place in the crate that
    // needs these allows, and they are narrowed to this function.
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    // `remaining % 10` is in 0..=9, so the narrowing cast cannot lose
    // information. `u8::try_from` would be the lint-clean form but needs an
    // `unwrap_or` on a branch that cannot be taken, which trades a checked cast
    // for a silent fallback digit. Neither is better; this one is shorter.
    clippy::cast_possible_truncation
)]
pub fn write_dec_u64(sink: &mut impl Sink, value: u64) {
    if value == 0 {
        sink.put(b'0');
        return;
    }
    let mut digits = [0_u8; 20];
    let mut count = 0_usize;
    let mut remaining = value;
    while remaining > 0 {
        if let Some(slot) = digits.get_mut(count) {
            *slot = b'0'.wrapping_add((remaining % 10) as u8);
        }
        count = count.saturating_add(1);
        remaining /= 10;
    }
    for index in (0..count).rev() {
        if let Some(digit) = digits.get(index) {
            sink.put(*digit);
        }
    }
}

/// Write a `key: value` line where the value is hex bytes.
///
/// Used for the machine-readable attestation block, whose whole format is
/// `name=<hex>` on one line. Keeping it in one function means the log format
/// and the parser in `tools/check_boot.py` have exactly one place to disagree.
pub fn write_field_hex(sink: &mut impl Sink, name: &str, bytes: &[u8]) {
    write_str(sink, name);
    write_str(sink, "=");
    write_hex(sink, bytes);
    write_str(sink, "\n");
}
