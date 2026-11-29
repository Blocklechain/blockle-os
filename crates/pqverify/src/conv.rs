//! Checked integer conversions and checked byte-slice access.
//!
//! The crate denies `clippy::as_conversions` and `clippy::indexing_slicing`, so
//! every width change and every slice goes through one of these helpers. That
//! is the whole point: there is no site in the verifier where a conversion can
//! silently truncate or a slice can panic, because the operations that could do
//! either are not reachable from the rest of the code.

use crate::Error;

/// `u8` to `usize`. Widening, so it cannot fail on any supported target.
#[inline]
#[must_use]
pub fn u8_to_usize(v: u8) -> usize {
    usize::from(v)
}

/// A sub-slice of exactly `len` bytes starting at `offset`, or
/// [`Error::BadEncoding`].
///
/// This is the only way the crate reads a byte range. `offset + len` is
/// computed with [`usize::checked_add`], so a length field large enough to wrap
/// the address space is an error rather than an in-bounds slice of the wrong
/// bytes.
#[inline]
pub fn take(buf: &[u8], offset: usize, len: usize) -> Result<&[u8], Error> {
    let end = offset.checked_add(len).ok_or(Error::BadEncoding)?;
    buf.get(offset..end).ok_or(Error::BadEncoding)
}

/// A single byte at `offset`, or [`Error::BadEncoding`].
#[inline]
pub fn byte_at(buf: &[u8], offset: usize) -> Result<u8, Error> {
    buf.get(offset).copied().ok_or(Error::BadEncoding)
}

/// A big-endian `u32` at `offset`, or [`Error::BadEncoding`].
///
/// Every multi-byte integer in RFC 8554 is big-endian and four bytes wide
/// (the `u32str` of the RFC), so this one reader covers the entire wire format.
#[inline]
pub fn u32_at(buf: &[u8], offset: usize) -> Result<u32, Error> {
    let bytes = take(buf, offset, 4)?;
    let array: [u8; 4] = bytes.try_into().map_err(|_| Error::BadEncoding)?;
    Ok(u32::from_be_bytes(array))
}

/// Compare two byte strings without an early exit.
///
/// Nothing here is secret — both sides are derived from public data — so this
/// is not load-bearing for security. It is written this way so that no future
/// reader has to work out whether it needed to be, and so the comparison cost
/// does not depend on where the first differing byte is.
#[inline]
#[must_use]
pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
