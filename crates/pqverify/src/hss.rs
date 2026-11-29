//! HSS — Hierarchical Signature System, RFC 8554 §6.
//!
//! HSS stacks LMS trees: the root tree signs the public key of the next tree
//! down, and only the bottom tree signs messages. That exists so a signer can
//! use a small, cheap-to-generate top tree and rotate the lower ones, instead
//! of generating one enormous tree up front.
//!
//! A verifier does not care about any of that. It walks the chain: check each
//! level's public key against the level above it, then check the message
//! against the bottom level. This module implements RFC 8554 Algorithm 8.
//!
//! ## Why a device would use this
//!
//! A one-level HSS key (`levels = 1`) is a plain LMS key with a four-byte
//! prefix, and that is the configuration a small device should normally be
//! issued. Deeper keys cost one extra LMS verification per level — about `h`
//! more SHA-256 compressions and one more one-time-key recomputation — which is
//! cheap in absolute terms but not free on a part running at 8 MHz. The
//! verifier supports up to [`MAX_LEVELS`] because the RFC does.

use crate::conv::{take, u32_at};
use crate::lms;
use crate::{Error, Verified};

/// Maximum number of tree levels, from RFC 8554 §6: `L` is between 1 and 8.
///
/// A fixed bound is what lets the walk below run with no allocation and no
/// recursion — there is no input that can make it use unbounded stack.
pub const MAX_LEVELS: u32 = 8;

/// The number of levels an HSS public key declares.
///
/// # Errors
///
/// [`Error::BadEncoding`] if the buffer is shorter than four bytes;
/// [`Error::LevelMismatch`] if the declared count is zero or above
/// [`MAX_LEVELS`].
pub fn levels(public_key: &[u8]) -> Result<u32, Error> {
    let declared = u32_at(public_key, 0)?;
    if declared == 0 || declared > MAX_LEVELS {
        return Err(Error::LevelMismatch);
    }
    Ok(declared)
}

/// Verify an HSS signature over a contiguous message.
///
/// # Errors
///
/// [`Error::InvalidSignature`] if any level fails to verify,
/// [`Error::LevelMismatch`] if the signature's level count disagrees with the
/// public key's, and [`Error::BadEncoding`] or
/// [`Error::UnsupportedParameterSet`] for malformed or unsupported input. A
/// caller deciding whether to boot should treat all of them the same way.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Verified {
    verify_chunked(public_key, &mut core::iter::once(message), signature)
}

/// Verify an HSS signature over a chunked message.
///
/// Only the bottom level signs the message, so only that level consumes the
/// chunk iterator; the intermediate levels sign fixed 56-byte public keys. That
/// means a multi-megabyte firmware image is still hashed exactly once no matter
/// how deep the key is.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_chunked(
    public_key: &[u8],
    message: &mut dyn Iterator<Item = &[u8]>,
    signature: &[u8],
) -> Verified {
    // Step 1-2: the signature's `Nspk` must be exactly one less than the key's
    // `L`. This is the check that stops an attacker truncating a chain: a
    // signature that drops a level cannot be reinterpreted as a shorter key.
    let declared_levels = levels(public_key)?;
    let signed_keys = u32_at(signature, 0)?;
    let expected_signed_keys = declared_levels.checked_sub(1).ok_or(Error::LevelMismatch)?;
    if signed_keys != expected_signed_keys {
        return Err(Error::LevelMismatch);
    }

    // Step 3: the top-level key is the LMS key embedded in the HSS public key.
    let top_key_bytes = public_key.get(4..).ok_or(Error::BadEncoding)?;
    let mut current = lms::PublicKey::parse(top_key_bytes)?;

    // Step 4: walk down, each level authenticating the next level's public key.
    //
    // Offsets rather than a recursive descent: the depth is bounded by
    // MAX_LEVELS, but a bootloader's stack budget is not something to spend on
    // a frame per level when a cursor does the same job.
    let mut cursor: usize = 4;
    for _ in 0..signed_keys {
        let remaining = signature.get(cursor..).ok_or(Error::BadEncoding)?;

        // sig[i] signs pub[i+1]. Both are self-describing, so their lengths
        // come from their own typecodes — there are no length prefixes on the
        // wire to disagree with.
        let inner_sig_len = lms::signature_len(remaining)?;
        let inner_sig = take(signature, cursor, inner_sig_len)?;
        let next_key_offset = cursor
            .checked_add(inner_sig_len)
            .ok_or(Error::BadEncoding)?;

        let next_key_region = signature.get(next_key_offset..).ok_or(Error::BadEncoding)?;
        let next_key_len = lms::public_key_len(next_key_region)?;
        let next_key_bytes = take(signature, next_key_offset, next_key_len)?;

        // The signed message at this level is the child public key, byte for
        // byte as it appears in the signature.
        lms::verify(&current, next_key_bytes, inner_sig)?;

        current = lms::PublicKey::parse(next_key_bytes)?;
        cursor = next_key_offset
            .checked_add(next_key_len)
            .ok_or(Error::BadEncoding)?;
    }

    // Step 5: the bottom level signs the message.
    let final_sig_len = current.signature_len();
    let final_sig = take(signature, cursor, final_sig_len)?;

    // Exactly consumed. Trailing bytes in a signature are not a signature with
    // trailing bytes to ignore — they are an encoding this verifier does not
    // understand, and accepting them would make the encoding malleable.
    let consumed = cursor
        .checked_add(final_sig_len)
        .ok_or(Error::BadEncoding)?;
    if consumed != signature.len() {
        return Err(Error::BadEncoding);
    }

    lms::verify_chunked(&current, message, final_sig)
}
