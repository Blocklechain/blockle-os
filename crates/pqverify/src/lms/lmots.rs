//! LM-OTS: the one-time signature underneath LMS.
//!
//! This module implements RFC 8554 Algorithm 4b — *Computing a Public Key
//! Candidate Kc from a Signature, Message, Signature Typecode pubtype, and
//! Identifiers I, q* — and the two helpers it needs, `coef` (§3.1) and `Cksm`
//! (Algorithm 2, §4.4).
//!
//! Algorithm 4a (signature generation) is deliberately absent. See the crate
//! docs for why signing does not belong on the device.
//!
//! ## Memory
//!
//! The signature arrives through a [`SignatureReader`], so the `p` Winternitz
//! chains — up to 265 of them, 8.5 KB if they were held at once — are read one
//! `n`-byte field at a time, walked to the end of the chain in place, absorbed
//! into the public-key hash, and overwritten by the next one. Nothing in this
//! module's working set scales with `p`.
//!
//! What it does hold, all of it in the caller's [`Scratch`] except the hashes:
//!
//! * `digits`, `n + 2` bytes — `Q || Cksm(Q)`, read `p` times by `coef`.
//! * `chain`, `n` bytes — the chain value currently being walked.
//! * two SHA-256 contexts, on the stack: the public-key hash that stays open
//!   across the whole loop, and the per-step hash inside it.
//!
//! The message hash is open before either of those and finished before the loop
//! starts, so the peak is two contexts and not three.

use crate::conv;
use crate::sha256::{self, Hasher};
use crate::Error;

use super::hash;
use super::params::LmotsParams;
use super::reader::{SignatureReader, SliceReader};
use super::scratch::{copy_exact, Scratch};
use super::{D_MESG, D_PBLC, KEY_ID_LEN};

/// RFC 8554 §3.1: the `i`-th `w`-bit digit of `s`, big-endian within each byte.
///
/// The RFC requires an error — not a wrapped or zero value — when `i` is past
/// the end of `s`, and that is what reading through [`conv::byte_at`] gives.
fn coef(s: &[u8], i: usize, params: LmotsParams) -> Result<u8, Error> {
    let w = conv::u8_to_usize(params.w());
    // w ∈ {1,2,4,8}, so `digits_per_byte` is exact and non-zero.
    let digits_per_byte = 8usize
        .checked_div(w)
        .filter(|d| *d != 0)
        .ok_or(Error::UnsupportedParameterSet)?;

    let bit_offset = i.checked_mul(w).ok_or(Error::BadEncoding)?;
    let byte_index = bit_offset.checked_div(8).ok_or(Error::BadEncoding)?;
    let byte = conv::byte_at(s, byte_index)?;

    // shift = 8 - (w * (i mod digits_per_byte) + w); in 0..=7 because
    // (i mod digits_per_byte) <= digits_per_byte - 1 and w * digits_per_byte = 8.
    let within = i
        .checked_rem(digits_per_byte)
        .ok_or(Error::UnsupportedParameterSet)?;
    let low_bits = within
        .checked_mul(w)
        .and_then(|v| v.checked_add(w))
        .ok_or(Error::BadEncoding)?;
    let shift = 8usize.checked_sub(low_bits).ok_or(Error::BadEncoding)?;

    // max_digit() is 2^w - 1 with w <= 8, so it always fits a u8.
    let mask = u8::try_from(params.max_digit()).map_err(|_| Error::UnsupportedParameterSet)?;
    Ok((byte >> shift) & mask)
}

/// RFC 8554 Algorithm 2: the Winternitz checksum of a hash.
///
/// The result is 16 bits because the RFC says so — `Cksm` is appended to `Q` as
/// `u16str(sum)` — so a parameter set whose checksum did not fit is not a
/// parameter set this function can compute, and it says so rather than
/// truncating.
///
/// For the four registered sets the running sum is bounded by
/// `digits_per_hash * (2^w - 1)`, largest at `w = 8` (`32 * 255` = 8160), and
/// the shifted result is largest at `w = 1, ls = 7` (`256 << 7` = 32768). Both
/// fit a `u16`, which `checksum_matches_algorithm_2_at_its_extremes` checks
/// against hand-computed values rather than leaving as a comment.
///
/// The final shift goes through a `u32`. `u16::checked_shl` would **not** catch
/// this: it validates the shift *amount* against the type width and says
/// nothing about the value overflowing, so `sum.checked_shl(ls)` on a `u16`
/// silently discards high bits. Widening first and converting back is what
/// makes "a future table edit cannot wrap" true instead of merely intended.
fn checksum(hash: &[u8], params: LmotsParams) -> Result<u16, Error> {
    let max = params.max_digit();
    let mut sum: u16 = 0;
    for i in 0..params.digits_per_hash() {
        let digit = u16::from(coef(hash, i, params)?);
        let contribution = max.checked_sub(digit).ok_or(Error::BadEncoding)?;
        sum = sum.checked_add(contribution).ok_or(Error::BadEncoding)?;
    }
    let shifted = u32::from(sum)
        .checked_shl(params.ls())
        .ok_or(Error::UnsupportedParameterSet)?;
    u16::try_from(shifted).map_err(|_| Error::UnsupportedParameterSet)
}

/// RFC 8554 Algorithm 4b, streaming. Returns the public key candidate `Kc`.
///
/// `Kc` is a *candidate*: on its own it proves nothing. The caller compares it
/// against a value authenticated by the Merkle path (LMS) or by the public key
/// (bare LM-OTS). Nothing in this function can decide validity, and it does not
/// try to.
///
/// ## The two streams
///
/// `signature` must be positioned at the LM-OTS typecode — the first byte of
/// the LM-OTS signature — and is left positioned immediately after the last
/// chain `y[p-1]`. Exactly [`LmotsParams::signature_len`] bytes are consumed,
/// front to back, in reads of at most `n` bytes.
///
/// `message` is an iterator of chunks so a firmware image can be hashed
/// straight out of flash in whatever block size the part reads. The chunks are
/// concatenated; chunk boundaries do not affect the result. It is drained
/// exactly once, between reading `C` and reading `y[0]`.
///
/// # Errors
///
/// [`Error::InvalidSignature`] if the typecode in the stream disagrees with
/// `params` (steps 2a-2b); [`Error::BadEncoding`] if the stream cannot supply
/// the bytes the parameter set requires; [`Error::BufferTooSmall`] if `scratch`
/// was built for a smaller parameter set than `params`;
/// [`Error::UnsupportedParameterSet`] if `params` is not a SHA-256 set.
///
/// Note what is *not* checked here: the total length of the signature blob.
/// That is the caller's job, because in LMS the LM-OTS signature is a field in
/// the middle of a larger one. [`super::recompute_root_streaming`] does it once,
/// before any byte is read.
// Deliberately NOT `#[inline(never)]`. It looks like it should be: this
// function holds the one long-lived SHA-256 context and its caller then runs a
// Merkle walk that needs none of it, so separate frames ought to let the walk
// reuse those bytes. Measured on thumbv6m it is 112 bytes *worse* — six
// arguments including two trait objects cost more in a fresh frame than the
// context saves. Left inlined on the measurement, not the argument.
pub fn public_key_candidate_streaming(
    params: LmotsParams,
    key_id: &[u8; KEY_ID_LEN],
    leaf: u32,
    signature: &mut dyn SignatureReader,
    message: &mut dyn Iterator<Item = &[u8]>,
    scratch: &mut Scratch<'_>,
) -> Result<[u8; sha256::LEN], Error> {
    // Only n = 32 sets are registered, and the fixed-size digest below depends
    // on it. Checked before anything is read so an unsupported set costs no
    // flash traffic.
    if params.n() != sha256::LEN {
        return Err(Error::UnsupportedParameterSet);
    }

    // Steps 2a/2b: the typecode in the signature must be the one the public key
    // was issued for. Not merely *a* valid typecode — otherwise a signature
    // could select a cheaper-to-forge parameter set than the key's own.
    if signature.read_u32()? != params.typecode() {
        return Err(Error::InvalidSignature);
    }

    // Step 3, first line:
    //   Q = H(I || u32str(q) || u16str(D_MESG) || C || message)
    //
    // Q is hashed straight into the front of the digit string, which is where
    // it is needed and the only place it is ever stored. C, the randomizer, is
    // `n` bytes and exists only to be absorbed, so it borrows the chain region
    // — not in use until the loop below.
    //
    // The hash is in `hash::hash_message_into` behind an `#[inline(never)]`
    // boundary so its SHA-256 context does not share a stack frame with `pblc`
    // below. That boundary is worth hundreds of bytes of RAM; see `super::hash`.
    let digits_len = params.n().checked_add(2).ok_or(Error::BadEncoding)?;
    {
        let (digits, randomizer) = scratch.digits_and_chain_mut();
        if randomizer.len() != params.n() {
            return Err(Error::BufferTooSmall);
        }
        signature.read_exact(randomizer)?;

        let q_slot = digits.get_mut(..params.n()).ok_or(Error::BufferTooSmall)?;
        hash::hash_message_into(q_slot, key_id, leaf, D_MESG, randomizer, message)?;
    }

    // Cksm(Q), appended to Q to complete the digit string. Computed from the
    // digits region itself rather than from a copy of Q, so Q exists once.
    {
        let digits = scratch.digits_mut();
        let (q_part, checksum_part) = digits
            .split_at_mut_checked(params.n())
            .ok_or(Error::BufferTooSmall)?;
        let sum = checksum(q_part, params)?;
        let checksum_len = digits_len
            .checked_sub(params.n())
            .ok_or(Error::BadEncoding)?;
        let checksum_slot = checksum_part
            .get_mut(..checksum_len)
            .ok_or(Error::BufferTooSmall)?;
        copy_exact(checksum_slot, &sum.to_be_bytes())?;
    }

    // Step 4's hash, opened before step 3's loop and fed from inside it. y[i]
    // is absorbed as soon as its chain is walked and then overwritten, which is
    // the whole reason `p` does not appear in this function's memory use.
    //
    // This is the one SHA-256 context that has to stay open across a loop, and
    // therefore the one that genuinely occupies a stack frame for a long time.
    let mut pblc = Hasher::new();
    pblc.update(key_id);
    pblc.update_u32(leaf);
    pblc.update_u16(D_PBLC);

    // The chain runs `for j = a; j < 2^w - 1; j++`, i.e. up to and including
    // 2^w - 2. When a == 2^w - 1 the range is empty and y[i] is already the
    // chain end, which is the normal case for a maximal digit.
    let last_j = u8::try_from(params.max_digit())
        .map_err(|_| Error::UnsupportedParameterSet)?
        .checked_sub(1);

    let (all_digits, chain, temp) = scratch.chain_walk();
    let digits = all_digits.get(..digits_len).ok_or(Error::BufferTooSmall)?;
    if chain.len() != params.n() || temp.len() != hash::LEN {
        return Err(Error::BufferTooSmall);
    }

    for i in 0..params.p() {
        let a = coef(digits, i, params)?;

        // y[i], straight from the stream into the chain register. The signature
        // field at offset 4 + n + i*n is never addressed: the reads are in
        // order, so position arithmetic does not exist here to get wrong.
        signature.read_exact(chain)?;

        let index = u16::try_from(i).map_err(|_| Error::BadEncoding)?;
        if let Some(last) = last_j {
            let mut j = a;
            while j <= last {
                // tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp),
                // through `temp` because the input and the output are the same
                // region and safe Rust will not alias them.
                hash::hash_fixed_into(temp, key_id, leaf, index, Some(j), chain, &[])?;
                copy_exact(chain, temp)?;
                // `j` is a u8 and `last` is at most 254, so `last + 1` would
                // fit — but incrementing past `last` with a plain `+ 1` on a
                // u8 whose maximum is 255 is exactly the kind of edge a future
                // parameter set would break. Exit explicitly instead.
                match j.checked_add(1) {
                    Some(next) => j = next,
                    None => break,
                }
            }
        }

        pblc.update(chain);
    }

    Ok(pblc.finish())
}

/// RFC 8554 Algorithm 4b over a signature that is already in memory.
///
/// A convenience wrapper over [`public_key_candidate_streaming`] — one
/// implementation, two entry points — that additionally enforces step 2c, the
/// exact signature length, because here the whole field is in hand.
///
/// The [`Scratch`] is a [`super::SCRATCH_LEN`]-byte stack array in this form. On
/// a part where that
/// matters, call the streaming function and own the buffer.
///
/// # Errors
///
/// [`Error::BadEncoding`] if `signature` is not exactly
/// [`LmotsParams::signature_len`] bytes, and otherwise as
/// [`public_key_candidate_streaming`].
pub fn public_key_candidate(
    params: LmotsParams,
    key_id: &[u8; KEY_ID_LEN],
    leaf: u32,
    signature: &[u8],
    message: &mut dyn Iterator<Item = &[u8]>,
) -> Result<[u8; sha256::LEN], Error> {
    // Steps 1 and 2c: the length is fully determined by the parameter set.
    if signature.len() != params.signature_len() {
        return Err(Error::BadEncoding);
    }
    let mut buffer = [0u8; super::SCRATCH_LEN];
    // `LmsParams` is only needed for `m`, which sizes the Merkle regions this
    // call never touches. H5 is as good as any: every registered set has
    // m = 32, so the split is the same either way.
    let lms = super::LmsParams::from_typecode(5)?;
    let mut scratch = Scratch::new(&mut buffer, lms, params)?;
    let mut reader = SliceReader::new(signature);
    public_key_candidate_streaming(params, key_id, leaf, &mut reader, message, &mut scratch)
}

// The crate-level `deny` attributes in `lib.rs` apply to unit tests inside the
// library too, unlike the integration tests in `tests/`, which are separate
// crates. They are relaxed here and only here.
//
// This is not a crack in the no-panic contract. That contract is about the code
// that runs on the device: a panic in a bootloader bricks it. In a test a panic
// *is* the assertion — `expect` on a hand-written constant is how a broken
// fixture reports itself, and it cannot reach a shipped binary because none of
// this is compiled into one. The verifier itself still contains no `expect`, no
// indexing and no `/`; `cargo clippy -p pqverify --lib` is what proves it.
#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::integer_division
)]
mod tests {
    //! Unit tests for `coef` and `Cksm`, the two places the Winternitz width
    //! `w` actually changes behaviour.
    //!
    //! ## Why these exist
    //!
    //! RFC 8554 Appendix F supplies vectors for `w = 4` and `w = 8` only. The
    //! registry also defines `w = 1` and `w = 2`, and this crate accepts them,
    //! so without something here those two parameter sets would be reachable by
    //! a signed firmware image and covered by nothing at all.
    //!
    //! These are **derived from the RFC's definitions, not from the RFC's
    //! vectors**, and that distinction matters: a vector is independent
    //! evidence, a derivation is me reading the same spec the implementation
    //! read. They catch a `w = 1` digit-extraction bug; they cannot catch a
    //! shared misreading of §3.1. The honest status of `w = 1` and `w = 2`
    //! remains "implemented, no official vectors" — see `tests/vectors/README.md`.
    //!
    //! They are worth having because the derivations are mechanical. RFC 8554
    //! §3.1 defines `coef(S, i, w)` as the `i`-th `w`-bit field of `S`, counting
    //! from the most significant bit of the first byte, and there is no room to
    //! interpret that differently for a byte whose bits are written out.

    use super::{checksum, coef};
    use crate::lms::params::LmotsParams;
    use crate::Error;

    fn params(typecode: u32) -> LmotsParams {
        LmotsParams::from_typecode(typecode).expect("registered typecode")
    }

    /// `0xB2 = 1011_0010`, `0x4D = 0100_1101`. Two bytes is enough: `coef`
    /// indexes bits, so byte-boundary behaviour is the only structure it has.
    const S: [u8; 2] = [0xB2, 0x4D];

    #[test]
    fn coef_reads_w_bit_digits_most_significant_first() {
        // w = 8 (typecode 4): one digit per byte.
        let w8 = params(4);
        assert_eq!(coef(&S, 0, w8), Ok(0xB2));
        assert_eq!(coef(&S, 1, w8), Ok(0x4D));

        // w = 4 (typecode 3): nibbles, high nibble first.
        let w4 = params(3);
        for (i, expected) in [0xB, 0x2, 0x4, 0xD].into_iter().enumerate() {
            assert_eq!(coef(&S, i, w4), Ok(expected), "w=4 digit {i}");
        }

        // w = 2 (typecode 2): 10 11 00 10 | 01 00 11 01.
        let w2 = params(2);
        for (i, expected) in [2, 3, 0, 2, 1, 0, 3, 1].into_iter().enumerate() {
            assert_eq!(coef(&S, i, w2), Ok(expected), "w=2 digit {i}");
        }

        // w = 1 (typecode 1): the bits themselves, MSB first.
        let w1 = params(1);
        let bits = [1, 0, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1];
        for (i, expected) in bits.into_iter().enumerate() {
            assert_eq!(coef(&S, i, w1), Ok(expected), "w=1 digit {i}");
        }
    }

    #[test]
    fn coef_past_the_end_is_an_error_and_not_a_zero() {
        // RFC 8554 §3.1 requires an error here. Returning zero instead would
        // silently shorten a hash chain, which is a forgery, not a bug report.
        for typecode in 1..=4u32 {
            let p = params(typecode);
            let digits_in_s = 16usize / usize::from(p.w());
            assert_eq!(coef(&S, digits_in_s, p), Err(Error::BadEncoding));
            assert_eq!(coef(&S, usize::MAX, p), Err(Error::BadEncoding));
            assert_eq!(coef(&[], 0, p), Err(Error::BadEncoding));
        }
    }

    #[test]
    fn coef_digit_never_exceeds_the_width() {
        // A digit wider than `w` bits would index past the end of a chain.
        for typecode in 1..=4u32 {
            let p = params(typecode);
            let max = p.max_digit();
            for byte in 0..=255u8 {
                let buf = [byte; 4];
                for i in 0..(32usize / usize::from(p.w())) {
                    let digit = u16::from(coef(&buf, i, p).expect("in range"));
                    assert!(digit <= max, "w={} digit {digit} over max {max}", p.w());
                }
            }
        }
    }

    #[test]
    fn checksum_matches_algorithm_2_at_its_extremes() {
        // RFC 8554 Algorithm 2:
        //   sum = 0; for i in 0..u: sum += (2^w - 1) - coef(Q, i, w)
        //   return sum << ls
        //
        // An all-zero Q maximises the sum (every digit is 0, so every term is
        // 2^w - 1) and an all-ones Q zeroes it. Both ends are computable by
        // hand for each width, and the all-zero case is also the largest value
        // the u16 accumulator ever has to hold — the bound the implementation
        // comments claim, checked rather than asserted.
        let zero = [0u8; 32];
        let ones = [0xFFu8; 32];

        for (typecode, digits, expected_max) in [
            // (typecode, n*8/w, ((2^w - 1) * digits) << ls)
            (1u32, 256usize, 32768u16), // w=1, ls=7:   1 * 256 = 256,  << 7
            (2, 128, 24576),            // w=2, ls=6:   3 * 128 = 384,  << 6
            (3, 64, 15360),             // w=4, ls=4:  15 *  64 = 960,  << 4
            (4, 32, 8160),              // w=8, ls=0: 255 *  32 = 8160, << 0
        ] {
            let p = params(typecode);
            assert_eq!(p.digits_per_hash(), digits, "digit count for w={}", p.w());
            assert_eq!(
                checksum(&zero, p),
                Ok(expected_max),
                "all-zero checksum for w={}",
                p.w()
            );
            assert_eq!(
                checksum(&ones, p),
                Ok(0),
                "all-ones checksum for w={}",
                p.w()
            );
        }
    }

    #[test]
    fn the_checksum_shift_cannot_silently_wrap() {
        // `u16::checked_shl` validates the shift amount, not the value, so
        // `sum.checked_shl(ls)` on a u16 would have truncated instead of
        // failing. Every registered set stays inside 16 bits — that is what
        // `checksum_matches_algorithm_2_at_its_extremes` shows — so this test
        // exercises the guard with a parameter set built by hand, which is the
        // only way to reach the branch.
        //
        // `LmotsParams`'s fields are private — a public field was how a caller
        // could reach the overflowing length arithmetic in `params.rs` — so the
        // off-table set comes from the `#[cfg(test)]` constructor.
        //
        // w=1 (ls=7, p=265) with a hypothetical n=64 would give
        // 512 << 7 = 65536, one past u16::MAX.
        let oversized = LmotsParams::from_parts(1, 64, 1, 265, 7);
        assert_eq!(
            checksum(&[0u8; 64], oversized),
            Err(Error::UnsupportedParameterSet)
        );

        // And one that still fits must still succeed, so the guard is not just
        // rejecting everything: n=63 gives 504 << 7 = 64512.
        let large = LmotsParams::from_parts(1, 63, 1, 265, 7);
        assert_eq!(checksum(&[0u8; 63], large), Ok(64512));
    }

    #[test]
    fn checksum_of_a_short_hash_is_an_error() {
        // `checksum` walks `digits_per_hash()` digits, so a buffer shorter than
        // `n` must fail rather than read whatever follows it.
        for typecode in 1..=4u32 {
            let p = params(typecode);
            assert_eq!(checksum(&[0u8; 31], p), Err(Error::BadEncoding));
            assert_eq!(checksum(&[], p), Err(Error::BadEncoding));
        }
    }

    #[test]
    fn checksum_is_sensitive_to_every_digit_position() {
        // A checksum that ignored a digit would let that digit's chain be
        // shortened for free. Nudge each digit in turn and require the
        // checksum to change.
        for typecode in 1..=4u32 {
            let p = params(typecode);
            let baseline = checksum(&[0u8; 32], p).expect("baseline");
            for byte_index in 0..32usize {
                let mut q = [0u8; 32];
                // Set the top bit of this byte: changes the first digit that
                // overlaps it, for every width.
                q[byte_index] = 0x80;
                let moved = checksum(&q, p).expect("checksum");
                assert_ne!(
                    moved,
                    baseline,
                    "w={} byte {byte_index} did not affect the checksum",
                    p.w()
                );
            }
        }
    }
}
