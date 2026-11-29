//! The verifier's working memory, owned by the caller.
//!
//! There is no allocator on the target, so the verifier cannot decide how much
//! memory the device can spare. It asks for a `&mut [u8]`, states the exact
//! size it needs, and never needs more.
//!
//! ## Layout
//!
//! Five regions, in this order, carved out of the caller's buffer:
//!
//! | Region    | Size    | Holds                                               |
//! |-----------|---------|-----------------------------------------------------|
//! | `digits`  | `n + 2` | `Q \|\| Cksm(Q)` — the Winternitz digit string       |
//! | `chain`   | `n`     | the current hash chain value, one `y[i]` at a time   |
//! | `node`    | `m`     | the Merkle accumulator, rising from leaf to root     |
//! | `sibling` | `m`     | one authentication path element, read from the stream |
//! | `temp`    | `n`     | one hash output, where input and output are the same region |
//!
//! `temp` exists because two of the hashes read and write the same value: a
//! Winternitz step is `chain = H(.. || chain)` and a Merkle step is
//! `node = H(.. || node || sibling)`. SHA-256 absorbs its input before
//! producing output, so hashing in place would be sound — but it cannot be
//! *written* in safe Rust, because `&mut` and `&` to one slice do not coexist.
//! Rather than reach for `unsafe` to save 32 bytes in a crate that forbids it,
//! the result lands in `temp` and is copied. That copy is 32 bytes, eight
//! words, once per hash; the alternative was a lifetime argument no reviewer
//! could check.
//!
//! For every parameter set RFC 8554 registers, `n = m = 32`, so the total is
//! `34 + 32 + 32 + 32 + 32` = [`SCRATCH_LEN`] = **162 bytes**, the same for
//! `LMOTS_SHA256_N32_W1/W2/W4/W8` crossed with
//! `LMS_SHA256_M32_H5/H10/H15/H20/H25`. The parameter set changes how many
//! times each region is used, never how big it is — which is the property that
//! makes the memory budget of a verified boot independent of the tree height
//! and of the Winternitz width.
//!
//! [`scratch_len`] computes the figure from a parameter set rather than
//! restating the constant, so a future set with a different `n` gets the right
//! answer instead of a silently-too-small buffer.
//!
//! These 162 bytes are not an addition to the verifier's memory use — they are
//! a relocation of it. Each region used to be a stack temporary; moving them
//! into the caller's buffer is what let the measured stack figure come down,
//! and it means the number is visible to the caller instead of hidden in a
//! frame nobody budgeted for.
//!
//! ## What is not in here
//!
//! The two SHA-256 contexts. They are `sha2` types with alignment and private
//! fields, so they cannot be placed in a caller byte buffer without `unsafe`,
//! which this crate forbids. They live on the stack, and the stack cost of the
//! whole verifier is measured rather than asserted — see the crate README.
//!
//! The regions are also deliberately *not* overlapped. `digits` and `chain` are
//! finished with before `node` and `sibling` are first touched, so a union of
//! the two phases would fit in 98 bytes rather than 162. Those 64 bytes are not
//! worth a layout whose correctness depends on a phase-ordering argument a
//! reader has to reconstruct from two modules; if a part ever appears where
//! they matter, the saving is still available and this paragraph is the note
//! that it is.

use crate::Error;

use super::params::{LmotsParams, LmsParams};

/// Scratch size in bytes for every parameter set this crate supports.
///
/// All of RFC 8554's registered sets use SHA-256, so `n = m = 32` and one
/// number covers all twenty combinations. Prefer [`scratch_len`] when the
/// parameter set is already in hand; use this constant to size a `static` or a
/// stack array at compile time.
pub const SCRATCH_LEN: usize = 162;

/// Exact scratch size required to verify under `(lms, ots)`, in bytes.
///
/// A buffer of this length, or longer, is accepted; anything shorter is
/// [`Error::BufferTooSmall`]. Extra bytes are never read or written.
///
/// `n` and `m` are both fixed at 32 by the closed table in
/// `params::from_typecode`, and since those fields are private that is a
/// property of the types rather than a comment — so this sum is 162 and the
/// `usize::MAX` arm below is unreachable. It is there because [`Scratch::new`]
/// calls this function *before* its own guard: saturating means an impossible
/// parameter set asks for a buffer no caller can supply and gets
/// [`Error::BufferTooSmall`], where the unchecked form overflowed and, with
/// `overflow-checks = true` in both profiles, panicked.
#[must_use]
pub const fn scratch_len(lms: LmsParams, ots: LmotsParams) -> usize {
    // `digits` is n + 2, and `chain` and `temp` are n each: three n's plus two.
    let Some(three_n) = ots.n().checked_mul(3) else {
        return usize::MAX;
    };
    // `node` and `sibling` are m each.
    let Some(two_m) = lms.m().checked_mul(2) else {
        return usize::MAX;
    };
    let Some(regions) = three_n.checked_add(two_m) else {
        return usize::MAX;
    };
    // The two extra bytes `digits` carries for `Cksm(Q)`.
    match regions.checked_add(2) {
        Some(value) => value,
        None => usize::MAX,
    }
}

/// Copy `src` over `dst`, requiring the lengths to match.
///
/// `copy_from_slice` panics on a length mismatch. Everywhere this crate copies,
/// the lengths are equal by construction — but "by construction" is an argument
/// a reader has to check, whereas a returned error is a fact. This is the only
/// copy primitive the LMS code uses, and it contains no panicking branch at
/// all.
///
/// # Errors
///
/// [`Error::BufferTooSmall`] if the lengths differ.
pub(crate) fn copy_exact(dst: &mut [u8], src: &[u8]) -> Result<(), Error> {
    if dst.len() != src.len() {
        return Err(Error::BufferTooSmall);
    }
    for (destination, source) in dst.iter_mut().zip(src.iter()) {
        *destination = *source;
    }
    Ok(())
}

/// A caller-provided buffer, split into the five regions verification needs.
///
/// Constructed from a `&mut [u8]` by [`Scratch::new`], which validates the
/// length once so that no accessor below can fail. Holding the split rather
/// than re-deriving offsets means the regions cannot be confused for one
/// another and no arithmetic on a buffer offset appears in the verifier.
#[derive(Debug)]
pub struct Scratch<'a> {
    digits: &'a mut [u8],
    chain: &'a mut [u8],
    node: &'a mut [u8],
    sibling: &'a mut [u8],
    temp: &'a mut [u8],
}

impl<'a> Scratch<'a> {
    /// Split `buffer` into the regions needed for `(lms, ots)`.
    ///
    /// The buffer contents are not read before being written, so it does not
    /// need to be zeroed. It is not zeroed on the way out either: everything in
    /// it is derived from the public key, the signature, and the message, none
    /// of which is secret. A verifier has no secrets to wipe.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `buffer` is shorter than
    /// [`scratch_len(lms, ots)`](scratch_len).
    /// [`Error::UnsupportedParameterSet`] if `n` or `m` is zero, which no
    /// registered set has and which would make the regions meaningless.
    pub fn new(buffer: &'a mut [u8], lms: LmsParams, ots: LmotsParams) -> Result<Self, Error> {
        if ots.n() == 0 || lms.m() == 0 {
            return Err(Error::UnsupportedParameterSet);
        }
        let needed = scratch_len(lms, ots);
        if buffer.len() < needed {
            return Err(Error::BufferTooSmall);
        }

        // `split_at_mut_checked` rather than `split_at_mut`: the latter panics
        // past the end. Each bound is already known to be in range from the
        // length check above, so none of these `ok_or`s can fire — they are the
        // mechanism by which that is true without a panic in the binary.
        let digits_len = ots.n().checked_add(2).ok_or(Error::BufferTooSmall)?;
        let (digits, rest) = buffer
            .split_at_mut_checked(digits_len)
            .ok_or(Error::BufferTooSmall)?;
        let (chain, rest) = rest
            .split_at_mut_checked(ots.n())
            .ok_or(Error::BufferTooSmall)?;
        let (node, rest) = rest
            .split_at_mut_checked(lms.m())
            .ok_or(Error::BufferTooSmall)?;
        let (sibling, rest) = rest
            .split_at_mut_checked(lms.m())
            .ok_or(Error::BufferTooSmall)?;
        let (temp, _unused) = rest
            .split_at_mut_checked(ots.n())
            .ok_or(Error::BufferTooSmall)?;

        Ok(Self {
            digits,
            chain,
            node,
            sibling,
            temp,
        })
    }

    // The accessors below hand out tuples of reborrows rather than a struct of
    // them. An earlier version returned a five-field `Regions` struct; measured
    // on thumbv6m the two are identical to the byte, because LLVM splits the
    // struct up anyway. Tuples are kept for a different reason: each accessor
    // returns exactly the regions one step of the algorithm needs, so a step
    // cannot reach a region it has no business touching, and the borrow checker
    // — not a comment — is what proves they are disjoint.

    /// `digits` for writing — the only place `Q || Cksm(Q)` is stored.
    pub(crate) fn digits_mut(&mut self) -> &mut [u8] {
        self.digits
    }

    /// `(digits, chain)`: write `Q` into the digit string while `C` is in the
    /// chain register. RFC 8554 Algorithm 4b step 3, first line.
    pub(crate) fn digits_and_chain_mut(&mut self) -> (&mut [u8], &mut [u8]) {
        (self.digits, self.chain)
    }

    /// `(digits, chain, temp)`: the Winternitz loop reads a digit, walks the
    /// chain through `temp`, and absorbs the result. Algorithm 4b step 3.
    pub(crate) fn chain_walk(&mut self) -> (&[u8], &mut [u8], &mut [u8]) {
        (self.digits, self.chain, self.temp)
    }

    /// `node` for writing — the Merkle leaf hash lands here. Algorithm 6a step 4.
    pub(crate) fn node_mut(&mut self) -> &mut [u8] {
        self.node
    }

    /// `(node, sibling, temp)`: one step of the authentication path walk.
    /// Algorithm 6a step 4's loop.
    pub(crate) fn path_step(&mut self) -> (&mut [u8], &mut [u8], &mut [u8]) {
        (self.node, self.sibling, self.temp)
    }

    /// The Merkle accumulator, for reading. The recomputed root is read out
    /// through this when the walk reaches the top.
    pub(crate) fn node(&self) -> &[u8] {
        self.node
    }
}
