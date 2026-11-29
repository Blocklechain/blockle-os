//! LMS — Leighton-Micali Signatures, RFC 8554 / NIST SP 800-208.
//!
//! An LMS key is a Merkle tree over `2^h` LM-OTS one-time keys. A signature
//! names a leaf, carries the one-time signature made with it, and carries the
//! `h` sibling hashes that tie that leaf to the root in the public key.
//!
//! Verification is therefore: recompute the one-time public key from the
//! signature ([`lmots`]), hash it into a leaf, walk it up through the supplied
//! path, and check the result against the root. That is one SHA-256 pass over
//! the message plus a bounded number of 32-byte hashes, with no allocation and
//! no state carried between calls.
//!
//! ## Two entry points, one implementation
//!
//! | Function | Signature source | Working memory |
//! |---|---|---|
//! | [`verify_streaming`] | a [`SignatureReader`] — flash, a bus, anything | the caller's `&mut [u8]` |
//! | [`verify`] / [`verify_chunked`] | a `&[u8]` already in RAM | a [`SCRATCH_LEN`]-byte stack array |
//!
//! The second is a wrapper over the first, so there is one Merkle walk and one
//! Winternitz loop in this crate and correctness only has to hold in one place.
//!
//! Use [`verify_streaming`] on hardware. The signature for the common parameter
//! set is 1292 bytes and the largest registered set is 9324; a part with 8 KB
//! of RAM cannot hold the former comfortably or the latter at all, and it does
//! not have to — the format is consumed strictly front to back in reads of at
//! most 32 bytes, so the signature can stay where it was stored. Scratch is
//! [`SCRATCH_LEN`] = 162 bytes for every parameter set RFC 8554 registers; see
//! [`scratch`] for the layout and why it does not vary.
//!
//! ## What this module does and does not check
//!
//! `verify` returning `Ok(())` means: this signature was produced by the holder
//! of the private key for this exact public key, over these exact message
//! bytes, using parameter set `(lms_type, lmots_type)` as named in the public
//! key. It says nothing about whether the leaf index has been used before —
//! detecting LMS one-time-key reuse is a property of the *signer's* state, not
//! something a verifier can observe, which is the reason signing is kept in an
//! HSM and out of this crate.

mod hash;

pub mod lmots;
pub mod params;
pub mod reader;
pub mod scratch;

use crate::conv::{self, take, u32_at};
use crate::fi;
use crate::sha256;
use crate::{Error, Verified};

use scratch::copy_exact;

pub use params::{LmotsParams, LmsParams};
pub use reader::{SignatureReader, SliceReader};
pub use scratch::{scratch_len, Scratch, SCRATCH_LEN};

/// Length of the LMS key identifier `I`, in bytes (RFC 8554 §5).
pub const KEY_ID_LEN: usize = 16;

/// Domain separator for the LM-OTS public key hash (RFC 8554 §4.3).
pub const D_PBLC: u16 = 0x8080;
/// Domain separator for the message hash (RFC 8554 §4.4).
pub const D_MESG: u16 = 0x8181;
/// Domain separator for a Merkle leaf (RFC 8554 §5.3).
pub const D_LEAF: u16 = 0x8282;
/// Domain separator for a Merkle interior node (RFC 8554 §5.3).
pub const D_INTR: u16 = 0x8383;

/// A parsed, borrowed LMS public key.
///
/// Borrowed, not owned: the key normally lives in flash or in a one-time
/// programmable region, and copying 56 bytes into RAM on a part that has two
/// kilobytes of it is a cost with no benefit. Parsing validates the typecodes
/// and the length, so every accessor below is infallible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<'a> {
    bytes: &'a [u8],
    lms: LmsParams,
    ots: LmotsParams,
}

impl<'a> PublicKey<'a> {
    /// Parse `u32 lms_type || u32 lmots_type || I[16] || T[1][m]`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameterSet`] for a typecode outside the RFC 8554
    /// registries, [`Error::BadEncoding`] if the buffer is not exactly the
    /// length those typecodes imply.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let lms = LmsParams::from_typecode(u32_at(bytes, 0)?)?;
        let ots = LmotsParams::from_typecode(u32_at(bytes, 4)?)?;
        // Exactly, not at least. A public key with trailing bytes is not a
        // public key with trailing bytes we should ignore; it is a key we do
        // not understand, and on a bootloader that distinction is the product.
        if bytes.len() != lms.public_key_len() {
            return Err(Error::BadEncoding);
        }
        if lms.m() != sha256::LEN || ots.n() != sha256::LEN {
            return Err(Error::UnsupportedParameterSet);
        }
        Ok(Self { bytes, lms, ots })
    }

    /// The LMS (tree) parameter set this key uses.
    #[must_use]
    pub const fn lms_params(&self) -> LmsParams {
        self.lms
    }

    /// The LM-OTS (one-time) parameter set this key uses.
    #[must_use]
    pub const fn lmots_params(&self) -> LmotsParams {
        self.ots
    }

    /// The key identifier `I`.
    ///
    /// # Errors
    ///
    /// Cannot fail for a key that came from [`Self::parse`]; the `Result` is
    /// there because the conversion is fallible in the type system and this
    /// crate does not `unwrap`.
    pub fn key_id(&self) -> Result<&'a [u8; KEY_ID_LEN], Error> {
        let slice = take(self.bytes, 8, KEY_ID_LEN)?;
        <&[u8; KEY_ID_LEN]>::try_from(slice).map_err(|_| Error::BadEncoding)
    }

    /// The Merkle root `T[1]`.
    ///
    /// # Errors
    ///
    /// As [`Self::key_id`].
    pub fn root(&self) -> Result<&'a [u8], Error> {
        take(
            self.bytes,
            8usize.checked_add(KEY_ID_LEN).ok_or(Error::BadEncoding)?,
            self.lms.m(),
        )
    }

    /// The exact encoded form this key was parsed from.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The one and only signature length valid under this key.
    ///
    /// Available without a verification attempt, so a caller can size a flash
    /// read or reject a download before hashing anything.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        self.lms.signature_len(self.ots)
    }
}

/// Length of the LMS public key that starts at the front of `bytes`.
///
/// For walking an HSS signature, where public keys and signatures are
/// concatenated with no length prefixes and the only way to find the next field
/// is to read the typecodes of this one.
///
/// # Errors
///
/// As [`PublicKey::parse`], except that trailing bytes are permitted — this is
/// a length probe, not a whole-buffer validation.
pub fn public_key_len(bytes: &[u8]) -> Result<usize, Error> {
    let lms = LmsParams::from_typecode(u32_at(bytes, 0)?)?;
    // The LM-OTS typecode is read so an unknown one is reported here rather
    // than surfacing later as a confusing length mismatch.
    let _ = LmotsParams::from_typecode(u32_at(bytes, 4)?)?;
    Ok(lms.public_key_len())
}

/// Length of the LMS signature that starts at the front of `bytes`.
///
/// # Errors
///
/// [`Error::BadEncoding`] if the buffer is too short to contain the typecodes
/// that determine the length, [`Error::UnsupportedParameterSet`] for an
/// unregistered typecode.
pub fn signature_len(bytes: &[u8]) -> Result<usize, Error> {
    let ots = LmotsParams::from_typecode(u32_at(bytes, 4)?)?;
    let lms_type_offset = 4usize
        .checked_add(ots.signature_len())
        .ok_or(Error::BadEncoding)?;
    let lms = LmsParams::from_typecode(u32_at(bytes, lms_type_offset)?)?;
    Ok(lms.signature_len(ots))
}

/// Verify an LMS signature over a contiguous message.
///
/// Both the message and the signature are taken as slices, so this form needs
/// the whole signature in RAM. On hardware use [`verify_streaming`].
///
/// # Errors
///
/// [`Error::InvalidSignature`] if the signature does not verify;
/// [`Error::BadEncoding`] or [`Error::UnsupportedParameterSet`] if it is
/// malformed or names a parameter set this build does not implement. A caller
/// that is deciding whether to boot should treat every error identically.
pub fn verify(public_key: &PublicKey<'_>, message: &[u8], signature: &[u8]) -> Verified {
    verify_chunked(public_key, &mut core::iter::once(message), signature)
}

/// Verify an LMS signature whose bytes are pulled from a reader as needed.
///
/// This is the form a bootloader should use. The signature is never held in
/// RAM: it is consumed strictly front to back in reads of at most `n = 32`
/// bytes, so it can stay in external flash, in internal flash, or arrive over a
/// bus. `scratch` must be at least [`scratch_len`] bytes — 162 for every
/// parameter set RFC 8554 registers — and is the only memory this function
/// needs beyond its own stack frame.
///
/// The message is supplied as chunks for the same reason: a firmware image is
/// read a page at a time and hashed once, in order.
///
/// ## Reader obligations
///
/// [`SignatureReader::len`] must be the exact length of the blob. It is
/// compared against the single length the public key's parameter set permits
/// before any byte is read, which is what rejects truncation and padding and
/// what makes every subsequent read in-bounds.
///
/// # Errors
///
/// As [`verify`], plus [`Error::BufferTooSmall`] if `scratch` is short.
pub fn verify_streaming(
    public_key: &PublicKey<'_>,
    message: &mut dyn Iterator<Item = &[u8]>,
    signature: &mut dyn SignatureReader,
    scratch: &mut [u8],
) -> Verified {
    let candidate_root = recompute_root_streaming(public_key, message, signature, scratch)?;

    // The accept/reject step — see the note on the same step in
    // `verify_chunked`. Both forms go through `crate::fi` so there is one
    // hardened comparison in this module and no second, softer one.
    fi::checked_bytes_eq_at(
        fi::CompareSite::LmsRoot,
        &candidate_root,
        public_key.root()?,
    )
    .to_result()
}

/// Verify an LMS signature over a message supplied as a sequence of chunks.
///
/// This is the form that matters on hardware: the message is a firmware image
/// that may be megabytes long and is read out of external flash a page at a
/// time. The chunks are hashed in order and concatenated, so the chunking is
/// free to follow the storage geometry — it does not change the result.
///
/// Implements RFC 8554 Algorithm 6 (verification) via Algorithm 6a (root
/// recomputation).
///
/// # Errors
///
/// As [`verify`].
pub fn verify_chunked(
    public_key: &PublicKey<'_>,
    message: &mut dyn Iterator<Item = &[u8]>,
    signature: &[u8],
) -> Verified {
    let candidate_root = recompute_root(public_key, message, signature)?;

    // The accept/reject step, and the only one in this module.
    //
    // It does not compare the roots with `==` or with `bytes_eq`, because this
    // is the single most glitch-attacked instruction in a bootloader: one
    // skipped comparison or one inverted flag here and the signature check
    // stops mattering. `fi::checked_bytes_eq_at` runs two independent
    // comparison passes, cross-checks them in two representations whose
    // failure defaults are opposite, and returns a redundantly-encoded verdict
    // in which a single bit flip is an invalid third state rather than the
    // other answer. See `crate::fi`.
    //
    // A caller that wants the whole recomputation to be redundant too, not just
    // the comparison, should call `fi::verify_lms_redundant`.
    fi::checked_bytes_eq_at(
        fi::CompareSite::LmsRoot,
        &candidate_root,
        public_key.root()?,
    )
    .to_result()
}

/// RFC 8554 Algorithm 6a: recompute the root this signature implies.
///
/// Public because HSS needs the same walk, and because a caller doing its own
/// trust decision (for example comparing against a root fused into OTP rather
/// than one read from a key blob) should not have to re-derive it.
///
/// Takes the signature as a slice, so it needs it in RAM; the scratch is a
/// [`SCRATCH_LEN`]-byte stack array. [`recompute_root_streaming`] is the same
/// computation without either cost.
///
/// # Errors
///
/// As [`verify`]. Note that a *successful* return proves nothing on its own:
/// the returned root must still be compared against a trusted value.
pub fn recompute_root(
    public_key: &PublicKey<'_>,
    message: &mut dyn Iterator<Item = &[u8]>,
    signature: &[u8],
) -> Result<[u8; sha256::LEN], Error> {
    let mut buffer = [0u8; SCRATCH_LEN];
    let mut reader = SliceReader::new(signature);
    recompute_root_streaming(public_key, message, &mut reader, &mut buffer)
}

/// RFC 8554 Algorithm 6a over a streamed signature — the real implementation.
///
/// ## Why this reads the format in one pass
///
/// Algorithm 6 is written as if the signature were an array to index into. It
/// does not have to be, because the order the fields appear in on the wire is
/// the order verification needs them:
///
/// ```text
///   q          u32      the leaf index, needed first, used by every hash below
///   lmots_type u32      checked against the key, then discarded
///   C          n        absorbed into the message hash and discarded
///   y[0..p]    n*p      one at a time: walk the chain, absorb, overwrite
///   lms_type   u32      checked against the key, then discarded
///   path[0..h] m*h      one at a time: hash with the accumulator, overwrite
/// ```
///
/// So each field is read exactly once, nothing is read before it is needed, and
/// the longest single read is `n = 32` bytes. The signature itself is never in
/// RAM — which is the difference between a post-quantum verified boot that fits
/// on a Cortex-M0+ and one that does not.
///
/// One consequence worth knowing: because `lms_type` sits *after* the `p` hash
/// chains, a signature that lies about its tree parameter set is rejected after
/// the LM-OTS work rather than before it. That is the format's ordering, not a
/// choice made here. It costs time on a rejection, never correctness.
///
/// ## Length
///
/// `signature.len()` is compared against the one length `public_key`'s
/// parameter set permits before any byte is read. Every read below is therefore
/// in-bounds for a well-formed blob, and a truncated or padded one is rejected
/// having cost nothing. The walk also asserts afterwards that it took exactly
/// `h` steps, so the path length and the tree height cannot disagree.
///
/// # Errors
///
/// As [`verify_streaming`].
pub fn recompute_root_streaming(
    public_key: &PublicKey<'_>,
    message: &mut dyn Iterator<Item = &[u8]>,
    signature: &mut dyn SignatureReader,
    scratch: &mut [u8],
) -> Result<[u8; sha256::LEN], Error> {
    let lms = public_key.lms_params();
    let ots = public_key.lmots_params();
    let key_id = public_key.key_id()?;

    // Step 2i, hoisted to the front: one exact length, derived from the key's
    // own parameter set. Nothing is read until this holds.
    if signature.len() != lms.signature_len(ots) {
        return Err(Error::BadEncoding);
    }

    let mut scratch = Scratch::new(scratch, lms, ots)?;

    // Step 2b: q, the leaf index.
    let leaf = signature.read_u32()?;
    // Step 2i: q >= 2^h is invalid. h <= 25, so leaf_count() is exact.
    if leaf >= lms.leaf_count() {
        return Err(Error::InvalidSignature);
    }

    // Steps 2c-2e and 3: the embedded LM-OTS signature, and the one-time public
    // key it implies. Consumes exactly ots.signature_len() bytes of the stream,
    // including its own typecode check (steps 2a-2b of Algorithm 4b).
    let ots_candidate =
        lmots::public_key_candidate_streaming(ots, key_id, leaf, signature, message, &mut scratch)?;

    // Steps 2f-2g: the LMS typecode carried in the signature must be the key's
    // own, not merely a registered one — otherwise a signature could select a
    // different tree shape than the key was issued for.
    if signature.read_u32()? != lms.typecode() {
        return Err(Error::InvalidSignature);
    }

    // Step 4: leaf hash, then the climb.
    //
    // node_num = 2^h + q, with h <= 25 and q < 2^h, so node_num < 2^26 and
    // every halving below stays in range.
    let mut node_num = lms
        .leaf_count()
        .checked_add(leaf)
        .ok_or(Error::BadEncoding)?;

    {
        // T[node_num] = H(I || u32str(node_num) || u16str(D_LEAF) || Kc),
        // written straight into the accumulator region. No alias here, so no
        // detour through `temp`.
        let node = scratch.node_mut();
        hash::hash_fixed_into(node, key_id, node_num, D_LEAF, None, &ots_candidate, &[])?;
    }

    let mut level: usize = 0;
    while node_num > 1 {
        let parent = node_num.checked_div(2).ok_or(Error::BadEncoding)?;
        let node_is_right_child = node_num.checked_rem(2).ok_or(Error::BadEncoding)? == 1;

        // Step 2j: the next authentication path element, pulled from the
        // stream in path order. There is no offset arithmetic to get wrong
        // here — the path is read in the order it was written.
        let (node, sibling, temp) = scratch.path_step();
        signature.read_exact(sibling)?;

        // T[parent] = H(I || u32str(parent) || u16str(D_INTR) || left || right).
        // A right child hashes as (sibling, self); a left child as (self,
        // sibling). Getting this ordering wrong is the classic Merkle bug, and
        // the reason `tests/streaming.rs` mutates every path node separately.
        //
        // Through `temp` because `node` is both an input and the destination.
        if node_is_right_child {
            hash::hash_fixed_into(temp, key_id, parent, D_INTR, None, sibling, node)?;
        } else {
            hash::hash_fixed_into(temp, key_id, parent, D_INTR, None, node, sibling)?;
        }
        copy_exact(node, temp)?;

        node_num = parent;
        level = level.checked_add(1).ok_or(Error::BadEncoding)?;
    }

    // The loop runs exactly h times for a well-formed signature, which the
    // length check above already guaranteed. Assert the relationship anyway:
    // it is free, and it is the invariant that makes the path read in-bounds.
    if level != conv::u8_to_usize(lms.h()) {
        return Err(Error::BadEncoding);
    }

    let mut root = [0u8; sha256::LEN];
    copy_exact(&mut root, scratch.node())?;
    Ok(root)
}
