//! The three ML-DSA parameter sets of FIPS 204, as a tier selector.
//!
//! Every number in this file is transcribed from FIPS 204 Table 1 (§4,
//! "Parameter sets") and cross-checked against the constants `fips204`
//! declares for its own `ml_dsa_44`, `ml_dsa_65` and `ml_dsa_87` modules. The
//! cross-check is mechanical, not a comment: [`super`] contains a `const`
//! assertion per compiled-in tier, so a disagreement between this table and
//! `fips204` is a build failure rather than a runtime `BadEncoding` that looks
//! like a corrupt download.
//!
//! ## Why a tier type at all
//!
//! ML-DSA has no typecode on the wire. Unlike LMS — where RFC 8554 puts a
//! `u32` parameter-set identifier at the front of both the public key and the
//! signature — an ML-DSA public key is an opaque byte string whose parameter
//! set is carried out of band. [`Tier`] is that out-of-band value made
//! explicit, so a caller selects a verifier the same way it selects an LMS
//! parameter set: a small `Copy` value with length accessors, obtained before
//! anything cryptographic is attempted.
//!
//! ## On the arithmetic lint
//!
//! The crate denies `clippy::arithmetic_side_effects`; this module turns it off
//! for the same reason `lms::params` does. Every operand here comes from the
//! closed `match` in the accessors below and never from input: the largest
//! product computed is `8 * 7 * 256 * 4 = 57_344`, which fits a 16-bit `usize`.
//! The functions are `const fn`, so a future table edit that did overflow would
//! fail at const evaluation — a compile error, which is stronger than the lint.
#![allow(clippy::arithmetic_side_effects)]

use crate::Error;

/// One of the three ML-DSA parameter sets standardised by FIPS 204.
///
/// Ordered by strength, so `MlDsa44 < MlDsa65 < MlDsa87` and a policy of "at
/// least this tier" is a comparison.
///
/// `#[non_exhaustive]` because FIPS 204 may gain a parameter set, and a caller
/// matching on this should be forced to decide what to do about one it has
/// never heard of rather than silently accepting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Tier {
    /// ML-DSA-44 — NIST security category 2. 1312-byte key, 2420-byte
    /// signature. What the Blockle chain signs transactions with.
    MlDsa44,
    /// ML-DSA-65 — NIST security category 3. 1952-byte key, 3309-byte
    /// signature.
    MlDsa65,
    /// ML-DSA-87 — NIST security category 5. 2592-byte key, 4627-byte
    /// signature.
    MlDsa87,
}

impl Tier {
    /// Every tier this crate knows about, weakest first.
    ///
    /// Includes tiers that are not compiled into this build; filter with
    /// [`Tier::is_compiled_in`] if what you want is what this binary can
    /// actually check.
    pub const ALL: [Tier; 3] = [Tier::MlDsa44, Tier::MlDsa65, Tier::MlDsa87];

    /// The FIPS 204 name, for logging and for operator-facing messages.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Tier::MlDsa44 => "ML-DSA-44",
            Tier::MlDsa65 => "ML-DSA-65",
            Tier::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The NIST post-quantum security category FIPS 204 claims for this tier:
    /// 2, 3 or 5.
    ///
    /// This is the standard's claim about the parameter set, restated. It is
    /// not a claim about this implementation, about `fips204`, or about the
    /// device the verifier runs on.
    #[must_use]
    pub const fn nist_category(self) -> u8 {
        match self {
            Tier::MlDsa44 => 2,
            Tier::MlDsa65 => 3,
            Tier::MlDsa87 => 5,
        }
    }

    /// Exact public key length in bytes. FIPS 204 Table 1.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Tier::MlDsa44 => 1312,
            Tier::MlDsa65 => 1952,
            Tier::MlDsa87 => 2592,
        }
    }

    /// Exact signature length in bytes. FIPS 204 Table 1.
    ///
    /// ML-DSA signatures are fixed length — there is no variable-length
    /// encoding to probe, so a caller can size a flash read or reject a
    /// download from this value before hashing anything.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Tier::MlDsa44 => 2420,
            Tier::MlDsa65 => 3309,
            Tier::MlDsa87 => 4627,
        }
    }

    /// `(k, ell)` — the matrix dimensions of this parameter set. FIPS 204
    /// Table 1.
    ///
    /// Exposed because they, and not the key or signature length, are what
    /// determine how much working memory verification needs; see
    /// [`Tier::expanded_matrix_bytes`].
    #[must_use]
    pub const fn dimensions(self) -> (usize, usize) {
        match self {
            Tier::MlDsa44 => (4, 4),
            Tier::MlDsa65 => (6, 5),
            Tier::MlDsa87 => (8, 7),
        }
    }

    /// Size in bytes of `Â`, the expanded public matrix: `k * ell * 256 * 4`.
    ///
    /// This is the single largest live object in an ML-DSA verification and the
    /// reason the tiers do not fit small parts. FIPS 204 Algorithm 8 step 5
    /// calls `ExpandA(rho)`, and `fips204` materialises the result as a
    /// `[[T; L]; K]` local — 256 `i32` coefficients per polynomial — inside
    /// `verify_internal`. It is a stack temporary, not a heap object and not
    /// something the caller can supply.
    ///
    /// **This is a structural lower bound on working memory, derived from the
    /// algorithm and from `fips204`'s representation of it — not a measured
    /// stack high-water mark.** Measured figures, and the method used to get
    /// them, are in the [`super`] module documentation.
    #[must_use]
    pub const fn expanded_matrix_bytes(self) -> usize {
        let (k, ell) = self.dimensions();
        // 256 coefficients per polynomial, 4 bytes per i32 coefficient.
        k * ell * 256 * 4
    }

    /// The tier whose public key is exactly `len` bytes.
    ///
    /// The three lengths are distinct, so this is unambiguous. It is still the
    /// weaker of the two ways to get a [`Tier`] — see
    /// [`super::PublicKey::parse`] for why naming the tier from policy is
    /// preferable to reading it off the key blob.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameterSet`] if no ML-DSA tier has that key
    /// length. The error is deliberately not `BadEncoding`: a 1952-byte key on
    /// a build that only compiled in ML-DSA-44 is an operational problem, the
    /// same class as meeting firmware signed by a newer scheme.
    pub const fn from_public_key_len(len: usize) -> Result<Self, Error> {
        match len {
            1312 => Ok(Tier::MlDsa44),
            1952 => Ok(Tier::MlDsa65),
            2592 => Ok(Tier::MlDsa87),
            _ => Err(Error::UnsupportedParameterSet),
        }
    }

    /// The tier whose signature is exactly `len` bytes.
    ///
    /// # Errors
    ///
    /// As [`Tier::from_public_key_len`].
    pub const fn from_signature_len(len: usize) -> Result<Self, Error> {
        match len {
            2420 => Ok(Tier::MlDsa44),
            3309 => Ok(Tier::MlDsa65),
            4627 => Ok(Tier::MlDsa87),
            _ => Err(Error::UnsupportedParameterSet),
        }
    }

    /// Whether this build can verify this tier.
    ///
    /// Each tier is a separate cargo feature, because compiling in a tier
    /// nothing uses costs flash on a part that has little of it. Check this at
    /// startup so a tier the build omitted is a configuration message then,
    /// rather than a rejected firmware image in the field.
    #[must_use]
    pub const fn is_compiled_in(self) -> bool {
        match self {
            Tier::MlDsa44 => cfg!(feature = "mldsa-44"),
            Tier::MlDsa65 => cfg!(feature = "mldsa-65"),
            Tier::MlDsa87 => cfg!(feature = "mldsa-87"),
        }
    }
}

impl core::fmt::Display for Tier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}
