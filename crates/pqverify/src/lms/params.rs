//! RFC 8554 parameter sets, transcribed from the registries in Section 8.
//!
//! Every value in this file comes from the RFC's own tables (LM-OTS: Table 1 at
//! §4.1 and the registry at §8; LMS: Table 2 at §5.1 and the registry at §8).
//! Nothing here is derived or inferred, so nothing here needs to be trusted
//! beyond checking it against the document.
//!
//! ## Why the fields are private
//!
//! [`LmotsParams::from_typecode`] and [`LmsParams::from_typecode`] are the only
//! constructors, so `n`, `w`, `p`, `ls`, `m` and `h` can only ever hold a value
//! from the closed tables below:
//!
//! * `n = m = 32`, `w ∈ {1,2,4,8}`, `p ≤ 265`, `ls ≤ 7`, `h ≤ 25`.
//!
//! That used to be a *comment*. The fields were `pub`, which meant any caller —
//! including, through `lms::lmots::public_key_candidate`, a caller on the
//! verification path — could build a parameter set by hand with `n = usize::MAX`
//! or `w = 0`, and the length and digit arithmetic below would overflow, divide
//! by zero, or shift past the width. With `overflow-checks = true` and
//! `panic = "abort"` in the release profile, each of those is a panic, and a
//! panic in a bootloader is a dead device. There were six such calls. Making the
//! fields private is what turns the table bound from a documented claim into a
//! property of the type.
//!
//! ## The arithmetic
//!
//! The crate denies `clippy::arithmetic_side_effects` and this file no longer
//! turns it off. Every derived quantity below is computed with `checked_*` and
//! has an explicit, fail-closed fallback for the case the table makes
//! unreachable:
//!
//! * the length functions saturate to `usize::MAX`, which no buffer can match,
//!   so an impossible parameter set rejects every signature rather than
//!   panicking;
//! * `max_digit`, `digits_per_hash` and `leaf_count` fall back to `0`, which
//!   admits no digit and no leaf.
//!
//! None of those fallbacks is reachable from `from_typecode`'s tables. They
//! exist so that reaching them is a rejection instead of an abort.

use crate::Error;

/// LM-OTS parameter set: a one-time signature over SHA-256.
///
/// Fields are private; [`Self::from_typecode`] is the only constructor. See the
/// module documentation for why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LmotsParams {
    /// The registered typecode, as it appears on the wire.
    typecode: u32,
    /// `n` — bytes of hash output. 32 for every registered set.
    n: usize,
    /// `w` — bits per Winternitz digit. One of 1, 2, 4, 8.
    w: u8,
    /// `p` — number of hash chains.
    p: usize,
    /// `ls` — left shift applied to the checksum.
    ls: u32,
}

impl LmotsParams {
    /// Look up a parameter set by typecode.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameterSet`] for a typecode that is well-formed
    /// but not one of the four registered SHA-256 sets.
    pub const fn from_typecode(typecode: u32) -> Result<Self, Error> {
        // RFC 8554 Table 1. The final column of that table (signature length)
        // is not stored; it is recomputed by `signature_len` so the two can
        // never drift apart.
        match typecode {
            1 => Ok(Self {
                typecode,
                n: 32,
                w: 1,
                p: 265,
                ls: 7,
            }),
            2 => Ok(Self {
                typecode,
                n: 32,
                w: 2,
                p: 133,
                ls: 6,
            }),
            3 => Ok(Self {
                typecode,
                n: 32,
                w: 4,
                p: 67,
                ls: 4,
            }),
            4 => Ok(Self {
                typecode,
                n: 32,
                w: 8,
                p: 34,
                ls: 0,
            }),
            _ => Err(Error::UnsupportedParameterSet),
        }
    }

    /// Build a parameter set from raw values, for tests only.
    ///
    /// The guards in `lmots` that only an off-table parameter set can reach —
    /// the checksum's 16-bit shift bound, for instance — have no other way to be
    /// exercised. This is `#[cfg(test)]` and `pub(crate)`, so it exists in no
    /// shipped build and is not part of the crate's API.
    #[cfg(test)]
    pub(crate) const fn from_parts(typecode: u32, n: usize, w: u8, p: usize, ls: u32) -> Self {
        Self {
            typecode,
            n,
            w,
            p,
            ls,
        }
    }

    /// The registered typecode, as it appears on the wire.
    #[must_use]
    pub const fn typecode(self) -> u32 {
        self.typecode
    }

    /// `n` — bytes of hash output. 32 for every registered set.
    #[must_use]
    pub const fn n(self) -> usize {
        self.n
    }

    /// `w` — bits per Winternitz digit. One of 1, 2, 4, 8.
    #[must_use]
    pub const fn w(self) -> u8 {
        self.w
    }

    /// `p` — number of hash chains.
    #[must_use]
    pub const fn p(self) -> usize {
        self.p
    }

    /// `ls` — left shift applied to the checksum.
    #[must_use]
    pub const fn ls(self) -> u32 {
        self.ls
    }

    /// `2^w - 1`, the largest value a Winternitz digit can take.
    ///
    /// `w` is one of {1,2,4,8} by construction, so the shift is always in range
    /// for a `u16`. The `0` fallback is unreachable and admits no digit.
    // `w as u32`: widening a `u8`, and `From` is not callable in a `const fn`.
    #[allow(clippy::as_conversions)]
    #[must_use]
    pub const fn max_digit(self) -> u16 {
        match 1u16.checked_shl(self.w as u32) {
            Some(span) => match span.checked_sub(1) {
                Some(max) => max,
                None => 0,
            },
            None => 0,
        }
    }

    /// Number of `w`-bit digits in an `n`-byte hash: `n * 8 / w`.
    ///
    /// `n = 32` and `w` divides 8 by construction, so the division is exact and
    /// the product cannot overflow. The `0` fallback is unreachable; it walks no
    /// digits.
    // `w as usize`: widening a `u8`, and `From` is not callable in a `const fn`.
    // `checked_div` is a division, hence the `integer_division` allow — it is
    // the checked form, so a zero `w` is the `None` arm and not a panic.
    #[allow(clippy::as_conversions, clippy::integer_division)]
    #[must_use]
    pub const fn digits_per_hash(self) -> usize {
        match self.n.checked_mul(8) {
            Some(bits) => match bits.checked_div(self.w as usize) {
                Some(digits) => digits,
                None => 0,
            },
            None => 0,
        }
    }

    /// Exact LM-OTS signature length: `4 + n * (p + 1)`.
    ///
    /// RFC 8554 Algorithm 4b step 2c requires the signature to be *exactly*
    /// this long. Checking the length before touching the contents is what
    /// turns a truncated download into [`Error::BadEncoding`] rather than into
    /// a read past the end of a buffer.
    ///
    /// Saturates to `usize::MAX` rather than overflowing: no signature can be
    /// that long, so the length check it feeds rejects everything.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self.p.checked_add(1) {
            Some(chains) => match self.n.checked_mul(chains) {
                Some(body) => match body.checked_add(4) {
                    Some(total) => total,
                    None => usize::MAX,
                },
                None => usize::MAX,
            },
            None => usize::MAX,
        }
    }
}

/// LMS parameter set: a Merkle tree of LM-OTS keys.
///
/// Fields are private; [`Self::from_typecode`] is the only constructor. See the
/// module documentation for why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LmsParams {
    /// The registered typecode, as it appears on the wire.
    typecode: u32,
    /// `m` — bytes per tree node. 32 for every registered set.
    m: usize,
    /// `h` — tree height, so `2^h` one-time keys in the tree.
    h: u8,
}

impl LmsParams {
    /// Look up a parameter set by typecode.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameterSet`] for a typecode outside RFC 8554
    /// Table 2.
    pub const fn from_typecode(typecode: u32) -> Result<Self, Error> {
        // RFC 8554 Table 2.
        match typecode {
            5 => Ok(Self {
                typecode,
                m: 32,
                h: 5,
            }),
            6 => Ok(Self {
                typecode,
                m: 32,
                h: 10,
            }),
            7 => Ok(Self {
                typecode,
                m: 32,
                h: 15,
            }),
            8 => Ok(Self {
                typecode,
                m: 32,
                h: 20,
            }),
            9 => Ok(Self {
                typecode,
                m: 32,
                h: 25,
            }),
            _ => Err(Error::UnsupportedParameterSet),
        }
    }

    /// Build a parameter set from raw values, for tests only. See
    /// [`LmotsParams::from_parts`].
    #[cfg(test)]
    pub(crate) const fn from_parts(typecode: u32, m: usize, h: u8) -> Self {
        Self { typecode, m, h }
    }

    /// The registered typecode, as it appears on the wire.
    #[must_use]
    pub const fn typecode(self) -> u32 {
        self.typecode
    }

    /// `m` — bytes per tree node. 32 for every registered set.
    #[must_use]
    pub const fn m(self) -> usize {
        self.m
    }

    /// `h` — tree height, so `2^h` one-time keys in the tree.
    #[must_use]
    pub const fn h(self) -> u8 {
        self.h
    }

    /// `2^h` — the number of leaves, and the exclusive upper bound on `q`.
    ///
    /// `h` is at most 25 by construction, so this fits a `u32` with room to
    /// spare and the `node_num = 2^h + q` arithmetic in Algorithm 6 cannot
    /// overflow. The `0` fallback is unreachable and admits no leaf, so every
    /// `q` would be rejected.
    // `h as u32`: widening a `u8`, and `From` is not callable in a `const fn`.
    #[allow(clippy::as_conversions)]
    #[must_use]
    pub const fn leaf_count(self) -> u32 {
        match 1u32.checked_shl(self.h as u32) {
            Some(count) => count,
            None => 0,
        }
    }

    /// Exact LMS public key length: `4 + 4 + 16 + m`.
    ///
    /// Saturates to `usize::MAX` rather than overflowing; see
    /// [`LmotsParams::signature_len`].
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self.m.checked_add(8) {
            Some(with_typecodes) => match with_typecodes.checked_add(super::KEY_ID_LEN) {
                Some(total) => total,
                None => usize::MAX,
            },
            None => usize::MAX,
        }
    }

    /// Exact LMS signature length for a given LM-OTS set:
    /// `4 + lmots_sig_len + 4 + m * h` (RFC 8554 Algorithm 6 step 2i).
    ///
    /// Saturates to `usize::MAX` rather than overflowing; see
    /// [`LmotsParams::signature_len`].
    // `h as usize`: widening a `u8`, and `From` is not callable in a `const fn`.
    #[allow(clippy::as_conversions)]
    #[must_use]
    pub const fn signature_len(self, ots: LmotsParams) -> usize {
        let Some(path) = self.m.checked_mul(self.h as usize) else {
            return usize::MAX;
        };
        let Some(body) = ots.signature_len().checked_add(path) else {
            return usize::MAX;
        };
        match body.checked_add(8) {
            Some(total) => total,
            None => usize::MAX,
        }
    }
}

// `expect` is allowed inside this test module for the same reason as in
// `lmots.rs`: the fixtures are registered typecodes written out by hand, so an
// `expect` on one *is* the assertion that the table still has it. None of this
// is compiled into a shipped binary. `cargo clippy -p pqverify --lib` is what
// proves the verifier itself still has no `expect`.
#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    //! The fallbacks exist so that an impossible parameter set rejects instead
    //! of aborting. `from_parts` is the only way to build one, and these tests
    //! are the only callers of it: they are what proves each fallback is a
    //! returned value and not a panic.
    //!
    //! Every case below panicked before the fields were made private — with
    //! `overflow-checks = true`, which both profiles enable, so they panicked in
    //! release too.

    use super::{LmotsParams, LmsParams};

    #[test]
    fn an_impossible_lmots_set_saturates_instead_of_overflowing() {
        // `4 + n * (p + 1)` with n = usize::MAX: a multiply overflow, reached
        // through `lms::lmots::public_key_candidate`, a public verify entry.
        let huge = LmotsParams::from_parts(4, usize::MAX, 8, 34, 0);
        assert_eq!(huge.signature_len(), usize::MAX);

        // `p + 1` with p = usize::MAX: an add overflow.
        let wide = LmotsParams::from_parts(4, 32, 8, usize::MAX, 0);
        assert_eq!(wide.signature_len(), usize::MAX);

        // `n * 8` with n = usize::MAX.
        assert_eq!(huge.digits_per_hash(), 0);
    }

    #[test]
    fn an_out_of_range_winternitz_width_does_not_shift_or_divide_past_the_end() {
        // `1u16 << 40`: "attempt to shift left with overflow".
        assert_eq!(LmotsParams::from_parts(4, 32, 40, 34, 0).max_digit(), 0);
        // `n * 8 / 0`: "attempt to divide by zero".
        assert_eq!(
            LmotsParams::from_parts(4, 32, 0, 34, 0).digits_per_hash(),
            0
        );
        assert_eq!(LmotsParams::from_parts(4, 32, 0, 34, 0).max_digit(), 0);
    }

    #[test]
    fn an_impossible_lms_set_saturates_instead_of_overflowing() {
        // `1u32 << 99`: "attempt to shift left with overflow".
        assert_eq!(LmsParams::from_parts(5, 32, 99).leaf_count(), 0);
        assert_eq!(LmsParams::from_parts(5, 32, 255).leaf_count(), 0);

        // `m * h` and `4 + 4 + 16 + m` with m = usize::MAX.
        let huge = LmsParams::from_parts(5, usize::MAX, 5);
        assert_eq!(huge.public_key_len(), usize::MAX);
        assert_eq!(
            huge.signature_len(LmotsParams::from_typecode(4).expect("registered")),
            usize::MAX
        );
    }

    #[test]
    fn every_registered_set_still_has_the_lengths_the_rfc_tabulates() {
        // The fallbacks must not have changed any real answer. These are the
        // figures from RFC 8554 Table 1 and Table 2.
        for (typecode, sig_len, digits, max_digit) in [
            (1u32, 4 + 32 * 266, 256usize, 1u16),
            (2, 4 + 32 * 134, 128, 3),
            (3, 4 + 32 * 68, 64, 15),
            (4, 4 + 32 * 35, 32, 255),
        ] {
            let ots = LmotsParams::from_typecode(typecode).expect("registered");
            assert_eq!(ots.signature_len(), sig_len, "lmots {typecode}");
            assert_eq!(ots.digits_per_hash(), digits, "lmots {typecode}");
            assert_eq!(ots.max_digit(), max_digit, "lmots {typecode}");
        }

        let w8 = LmotsParams::from_typecode(4).expect("registered");
        for (typecode, height) in [(5u32, 5u8), (6, 10), (7, 15), (8, 20), (9, 25)] {
            let lms = LmsParams::from_typecode(typecode).expect("registered");
            assert_eq!(lms.h(), height);
            assert_eq!(lms.leaf_count(), 1u32 << height);
            assert_eq!(lms.public_key_len(), 4 + 4 + 16 + 32);
            assert_eq!(
                lms.signature_len(w8),
                4 + (4 + 32 * 35) + 4 + 32 * usize::from(height)
            );
        }
    }
}
