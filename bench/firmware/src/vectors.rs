//! Inputs for the measured operations.
//!
//! The LMS and HSS inputs are the official RFC 8554 Appendix F vectors, taken
//! from the verifier's own test fixtures — the same bytes, one copy. Measuring
//! throughput or stack on data that nobody has verified the answer for would be
//! measuring an unknown computation.
//!
//! The ML-DSA input is *not* an official vector; see [`MLDSA44_PUB`].

/// RFC 8554 Test Case 1 — HSS public key, 2 levels.
pub const TC1_PUB: &[u8] = include_bytes!("../../../crates/pqverify/tests/vectors/tc1_pub.bin");
/// RFC 8554 Test Case 1 — message (the US Tenth Amendment, 162 bytes).
pub const TC1_MSG: &[u8] = include_bytes!("../../../crates/pqverify/tests/vectors/tc1_msg.bin");
/// RFC 8554 Test Case 1 — HSS signature.
pub const TC1_SIG: &[u8] = include_bytes!("../../../crates/pqverify/tests/vectors/tc1_sig.bin");

/// RFC 8554 Test Case 2 — HSS public key, 2 levels.
pub const TC2_PUB: &[u8] = include_bytes!("../../../crates/pqverify/tests/vectors/tc2_pub.bin");
/// RFC 8554 Test Case 2 — message (the US Ninth Amendment, 131 bytes).
pub const TC2_MSG: &[u8] = include_bytes!("../../../crates/pqverify/tests/vectors/tc2_msg.bin");
/// RFC 8554 Test Case 2 — HSS signature.
pub const TC2_SIG: &[u8] = include_bytes!("../../../crates/pqverify/tests/vectors/tc2_sig.bin");

/// Force every vector in this module to be present in the linked image.
///
/// Every measured image calls this, including the baseline. That is what makes
/// the `.rodata` difference between two images meaningful: the test data is a
/// constant across all of them, so a difference can only be the verifier's own
/// constant tables (the SHA-256 round constants, the RFC 8554 parameter
/// tables). Without it, the baseline would be 2.6 KiB of `.rodata` lighter than
/// the others for a reason that has nothing to do with the verifier.
pub fn pin() {
    core::hint::black_box(TC1_PUB);
    core::hint::black_box(TC1_MSG);
    core::hint::black_box(TC1_SIG);
    core::hint::black_box(TC2_PUB);
    core::hint::black_box(TC2_MSG);
    core::hint::black_box(TC2_SIG);
    #[cfg(feature = "mldsa")]
    {
        core::hint::black_box(MLDSA44_PUB);
        core::hint::black_box(MLDSA44_MSG);
        core::hint::black_box(MLDSA44_SIG);
    }
}

// --- single-level LMS, carved out of the Test Case 1 HSS signature ----------
//
// The point of measuring a single LMS level separately is that it is the
// configuration a small device should actually be issued: `levels = 1`, one
// tree, no chain to walk. HSS costs one extra LMS verification per level, and
// the table should show what that costs rather than imply the two are the same.
//
// RFC 8554 §6.1 fixes the HSS signature layout as
//
//     u32(Nspk) || sig[0] || pub[1] || sig[1]
//
// so the top-level LMS signature and the exact message it signs are both
// present in the Test Case 1 bytes. Extracting them is not a new test vector:
// it is the same verification the HSS walk performs at level 0, which the
// crate's RFC 8554 tests already cover end to end.
//
// The constants below are the lengths RFC 8554 Table 1 and Table 2 require for
// `LMS_SHA256_M32_H5` over `LMOTS_SHA256_N32_W8`, and the file is 2644 bytes =
// 4 + 1292 + 56 + 1292, which is the cross-check that they are right.

/// LMS signature length for `LMS_SHA256_M32_H5` / `LMOTS_SHA256_N32_W8`:
/// `4 + 1124 + 4 + 5*32`, where 1124 is Table 1's LM-OTS length for `w = 8`
/// (`4 + 32*(34+1)`, since `w = 8` means `p = 34`).
const LMS_SIG_H5_W8: usize = 1292;
/// LMS public key length: typecode, OTS typecode, 16-byte key id, 32-byte root.
const LMS_PUB_LEN: usize = 56;

/// Single-level LMS public key: the LMS key inside the Test Case 1 HSS key,
/// without the 4-byte HSS level count.
pub const TC1_LMS_PUB: &[u8] = TC1_PUB.split_at(4).1;

/// The message that `TC1_LMS_SIG` signs: the level-1 public key, byte for byte
/// as it appears in the HSS signature.
pub const TC1_LMS_MSG: &[u8] = TC1_SIG
    .split_at(4 + LMS_SIG_H5_W8)
    .1
    .split_at(LMS_PUB_LEN)
    .0;

/// The level-0 LMS signature from the Test Case 1 HSS signature.
pub const TC1_LMS_SIG: &[u8] = TC1_SIG.split_at(4).1.split_at(LMS_SIG_H5_W8).0;

// --- ML-DSA-44 --------------------------------------------------------------

/// ML-DSA-44 public key for the size/stack measurement.
///
/// **Not an official vector, and not evidence of ML-DSA correctness.** FIPS 204
/// correctness in this project comes from the `fips204` crate and from the
/// chain workspace's tests, not from here. These three files are generated once
/// on the host by `blockle-os-bench gen-mldsa-vector` (which signs with
/// `fips204` directly) purely so that the firmware has a signature that
/// verifies, and so the ML-DSA row measures the success path rather than an
/// early reject. A rejecting signature would make the operation look cheaper
/// than it is.
///
/// Behind the `mldsa` feature because the files do not exist in a fresh
/// checkout — the driver generates them before the first ML-DSA build. Without
/// the gate, a missing generated file would break the LMS-only builds too.
#[cfg(feature = "mldsa")]
pub const MLDSA44_PUB: &[u8] = include_bytes!("../vectors/mldsa44_pub.bin");
/// Message for the ML-DSA-44 measurement. Same bytes as RFC 8554 Test Case 1's
/// message, so the two schemes are measured over an identical input length.
#[cfg(feature = "mldsa")]
pub const MLDSA44_MSG: &[u8] = include_bytes!("../vectors/mldsa44_msg.bin");
/// ML-DSA-44 signature over [`MLDSA44_MSG`] under [`MLDSA44_PUB`].
#[cfg(feature = "mldsa")]
pub const MLDSA44_SIG: &[u8] = include_bytes!("../vectors/mldsa44_sig.bin");
