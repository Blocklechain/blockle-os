//! Power-on known-answer self-test.
//!
//! What this is for: a device that boots, verifies its own code path against a
//! signature whose answer is known, and refuses to proceed if the answer comes
//! back wrong. That catches a corrupted flash image, a mis-linked archive, a
//! SHA-256 backend chosen by runtime CPU detection that picked wrong, and a
//! toolchain that miscompiled something — the class of failure where the code
//! is right and the thing running it is not. It is the check the FIPS 140
//! cryptographic-module self-test requirement asks for, and the one a firmware
//! customer's security questionnaire asks about.
//!
//! What this is **not**: evidence that the implementation is correct. One vector
//! passing says the path is intact, nothing more. Correctness comes from the
//! full RFC 8554 Appendix F suite plus the negative and single-bit-mutation
//! tests in `crates/pqverify/tests/`, which run in CI on a machine with a disk,
//! not on a microcontroller at boot.
//!
//! ## Why it is a feature and not always on
//!
//! The vector is 2866 bytes: a 60-byte HSS public key, a 162-byte message and a
//! 2644-byte signature, compiled into `.rodata`. On a part with 32 KB of flash
//! that is 9% of the device's entire program memory spent on a test. So it is
//! opt-in, per build, and a build without it answers
//! [`PqvStatus::PqvNotCompiledIn`](crate::PqvStatus::PqvNotCompiledIn) — which
//! is a different answer from a failing self-test, deliberately.
//!
//! ## The vector
//!
//! RFC 8554 Appendix F, Test Case 1, two-level HSS. The bytes are a copy of the
//! files in `crates/pqverify/tests/vectors/`, kept here so this crate's build
//! does not depend on another crate's test directory staying where it is.
//! `tests/selftest_vector.rs` asserts that the copy still matches the SHA-256
//! digests recorded in that directory's README, so a drifting copy is a test
//! failure rather than a self-test that passes against the wrong answer.

use core::ffi::c_int;

use crate::PqvStatus;

#[cfg(feature = "selftest")]
mod vector {
    /// RFC 8554 Appendix F Test Case 1 public key.
    /// SHA-256 `c8391a4f3e6984eb8d95ed94270cc8c48eeebc9e444901c39227d054720b2c73`.
    pub(super) const PUBLIC_KEY: &[u8] = include_bytes!("../testdata/tc1_pub.bin");
    /// RFC 8554 Appendix F Test Case 1 message (the US Tenth Amendment).
    /// SHA-256 `ec9b2bcc72ff6596393b0e323fff4c97756dbcec52a768c19959ef89295ae658`.
    pub(super) const MESSAGE: &[u8] = include_bytes!("../testdata/tc1_msg.bin");
    /// RFC 8554 Appendix F Test Case 1 signature.
    /// SHA-256 `6453d60821e0b87d6b006f6e099c2b38ef8e68e8add18898224af88c21732fe5`.
    pub(super) const SIGNATURE: &[u8] = include_bytes!("../testdata/tc1_sig.bin");
}

/// Run the self-test, returning a C status code.
///
/// Three checks, in order, because each one's failure means something
/// different:
///
/// 1. the known-good vector verifies — the path works;
/// 2. the same vector with one bit flipped in the message is rejected — the
///    path is actually comparing something, rather than returning success
///    because a buffer got optimised away;
/// 3. a truncated signature is rejected as malformed — the length checks are
///    present.
///
/// A verifier that only ever ran check 1 would pass with `return 0;` as its
/// implementation. Check 2 is what makes the test mean anything.
#[cfg(feature = "selftest")]
pub(crate) fn run() -> c_int {
    use pqverify::hss;

    // 1. The official vector must verify.
    if hss::verify(vector::PUBLIC_KEY, vector::MESSAGE, vector::SIGNATURE).is_err() {
        return PqvStatus::PqvInternal.code();
    }

    // 2. A one-bit change to the message must be rejected. The message is
    //    copied into a 162-byte stack buffer — the largest stack cost of this
    //    function, and the reason the self-test is not free even once the
    //    .rodata is paid for.
    let mut tampered = [0u8; 162];
    let Some(window) = tampered.get_mut(..vector::MESSAGE.len()) else {
        // Unreachable unless the vector file changed size. Reported as an
        // internal error rather than asserted, because this file is compiled
        // into a bootloader.
        return PqvStatus::PqvInternal.code();
    };
    window.copy_from_slice(vector::MESSAGE);
    let Some(byte) = window.first_mut() else {
        return PqvStatus::PqvInternal.code();
    };
    *byte ^= 0x01;
    match hss::verify(vector::PUBLIC_KEY, window, vector::SIGNATURE) {
        Err(pqverify::Error::InvalidSignature) => {}
        _ => return PqvStatus::PqvInternal.code(),
    }

    // 3. A truncated signature must be rejected as malformed, not as invalid.
    let Some(short) = vector::SIGNATURE.get(..vector::SIGNATURE.len().saturating_sub(1)) else {
        return PqvStatus::PqvInternal.code();
    };
    match hss::verify(vector::PUBLIC_KEY, vector::MESSAGE, short) {
        Err(pqverify::Error::BadEncoding) => {}
        _ => return PqvStatus::PqvInternal.code(),
    }

    PqvStatus::PqvOk.code()
}

/// Without the `selftest` feature there is no vector to test against, so say so
/// rather than return a success nobody checked.
#[cfg(not(feature = "selftest"))]
pub(crate) fn run() -> c_int {
    PqvStatus::PqvNotCompiledIn.code()
}
