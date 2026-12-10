//! Trust root, image, and signature for the bring-up verification.
//!
//! These are the official RFC 8554 Appendix F Test Case 1 vectors, taken from
//! the verifier's own test fixtures — the same bytes, one copy, no fork. The
//! correct answer for this input is fixed by the RFC and already checked
//! end-to-end by `pqverify`'s tests, so booting on it measures a known-good
//! computation rather than an unknown one.
//!
//! Test Case 1 is a 2-level HSS key (`LMS_SHA256_M32_H5` over
//! `LMOTS_SHA256_N32_W8`), which exercises the chain walk, not just a single
//! LMS tree. In the verified-boot framing:
//!
//! * [`TRUST_ROOT_PUB`] is the HSS public key — on a real part this is the
//!   60-byte blob (or its SHA-256 digest) pinned in OTP / a write-protected
//!   flash sector per the plan's §5. Here it is a `&'static` in flash.
//! * [`IMAGE_MSG`] stands in for the firmware payload the slot at 0x08020000
//!   would hold. Because internal flash is XIP, a real image is a `&[u8]` over
//!   that slot at no copy cost — the one-shot `hss::verify` path the plan
//!   recommends for this part.
//! * [`IMAGE_SIG`] is the detached HSS signature over the payload.

/// Trust root: RFC 8554 Test Case 1 HSS public key, 2 levels (60 bytes).
pub const TRUST_ROOT_PUB: &[u8] =
    include_bytes!("../../pqverify/tests/vectors/tc1_pub.bin");

/// The "image": RFC 8554 Test Case 1 message (the US Tenth Amendment, 162 B).
pub const IMAGE_MSG: &[u8] =
    include_bytes!("../../pqverify/tests/vectors/tc1_msg.bin");

/// The detached signature over [`IMAGE_MSG`] under [`TRUST_ROOT_PUB`].
pub const IMAGE_SIG: &[u8] =
    include_bytes!("../../pqverify/tests/vectors/tc1_sig.bin");

/// A *different*, well-formed HSS public key (RFC 8554 Test Case 2, 60 bytes):
/// a valid root, but not the one that signed [`IMAGE_SIG`]. Used to show the
/// image is refused under the wrong key — the "wrong-key" half of the headline
/// correctness check — as distinct from refusing a tampered image.
pub const WRONG_ROOT_PUB: &[u8] =
    include_bytes!("../../pqverify/tests/vectors/tc2_pub.bin");

/// Keep every vector in the linked image even if a build somehow elides one, so
/// the `.rodata` figure is stable and attributable. Cheap, and it removes a
/// footgun from any later per-operation size comparison.
pub fn pin() {
    core::hint::black_box(TRUST_ROOT_PUB);
    core::hint::black_box(IMAGE_MSG);
    core::hint::black_box(IMAGE_SIG);
    core::hint::black_box(WRONG_ROOT_PUB);
}
