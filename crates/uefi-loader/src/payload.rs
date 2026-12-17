//! The signed image, its detached signature, and the trust root — plus the two
//! negative controls.
//!
//! # Where the "signed image" comes from (no new crypto)
//!
//! The default payload is the **RFC 8554 Appendix F Test Case 1** message +
//! signature + public key, included byte-for-byte from the verifier's own test
//! fixtures (`crates/pqverify/tests/vectors/`) — the same files
//! `crates/board-stm32f4/src/vectors.rs` and `crates/boot/src/bin/pvh_stub.rs`
//! embed. There is exactly one copy of the official vector bytes in the
//! repository and this module does not fork it.
//!
//! This is the honest default for a chain-of-trust demo: the correct verdict
//! for this input is fixed by the RFC and already checked end-to-end by
//! `pqverify`'s tests, so booting on it exercises a **known-answer** the
//! verifier is already required to accept — not an unknown computation, and not
//! one byte of new signing code anywhere (not in the device, not on the host).
//!
//! In the verified-boot framing:
//!
//! * [`IMAGE`] stands in for the next-stage firmware payload the loader would
//!   hand off to.
//! * [`SIGNATURE`] is the detached HSS signature over [`IMAGE`].
//! * [`TRUST_ROOT_PUB`] is the HSS public key the loader trusts. On a real
//!   platform this is compiled in or pinned in a UEFI variable; here it is a
//!   `&'static` in the loader's own read-only data.
//!
//! The negatives are the same ones Phase 2 uses: [`WRONG_ROOT_PUB`] is RFC 8554
//! Test Case 2 (a valid but different key), and [`tampered_image`] flips one
//! bit of the payload. A verifier that returns `Ok` unconditionally passes
//! every positive test ever written; the only evidence it is doing anything is
//! that it refuses these two.
//!
//! A *fresh* signed image (a real second-stage payload, not the frozen vector)
//! would come from the existing host-only signer
//! `integration/mcuboot/tools/lms_ref.py` — which is labelled not-for-shipping
//! because LMS is stateful — or a separate host-only `tools/blockle-sign/`
//! crate. Neither is in this crate, and a device image that linked a signer
//! would be a catchable build-graph bug. See `docs/phase3-boot-image.md` §1.

/// Trust root: RFC 8554 Test Case 1 HSS public key, 2 levels (60 bytes).
pub const TRUST_ROOT_PUB: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_pub.bin");

/// The next-stage "image": RFC 8554 Test Case 1 message (162 bytes).
pub const IMAGE: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_msg.bin");

/// The detached HSS signature over [`IMAGE`] under [`TRUST_ROOT_PUB`].
pub const SIGNATURE: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_sig.bin");

/// A *different*, well-formed HSS public key (RFC 8554 Test Case 2): a valid
/// root, but not the one that signed [`SIGNATURE`]. The "wrong-key" negative,
/// distinct from a tampered image.
pub const WRONG_ROOT_PUB: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc2_pub.bin");

/// Length of [`IMAGE`], known at compile time because `include_bytes!` yields a
/// fixed-size array reference. Lets [`tampered_image`] use a stack buffer with
/// no allocator.
pub const IMAGE_LEN: usize = IMAGE.len();

/// A one-bit-flipped copy of [`IMAGE`], for the "tampered image is refused"
/// control. Returned by value in a fixed-size buffer so this needs no heap.
///
/// The flip is in the first byte; any single bit anywhere in a signed message
/// must break the signature, and the first byte is the one a reader can confirm
/// by eye against the fixture.
#[must_use]
pub fn tampered_image() -> [u8; IMAGE_LEN] {
    let mut buf = [0_u8; IMAGE_LEN];
    buf.copy_from_slice(IMAGE);
    buf[0] ^= 0x01;
    buf
}
