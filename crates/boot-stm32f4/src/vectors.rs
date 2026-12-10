//! The signed image, its trust root, and the wrong-key / tampered negatives.
//!
//! These are the official RFC 8554 Appendix F vectors, taken from the verifier's
//! own test fixtures by `include_bytes!` — the same bytes the Phase-2 board
//! image embeds, one copy, no fork (docs/phase3-boot-image.md §1a). Using them
//! is the honest default for a chain-of-trust demo: the correct verdict for this
//! input is fixed by the RFC and already checked end-to-end by `pqverify`'s own
//! tests, so the stub boots on a KNOWN-ANSWER computation and **no new
//! cryptographic code is introduced anywhere** — not in the device, not on the
//! host. The "image in the slot" is a byte-for-byte copy of a vector the
//! verifier is already required to accept.
//!
//! In the verified-boot framing:
//!
//! * [`TRUST_ROOT_PUB`] is the HSS public key. In Phase 3 its SHA-256 digest
//!   (wrapped in the blockle-rot domain-tagged root-key record) is what lives in
//!   the software-modeled OTP slot; the key itself is hashed at boot and
//!   fault-hardened-compared against that digest (the anchor verdict).
//! * [`IMAGE_MSG`] stands in for the stage-1 firmware payload the slot at
//!   0x08020000 holds; [`IMAGE_SIG`] is the detached HSS signature over it.
//! * [`WRONG_ROOT_PUB`] is a different, well-formed HSS key (Test Case 2): a
//!   valid root, but not the one provisioned into the slot — the "wrong-key"
//!   negative, distinct from a tampered image.

/// Trust root: RFC 8554 Test Case 1 HSS public key, 2 levels (60 bytes). The
/// key that is provisioned into OTP slot 0 as `KeyKind::Hss`.
pub const TRUST_ROOT_PUB: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_pub.bin");

/// The "image": RFC 8554 Test Case 1 message (the US Tenth Amendment, 162 B).
pub const IMAGE_MSG: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_msg.bin");

/// The detached HSS signature over [`IMAGE_MSG`] under [`TRUST_ROOT_PUB`].
pub const IMAGE_SIG: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_sig.bin");

/// A *different*, well-formed HSS public key (RFC 8554 Test Case 2, 60 bytes):
/// a valid root, but not the one that signed [`IMAGE_SIG`]. Presenting it as the
/// slot's root key fails the OTP anchor compare — the "wrong-key" negative.
pub const WRONG_ROOT_PUB: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc2_pub.bin");
