//! # translog — the BlockleOS Phase-5 device-side transparency-log verifier
//!
//! `translog` lets a device check two things about an append-only
//! (RFC 6962 / Certificate-Transparency-style) log **without a heap, without an
//! OS, and without a signer on the device**:
//!
//! 1. that a given entry is contained in a log whose head the device trusts
//!    (an *inclusion* proof), and
//! 2. that a newer log head is a strict append to an older one the device has
//!    already accepted (a *consistency* proof) — this is the check that gives a
//!    device its append-only guarantee.
//!
//! It also verifies the signature over a log's **Signed Tree Head** (STH), the
//! small fixed record that binds a tree size to a Merkle root. The signature is
//! LMS by default (RFC 8554) or ML-DSA-44 (FIPS 204) under the `mldsa` feature,
//! both through [`pqverify`], which this crate **consumes and never modifies**.
//!
//! ## What this is, and what it is not
//!
//! This crate is the **device verifier** and nothing else. Consistent with the
//! BlockleOS honesty rules:
//!
//! * **No log is operated.** There is no log server, no Merkle-tree storage, and
//!   no published root here or anywhere this crate reaches. Operating a real
//!   public, witnessed log is organizational, not code; it is **design only /
//!   not built**. Nothing here may be read as a claim that a public log exists.
//! * **No signing.** Log signing and log operation are **host-side only**. There
//!   is no signing in this crate and none on device — the same posture as
//!   [`pqverify`] being verify-only. The STH signer is an HSM-backed host
//!   service outside the device trust boundary.
//! * **No measured numbers.** No flash, stack, instruction, cycle, or energy
//!   figure is published for `translog`. Those are **not measured** until a
//!   bench rig links it, exactly as the repository README states for everything
//!   unmeasured.
//!
//! ## The append-only guarantee, precisely
//!
//! The guarantee is produced by [`verify_consistency`], and **only** when the
//! integrator shows the device consecutive STHs and enforces a chaining policy
//! this crate does not implement. A device persists the last STH it accepted
//! (size `m`, root `root_m`, both covered by a signature it verified with
//! [`verify_sth`]). When offered a newer, signature-verified STH (size `n`,
//! root `root_n`), it calls [`verify_consistency`] and refuses the new STH
//! unless that returns `Ok`. The proof carries `m` and `n` in its own bytes, so
//! the integrator **must** bind `proof.first_size == m` / `first_root ==
//! root_m` and `proof.second_size == n` / `second_root == root_n` against its
//! trusted state before trusting the verdict — see the caller-obligation note
//! on [`verify_consistency`]; the crate closes the one `m == 0` smuggling path
//! itself, but the size/root binding is the integrator's. RFC 6962 §2.1.2
//! guarantees a
//! valid consistency proof between `root_m` and `root_n` exists **iff** the
//! size-`n` tree contains the size-`m` tree as a byte-exact prefix: the first
//! `m` entries unchanged, in the same positions, none deleted, reordered, or
//! back-inserted. Any rewritten history therefore has no consistency proof and
//! [`verify_consistency`] returns [`ProofError::RootMismatch`].
//!
//! ### What it does **not** protect against (stated plainly)
//!
//! * **Split-view / equivocation.** A log can serve device X a consistent chain
//!   A and device Y a consistent-but-forked chain B; each is internally
//!   append-only, so [`verify_consistency`] accepts both. Detecting the fork
//!   needs gossip, auditors, or a witness/co-signer set — **none of that is
//!   built**. `translog` verifies one device's own linear view only.
//! * **No enforcement if the device does not chain.** This crate supplies the
//!   check; it does **not** store the last STH, does not require a new STH to
//!   chain from it, and cannot observe whether the device was shown consecutive
//!   STHs. Durable last-STH storage and the monotonic-chain policy are the
//!   integrator's job (anti-rollback territory) — analogous to [`pqverify`]
//!   being unable to observe LMS signer-side leaf reuse.
//! * **No trusted clock / freshness.** The STH timestamp is signed but the
//!   device has no trusted time source here, so a replayed old (validly signed)
//!   STH is not caught by `translog`. Monotonic `tree_size`/`timestamp`
//!   rejection is caller policy; `n >= m` is the only ordering
//!   [`verify_consistency`] enforces.
//! * **No completeness / liveness.** Inclusion proves one entry is in one STH's
//!   tree; consistency proves two STHs relate. Neither proves the log is
//!   complete, that a particular image was logged, or that the log still
//!   publishes.
//! * **No trust-root distribution.** How the device learns the correct STH
//!   signing key and `log_id` is out of scope.

#![no_std]
#![forbid(unsafe_code)]
// The no-panic contract, mechanically enforced — the same block pqverify holds
// itself to. Removing any of these lines changes this crate's safety story.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::missing_panics_doc,
    clippy::as_conversions
)]
#![deny(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(
    // The proof/wire types read better with the scheme in the name at a call
    // site; same judgement pqverify makes.
    clippy::module_name_repetitions,
    // The docs name RFC numbers and products as prose, not identifiers.
    clippy::doc_markdown
)]

mod proof;
mod sha256;

use sha256::Hasher;

pub use proof::{
    parse_consistency, parse_inclusion, verify_consistency, verify_inclusion, ConsistencyProof,
    InclusionProof,
};

/// Length in bytes of the canonical, signed Signed Tree Head message.
pub const STH_SIGNED_LEN: usize = 88;

/// Domain-separation tag that prefixes every signed STH message.
///
/// This 8-byte constant is part of the canonical bytes so that an STH signature
/// can never validate as a chain transaction or a kernel-module signature. LMS
/// has no FIPS-204-style context string, so the separation must live inside the
/// signed message itself; ML-DSA STHs carry the same tag for one wire format.
pub const STH_DOMAIN_TAG: [u8; 8] = *b"BLKLSTH1";

/// RFC 6962 leaf-hash domain prefix: a leaf is `SHA256(0x00 || entry)`.
pub const LEAF_PREFIX: u8 = 0x00;

/// RFC 6962 interior-node domain prefix: a node is `SHA256(0x01 || left || right)`.
pub const NODE_PREFIX: u8 = 0x01;

/// The largest number of nodes any proof this crate will accept may carry.
///
/// A proof over a tree of size `n` has `O(log n)` nodes; 64 covers trees far
/// larger than any device will ever be shown and bounds every stack buffer and
/// loop in this crate to a small constant.
pub const MAX_PROOF_NODES: usize = 64;

/// Wire-format version byte for the framed proof encodings.
pub const WIRE_VERSION: u8 = 1;

/// Framed-proof `proof_type` byte for an inclusion (audit) proof.
pub const PROOF_TYPE_INCLUSION: u8 = 0x01;

/// Framed-proof `proof_type` byte for a consistency proof.
pub const PROOF_TYPE_CONSISTENCY: u8 = 0x02;

/// Why a proof or a framed-proof blob was rejected.
///
/// Every variant is a denial; a device boots or accepts a new log view on
/// `Ok(())` and nothing weaker. [`ProofError::RootMismatch`] is the one a
/// rewritten history produces, and it is also what a fault-injection glitch on
/// the final comparison classifies as — the compare folds through
/// [`pqverify::fi`], whose [`pqverify::fi::Verdict3::Fault`] is on the deny side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    /// The framed blob was structurally invalid: wrong version or proof type, a
    /// node count over [`MAX_PROOF_NODES`], a path length that is not a multiple
    /// of 32, or a total length that does not match the declared node count.
    MalformedProof,
    /// The number of path nodes does not equal the number RFC 6962 requires for
    /// the stated tree sizes / leaf index. A short or padded path is not a valid
    /// proof even if it happens to hash to the right root.
    PathLengthMismatch,
    /// A leaf index was `>= tree_size`, or a consistency proof's `first_size`
    /// exceeded its `second_size`.
    IndexOutOfRange,
    /// A reconstructed root did not equal the root it was checked against — or
    /// the fault-hardened comparison classified as a fault. Both deny.
    RootMismatch,
}

/// The result of a proof check: `Ok(())` for a valid proof, else [`ProofError`].
pub type Checked = Result<(), ProofError>;

/// A Signed Tree Head: the fields a log signs to commit to a tree.
///
/// The canonical signed bytes are
/// `STH_DOMAIN_TAG || u64be(tree_size) || root_hash || u64be(timestamp) || log_id`,
/// exactly [`STH_SIGNED_LEN`] bytes, produced only by [`SignedTreeHead::serialize`].
/// The signature is **not** part of these bytes; it is passed to the verifier as
/// a separate slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedTreeHead {
    /// Number of leaves (logged entries) the head commits to.
    pub tree_size: u64,
    /// The size-`tree_size` RFC 6962 Merkle Tree Head.
    pub root_hash: [u8; 32],
    /// Host-chosen timestamp. Signed, but the device has no trusted clock, so it
    /// is not validated here — see the crate-level freshness note.
    pub timestamp: u64,
    /// Per-log identifier. Host convention: SHA-256 of the log's signing key.
    pub log_id: [u8; 32],
}

impl SignedTreeHead {
    /// Write the [`STH_SIGNED_LEN`] canonical bytes into `out`.
    ///
    /// This is the one STH encoder: the frozen field offsets appear in code only
    /// here. A host signer MUST sign exactly these bytes, and a verifier checks
    /// the signature over exactly these bytes and nothing else.
    pub fn serialize(&self, out: &mut [u8; STH_SIGNED_LEN]) {
        // Frozen layout. Each split is in range for a fixed 88-byte buffer, so
        // none of the `else { return }` arms is reachable — they are how the
        // encoder stays free of any panicking slice operation. Fixed-size array
        // assignment (`*tag = [..]`) copies without `copy_from_slice`, which
        // would be a panic site on a length mismatch.
        let rest: &mut [u8] = out.as_mut_slice();
        let Some((tag, rest)) = rest.split_first_chunk_mut::<8>() else {
            return;
        };
        *tag = STH_DOMAIN_TAG;
        let Some((size, rest)) = rest.split_first_chunk_mut::<8>() else {
            return;
        };
        *size = self.tree_size.to_be_bytes();
        let Some((root, rest)) = rest.split_first_chunk_mut::<32>() else {
            return;
        };
        *root = self.root_hash;
        let Some((time, rest)) = rest.split_first_chunk_mut::<8>() else {
            return;
        };
        *time = self.timestamp.to_be_bytes();
        let Some((log_id, _rest)) = rest.split_first_chunk_mut::<32>() else {
            return;
        };
        *log_id = self.log_id;
    }
}

/// The RFC 6962 hash of the empty tree: `SHA256()` over zero bytes.
#[must_use]
pub fn empty_tree_hash() -> [u8; 32] {
    Hasher::new().finish()
}

/// The RFC 6962 leaf hash of `entry`: `SHA256(0x00 || entry)`.
#[must_use]
pub fn leaf_hash(entry: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update_u8(LEAF_PREFIX);
    hasher.update(entry);
    hasher.finish()
}

/// The RFC 6962 leaf hash of an entry supplied in fragments.
///
/// The digest is identical to [`leaf_hash`] over the concatenation of the
/// fragments; this form exists so a large logged blob need not be contiguous in
/// RAM. The `0x00` leaf prefix is applied once, before the fragments.
#[must_use]
pub fn leaf_hash_streaming(entry: &mut dyn Iterator<Item = &[u8]>) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update_u8(LEAF_PREFIX);
    for fragment in entry {
        hasher.update(fragment);
    }
    hasher.finish()
}

/// The RFC 6962 interior-node hash: `SHA256(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update_u8(NODE_PREFIX);
    hasher.update(left);
    hasher.update(right);
    hasher.finish()
}

/// Verify an LMS signature over `sth`'s canonical bytes — the default STH path.
///
/// The STH is serialized into an 88-byte stack buffer and the signature is
/// checked over exactly those bytes via [`pqverify::lms::verify`]. The returned
/// [`pqverify::Verified`] is already fault-hardened: `pqverify`'s final root
/// comparison folds through [`pqverify::fi`], so a glitch on the accept/reject
/// decision classifies as a fault and denies, the same discipline the kernel
/// module gate uses.
///
/// # Errors
///
/// Propagates [`pqverify::Error`] from [`pqverify::lms::verify`] unchanged: a
/// bad signature, a malformed signature, or a parameter mismatch all deny, and
/// a caller deciding whether to trust the head should treat every error
/// identically.
pub fn verify_sth(
    key: &pqverify::lms::PublicKey<'_>,
    sth: &SignedTreeHead,
    signature: &[u8],
) -> pqverify::Verified {
    let mut message = [0u8; STH_SIGNED_LEN];
    sth.serialize(&mut message);
    pqverify::lms::verify(key, &message, signature)
}

/// Verify an ML-DSA-44 signature over `sth`'s canonical bytes.
///
/// Same 88 canonical bytes as [`verify_sth`], checked via
/// [`pqverify::mldsa::verify`] with an empty FIPS 204 context (the STH's domain
/// separation lives in [`STH_DOMAIN_TAG`] inside the signed message, so no
/// context string is needed). Available only under the `mldsa` feature.
///
/// # Errors
///
/// Propagates [`pqverify::Error`] from [`pqverify::mldsa::verify`] unchanged.
#[cfg(feature = "mldsa")]
pub fn verify_sth_mldsa(
    key: &pqverify::mldsa::PublicKey<'_>,
    sth: &SignedTreeHead,
    signature: &[u8],
) -> pqverify::Verified {
    let mut message = [0u8; STH_SIGNED_LEN];
    sth.serialize(&mut message);
    pqverify::mldsa::verify(key, &message, signature)
}
