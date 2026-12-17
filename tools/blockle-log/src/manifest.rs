//! Serde records for the JSON the tool writes and the test lane reads back.
//!
//! Every byte field is lower-case hex. A consumer (the test lane, or a device
//! simulator) can hex-decode these, hand them to `translog`, and get the same
//! accept/reject the device would — which is the point of the `fixtures`
//! subcommand.

use serde::{Deserialize, Serialize};

/// A signed STH, with everything needed to verify it with `translog`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SthRecord {
    /// `"lms"` or `"ml-dsa-44"`.
    pub scheme: String,
    /// Number of leaves the head commits to.
    pub tree_size: u64,
    /// RFC 6962 Merkle Tree Head, hex.
    pub root_hash: String,
    /// Host-chosen timestamp (signed, but unvalidated on device: no trusted clock).
    pub timestamp: u64,
    /// `log_id`, hex. Host convention: SHA-256 of `signing_public_key`.
    pub log_id: String,
    /// The STH domain tag, as ASCII — always `"BLKLSTH1"`.
    pub domain_tag: String,
    /// The 88 canonical signed bytes, hex (`SignedTreeHead::serialize`).
    pub signed_message: String,
    /// The signing public key, hex (56-byte LMS key, or the ML-DSA-44 key).
    pub signing_public_key: String,
    /// The detached signature over `signed_message`, hex.
    pub signature: String,
}

/// An inclusion (audit) proof, with its framed wire bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InclusionRecord {
    /// 0-based leaf index.
    pub leaf_index: u64,
    /// Tree size the proof is against (an STH `tree_size`).
    pub tree_size: u64,
    /// The raw entry bytes, hex (what gets `leaf_hash`ed).
    pub entry: String,
    /// `SHA256(0x00 || entry)`, hex — passed to `verify_inclusion` separately.
    pub leaf_hash: String,
    /// Expected root, hex (the size-`tree_size` head).
    pub expected_root: String,
    /// Number of 32-byte nodes in the path.
    pub node_count: usize,
    /// The framed proof bytes `translog::parse_inclusion` consumes, hex.
    pub wire: String,
}

/// A consistency proof, with its framed wire bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsistencyRecord {
    /// Older (smaller) tree size `m`.
    pub first_size: u64,
    /// Newer (larger) tree size `n`.
    pub second_size: u64,
    /// Root of the size-`first_size` tree, hex.
    pub first_root: String,
    /// Root of the size-`second_size` tree, hex.
    pub second_root: String,
    /// Number of 32-byte nodes transmitted.
    pub node_count: usize,
    /// The framed proof bytes `translog::parse_consistency` consumes, hex.
    pub wire: String,
}

/// The top-level `fixtures` manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fixtures {
    /// A fixed identifying string.
    pub kind: String,
    /// The honesty statement: this is a local log, not a public witnessed one.
    pub honesty: String,
    /// What is explicitly NOT built (public log, witnessing, split-view, …).
    pub not_built: Vec<String>,
    /// The raw entries, hex, in order (entry `i` is leaf `i`).
    pub entries: Vec<String>,
    /// Signed heads (typically an older and a newer size).
    pub sths: Vec<SthRecord>,
    /// Inclusion proofs (positive controls).
    pub inclusion: Vec<InclusionRecord>,
    /// Consistency proofs (positive controls).
    pub consistency: Vec<ConsistencyRecord>,
}

/// The string stamped into every manifest so a grep can assert the honesty
/// posture is present.
pub const HONESTY: &str =
    "LOCAL RFC 6962 log built by a host tool. Not a public, witnessed transparency log: \
no server, no gossip, no witness/co-signer set, no published root. Running a real public \
log is organizational and is DESIGN ONLY / NOT BUILT.";

/// The machine-readable not-built list.
#[must_use]
pub fn not_built() -> Vec<String> {
    [
        "A running public/witnessed transparency log (server, Merkle storage, published root).",
        "Split-view / equivocation detection (gossip, auditors, independent witnesses, STH co-signing).",
        "Durable last-STH storage and the 'new STH must chain from my last STH' device policy.",
        "Any on-device signing. STH signing is host-side only; the signer here is not-for-shipping.",
        "Trusted-clock / STH freshness / replay-of-old-signed-STH defence.",
        "Trust-root authenticity / key distribution for the STH signing key.",
        "No measured flash/stack/cycle/energy numbers for the verifier.",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}
