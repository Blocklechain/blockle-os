//! `blockle-log` — the host-side RFC 6962 transparency-log tool for BlockleOS.
//!
//! # What this is
//!
//! The *operator* side of the Phase-5 transparency log. It builds a **local**
//! append-only RFC 6962 (Certificate-Transparency-style) Merkle tree over a
//! list of entries, produces a **Signed Tree Head** (STH) over the tree, and
//! emits **inclusion** and **consistency** proofs in exactly the framed wire
//! format the device verifier [`translog`] consumes. A `fixtures` subcommand
//! writes a complete set of STH + proof files for a test lane to verify.
//!
//! The tool reuses [`translog`] itself for all hashing
//! ([`translog::leaf_hash`], [`translog::node_hash`],
//! [`translog::empty_tree_hash`]) and for the one canonical STH encoder
//! ([`translog::SignedTreeHead::serialize`]), so the bytes it produces are, by
//! construction, the bytes the device recomputes — not a second copy of the
//! spec that could drift. It signs by reusing the `blockle-sign` signer (LMS
//! RFC 8554, or ML-DSA-44 FIPS 204), the same tooling the repo already uses for
//! image/module signing; there is no new on-device signer and no private key in
//! the repo.
//!
//! # What this is NOT
//!
//! This tool does **not** operate a public, witnessed log. There is no server,
//! no gossip, no witness/co-signer set, and no published root. The tree lives in
//! this process and in the files it writes. Operating a real public log is
//! organizational, not code, and is **design only / not built**. Nothing here
//! may be read as a claim that a public log exists. See the crate README.
//!
//! # Honesty
//!
//! Every byte this tool emits is produced by running the real RFC 6962
//! recursion and the real `blockle-sign`/`pqverify` crypto on this machine, and
//! then **self-verified** through [`translog`]'s verifier before it is written.
//! No flash/stack/cycle/energy figure is emitted; those are needs-a-bench-rig
//! and are not this tool's to claim.

pub mod manifest;
pub mod sign;
pub mod tree;
pub mod wire;

pub use tree::MerkleTree;
pub use wire::{frame_consistency, frame_inclusion};
