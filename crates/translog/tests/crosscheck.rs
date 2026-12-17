//! Independent (Python/hashlib) cross-check for `translog`.
//!
//! This test is the honesty backstop for the RFC 6962 hashing and proof logic.
//! `tests/rfc6962.rs` already carries a Rust reference, but that reference is in
//! the same language and links the same `sha2` crate as the code under test, so
//! a shared bug could hide. The vectors loaded here were produced by a SEPARATE
//! implementation — `tests/crosscheck/rfc6962_oracle.py`, which uses only the
//! Python standard library's `hashlib` SHA-256 (a different SHA-256 codebase) —
//! and committed to `tests/crosscheck/vectors.txt`. This test asserts that the
//! crate reproduces those exact bytes: leaf hashes, interior-node hashes, the
//! empty-tree hash, the 88-byte Signed Tree Head serialization, and — via
//! `verify_inclusion` / `verify_consistency` over the oracle's roots and paths —
//! the Merkle Tree Heads and both proof shapes.
//!
//! Byte agreement between two independent RFC 6962 implementations over two
//! independent SHA-256 implementations is the claim; self-consistency is not.
//!
//! Regenerate the fixture (and confirm it is unchanged):
//!
//! ```text
//! cd crates/translog/tests/crosscheck
//! python3 -I rfc6962_oracle.py | diff - vectors.txt
//! ```
//!
//! This is test scaffolding and uses `std`, indexing, and `expect`; it is not
//! the no-panic device crate.

use std::collections::HashMap;

use translog::{
    empty_tree_hash, leaf_hash, node_hash, parse_consistency, parse_inclusion, verify_consistency,
    verify_inclusion, ConsistencyProof, InclusionProof, ProofError, SignedTreeHead,
    PROOF_TYPE_CONSISTENCY, PROOF_TYPE_INCLUSION, STH_SIGNED_LEN, WIRE_VERSION,
};

/// The committed oracle output. Produced by `rfc6962_oracle.py` (hashlib only).
const VECTORS: &str = include_str!("crosscheck/vectors.txt");

/// Entry convention — MUST match `entry(i)` in the Python oracle exactly.
fn entry(i: usize) -> Vec<u8> {
    format!("blockleos-log-entry-{i}").into_bytes()
}

/// Decode a lowercase hex string into bytes.
fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s:?}");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex digit");
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex digit");
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    out
}

fn h32(s: &str) -> [u8; 32] {
    let v = unhex(s);
    assert_eq!(v.len(), 32, "expected 32-byte hash, got {}", v.len());
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

/// A path field: "-" is an empty path, else concatenated 32-byte node hex.
fn path_bytes(field: &str) -> Vec<u8> {
    if field == "-" {
        Vec::new()
    } else {
        let v = unhex(field);
        assert!(
            v.len().is_multiple_of(32),
            "path not a multiple of 32 bytes"
        );
        v
    }
}

fn frame_inclusion(leaf_index: u64, tree_size: u64, path: &[u8]) -> Vec<u8> {
    let node_count = (path.len() / 32) as u16;
    let mut out = Vec::new();
    out.push(WIRE_VERSION);
    out.push(PROOF_TYPE_INCLUSION);
    out.extend_from_slice(&leaf_index.to_be_bytes());
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(&node_count.to_be_bytes());
    out.extend_from_slice(path);
    out
}

fn frame_consistency(first: u64, second: u64, path: &[u8]) -> Vec<u8> {
    let node_count = (path.len() / 32) as u16;
    let mut out = Vec::new();
    out.push(WIRE_VERSION);
    out.push(PROOF_TYPE_CONSISTENCY);
    out.extend_from_slice(&first.to_be_bytes());
    out.extend_from_slice(&second.to_be_bytes());
    out.extend_from_slice(&node_count.to_be_bytes());
    out.extend_from_slice(path);
    out
}

/// Parse every non-comment, non-blank line into (tag, fields).
fn records() -> Vec<(String, Vec<String>)> {
    VECTORS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut it = l.split_whitespace();
            let tag = it.next().expect("tag").to_string();
            let fields = it.map(str::to_string).collect::<Vec<_>>();
            (tag, fields)
        })
        .collect()
}

/// Collect every `ROOT n <hex>` into a size -> root map.
fn root_map(recs: &[(String, Vec<String>)]) -> HashMap<u64, [u8; 32]> {
    let mut m = HashMap::new();
    for (tag, f) in recs {
        if tag == "ROOT" {
            m.insert(f[0].parse::<u64>().expect("size"), h32(&f[1]));
        }
    }
    m
}

#[test]
fn crosscheck_empty_leaf_and_node_hashes() {
    let recs = records();
    let mut saw_empty = false;
    let mut leaf_count = 0usize;
    let mut node_count = 0usize;

    for (tag, f) in &recs {
        match tag.as_str() {
            "EMPTY" => {
                // RFC 6962 MTH({}) = SHA-256(""), the citable golden
                // e3b0c442...b855 — the oracle and the crate must both land here.
                assert_eq!(empty_tree_hash(), h32(&f[0]));
                saw_empty = true;
            }
            "LEAF" => {
                let i = f[0].parse::<usize>().expect("index");
                assert_eq!(
                    leaf_hash(&entry(i)),
                    h32(&f[1]),
                    "leaf_hash disagrees with the hashlib oracle at index {i}"
                );
                leaf_count += 1;
            }
            "NODE" => {
                let left = h32(&f[0]);
                let right = h32(&f[1]);
                assert_eq!(
                    node_hash(&left, &right),
                    h32(&f[2]),
                    "node_hash disagrees with the hashlib oracle"
                );
                node_count += 1;
            }
            _ => {}
        }
    }

    assert!(saw_empty, "no EMPTY vector found");
    assert!(leaf_count >= 33, "too few LEAF vectors: {leaf_count}");
    assert!(node_count >= 5, "too few NODE vectors: {node_count}");
}

#[test]
fn crosscheck_inclusion_proofs_match_oracle() {
    let recs = records();
    let roots = root_map(&recs);
    let mut checked = 0usize;

    for (tag, f) in &recs {
        if tag != "INCL" {
            continue;
        }
        let i = f[0].parse::<u64>().expect("leaf index");
        let n = f[1].parse::<u64>().expect("tree size");
        let path = path_bytes(&f[2]);
        let leaf = leaf_hash(&entry(i as usize));
        let root = *roots.get(&n).expect("root for size n");

        // The crate must reconstruct the oracle's root from the crate's own
        // leaf hash and the oracle's audit path. This folds the oracle's MTH
        // and audit-path arithmetic together with the crate's node_hash and
        // verification loop.
        let proof = InclusionProof {
            leaf_index: i,
            tree_size: n,
            path: &path,
        };
        assert_eq!(
            verify_inclusion(&proof, &leaf, &root),
            Ok(()),
            "inclusion rejected for oracle vector leaf {i} of {n}"
        );

        // Same proof, through the on-wire frame and the crate's parser.
        let framed = frame_inclusion(i, n, &path);
        let parsed = parse_inclusion(&framed).expect("parse framed inclusion");
        assert_eq!(parsed.leaf_index, i);
        assert_eq!(parsed.tree_size, n);
        assert_eq!(verify_inclusion(&parsed, &leaf, &root), Ok(()));

        // Negative control: a one-bit flip in the root must be rejected.
        let mut bad = root;
        bad[0] ^= 0x01;
        assert_eq!(
            verify_inclusion(&proof, &leaf, &bad),
            Err(ProofError::RootMismatch),
            "tampered root accepted for leaf {i} of {n}"
        );
        checked += 1;
    }

    // n=1..=20 fully (210) + {24,31,32,33} fully (120) = 330 inclusion vectors.
    assert_eq!(checked, 330, "unexpected inclusion vector count");
}

#[test]
fn crosscheck_consistency_proofs_match_oracle() {
    let recs = records();
    let roots = root_map(&recs);
    let mut checked = 0usize;

    for (tag, f) in &recs {
        if tag != "CONS" {
            continue;
        }
        let m = f[0].parse::<u64>().expect("first size");
        let n = f[1].parse::<u64>().expect("second size");
        let path = path_bytes(&f[2]);
        let first_root = *roots.get(&m).expect("root for size m");
        let second_root = *roots.get(&n).expect("root for size n");

        let proof = ConsistencyProof {
            first_size: m,
            second_size: n,
            path: &path,
        };
        assert_eq!(
            verify_consistency(&proof, &first_root, &second_root),
            Ok(()),
            "consistency rejected for oracle vector m={m} n={n}"
        );

        // On-wire frame + parser.
        let framed = frame_consistency(m, n, &path);
        let parsed = parse_consistency(&framed).expect("parse framed consistency");
        assert_eq!(
            verify_consistency(&parsed, &first_root, &second_root),
            Ok(())
        );

        // Append-only negative control: if the newer root is anything other
        // than the genuine size-n root, a genuine prefix proof must NOT verify
        // (only meaningful when the path actually binds the new root, i.e.
        // m < n; for m == n the empty-path case is covered in rfc6962.rs).
        if m < n {
            let mut forged_new = second_root;
            forged_new[31] ^= 0xFF;
            assert_eq!(
                verify_consistency(&proof, &first_root, &forged_new),
                Err(ProofError::RootMismatch),
                "forged newer root accepted for m={m} n={n}"
            );
        }
        checked += 1;
    }

    // 1..=20 triangular (210) + {31,32,33} with 4 distinct m each (12) = 222.
    assert_eq!(checked, 222, "unexpected consistency vector count");
}

#[test]
fn crosscheck_sth_serialization_matches_oracle() {
    let recs = records();
    let mut checked = 0usize;

    for (tag, f) in &recs {
        if tag != "STH" {
            continue;
        }
        let tree_size = f[0].parse::<u64>().expect("tree_size");
        let timestamp = f[1].parse::<u64>().expect("timestamp");
        let root_hash = h32(&f[2]);
        let log_id = h32(&f[3]);
        let expected = unhex(&f[4]);
        assert_eq!(expected.len(), STH_SIGNED_LEN);

        let sth = SignedTreeHead {
            tree_size,
            root_hash,
            timestamp,
            log_id,
        };
        let mut out = [0u8; STH_SIGNED_LEN];
        sth.serialize(&mut out);
        assert_eq!(
            out.as_slice(),
            expected.as_slice(),
            "STH serialization disagrees with the independent oracle encoder"
        );
        checked += 1;
    }

    assert!(checked >= 2, "too few STH vectors: {checked}");
}
