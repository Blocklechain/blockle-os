//! RFC 6962 conformance and cross-check for `translog`.
//!
//! These host tests carry an independent, `std`/`Vec`-based reference
//! implementation of the RFC 6962 Merkle Tree Head, audit (inclusion) path, and
//! consistency proof, built straight from the recursive definitions in
//! §2.1 / §2.1.1 / §2.1.2. The cross-check is: for every small tree, the
//! reference proof is framed, parsed, and fed to the crate's verifier, which
//! independently recomputes the required node count and the root(s). A verifier
//! `Ok` over every `(leaf, size)` and `(m, n)` therefore proves the crate's
//! proof-shape arithmetic and its root reconstruction both agree with the RFC
//! reference — not merely with themselves.
//!
//! The reference may use `expect`/indexing; it is test scaffolding, not the
//! no-panic device crate.

use translog::{
    empty_tree_hash, leaf_hash, leaf_hash_streaming, node_hash, parse_consistency, parse_inclusion,
    verify_consistency, verify_inclusion, ConsistencyProof, InclusionProof, ProofError,
    SignedTreeHead, PROOF_TYPE_CONSISTENCY, PROOF_TYPE_INCLUSION, STH_DOMAIN_TAG, STH_SIGNED_LEN,
    WIRE_VERSION,
};

// ---------------------------------------------------------------------------
// RFC 6962 reference implementation (independent of the crate under test).
// ---------------------------------------------------------------------------

/// Largest power of two strictly less than `n` (the RFC split point), `n >= 2`.
fn split(n: usize) -> usize {
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// RFC 6962 §2.1 Merkle Tree Hash over a list of leaf hashes.
fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => empty_tree_hash(),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// RFC 6962 §2.1.1 audit path for leaf `m` of the tree over `leaves` (bottom-up).
fn inclusion_path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    if m < k {
        let mut p = inclusion_path(m, &leaves[..k]);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_path(m - k, &leaves[k..]);
        p.push(mth(&leaves[..k]));
        p
    }
}

/// RFC 6962 §2.1.2 consistency proof between sizes `m` and `n` (`0 < m < n`).
fn consistency_path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    subproof(m, leaves, true)
}

fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        if complete {
            Vec::new()
        } else {
            vec![mth(leaves)]
        }
    } else {
        let k = split(n);
        if m <= k {
            let mut p = subproof(m, &leaves[..k], complete);
            p.push(mth(&leaves[k..]));
            p
        } else {
            let mut p = subproof(m - k, &leaves[k..], false);
            p.push(mth(&leaves[..k]));
            p
        }
    }
}

fn leaves_for(n: usize) -> Vec<[u8; 32]> {
    (0..n)
        .map(|i| {
            let entry = format!("blockleos-log-entry-{i}");
            leaf_hash(entry.as_bytes())
        })
        .collect()
}

fn flatten(nodes: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len() * 32);
    for n in nodes {
        out.extend_from_slice(n);
    }
    out
}

/// Frame an inclusion proof exactly as the host tool would emit it.
fn frame_inclusion(leaf_index: u64, tree_size: u64, nodes: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(WIRE_VERSION);
    out.push(PROOF_TYPE_INCLUSION);
    out.extend_from_slice(&leaf_index.to_be_bytes());
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(&(nodes.len() as u16).to_be_bytes());
    out.extend_from_slice(&flatten(nodes));
    out
}

fn frame_consistency(first: u64, second: u64, nodes: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(WIRE_VERSION);
    out.push(PROOF_TYPE_CONSISTENCY);
    out.extend_from_slice(&first.to_be_bytes());
    out.extend_from_slice(&second.to_be_bytes());
    out.extend_from_slice(&(nodes.len() as u16).to_be_bytes());
    out.extend_from_slice(&flatten(nodes));
    out
}

// ---------------------------------------------------------------------------
// Hashing primitives.
// ---------------------------------------------------------------------------

#[test]
fn empty_tree_hash_is_sha256_of_nothing() {
    // RFC 6962: MTH({}) = SHA-256() over the empty string.
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    let expected = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    assert_eq!(empty_tree_hash(), expected);
}

#[test]
fn streaming_leaf_hash_matches_contiguous() {
    let whole: &[u8] = b"a reasonably large logged blob split across reads";
    let (a, b) = whole.split_at(17);
    let mut parts = [a, b].into_iter();
    assert_eq!(leaf_hash(whole), leaf_hash_streaming(&mut parts));
}

#[test]
fn leaf_and_node_prefixes_differ() {
    // A leaf and a node over the same 32 bytes must not collide (domain split).
    let x = [7u8; 32];
    assert_ne!(leaf_hash(&x), node_hash(&x, &x));
}

// ---------------------------------------------------------------------------
// Inclusion proofs: positive cross-check + negative controls.
// ---------------------------------------------------------------------------

#[test]
fn inclusion_roundtrip_all_small_trees() {
    for n in 1..=33usize {
        let leaves = leaves_for(n);
        let root = mth(&leaves);
        for i in 0..n {
            let nodes = inclusion_path(i, &leaves);
            let framed = frame_inclusion(i as u64, n as u64, &nodes);
            let proof = parse_inclusion(&framed).expect("parse");
            assert_eq!(proof.leaf_index, i as u64);
            assert_eq!(proof.tree_size, n as u64);
            assert_eq!(
                verify_inclusion(&proof, &leaves[i], &root),
                Ok(()),
                "inclusion failed for leaf {i} of {n}"
            );
        }
    }
}

#[test]
fn inclusion_rejects_wrong_root() {
    let leaves = leaves_for(13);
    let nodes = inclusion_path(5, &leaves);
    let framed = frame_inclusion(5, 13, &nodes);
    let proof = parse_inclusion(&framed).unwrap();
    let mut bad_root = mth(&leaves);
    bad_root[0] ^= 0x01;
    assert_eq!(
        verify_inclusion(&proof, &leaves[5], &bad_root),
        Err(ProofError::RootMismatch)
    );
}

#[test]
fn inclusion_rejects_wrong_leaf() {
    let leaves = leaves_for(13);
    let root = mth(&leaves);
    let nodes = inclusion_path(5, &leaves);
    let proof = InclusionProof {
        leaf_index: 5,
        tree_size: 13,
        path: &flatten(&nodes),
    };
    // Right path, wrong leaf hash -> reconstructs a different root.
    assert_eq!(
        verify_inclusion(&proof, &leaves[6], &root),
        Err(ProofError::RootMismatch)
    );
}

#[test]
fn inclusion_rejects_index_out_of_range() {
    let leaves = leaves_for(8);
    let root = mth(&leaves);
    let proof = InclusionProof {
        leaf_index: 8,
        tree_size: 8,
        path: &[],
    };
    assert_eq!(
        verify_inclusion(&proof, &leaves[0], &root),
        Err(ProofError::IndexOutOfRange)
    );
}

#[test]
fn inclusion_rejects_wrong_path_length() {
    let leaves = leaves_for(13);
    let root = mth(&leaves);
    let mut nodes = inclusion_path(5, &leaves);
    nodes.push([0u8; 32]); // one node too many
    let proof = InclusionProof {
        leaf_index: 5,
        tree_size: 13,
        path: &flatten(&nodes),
    };
    assert_eq!(
        verify_inclusion(&proof, &leaves[5], &root),
        Err(ProofError::PathLengthMismatch)
    );
}

#[test]
fn inclusion_rejects_non_multiple_of_32() {
    let proof = InclusionProof {
        leaf_index: 0,
        tree_size: 2,
        path: &[0u8; 31],
    };
    assert_eq!(
        verify_inclusion(&proof, &[0u8; 32], &[0u8; 32]),
        Err(ProofError::MalformedProof)
    );
}

// ---------------------------------------------------------------------------
// Consistency proofs: positive cross-check + append-only / negative controls.
// ---------------------------------------------------------------------------

#[test]
fn consistency_roundtrip_all_small_pairs() {
    for n in 1..=33usize {
        let leaves = leaves_for(n);
        let second_root = mth(&leaves);
        for m in 1..=n {
            let first_root = mth(&leaves[..m]);
            let nodes = consistency_path(m, &leaves);
            let framed = frame_consistency(m as u64, n as u64, &nodes);
            let proof = parse_consistency(&framed).expect("parse");
            assert_eq!(
                verify_consistency(&proof, &first_root, &second_root),
                Ok(()),
                "consistency failed for m={m} n={n}"
            );
        }
    }
}

#[test]
fn consistency_detects_rewritten_history() {
    // A size-5 log, then a size-8 log in which a past entry was changed. The
    // honest consistency path (for the ORIGINAL first-5 prefix) cannot make the
    // forged size-8 root verify: this is the append-only guarantee.
    let honest = leaves_for(8);
    let mut forged = honest.clone();
    forged[2] = leaf_hash(b"entry-2-was-rewritten"); // mutate a past entry

    let first_root = mth(&honest[..5]);
    let forged_second_root = mth(&forged);
    let nodes = consistency_path(5, &honest);
    let framed = frame_consistency(5, 8, &nodes);
    let proof = parse_consistency(&framed).unwrap();
    assert_eq!(
        verify_consistency(&proof, &first_root, &forged_second_root),
        Err(ProofError::RootMismatch)
    );
}

#[test]
fn consistency_rejects_truncated_prefix() {
    // Dropping the last original entry (size 5 -> a different "size 5") also has
    // no valid proof against the real newer root.
    let leaves = leaves_for(8);
    let second_root = mth(&leaves);
    // Claim consistency from a first_root that is NOT the real size-5 prefix.
    let mut wrong_first = mth(&leaves[..5]);
    wrong_first[31] ^= 0xFF;
    let nodes = consistency_path(5, &leaves);
    let framed = frame_consistency(5, 8, &nodes);
    let proof = parse_consistency(&framed).unwrap();
    assert_eq!(
        verify_consistency(&proof, &wrong_first, &second_root),
        Err(ProofError::RootMismatch)
    );
}

#[test]
fn consistency_edge_cases() {
    let leaves = leaves_for(8);
    let root8 = mth(&leaves);

    // m == n: empty path, roots must be equal.
    let same = ConsistencyProof {
        first_size: 8,
        second_size: 8,
        path: &[],
    };
    assert_eq!(verify_consistency(&same, &root8, &root8), Ok(()));
    let mut other = root8;
    other[0] ^= 1;
    assert_eq!(
        verify_consistency(&same, &root8, &other),
        Err(ProofError::RootMismatch)
    );

    // m == 0: empty tree is a prefix of everything; empty path accepted.
    let from_empty = ConsistencyProof {
        first_size: 0,
        second_size: 8,
        path: &[],
    };
    assert_eq!(
        verify_consistency(&from_empty, &empty_tree_hash(), &root8),
        Ok(())
    );

    // m == 0 equivocation bypass (regression): a log serves first_size = 0 but
    // the device holds a NON-empty trusted root. The empty tree is a prefix of
    // everything, so without binding first_root to the empty-tree hash this
    // would wrongly accept an arbitrary forked second_root as a valid append.
    // It MUST be rejected.
    let smuggled_zero = ConsistencyProof {
        first_size: 0,
        second_size: 8,
        path: &[],
    };
    let forged_second_root = [0x55u8; 32];
    assert_eq!(
        verify_consistency(&smuggled_zero, &root8, &forged_second_root),
        Err(ProofError::RootMismatch),
        "first_size=0 with a non-empty first_root must be rejected, not trusted"
    );

    // m > n: out of range.
    let backward = ConsistencyProof {
        first_size: 9,
        second_size: 8,
        path: &[],
    };
    assert_eq!(
        verify_consistency(&backward, &root8, &root8),
        Err(ProofError::IndexOutOfRange)
    );
}

#[test]
fn consistency_rejects_wrong_path_length() {
    let leaves = leaves_for(8);
    let first_root = mth(&leaves[..3]);
    let second_root = mth(&leaves);
    let mut nodes = consistency_path(3, &leaves);
    nodes.pop(); // one node too few
    let framed = frame_consistency(3, 8, &nodes);
    let proof = parse_consistency(&framed).unwrap();
    assert_eq!(
        verify_consistency(&proof, &first_root, &second_root),
        Err(ProofError::PathLengthMismatch)
    );
}

// ---------------------------------------------------------------------------
// Wire framing.
// ---------------------------------------------------------------------------

#[test]
fn wire_rejects_bad_headers() {
    let leaves = leaves_for(8);
    let nodes = inclusion_path(3, &leaves);
    let good = frame_inclusion(3, 8, &nodes);
    assert!(parse_inclusion(&good).is_ok());

    // Truncated to shorter than the 20-byte header.
    assert_eq!(
        parse_inclusion(&good[..10]),
        Err(ProofError::MalformedProof)
    );

    // Wrong version.
    let mut bad = good.clone();
    bad[0] = 2;
    assert_eq!(parse_inclusion(&bad), Err(ProofError::MalformedProof));

    // Wrong proof type (inclusion parsed as consistency and vice versa).
    assert_eq!(parse_consistency(&good), Err(ProofError::MalformedProof));

    // node_count field inflated: total length no longer matches.
    let mut bad = good.clone();
    bad[18] = 0xFF;
    bad[19] = 0xFF;
    assert_eq!(parse_inclusion(&bad), Err(ProofError::MalformedProof));

    // Trailing byte: length is not 20 + 32k.
    let mut bad = good.clone();
    bad.push(0);
    assert_eq!(parse_inclusion(&bad), Err(ProofError::MalformedProof));
}

// ---------------------------------------------------------------------------
// Signed Tree Head: canonical serialization.
// ---------------------------------------------------------------------------

#[test]
fn sth_serialize_is_frozen_88_bytes() {
    let sth = SignedTreeHead {
        tree_size: 0x0102_0304_0506_0708,
        root_hash: [0xAA; 32],
        timestamp: 0x1122_3344_5566_7788,
        log_id: [0xBB; 32],
    };
    let mut out = [0u8; STH_SIGNED_LEN];
    sth.serialize(&mut out);

    assert_eq!(&out[0..8], &STH_DOMAIN_TAG);
    assert_eq!(&out[8..16], &sth.tree_size.to_be_bytes());
    assert_eq!(&out[16..48], &sth.root_hash);
    assert_eq!(&out[48..56], &sth.timestamp.to_be_bytes());
    assert_eq!(&out[56..88], &sth.log_id);

    // The tag is literally "BLKLSTH1".
    assert_eq!(&out[0..8], b"BLKLSTH1");
}

// ---------------------------------------------------------------------------
// STH signatures.
// ---------------------------------------------------------------------------

/// The RFC 8554 Appendix F / Test Case 1 vectors, reused from pqverify's vectors
/// purely as valid blobs. tc1 is a two-level HSS key, so the bare LMS public key
/// is the 56 bytes after the 4-byte HSS level count. Its matching signature is
/// over a DIFFERENT message (and in HSS, not bare-LMS, framing), so these are
/// used here only for negative controls.
const LMS_TC1_HSS_PUB: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_pub.bin");
const LMS_TC1_SIG: &[u8] = include_bytes!("../../pqverify/tests/vectors/tc1_sig.bin");

fn sample_sth() -> SignedTreeHead {
    let leaves = leaves_for(7);
    SignedTreeHead {
        tree_size: 7,
        root_hash: mth(&leaves),
        timestamp: 1_765_000_000,
        log_id: [0x5A; 32],
    }
}

#[test]
fn verify_sth_lms_rejects_foreign_and_garbage_signatures() {
    let key = pqverify::lms::PublicKey::parse(&LMS_TC1_HSS_PUB[4..]).expect("valid LMS key");
    let sth = sample_sth();

    // The real TC1 signature is over the TC1 message, not over our 88 STH bytes:
    // feeding it here must FAIL, proving the STH bytes are what gets verified.
    assert!(translog::verify_sth(&key, &sth, LMS_TC1_SIG).is_err());

    // Garbage of the right length also fails.
    let mut garbage = LMS_TC1_SIG.to_vec();
    garbage[0] ^= 0xFF;
    assert!(translog::verify_sth(&key, &sth, &garbage).is_err());

    // Empty signature fails rather than panics.
    assert!(translog::verify_sth(&key, &sth, &[]).is_err());
}

#[cfg(feature = "mldsa")]
#[test]
fn verify_sth_mldsa_positive_and_negative() {
    use fips204::traits::{KeyGen, SerDes, Signer};

    let (public, private) = fips204::ml_dsa_44::KG::keygen_from_seed(&[0x11; 32]);
    let pk_bytes = public.into_bytes();
    let key = pqverify::mldsa::PublicKey::parse(&pk_bytes).expect("valid ML-DSA key");

    let sth = sample_sth();
    let mut message = [0u8; STH_SIGNED_LEN];
    sth.serialize(&mut message);

    // STH signatures use an EMPTY FIPS 204 context (domain separation lives in
    // the STH_DOMAIN_TAG inside the message).
    let sig = private
        .try_sign_with_seed(&[0u8; 32], &message, &[])
        .expect("sign");

    // Positive control.
    assert_eq!(translog::verify_sth_mldsa(&key, &sth, &sig), Ok(()));

    // A one-bit flip in the tree_size must break the signature.
    let mut forged = sth;
    forged.tree_size ^= 1;
    assert!(translog::verify_sth_mldsa(&key, &forged, &sig).is_err());

    // A signature made under a non-empty context must not verify as an STH.
    let ctx_sig = private
        .try_sign_with_seed(&[0u8; 32], &message, b"BlosMod1")
        .expect("sign");
    assert!(translog::verify_sth_mldsa(&key, &sth, &ctx_sig).is_err());
}
