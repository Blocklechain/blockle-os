//! Cross-check: every proof `blockle-log` emits is fed, in its framed wire
//! form, to the *device* verifier `translog`, and must be accepted — and the
//! matching negative controls must be rejected. This is the host-tool side of
//! the same conformance argument `crates/translog/tests/rfc6962.rs` makes from
//! the device side: the two independent implementations agree.

use blockle_log::sign::{log_id_for, Scheme, SthSigner};
use blockle_log::tree::MerkleTree;
use blockle_log::wire::{frame_consistency, frame_inclusion};
use translog::{
    parse_consistency, parse_inclusion, verify_consistency, verify_inclusion, ProofError,
    SignedTreeHead,
};

fn entries(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| format!("blockleos-log-entry-{i}").into_bytes())
        .collect()
}

fn tree_of(n: usize) -> MerkleTree {
    MerkleTree::from_entries(&entries(n))
}

#[test]
fn inclusion_all_small_trees_verify() {
    for n in 1..=33usize {
        let tree = tree_of(n);
        let root = tree.root();
        for i in 0..n {
            let nodes = tree.inclusion_path(i, n);
            let wire = frame_inclusion(i as u64, n as u64, &nodes).unwrap();
            let proof = parse_inclusion(&wire).expect("parse inclusion");
            let leaf = tree.leaf(i).unwrap();
            assert_eq!(
                verify_inclusion(&proof, &leaf, &root),
                Ok(()),
                "inclusion failed for leaf {i} of {n}"
            );
        }
    }
}

#[test]
fn consistency_all_small_pairs_verify() {
    for n in 1..=33usize {
        let tree = tree_of(n);
        let second_root = tree.root_at(n);
        for m in 1..=n {
            let first_root = tree.root_at(m);
            let nodes = tree.consistency_path(m, n);
            let wire = frame_consistency(m as u64, n as u64, &nodes).unwrap();
            let proof = parse_consistency(&wire).expect("parse consistency");
            assert_eq!(
                verify_consistency(&proof, &first_root, &second_root),
                Ok(()),
                "consistency failed for m={m} n={n}"
            );
        }
    }
}

#[test]
fn consistency_from_empty_and_equal() {
    let tree = tree_of(8);
    let root8 = tree.root();
    // m == 0: empty tree prefixes everything; empty path.
    let nodes = tree.consistency_path(0, 8);
    assert!(nodes.is_empty());
    let wire = frame_consistency(0, 8, &nodes).unwrap();
    let proof = parse_consistency(&wire).unwrap();
    assert_eq!(
        verify_consistency(&proof, &translog::empty_tree_hash(), &root8),
        Ok(())
    );
    // m == n: empty path, roots equal.
    let nodes = tree.consistency_path(8, 8);
    assert!(nodes.is_empty());
    let wire = frame_consistency(8, 8, &nodes).unwrap();
    let proof = parse_consistency(&wire).unwrap();
    assert_eq!(verify_consistency(&proof, &root8, &root8), Ok(()));
}

#[test]
fn append_only_rejects_rewritten_history() {
    // Build an honest size-8 tree, take an honest consistency path 5->8, but
    // verify it against a forged newer root (a past entry rewritten). The device
    // must reject: this is the whole append-only guarantee.
    let tree = tree_of(8);
    let first_root = tree.root_at(5);
    let nodes = tree.consistency_path(5, 8);
    let wire = frame_consistency(5, 8, &nodes).unwrap();
    let proof = parse_consistency(&wire).unwrap();

    let mut forged = entries(8);
    forged[2] = b"entry-2-was-rewritten".to_vec();
    let forged_root = MerkleTree::from_entries(&forged).root();

    assert_eq!(
        verify_consistency(&proof, &first_root, &forged_root),
        Err(ProofError::RootMismatch)
    );
    // The honest newer root, of course, verifies.
    assert_eq!(
        verify_consistency(&proof, &first_root, &tree.root()),
        Ok(())
    );
}

#[test]
fn inclusion_wrong_leaf_rejected() {
    let tree = tree_of(13);
    let root = tree.root();
    let nodes = tree.inclusion_path(5, 13);
    let wire = frame_inclusion(5, 13, &nodes).unwrap();
    let proof = parse_inclusion(&wire).unwrap();
    // Right path, wrong leaf -> reconstructs a different root.
    let other_leaf = tree.leaf(6).unwrap();
    assert_eq!(
        verify_inclusion(&proof, &other_leaf, &root),
        Err(ProofError::RootMismatch)
    );
}

#[test]
fn lms_sth_verifies_on_device_verifier() {
    let mut signer = SthSigner::from_seed(Scheme::Lms, [0x2a; 32]).unwrap();
    let pk = signer.public_key().unwrap();
    let tree = tree_of(7);
    let sth = SignedTreeHead {
        tree_size: 7,
        root_hash: tree.root(),
        timestamp: 1_765_000_000,
        log_id: log_id_for(&pk),
    };
    let signed = signer.sign(&sth).unwrap();
    let key = pqverify::lms::PublicKey::parse(&signed.public_key).unwrap();
    assert_eq!(translog::verify_sth(&key, &sth, &signed.signature), Ok(()));

    // Flip one byte of the root -> the signature no longer covers the STH.
    let mut forged = sth;
    forged.root_hash[0] ^= 0x01;
    assert!(translog::verify_sth(&key, &forged, &signed.signature).is_err());
}

#[test]
fn mldsa_sth_verifies_on_device_verifier() {
    let mut signer = SthSigner::from_seed(Scheme::MlDsa44, [0x33; 32]).unwrap();
    let pk = signer.public_key().unwrap();
    let tree = tree_of(7);
    let sth = SignedTreeHead {
        tree_size: 7,
        root_hash: tree.root(),
        timestamp: 1_765_000_000,
        log_id: log_id_for(&pk),
    };
    let signed = signer.sign(&sth).unwrap();
    let key = pqverify::mldsa::PublicKey::parse(&signed.public_key).unwrap();
    assert_eq!(
        translog::verify_sth_mldsa(&key, &sth, &signed.signature),
        Ok(())
    );
}
