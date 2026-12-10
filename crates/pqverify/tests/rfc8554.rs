//! The RFC 8554 Appendix F test cases, plus the negative tests the RFC does not
//! supply.
//!
//! A verifier that accepts the official vectors is only half-checked: accepting
//! everything also accepts the official vectors. So each positive case is
//! paired with mutations that must be rejected — a flipped bit in the message,
//! in the signature, and in the public key; a truncated buffer; a leaf index
//! past the end of the tree; and a swapped parameter set.
//!
//! See `tests/vectors/README.md` for where the fixture bytes come from and how
//! the extraction was cross-checked.

use pqverify::{hss, lms, Error};

// --- Test Case 1: HSS, 2 levels, LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8 ----
const TC1_PUB: &[u8] = include_bytes!("vectors/tc1_pub.bin");
const TC1_MSG: &[u8] = include_bytes!("vectors/tc1_msg.bin");
const TC1_SIG: &[u8] = include_bytes!("vectors/tc1_sig.bin");

// --- Test Case 2: HSS, 2 levels, H10/W4 over H5/W8 --------------------------
const TC2_PUB: &[u8] = include_bytes!("vectors/tc2_pub.bin");
const TC2_MSG: &[u8] = include_bytes!("vectors/tc2_msg.bin");
const TC2_SIG: &[u8] = include_bytes!("vectors/tc2_sig.bin");

/// Split an HSS test vector into the pure-LMS problem hiding inside it.
///
/// Both official cases are two-level HSS, so the top-level LMS key signs the
/// second-level LMS public key. That is a complete, officially-sourced,
/// single-tree LMS vector — the top key, the child key as the message, and
/// `sig[0]` as the signature — and it lets the LMS layer be tested on RFC data
/// without going through HSS at all.
///
/// Nothing is invented here. The field boundaries come from
/// `lms::signature_len` and `lms::public_key_len` reading the vectors' own
/// typecodes.
fn split_two_level(pub_bytes: &[u8], sig_bytes: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let top_key = pub_bytes[4..].to_vec();

    let after_nspk = &sig_bytes[4..];
    let sig0_len = lms::signature_len(after_nspk).expect("sig[0] names a known parameter set");
    let sig0 = after_nspk[..sig0_len].to_vec();

    let after_sig0 = &after_nspk[sig0_len..];
    let child_len = lms::public_key_len(after_sig0).expect("pub[1] names a known parameter set");
    let child_key = after_sig0[..child_len].to_vec();

    let final_sig = after_sig0[child_len..].to_vec();
    (top_key, sig0, child_key, final_sig)
}

// ---------------------------------------------------------------------------
// The official vectors
// ---------------------------------------------------------------------------

#[test]
fn rfc8554_test_case_1_hss_verifies() {
    assert_eq!(hss::verify(TC1_PUB, TC1_MSG, TC1_SIG), Ok(()));
}

#[test]
fn rfc8554_test_case_2_hss_verifies() {
    assert_eq!(hss::verify(TC2_PUB, TC2_MSG, TC2_SIG), Ok(()));
}

#[test]
fn rfc8554_test_case_1_inner_lms_verifies() {
    let (top, sig0, child, final_sig) = split_two_level(TC1_PUB, TC1_SIG);

    // Level 0 (h=5, w=8) signing the level-1 public key.
    let top_key = lms::PublicKey::parse(&top).expect("top key parses");
    assert_eq!(top_key.lms_params().h(), 5);
    assert_eq!(top_key.lmots_params().w(), 8);
    assert_eq!(lms::verify(&top_key, &child, &sig0), Ok(()));

    // Level 1 (h=5, w=8) signing the message.
    let child_key = lms::PublicKey::parse(&child).expect("child key parses");
    assert_eq!(lms::verify(&child_key, TC1_MSG, &final_sig), Ok(()));
}

#[test]
fn rfc8554_test_case_2_inner_lms_verifies() {
    let (top, sig0, child, final_sig) = split_two_level(TC2_PUB, TC2_SIG);

    // Level 0 here is h=10 / w=4, which is the only official coverage of the
    // w=4 Winternitz width and the ls=4 checksum shift.
    let top_key = lms::PublicKey::parse(&top).expect("top key parses");
    assert_eq!(top_key.lms_params().h(), 10);
    assert_eq!(top_key.lmots_params().w(), 4);
    assert_eq!(top_key.lmots_params().p(), 67);
    assert_eq!(top_key.lmots_params().ls(), 4);
    assert_eq!(lms::verify(&top_key, &child, &sig0), Ok(()));

    let child_key = lms::PublicKey::parse(&child).expect("child key parses");
    assert_eq!(child_key.lms_params().h(), 5);
    assert_eq!(child_key.lmots_params().w(), 8);
    assert_eq!(lms::verify(&child_key, TC2_MSG, &final_sig), Ok(()));
}

#[test]
fn declared_lengths_match_the_official_vectors() {
    // The vectors are the authority on length, so check the parameter tables
    // against them rather than against numbers typed in from the same tables.
    let (top1, sig01, child1, final1) = split_two_level(TC1_PUB, TC1_SIG);
    assert_eq!(top1.len(), 56);
    assert_eq!(child1.len(), 56);
    assert_eq!(sig01.len(), 1292);
    assert_eq!(final1.len(), 1292);
    assert_eq!(4 + sig01.len() + child1.len() + final1.len(), TC1_SIG.len());

    let (_top2, sig02, child2, final2) = split_two_level(TC2_PUB, TC2_SIG);
    assert_eq!(sig02.len(), 2508);
    assert_eq!(child2.len(), 56);
    assert_eq!(final2.len(), 1292);
    assert_eq!(4 + sig02.len() + child2.len() + final2.len(), TC2_SIG.len());
}

// ---------------------------------------------------------------------------
// Chunked hashing must not change the answer
// ---------------------------------------------------------------------------

#[test]
fn chunked_message_matches_contiguous_message() {
    // This is the API a bootloader actually uses: the image is read out of
    // flash a page at a time. Every chunking of the same bytes must give the
    // same verdict, including pathological ones.
    for chunk_size in [1usize, 2, 3, 7, 16, 31, 32, 64, 161, 162, 1024] {
        let chunks: Vec<&[u8]> = TC1_MSG.chunks(chunk_size).collect();
        let mut iter = chunks.iter().copied();
        assert_eq!(
            hss::verify_chunked(TC1_PUB, &mut iter, TC1_SIG),
            Ok(()),
            "chunk size {chunk_size} changed the verdict"
        );
    }

    // Empty chunks are legal and must be transparent.
    let pieces: Vec<&[u8]> = vec![&[], &TC1_MSG[..10], &[], &TC1_MSG[10..], &[]];
    let mut iter = pieces.iter().copied();
    assert_eq!(hss::verify_chunked(TC1_PUB, &mut iter, TC1_SIG), Ok(()));
}

// ---------------------------------------------------------------------------
// Negative tests. The RFC supplies no invalid vectors, so these are mutations
// of the valid ones: each must be rejected, and for the stated reason.
// ---------------------------------------------------------------------------

/// Flip one bit of the message and require rejection.
fn message_bit_flip_is_rejected(byte_index: usize, bit: u32) {
    let mut message = TC1_MSG.to_vec();
    message[byte_index] ^= 1u8 << bit;
    assert_eq!(
        hss::verify(TC1_PUB, &message, TC1_SIG),
        Err(Error::InvalidSignature),
        "message bit {bit} of byte {byte_index} was accepted"
    );
}

/// Flip one bit of the signature and require rejection.
///
/// Which error is returned depends on which field was hit — a mangled typecode
/// is a parse failure, a mangled hash is an invalid signature — so this only
/// requires *an* error. What must never happen is `Ok`.
fn signature_bit_flip_is_rejected(byte_index: usize, bit: u32) {
    let mut signature = TC1_SIG.to_vec();
    signature[byte_index] ^= 1u8 << bit;
    assert!(
        hss::verify(TC1_PUB, TC1_MSG, &signature).is_err(),
        "signature bit {bit} of byte {byte_index} flipped and still verified"
    );
}

#[test]
fn message_bit_flips_are_rejected() {
    // Every byte of the message, one bit each, plus all eight bits of the
    // first, last, and a middle byte. The exhaustive sweep is
    // `message_bit_flips_are_rejected_exhaustively` below.
    for byte_index in 0..TC1_MSG.len() {
        message_bit_flip_is_rejected(byte_index, byte_index as u32 % 8);
    }
    for bit in 0..8u32 {
        message_bit_flip_is_rejected(0, bit);
        message_bit_flip_is_rejected(TC1_MSG.len() / 2, bit);
        message_bit_flip_is_rejected(TC1_MSG.len() - 1, bit);
    }
}

#[test]
fn signature_bit_flips_are_rejected() {
    // One flip in every structural field of the HSS signature, named rather
    // than sampled, so a field that stopped being checked cannot hide between
    // two strides. Offsets follow Test Case 1's layout:
    //   0..4        Nspk
    //   4..1296     sig[0]  = q(4) | lmots_sig(1124) | lms_type(4) | path(160)
    //   1296..1352  pub[1]
    //   1352..2644  final signature, same shape as sig[0]
    const NSPK: usize = 0;
    const SIG0: usize = 4;
    const PUB1: usize = 1296;
    const FINAL: usize = 1352;
    for byte_index in [
        NSPK + 3,          // Nspk low byte
        SIG0 + 3,          // sig[0] leaf index q
        SIG0 + 7,          // sig[0] embedded LM-OTS typecode
        SIG0 + 8,          // sig[0] randomizer C, first byte
        SIG0 + 40,         // sig[0] y[0], first chain
        SIG0 + 1000,       // sig[0] a chain in the middle
        SIG0 + 1131,       // sig[0] embedded LMS typecode
        SIG0 + 1132,       // sig[0] path[0]
        SIG0 + 1291,       // sig[0] path[4], last byte
        PUB1,              // pub[1] LMS typecode
        PUB1 + 7,          // pub[1] LM-OTS typecode
        PUB1 + 8,          // pub[1] key id I
        PUB1 + 24,         // pub[1] root K
        FINAL + 3,         // final sig leaf index
        FINAL + 8,         // final sig randomizer
        FINAL + 1131,      // final sig LMS typecode
        FINAL + 1291,      // final sig last path byte
        TC1_SIG.len() - 1, // very last byte
    ] {
        for bit in 0..8u32 {
            signature_bit_flip_is_rejected(byte_index, bit);
        }
    }

    // Plus a stride across the whole buffer, to catch anything the named list
    // misses.
    for byte_index in (0..TC1_SIG.len()).step_by(37) {
        signature_bit_flip_is_rejected(byte_index, 0);
    }
}

#[test]
#[ignore = "exhaustive: ~1300 verifications. Run with `cargo test --release -- --ignored`."]
fn message_bit_flips_are_rejected_exhaustively() {
    for byte_index in 0..TC1_MSG.len() {
        for bit in 0..8u32 {
            message_bit_flip_is_rejected(byte_index, bit);
        }
    }
}

#[test]
#[ignore = "exhaustive: ~21000 verifications. Run with `cargo test --release -- --ignored`."]
fn signature_bit_flips_are_rejected_exhaustively() {
    for byte_index in 0..TC1_SIG.len() {
        for bit in 0..8u32 {
            signature_bit_flip_is_rejected(byte_index, bit);
        }
    }
}

#[test]
fn a_bit_flip_anywhere_in_the_public_key_is_rejected() {
    for byte_index in 0..TC1_PUB.len() {
        let mut public_key = TC1_PUB.to_vec();
        public_key[byte_index] ^= 0x01;
        assert!(
            hss::verify(&public_key, TC1_MSG, TC1_SIG).is_err(),
            "public key byte {byte_index} flipped and still verified"
        );
    }
}

#[test]
fn cross_vector_substitution_is_rejected() {
    // Right structure, wrong tree: each vector's parts must not interchange.
    assert!(hss::verify(TC1_PUB, TC2_MSG, TC2_SIG).is_err());
    assert!(hss::verify(TC2_PUB, TC1_MSG, TC1_SIG).is_err());
    assert_eq!(
        hss::verify(TC1_PUB, TC2_MSG, TC1_SIG),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn truncation_and_extension_are_rejected() {
    // Truncated signature: must be BadEncoding, never a panic and never Ok.
    for keep in [0usize, 1, 3, 4, 5, 100, 1291, 1292, 2643] {
        let truncated = &TC1_SIG[..keep.min(TC1_SIG.len())];
        assert!(hss::verify(TC1_PUB, TC1_MSG, truncated).is_err());
    }

    // Trailing bytes must be rejected, not ignored. An encoding that accepts
    // appended junk is a malleable encoding, which means two distinct byte
    // strings are both "the" signature.
    let mut extended = TC1_SIG.to_vec();
    extended.push(0x00);
    assert_eq!(
        hss::verify(TC1_PUB, TC1_MSG, &extended),
        Err(Error::BadEncoding)
    );

    // Same for the public key.
    let mut long_key = TC1_PUB.to_vec();
    long_key.push(0x00);
    assert_eq!(
        hss::verify(&long_key, TC1_MSG, TC1_SIG),
        Err(Error::BadEncoding)
    );
    assert!(hss::verify(&TC1_PUB[..TC1_PUB.len() - 1], TC1_MSG, TC1_SIG).is_err());
}

#[test]
fn empty_inputs_are_rejected_without_panicking() {
    assert!(hss::verify(&[], TC1_MSG, TC1_SIG).is_err());
    assert!(hss::verify(TC1_PUB, TC1_MSG, &[]).is_err());
    assert!(hss::verify(&[], &[], &[]).is_err());
    assert!(lms::PublicKey::parse(&[]).is_err());
    assert!(lms::signature_len(&[]).is_err());
    assert!(lms::public_key_len(&[]).is_err());
}

#[test]
fn a_leaf_index_past_the_end_of_the_tree_is_rejected() {
    // q >= 2^h, required by RFC 8554 Algorithm 6 step 2i. The inner LMS vector
    // is h=5, so q must be under 32; q is the first four bytes of the LMS
    // signature.
    let (top, sig0, child, _final) = split_two_level(TC1_PUB, TC1_SIG);
    let top_key = lms::PublicKey::parse(&top).expect("top key parses");

    let mut forged = sig0.clone();
    forged[0..4].copy_from_slice(&32u32.to_be_bytes());
    assert_eq!(
        lms::verify(&top_key, &child, &forged),
        Err(Error::InvalidSignature)
    );

    // And the pathological maximum, which must not be mistaken for a valid
    // index or wrap the node_num arithmetic.
    let mut forged = sig0.clone();
    forged[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        lms::verify(&top_key, &child, &forged),
        Err(Error::InvalidSignature)
    );

    // A valid-range but wrong leaf index must also fail.
    let mut forged = sig0;
    forged[0..4].copy_from_slice(&31u32.to_be_bytes());
    assert_eq!(
        lms::verify(&top_key, &child, &forged),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn a_signature_may_not_choose_its_own_parameter_set() {
    // The parameter set is the key's property. A signature that names a
    // different (for example weaker) one must be rejected rather than
    // honoured, even if the named set is itself registered and valid.
    let (top, sig0, child, _final) = split_two_level(TC1_PUB, TC1_SIG);
    let top_key = lms::PublicKey::parse(&top).expect("top key parses");

    // Swap the embedded LM-OTS typecode 4 (w=8) for 3 (w=4).
    let mut forged = sig0.clone();
    forged[4..8].copy_from_slice(&3u32.to_be_bytes());
    assert!(lms::verify(&top_key, &child, &forged).is_err());

    // Swap the embedded LMS typecode 5 (h=5) for 6 (h=10). It sits after
    // q (4 bytes) and the LM-OTS signature (1124 bytes for w=8).
    let lms_type_offset = 4 + top_key.lmots_params().signature_len();
    assert_eq!(lms_type_offset, 1128);
    let mut forged = sig0;
    forged[lms_type_offset..lms_type_offset + 4].copy_from_slice(&6u32.to_be_bytes());
    assert!(lms::verify(&top_key, &child, &forged).is_err());
}

#[test]
fn unregistered_typecodes_are_reported_as_unsupported() {
    // A device meeting firmware signed under a newer scheme should be able to
    // tell that apart from a corrupt download.
    let mut key = TC1_PUB[4..].to_vec();
    key[0..4].copy_from_slice(&0xdead_beefu32.to_be_bytes());
    assert_eq!(
        lms::PublicKey::parse(&key),
        Err(Error::UnsupportedParameterSet)
    );

    let mut key = TC1_PUB[4..].to_vec();
    key[4..8].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        lms::PublicKey::parse(&key),
        Err(Error::UnsupportedParameterSet)
    );
}

#[test]
fn hss_level_count_must_agree_between_key_and_signature() {
    // Dropping a level from the chain must not let the signature be
    // reinterpreted under a shallower key.
    let mut public_key = TC1_PUB.to_vec();
    public_key[0..4].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        hss::verify(&public_key, TC1_MSG, TC1_SIG),
        Err(Error::LevelMismatch)
    );

    let mut signature = TC1_SIG.to_vec();
    signature[0..4].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        hss::verify(TC1_PUB, TC1_MSG, &signature),
        Err(Error::LevelMismatch)
    );

    // Zero levels and more than the RFC's maximum of 8 are both invalid.
    let mut public_key = TC1_PUB.to_vec();
    public_key[0..4].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(hss::levels(&public_key), Err(Error::LevelMismatch));

    public_key[0..4].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(hss::levels(&public_key), Err(Error::LevelMismatch));

    public_key[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(hss::levels(&public_key), Err(Error::LevelMismatch));
}

#[test]
fn parsed_keys_expose_the_parameters_the_vectors_declare() {
    let top = lms::PublicKey::parse(&TC1_PUB[4..]).expect("parses");
    assert_eq!(top.lms_params().typecode(), 5);
    assert_eq!(top.lms_params().h(), 5);
    assert_eq!(top.lms_params().m(), 32);
    assert_eq!(top.lms_params().leaf_count(), 32);
    assert_eq!(top.lmots_params().typecode(), 4);
    assert_eq!(top.lmots_params().p(), 34);
    assert_eq!(top.lmots_params().max_digit(), 255);
    assert_eq!(top.lmots_params().digits_per_hash(), 32);
    assert_eq!(top.signature_len(), 1292);
    assert_eq!(top.as_bytes().len(), 56);
    assert_eq!(top.key_id().expect("I present").len(), 16);
    assert_eq!(top.root().expect("root present").len(), 32);

    // I and K as printed in RFC 8554 Appendix F, Test Case 1 Public Key.
    assert_eq!(
        hex::encode(top.key_id().expect("I present")),
        "61a5d57d37f5e46bfb7520806b07a1b8"
    );
    assert_eq!(
        hex::encode(top.root().expect("root present")),
        "50650e3b31fe4a773ea29a07f09cf2ea30e579f0df58ef8e298da0434cb2b878"
    );
}

#[test]
fn ml_dsa_is_absent_unless_compiled_in() {
    // Honest reporting of a build-time choice: "this device cannot check
    // ML-DSA" must be distinguishable from "this ML-DSA signature is bad".
    use pqverify::mldsa;
    assert_eq!(mldsa::is_available(), cfg!(feature = "mldsa"));
    if !mldsa::is_available() {
        assert_eq!(
            mldsa::verify_ml_dsa_44(&[0u8; 1312], b"", &[0u8; 2420]),
            Err(Error::NotCompiledIn)
        );
    }
}


// ---------------------------------------------------------------------------
// Phase 1 audit follow-up: coverage the two official 2-level vectors miss
// ---------------------------------------------------------------------------

/// A one-level HSS key (`levels = 1`) is the documented small-device issuance,
/// but neither official vector is one level, so the `signed_keys == 0` path in
/// `hss::verify` (the per-level loop body never runs) had no positive coverage.
///
/// Build a valid one-level HSS from official data: in two-level TC1 the *child*
/// key signs the real message — that is exactly what `final_sig` is — so
/// `[levels=1] || child` with `[Nspk=0] || final_sig` is a complete, correct
/// one-level HSS over `TC1_MSG`. Nothing is invented.
#[test]
fn one_level_hss_built_from_official_data_verifies() {
    let (_top, _sig0, child, final_sig) = split_two_level(TC1_PUB, TC1_SIG);
    let mut pk = vec![0, 0, 0, 1];
    pk.extend_from_slice(&child);
    let mut sig = vec![0, 0, 0, 0];
    sig.extend_from_slice(&final_sig);
    assert_eq!(hss::verify(&pk, TC1_MSG, &sig), Ok(()));
}

/// The one-level positive test must not pass vacuously: a tampered signature
/// is rejected.
#[test]
fn one_level_hss_rejects_a_tampered_signature() {
    let (_top, _sig0, child, final_sig) = split_two_level(TC1_PUB, TC1_SIG);
    let mut pk = vec![0, 0, 0, 1];
    pk.extend_from_slice(&child);
    let mut sig = vec![0, 0, 0, 0];
    sig.extend_from_slice(&final_sig);
    let last = sig.len() - 1;
    sig[last] ^= 0x01;
    assert!(hss::verify(&pk, TC1_MSG, &sig).is_err());
}

/// Multi-level HSS (L >= 3) has no official vector and no signer here, so it
/// cannot be positively verified. But the per-level cursor-advance loop must
/// still reject a malformed >=3-level blob cleanly — an error, never a panic
/// (the no-panic contract) and never an accept. Assemble a structurally
/// plausible 3-level signature (Nspk = 2, so the loop runs twice) from official
/// fields and assert rejection.
#[test]
fn multi_level_hss_is_rejected_without_panicking() {
    let (top, sig0, child, final_sig) = split_two_level(TC1_PUB, TC1_SIG);
    let mut pk = vec![0, 0, 0, 3];
    pk.extend_from_slice(&top);
    let mut sig = vec![0, 0, 0, 2];
    sig.extend_from_slice(&sig0);
    sig.extend_from_slice(&child);
    sig.extend_from_slice(&sig0);
    sig.extend_from_slice(&child);
    sig.extend_from_slice(&final_sig);
    assert!(hss::verify(&pk, TC1_MSG, &sig).is_err());
}

/// Cross-scheme parse confusion: the LMS/HSS entry points must reject an
/// ML-DSA-44 public key (1312 bytes, whose leading four bytes are not an
/// LMS/HSS typecode) with an error, never `Ok` or a panic. The reverse
/// direction (ML-DSA rejecting an LMS key) lives in the feature-gated mldsa
/// tests.
#[test]
fn lms_and_hss_reject_an_ml_dsa_shaped_key() {
    let mldsa_pk = [0u8; 1312];
    let mldsa_sig = [0u8; 2420];
    assert!(hss::verify(&mldsa_pk, TC1_MSG, &mldsa_sig).is_err());
    assert!(lms::public_key_len(&mldsa_pk).is_err());
    assert!(lms::signature_len(&mldsa_sig).is_err());
}
