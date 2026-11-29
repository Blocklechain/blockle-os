//! ML-DSA wrapper tests — all three FIPS 204 tiers.
//!
//! Only compiled when at least one tier feature is on; with none of them on the
//! module under test is just [`pqverify::Error::NotCompiledIn`], which
//! `rfc8554.rs` already covers.
//!
//! ## What these tests are aimed at
//!
//! Mostly round-trip tests, not known-answer tests, and that is the right
//! scope. `pqverify` does not implement ML-DSA — `fips204` does, and `fips204`
//! ships its own FIPS 204 ACVP suite. What is actually at risk *in this crate*
//! is the wrapper: a wrong length check, a swapped message and context, an
//! inverted boolean, a tier dispatched to the wrong `fips204` module, a
//! `verify` that returns `Ok` for a signature `fips204` rejected. Signing with
//! `fips204` directly and verifying through `pqverify` is what catches those.
//! Re-testing ML-DSA itself would be testing someone else's crate.
//!
//! The one exception is [`chain_interop`], which *is* a known-answer test, with
//! the answer produced by the Blockle chain rather than by this workspace. See
//! its comment.

#![cfg(any(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
// Test code. The no-panic contract is a property of the library, not of a test
// harness, and a test that cannot assert is not a test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use pqverify::mldsa::{self, PublicKey, Tier};
use pqverify::Error;

// ------------------------------------------------------------------ table

// These assert the transcribed FIPS 204 Table 1 values. `src/mldsa/mod.rs` also
// const-asserts them against `fips204`'s constants, so between the two there is
// no way for the table to drift silently: one check is against the standard as
// written here, the other against the implementation that does the work.

#[test]
fn the_tier_table_matches_fips_204_table_1() {
    assert_eq!(Tier::MlDsa44.public_key_len(), 1312);
    assert_eq!(Tier::MlDsa44.signature_len(), 2420);
    assert_eq!(Tier::MlDsa44.nist_category(), 2);
    assert_eq!(Tier::MlDsa44.dimensions(), (4, 4));

    assert_eq!(Tier::MlDsa65.public_key_len(), 1952);
    assert_eq!(Tier::MlDsa65.signature_len(), 3309);
    assert_eq!(Tier::MlDsa65.nist_category(), 3);
    assert_eq!(Tier::MlDsa65.dimensions(), (6, 5));

    assert_eq!(Tier::MlDsa87.public_key_len(), 2592);
    assert_eq!(Tier::MlDsa87.signature_len(), 4627);
    assert_eq!(Tier::MlDsa87.nist_category(), 5);
    assert_eq!(Tier::MlDsa87.dimensions(), (8, 7));
}

#[test]
fn tiers_are_ordered_by_strength() {
    // A policy of "at least this tier" is written as a comparison, so the
    // ordering has to be the strength ordering and not declaration order that
    // happens to agree with it today.
    assert!(Tier::MlDsa44 < Tier::MlDsa65);
    assert!(Tier::MlDsa65 < Tier::MlDsa87);
    for tier in Tier::ALL {
        assert!(Tier::ALL.iter().filter(|t| **t == tier).count() == 1);
    }
}

#[test]
fn the_three_lengths_are_distinct_so_inference_is_unambiguous() {
    // `PublicKey::parse` and `Tier::from_*_len` depend on this. If two tiers
    // ever shared a length, inference would have to go away rather than pick
    // one.
    let mut pk_lens: Vec<usize> = Tier::ALL.iter().map(|t| t.public_key_len()).collect();
    let mut sig_lens: Vec<usize> = Tier::ALL.iter().map(|t| t.signature_len()).collect();
    pk_lens.sort_unstable();
    sig_lens.sort_unstable();
    pk_lens.dedup();
    sig_lens.dedup();
    assert_eq!(pk_lens.len(), 3);
    assert_eq!(sig_lens.len(), 3);

    for tier in Tier::ALL {
        assert_eq!(Tier::from_public_key_len(tier.public_key_len()), Ok(tier));
        assert_eq!(Tier::from_signature_len(tier.signature_len()), Ok(tier));
    }
}

#[test]
fn an_unknown_length_is_an_unsupported_parameter_set_not_an_encoding_error() {
    // The distinction is operational: meeting a key from a parameter set this
    // build does not know is a different problem from meeting a truncated one.
    assert_eq!(
        Tier::from_public_key_len(1311),
        Err(Error::UnsupportedParameterSet)
    );
    assert_eq!(
        Tier::from_public_key_len(0),
        Err(Error::UnsupportedParameterSet)
    );
    assert_eq!(
        Tier::from_signature_len(2419),
        Err(Error::UnsupportedParameterSet)
    );
}

#[test]
fn the_expanded_matrix_size_is_the_documented_structural_figure() {
    // Not a measurement — it is k * ell * 256 * 4, the size of the `[[T; L]; K]`
    // local `fips204` builds in `verify_internal`. It is asserted so that the
    // number quoted in the module docs and the number the code reports cannot
    // disagree.
    assert_eq!(Tier::MlDsa44.expanded_matrix_bytes(), 4 * 4 * 1024);
    assert_eq!(Tier::MlDsa65.expanded_matrix_bytes(), 6 * 5 * 1024);
    assert_eq!(Tier::MlDsa87.expanded_matrix_bytes(), 8 * 7 * 1024);
}

#[test]
fn availability_is_reported_consistently() {
    assert!(mldsa::is_available());
    let strongest = mldsa::strongest_compiled_in().expect("at least one tier is on");
    assert!(strongest.is_compiled_in());
    for tier in Tier::ALL {
        if tier.is_compiled_in() {
            assert!(
                tier <= strongest,
                "{tier} is on but {strongest} is stronger"
            );
        }
    }
}

#[test]
fn the_max_context_length_is_the_one_byte_the_format_allows() {
    assert_eq!(mldsa::MAX_CONTEXT_LEN, 255);
}

// ---------------------------------------------------------- per-tier suite

/// The whole wrapper suite, instantiated once per tier.
///
/// A macro because the point is that *every* tier gets *every* check. Three
/// hand-written copies is three chances for ML-DSA-87 to be missing the test
/// that would have caught a dispatch mistake, and a dispatch mistake is exactly
/// what a three-way `match` invites.
macro_rules! tier_suite {
    ($mod_name:ident, $feature:literal, $fips:ident, $tier:expr, $verify:ident, $verify_ctx:ident) => {
        #[cfg(feature = $feature)]
        mod $mod_name {
            use super::*;
            use fips204::traits::{SerDes, Signer};
            use fips204::$fips as fips_tier;

            const TIER: Tier = $tier;
            const MESSAGE: &[u8] = b"BlockleOS phase 1: pqverify";

            /// A keypair plus a signature over `message` with `context`, made
            /// with `fips204` directly. Signing is a test fixture — `pqverify`
            /// has no signing code and no RNG, and this does not change that.
            fn signed(message: &[u8], context: &[u8]) -> (Vec<u8>, Vec<u8>) {
                let (public_key, secret_key) = fips_tier::try_keygen().expect("keygen");
                let signature = secret_key.try_sign(message, context).expect("sign");
                (public_key.into_bytes().to_vec(), signature.to_vec())
            }

            #[test]
            fn the_tier_is_compiled_in() {
                assert!(TIER.is_compiled_in());
            }

            #[test]
            fn lengths_agree_with_fips204() {
                assert_eq!(TIER.public_key_len(), fips_tier::PK_LEN);
                assert_eq!(TIER.signature_len(), fips_tier::SIG_LEN);
            }

            #[test]
            fn a_valid_signature_verifies() {
                let (public_key, signature) = signed(MESSAGE, &[]);
                assert_eq!(public_key.len(), TIER.public_key_len());
                assert_eq!(signature.len(), TIER.signature_len());

                // Both call styles: the parsed-key form that mirrors `lms`, and
                // the per-tier free function.
                let key = PublicKey::parse_as(TIER, &public_key).expect("parse");
                assert_eq!(key.tier(), TIER);
                assert_eq!(key.signature_len(), TIER.signature_len());
                assert_eq!(key.as_bytes(), &public_key[..]);
                assert_eq!(mldsa::verify(&key, MESSAGE, &signature), Ok(()));
                assert_eq!(mldsa::$verify(&public_key, MESSAGE, &signature), Ok(()));
            }

            #[test]
            fn the_tier_can_be_inferred_from_the_key_length() {
                let (public_key, signature) = signed(MESSAGE, &[]);
                let key = PublicKey::parse(&public_key).expect("parse");
                assert_eq!(key.tier(), TIER);
                assert_eq!(mldsa::verify(&key, MESSAGE, &signature), Ok(()));
            }

            #[test]
            fn a_tampered_message_is_rejected() {
                let (public_key, signature) = signed(MESSAGE, &[]);
                let mut tampered = MESSAGE.to_vec();
                tampered[0] ^= 0x01;
                assert_eq!(
                    mldsa::$verify(&public_key, &tampered, &signature),
                    Err(Error::InvalidSignature)
                );
            }

            #[test]
            fn a_tampered_signature_is_rejected() {
                let (public_key, signature) = signed(MESSAGE, &[]);
                // Three places, because the signature has three structurally
                // different regions (c_tilde, z, h) and a decode bug can be
                // local to one of them.
                for offset in [0, signature.len() / 2, signature.len() - 1] {
                    let mut bad = signature.clone();
                    bad[offset] ^= 0x01;
                    assert_eq!(
                        mldsa::$verify(&public_key, MESSAGE, &bad),
                        Err(Error::InvalidSignature),
                        "flipping a bit at offset {offset} was accepted"
                    );
                }
            }

            #[test]
            fn the_wrong_public_key_is_rejected() {
                let (_, signature) = signed(MESSAGE, &[]);
                let (other_key, _) = signed(MESSAGE, &[]);
                assert_eq!(
                    mldsa::$verify(&other_key, MESSAGE, &signature),
                    Err(Error::InvalidSignature)
                );
            }

            #[test]
            fn structured_garbage_of_the_right_length_is_rejected_without_panicking() {
                // `pqverify`'s no-panic lints do not reach into `fips204`, so
                // feed it inputs that are the right *shape* and wrong in every
                // other way, and require a clean `Err`. Not a proof — see the
                // "no-panic contract stops at the crate boundary" note in the
                // module docs — but it is the part that can be tested.
                let (public_key, signature) = signed(MESSAGE, &[]);
                let patterns: [u8; 3] = [0x00, 0xff, 0xaa];
                for fill in patterns {
                    let junk_sig = vec![fill; TIER.signature_len()];
                    assert!(mldsa::$verify(&public_key, MESSAGE, &junk_sig).is_err());

                    let junk_key = vec![fill; TIER.public_key_len()];
                    assert!(mldsa::$verify(&junk_key, MESSAGE, &signature).is_err());
                    assert!(mldsa::$verify(&junk_key, MESSAGE, &junk_sig).is_err());
                }

                // And a signature that is a valid one with its halves swapped,
                // which keeps the length and destroys the structure.
                let mut swapped = signature.clone();
                let half = swapped.len() / 2;
                swapped.rotate_left(half);
                assert!(mldsa::$verify(&public_key, MESSAGE, &swapped).is_err());
            }

            #[test]
            fn wrong_lengths_are_an_encoding_error_not_an_invalid_signature() {
                // A truncated download should not look like an attack, and an
                // attack should not look like a truncated download.
                let (public_key, signature) = signed(MESSAGE, &[]);

                assert_eq!(
                    mldsa::$verify(&public_key[..100], MESSAGE, &signature),
                    Err(Error::BadEncoding)
                );
                assert_eq!(
                    mldsa::$verify(&public_key, MESSAGE, &signature[..100]),
                    Err(Error::BadEncoding)
                );
                assert_eq!(
                    mldsa::$verify(&[], MESSAGE, &signature),
                    Err(Error::BadEncoding)
                );

                // One byte too many is just as wrong as one too few.
                let mut long_key = public_key.clone();
                long_key.push(0);
                assert_eq!(
                    mldsa::$verify(&long_key, MESSAGE, &signature),
                    Err(Error::BadEncoding)
                );
                let mut long_sig = signature.clone();
                long_sig.push(0);
                assert_eq!(
                    mldsa::$verify(&public_key, MESSAGE, &long_sig),
                    Err(Error::BadEncoding)
                );

                // Same through the parsed-key path.
                assert_eq!(
                    PublicKey::parse_as(TIER, &public_key[..100]).unwrap_err(),
                    Error::BadEncoding
                );
                assert_eq!(
                    PublicKey::parse_as(TIER, &long_key).unwrap_err(),
                    Error::BadEncoding
                );
            }

            #[test]
            fn the_context_string_is_bound_into_the_signature() {
                // Catches the wrapper passing the message where the context
                // belongs, or silently dropping the context — either of which
                // would make two different domains verify against each other.
                let (public_key, signature) = signed(MESSAGE, b"domain-a");
                let key = PublicKey::parse_as(TIER, &public_key).expect("parse");

                assert_eq!(
                    mldsa::verify_with_context(&key, MESSAGE, &signature, b"domain-a"),
                    Ok(())
                );
                assert_eq!(
                    mldsa::verify_with_context(&key, MESSAGE, &signature, b"domain-b"),
                    Err(Error::InvalidSignature)
                );
                assert_eq!(
                    mldsa::$verify_ctx(&public_key, MESSAGE, &signature, b"domain-a"),
                    Ok(())
                );
                // The empty-context convenience wrapper must not accept a
                // domain-bound signature.
                assert_eq!(
                    mldsa::verify(&key, MESSAGE, &signature),
                    Err(Error::InvalidSignature)
                );
                assert_eq!(
                    mldsa::$verify(&public_key, MESSAGE, &signature),
                    Err(Error::InvalidSignature)
                );
            }

            #[test]
            fn a_255_byte_context_is_accepted_and_256_is_a_configuration_error() {
                // 255 is the longest FIPS 204 allows. `fips204` reports 256 by
                // returning false, which would reach a caller as
                // `InvalidSignature` and read as a bad image; the wrapper turns
                // it into `BadEncoding` instead, because the operator response
                // is different.
                let context = vec![0x5au8; mldsa::MAX_CONTEXT_LEN];
                let (public_key, signature) = signed(MESSAGE, &context);
                let key = PublicKey::parse_as(TIER, &public_key).expect("parse");

                assert_eq!(
                    mldsa::verify_with_context(&key, MESSAGE, &signature, &context),
                    Ok(())
                );

                let too_long = vec![0x5au8; mldsa::MAX_CONTEXT_LEN + 1];
                assert_eq!(
                    mldsa::verify_with_context(&key, MESSAGE, &signature, &too_long),
                    Err(Error::BadEncoding)
                );
            }

            #[test]
            fn an_empty_message_is_verifiable() {
                let (public_key, signature) = signed(b"", &[]);
                assert_eq!(mldsa::$verify(&public_key, b"", &signature), Ok(()));
                assert_eq!(
                    mldsa::$verify(&public_key, b"x", &signature),
                    Err(Error::InvalidSignature)
                );
            }

            #[test]
            fn a_long_message_is_verifiable() {
                // There is no chunked ML-DSA path, so the only thing to check is
                // that a message much larger than any internal buffer still
                // round-trips.
                let message: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
                let (public_key, signature) = signed(&message, &[]);
                assert_eq!(mldsa::$verify(&public_key, &message, &signature), Ok(()));

                let mut tampered = message.clone();
                let last = tampered.len() - 1;
                tampered[last] ^= 0x01;
                assert_eq!(
                    mldsa::$verify(&public_key, &tampered, &signature),
                    Err(Error::InvalidSignature)
                );
            }

            #[test]
            fn runtime_tier_selection_agrees_with_the_free_function() {
                let (public_key, signature) = signed(MESSAGE, b"ctx");
                assert_eq!(
                    mldsa::verify_tier_with_context(TIER, &public_key, MESSAGE, &signature, b"ctx"),
                    Ok(())
                );
            }
        }
    };
}

tier_suite!(
    tier44,
    "mldsa-44",
    ml_dsa_44,
    Tier::MlDsa44,
    verify_ml_dsa_44,
    verify_ml_dsa_44_with_context
);
tier_suite!(
    tier65,
    "mldsa-65",
    ml_dsa_65,
    Tier::MlDsa65,
    verify_ml_dsa_65,
    verify_ml_dsa_65_with_context
);
tier_suite!(
    tier87,
    "mldsa-87",
    ml_dsa_87,
    Tier::MlDsa87,
    verify_ml_dsa_87,
    verify_ml_dsa_87_with_context
);

// ------------------------------------------------------ cross-tier confusion

/// A key from one tier must never verify a signature from another.
///
/// This is the test that justifies the three-way dispatch existing at all. If
/// `Tier::MlDsa87` were wired to `fips204::ml_dsa_65`, every test inside
/// `tier87` above would still pass — the fixture would sign with 65 and the
/// wrapper would verify with 65 — and only a length check or a cross-tier
/// comparison would notice. The lengths differ per tier, so the mix-up surfaces
/// as `BadEncoding`, which is the honest answer: the input is not the shape this
/// key's parameter set requires.
#[test]
fn a_key_from_one_tier_never_verifies_another_tiers_signature() {
    #[allow(unused_mut)]
    let mut fixtures: Vec<(Tier, Vec<u8>, Vec<u8>)> = Vec::new();
    let message = b"cross-tier".as_slice();

    #[cfg(feature = "mldsa-44")]
    {
        use fips204::traits::{SerDes, Signer};
        let (pk, sk) = fips204::ml_dsa_44::try_keygen().expect("keygen");
        let sig = sk.try_sign(message, &[]).expect("sign");
        fixtures.push((Tier::MlDsa44, pk.into_bytes().to_vec(), sig.to_vec()));
    }
    #[cfg(feature = "mldsa-65")]
    {
        use fips204::traits::{SerDes, Signer};
        let (pk, sk) = fips204::ml_dsa_65::try_keygen().expect("keygen");
        let sig = sk.try_sign(message, &[]).expect("sign");
        fixtures.push((Tier::MlDsa65, pk.into_bytes().to_vec(), sig.to_vec()));
    }
    #[cfg(feature = "mldsa-87")]
    {
        use fips204::traits::{SerDes, Signer};
        let (pk, sk) = fips204::ml_dsa_87::try_keygen().expect("keygen");
        let sig = sk.try_sign(message, &[]).expect("sign");
        fixtures.push((Tier::MlDsa87, pk.into_bytes().to_vec(), sig.to_vec()));
    }

    for (key_tier, public_key, _) in &fixtures {
        for (sig_tier, _, signature) in &fixtures {
            let key = PublicKey::parse_as(*key_tier, public_key).expect("parse");
            let result = mldsa::verify(&key, message, signature);
            if key_tier == sig_tier {
                assert_eq!(result, Ok(()), "{key_tier} rejected its own signature");
            } else {
                assert_eq!(
                    result,
                    Err(Error::BadEncoding),
                    "{key_tier} key accepted a {sig_tier} signature"
                );
            }
        }
    }

    // And a key blob of the wrong tier must not be parseable *as* another tier,
    // which is the check that makes `parse_as` a policy gate rather than a
    // formality.
    for (key_tier, public_key, _) in &fixtures {
        for other in Tier::ALL {
            if other == *key_tier {
                continue;
            }
            assert_eq!(
                PublicKey::parse_as(other, public_key).unwrap_err(),
                if other.is_compiled_in() {
                    Error::BadEncoding
                } else {
                    Error::NotCompiledIn
                },
                "a {key_tier} key parsed as {other}"
            );
        }
    }
}

#[test]
fn a_tier_that_was_not_compiled_in_says_so() {
    // The error has to be distinguishable from a bad signature: "this device
    // cannot check that" and "that signature is invalid" want different
    // responses from whoever is holding the device.
    let message = b"absent tier";
    for tier in Tier::ALL {
        if tier.is_compiled_in() {
            continue;
        }
        let public_key = vec![0u8; tier.public_key_len()];
        let signature = vec![0u8; tier.signature_len()];
        assert_eq!(
            PublicKey::parse_as(tier, &public_key).unwrap_err(),
            Error::NotCompiledIn
        );
        assert_eq!(
            PublicKey::parse(&public_key).unwrap_err(),
            Error::NotCompiledIn
        );
        assert_eq!(
            mldsa::verify_tier_with_context(tier, &public_key, message, &signature, &[]),
            Err(Error::NotCompiledIn)
        );
    }
}

// --------------------------------------------------------- chain interop

/// A signature produced by the Blockle chain, verified here.
///
/// This is the one known-answer test in the file, and the interoperability
/// claim rests on it. The bytes below were **not** produced by this workspace.
/// They came out of `chain/crates/core/src/keys.rs` — `Keypair::derive(&[0u8;
/// 32], 0)` then `Keypair::sign` — which is the chain's own code path for
/// authorising a transparent spend, and the public key is the one whose address
/// the chain's own golden-vector test pins:
///
/// ```text
/// block1hjz4mvslywly4ma2s9xs6zhpkv60lv2agsa52s4xya5etxrqa2jq3ppzq2
/// ```
///
/// Regenerate with a throwaway binary that path-depends on `blockle-core`:
///
/// ```ignore
/// let kp = blockle_core::keys::Keypair::derive(&[0u8; 32], 0);
/// let sig = kp.sign(MESSAGE);
/// println!("{}\n{}", hex::encode(kp.public_bytes()), hex::encode(&sig));
/// ```
///
/// ML-DSA signing is randomised, so a regenerated signature will differ byte
/// for byte and still be valid. The vector is pinned anyway: a fixed vector
/// fails deterministically in CI, and the thing being pinned is that the
/// *format and the context string* still interoperate, not that one particular
/// nonce was used.
///
/// What a failure here means, in order of likelihood: the chain changed
/// `SIG_CONTEXT` away from [`mldsa::CHAIN_TX_CONTEXT`]; the chain moved to a
/// different ML-DSA tier; `fips204` made a breaking encoding change between the
/// two workspaces' versions. None of those are "update the expected value" —
/// each is a compatibility decision someone has to make deliberately.
#[cfg(feature = "mldsa-44")]
mod chain_interop {
    use super::*;

    const CHAIN_MESSAGE: &[u8] = b"BlockleOS pqverify <- chain ML-DSA-44 interop vector v1";
    const CHAIN_PUBLIC_KEY_HEX: &str = concat!(
        "22750a1458d63537c1cc51bc7bac32a24740ac31dbe31484326a23ec56757a03224bf54e9f51",
        "ddc1ae2e76f4bd3c086b710ab00df90944303332b76c01be4f58ac861dcef19ac7fe6de4f6e9",
        "40a5d0ef7a96ee0ce8e69255499452d14983e7ed49228a231af6db1e53a14e71efd4cc33ad70",
        "af0ee388539da7ab580950357fcbb792d060d333544f2081ccb7429ed8c3dad191f470d9b113",
        "506c1d43a8bd9aa8d933c9a42c5ba51968b75837912d8e955bea477a881d625907d397e143d7",
        "91e93cef837d7d475ff8a1912424696ef724ea9b1711ccad042efacd1bbc204e17bd9339055c",
        "6d63619619ebb94b335671a8105d55b04c77c323937d083130c78b98a8f3277c132218a42be3",
        "51c3d5cf76c68865dee5362fb805108093797e845181318cefb0519fc91d2525e1d302ddc4eb",
        "223b7fc7fe27788a7017ed17c32ed9a8b83ce7f268838f504f4a3a9508697be5f4805571768c",
        "38d7dee9709a012ceddee76bcf825a824d1001f3e8717b659c8b532456bcd3514db3f65594a8",
        "3698fc0b6016fc2836f02e13275bc2a3307b2f6318e44b1d7fc0918e49f4a7c293206d048ecb",
        "0e28f8610d40f8d011f58a3b0b95a930de545c996240c27a1addf913649b6f9f0a9b5086b552",
        "370522a39736fe1fc70446afcd1c12d3a8e3f0ab52109a4f9a17f2d4202003da5bd540863d16",
        "7af494973f07ead6b5a481a986081fd8f863c6d4f64d9e84af3d0a37da138bf0365e779d6f5d",
        "45819f156ee198b7b1a46cf323059942db1baeb9f43776cbaa83f4425fdc75833536a85e11d4",
        "764eaff43ae7f1a71ef5906b8295a63396f7abb87f3c1042155ee399c97981425a2e617a321c",
        "4bf2267c2b11f70d7b26c64aad23a21381b7ba12aee05476ab359bacee88e0f4ab5feef68a02",
        "c5c4567a8ee60e41d158f0d39985745e729fc68946aeba19c92cb9c72cb14371e7490c4dc123",
        "d813548d7c98730bb8fc95e370df1bd69b49977e4d9d72f67b9217a8ccaf32331f62ab8c149b",
        "828de8f26715bc04bda1c0cf929fb988a0360fc3a2137f8193bbf04e8ae8fed90c239dab3dd7",
        "30a0d8e3ef7c58dfc8c381f33f586248e2bbbb1b7e9fd3de6700f01b453c98eb8efe909558e9",
        "92884e589f0df79ab82bcf28cd3b2d902bf6abec0e945f8207fe9849415b6d3563f639664196",
        "b86e4ecd9645070576c9226bd6ac27cbfc2d33f462fb445a78e7ce6d36dbac8ce7ae1cc962be",
        "8f72ae0bfaf28eb477df21997b37910226a2be8a60ed876972215cde624c48bf9af7c122f492",
        "397e47f00c4196fcc99f8ccb43fd86cfaa96b1077b557794d6c9482c32470ff7165016c2087d",
        "a6b54658a2d96ceb3f2d7daf0cf08b19efb8641b68e9f28c7d7772c75f36c3759fe447b3fe3b",
        "d3a88ba5d2574a8b8f220e2d3dc27c7fc72822f466b86b7c75ecd41cd58127540455b16e4b99",
        "5622facdfb2ef8b063b02706dadcb18829bc2cfcb4335ed9e34e39ea2b00fa66125c7b3a60a3",
        "80698e99c403b621435edac16b6dedf52f9aa80398c3332b89a1daa607479531c134afb794b2",
        "86a3042e8d68ac71382844db7a4023f6628fae59f3c5c9ce6dcb375c5dfbf5786129397ce676",
        "a1a097920052f5794caedd1ab297383af1ee9894644412cc25a90e4cf68f9cb98a6325f37cd3",
        "38059d5e3e3343bfe91f48e01dc8d4d4f08feba890133bd89077f3dfa2b3dc5e89d48e374150",
        "aab69a6cc3ad893e9009bd6f10665d262aebed0b9e097f8517ba6e40cdbd1b18b12b119b0a56",
        "45934aad0227d80a272aa5bb0c7e4954d486c008fb0e1d4bcea604f10fe99f1046b43b333e79",
        "bf318d5942c1beef220d825e28bee7f5bb1ab60a",
    );
    const CHAIN_SIGNATURE_HEX: &str = concat!(
        "549d07864c3e656728f2c02a6610ecedec09b3b94f9d0d97f620a135bbd911c3c240dd68f8d6",
        "35924c1e28ce575bcd847a68e9680fbfd1d8866293b4ac257fcf38203c6972a4c354d9e5de69",
        "b738405536561567491a9cfba87ad0212a4f269b1c053e747b796e64bf80c72913b9fa5db8a9",
        "2b969978658d669fdf1fb9813332cbe822b137414a86b5dd7e185650ca1cf2d6e7f096fdff6c",
        "3e3e3352ee30f102fcae7bb62d58eb7d58e79c5236454d023b02320c94f0d3b8a4f58c297b2e",
        "2dcc398afaa464b0f133f61e64d7a91ce226fe2f744587ebde898e1631e6cb158b9f45013a1b",
        "0ba808c6aabcaa6a4ee68c8235dee488a9d9885653612784cdbeebe064cc080f484b54a48f5c",
        "448b091fa7c26e7d0b5163c49ce5e3f38306eb7a0dd24fadc9975d43094cbcc13d66f84cfd5a",
        "3c8d53f4e69f0ba6d981e19fdc09facd0ab2f5241f351414fc909ac9d0836ed14a89c20cc337",
        "f37b0d64ad504f38d2f26ce703b6e68bf6deee365720611cbfab48fcf64d3eb2bbe019d57854",
        "cbc129f2a99a08214915feb37a1929084bbd724492906d5cfce5ac06ad50287105287fc6e8d8",
        "a3c2997f85a08aa71d71bb810508e92cba42d796697fcb06de5e7b84f337050f409f72cbade8",
        "a6096b1213ea39fc2ab4faf50e238ada69d2de9b0166d4b3229d6d18de6449ec925d47fc671c",
        "bedf971550cabfc020a588d0ef52301ee6a4b9dc8fba3d9705a157388bbdbed133191e21f82c",
        "6ed2875ea471a1641361b41cd0b69f83dc5d5566fa16665a621a5144ddff3b2f6ad5bc61f577",
        "e3b9b31001b92ed0bdc0ab1a24c748af10c0a44e87811d921185c94572dc43d40c74140c8864",
        "6f19c959c97438976266e5d507bcac6083fd75eba58c7b403e868b24c92450461cf37df5102b",
        "8a6d437675b6bb5ba4c6e1dce285e9e1c4451ed139759f3c0f5eae7f0327169e860be907f3b4",
        "0d8b33da173d6a67d8e9116aef630d83a7b845f5baf080589d689651a94361fbd6c5344dd934",
        "ee8ef5cf73e5da279c024345a1e140aca13b5df3a7ed8551eccd3c8a2b4cc3f676497c70708c",
        "b649ed1fcaff6dc87b814286fd1f3ba8848cebe170e796a44a80219a63a9629c6b3db5eb93b2",
        "23c5c0ef1d4b6dda175967b07f2ea37d5647d6fa9a46601a60d402eed7040ef24c1a82aa0d34",
        "c4878abb6cf3c18354dc8bdf6e3b74b1f679a66208c96690ddc57f7f5bad813979af286839cf",
        "dcf5beef34a909228febd3fb92e34c530d9561513f34c61242ed52adf2f71631608a59e82716",
        "a91fb111402adc32a5d1ab8682e4d0f203fb7836d686a1182b14bf76dd86918a7e37d52e6f62",
        "d09a63102871b5ec95003b1e8cfd136f66df233dafeab9641139bcec08c86a9ab19c2ef6df06",
        "07d02a9e2fde48f405c468015da6d61ac26c7d5c9ecf6cdb67027598c94c6bf540b7cd323638",
        "100020af6539952b0199593c5eea31395de9b77ea0a2f8ada188764577200c811635c6d683c7",
        "4b1005200c24a8e0919126ab9be9ced2d471dfe0813f1404b56fa0f28e444ab39693c5199f33",
        "5c8e88531aa9a60f339c3e293d062785f07d4f0d616612d4fa66a5d55b122901665edb3f1139",
        "9ff04d0a750513c5ca4450601f776d5826b0022e9d48a2d7e2da9a9d106853f1850d918023f0",
        "ef3756d8ea881cdb225155235ba525510175c9bc05d79c50e9acd5a7ce69b6ff313eedda0fbd",
        "8279baf172a58edabbcd4b87203a26b38754afe59de7a5a2e681d7a492fc30a3652edd997301",
        "33392dfb76ee6528c811fbcb43c659be99b5bc0faa683d5507538d20122543adb99595c62efa",
        "36d29b112a006caf9b593dc8f18fbe37efade521aaa8a616364cfdeb56824c10f14e0726c2d6",
        "166029a7dbea536d8dc157efc13a1920bb674025e144cbed5ee344119ad4485bf4b84aae8e1a",
        "3b61d2c6736cf672313bd38df1a08e0dbac190895e131a46913a6648a7d841fae278a3dde57e",
        "28158c38311a43c6f453fddf52e5477fea7fa7a24ed9802688640b3c4335e43b1994fa051c84",
        "3db8da5094cad8fde9da9f5bdb6607edc738beb2db3c80c1879e99c17c37be788211916adab4",
        "933a9644c4bcb5dd50d950da50a5c26dc7f441299306534bb7b963fd400d2f67d9c87b3e5ba5",
        "027cb83a2a8ada971f9a9684589ce4bdcd7952e3a4a1e0946590d20426da95d7671819c7d707",
        "6d7dd8c51e2dfc261c2c4334c4e78cdc70170fc95d1cf7741c3994eaf1a7307e9f272854b8f2",
        "953419babe5fc688b6e6a858e27609729f6ac349862270341eac5b2686c7dd1d5b7bb16423d6",
        "46eaa1c3f94c204305069db00750ee3d1f4302a91ebeb530ce4daa7682dc27cc397a5122c29e",
        "eace86e6b01690b2d9bfa04cd3cb2c97488cb1203dc953813d5bda6fa0a4cb04ea4d93c05c85",
        "3b65db5da58192fc6ff1a77bda0514768096a9f9e2b1a98980162d9f94183c1e1e717cf653ad",
        "602e7ac0ccf3dd153f589e46a1a5b8d0047e636275cb5d124387da4883dfc6bd0548d0903d12",
        "f3903cea10f8b0b62615afaf785a7667fb91dd38b8b4853ff67abbde5903a5cb3d831ee4e735",
        "2928a95d7f950435d689b9d5764fa77c9e1086b4fb0f5eaf83d3d0c564e1b65a0221134e0994",
        "ad002bd0105fea05233f895c31270b6a6131d6a33420f2ca2bfcfc267d1c73eeb299cd0e8ed0",
        "5f25ef85c5b05b793fd8cc02ef205a77c937056d4a497cc38cec452c297a0cfa6c036ea3c8a8",
        "a568d6c4d1dc1d657680b4cab6b409a27d72e19f0638378f20c6c148a04325fe551fa6d6151f",
        "0b8ae80204c5a79de3f81956169af1d052efd53158796c3657644d330f75a7210534062e47d3",
        "27c205bc3543f75bc34c79ebb478d9b56870a045b5aa037e6f92713c54fc4b7b2b4127d4888d",
        "9dfd53cab24315096d3e4e9b2aaf01a000638c39ae363d55366a7f924b44b742d8aec696df86",
        "eda008abdc1cca28157a901e6ac5fc32308aa208d7755216684882a61b10941d037571a25e50",
        "96b1390ff3fb6deb6acccc5e0f5487a225464bf119babe78db46a1483c18bf8b1701425aaf12",
        "c2192882888d4ca5a8506822467afcff2c83076cff1dd5693e268044ba2a67267d97d704606d",
        "e23de460d6cb66fe634ec59909707830912281240d9dc4f2a1b7efcfc21d30a583cd79569646",
        "d7159f52a2837f1dc74628bdb9ec702cc4dbd3497fdb2e38f46cb44f9cee84b96496da29c529",
        "f5bd33675ef0f29083c24d0756e90479064ba33ca1659a7734fac960e27fb054670842afe38a",
        "ad62b32335bb225c78a666af408abb3a43ab04152d323b3f4b50535477878892979da6b2bfcb",
        "d7d8e403202d3145556e6f767fc3d1dbe1f0f71222272a2f325790939cadc7cdff0001171e36",
        "4983879b9eabc2cecfdcdfeafd00000000000000000017273547",
    );

    fn vector() -> (Vec<u8>, Vec<u8>) {
        (
            hex::decode(CHAIN_PUBLIC_KEY_HEX).expect("public key hex"),
            hex::decode(CHAIN_SIGNATURE_HEX).expect("signature hex"),
        )
    }

    #[test]
    fn the_context_constant_matches_the_chains() {
        // Mirrors `SIG_CONTEXT` in chain/crates/core/src/keys.rs. If the chain
        // changes it, this is the assertion to come and argue with.
        assert_eq!(mldsa::CHAIN_TX_CONTEXT, b"BlklTxV1");
    }

    #[test]
    fn a_chain_produced_signature_verifies_here() {
        let (public_key, signature) = vector();
        assert_eq!(public_key.len(), Tier::MlDsa44.public_key_len());
        assert_eq!(signature.len(), Tier::MlDsa44.signature_len());

        // The tier is inferable, but name it: a device verifying a chain
        // artifact knows from policy that the chain is ML-DSA-44, and should not
        // let the blob tell it otherwise.
        let key = PublicKey::parse_as(Tier::MlDsa44, &public_key).expect("parse");
        assert_eq!(
            mldsa::verify_with_context(&key, CHAIN_MESSAGE, &signature, mldsa::CHAIN_TX_CONTEXT),
            Ok(()),
            "a signature produced by the Blockle chain did not verify through pqverify"
        );
    }

    #[test]
    fn the_chain_context_is_load_bearing() {
        // The same bytes must NOT verify without the chain's context. If they
        // did, the context string would be decorative and a signature over a
        // transaction would be reusable in another domain.
        let (public_key, signature) = vector();
        let key = PublicKey::parse_as(Tier::MlDsa44, &public_key).expect("parse");

        assert_eq!(
            mldsa::verify(&key, CHAIN_MESSAGE, &signature),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            mldsa::verify_with_context(&key, CHAIN_MESSAGE, &signature, b"BlklTxV2"),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn a_chain_signature_does_not_verify_over_a_different_message() {
        let (public_key, signature) = vector();
        let key = PublicKey::parse_as(Tier::MlDsa44, &public_key).expect("parse");
        let mut tampered = CHAIN_MESSAGE.to_vec();
        tampered[0] ^= 0x01;
        assert_eq!(
            mldsa::verify_with_context(&key, &tampered, &signature, mldsa::CHAIN_TX_CONTEXT),
            Err(Error::InvalidSignature)
        );
    }
}
