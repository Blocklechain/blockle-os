//! Host tests for the C ABI.
//!
//! These live in `src/` rather than `tests/` because the crate's `crate-type`
//! is `staticlib` and `cdylib` with no `rlib` — there is nothing for an
//! integration test to link against, which is correct (a Rust caller should
//! depend on `pqverify`, not on its C shim). `cargo test` builds the library
//! itself as a test binary, so unit tests reach the entry points directly.
//!
//! The C side is tested separately, from C, by `tests/abi_smoke.c`. Both halves
//! are needed: a Rust test cannot catch a wrong prototype in the header, and a
//! C test cannot poison a buffer mid-iteration to prove the chunk-retention
//! invariant.

// Test code may index and may `expect`: a panic in a test is a failed test,
// which is exactly what should happen. The crate-level denials exist to keep
// panicking constructs out of the shipped library, not out of its harness.
#![allow(
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic
)]

use core::ffi::{c_int, c_void};

use crate::{
    pqverify_abi_version, pqverify_has_mldsa, pqverify_hss_levels, pqverify_hss_verify,
    pqverify_hss_verify_streaming, pqverify_init, pqverify_lms_public_key_len,
    pqverify_lms_signature_len, pqverify_lms_verify, pqverify_lms_verify_streaming,
    pqverify_mldsa44_verify, pqverify_selftest, pqverify_stream_scratch_min, pqverify_strerror,
    PqvInitParams, PqvStatus, PQVERIFY_ABI_VERSION, PQV_HSS_PUBLIC_KEY_LEN, PQV_INIT_FLAG_SELFTEST,
    PQV_LMS_PUBLIC_KEY_LEN, PQV_STREAM_SCRATCH_MIN,
};

/// RFC 8554 Appendix F Test Case 1, two-level HSS. Provenance and digests are
/// in `testdata/README.md`.
const TC1_PUB: &[u8] = include_bytes!("../testdata/tc1_pub.bin");
const TC1_MSG: &[u8] = include_bytes!("../testdata/tc1_msg.bin");
const TC1_SIG: &[u8] = include_bytes!("../testdata/tc1_sig.bin");

/// The inner LMS signature inside the HSS signature: `Nspk(4) || sig[0]`, where
/// `sig[0]` signs `pub[1]`, which follows it. A genuine single-level LMS vector,
/// extracted from the official HSS one rather than invented.
const INNER_SIG_LEN: usize = 1292;

fn hss_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> c_int {
    unsafe {
        pqverify_hss_verify(
            pk.as_ptr(),
            pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    }
}

// -------------------------------------------------------------------------
// Handshake
// -------------------------------------------------------------------------

#[test]
fn abi_version_is_reported_and_matches_the_constant() {
    assert_eq!(pqverify_abi_version(), PQVERIFY_ABI_VERSION);
}

#[test]
fn init_with_null_means_defaults() {
    assert_eq!(
        unsafe { pqverify_init(core::ptr::null()) },
        PqvStatus::PqvOk.code()
    );
}

#[test]
fn init_accepts_a_matching_version_and_rejects_anything_else() {
    let good = PqvInitParams {
        abi_version: PQVERIFY_ABI_VERSION,
        flags: 0,
    };
    assert_eq!(
        unsafe { pqverify_init(&raw const good) },
        PqvStatus::PqvOk.code()
    );

    let old = PqvInitParams {
        abi_version: PQVERIFY_ABI_VERSION - 1,
        flags: 0,
    };
    assert_eq!(
        unsafe { pqverify_init(&raw const old) },
        PqvStatus::PqvAbiMismatch.code(),
        "a caller compiled against an older header must be told, not tolerated"
    );
}

#[test]
fn init_rejects_unknown_flags() {
    let params = PqvInitParams {
        abi_version: PQVERIFY_ABI_VERSION,
        flags: 0x8000_0000,
    };
    assert_eq!(
        unsafe { pqverify_init(&raw const params) },
        PqvStatus::PqvAbiMismatch.code(),
        "silently ignoring a flag means silently skipping what was asked for"
    );
}

#[test]
fn selftest_answers_according_to_the_feature() {
    let expected = if cfg!(feature = "selftest") {
        PqvStatus::PqvOk.code()
    } else {
        PqvStatus::PqvNotCompiledIn.code()
    };
    assert_eq!(pqverify_selftest(), expected);

    let params = PqvInitParams {
        abi_version: PQVERIFY_ABI_VERSION,
        flags: PQV_INIT_FLAG_SELFTEST,
    };
    assert_eq!(unsafe { pqverify_init(&raw const params) }, expected);
}

#[test]
fn has_mldsa_matches_the_feature() {
    // The authority is the core crate, not this crate's own `mldsa` flag.
    // `pqverify_has_mldsa()` answers "can this binary verify ML-DSA", and that
    // is a property of the linked `pqverify`. Cargo unifies features across a
    // workspace, so another member depending on `pqverify` with `mldsa` on
    // (`bench` does) compiles the scheme into the core while this crate's own
    // flag stays off. Asserting against `cfg!(feature = "mldsa")` here made the
    // test fail under `cargo test --workspace` but pass under
    // `cargo test -p pqverify-ffi`, which is a bug in the question, not in the
    // shim.
    assert_eq!(
        pqverify_has_mldsa(),
        c_int::from(pqverify::mldsa::is_available())
    );

    // This crate's feature is still pinned down: `mldsa = ["pqverify/mldsa"]`,
    // so turning it on must turn the core's on too.
    if cfg!(feature = "mldsa") {
        assert_eq!(
            pqverify_has_mldsa(),
            1,
            "this crate's `mldsa` feature forwards to the core's and must enable it"
        );
    }
}

#[test]
fn strerror_is_never_null_and_covers_every_code() {
    // Every defined code, plus two that are not defined.
    for code in -12..=1 {
        let ptr = pqverify_strerror(code);
        assert!(!ptr.is_null(), "strerror({code}) returned NULL");
        let text = unsafe { core::ffi::CStr::from_ptr(ptr) };
        let text = text.to_str().expect("strerror strings are ASCII");
        assert!(!text.is_empty());
        if (-10..=0).contains(&code) {
            assert_ne!(text, "unknown status", "code {code} should have a string");
        } else {
            assert_eq!(text, "unknown status", "code {code} is not defined");
        }
    }
}

#[test]
fn scratch_minimum_is_reported() {
    assert_eq!(pqverify_stream_scratch_min(), PQV_STREAM_SCRATCH_MIN);
}

// -------------------------------------------------------------------------
// One-shot verification
// -------------------------------------------------------------------------

#[test]
fn official_rfc8554_vector_verifies_through_the_c_abi() {
    assert_eq!(
        hss_verify(TC1_PUB, TC1_MSG, TC1_SIG),
        PqvStatus::PqvOk.code()
    );
}

#[test]
fn every_single_byte_of_the_message_matters() {
    // Not an exhaustive bit sweep — that lives in the core crate's tests. This
    // is the shim's version: confirm the message pointer is actually reaching
    // the hash, at every offset, rather than being dropped on the floor.
    let mut tampered = TC1_MSG.to_vec();
    for index in 0..tampered.len() {
        tampered[index] ^= 0x01;
        assert_eq!(
            hss_verify(TC1_PUB, &tampered, TC1_SIG),
            PqvStatus::PqvInvalidSignature.code(),
            "a flipped bit at offset {index} was accepted"
        );
        tampered[index] ^= 0x01;
    }
}

#[test]
fn null_with_a_length_is_an_error_and_not_a_crash() {
    assert_eq!(
        unsafe {
            pqverify_hss_verify(
                core::ptr::null(),
                PQV_HSS_PUBLIC_KEY_LEN,
                TC1_MSG.as_ptr(),
                TC1_MSG.len(),
                TC1_SIG.as_ptr(),
                TC1_SIG.len(),
            )
        },
        PqvStatus::PqvNullPointer.code()
    );
    assert_eq!(
        unsafe {
            pqverify_hss_verify(
                TC1_PUB.as_ptr(),
                TC1_PUB.len(),
                TC1_MSG.as_ptr(),
                TC1_MSG.len(),
                core::ptr::null(),
                TC1_SIG.len(),
            )
        },
        PqvStatus::PqvNullPointer.code()
    );
}

#[test]
fn null_with_a_zero_length_is_an_empty_message() {
    // An empty message is a legitimate thing to sign, so NULL/0 must mean
    // "empty" rather than "error". It will not verify against this signature,
    // but it must fail as an invalid signature and not as a null pointer.
    assert_eq!(
        unsafe {
            pqverify_hss_verify(
                TC1_PUB.as_ptr(),
                TC1_PUB.len(),
                core::ptr::null(),
                0,
                TC1_SIG.as_ptr(),
                TC1_SIG.len(),
            )
        },
        PqvStatus::PqvInvalidSignature.code()
    );
}

#[test]
fn truncated_and_extended_signatures_are_malformed() {
    assert_eq!(
        hss_verify(TC1_PUB, TC1_MSG, &TC1_SIG[..TC1_SIG.len() - 1]),
        PqvStatus::PqvBadEncoding.code()
    );
    let mut extended = TC1_SIG.to_vec();
    extended.push(0);
    assert_eq!(
        hss_verify(TC1_PUB, TC1_MSG, &extended),
        PqvStatus::PqvBadEncoding.code(),
        "trailing bytes would make the encoding malleable"
    );
}

#[test]
fn out_parameters_are_null_checked_before_being_written() {
    assert_eq!(
        unsafe {
            pqverify_lms_signature_len(
                TC1_PUB.as_ptr().add(4),
                PQV_LMS_PUBLIC_KEY_LEN,
                core::ptr::null_mut(),
            )
        },
        PqvStatus::PqvNullPointer.code()
    );
    assert_eq!(
        unsafe { pqverify_hss_levels(TC1_PUB.as_ptr(), TC1_PUB.len(), core::ptr::null_mut()) },
        PqvStatus::PqvNullPointer.code()
    );
    assert_eq!(
        unsafe {
            pqverify_lms_public_key_len(
                TC1_PUB.as_ptr().add(4),
                PQV_LMS_PUBLIC_KEY_LEN,
                core::ptr::null_mut(),
            )
        },
        PqvStatus::PqvNullPointer.code()
    );
}

#[test]
fn sizes_are_reported_before_a_verification_is_attempted() {
    let mut levels = 0u32;
    assert_eq!(
        unsafe { pqverify_hss_levels(TC1_PUB.as_ptr(), TC1_PUB.len(), &raw mut levels) },
        PqvStatus::PqvOk.code()
    );
    assert_eq!(levels, 2, "RFC 8554 Test Case 1 is a two-level HSS key");

    let inner_key = &TC1_PUB[4..];
    let mut key_len = 0usize;
    assert_eq!(
        unsafe {
            pqverify_lms_public_key_len(inner_key.as_ptr(), inner_key.len(), &raw mut key_len)
        },
        PqvStatus::PqvOk.code()
    );
    assert_eq!(key_len, PQV_LMS_PUBLIC_KEY_LEN);

    let mut sig_len = 0usize;
    assert_eq!(
        unsafe {
            pqverify_lms_signature_len(inner_key.as_ptr(), inner_key.len(), &raw mut sig_len)
        },
        PqvStatus::PqvOk.code()
    );
    assert_eq!(
        sig_len, INNER_SIG_LEN,
        "LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8 is 4 + 1124 + 4 + 5*32"
    );
}

#[test]
fn the_bare_lms_entry_point_verifies_the_inner_vector() {
    // sig[0] (the top tree's LMS signature) over pub[1] (the second-level LMS
    // public key), both lifted out of the HSS signature.
    let top_key = &TC1_PUB[4..];
    let inner_sig = &TC1_SIG[4..4 + INNER_SIG_LEN];
    let signed_key = &TC1_SIG[4 + INNER_SIG_LEN..4 + INNER_SIG_LEN + PQV_LMS_PUBLIC_KEY_LEN];

    assert_eq!(
        unsafe {
            pqverify_lms_verify(
                top_key.as_ptr(),
                top_key.len(),
                signed_key.as_ptr(),
                signed_key.len(),
                inner_sig.as_ptr(),
                inner_sig.len(),
            )
        },
        PqvStatus::PqvOk.code()
    );
}

#[test]
fn an_hss_key_handed_to_the_lms_entry_point_is_rejected() {
    // Offset 0 of an HSS key is the level count, so the LMS parser reads
    // 0x00000002 where it expects an LMS typecode — and 2 is not in the
    // RFC 8554 Table 2 registry. Reported as unsupported rather than
    // malformed, which is accurate: the length check never gets a turn.
    assert_eq!(
        unsafe {
            pqverify_lms_verify(
                TC1_PUB.as_ptr(),
                TC1_PUB.len(),
                TC1_MSG.as_ptr(),
                TC1_MSG.len(),
                TC1_SIG.as_ptr(),
                TC1_SIG.len(),
            )
        },
        PqvStatus::PqvUnsupportedParameterSet.code()
    );
}

#[test]
fn mldsa_says_not_compiled_in_when_it_is_not() {
    // Keyed off the core's actual state, not this crate's feature flag — see
    // `has_mldsa_matches_the_feature` for why those differ under workspace
    // feature unification.
    if pqverify::mldsa::is_available() {
        // With the feature on, a wrong-length key is a malformed input rather
        // than a missing scheme. The real ML-DSA vectors live in the core
        // crate's tests; this only confirms the shim is wired to the scheme.
        let key = [0u8; 8];
        let sig = [0u8; 8];
        assert_eq!(
            unsafe {
                pqverify_mldsa44_verify(
                    key.as_ptr(),
                    key.len(),
                    b"x".as_ptr(),
                    1,
                    sig.as_ptr(),
                    sig.len(),
                )
            },
            PqvStatus::PqvBadEncoding.code()
        );
    } else {
        let key = [0u8; crate::PQV_MLDSA44_PUBLIC_KEY_LEN];
        let sig = [0u8; crate::PQV_MLDSA44_SIGNATURE_LEN];
        assert_eq!(
            unsafe {
                pqverify_mldsa44_verify(
                    key.as_ptr(),
                    key.len(),
                    b"x".as_ptr(),
                    1,
                    sig.as_ptr(),
                    sig.len(),
                )
            },
            PqvStatus::PqvNotCompiledIn.code(),
            "a build without the scheme must say so, not report a bad signature"
        );
    }
}

// -------------------------------------------------------------------------
// Streaming and the scratch buffer
// -------------------------------------------------------------------------

/// Reader state for the streaming tests.
struct Reader {
    message: &'static [u8],
    offset: usize,
    /// Bytes to hand over per call, before the remaining-length clamp.
    step: usize,
    /// Calls made. Checked so a test cannot pass by never reading anything.
    calls: usize,
    /// Return this from the next call instead of data.
    fail_after: Option<usize>,
    /// Claim to have written more than the buffer holds (a contract violation
    /// the library must catch).
    lie_about_length: bool,
    /// After filling the buffer, scribble over the bytes handed out on the
    /// *previous* call. See `poisoning_the_buffer_between_chunks_changes_nothing`.
    poison_previous: bool,
    previous_len: usize,
}

impl Reader {
    fn new(message: &'static [u8], step: usize) -> Self {
        Self {
            message,
            offset: 0,
            step,
            calls: 0,
            fail_after: None,
            lie_about_length: false,
            poison_previous: false,
            previous_len: 0,
        }
    }
}

/// The C-callable reader. Deliberately written the way a flash driver would be.
unsafe extern "C" fn read_chunk(
    context: *mut c_void,
    dst: *mut u8,
    dst_cap: usize,
    out_len: *mut usize,
) -> c_int {
    let state = &mut *context.cast::<Reader>();

    if state.poison_previous && state.previous_len != 0 {
        // Overwrite the bytes the verifier was handed last time. If it kept the
        // slice instead of hashing it immediately, the digest changes and the
        // official vector stops verifying.
        core::ptr::write_bytes(dst, 0xA5, state.previous_len.min(dst_cap));
    }

    if let Some(after) = state.fail_after {
        if state.calls >= after {
            return -42;
        }
    }

    state.calls += 1;

    let remaining = state.message.len() - state.offset;
    let take = state.step.min(dst_cap).min(remaining);
    if take > 0 {
        core::ptr::copy_nonoverlapping(state.message.as_ptr().add(state.offset), dst, take);
        state.offset += take;
    }
    state.previous_len = take;

    *out_len = if state.lie_about_length {
        dst_cap + 1
    } else {
        take
    };
    0
}

fn verify_streamed(reader: &mut Reader, scratch: &mut [u8]) -> c_int {
    unsafe {
        pqverify_hss_verify_streaming(
            TC1_PUB.as_ptr(),
            TC1_PUB.len(),
            Some(read_chunk),
            core::ptr::from_mut(reader).cast::<c_void>(),
            scratch.as_mut_ptr(),
            scratch.len(),
            TC1_SIG.as_ptr(),
            TC1_SIG.len(),
        )
    }
}

#[test]
fn streaming_verifies_the_official_vector_at_every_chunk_size() {
    // 1 byte at a time up to larger than the whole message. Chunk boundaries
    // must not affect the result; that is the property a flash driver relies
    // on when its reads stop at page boundaries.
    for step in [1usize, 2, 3, 7, 31, 32, 33, 64, 161, 162, 163, 1024] {
        let mut scratch = [0u8; 512];
        let mut reader = Reader::new(TC1_MSG, step);
        assert_eq!(
            verify_streamed(&mut reader, &mut scratch),
            PqvStatus::PqvOk.code(),
            "chunk size {step} changed the answer"
        );
        assert!(reader.calls > 0, "the reader was never called");
    }
}

#[test]
fn poisoning_the_buffer_between_chunks_changes_nothing() {
    // This is the empirical check behind the soundness argument in stream.rs.
    // The reader scribbles 0xA5 over the bytes it handed out last time, before
    // producing the next chunk. The verifier must already have absorbed them
    // into its SHA-256 state; if it had retained the slice and hashed it later,
    // it would hash 0xA5 bytes and the official vector would fail.
    //
    // Small chunks matter here: at one byte per call the poisoning happens 162
    // times, so a retained reference anywhere in the message would be caught.
    for step in [1usize, 2, 5, 17, 64] {
        let mut scratch = [0u8; 64];
        let mut reader = Reader::new(TC1_MSG, step);
        reader.poison_previous = true;
        assert_eq!(
            verify_streamed(&mut reader, &mut scratch),
            PqvStatus::PqvOk.code(),
            "at chunk size {step}, poisoning a consumed chunk changed the answer, \
             which means the verifier retained it past the next read"
        );
    }
}

#[test]
fn a_streamed_message_and_a_contiguous_one_agree() {
    let mut scratch = [0u8; 128];
    let mut reader = Reader::new(TC1_MSG, 13);
    assert_eq!(
        verify_streamed(&mut reader, &mut scratch),
        hss_verify(TC1_PUB, TC1_MSG, TC1_SIG)
    );
}

#[test]
fn a_reader_failure_is_reported_as_io_and_not_as_a_bad_signature() {
    let mut scratch = [0u8; 64];
    let mut reader = Reader::new(TC1_MSG, 8);
    reader.fail_after = Some(3);
    assert_eq!(
        verify_streamed(&mut reader, &mut scratch),
        PqvStatus::PqvReaderFailed.code(),
        "a failing flash read must not look like a tampered image"
    );
}

#[test]
fn a_reader_that_overstates_what_it_wrote_is_caught() {
    let mut scratch = [0u8; 64];
    let mut reader = Reader::new(TC1_MSG, 8);
    reader.lie_about_length = true;
    assert_eq!(
        verify_streamed(&mut reader, &mut scratch),
        PqvStatus::PqvReaderFailed.code(),
        "trusting the count would mean hashing past the end of the caller's buffer"
    );
}

#[test]
fn a_short_message_streams_as_the_empty_message() {
    // A reader that immediately reports zero bytes is an empty message, which
    // must fail as an invalid signature rather than as a reader error.
    let mut scratch = [0u8; 32];
    let mut reader = Reader::new(&[], 16);
    assert_eq!(
        verify_streamed(&mut reader, &mut scratch),
        PqvStatus::PqvInvalidSignature.code()
    );
    assert_eq!(reader.calls, 1);
}

#[test]
fn scratch_below_the_minimum_is_rejected_before_anything_is_read() {
    let mut scratch = [0u8; PQV_STREAM_SCRATCH_MIN - 1];
    let mut reader = Reader::new(TC1_MSG, 8);
    assert_eq!(
        verify_streamed(&mut reader, &mut scratch),
        PqvStatus::PqvBufferTooSmall.code()
    );
    assert_eq!(
        reader.calls, 0,
        "nothing should be read before the size check"
    );
}

#[test]
fn exactly_the_minimum_scratch_works() {
    let mut scratch = [0u8; PQV_STREAM_SCRATCH_MIN];
    let mut reader = Reader::new(TC1_MSG, PQV_STREAM_SCRATCH_MIN);
    assert_eq!(
        verify_streamed(&mut reader, &mut scratch),
        PqvStatus::PqvOk.code()
    );
}

#[test]
fn a_null_reader_or_scratch_is_an_error() {
    let mut scratch = [0u8; 64];
    assert_eq!(
        unsafe {
            pqverify_hss_verify_streaming(
                TC1_PUB.as_ptr(),
                TC1_PUB.len(),
                None,
                core::ptr::null_mut(),
                scratch.as_mut_ptr(),
                scratch.len(),
                TC1_SIG.as_ptr(),
                TC1_SIG.len(),
            )
        },
        PqvStatus::PqvNullPointer.code()
    );
    let mut reader = Reader::new(TC1_MSG, 8);
    assert_eq!(
        unsafe {
            pqverify_hss_verify_streaming(
                TC1_PUB.as_ptr(),
                TC1_PUB.len(),
                Some(read_chunk),
                (&raw mut reader).cast::<c_void>(),
                core::ptr::null_mut(),
                64,
                TC1_SIG.as_ptr(),
                TC1_SIG.len(),
            )
        },
        PqvStatus::PqvNullPointer.code()
    );
}

#[test]
fn streaming_lms_matches_streaming_hss_on_the_inner_vector() {
    // The bare LMS streaming path, over the inner vector. The "message" here is
    // the second-level public key, so the reader streams 56 bytes.
    let top_key = &TC1_PUB[4..];
    let inner_sig = &TC1_SIG[4..4 + INNER_SIG_LEN];
    let signed_key = &TC1_SIG[4 + INNER_SIG_LEN..4 + INNER_SIG_LEN + PQV_LMS_PUBLIC_KEY_LEN];

    // `Reader` holds a `&'static [u8]`; TC1_SIG is a `&'static` include_bytes,
    // so a subslice of it is also 'static.
    let signed_key: &'static [u8] = signed_key;

    let mut scratch = [0u8; 32];
    let mut reader = Reader::new(signed_key, 9);
    let code = unsafe {
        pqverify_lms_verify_streaming(
            top_key.as_ptr(),
            top_key.len(),
            Some(read_chunk),
            (&raw mut reader).cast::<c_void>(),
            scratch.as_mut_ptr(),
            scratch.len(),
            inner_sig.as_ptr(),
            inner_sig.len(),
        )
    };
    assert_eq!(code, PqvStatus::PqvOk.code());
}

// -------------------------------------------------------------------------
// The checked-in vector copy
// -------------------------------------------------------------------------

#[test]
fn the_vector_copy_has_not_drifted() {
    // `testdata/` is a copy of `crates/pqverify/tests/vectors/`, kept so this
    // crate's build does not depend on another crate's test directory. A copy
    // is a drift risk, so assert the lengths and the RFC-stated facts that the
    // provenance notes record. The SHA-256 digests are checked by
    // `testdata/README.md`'s instructions and by the core crate's own tests;
    // this crate has no hash function of its own to check them with, which is
    // stated here rather than papered over.
    assert_eq!(TC1_PUB.len(), PQV_HSS_PUBLIC_KEY_LEN);
    assert_eq!(
        TC1_MSG.len(),
        162,
        "RFC 8554 TC1 message is the Tenth Amendment"
    );
    assert_eq!(
        TC1_SIG.len(),
        4 + INNER_SIG_LEN + PQV_LMS_PUBLIC_KEY_LEN + INNER_SIG_LEN,
        "Nspk + sig[0] + pub[1] + sig[1]"
    );
    // The strongest check available here: the vector verifies, which no
    // corrupted copy would.
    assert_eq!(
        hss_verify(TC1_PUB, TC1_MSG, TC1_SIG),
        PqvStatus::PqvOk.code()
    );
}
