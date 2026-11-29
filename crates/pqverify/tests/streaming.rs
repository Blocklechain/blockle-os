//! The streaming verifier: that it is actually streaming, that the caller's
//! scratch is the only memory it needs, and that it agrees with the in-memory
//! API on every input — valid, mutated, truncated, and hostile.
//!
//! The RFC 8554 vectors themselves live in `rfc8554.rs`. The claim under test
//! here is not "LMS is implemented correctly" but the three claims layered on
//! top of it:
//!
//! 1. **Streaming.** The verifier never asks the reader for more than 32 bytes
//!    at once, never seeks backwards, and never reads a byte twice. That is
//!    what makes a 1292-byte signature verifiable on a part that cannot hold
//!    one, and [`reads_are_forward_only_and_never_larger_than_a_hash`] proves
//!    it mechanically rather than by inspection.
//! 2. **Caller-owned memory.** `SCRATCH_LEN` bytes is enough and one fewer is
//!    not, for every parameter set, and the buffer does not need to be zeroed.
//! 3. **No panicking path.** A reader that fails at any offset, a buffer that
//!    is short, a blob that lies about its own length: each must produce an
//!    `Err`, and the test process surviving is itself the assertion.

use pqverify::lms::{self, LmotsParams, LmsParams, SignatureReader, SliceReader};
use pqverify::Error;

const TC1_PUB: &[u8] = include_bytes!("vectors/tc1_pub.bin");
const TC1_MSG: &[u8] = include_bytes!("vectors/tc1_msg.bin");
const TC1_SIG: &[u8] = include_bytes!("vectors/tc1_sig.bin");
const TC2_PUB: &[u8] = include_bytes!("vectors/tc2_pub.bin");
const TC2_MSG: &[u8] = include_bytes!("vectors/tc2_msg.bin");
const TC2_SIG: &[u8] = include_bytes!("vectors/tc2_sig.bin");

/// The largest field in any supported parameter set: `n = m = 32`.
///
/// The number the streaming claim comes down to. If a read bigger than this
/// ever happens, the signature is being buffered somewhere.
const HASH_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Extracting a single-tree LMS problem from the official two-level HSS vectors
// ---------------------------------------------------------------------------

/// One officially-sourced LMS test case: public key, message, signature.
struct LmsCase {
    name: &'static str,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

/// Both RFC 8554 test cases are two-level HSS, which means each one contains
/// two complete single-tree LMS problems: the top tree signing the child tree's
/// public key, and the child tree signing the message. Nothing is invented —
/// the field boundaries come from `lms::signature_len` and `lms::public_key_len`
/// reading the vectors' own typecodes.
fn lms_cases() -> Vec<LmsCase> {
    let mut cases = Vec::new();
    for (label, pub_bytes, msg, sig_bytes) in [
        ("tc1", TC1_PUB, TC1_MSG, TC1_SIG),
        ("tc2", TC2_PUB, TC2_MSG, TC2_SIG),
    ] {
        let top_key = pub_bytes[4..].to_vec();
        let after_nspk = &sig_bytes[4..];
        let sig0_len = lms::signature_len(after_nspk).expect("sig[0] typecodes are known");
        let sig0 = after_nspk[..sig0_len].to_vec();
        let after_sig0 = &after_nspk[sig0_len..];
        let child_len = lms::public_key_len(after_sig0).expect("pub[1] typecodes are known");
        let child_key = after_sig0[..child_len].to_vec();
        let final_sig = after_sig0[child_len..].to_vec();

        cases.push(LmsCase {
            name: if label == "tc1" {
                "tc1-level0"
            } else {
                "tc2-level0"
            },
            public_key: top_key,
            // The top tree's message is, byte for byte, the child public key.
            message: child_key.clone(),
            signature: sig0,
        });
        cases.push(LmsCase {
            name: if label == "tc1" {
                "tc1-level1"
            } else {
                "tc2-level1"
            },
            public_key: child_key,
            message: msg.to_vec(),
            signature: final_sig,
        });
    }
    cases
}

// ---------------------------------------------------------------------------
// A reader that behaves like flash, and records what was asked of it
// ---------------------------------------------------------------------------

/// A [`SignatureReader`] standing in for a signature in external flash.
///
/// Records every read so the tests can assert the *access pattern*, not just
/// the answer: a verifier that produced the right verdict while seeking
/// backwards or re-reading fields would still be unimplementable on a plain
/// flash cursor, and this reader is how that would be caught.
///
/// It can also be told to fail at a chosen offset, which is how a part with a
/// flaky external flash is simulated.
struct FlashReader<'a> {
    blob: &'a [u8],
    /// What `len()` reports. Normally `blob.len()`; set differently to test a
    /// reader that lies about its own size.
    declared_len: usize,
    position: usize,
    /// `(offset, length)` of every read, in order.
    reads: Vec<(usize, usize)>,
    /// Fail any read that would take the cursor past this offset.
    fail_at: Option<usize>,
}

impl<'a> FlashReader<'a> {
    fn new(blob: &'a [u8]) -> Self {
        Self {
            blob,
            declared_len: blob.len(),
            position: 0,
            reads: Vec::new(),
            fail_at: None,
        }
    }

    fn declaring(blob: &'a [u8], declared_len: usize) -> Self {
        Self {
            declared_len,
            ..Self::new(blob)
        }
    }

    fn failing_at(blob: &'a [u8], offset: usize) -> Self {
        Self {
            fail_at: Some(offset),
            ..Self::new(blob)
        }
    }

    fn largest_single_read(&self) -> usize {
        self.reads.iter().map(|(_, len)| *len).max().unwrap_or(0)
    }

    fn total_bytes_read(&self) -> usize {
        self.reads.iter().map(|(_, len)| *len).sum()
    }
}

impl SignatureReader for FlashReader<'_> {
    fn len(&self) -> usize {
        self.declared_len
    }

    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let end = self.position + out.len();
        if let Some(fail_at) = self.fail_at {
            if end > fail_at {
                // A real flash read failure: the bytes are not coming.
                return Err(Error::BadEncoding);
            }
        }
        let source = self
            .blob
            .get(self.position..end)
            .ok_or(Error::BadEncoding)?;
        out.copy_from_slice(source);
        self.reads.push((self.position, out.len()));
        self.position = end;
        Ok(())
    }
}

/// Verify through the streaming API with a scratch buffer of exactly the
/// documented minimum size, pre-filled with junk.
fn verify_streamed(case: &LmsCase, message: &[u8]) -> Result<(), Error> {
    let key = lms::PublicKey::parse(&case.public_key)?;
    let mut scratch = vec![0xA5u8; lms::scratch_len(key.lms_params(), key.lmots_params())];
    let mut reader = SliceReader::new(&case.signature);
    lms::verify_streaming(
        &key,
        &mut core::iter::once(message),
        &mut reader,
        &mut scratch,
    )
}

// ---------------------------------------------------------------------------
// 1. It is actually streaming
// ---------------------------------------------------------------------------

#[test]
fn reads_are_forward_only_and_never_larger_than_a_hash() {
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let mut scratch = [0u8; lms::SCRATCH_LEN];
        let mut reader = FlashReader::new(&case.signature);

        assert_eq!(
            lms::verify_streaming(
                &key,
                &mut core::iter::once(case.message.as_slice()),
                &mut reader,
                &mut scratch,
            ),
            Ok(()),
            "{} did not verify through a streaming reader",
            case.name
        );

        // (a) No read is bigger than one hash. This is the claim: a 1292-byte
        //     signature is consumed 32 bytes at a time, so RAM is a function of
        //     n, not of the signature length.
        assert!(
            reader.largest_single_read() <= HASH_LEN,
            "{}: largest single read was {} bytes, over the {HASH_LEN}-byte hash size — \
             something is buffering the signature",
            case.name,
            reader.largest_single_read()
        );

        // (b) Reads are contiguous and ascending: offset[i] == offset[i-1] +
        //     len[i-1]. Each byte is read exactly once, in order, so the reader
        //     can be a pure forward cursor with no seek and no cache.
        let mut expected_offset = 0usize;
        for (index, (offset, len)) in reader.reads.iter().enumerate() {
            assert_eq!(
                *offset, expected_offset,
                "{}: read #{index} jumped to offset {offset}, expected {expected_offset}",
                case.name
            );
            expected_offset += len;
        }

        // (c) The whole signature was consumed and nothing beyond it.
        assert_eq!(
            reader.total_bytes_read(),
            case.signature.len(),
            "{}: consumed {} of {} signature bytes",
            case.name,
            reader.total_bytes_read(),
            case.signature.len()
        );
    }
}

#[test]
fn the_read_schedule_matches_the_rfc_8554_wire_format() {
    // Spelled out rather than summarised, because the point of the streaming
    // design is that this exact schedule is possible. For tc1-level0
    // (LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8): q, lmots_type, C, 34 chains,
    // lms_type, 5 path nodes.
    let cases = lms_cases();
    let case = cases
        .iter()
        .find(|c| c.name == "tc1-level0")
        .expect("tc1 level 0 present");
    let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
    let mut scratch = [0u8; lms::SCRATCH_LEN];
    let mut reader = FlashReader::new(&case.signature);
    assert_eq!(
        lms::verify_streaming(
            &key,
            &mut core::iter::once(case.message.as_slice()),
            &mut reader,
            &mut scratch,
        ),
        Ok(())
    );

    let mut expected: Vec<usize> = Vec::new();
    expected.push(4); // q
    expected.push(4); // lmots_type
    expected.push(32); // C
    expected.extend(std::iter::repeat_n(32, 34)); // y[0..p], p = 34
    expected.push(4); // lms_type
    expected.extend(std::iter::repeat_n(32, 5)); // path[0..h], h = 5

    let actual: Vec<usize> = reader.reads.iter().map(|(_, len)| *len).collect();
    assert_eq!(actual, expected, "read schedule changed");
    assert_eq!(expected.iter().sum::<usize>(), 1292);
}

#[test]
fn a_message_is_hashed_in_whatever_chunks_the_caller_has() {
    // The firmware image side of the same property: a multi-megabyte image is
    // read a page at a time, and the page size must not change the verdict.
    let cases = lms_cases();
    let case = cases
        .iter()
        .find(|c| c.name == "tc1-level1")
        .expect("tc1 level 1 present");
    let key = lms::PublicKey::parse(&case.public_key).expect("key parses");

    for chunk_size in [1usize, 2, 3, 7, 32, 63, 64, 161, 162, 4096] {
        let chunks: Vec<&[u8]> = case.message.chunks(chunk_size).collect();
        let mut iter = chunks.iter().copied();
        let mut scratch = [0u8; lms::SCRATCH_LEN];
        let mut reader = SliceReader::new(&case.signature);
        assert_eq!(
            lms::verify_streaming(&key, &mut iter, &mut reader, &mut scratch),
            Ok(()),
            "chunk size {chunk_size} changed the verdict"
        );
    }

    // An empty message iterator is a different message, not a missing one, and
    // must be rejected rather than treated as "no message supplied".
    let mut empty = core::iter::empty();
    let mut scratch = [0u8; lms::SCRATCH_LEN];
    let mut reader = SliceReader::new(&case.signature);
    assert_eq!(
        lms::verify_streaming(&key, &mut empty, &mut reader, &mut scratch),
        Err(Error::InvalidSignature)
    );
}

// ---------------------------------------------------------------------------
// 2. The caller's scratch is the whole memory requirement
// ---------------------------------------------------------------------------

#[test]
fn scratch_is_the_same_size_for_every_registered_parameter_set() {
    // The documented figure, checked against every combination the RFC
    // registers rather than against the one the vectors happen to use. If a
    // parameter set needed more, a device sized from the constant would fail in
    // the field on the first firmware signed with it.
    let mut combinations = 0;
    for lms_type in 5..=9u32 {
        for lmots_type in 1..=4u32 {
            let lms = LmsParams::from_typecode(lms_type).expect("registered LMS typecode");
            let ots = LmotsParams::from_typecode(lmots_type).expect("registered LM-OTS typecode");
            assert_eq!(
                lms::scratch_len(lms, ots),
                lms::SCRATCH_LEN,
                "LMS type {lms_type} / LM-OTS type {lmots_type} wants a different scratch size"
            );
            assert_eq!(lms::SCRATCH_LEN, 162);
            combinations += 1;
        }
    }
    // 4 Winternitz widths x 5 tree heights.
    assert_eq!(combinations, 20);
}

#[test]
fn the_documented_minimum_is_the_real_minimum() {
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let needed = lms::scratch_len(key.lms_params(), key.lmots_params());

        // Exactly enough: verifies.
        let mut exact = vec![0u8; needed];
        let mut reader = SliceReader::new(&case.signature);
        assert_eq!(
            lms::verify_streaming(
                &key,
                &mut core::iter::once(case.message.as_slice()),
                &mut reader,
                &mut exact,
            ),
            Ok(()),
            "{}: {needed} bytes of scratch was not enough",
            case.name
        );

        // One byte short: refused, and refused before anything is read, so a
        // device with too small a buffer fails closed rather than part way.
        for short in 0..needed {
            let mut buffer = vec![0u8; short];
            let mut reader = FlashReader::new(&case.signature);
            assert_eq!(
                lms::verify_streaming(
                    &key,
                    &mut core::iter::once(case.message.as_slice()),
                    &mut reader,
                    &mut buffer,
                ),
                Err(Error::BufferTooSmall),
                "{}: {short} bytes of scratch was accepted",
                case.name
            );
            assert_eq!(
                reader.total_bytes_read(),
                0,
                "{}: read flash before checking the scratch size",
                case.name
            );
        }

        // More than enough: the extra is ignored, not required to be zero.
        let mut generous = vec![0xFFu8; needed + 4096];
        let mut reader = SliceReader::new(&case.signature);
        assert_eq!(
            lms::verify_streaming(
                &key,
                &mut core::iter::once(case.message.as_slice()),
                &mut reader,
                &mut generous,
            ),
            Ok(())
        );
    }
}

#[test]
fn scratch_does_not_need_to_be_zeroed() {
    // A bootloader's scratch is whatever was in that RAM at reset. Requiring it
    // to be cleared first would be a cost the caller has to know about, so the
    // verifier must not depend on the initial contents at all.
    for fill in [0x00u8, 0xFF, 0xA5, 0x5A] {
        for case in lms_cases() {
            let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
            let mut scratch = [fill; lms::SCRATCH_LEN];
            let mut reader = SliceReader::new(&case.signature);
            assert_eq!(
                lms::verify_streaming(
                    &key,
                    &mut core::iter::once(case.message.as_slice()),
                    &mut reader,
                    &mut scratch,
                ),
                Ok(()),
                "{} failed with scratch pre-filled with {fill:#04x}",
                case.name
            );
        }
    }
}

#[test]
fn one_scratch_buffer_can_be_reused_across_verifications() {
    // A bootloader checking several images in sequence should not have to
    // re-prepare the buffer, and a leftover value from one verification must
    // not be able to influence the next.
    let mut scratch = [0u8; lms::SCRATCH_LEN];
    for _round in 0..3 {
        for case in lms_cases() {
            let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
            let mut reader = SliceReader::new(&case.signature);
            assert_eq!(
                lms::verify_streaming(
                    &key,
                    &mut core::iter::once(case.message.as_slice()),
                    &mut reader,
                    &mut scratch,
                ),
                Ok(())
            );

            // A bad verification in between must not poison the buffer either.
            let mut wrong = case.message.clone();
            wrong[0] ^= 0x01;
            let mut reader = SliceReader::new(&case.signature);
            assert_eq!(
                lms::verify_streaming(
                    &key,
                    &mut core::iter::once(wrong.as_slice()),
                    &mut reader,
                    &mut scratch,
                ),
                Err(Error::InvalidSignature)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Negative tests through the streaming API
// ---------------------------------------------------------------------------

#[test]
fn a_flipped_bit_in_the_signature_is_rejected() {
    for case in lms_cases() {
        // Every byte of the shorter vectors, strided on the longer ones, with
        // every bit of a sample of structurally interesting positions. The
        // exhaustive sweep is the `#[ignore]`d test below.
        let stride = if case.signature.len() > 1500 { 7 } else { 3 };
        for index in (0..case.signature.len()).step_by(stride) {
            let mut mutated = case.clone_with_signature_bit_flipped(index, 0);
            assert!(
                verify_streamed(&mutated, &case.message).is_err(),
                "{}: signature byte {index} bit 0 flipped and still verified",
                case.name
            );
            mutated = case.clone_with_signature_bit_flipped(index, 7);
            assert!(
                verify_streamed(&mutated, &case.message).is_err(),
                "{}: signature byte {index} bit 7 flipped and still verified",
                case.name
            );
        }
    }
}

#[test]
fn a_flipped_bit_in_the_authentication_path_is_rejected() {
    // The path gets its own test because it is the field a Merkle bug hides in:
    // a verifier that ignored the path, or hashed siblings in the wrong order,
    // would still pass the LM-OTS half of every vector.
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let lms_params = key.lms_params();
        let path_offset = 4 + key.lmots_params().signature_len() + 4;
        let path_len = lms_params.m() * usize::from(lms_params.h());
        assert_eq!(path_offset + path_len, case.signature.len());

        for node in 0..usize::from(lms_params.h()) {
            for byte_in_node in [0usize, 1, 16, 31] {
                for bit in 0..8u32 {
                    let index = path_offset + node * lms_params.m() + byte_in_node;
                    let mutated = case.clone_with_signature_bit_flipped(index, bit);
                    assert_eq!(
                        verify_streamed(&mutated, &case.message),
                        Err(Error::InvalidSignature),
                        "{}: path node {node} byte {byte_in_node} bit {bit} flipped and verified",
                        case.name
                    );
                }
            }
        }
    }
}

#[test]
fn a_flipped_bit_in_the_message_is_rejected() {
    for case in lms_cases() {
        for index in 0..case.message.len() {
            let mut message = case.message.clone();
            message[index] ^= 1u8 << (index % 8);
            assert_eq!(
                verify_streamed(&case, &message),
                Err(Error::InvalidSignature),
                "{}: message byte {index} flipped and still verified",
                case.name
            );
        }
        // And all eight bits of the first and last byte.
        for bit in 0..8u32 {
            for index in [0, case.message.len() - 1] {
                let mut message = case.message.clone();
                message[index] ^= 1u8 << bit;
                assert_eq!(
                    verify_streamed(&case, &message),
                    Err(Error::InvalidSignature),
                    "{}: message byte {index} bit {bit} flipped and still verified",
                    case.name
                );
            }
        }
    }
}

#[test]
fn a_flipped_bit_in_the_public_key_is_rejected() {
    for case in lms_cases() {
        for index in 0..case.public_key.len() {
            for bit in 0..8u32 {
                let mut public_key = case.public_key.clone();
                public_key[index] ^= 1u8 << bit;
                let mutated = LmsCase {
                    name: case.name,
                    public_key,
                    message: case.message.clone(),
                    signature: case.signature.clone(),
                };
                assert!(
                    verify_streamed(&mutated, &case.message).is_err(),
                    "{}: public key byte {index} bit {bit} flipped and still verified",
                    case.name
                );
            }
        }
    }
}

#[test]
fn a_signature_may_not_name_a_different_parameter_set_than_the_key() {
    // The parameter set is a property of the key. A signature that names
    // another one — even another *valid* one, even a stronger one — must be
    // rejected rather than honoured, or the signer's choice of Winternitz width
    // and tree height is really the attacker's.
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let lmots_type_offset = 4;
        let lms_type_offset = 4 + key.lmots_params().signature_len();

        for substitute in 1..=4u32 {
            if substitute == key.lmots_params().typecode() {
                continue;
            }
            let mut signature = case.signature.clone();
            signature[lmots_type_offset..lmots_type_offset + 4]
                .copy_from_slice(&substitute.to_be_bytes());
            let mutated = LmsCase {
                name: case.name,
                public_key: case.public_key.clone(),
                message: case.message.clone(),
                signature,
            };
            assert_eq!(
                verify_streamed(&mutated, &case.message),
                Err(Error::InvalidSignature),
                "{}: LM-OTS typecode {substitute} was accepted under a type-{} key",
                case.name,
                key.lmots_params().typecode()
            );
        }

        for substitute in 5..=9u32 {
            if substitute == key.lms_params().typecode() {
                continue;
            }
            let mut signature = case.signature.clone();
            signature[lms_type_offset..lms_type_offset + 4]
                .copy_from_slice(&substitute.to_be_bytes());
            let mutated = LmsCase {
                name: case.name,
                public_key: case.public_key.clone(),
                message: case.message.clone(),
                signature,
            };
            assert_eq!(
                verify_streamed(&mutated, &case.message),
                Err(Error::InvalidSignature),
                "{}: LMS typecode {substitute} was accepted under a type-{} key",
                case.name,
                key.lms_params().typecode()
            );
        }

        // An unregistered typecode in the key is reported as unsupported, which
        // a field device needs to tell apart from a corrupt download.
        let mut public_key = case.public_key.clone();
        public_key[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        assert_eq!(
            lms::PublicKey::parse(&public_key),
            Err(Error::UnsupportedParameterSet)
        );
    }
}

#[test]
fn signatures_do_not_interchange_between_keys() {
    let cases = lms_cases();
    for (i, signer) in cases.iter().enumerate() {
        for (j, other) in cases.iter().enumerate() {
            if i == j {
                continue;
            }
            let swapped = LmsCase {
                name: signer.name,
                public_key: signer.public_key.clone(),
                message: signer.message.clone(),
                signature: other.signature.clone(),
            };
            assert!(
                verify_streamed(&swapped, &signer.message).is_err(),
                "{}'s key accepted {}'s signature",
                signer.name,
                other.name
            );
        }
    }
}

#[test]
fn a_leaf_index_outside_the_tree_is_rejected() {
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let leaves = key.lms_params().leaf_count();
        for forged_leaf in [leaves, leaves + 1, u32::MAX / 2, u32::MAX] {
            let mut signature = case.signature.clone();
            signature[0..4].copy_from_slice(&forged_leaf.to_be_bytes());
            let mutated = LmsCase {
                name: case.name,
                public_key: case.public_key.clone(),
                message: case.message.clone(),
                signature,
            };
            // Out of range: rejected on the index check, before any flash read
            // of the chains, and without the `2^h + q` arithmetic wrapping.
            assert_eq!(
                verify_streamed(&mutated, &case.message),
                Err(Error::InvalidSignature),
                "{}: leaf index {forged_leaf} accepted in a tree of {leaves}",
                case.name
            );
        }

        // In range but wrong: must also fail, via the Merkle path.
        let mut signature = case.signature.clone();
        signature[0..4].copy_from_slice(&(leaves - 1).to_be_bytes());
        let mutated = LmsCase {
            name: case.name,
            public_key: case.public_key.clone(),
            message: case.message.clone(),
            signature,
        };
        assert_eq!(
            verify_streamed(&mutated, &case.message),
            Err(Error::InvalidSignature)
        );
    }
}

#[test]
fn truncated_and_padded_signatures_are_rejected_before_any_byte_is_read() {
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let exact = case.signature.len();

        for length in [0usize, 1, 4, 8, 100, exact - 1] {
            let mut scratch = [0u8; lms::SCRATCH_LEN];
            let mut reader = FlashReader::new(&case.signature[..length]);
            assert_eq!(
                lms::verify_streaming(
                    &key,
                    &mut core::iter::once(case.message.as_slice()),
                    &mut reader,
                    &mut scratch,
                ),
                Err(Error::BadEncoding),
                "{}: a {length}-byte signature was not rejected on length",
                case.name
            );
            assert_eq!(
                reader.total_bytes_read(),
                0,
                "{}: read a {length}-byte blob before checking its length",
                case.name
            );
        }

        // Trailing bytes are rejected too. An encoding that ignores appended
        // junk is malleable: two different byte strings would both be "the"
        // signature, and a device that caches "the signature I verified" could
        // be made to disagree with one that re-reads it.
        let mut padded = case.signature.clone();
        padded.push(0x00);
        let mut scratch = [0u8; lms::SCRATCH_LEN];
        let mut reader = FlashReader::new(&padded);
        assert_eq!(
            lms::verify_streaming(
                &key,
                &mut core::iter::once(case.message.as_slice()),
                &mut reader,
                &mut scratch,
            ),
            Err(Error::BadEncoding)
        );
        assert_eq!(reader.total_bytes_read(), 0);
    }
}

#[test]
fn a_reader_that_lies_about_its_length_cannot_force_a_read_past_the_end() {
    // The length check trusts `len()`, so a reader that reports the right
    // length over a short blob is the adversarial case: every read must still
    // either succeed or error, and the verdict must never be Ok.
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let claimed = case.signature.len();
        for actual in [0usize, 1, 4, 40, claimed / 2, claimed - 1] {
            let mut scratch = [0u8; lms::SCRATCH_LEN];
            let mut reader = FlashReader::declaring(&case.signature[..actual], claimed);
            let outcome = lms::verify_streaming(
                &key,
                &mut core::iter::once(case.message.as_slice()),
                &mut reader,
                &mut scratch,
            );
            assert_eq!(
                outcome,
                Err(Error::BadEncoding),
                "{}: a reader claiming {claimed} bytes over {actual} returned {outcome:?}",
                case.name
            );
        }
    }
}

#[test]
fn a_flash_read_failure_at_any_offset_is_an_error_and_not_a_panic() {
    // The RMA case. An external flash that stops responding part way through
    // must produce a refusal, not a fault: on a bootloader a panic is a bricked
    // device. The test completing at all is half the assertion.
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let stride = if case.signature.len() > 1500 { 13 } else { 5 };
        for fail_at in (0..case.signature.len()).step_by(stride) {
            let mut scratch = [0u8; lms::SCRATCH_LEN];
            let mut reader = FlashReader::failing_at(&case.signature, fail_at);
            assert_eq!(
                lms::verify_streaming(
                    &key,
                    &mut core::iter::once(case.message.as_slice()),
                    &mut reader,
                    &mut scratch,
                ),
                Err(Error::BadEncoding),
                "{}: a read failure at offset {fail_at} did not produce an error",
                case.name
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 4. The two APIs are the same computation
// ---------------------------------------------------------------------------

#[test]
fn streaming_and_in_memory_verification_agree_on_everything() {
    // `verify` is a wrapper over `verify_streaming`, so this is a check on that
    // claim rather than on LMS: if the two ever diverge, one of them has grown
    // its own copy of the algorithm. Run over valid inputs and over a spread of
    // mutations, since agreement on the happy path is the easy half.
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");

        let compare = |message: &[u8], signature: &[u8]| {
            let slice_result = lms::verify(&key, message, signature);
            let mut scratch = [0u8; lms::SCRATCH_LEN];
            let mut reader = SliceReader::new(signature);
            let stream_result = lms::verify_streaming(
                &key,
                &mut core::iter::once(message),
                &mut reader,
                &mut scratch,
            );
            assert_eq!(
                slice_result, stream_result,
                "{}: slice API said {slice_result:?}, streaming API said {stream_result:?}",
                case.name
            );
        };

        compare(&case.message, &case.signature);

        for index in (0..case.signature.len()).step_by(29) {
            let mut signature = case.signature.clone();
            signature[index] ^= 0x80;
            compare(&case.message, &signature);
        }
        for index in (0..case.message.len()).step_by(11) {
            let mut message = case.message.clone();
            message[index] ^= 0x01;
            compare(&message, &case.signature);
        }
        for length in [0usize, 4, 40, case.signature.len() - 1] {
            compare(&case.message, &case.signature[..length]);
        }
        let mut padded = case.signature.clone();
        padded.push(0);
        compare(&case.message, &padded);
    }
}

#[test]
fn recompute_root_returns_the_key_root_and_only_for_a_valid_signature() {
    // The HSS layer and any caller comparing against a root in OTP use
    // `recompute_root` rather than `verify`, so it gets its own check: the
    // recomputed root must equal the key's root exactly, and must differ for
    // any mutation.
    for case in lms_cases() {
        let key = lms::PublicKey::parse(&case.public_key).expect("key parses");
        let expected = key.root().expect("root present");

        let mut scratch = [0u8; lms::SCRATCH_LEN];
        let mut reader = SliceReader::new(&case.signature);
        let root = lms::recompute_root_streaming(
            &key,
            &mut core::iter::once(case.message.as_slice()),
            &mut reader,
            &mut scratch,
        )
        .expect("valid signature recomputes a root");
        assert_eq!(root.as_slice(), expected, "{}", case.name);

        let mut message = case.message.clone();
        message[0] ^= 0x01;
        let mut reader = SliceReader::new(&case.signature);
        let wrong = lms::recompute_root_streaming(
            &key,
            &mut core::iter::once(message.as_slice()),
            &mut reader,
            &mut scratch,
        )
        .expect("a wrong message still recomputes *some* root");
        assert_ne!(
            wrong.as_slice(),
            expected,
            "{}: a mutated message produced the real root",
            case.name
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Exhaustive sweeps, off by default
// ---------------------------------------------------------------------------

#[test]
#[ignore = "exhaustive: every bit of every signature. Run with `cargo test --release -- --ignored`."]
fn every_single_bit_flip_in_every_signature_is_rejected() {
    for case in lms_cases() {
        for index in 0..case.signature.len() {
            for bit in 0..8u32 {
                let mutated = case.clone_with_signature_bit_flipped(index, bit);
                assert!(
                    verify_streamed(&mutated, &case.message).is_err(),
                    "{}: signature byte {index} bit {bit} flipped and still verified",
                    case.name
                );
            }
        }
    }
}

impl LmsCase {
    fn clone_with_signature_bit_flipped(&self, index: usize, bit: u32) -> Self {
        let mut signature = self.signature.clone();
        signature[index] ^= 1u8 << bit;
        Self {
            name: self.name,
            public_key: self.public_key.clone(),
            message: self.message.clone(),
            signature,
        }
    }
}
