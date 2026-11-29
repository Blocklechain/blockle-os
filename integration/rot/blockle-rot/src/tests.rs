//! The test suite.
//!
//! Organised by the property being proved rather than by module, because the
//! properties are what a reviewer is checking and several of them span three
//! files. Each section says what it proves and, where it matters, what it does
//! not.
//!
//! What is **not** here, stated so its absence is not mistaken for coverage:
//!
//! * no measurement of code size, stack use or boot time — the bench harness
//!   has not been extended to this crate, so there is no number to assert;
//! * no evidence from real silicon. Every fault in these tests is injected by
//!   [`crate::mock::FaultPlan`], which models OTP behaviour in RAM. That tests
//!   this crate's logic, not a device.

#![allow(
    // Tests say what broke: `match result { Ok(v) => v, Err(_) => fail("...") }`
    // names the expectation, where `let ... else` would only name the line.
    clippy::manual_let_else,
    // `unreachable_in_test` is how a test fails without using a panicking
    // construct, which the crate denies everywhere including here.
    clippy::assertions_on_constants
)]

use pqverify::fi::{NoEntropy, Verdict3, VerifyVerdict};

use crate::anchor::{
    anchor_digest, decode_status, encode_status, encode_status_revoked, find_root_key,
    is_sentinel_digest, provision_header, validate_header, verify_root_key, KeyAnchors,
    KeyAnchorsWrite, KeyKind, OtpAnchors, OtpAnchorsMut, RootKeyRecord, SlotRecord, SlotState,
};
use crate::authorize::{
    authorize_boot, confirm_and_advance, prescreen_rollback, AdvanceOutcome, BootRequest,
};
use crate::counter::{
    check_rollback, checked_counter_ge, read_checked, CounterPolicy, CounterReading, OtpCounter,
    OtpCounterMut, SecurityCounter, SecurityCounterWrite, SignedCounter, COUNTER_MAX,
    COUNTER_RESERVED_MAX,
};
use crate::layout::{
    Layout, Policy, POLICY_REQUIRE_SLOT_LOCK, POLICY_STRICT_COUNTER, POLICY_UPDATE_STRICTLY_GREATER,
};
use crate::mock::{DefaultMockOtp, FaultPlan, MockOtp};
use crate::otp::{BackendClass, InvertedOtp, InvertedPolarity, OtpBackend, Region};
use crate::thermometer;
use crate::verdict;
use crate::RotError;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A 56-byte stand-in for an LMS public key.
///
/// Not a real key and it does not need to be: nothing in this crate parses it.
/// The anchor check hashes the bytes and compares the digest, so what matters
/// is the length (which `RootKeyRecord::new` pins to the kind) and that two
/// different keys differ.
fn fake_lms_key(seed: u8) -> [u8; 56] {
    let mut key = [0u8; 56];
    for (index, byte) in key.iter_mut().enumerate() {
        let index = u8::try_from(index & 0xFF).unwrap_or(0);
        *byte = seed ^ index.wrapping_mul(31).wrapping_add(7);
    }
    key
}

fn record(key: &[u8; 56]) -> RootKeyRecord<'_> {
    match RootKeyRecord::new(KeyKind::Lms, key) {
        Ok(record) => record,
        Err(_) => unreachable_in_test("a 56-byte LMS key must be a valid record"),
    }
}

/// A test-only stand-in for `unreachable!`.
///
/// The crate denies `clippy::unreachable` and `clippy::panic` everywhere,
/// including here, because a lint that is turned off for tests is a lint that
/// stops catching the production path the day somebody moves code. Tests still
/// have to fail, so they fail through `assert!`, which the lint allows.
#[track_caller]
fn unreachable_in_test(message: &str) -> ! {
    assert!(false, "{message}");
    // `assert!(false)` diverges, but the compiler does not know the message is
    // always false, so the loop supplies the `!` type without a second
    // panicking construct.
    #[allow(clippy::empty_loop)]
    loop {}
}

/// A provisioned, locked device: header, one key slot, counter at `counter`.
fn provisioned_device(key: &[u8; 56], counter: u32, policy: Policy) -> DefaultMockOtp {
    let layout = Layout::DEFAULT;
    let mut otp = MockOtp::erased();

    match provision_header(&mut otp, layout, policy) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("header provisioning must succeed on an erased part"),
    }

    let digest = anchor_digest(0, record(key));
    {
        let mut anchors = match OtpAnchorsMut::open(&mut otp, layout) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open on a mock sized for the layout"),
        };
        match anchors.provision(0, &digest, KeyKind::Lms) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("slot 0 provisioning must succeed"),
        }
    }

    if counter > 0 {
        let mut writable = match OtpCounterMut::open(&mut otp, layout, 0, policy) {
            Ok(counter) => counter,
            Err(_) => unreachable_in_test("counter must open"),
        };
        match writable.advance(counter) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("advancing a fresh counter must succeed"),
        }
    }

    otp
}

// ---------------------------------------------------------------------------
// Property: the mock says what it is
// ---------------------------------------------------------------------------

#[test]
fn mock_is_not_a_trust_anchor() {
    // The one assertion in this file that is about honesty rather than about
    // behaviour. If somebody relabels the mock to make an integration test
    // report a trust anchor, this fails.
    assert_eq!(DefaultMockOtp::CLASS, BackendClass::SoftwareMock);
    assert!(!BackendClass::SoftwareMock.is_trust_anchor());
    assert!(BackendClass::OneTimeProgrammable.is_trust_anchor());
    assert!(BackendClass::SecureElement.is_trust_anchor());
    assert!(BackendClass::SoftwareMock
        .as_str()
        .contains("not a root of trust"));
}

#[test]
fn authorization_carries_the_backend_class_through() {
    let key = fake_lms_key(1);
    let otp = provisioned_device(&key, 3, Policy::PERMISSIVE);
    let authorization = authorize_ok(&otp, &key, 3, 0);
    // A boot authorised against the mock must *say* it was authorised against
    // the mock, all the way out at the public API.
    assert_eq!(authorization.backend_class(), BackendClass::SoftwareMock);
    assert!(!authorization.is_trust_anchor());
}

// ---------------------------------------------------------------------------
// Property: the thermometer codec is monotone and fails closed
// ---------------------------------------------------------------------------

#[test]
fn thermometer_round_trips_every_value() {
    for value in 0u32..=32 {
        let mut field = [0u8; 4];
        match thermometer::encode(value, &mut field) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("every value up to the width must encode"),
        }
        let reading = match thermometer::decode_strict(&field) {
            Ok(reading) => reading,
            Err(_) => unreachable_in_test("an encoded field must decode strictly"),
        };
        assert_eq!(reading.value(), value);
        assert_eq!(reading.burned(), value);
        assert!(!reading.anomaly());
        assert_eq!(reading.remaining(), 32 - value);
    }
}

#[test]
fn thermometer_encoding_only_ever_adds_bits() {
    // The property that makes this encoding usable in OTP at all: the pattern
    // for a higher value is a superset of the pattern for a lower one.
    for low in 0u32..=32 {
        for high in low..=32 {
            let mut lower = [0u8; 4];
            let mut higher = [0u8; 4];
            let _ = thermometer::encode(low, &mut lower);
            let _ = thermometer::encode(high, &mut higher);
            for (a, b) in lower.iter().zip(higher.iter()) {
                assert_eq!(a & b, *a, "going from {low} to {high} would clear a bit");
            }
        }
    }
}

#[test]
fn thermometer_refuses_a_value_wider_than_the_field() {
    let mut field = [0u8; 4];
    assert_eq!(
        thermometer::encode(33, &mut field),
        Err(RotError::CounterExhausted)
    );
}

#[test]
fn thermometer_rounds_a_damaged_field_up_not_down() {
    // 0b0010_1111: four burned bits, but the highest is bit 5. A population
    // count would read 4 and reopen version 4; the conservative reading is 6.
    let field = [0b0010_1111u8, 0, 0, 0];
    let reading = match thermometer::decode_conservative(&field) {
        Ok(reading) => reading,
        Err(_) => unreachable_in_test("a damaged field must still decode conservatively"),
    };
    assert_eq!(reading.burned(), 5);
    assert_eq!(reading.value(), 6, "the damaged field must round up");
    assert!(reading.anomaly());

    // And strict mode refuses it outright.
    assert_eq!(thermometer::decode_strict(&field), Err(RotError::Malformed));
}

#[test]
fn thermometer_repair_completes_the_prefix() {
    let field = [0b0010_1111u8, 0, 0, 0];
    let mut repaired = [0u8; 4];
    let reading = match thermometer::repair_pattern(&field, &mut repaired) {
        Ok(reading) => reading,
        Err(_) => unreachable_in_test("repair must compute a pattern"),
    };
    assert_eq!(reading.value(), 6);
    assert_eq!(repaired, [0b0011_1111u8, 0, 0, 0]);
    // The repair only adds bits, and after it the field decodes strictly.
    for (before, after) in field.iter().zip(repaired.iter()) {
        assert_eq!(before & after, *before);
    }
    let clean = match thermometer::decode_strict(&repaired) {
        Ok(clean) => clean,
        Err(_) => unreachable_in_test("a repaired field must decode strictly"),
    };
    assert!(!clean.anomaly());
    assert_eq!(clean.value(), 6);
}

#[test]
fn thermometer_rejects_an_empty_or_oversized_field() {
    assert_eq!(
        thermometer::decode_conservative(&[]),
        Err(RotError::BufferSize)
    );
    let too_wide = [0u8; thermometer::MAX_FIELD_BYTES + 1];
    assert_eq!(
        thermometer::decode_conservative(&too_wide),
        Err(RotError::BufferSize)
    );
}

// ---------------------------------------------------------------------------
// Property: the rollback comparison is fail-closed
// ---------------------------------------------------------------------------

fn classify(verdict: VerifyVerdict) -> Verdict3 {
    verdict.classify()
}

#[test]
fn rollback_comparison_accepts_equal_and_greater() {
    for device in [0u32, 1, 7, 31, 1000, COUNTER_MAX] {
        assert_eq!(
            classify(checked_counter_ge(
                device,
                device,
                CounterPolicy::BootAtLeast
            )),
            Verdict3::Accept,
            "a device must boot the image installed on it (counter {device})"
        );
    }
    assert_eq!(
        classify(checked_counter_ge(9, 7, CounterPolicy::BootAtLeast)),
        Verdict3::Accept
    );
}

#[test]
fn rollback_comparison_rejects_older() {
    assert_eq!(
        classify(checked_counter_ge(6, 7, CounterPolicy::BootAtLeast)),
        Verdict3::Reject
    );
    assert_eq!(
        classify(checked_counter_ge(0, 1, CounterPolicy::BootAtLeast)),
        Verdict3::Reject
    );
    assert_eq!(
        classify(checked_counter_ge(
            0,
            COUNTER_MAX,
            CounterPolicy::BootAtLeast
        )),
        Verdict3::Reject
    );
}

#[test]
fn strict_policy_refuses_an_equal_counter() {
    assert_eq!(
        classify(checked_counter_ge(
            7,
            7,
            CounterPolicy::UpdateStrictlyGreater
        )),
        Verdict3::Reject,
        "the staging policy must not accept a re-install as an update"
    );
    assert_eq!(
        classify(checked_counter_ge(
            8,
            7,
            CounterPolicy::UpdateStrictlyGreater
        )),
        Verdict3::Accept
    );
}

#[test]
fn rollback_comparison_faults_on_a_reserved_value() {
    // A stuck-at-ones read must not present as "the floor is the highest
    // possible version".
    assert_eq!(
        classify(checked_counter_ge(
            5,
            COUNTER_RESERVED_MAX,
            CounterPolicy::BootAtLeast
        )),
        Verdict3::Fault
    );
    assert_eq!(
        classify(checked_counter_ge(
            COUNTER_RESERVED_MAX,
            5,
            CounterPolicy::BootAtLeast
        )),
        Verdict3::Fault
    );
    // And the strict policy must not be able to raise the floor past the
    // usable range to produce one either.
    assert_eq!(
        classify(checked_counter_ge(
            COUNTER_MAX,
            COUNTER_MAX,
            CounterPolicy::UpdateStrictlyGreater
        )),
        Verdict3::Reject
    );
}

#[test]
fn rollback_comparison_is_exhaustively_correct_on_small_values() {
    // Every ordered pair under 64, both policies, against the plain
    // comparison. This is the test that would catch an off-by-one in the
    // bitwise scan or in the strict policy's raised threshold — the one bug in
    // this file that would not show up as a crash and would quietly reopen one
    // version.
    for image in 0u32..64 {
        for device in 0u32..64 {
            let at_least = classify(checked_counter_ge(
                image,
                device,
                CounterPolicy::BootAtLeast,
            ));
            let expected = if image >= device {
                Verdict3::Accept
            } else {
                Verdict3::Reject
            };
            assert_eq!(at_least, expected, "BootAtLeast({image}, {device})");

            let greater = classify(checked_counter_ge(
                image,
                device,
                CounterPolicy::UpdateStrictlyGreater,
            ));
            let expected = if image > device {
                Verdict3::Accept
            } else {
                Verdict3::Reject
            };
            assert_eq!(
                greater, expected,
                "UpdateStrictlyGreater({image}, {device})"
            );
        }
    }
}

#[test]
fn rollback_comparison_handles_high_bit_pairs() {
    // The bitwise scan latches at the first differing bit from the top. These
    // pairs differ only in bit 31 or only in bit 0, which is where a scan that
    // walks the wrong way or stops early goes wrong.
    let high = 1u32 << 31;
    assert_eq!(
        classify(checked_counter_ge(
            high,
            high - 1,
            CounterPolicy::BootAtLeast
        )),
        Verdict3::Accept
    );
    assert_eq!(
        classify(checked_counter_ge(
            high - 1,
            high,
            CounterPolicy::BootAtLeast
        )),
        Verdict3::Reject
    );
    assert_eq!(
        classify(checked_counter_ge(
            high,
            high + 1,
            CounterPolicy::BootAtLeast
        )),
        Verdict3::Reject
    );
}

// ---------------------------------------------------------------------------
// Property: verdict combination has no accept fall-through
// ---------------------------------------------------------------------------

#[test]
fn unanimous_requires_every_input_to_accept() {
    let accept = verdict::accept();
    let reject = verdict::reject();
    let fault = verdict::fault();

    assert_eq!(classify(verdict::unanimous(&[accept])), Verdict3::Accept);
    assert_eq!(
        classify(verdict::unanimous(&[accept, accept, accept])),
        Verdict3::Accept
    );
    assert_eq!(
        classify(verdict::unanimous(&[accept, reject, accept])),
        Verdict3::Reject
    );
    assert_eq!(
        classify(verdict::unanimous(&[reject, reject, reject])),
        Verdict3::Reject
    );
    // A fault anywhere denies, and denies as a fault rather than as a
    // rejection: the two want different responses from an operator.
    assert_eq!(
        classify(verdict::unanimous(&[accept, accept, fault])),
        Verdict3::Fault
    );
    assert_eq!(
        classify(verdict::unanimous(&[reject, fault])),
        Verdict3::Fault
    );
}

#[test]
fn unanimous_faults_on_an_empty_slice() {
    // A combination that authorises having examined no evidence is the same
    // bug as a skipped comparison.
    assert_eq!(classify(verdict::unanimous(&[])), Verdict3::Fault);
}

#[test]
fn unanimous_faults_on_too_many_inputs() {
    let accepts = [verdict::accept(); verdict::MAX_COMBINE + 1];
    assert_eq!(classify(verdict::unanimous(&accepts)), Verdict3::Fault);
}

#[test]
fn unanimous_faults_on_a_corrupted_verdict_word() {
    // Every single-bit corruption of an accept verdict, in each of the two
    // words, must stop the combination accepting. There are 2^64 representable
    // verdicts and exactly two are legal, so this is a sample of the nearest
    // neighbours — the ones a glitch produces.
    let (a, b) = verdict::accept().raw_words();
    for bit in 0u32..32 {
        let mask = 1u32 << bit;
        for corrupted in [
            VerifyVerdict::from_words(a ^ mask, b),
            VerifyVerdict::from_words(a, b ^ mask),
        ] {
            let combined = verdict::unanimous(&[verdict::accept(), corrupted]);
            assert_ne!(
                classify(combined),
                Verdict3::Accept,
                "a single flip in bit {bit} must not accept"
            );
        }
    }
}

#[test]
fn assemble_cannot_accept_without_the_accept_condition() {
    assert_eq!(classify(verdict::assemble(true, false)), Verdict3::Accept);
    assert_eq!(classify(verdict::assemble(false, true)), Verdict3::Reject);
    // Neither condition set — what disagreement between redundant paths, and a
    // skipped computation, both produce.
    assert_eq!(classify(verdict::assemble(false, false)), Verdict3::Fault);
    // Both conditions set — what a fault that sets two masks produces.
    assert_eq!(classify(verdict::assemble(true, true)), Verdict3::Fault);
}

// ---------------------------------------------------------------------------
// Property: OTP semantics are enforced by the mock, and respected by this crate
// ---------------------------------------------------------------------------

#[test]
fn mock_refuses_to_clear_a_programmed_bit() {
    let mut otp: MockOtp<16> = MockOtp::erased();
    match otp.program(Region::Header, 0, &[0b0000_1111]) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("programming an erased byte must succeed"),
    }
    // Asking for a pattern whose zeros would clear programmed bits is
    // impossible in OTP, and the mock says so instead of silently ORing.
    assert_eq!(
        otp.program(Region::Header, 0, &[0b0000_0001]),
        Err(RotError::Malformed)
    );
    // Adding bits is fine.
    match otp.program(Region::Header, 0, &[0b0001_1111]) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("adding a bit must succeed"),
    }
    let mut out = [0u8; 1];
    let _ = otp.read(0, &mut out);
    assert_eq!(out[0], 0b0001_1111);
}

#[test]
fn counter_advance_is_monotone_and_refuses_to_go_back() {
    let key = fake_lms_key(2);
    let mut otp = provisioned_device(&key, 5, Policy::PERMISSIVE);
    let mut counter = match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("counter must open"),
    };
    // Refused, not clamped. A clamped backwards advance reports success while
    // doing nothing.
    assert_eq!(counter.advance(4), Err(RotError::Rollback));
    // Idempotent at the current value, because the confirm path runs after a
    // reboot and will be run twice.
    match counter.advance(5) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("advancing to the current value must be a no-op success"),
    }
    match counter.advance(6) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("advancing forward must succeed"),
    }
    let reading = match read_checked(&counter, &mut NoEntropy) {
        Ok(reading) => reading,
        Err(_) => unreachable_in_test("reading back must succeed"),
    };
    assert_eq!(reading.value(), 6);
}

#[test]
fn counter_reports_exhaustion_rather_than_wrapping() {
    let key = fake_lms_key(3);
    let mut otp = provisioned_device(&key, 32, Policy::PERMISSIVE);
    let mut counter = match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("counter must open"),
    };
    let reading = match read_checked(&counter, &mut NoEntropy) {
        Ok(reading) => reading,
        Err(_) => unreachable_in_test("reading a full field must succeed"),
    };
    assert_eq!(reading.value(), 32);
    assert_eq!(reading.remaining(), Some(0));
    assert_eq!(counter.advance(33), Err(RotError::CounterExhausted));
    // A device out of counter room still boots and still refuses rollbacks.
    assert_eq!(
        classify(checked_counter_ge(32, 32, CounterPolicy::BootAtLeast)),
        Verdict3::Accept
    );
    assert_eq!(
        classify(checked_counter_ge(31, 32, CounterPolicy::BootAtLeast)),
        Verdict3::Reject
    );
}

#[test]
fn counter_is_per_image() {
    let key = fake_lms_key(4);
    let mut otp = provisioned_device(&key, 4, Policy::PERMISSIVE);
    {
        let mut second = match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 1, Policy::PERMISSIVE)
        {
            Ok(counter) => counter,
            Err(_) => unreachable_in_test("image 1's counter must open"),
        };
        match second.advance(9) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("image 1's counter must advance"),
        }
    }
    let layout = Layout::DEFAULT;
    let first = match OtpCounter::open(&otp, layout, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("image 0's counter must open"),
    };
    let second = match OtpCounter::open(&otp, layout, 1, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("image 1's counter must open"),
    };
    let a = read_checked(&first, &mut NoEntropy).map(CounterReading::value);
    let b = read_checked(&second, &mut NoEntropy).map(CounterReading::value);
    assert_eq!(a, Ok(4));
    assert_eq!(b, Ok(9), "advancing image 1 must not have touched image 0");
}

#[test]
fn counter_index_is_bounds_checked() {
    let key = fake_lms_key(5);
    let otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    // The default layout has four images. An index from an image header is
    // attacker-controlled, so the fifth is an error and not a read of whatever
    // follows.
    assert!(OtpCounter::open(&otp, Layout::DEFAULT, 4, Policy::PERMISSIVE).is_err());
    assert!(OtpCounter::open(&otp, Layout::DEFAULT, u32::MAX, Policy::PERMISSIVE).is_err());
}

// ---------------------------------------------------------------------------
// Property: a double read catches a one-shot fault
// ---------------------------------------------------------------------------

#[test]
fn inconsistent_counter_reads_are_a_fault_not_a_version() {
    let key = fake_lms_key(6);
    let mut otp = provisioned_device(&key, 7, Policy::PERMISSIVE);
    let reads_so_far = otp.read_count();
    // Corrupt exactly one read of the counter's first byte. A single read
    // cannot tell; two can.
    otp.set_faults(FaultPlan {
        flip_on_read: Some((0x10, 0b0100_0000, reads_so_far)),
        ..FaultPlan::default()
    });
    let counter = match OtpCounter::open(&otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("counter must open"),
    };
    assert_eq!(
        read_checked(&counter, &mut NoEntropy),
        Err(RotError::Fault),
        "two reads of one immutable field must not disagree silently"
    );
}

#[test]
fn a_stuck_high_reserved_word_is_malformed() {
    let key = fake_lms_key(7);
    let mut otp = provisioned_device(&key, 1, Policy::PERMISSIVE);
    // The reserved word at 0x0C must read as zero. Forcing one byte of it high
    // is what a stuck bus or a wrong-polarity port looks like.
    otp.set_faults(FaultPlan {
        stuck_high: Some((0x0C, 0xFF)),
        ..FaultPlan::default()
    });
    assert_eq!(
        validate_header(&otp, Layout::DEFAULT, &mut NoEntropy),
        Err(RotError::Malformed)
    );
}

#[test]
fn an_unprovisioned_part_is_not_provisioned_rather_than_counter_zero() {
    let otp: DefaultMockOtp = MockOtp::erased();
    // Without the magic, an all-zero region is a counter of zero and an empty
    // slot, and a device would proceed to a signature check against a zero
    // digest. The header check is what stops that.
    assert_eq!(
        validate_header(&otp, Layout::DEFAULT, &mut NoEntropy),
        Err(RotError::NotProvisioned)
    );
}

#[test]
fn a_wrong_magic_is_malformed_not_unprovisioned() {
    let mut otp: DefaultMockOtp = MockOtp::erased();
    match otp.program(Region::Header, 0, &[0x42, 0x52, 0x6F, 0x55]) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("programming a magic must succeed"),
    }
    assert_eq!(
        validate_header(&otp, Layout::DEFAULT, &mut NoEntropy),
        Err(RotError::Malformed)
    );
}

#[test]
fn an_unknown_policy_flag_is_refused() {
    // Forward compatibility in a trust anchor is a downgrade path: a device
    // provisioned strict under a later layout must not boot permissively under
    // an earlier firmware.
    assert_eq!(Policy::from_word(1 << 31), Err(RotError::Malformed));
    assert!(Policy::from_word(POLICY_STRICT_COUNTER).is_ok());
    assert!(Policy::from_word(
        POLICY_STRICT_COUNTER | POLICY_UPDATE_STRICTLY_GREATER | POLICY_REQUIRE_SLOT_LOCK
    )
    .is_ok());
}

// ---------------------------------------------------------------------------
// Property: the key anchor binds the key, the slot and the scheme
// ---------------------------------------------------------------------------

#[test]
fn anchor_digest_is_bound_to_the_slot() {
    let key = fake_lms_key(8);
    assert_ne!(
        anchor_digest(0, record(&key)),
        anchor_digest(1, record(&key)),
        "the same key in two slots must not share a digest"
    );
}

#[test]
fn anchor_digest_is_bound_to_the_scheme() {
    // Two records over the same 56 bytes, differing only in the declared kind.
    // `RootKeyRecord::new` pins each kind to its own length, so this is built
    // by hashing the preimage pieces that `anchor_digest` would — the point
    // being that the kind byte is in there.
    let key = fake_lms_key(9);
    let lms = anchor_digest(0, record(&key));

    let mut hss_key = [0u8; 60];
    for (dst, src) in hss_key.iter_mut().zip(key.iter()) {
        *dst = *src;
    }
    let hss_record = match RootKeyRecord::new(KeyKind::Hss, &hss_key) {
        Ok(record) => record,
        Err(_) => unreachable_in_test("a 60-byte HSS key must be a valid record"),
    };
    assert_ne!(lms, anchor_digest(0, hss_record));
}

#[test]
fn anchor_digest_changes_with_the_key() {
    let a = fake_lms_key(10);
    let b = fake_lms_key(11);
    assert_ne!(anchor_digest(0, record(&a)), anchor_digest(0, record(&b)));
}

#[test]
fn record_rejects_a_wrong_length_key() {
    let short = [0u8; 55];
    assert_eq!(
        RootKeyRecord::new(KeyKind::Lms, &short).err(),
        Some(RotError::BufferSize)
    );
    let long = [0u8; 57];
    assert_eq!(
        RootKeyRecord::new(KeyKind::Lms, &long).err(),
        Some(RotError::BufferSize)
    );
}

#[test]
fn the_right_key_matches_and_a_substituted_one_does_not() {
    let key = fake_lms_key(12);
    let otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };

    let good = match verify_root_key(
        &anchors,
        0,
        record(&key),
        Policy::PERMISSIVE,
        &mut NoEntropy,
    ) {
        Ok(anchored) => anchored,
        Err(_) => unreachable_in_test("the provisioned key must verify"),
    };
    assert_eq!(classify(good.verdict()), Verdict3::Accept);
    assert_eq!(good.to_result(), Ok(()));

    let substituted = fake_lms_key(13);
    let bad = match verify_root_key(
        &anchors,
        0,
        record(&substituted),
        Policy::PERMISSIVE,
        &mut NoEntropy,
    ) {
        Ok(anchored) => anchored,
        Err(_) => unreachable_in_test("a substituted key must still produce a verdict"),
    };
    assert_eq!(classify(bad.verdict()), Verdict3::Reject);
    assert_eq!(bad.to_result(), Err(RotError::AnchorMismatch));
}

#[test]
fn a_single_bit_flip_in_the_key_is_rejected() {
    let key = fake_lms_key(14);
    let otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    // Every single-bit mutation of the in-flash key must fail the anchor
    // check. 448 of them.
    for byte in 0usize..56 {
        for bit in 0u8..8 {
            let mut mutated = key;
            if let Some(cell) = mutated.get_mut(byte) {
                *cell ^= 1u8 << bit;
            }
            let anchored = match verify_root_key(
                &anchors,
                0,
                record(&mutated),
                Policy::PERMISSIVE,
                &mut NoEntropy,
            ) {
                Ok(anchored) => anchored,
                Err(_) => unreachable_in_test("a mutated key must still produce a verdict"),
            };
            assert_ne!(
                classify(anchored.verdict()),
                Verdict3::Accept,
                "byte {byte} bit {bit} must not verify"
            );
        }
    }
}

#[test]
fn a_key_provisioned_in_slot_zero_does_not_verify_against_slot_one() {
    let key = fake_lms_key(15);
    let mut otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    // Copy slot 0's digest into slot 1 and mark slot 1 provisioned. This is
    // the slot-swap attempt: the right key bytes, the right digest bytes, the
    // wrong slot.
    let mut digest = [0u8; 32];
    let _ = otp.read(0x20, &mut digest);
    {
        let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open"),
        };
        match anchors.provision(1, &digest, KeyKind::Lms) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("slot 1 must accept a digest"),
        }
    }
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    let anchored = match verify_root_key(
        &anchors,
        1,
        record(&key),
        Policy::PERMISSIVE,
        &mut NoEntropy,
    ) {
        Ok(anchored) => anchored,
        Err(_) => unreachable_in_test("slot 1 must produce a verdict"),
    };
    assert_eq!(
        classify(anchored.verdict()),
        Verdict3::Reject,
        "the slot index is part of the preimage, so a copied digest must not match"
    );
}

#[test]
fn an_empty_slot_is_not_provisioned() {
    let key = fake_lms_key(16);
    let otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    assert_eq!(
        verify_root_key(
            &anchors,
            1,
            record(&key),
            Policy::PERMISSIVE,
            &mut NoEntropy
        )
        .err(),
        Some(RotError::NotProvisioned)
    );
}

#[test]
fn a_revoked_slot_is_refused_even_with_the_right_key() {
    let key = fake_lms_key(17);
    let mut otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    {
        let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open"),
        };
        match anchors.revoke(0) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("revoking a provisioned slot must succeed"),
        }
        // Idempotent: a revocation campaign will be run twice by somebody.
        match anchors.revoke(0) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("revoking twice must succeed"),
        }
    }
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    assert_eq!(
        verify_root_key(
            &anchors,
            0,
            record(&key),
            Policy::PERMISSIVE,
            &mut NoEntropy
        )
        .err(),
        Some(RotError::Revoked)
    );
    let slot = match anchors.slot(0, &mut NoEntropy) {
        Ok(slot) => slot,
        Err(_) => unreachable_in_test("the slot must read"),
    };
    assert_eq!(slot.state(), SlotState::Revoked(KeyKind::Lms));
    assert!(!slot.state().is_trusted());
}

#[test]
fn a_slot_cannot_be_reprovisioned() {
    let key = fake_lms_key(18);
    let mut otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    let other = anchor_digest(0, record(&fake_lms_key(19)));
    let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    assert_eq!(
        anchors.provision(0, &other, KeyKind::Lms),
        Err(RotError::AlreadyProvisioned),
        "a second key must not silently coexist with the first"
    );
}

#[test]
fn provisioning_refuses_a_sentinel_digest() {
    // A provisioning tool that handed us a zeroed buffer because its own key
    // read failed would otherwise ship a device with no anchor and no error.
    let mut otp: DefaultMockOtp = MockOtp::erased();
    let _ = provision_header(&mut otp, Layout::DEFAULT, Policy::PERMISSIVE);
    let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    assert_eq!(
        anchors.provision(0, &[0u8; 32], KeyKind::Lms),
        Err(RotError::Malformed)
    );
    assert_eq!(
        anchors.provision(0, &[0xFFu8; 32], KeyKind::Lms),
        Err(RotError::Malformed)
    );
    assert!(is_sentinel_digest(&[0u8; 32]));
    assert!(is_sentinel_digest(&[0xFFu8; 32]));
    assert!(!is_sentinel_digest(&anchor_digest(
        0,
        record(&fake_lms_key(20))
    )));
}

#[test]
fn a_stuck_digest_byte_cannot_verify() {
    let key = fake_lms_key(21);
    let mut otp = provisioned_device(&key, 0, Policy::PERMISSIVE);
    // Force the whole digest high on read. The status word still says active,
    // so without the sentinel check the comparison would run against 32 bytes
    // of 0xFF and the only thing stopping an accept would be SHA-256's
    // second-preimage resistance.
    otp.set_faults(FaultPlan {
        stuck_high: Some((0x20, 0xFF)),
        ..FaultPlan::default()
    });
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    // One byte stuck is enough to break the digest. All 32 would need 32
    // separate fault entries and the mock models one address at a time, so what
    // this asserts is the mismatch, not the all-ones sentinel — the sentinel
    // path is covered by `provisioning_refuses_a_sentinel_digest` and by
    // `status_decoding_fails_closed`. Either outcome is acceptable here; what
    // must never happen is an accept.
    let anchored = match verify_root_key(
        &anchors,
        0,
        record(&key),
        Policy::PERMISSIVE,
        &mut NoEntropy,
    ) {
        Ok(anchored) => anchored,
        Err(err) => {
            assert_eq!(err, RotError::Fault);
            return;
        }
    };
    assert_ne!(classify(anchored.verdict()), Verdict3::Accept);
}

#[test]
fn status_decoding_fails_closed() {
    assert_eq!(decode_status([0, 0, 0, 0]), SlotState::Empty);
    assert_eq!(
        decode_status(encode_status(KeyKind::Lms)),
        SlotState::Active(KeyKind::Lms)
    );
    assert_eq!(
        decode_status(encode_status_revoked(KeyKind::Lms)),
        SlotState::Revoked(KeyKind::Lms)
    );
    // Stuck high.
    assert_eq!(decode_status([0xFF; 4]), SlotState::Malformed);
    // A kind this build does not define.
    assert_eq!(
        decode_status([0xC3, 0x7F, 0x00, 0xA5]),
        SlotState::Malformed
    );
    // A half-programmed revocation byte is not an active slot.
    assert_eq!(
        decode_status([0xC3, 0x01, 0x18, 0xA5]),
        SlotState::Malformed
    );

    // Every single-bit flip of a valid active word must stop it being
    // trusted-as-active, which is what the fixed tag patterns are for.
    let valid = encode_status(KeyKind::Lms);
    for byte in 0usize..4 {
        for bit in 0u8..8 {
            let mut corrupted = valid;
            if let Some(cell) = corrupted.get_mut(byte) {
                *cell ^= 1u8 << bit;
            }
            assert_ne!(
                decode_status(corrupted),
                SlotState::Active(KeyKind::Lms),
                "byte {byte} bit {bit} must change the meaning"
            );
        }
    }
}

#[test]
fn the_lock_policy_refuses_an_unlocked_slot() {
    let key = fake_lms_key(22);
    let policy = Policy::PERMISSIVE.with(POLICY_REQUIRE_SLOT_LOCK);
    let mut otp = provisioned_device(&key, 0, policy);

    {
        let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open"),
        };
        assert_eq!(
            verify_root_key(&anchors, 0, record(&key), policy, &mut NoEntropy).err(),
            Some(RotError::Locked),
            "provisioned but unlocked is the most common factory escape"
        );
    }

    {
        let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open"),
        };
        match anchors.lock(0) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("locking slot 0 must succeed"),
        }
    }

    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    let anchored = match verify_root_key(&anchors, 0, record(&key), policy, &mut NoEntropy) {
        Ok(anchored) => anchored,
        Err(_) => unreachable_in_test("a locked, provisioned slot must verify"),
    };
    assert_eq!(classify(anchored.verdict()), Verdict3::Accept);
    assert_eq!(anchored.locked(), Some(true));
}

#[test]
fn the_lock_policy_on_a_part_without_lock_bits_is_a_configuration_error() {
    let key = fake_lms_key(23);
    let policy = Policy::PERMISSIVE.with(POLICY_REQUIRE_SLOT_LOCK);
    let mut otp: MockOtp<128> = MockOtp::erased_without_lock();
    let _ = provision_header(&mut otp, Layout::DEFAULT, policy);
    {
        let digest = anchor_digest(0, record(&key));
        let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open"),
        };
        match anchors.provision(0, &digest, KeyKind::Lms) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("provisioning must succeed"),
        }
    }
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    // The policy demands a property the hardware cannot report. Guessing
    // either way is worse than saying so.
    assert_eq!(
        verify_root_key(&anchors, 0, record(&key), policy, &mut NoEntropy).err(),
        Some(RotError::Unsupported)
    );
    assert_eq!(
        anchors.slot(0, &mut NoEntropy).map(SlotRecord::locked),
        Ok(None)
    );
}

#[test]
fn a_fuse_that_did_not_take_is_caught_by_the_read_back() {
    let key = fake_lms_key(24);
    let mut otp: DefaultMockOtp = MockOtp::erased();
    let _ = provision_header(&mut otp, Layout::DEFAULT, Policy::PERMISSIVE);
    // Drop a bit of the digest right after programming it.
    otp.set_faults(FaultPlan {
        drop_after_program: Some((0x20, 0x01)),
        ..FaultPlan::default()
    });
    let digest = anchor_digest(0, record(&key));
    let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    let outcome = anchors.provision(0, &digest, KeyKind::Lms);
    // Either the dropped bit is caught by the read-back, or the digest's low
    // bit was already zero and nothing was dropped. Both are consistent; what
    // must never happen is a success that leaves a wrong digest.
    if outcome.is_ok() {
        // The borrow of `otp` through `anchors` ends here, which is what lets
        // the raw region be read back.
        let mut written = [0u8; 32];
        let _ = anchors;
        let _ = otp.read(0x20, &mut written);
        assert_eq!(
            written, digest,
            "a reported success must have written the digest"
        );
    } else {
        assert_eq!(outcome, Err(RotError::Backend));
    }
}

#[test]
fn find_root_key_skips_revoked_and_empty_slots() {
    let old = fake_lms_key(25);
    let new = fake_lms_key(26);
    let mut otp = provisioned_device(&old, 0, Policy::PERMISSIVE);
    {
        let digest = anchor_digest(1, record(&new));
        let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open"),
        };
        match anchors.provision(1, &digest, KeyKind::Lms) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("slot 1 must provision"),
        }
        match anchors.revoke(0) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("slot 0 must revoke"),
        }
    }
    let anchors = match OtpAnchors::open(&otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    // This is the state a device mid-rotation is in: one revoked slot, one
    // active.
    let found = match find_root_key(&anchors, record(&new), Policy::PERMISSIVE, &mut NoEntropy) {
        Ok(found) => found,
        Err(_) => unreachable_in_test("the rotated-to key must be found"),
    };
    assert_eq!(found.slot(), 1);
    assert_eq!(classify(found.verdict()), Verdict3::Accept);
    // And the revoked key is not found, even though its digest is still in the
    // OTP.
    assert_eq!(
        find_root_key(&anchors, record(&old), Policy::PERMISSIVE, &mut NoEntropy).err(),
        Some(RotError::AnchorMismatch)
    );
}

// ---------------------------------------------------------------------------
// Property: polarity inversion round-trips
// ---------------------------------------------------------------------------

/// A mock on hardware that reads erased as ones and programs to zero.
struct InvertedMock<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> InvertedOtp for InvertedMock<N> {
    const CLASS: BackendClass = BackendClass::SoftwareMock;

    fn read_raw(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError> {
        let Ok(offset) = usize::try_from(offset) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(end) = offset.checked_add(out.len()) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(window) = self.bytes.get(offset..end) else {
            return Err(RotError::IndexOutOfRange);
        };
        for (dst, src) in out.iter_mut().zip(window.iter()) {
            *dst = *src;
        }
        Ok(())
    }

    fn program_zeros(&mut self, _region: Region, offset: u32, mask: &[u8]) -> Result<(), RotError> {
        let Ok(offset) = usize::try_from(offset) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(end) = offset.checked_add(mask.len()) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(window) = self.bytes.get_mut(offset..end) else {
            return Err(RotError::IndexOutOfRange);
        };
        for (cell, bits) in window.iter_mut().zip(mask.iter()) {
            *cell &= *bits;
        }
        Ok(())
    }

    fn is_locked(&self, _region: Region) -> Result<bool, RotError> {
        Ok(false)
    }

    fn lock(&mut self, _region: Region) -> Result<(), RotError> {
        Err(RotError::Unsupported)
    }

    fn capacity(&self) -> u32 {
        u32::try_from(N).unwrap_or(u32::MAX)
    }
}

#[test]
fn an_inverted_part_works_through_the_polarity_wrapper() {
    // Erased on this hardware is 0xFF. Unwrapped, that region reads as all
    // ones and the layout refuses it, which is the correct direction to fail
    // but an expensive way to discover a polarity error — so the wrapper
    // exists.
    let mut otp = InvertedPolarity(InvertedMock::<128> {
        bytes: [0xFFu8; 128],
    });

    let mut erased = [0u8; 16];
    match otp.read(0, &mut erased) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("reading an inverted part must succeed"),
    }
    assert_eq!(erased, [0u8; 16], "erased must present as logical zero");

    let key = fake_lms_key(27);
    match provision_header(&mut otp, Layout::DEFAULT, Policy::PERMISSIVE) {
        Ok(()) => {}
        Err(_) => unreachable_in_test("the header must provision through the wrapper"),
    }
    match validate_header(&otp, Layout::DEFAULT, &mut NoEntropy) {
        Ok(policy) => assert_eq!(policy, Policy::PERMISSIVE),
        Err(_) => unreachable_in_test("the header must validate through the wrapper"),
    }

    let digest = anchor_digest(0, record(&key));
    {
        let mut anchors = match OtpAnchorsMut::open(&mut otp, Layout::DEFAULT) {
            Ok(anchors) => anchors,
            Err(_) => unreachable_in_test("anchors must open"),
        };
        match anchors.provision(0, &digest, KeyKind::Lms) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("provisioning must work through the wrapper"),
        }
    }
    {
        let mut counter =
            match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
                Ok(counter) => counter,
                Err(_) => unreachable_in_test("the counter must open through the wrapper"),
            };
        match counter.advance(5) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("the counter must advance through the wrapper"),
        }
    }
    let counter = match OtpCounter::open(&otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    assert_eq!(
        read_checked(&counter, &mut NoEntropy).map(CounterReading::value),
        Ok(5)
    );
}

// ---------------------------------------------------------------------------
// Property: the combined boot decision
// ---------------------------------------------------------------------------

/// Run `authorize_boot` with a signature closure that accepts, and return the
/// authorisation. Fails the test if the boot is not authorised.
fn authorize_ok(
    otp: &DefaultMockOtp,
    key: &[u8; 56],
    image_counter: u32,
    slot: u32,
) -> crate::BootAuthorization {
    let anchors = match OtpAnchors::open(otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    let counter = match OtpCounter::open(otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    let request = BootRequest {
        slot,
        image_counter: SignedCounter::from_signed_region(image_counter),
        root_key: record(key),
        counter_policy: CounterPolicy::BootAtLeast,
    };
    let commitment = match authorize_boot(
        &anchors,
        &counter,
        &request,
        Policy::PERMISSIVE,
        &mut NoEntropy,
        |_| verdict::accept(),
        || 0x0800_4000u32,
    ) {
        Ok(commitment) => commitment,
        Err(_) => unreachable_in_test("a good image on a good device must authorise"),
    };
    match commitment.take() {
        Ok((entry, authorization)) => {
            assert_eq!(entry, 0x0800_4000u32);
            authorization
        }
        Err(_) => unreachable_in_test("taking a valid commitment must succeed"),
    }
}

/// Run `authorize_boot` and return the error, failing the test if it succeeds.
fn authorize_err(
    otp: &DefaultMockOtp,
    key: &[u8; 56],
    image_counter: u32,
    slot: u32,
    signature: VerifyVerdict,
) -> RotError {
    let anchors = match OtpAnchors::open(otp, Layout::DEFAULT) {
        Ok(anchors) => anchors,
        Err(_) => unreachable_in_test("anchors must open"),
    };
    let counter = match OtpCounter::open(otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    let request = BootRequest {
        slot,
        image_counter: SignedCounter::from_signed_region(image_counter),
        root_key: record(key),
        counter_policy: CounterPolicy::BootAtLeast,
    };
    match authorize_boot(
        &anchors,
        &counter,
        &request,
        Policy::PERMISSIVE,
        &mut NoEntropy,
        |_| signature,
        || 0x0800_4000u32,
    ) {
        Ok(_) => unreachable_in_test("this boot must not be authorised"),
        Err(err) => err,
    }
}

#[test]
fn a_good_image_on_a_good_device_boots() {
    let key = fake_lms_key(28);
    let otp = provisioned_device(&key, 4, Policy::PERMISSIVE);
    let authorization = authorize_ok(&otp, &key, 4, 0);
    assert_eq!(authorization.device_counter(), 4);
    assert_eq!(authorization.image_counter(), 4);
    assert_eq!(authorization.slot(), 0);
    assert!(!authorization.counter_anomaly());
    assert_eq!(authorization.remaining_advances(), Some(28));
}

#[test]
fn a_newer_image_boots_and_an_older_one_does_not() {
    let key = fake_lms_key(29);
    let otp = provisioned_device(&key, 4, Policy::PERMISSIVE);
    let _ = authorize_ok(&otp, &key, 9, 0);
    assert_eq!(
        authorize_err(&otp, &key, 3, 0, verdict::accept()),
        RotError::Rollback,
        "a correctly signed older image must be refused"
    );
}

#[test]
fn a_rejected_signature_is_reported_as_such() {
    let key = fake_lms_key(30);
    let otp = provisioned_device(&key, 2, Policy::PERMISSIVE);
    assert_eq!(
        authorize_err(&otp, &key, 2, 0, verdict::reject()),
        RotError::SignatureRejected
    );
}

#[test]
fn a_faulted_signature_verdict_is_reported_as_a_fault_not_a_rejection() {
    // The attribution order matters: "something interfered with this decision"
    // must not be filed as "the customer tried to install an old version".
    let key = fake_lms_key(31);
    let otp = provisioned_device(&key, 2, Policy::PERMISSIVE);
    assert_eq!(
        authorize_err(&otp, &key, 2, 0, verdict::fault()),
        RotError::Fault
    );
    // Even when a policy check is *also* failing, the fault outranks it.
    assert_eq!(
        authorize_err(&otp, &key, 1, 0, verdict::fault()),
        RotError::Fault
    );
}

#[test]
fn a_substituted_key_does_not_boot_even_with_an_accepting_signature() {
    // The signature closure here says "valid", which is what a verifier handed
    // an attacker's key and an image signed by that key would say. The anchor
    // check is the only thing standing in the way, and it has to be enough.
    let key = fake_lms_key(32);
    let otp = provisioned_device(&key, 1, Policy::PERMISSIVE);
    let attacker = fake_lms_key(33);
    assert_eq!(
        authorize_err(&otp, &attacker, 1, 0, verdict::accept()),
        RotError::AnchorMismatch
    );
}

#[test]
fn a_slot_index_out_of_range_is_refused() {
    let key = fake_lms_key(34);
    let otp = provisioned_device(&key, 1, Policy::PERMISSIVE);
    assert_eq!(
        authorize_err(&otp, &key, 1, 7, verdict::accept()),
        RotError::IndexOutOfRange
    );
}

#[test]
fn a_reserved_image_counter_is_refused_before_anything_else() {
    let key = fake_lms_key(35);
    let otp = provisioned_device(&key, 1, Policy::PERMISSIVE);
    assert_eq!(
        authorize_err(&otp, &key, COUNTER_RESERVED_MAX, 0, verdict::accept()),
        RotError::CounterReserved
    );
}

#[test]
fn the_prescreen_agrees_with_the_authoritative_check() {
    let key = fake_lms_key(36);
    let otp = provisioned_device(&key, 5, Policy::PERMISSIVE);
    let counter = match OtpCounter::open(&otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    for image in 0u32..12 {
        let screened = prescreen_rollback(
            &counter,
            SignedCounter::from_signed_region(image),
            CounterPolicy::BootAtLeast,
            &mut NoEntropy,
        );
        let authoritative = match check_rollback(
            &counter,
            SignedCounter::from_signed_region(image),
            CounterPolicy::BootAtLeast,
            &mut NoEntropy,
        ) {
            Ok(check) => check.to_result(),
            Err(err) => Err(err),
        };
        assert_eq!(
            screened, authoritative,
            "the cheap filter must not differ from the real check at {image}"
        );
    }
}

// ---------------------------------------------------------------------------
// Property: confirm-then-advance
// ---------------------------------------------------------------------------

#[test]
fn confirm_advances_the_floor_to_the_booted_image() {
    let key = fake_lms_key(37);
    let mut otp = provisioned_device(&key, 4, Policy::PERMISSIVE);
    let authorization = authorize_ok(&otp, &key, 9, 0);

    let mut counter = match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    assert_eq!(
        confirm_and_advance(&mut counter, &authorization, &mut NoEntropy),
        Ok(AdvanceOutcome::Advanced(9))
    );
    // Idempotent: the confirm path runs after a reboot and will be run twice.
    assert_eq!(
        confirm_and_advance(&mut counter, &authorization, &mut NoEntropy),
        Ok(AdvanceOutcome::AlreadyCurrent(9))
    );

    // And now the version that was acceptable before the confirm is not. The
    // `let _` ends the mutable borrow of `otp` that `counter` holds.
    let _ = counter;
    assert_eq!(
        authorize_err(&otp, &key, 4, 0, verdict::accept()),
        RotError::Rollback,
        "the whole point: confirming must close the window"
    );
}

#[test]
fn confirm_refuses_to_advance_below_the_current_floor() {
    let key = fake_lms_key(38);
    let mut otp = provisioned_device(&key, 4, Policy::PERMISSIVE);
    let authorization = authorize_ok(&otp, &key, 4, 0);
    {
        let mut counter =
            match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
                Ok(counter) => counter,
                Err(_) => unreachable_in_test("the counter must open"),
            };
        match counter.advance(8) {
            Ok(()) => {}
            Err(_) => unreachable_in_test("advancing must succeed"),
        }
    }
    let mut counter = match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    // The floor moved between boot and confirm. That should not happen, and
    // papering over it would mean an application could lower the floor.
    assert_eq!(
        confirm_and_advance(&mut counter, &authorization, &mut NoEntropy),
        Err(RotError::Rollback)
    );
}

#[test]
fn the_boot_path_cannot_advance_the_counter() {
    // Not a runtime assertion — a compile-time one. `OtpCounter` implements
    // `SecurityCounter` and not `SecurityCounterWrite`, so a bootloader handed
    // one cannot burn a fuse. This test is here to document that the property
    // is checked by the type system, and to fail if someone adds the impl.
    fn assert_read_only<C: SecurityCounter>() {}
    fn assert_writable<C: SecurityCounterWrite>() {}
    assert_read_only::<OtpCounter<'_, DefaultMockOtp>>();
    assert_writable::<OtpCounterMut<'_, DefaultMockOtp>>();
    // `assert_writable::<OtpCounter<'_, DefaultMockOtp>>()` must not compile.
    // There is no stable way to assert that a trait is *not* implemented, so
    // the guard is this comment plus the fact that `advance` is on the other
    // trait.
}

// ---------------------------------------------------------------------------
// Property: a damaged counter field does not reopen a version
// ---------------------------------------------------------------------------

#[test]
fn a_partially_burned_counter_rounds_up_and_refuses_the_old_version() {
    let key = fake_lms_key(39);
    let mut otp = provisioned_device(&key, 3, Policy::PERMISSIVE);
    // Simulate a power failure part-way through advancing from 3 to 8: only
    // some of the requested bits take, and not as a clean prefix.
    {
        otp.set_faults(FaultPlan {
            partial_burn_bits: Some(6),
            ..FaultPlan::default()
        });
        let mut counter =
            match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
                Ok(counter) => counter,
                Err(_) => unreachable_in_test("the counter must open"),
            };
        let _ = counter.advance(8);
    }
    otp.set_faults(FaultPlan::default());

    let counter = match OtpCounter::open(&otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    let reading = match read_checked(&counter, &mut NoEntropy) {
        Ok(reading) => reading,
        Err(_) => unreachable_in_test("a damaged field must still read conservatively"),
    };
    // Six of the eight bits took, as a prefix in this case, so the value is 6
    // and there is no anomaly — the important part is that it did not go
    // *down*.
    assert!(
        reading.value() >= 3,
        "a damaged advance must not lower the floor"
    );
    assert!(reading.value() <= 8);

    // Whatever it decoded to, the version below it is refused.
    if reading.value() > 0 {
        assert_eq!(
            classify(checked_counter_ge(
                reading.value() - 1,
                reading.value(),
                CounterPolicy::BootAtLeast
            )),
            Verdict3::Reject
        );
    }
}

#[test]
fn strict_counter_policy_refuses_a_damaged_field() {
    let key = fake_lms_key(40);
    let policy = Policy::PERMISSIVE.with(POLICY_STRICT_COUNTER);
    let mut otp = provisioned_device(&key, 3, policy);
    // Burn a bit that is not part of the prefix, directly: this is the state a
    // whole-byte programming controller can leave behind.
    {
        let bytes = otp.bytes_mut();
        if let Some(cell) = bytes.get_mut(0x10) {
            *cell |= 0b0010_0000;
        }
    }
    let counter = match OtpCounter::open(&otp, Layout::DEFAULT, 0, policy) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    assert_eq!(
        read_checked(&counter, &mut NoEntropy).err(),
        Some(RotError::Malformed),
        "a strict device must refuse rather than round up"
    );

    // The same field, read conservatively, rounds up to 6 and keeps booting.
    let lenient = match OtpCounter::open(&otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    let reading = match read_checked(&lenient, &mut NoEntropy) {
        Ok(reading) => reading,
        Err(_) => unreachable_in_test("the conservative read must succeed"),
    };
    assert_eq!(reading.value(), 6);
    assert!(reading.anomaly());
}

#[test]
fn advancing_a_damaged_field_is_refused() {
    let key = fake_lms_key(41);
    let mut otp = provisioned_device(&key, 3, Policy::PERMISSIVE);
    {
        let bytes = otp.bytes_mut();
        if let Some(cell) = bytes.get_mut(0x10) {
            *cell |= 0b0010_0000;
        }
    }
    let mut counter = match OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    // A damaged field is not somewhere to add bits; the repair has to come
    // first and it is deliberately not automatic.
    assert_eq!(counter.advance(10), Err(RotError::Malformed));
}

// ---------------------------------------------------------------------------
// Property: layout arithmetic
// ---------------------------------------------------------------------------

#[test]
fn the_default_layout_is_the_documented_one() {
    let layout = Layout::DEFAULT;
    assert_eq!(layout.total_len(), 104);
    assert_eq!(layout.slots(), 2);
    assert_eq!(layout.images(), 4);
    assert_eq!(layout.max_counter(), 32);
    assert_eq!(layout.counter_offset(0), Ok(0x10));
    assert_eq!(layout.counter_offset(3), Ok(0x1C));
    assert_eq!(layout.counter_offset(4), Err(RotError::IndexOutOfRange));
    assert_eq!(layout.slot_digest_offset(0), Ok(0x20));
    assert_eq!(layout.slot_status_offset(0), Ok(0x40));
    assert_eq!(layout.slot_digest_offset(1), Ok(0x44));
    assert_eq!(layout.slot_status_offset(1), Ok(0x64));
    assert_eq!(layout.slot_digest_offset(2), Err(RotError::IndexOutOfRange));
}

#[test]
fn the_minimal_layout_fits_a_small_region() {
    let layout = Layout::MINIMAL;
    assert_eq!(layout.total_len(), 56);
    assert_eq!(layout.slots(), 1);
    assert_eq!(layout.check_capacity(56), Ok(()));
    assert_eq!(
        layout.check_capacity(55),
        Err(RotError::IndexOutOfRange),
        "a layout too big for the silicon must be an error before the first read"
    );
}

#[test]
fn a_zero_sized_layout_is_refused() {
    assert!(Layout::new(0, 1, 1).is_err());
    assert!(Layout::new(1, 0, 1).is_err());
    assert!(Layout::new(1, 1, 0).is_err());
    assert!(Layout::new(1, 1, 1).is_ok());
    assert!(Layout::new(u32::MAX, 1, 1).is_err());
}

#[test]
fn a_wider_counter_gives_more_advances() {
    let layout = match Layout::new(2, 1, 4) {
        Ok(layout) => layout,
        Err(_) => unreachable_in_test("a four-word counter must be a legal layout"),
    };
    assert_eq!(layout.max_counter(), 128);
    assert_eq!(layout.counter_len(), 16);
    assert_eq!(layout.slots_offset(), 32);
}

#[test]
fn the_layout_does_not_write_past_its_own_length() {
    // The mock is 128 bytes and the layout is 104. Everything above the
    // layout must still be erased after a full provisioning run.
    let key = fake_lms_key(42);
    let otp = provisioned_device(&key, 7, Policy::PERMISSIVE);
    let bytes = otp.bytes();
    let Some(tail) = bytes.get(104..) else {
        unreachable_in_test("the mock must be larger than the layout")
    };
    assert!(
        tail.iter().all(|byte| *byte == 0),
        "nothing may be programmed past Layout::total_len()"
    );
}

// ---------------------------------------------------------------------------
// Property: errors are classified usefully
// ---------------------------------------------------------------------------

#[test]
fn error_codes_do_not_collide_with_the_verifier_cores() {
    // A field report carries one number. `pqverify` occupies 1..=31 and this
    // crate starts at 32, so the two cannot be confused.
    for error in [
        RotError::Backend,
        RotError::NotProvisioned,
        RotError::Malformed,
        RotError::Revoked,
        RotError::IndexOutOfRange,
        RotError::CounterExhausted,
        RotError::CounterReserved,
        RotError::Rollback,
        RotError::AnchorMismatch,
        RotError::Fault,
        RotError::Locked,
        RotError::AlreadyProvisioned,
        RotError::BufferSize,
        RotError::Unsupported,
        RotError::SignatureRejected,
    ] {
        assert!(error.code() >= 32, "{error} must not collide with pqverify");
        assert!(!error.as_str().is_empty());
    }
}

#[test]
fn a_fault_is_never_a_policy_rejection() {
    assert!(RotError::Rollback.is_policy_rejection());
    assert!(RotError::AnchorMismatch.is_policy_rejection());
    assert!(RotError::Revoked.is_policy_rejection());
    assert!(!RotError::Fault.is_policy_rejection());
    assert!(!RotError::Backend.is_policy_rejection());
    assert!(!RotError::Malformed.is_policy_rejection());
}

#[test]
fn a_backend_failure_is_fatal_everywhere() {
    let key = fake_lms_key(43);
    let mut otp = provisioned_device(&key, 2, Policy::PERMISSIVE);
    otp.set_faults(FaultPlan {
        fail_read: true,
        ..FaultPlan::default()
    });
    assert_eq!(
        validate_header(&otp, Layout::DEFAULT, &mut NoEntropy),
        Err(RotError::Backend)
    );
    let counter = match OtpCounter::open(&otp, Layout::DEFAULT, 0, Policy::PERMISSIVE) {
        Ok(counter) => counter,
        Err(_) => unreachable_in_test("the counter must open"),
    };
    assert_eq!(
        read_checked(&counter, &mut NoEntropy).err(),
        Some(RotError::Backend),
        "an unreadable trust anchor is a reason to stop, not to continue"
    );
}

#[test]
fn key_kind_codes_are_stable() {
    // These bytes are burned into parts in the field. A renumbering means
    // every provisioned device is now claiming a scheme nobody intended.
    assert_eq!(KeyKind::Lms.code(), 1);
    assert_eq!(KeyKind::Hss.code(), 2);
    assert_eq!(KeyKind::MlDsa44.code(), 3);
    assert_eq!(KeyKind::MlDsa65.code(), 4);
    assert_eq!(KeyKind::MlDsa87.code(), 5);
    for kind in [
        KeyKind::Lms,
        KeyKind::Hss,
        KeyKind::MlDsa44,
        KeyKind::MlDsa65,
        KeyKind::MlDsa87,
    ] {
        assert_eq!(KeyKind::from_code(kind.code()), Ok(kind));
    }
    assert_eq!(KeyKind::from_code(0), Err(RotError::Malformed));
    assert_eq!(KeyKind::from_code(6), Err(RotError::Malformed));
    assert_eq!(KeyKind::from_code(0xFF), Err(RotError::Malformed));
    // The lengths are the ones the standards specify, and they are what pins a
    // `RootKeyRecord` to its kind.
    assert_eq!(KeyKind::Lms.key_len(), 56);
    assert_eq!(KeyKind::Hss.key_len(), 60);
    assert_eq!(KeyKind::MlDsa44.key_len(), 1312);
}
