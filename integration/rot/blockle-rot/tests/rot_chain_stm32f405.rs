//! The STM32F405 chain-of-trust, exercised end to end against the software
//! model.
//!
//! This file is the Phase 3 "rot-chain" demonstration: it provisions the `BRoT`
//! root at the modelled OTP area, then drives [`blockle_rot::stm32f405`]'s
//! stage-0 decision through every outcome the plan calls out —
//!
//! * a good RFC-vector image is **AUTHORIZED**, and the authorisation reports
//!   `backend_class = SoftwareMock` (the honesty label, asserted here so
//!   relabelling the mock to look better breaks this test);
//! * a tampered image, a wrong-key image, and a rolled-back counter are each
//!   **REFUSED**, with the distinct error the combined decision attributes;
//! * the anti-rollback logic — thermometer conservative decode of a partial
//!   burn, and the unanimous verdict faulting on disagreement — runs against
//!   the mock;
//! * the application (never the stub) raises the rollback floor through
//!   `confirm_and_advance`, after which an older-but-valid image is refused.
//!
//! The "signed image" is the official RFC 8554 Appendix F Test Case 1 payload +
//! signature + public key — the exact bytes the verifier's own tests require it
//! to accept, taken from `pqverify`'s fixtures with no copy or fork. So the demo
//! introduces **no new cryptography**: it runs a known-answer the verifier is
//! already required to produce. The anti-rollback counter is modelled as the
//! independent signed-header field the plan specifies, alongside that payload.
//!
//! Gated on the `mock` feature because it reaches `blockle_rot::mock`; `make
//! test` runs it under `cargo test --features mock`.

#![cfg(feature = "mock")]

use blockle_rot::mock::MockOtp;
use blockle_rot::stm32f405;
use blockle_rot::{
    confirm_and_advance, thermometer, verdict, AdvanceOutcome, BackendClass, KeyKind,
    OtpCounterMut, RootKeyRecord, RotError, SignedCounter,
};
use pqverify::fi::{NoEntropy, Verdict3};

// ---------------------------------------------------------------------------
// The RFC 8554 Appendix F vectors — the same bytes the verifier is tested with.
// ---------------------------------------------------------------------------

/// Trust root: RFC 8554 Test Case 1 HSS public key, 2 levels (60 bytes).
const TC1_PUB: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc1_pub.bin");
/// The "image": RFC 8554 Test Case 1 message (162 bytes).
const TC1_MSG: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc1_msg.bin");
/// The detached HSS signature over [`TC1_MSG`] under [`TC1_PUB`].
const TC1_SIG: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc1_sig.bin");
/// A different, well-formed HSS public key (Test Case 2): a valid root, but not
/// the one that signed [`TC1_SIG`]. The "wrong key".
const TC2_PUB: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc2_pub.bin");

/// The modelled OTP region: 512 bytes, matching the STM32F405 data area.
///
/// **A RAM array, not a fuse** — see [`blockle_rot::stm32f405`] and
/// [`blockle_rot::mock`]. Its `CLASS` is [`BackendClass::SoftwareMock`], which
/// is the whole point of this demo's honesty.
type Otp = MockOtp<512>;

/// The in-flash root key record (the correct one).
fn root_record() -> RootKeyRecord<'static> {
    RootKeyRecord::new(stm32f405::ROOT_KEY_KIND, TC1_PUB).expect("TC1 pub is a 60-byte HSS key")
}

/// A freshly provisioned device: `BRoT` header + slot 0 anchored to the TC1
/// root + image-0 floor at `floor`, locked per the field policy.
fn provisioned(floor: u32) -> Otp {
    let mut otp = Otp::erased();
    stm32f405::provision_brot(&mut otp, 0, root_record(), floor, stm32f405::field_policy())
        .expect("software-modelled provisioning succeeds");
    otp
}

// ---------------------------------------------------------------------------
// AUTHORIZED: the good RFC-vector image
// ---------------------------------------------------------------------------

#[test]
fn good_image_is_authorized_and_labelled_software_mock() {
    let otp = provisioned(3);
    let mut entropy = NoEntropy;

    let commitment = stm32f405::authorize_stage1(
        &otp,
        0,
        // The image's signed-header counter equals the device floor; BootAtLeast
        // must accept equality or the device cannot boot what is installed.
        SignedCounter::from_signed_region(3),
        root_record(),
        &mut entropy,
        |anchored| stm32f405::hss_image_verdict(anchored.key(), TC1_MSG, TC1_SIG),
        || stm32f405::STAGE1_SLOT_BASE,
    )
    .expect("a good RFC-vector image is authorized");

    let (entry, authorization) = commitment.take().expect("the commitment takes");

    // The handoff target is the stage-1 slot, and nothing else reaches it.
    assert_eq!(entry, stm32f405::STAGE1_SLOT_BASE);

    // The honesty label. A release test fails on exactly this value.
    assert_eq!(authorization.backend_class(), BackendClass::SoftwareMock);
    assert!(!authorization.is_trust_anchor());
    assert!(!BackendClass::SoftwareMock.is_trust_anchor());

    assert_eq!(authorization.slot(), 0);
    assert_eq!(authorization.device_counter(), 3);
    assert_eq!(authorization.image_counter(), 3);
    assert_eq!(authorization.slot_locked(), Some(true));
}

// ---------------------------------------------------------------------------
// REFUSED: tampered, wrong-key, rolled-back
// ---------------------------------------------------------------------------

#[test]
fn tampered_image_is_refused_as_signature_rejected() {
    let otp = provisioned(3);
    let mut entropy = NoEntropy;

    // One flipped bit in the payload — the plan's tamper negative.
    let mut tampered = [0u8; 162];
    tampered.copy_from_slice(TC1_MSG);
    tampered[0] ^= 0x01;

    let result = stm32f405::authorize_stage1(
        &otp,
        0,
        SignedCounter::from_signed_region(3),
        root_record(),
        &mut entropy,
        |anchored| stm32f405::hss_image_verdict(anchored.key(), &tampered, TC1_SIG),
        || stm32f405::STAGE1_SLOT_BASE,
    );

    assert_eq!(result.err(), Some(RotError::SignatureRejected));
}

#[test]
fn wrong_key_in_flash_is_refused_as_anchor_mismatch() {
    let otp = provisioned(3);
    let mut entropy = NoEntropy;

    // The in-flash key is a valid HSS root, but not the one hashed into the
    // slot digest. The hardened anchor compare rejects before the signature
    // matters.
    let wrong = RootKeyRecord::new(KeyKind::Hss, TC2_PUB).expect("TC2 pub is a 60-byte HSS key");

    let result = stm32f405::authorize_stage1(
        &otp,
        0,
        SignedCounter::from_signed_region(3),
        wrong,
        &mut entropy,
        |anchored| stm32f405::hss_image_verdict(anchored.key(), TC1_MSG, TC1_SIG),
        || stm32f405::STAGE1_SLOT_BASE,
    );

    assert_eq!(result.err(), Some(RotError::AnchorMismatch));
}

#[test]
fn rolled_back_counter_is_refused_as_rollback() {
    let otp = provisioned(3);
    let mut entropy = NoEntropy;

    // A correctly-signed, correctly-anchored image, but its counter is below
    // the device floor of 3: an older release, refused.
    let result = stm32f405::authorize_stage1(
        &otp,
        0,
        SignedCounter::from_signed_region(2),
        root_record(),
        &mut entropy,
        |anchored| stm32f405::hss_image_verdict(anchored.key(), TC1_MSG, TC1_SIG),
        || stm32f405::STAGE1_SLOT_BASE,
    );

    assert_eq!(result.err(), Some(RotError::Rollback));
}

// ---------------------------------------------------------------------------
// Anti-rollback logic, against the mock
// ---------------------------------------------------------------------------

#[test]
fn partial_burn_counter_decodes_up_and_flags_the_anomaly() {
    // A power failure mid-advance left a non-prefix pattern in image 0's
    // thermometer field (0b0010_1111: five bits set, highest at index 5).
    let mut otp = provisioned(0);
    let counter_offset = 0x10; // BRoT image-0 counter, per the layout.
    otp.bytes_mut()[counter_offset] = 0b0010_1111;

    let mut entropy = NoEntropy;
    let policy = stm32f405::read_policy(&otp, &mut entropy).expect("header reads");
    let counter =
        blockle_rot::OtpCounter::open(&otp, stm32f405::BROT_LAYOUT, 0, policy).expect("counter");

    let reading = {
        use blockle_rot::SecurityCounter as _;
        counter.read(&mut entropy).expect("conservative decode succeeds")
    };

    // Conservative: the floor is rounded UP (6, not the popcount 5), so a
    // damaged field never opens a rollback window, and the damage is reported.
    assert_eq!(reading.value(), 6);
    assert!(reading.anomaly());
}

#[test]
fn thermometer_decode_contract_direct() {
    let damaged = [0b0010_1111u8, 0, 0, 0];

    let conservative = thermometer::decode_conservative(&damaged).expect("conservative decodes");
    assert_eq!(conservative.value(), 6);
    assert_eq!(conservative.burned(), 5);
    assert!(conservative.anomaly());

    // Strict refuses a non-prefix field outright — the opt-in availability-over-
    // rollback-window choice.
    assert_eq!(thermometer::decode_strict(&damaged).err(), Some(RotError::Malformed));

    // A clean prefix: popcount and highest-bit agree, no anomaly.
    let clean = thermometer::decode_conservative(&[0b0000_0111u8, 0, 0, 0]).expect("clean");
    assert_eq!(clean.value(), 3);
    assert!(!clean.anomaly());
}

#[test]
fn unanimous_verdict_faults_on_disagreement() {
    // Two accepts and a fault combine to a fault, never an accept.
    let mixed = verdict::unanimous(&[verdict::accept(), verdict::accept(), verdict::fault()]);
    assert_eq!(mixed.classify(), Verdict3::Fault);

    // Three clean accepts is the only accepting combination.
    let all = verdict::unanimous(&[verdict::accept(), verdict::accept(), verdict::accept()]);
    assert_eq!(all.classify(), Verdict3::Accept);

    // An honest reject among accepts is a clean reject.
    let one_no = verdict::unanimous(&[verdict::accept(), verdict::reject(), verdict::accept()]);
    assert_eq!(one_no.classify(), Verdict3::Reject);

    // No evidence is a fault, not a vacuous accept.
    assert_eq!(verdict::unanimous(&[]).classify(), Verdict3::Fault);
}

// ---------------------------------------------------------------------------
// The application raises the floor; the stub cannot
// ---------------------------------------------------------------------------

#[test]
fn application_confirm_raises_floor_then_old_image_refused() {
    let mut otp = provisioned(3);
    let mut entropy = NoEntropy;

    // Stage 0 authorises a newer image (counter 5, floor 3).
    let authorization = stm32f405::authorize_stage1(
        &otp,
        0,
        SignedCounter::from_signed_region(5),
        root_record(),
        &mut entropy,
        |anchored| stm32f405::hss_image_verdict(anchored.key(), TC1_MSG, TC1_SIG),
        || stm32f405::STAGE1_SLOT_BASE,
    )
    .expect("newer image authorized")
    .take()
    .expect("commitment takes")
    .1;

    // The APPLICATION — holding the write capability the stub never had —
    // raises the floor to the image it is now running. The counter advanced to
    // the value checked at boot, not an arbitrary number.
    let outcome = {
        let mut counter = OtpCounterMut::open(
            &mut otp,
            stm32f405::BROT_LAYOUT,
            stm32f405::STAGE1_IMAGE_INDEX,
            stm32f405::field_policy(),
        )
        .expect("counter opens for advancing");
        confirm_and_advance(&mut counter, &authorization, &mut entropy).expect("advance succeeds")
    };
    assert_eq!(outcome, AdvanceOutcome::Advanced(5));

    // Now image 4 — valid signature, valid anchor — is a rollback.
    let refused = stm32f405::authorize_stage1(
        &otp,
        0,
        SignedCounter::from_signed_region(4),
        root_record(),
        &mut entropy,
        |anchored| stm32f405::hss_image_verdict(anchored.key(), TC1_MSG, TC1_SIG),
        || stm32f405::STAGE1_SLOT_BASE,
    );
    assert_eq!(refused.err(), Some(RotError::Rollback));
}

// ---------------------------------------------------------------------------
// The constants and honesty note
// ---------------------------------------------------------------------------

#[test]
fn geometry_and_honesty_note_are_what_the_plan_states() {
    assert_eq!(stm32f405::OTP_BASE, 0x1FFF_7800);
    assert_eq!(stm32f405::STAGE0_STUB_BASE, 0x0800_0000);
    assert_eq!(stm32f405::STAGE1_SLOT_BASE, 0x0802_0000);
    assert_eq!(stm32f405::ROOT_KEY_KIND, KeyKind::Hss);
    assert!(stm32f405::BROT_LAYOUT.total_len() <= stm32f405::OTP_DATA_LEN);
    // The field policy requires the slot lock.
    assert!(stm32f405::field_policy().has(blockle_rot::layout::POLICY_REQUIRE_SLOT_LOCK));
    // The honesty note says, in words, what the backend class says in types.
    assert!(stm32f405::honesty_note().contains("SOFTWARE-MODELLED"));
}
