//! The porting contract, exercised through the public API only.
//!
//! `src/tests.rs` tests the internals. This file tests what a vendor actually
//! has to do: implement one trait, open the layer over it, and get a
//! fail-closed boot decision. If this file stops compiling, a port stops
//! compiling.
//!
//! It is also the check that the `mock` feature builds. The mock is compiled
//! automatically under `cfg(test)`, so the unit tests would pass even if the
//! feature gate were wrong; this crate is a separate compilation unit that
//! reaches `blockle_rot::mock` only through the feature.

#![cfg(feature = "mock")]

use blockle_rot::{
    anchor_digest, authorize_boot, confirm_and_advance, mock::DefaultMockOtp, mock::MockOtp,
    provision_header, verdict, AdvanceOutcome, BackendClass, BootRequest, CounterPolicy,
    KeyAnchorsWrite, KeyKind, Layout, OtpAnchors, OtpAnchorsMut, OtpBackend, OtpCounter,
    OtpCounterMut, Policy, Region, RootKeyRecord, RotError, SecurityCounterWrite, SignedCounter,
};
use pqverify::fi::NoEntropy;

/// A port, in full. Everything a vendor writes for a part with byte-addressable
/// OTP is in this block.
///
/// Here the storage is a RAM array, which is why `CLASS` is
/// `SoftwareMock` — and that value is the honest one for a RAM array. A real
/// port's five methods talk to the part's OTP controller and its `CLASS` is
/// `OneTimeProgrammable`, and that one word is the entire difference between a
/// trust anchor and a demonstration.
struct ExamplePort {
    bytes: [u8; 128],
    /// One flag per region, because [`OtpBackend::program`] is told which
    /// region it is writing. A part with one lock bit for the whole user OTP
    /// would answer every region from that bit — and would then be unable to
    /// raise its own rollback floor once locked, which is a product decision
    /// rather than a detail.
    locked_header: bool,
    locked_counters: bool,
    locked_slots: [bool; 2],
}

impl ExamplePort {
    const fn new() -> Self {
        Self {
            bytes: [0u8; 128],
            locked_header: false,
            locked_counters: false,
            locked_slots: [false; 2],
        }
    }
}

impl OtpBackend for ExamplePort {
    const CLASS: BackendClass = BackendClass::SoftwareMock;

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError> {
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

    fn program(&mut self, region: Region, offset: u32, bits: &[u8]) -> Result<(), RotError> {
        if self.is_locked(region)? {
            return Err(RotError::Locked);
        }
        let Ok(offset) = usize::try_from(offset) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(end) = offset.checked_add(bits.len()) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(window) = self.bytes.get_mut(offset..end) else {
            return Err(RotError::IndexOutOfRange);
        };
        // The only transition OTP can make: bits go from 0 to 1.
        for (cell, wanted) in window.iter_mut().zip(bits.iter()) {
            *cell |= *wanted;
        }
        Ok(())
    }

    fn is_locked(&self, region: Region) -> Result<bool, RotError> {
        match region {
            Region::Header => Ok(self.locked_header),
            Region::Counters => Ok(self.locked_counters),
            Region::KeySlot(index) => {
                let Ok(index) = usize::try_from(index) else {
                    return Err(RotError::IndexOutOfRange);
                };
                self.locked_slots
                    .get(index)
                    .copied()
                    .ok_or(RotError::IndexOutOfRange)
            }
            // `Region` is #[non_exhaustive], so a port needs a catch-all. The
            // conservative answer for an unknown region is "locked": refusing
            // a write this build does not understand is safe, allowing one is
            // not.
            _ => Ok(true),
        }
    }

    fn lock(&mut self, region: Region) -> Result<(), RotError> {
        match region {
            Region::Header => self.locked_header = true,
            Region::Counters => self.locked_counters = true,
            Region::KeySlot(index) => {
                let Ok(index) = usize::try_from(index) else {
                    return Err(RotError::IndexOutOfRange);
                };
                let Some(slot) = self.locked_slots.get_mut(index) else {
                    return Err(RotError::IndexOutOfRange);
                };
                *slot = true;
            }
            _ => return Err(RotError::Unsupported),
        }
        Ok(())
    }

    fn capacity(&self) -> u32 {
        128
    }
}

fn fake_lms_key(seed: u8) -> [u8; 56] {
    let mut key = [0u8; 56];
    for (index, byte) in key.iter_mut().enumerate() {
        let index = u8::try_from(index & 0xFF).unwrap_or(0);
        *byte = seed ^ index.wrapping_mul(31).wrapping_add(7);
    }
    key
}

#[test]
fn a_port_gets_a_working_fail_closed_boot_decision() {
    let layout = Layout::DEFAULT;
    let key = fake_lms_key(7);
    let record = RootKeyRecord::new(KeyKind::Lms, &key).expect("a 56-byte LMS key");
    let mut port = ExamplePort::new();

    // --- factory --------------------------------------------------------
    provision_header(&mut port, layout, Policy::PERMISSIVE).expect("header");
    {
        let digest = anchor_digest(0, record);
        let mut anchors = OtpAnchorsMut::open(&mut port, layout).expect("anchors");
        anchors
            .provision(0, &digest, KeyKind::Lms)
            .expect("provision");
        anchors.lock(0).expect("lock");
    }
    {
        let mut counter =
            OtpCounterMut::open(&mut port, layout, 0, Policy::PERMISSIVE).expect("counter");
        counter.advance(4).expect("advance");
    }

    // --- boot -----------------------------------------------------------
    let policy = blockle_rot::validate_header(&port, layout, &mut NoEntropy).expect("validate");
    let anchors = OtpAnchors::open(&port, layout).expect("anchors");
    let counter = OtpCounter::open(&port, layout, 0, policy).expect("counter");
    let request = BootRequest {
        slot: 0,
        image_counter: SignedCounter::from_signed_region(9),
        root_key: record,
        counter_policy: CounterPolicy::BootAtLeast,
    };
    let commitment = authorize_boot(
        &anchors,
        &counter,
        &request,
        policy,
        &mut NoEntropy,
        // A real caller verifies the image here, with the key the anchor check
        // validated. `fi::verify_lms_redundant` already returns a verdict.
        |_anchored| verdict::accept(),
        || 0x0800_4000u32,
    )
    .expect("a good image on a good device must authorise");
    let (entry, authorization) = commitment.take().expect("take");

    assert_eq!(entry, 0x0800_4000);
    assert_eq!(authorization.device_counter(), 4);
    assert_eq!(authorization.image_counter(), 9);
    assert_eq!(authorization.slot_locked(), Some(true));
    // The port said SoftwareMock, so the authorisation says so too.
    assert_eq!(authorization.backend_class(), BackendClass::SoftwareMock);
    assert!(!authorization.is_trust_anchor());

    // --- confirm --------------------------------------------------------
    {
        let mut counter = OtpCounterMut::open(&mut port, layout, 0, policy).expect("counter");
        // Slot 0 is locked; the counter region is not, which is exactly the
        // configuration a device that still takes updates needs. Locking
        // `Region::Counters` would end this device's ability to raise its own
        // rollback floor.
        assert_eq!(
            confirm_and_advance(&mut counter, &authorization, &mut NoEntropy),
            Ok(AdvanceOutcome::Advanced(9))
        );
    }
}

#[test]
fn an_unlocked_counter_region_can_confirm() {
    let layout = Layout::DEFAULT;
    let key = fake_lms_key(8);
    let record = RootKeyRecord::new(KeyKind::Lms, &key).expect("a 56-byte LMS key");
    // The mock's lock bits are per region, which is what a part that can lock
    // its key slots without locking its counters looks like.
    let mut otp: DefaultMockOtp = MockOtp::erased();

    provision_header(&mut otp, layout, Policy::PERMISSIVE).expect("header");
    {
        let digest = anchor_digest(0, record);
        let mut anchors = OtpAnchorsMut::open(&mut otp, layout).expect("anchors");
        anchors
            .provision(0, &digest, KeyKind::Lms)
            .expect("provision");
    }

    let anchors = OtpAnchors::open(&otp, layout).expect("anchors");
    let counter = OtpCounter::open(&otp, layout, 0, Policy::PERMISSIVE).expect("counter");
    let request = BootRequest {
        slot: 0,
        image_counter: SignedCounter::from_signed_region(3),
        root_key: record,
        counter_policy: CounterPolicy::BootAtLeast,
    };
    let commitment = authorize_boot(
        &anchors,
        &counter,
        &request,
        Policy::PERMISSIVE,
        &mut NoEntropy,
        |_| verdict::accept(),
        || (),
    )
    .expect("authorise");
    let ((), authorization) = commitment.take().expect("take");

    let mut writable =
        OtpCounterMut::open(&mut otp, layout, 0, Policy::PERMISSIVE).expect("counter");
    assert_eq!(
        confirm_and_advance(&mut writable, &authorization, &mut NoEntropy),
        Ok(AdvanceOutcome::Advanced(3))
    );
}

#[test]
fn the_mock_reports_that_it_is_not_a_trust_anchor() {
    // Reachable only through the feature, which is the other thing this file
    // checks.
    assert_eq!(DefaultMockOtp::CLASS, BackendClass::SoftwareMock);
    assert!(!DefaultMockOtp::CLASS.is_trust_anchor());
}
