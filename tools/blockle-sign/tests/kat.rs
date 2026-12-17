//! End-to-end known-answer test for the `vectors` path.
//!
//! It loads the committed RFC 8554 vectors, builds the demo artifact set, and
//! asserts that every artifact behaves the way its manifest label claims —
//! using the real `pqverify` verifier and the real `blockle-rot` layout/anchor
//! code, i.e. exactly what the device lanes run. If this passes, the artifacts
//! the two device lanes consume are correct by the same standard the device
//! will hold them to.

use std::path::PathBuf;

use blockle_rot::anchor::{anchor_digest, KeyKind, RootKeyRecord};
use blockle_rot::layout::{Layout, MAGIC};
use blockle_rot::thermometer;

use blockle_sign::image::SignedImage;
use blockle_sign::vectors::{build_demo_set, VectorInputs, DEMO_COUNTER_FLOOR};

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crates/pqverify/tests/vectors")
}

#[test]
fn committed_vectors_load_and_verify() {
    // `load` itself verifies both test cases through pqverify; reaching here
    // means the vector directory is the real one.
    VectorInputs::load(&vector_dir()).expect("load RFC 8554 vectors");
}

#[test]
fn demo_images_match_their_verdicts() {
    let inputs = VectorInputs::load(&vector_dir()).unwrap();
    let set = build_demo_set(&inputs).unwrap();

    // The anchored root is Test Case 1.
    let anchored = &inputs.tc1_pub;

    for img in &set.images {
        let decoded = SignedImage::decode(&img.bytes).expect("decode container");
        let verifies_under_anchor =
            pqverify::hss::verify(anchored, &decoded.payload, &decoded.signature).is_ok();
        let counter_ok = decoded.security_counter >= DEMO_COUNTER_FLOOR;

        // The device authorises only when BOTH the signature verifies under the
        // anchored key AND the counter is at least the floor. That is the
        // unanimous rule authorize_boot enforces, modelled here over the two
        // attacker-controlled inputs an image carries.
        let authorized = verifies_under_anchor && counter_ok;
        let expected_authorized = img.expected_verdict == "AUTHORIZED";
        assert_eq!(
            authorized, expected_authorized,
            "{}: sig_ok={verifies_under_anchor} counter_ok={counter_ok} but manifest says {}",
            img.filename, img.expected_verdict
        );
    }
}

#[test]
fn otp_region_carries_the_right_anchor_and_floor() {
    let inputs = VectorInputs::load(&vector_dir()).unwrap();
    let set = build_demo_set(&inputs).unwrap();
    let layout = Layout::DEFAULT;
    let region = &set.otp_region;

    // Magic at offset 0.
    let magic = u32::from_be_bytes([region[0], region[1], region[2], region[3]]);
    assert_eq!(magic, MAGIC, "BRoT magic");

    // Slot 0 digest equals the anchor digest of the Test Case 1 key record.
    let expected = {
        let record = RootKeyRecord::new(KeyKind::Hss, &inputs.tc1_pub).unwrap();
        anchor_digest(0, record)
    };
    let d_off = layout.slot_digest_offset(0).unwrap() as usize;
    assert_eq!(
        &region[d_off..d_off + 32],
        &expected,
        "slot-0 anchor digest"
    );
    assert_eq!(set.slot0_digest, expected);

    // Image-0 counter decodes to the floor.
    let c_off = layout.counter_offset(0).unwrap() as usize;
    let clen = layout.counter_len() as usize;
    let reading = thermometer::decode_conservative(&region[c_off..c_off + clen]).unwrap();
    assert_eq!(
        reading.value(),
        DEMO_COUNTER_FLOOR,
        "image-0 rollback floor"
    );
}

#[test]
fn wrong_key_fails_the_anchor_compare() {
    // The dedicated anchor-mismatch fixture: hashing the Test Case 2 key record
    // against slot 0 (a Test Case 1 digest) must NOT match.
    let inputs = VectorInputs::load(&vector_dir()).unwrap();
    let set = build_demo_set(&inputs).unwrap();

    let wrong = {
        let record = RootKeyRecord::new(KeyKind::Hss, &set.wrong_key_sector).unwrap();
        anchor_digest(0, record)
    };
    assert_ne!(
        wrong, set.slot0_digest,
        "Test Case 2 key must not hash to the Test Case 1 anchor"
    );
}
