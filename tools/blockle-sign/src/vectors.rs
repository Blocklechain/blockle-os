//! The primary path: package the committed RFC 8554 Appendix F vectors into the
//! Phase 3 demo artifact set, introducing no new cryptography.
//!
//! The signed "firmware" the demo boots is Test Case 1 verbatim: the payload is
//! the RFC's Test Case 1 message, the signature is its signature, the root is
//! its public key — the exact bytes `crates/pqverify/tests/vectors/` carries
//! and Phase 2 already embeds. The verifier is *required* to accept it (it is a
//! known-answer in `pqverify`'s own test suite), so the demo's happy path is a
//! known-answer test, not a trust-me. Test Case 2's key and a one-bit flip give
//! the wrong-key and tampered negatives; a below-floor counter gives the
//! rollback negative.
//!
//! Every artifact is self-verified here through [`pqverify::hss::verify`] — the
//! exact code the device runs — so this tool fails loudly at pack time if a
//! "good" image would not verify or a "bad" one would.

use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;

use crate::image::{kind, SignedImage};
use crate::provision::{ProvisionSpec, SlotSpec};
use blockle_rot::anchor::KeyKind;
use blockle_rot::layout::{Layout, Policy};

/// The device's provisioned anti-rollback floor for image 0, in the demo. The
/// good image carries exactly this; the rolled-back image carries one less.
pub const DEMO_COUNTER_FLOOR: u32 = 1;

/// The RFC 8554 Appendix F vectors, loaded from disk.
pub struct VectorInputs {
    pub tc1_pub: Vec<u8>,
    pub tc1_msg: Vec<u8>,
    pub tc1_sig: Vec<u8>,
    pub tc2_pub: Vec<u8>,
    pub tc2_msg: Vec<u8>,
    pub tc2_sig: Vec<u8>,
}

impl VectorInputs {
    /// Load the six vector files from `dir` and confirm both test cases verify
    /// through `pqverify`. A failure here means the vector directory is wrong,
    /// not that the demo is — so it is a hard error before anything is built.
    ///
    /// # Errors
    ///
    /// Missing or wrong-length files, or a committed vector that does not
    /// verify.
    pub fn load(dir: &Path) -> Result<Self> {
        let read = |name: &str| -> Result<Vec<u8>> {
            std::fs::read(dir.join(name))
                .with_context(|| format!("reading vector {name} from {}", dir.display()))
        };
        let inputs = VectorInputs {
            tc1_pub: read("tc1_pub.bin")?,
            tc1_msg: read("tc1_msg.bin")?,
            tc1_sig: read("tc1_sig.bin")?,
            tc2_pub: read("tc2_pub.bin")?,
            tc2_msg: read("tc2_msg.bin")?,
            tc2_sig: read("tc2_sig.bin")?,
        };

        if inputs.tc1_pub.len() != 60 || inputs.tc2_pub.len() != 60 {
            bail!("HSS public keys must be 60 bytes; vector directory is wrong");
        }

        // The committed known-answers must hold, or nothing built on them means
        // anything.
        pqverify::hss::verify(&inputs.tc1_pub, &inputs.tc1_msg, &inputs.tc1_sig)
            .map_err(|e| anyhow!("committed Test Case 1 vector does not verify: {e:?}"))?;
        pqverify::hss::verify(&inputs.tc2_pub, &inputs.tc2_msg, &inputs.tc2_sig)
            .map_err(|e| anyhow!("committed Test Case 2 vector does not verify: {e:?}"))?;

        Ok(inputs)
    }
}

/// A single emitted image, with the verdict the device lanes must reach.
pub struct DemoImage {
    pub filename: &'static str,
    pub bytes: Vec<u8>,
    pub role: &'static str,
    pub security_counter: u32,
    /// `"AUTHORIZED"` or `"REFUSED"`.
    pub expected_verdict: &'static str,
    /// For a refusal, which of the three verdicts says no.
    pub refusal_reason: Option<&'static str>,
    pub payload_len: usize,
    pub signature_len: usize,
}

/// The full artifact set the two device lanes consume.
pub struct DemoSet {
    /// The software-modelled BRoT OTP region.
    pub otp_region: Vec<u8>,
    pub otp_layout: Layout,
    /// SHA-256 anchor digest in slot 0.
    pub slot0_digest: [u8; 32],
    /// The root key as it sits in the device's write-protected flash sector.
    pub root_key: Vec<u8>,
    pub root_key_kind: KeyKind,
    /// A wrong root key (Test Case 2) for the dedicated anchor-mismatch fixture:
    /// hashing this against slot 0's Test Case 1 digest must fail the anchor
    /// compare before any signature work.
    pub wrong_key_sector: Vec<u8>,
    pub image0_counter_floor: u32,
    pub images: Vec<DemoImage>,
}

/// Build the demo artifact set from the loaded vectors.
///
/// # Errors
///
/// If any self-verification contradicts the verdict an artifact is labelled
/// with (a packaging bug), or if the OTP region cannot be laid out.
pub fn build_demo_set(v: &VectorInputs) -> Result<DemoSet> {
    let floor = DEMO_COUNTER_FLOOR;

    // --- the software-modelled OTP region -------------------------------
    // Slot 0 anchors Test Case 1 (the booting root). Slot 1 anchors Test Case 2
    // so the rotation path has a second active slot to point at. Policy stays
    // permissive: a boot path must not set POLICY_UPDATE_STRICTLY_GREATER, which
    // would refuse the very image installed on the device.
    let spec = ProvisionSpec {
        layout: Layout::DEFAULT,
        policy: Policy::PERMISSIVE,
        image_counters: vec![floor],
        slots: vec![
            SlotSpec {
                kind: KeyKind::Hss,
                public_key: v.tc1_pub.clone(),
            },
            SlotSpec {
                kind: KeyKind::Hss,
                public_key: v.tc2_pub.clone(),
            },
        ],
        pad_to: None,
    };
    let otp_region = spec.build()?;
    let slot0_digest = ProvisionSpec::slot_digest(
        0,
        &SlotSpec {
            kind: KeyKind::Hss,
            public_key: v.tc1_pub.clone(),
        },
    )?;

    // --- good: Test Case 1 verbatim, counter at the floor ---------------
    let good = SignedImage {
        key_kind: kind::HSS,
        security_counter: floor,
        software_modelled_rot: true,
        payload: v.tc1_msg.clone(),
        signature: v.tc1_sig.clone(),
        public_key: Some(v.tc1_pub.clone()),
        note: Some("RFC 8554 Appendix F Test Case 1 (known-answer)".into()),
    };
    // Must verify under the anchored Test Case 1 key.
    pqverify::hss::verify(&v.tc1_pub, &good.payload, &good.signature)
        .map_err(|e| anyhow!("good image fails verification — packaging bug: {e:?}"))?;

    // --- tampered: one-bit flip in the payload --------------------------
    let mut tampered_payload = v.tc1_msg.clone();
    let first = tampered_payload
        .first_mut()
        .ok_or_else(|| anyhow!("Test Case 1 message is empty"))?;
    *first ^= 0x01;
    // Must now fail under the same key — the whole point of the negative.
    if pqverify::hss::verify(&v.tc1_pub, &tampered_payload, &v.tc1_sig).is_ok() {
        bail!("tampered image still verifies — a one-bit flip was not detected");
    }
    let tampered = SignedImage {
        key_kind: kind::HSS,
        security_counter: floor,
        software_modelled_rot: true,
        payload: tampered_payload,
        signature: v.tc1_sig.clone(),
        public_key: Some(v.tc1_pub.clone()),
        note: Some("Test Case 1 payload with bit 0 of byte 0 flipped".into()),
    };

    // --- wrong key: a valid Test Case 2 signature, judged by TC1 --------
    // Self-consistent (verifies under TC2), but the device anchors TC1, so
    // verifying it under the anchored key must fail.
    pqverify::hss::verify(&v.tc2_pub, &v.tc2_msg, &v.tc2_sig)
        .map_err(|e| anyhow!("Test Case 2 vector does not verify: {e:?}"))?;
    if pqverify::hss::verify(&v.tc1_pub, &v.tc2_msg, &v.tc2_sig).is_ok() {
        bail!("Test Case 2 signature verifies under the Test Case 1 key — impossible");
    }
    let wrong_key = SignedImage {
        key_kind: kind::HSS,
        security_counter: floor,
        software_modelled_rot: true,
        payload: v.tc2_msg.clone(),
        signature: v.tc2_sig.clone(),
        public_key: Some(v.tc2_pub.clone()),
        note: Some("Test Case 2, signed by the wrong key relative to the anchored root".into()),
    };

    // --- rolled back: good signature, counter below the floor -----------
    let rolled_back = SignedImage {
        key_kind: kind::HSS,
        security_counter: floor.saturating_sub(1),
        software_modelled_rot: true,
        payload: v.tc1_msg.clone(),
        signature: v.tc1_sig.clone(),
        public_key: Some(v.tc1_pub.clone()),
        note: Some("Test Case 1 with a security counter below the device floor".into()),
    };

    let images = vec![
        DemoImage {
            filename: "image-good.bin",
            payload_len: good.payload.len(),
            signature_len: good.signature.len(),
            bytes: good.encode(),
            role: "valid firmware; all three verdicts accept",
            security_counter: floor,
            expected_verdict: "AUTHORIZED",
            refusal_reason: None,
        },
        DemoImage {
            filename: "image-tampered.bin",
            payload_len: tampered.payload.len(),
            signature_len: tampered.signature.len(),
            bytes: tampered.encode(),
            role: "tampered payload; signature verdict rejects",
            security_counter: floor,
            expected_verdict: "REFUSED",
            refusal_reason: Some("signature (SignatureRejected)"),
        },
        DemoImage {
            filename: "image-wrongkey.bin",
            payload_len: wrong_key.payload.len(),
            signature_len: wrong_key.signature.len(),
            bytes: wrong_key.encode(),
            role: "signed by the wrong key; signature verdict rejects under the anchored root",
            security_counter: floor,
            expected_verdict: "REFUSED",
            refusal_reason: Some("signature (SignatureRejected)"),
        },
        DemoImage {
            filename: "image-rolledback.bin",
            payload_len: rolled_back.payload.len(),
            signature_len: rolled_back.signature.len(),
            bytes: rolled_back.encode(),
            role: "valid signature, stale version; rollback verdict rejects",
            security_counter: floor.saturating_sub(1),
            expected_verdict: "REFUSED",
            refusal_reason: Some("rollback (Rollback)"),
        },
    ];

    Ok(DemoSet {
        otp_region,
        otp_layout: Layout::DEFAULT,
        slot0_digest,
        root_key: v.tc1_pub.clone(),
        root_key_kind: KeyKind::Hss,
        wrong_key_sector: v.tc2_pub.clone(),
        image0_counter_floor: floor,
        images,
    })
}
