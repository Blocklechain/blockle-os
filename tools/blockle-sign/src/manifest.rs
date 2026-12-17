//! A machine-readable description of an emitted artifact set.
//!
//! The device lanes and CI read this to know which file is which, what verdict
//! each image must produce, and — loudly — that the root of trust modelled here
//! is software, not silicon. A release check can grep [`Honesty::root_of_trust`]
//! and refuse to treat the emulated anchor as a hardware one.

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::vectors::DemoSet;
use crate::SOFTWARE_MODELLED_LABEL;

/// The top-level manifest.
#[derive(Debug, Serialize)]
pub struct Manifest {
    /// The tool and version that wrote this.
    pub tool: String,
    /// The signed-image container format these files use.
    pub container_format: String,
    /// Where the signed material came from.
    pub source: String,
    /// The honesty block — read it.
    pub honesty: Honesty,
    /// The software-modelled OTP region.
    pub otp: OtpEntry,
    /// The root key sector and the wrong-key anchor-mismatch fixture.
    pub root_key: RootKeyEntry,
    /// The signed images and their required verdicts.
    pub images: Vec<ImageEntry>,
}

/// The claims this tool refuses to let an artifact set make.
#[derive(Debug, Serialize)]
pub struct Honesty {
    /// The software-modelled label, verbatim [`SOFTWARE_MODELLED_LABEL`].
    pub root_of_trust: String,
    /// What is and is not proven by booting against these artifacts.
    pub models: String,
    /// What is explicitly not claimed.
    pub needs_silicon: String,
    /// Timing and energy are not this tool's to claim.
    pub timing_energy: String,
}

impl Default for Honesty {
    fn default() -> Self {
        Honesty {
            root_of_trust: SOFTWARE_MODELLED_LABEL.to_string(),
            models: "The anti-rollback LOGIC — thermometer decode, the >= verdict, unanimous \
                     verdict combination — runs against these bytes. The OTP region's digests and \
                     counter fields are computed with the same blockle-rot functions the device \
                     runs, so the anchor compare and rollback decode operate on correct bytes."
                .to_string(),
            needs_silicon: "Physical one-wayness (a burned fuse cannot be un-burned), lock bits, \
                            whether 0x1FFF7800 is a distinct OTP region under this QEMU model, and \
                            flash write-protection are NOT modelled and are NOT claimed. The \
                            device's BackendClass::SoftwareMock carries this into the boot log."
                .to_string(),
            timing_energy: "No cycle, wall-clock, or energy figure is emitted or implied. Those \
                            are needs-silicon."
                .to_string(),
        }
    }
}

/// The OTP region entry.
#[derive(Debug, Serialize)]
pub struct OtpEntry {
    pub file: String,
    pub bytes: usize,
    pub layout: String,
    pub software_modelled: bool,
    pub slot0_kind: String,
    pub slot0_digest_sha256: String,
    pub image0_counter_floor: u32,
    pub note: String,
}

/// The root key sector entry.
#[derive(Debug, Serialize)]
pub struct RootKeyEntry {
    pub file: String,
    pub bytes: usize,
    pub kind: String,
    pub sha256: String,
    pub wrong_key_file: String,
    pub wrong_key_note: String,
}

/// One signed image.
#[derive(Debug, Serialize)]
pub struct ImageEntry {
    pub file: String,
    pub role: String,
    pub key_kind: String,
    pub security_counter: u32,
    pub expected_verdict: String,
    pub refusal_reason: Option<String>,
    pub payload_bytes: usize,
    pub signature_bytes: usize,
    pub container_bytes: usize,
    pub sha256: String,
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Build a manifest for a demo set. `otp_file`, `root_file`, `wrong_key_file`
/// are the names the files were written under.
#[must_use]
pub fn build(set: &DemoSet, otp_file: &str, root_file: &str, wrong_key_file: &str) -> Manifest {
    let images = set
        .images
        .iter()
        .map(|img| ImageEntry {
            file: img.filename.to_string(),
            role: img.role.to_string(),
            key_kind: "HSS".to_string(),
            security_counter: img.security_counter,
            expected_verdict: img.expected_verdict.to_string(),
            refusal_reason: img.refusal_reason.map(str::to_string),
            payload_bytes: img.payload_len,
            signature_bytes: img.signature_len,
            container_bytes: img.bytes.len(),
            sha256: hex_sha256(&img.bytes),
        })
        .collect();

    Manifest {
        tool: format!("blockle-sign {}", env!("CARGO_PKG_VERSION")),
        container_format: format!("BLKIMG{}", crate::image::FORMAT_VERSION),
        source: "RFC 8554 Appendix F Test Cases 1 and 2 (committed vectors, zero new crypto)"
            .to_string(),
        honesty: Honesty::default(),
        otp: OtpEntry {
            file: otp_file.to_string(),
            bytes: set.otp_region.len(),
            layout: format!(
                "blockle-rot default ({} bytes, {} slots, {} images)",
                set.otp_layout.total_len(),
                set.otp_layout.slots(),
                set.otp_layout.images()
            ),
            software_modelled: true,
            slot0_kind: set.root_key_kind.as_str().to_string(),
            slot0_digest_sha256: hex::encode(set.slot0_digest),
            image0_counter_floor: set.image0_counter_floor,
            note: "Burn at STM32F405 OTP 0x1FFF7800 on silicon; here it seeds a MockOtp / \
                   flash-backed stand-in. Not a hardware anchor."
                .to_string(),
        },
        root_key: RootKeyEntry {
            file: root_file.to_string(),
            bytes: set.root_key.len(),
            kind: set.root_key_kind.as_str().to_string(),
            sha256: hex_sha256(&set.root_key),
            wrong_key_file: wrong_key_file.to_string(),
            wrong_key_note: "Test Case 2 public key. Hashing its record against slot 0's \
                             Test Case 1 digest fails the anchor compare — the dedicated \
                             anchor-mismatch negative."
                .to_string(),
        },
        images,
    }
}
