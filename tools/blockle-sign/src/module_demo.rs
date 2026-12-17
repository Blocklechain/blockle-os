//! The Phase 4 kernel-module demo artifact set: one correctly-signed module
//! plus the negative controls the kernel's PQ-verified module loader must
//! refuse.
//!
//! Mirrors the Phase 3 [`crate::vectors`] demo set, one phase up: there the
//! signed "firmware" is an RFC 8554 HSS known-answer; here it is an ML-DSA-44
//! module signed by a deterministic demo trust root. The structure is the same
//! — a happy path and a set of negatives, each **self-verified at pack time
//! through `pqverify`** so the tool fails loudly if a "good" artifact would not
//! verify or a "bad" one would.
//!
//! A verifier that accepts everything passes every positive test, so the only
//! evidence the gate works is that it refuses: unsigned, tampered payload,
//! tampered metadata, wrong key, and (checked by the kernel, not emitted here)
//! a glitched verdict. Anti-rollback adds a below-floor counter.
//!
//! # Honesty
//!
//! The trust root here is a **software-modelled** development key generated
//! from a fixed demo seed, not a silicon-anchored or HSM-held one, and the
//! signer is labelled not-for-shipping. The kernel/boot this feeds is
//! QEMU-emulated. No cycle, wall-clock, or energy figure is emitted or implied.

use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::mldsa_signer::{MlDsaSigningKey, MlDsaTier};
use crate::module::{self, cap, ModuleContainer, ModuleMeta};
use crate::SOFTWARE_MODELLED_LABEL;

/// The device's provisioned anti-rollback floor for the demo module. The good
/// module carries exactly this; the rolled-back one carries one less.
pub const DEMO_MODULE_COUNTER_FLOOR: u32 = 1;

/// The kernel ABI version the demo module declares it is built against.
pub const DEMO_TARGET_ABI: u16 = 1;

/// A fixed 32-byte seed for the demo trust-root key. Deterministic so the
/// kernel can compile in a stable public key and CI can diff the artifacts.
/// Demo material only — not a key anything ships with.
pub const DEMO_ROOT_SEED: [u8; 32] = [0x04; 32];

/// A fixed 32-byte seed for the WRONG key used by the wrong-key negative.
pub const DEMO_WRONG_SEED: [u8; 32] = [0x99; 32];

/// One emitted module artifact and the verdict the kernel loader must reach.
pub struct DemoModule {
    pub filename: &'static str,
    pub bytes: Vec<u8>,
    pub role: &'static str,
    pub security_counter: u32,
    /// `"AUTHORIZED"` or `"REFUSED"`.
    pub expected_verdict: &'static str,
    /// For a refusal, which check says no.
    pub refusal_reason: Option<&'static str>,
    pub payload_len: usize,
    pub signature_len: usize,
}

/// The full module demo set the kernel lane consumes.
pub struct ModuleDemoSet {
    pub tier: MlDsaTier,
    /// The trust-root public key the kernel compiles in / anchors.
    pub root_public_key: Vec<u8>,
    /// SHA-256 of the root public key — the digest form of the trust root.
    pub root_digest: [u8; 32],
    /// The wrong key's public key (the wrong-key negative was signed with it).
    pub wrong_public_key: Vec<u8>,
    pub counter_floor: u32,
    pub modules: Vec<DemoModule>,
}

/// Build a small, deterministic stand-in for a relocatable driver image.
///
/// The signer treats the payload as opaque bytes — relocation and mapping are
/// the kernel's job — so for the emulated demo this is a reproducible blob with
/// a recognisable header, not real machine code. `init` is at offset 0.
fn demo_driver_payload() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(b"BLOCKLE-DEMO-DRIVER\0");
    // A deterministic body so the artifact is reproducible.
    for i in 0u16..256 {
        p.push((i & 0xff) as u8);
    }
    p
}

/// Build the module demo set.
///
/// # Errors
///
/// If signing fails, or if any self-verification contradicts the verdict an
/// artifact is labelled with (a packaging bug).
pub fn build_module_demo_set(tier: MlDsaTier) -> Result<ModuleDemoSet> {
    let floor = DEMO_MODULE_COUNTER_FLOOR;
    let root = MlDsaSigningKey::from_seed(tier, DEMO_ROOT_SEED);
    let wrong = MlDsaSigningKey::from_seed(tier, DEMO_WRONG_SEED);
    let root_public_key = root.public_key();
    let wrong_public_key = wrong.public_key();

    let mut dh = Sha256::new();
    dh.update(&root_public_key);
    let mut root_digest = [0u8; 32];
    root_digest.copy_from_slice(&dh.finalize());

    let payload = demo_driver_payload();
    let meta = ModuleMeta::for_payload(
        "demo-console-driver",
        DEMO_TARGET_ABI,
        cap::CONSOLE | cap::TIMER,
        0,                 // init at offset 0
        module::NO_EXIT,   // no exit entry
        &payload,
    )?;

    // --- good: correctly signed by the root, counter at the floor ----------
    let good = ModuleContainer::sign(
        &root,
        floor,
        payload.clone(),
        meta.clone(),
        true,
        Some("Phase 4 demo kernel module (ML-DSA, software-modelled root)".into()),
    )?;
    module::verify_against_root(&good, &root_public_key)
        .map_err(|e| anyhow!("good module fails verification — packaging bug: {e}"))?;

    // --- tampered payload: flip one bit in PAYLOAD after signing ----------
    let mut tampered_payload = good.clone();
    let first = tampered_payload
        .payload
        .first_mut()
        .ok_or_else(|| anyhow!("demo payload is empty"))?;
    *first ^= 0x01;
    if module::verify_against_root(&tampered_payload, &root_public_key).is_ok() {
        bail!("tampered-payload module still verifies — a one-bit flip was not detected");
    }

    // --- tampered metadata: change a signed meta field after signing ------
    let mut tampered_meta = good.clone();
    tampered_meta.meta.target_abi ^= 0x01;
    if module::verify_against_root(&tampered_meta, &root_public_key).is_ok() {
        bail!("tampered-metadata module still verifies — a meta edit was not detected");
    }

    // --- wrong key: a valid signature under a non-root key ----------------
    let wrong_key = ModuleContainer::sign(
        &wrong,
        floor,
        payload.clone(),
        meta.clone(),
        true,
        Some("signed by the wrong key relative to the kernel trust root".into()),
    )?;
    // Self-consistent under its own key...
    module::verify_against_root(&wrong_key, &wrong_public_key)
        .map_err(|e| anyhow!("wrong-key module does not verify under its own key: {e}"))?;
    // ...but must fail under the anchored root.
    if module::verify_against_root(&wrong_key, &root_public_key).is_ok() {
        bail!("wrong-key module verifies under the trust root — impossible");
    }

    // --- unsigned: a container whose SIGNATURE record is length 0 ---------
    let mut unsigned = good.clone();
    unsigned.signature = Vec::new();
    unsigned.note = Some("no valid signature (SIGNATURE record length 0)".into());

    // --- rolled back: a good signature, counter below the floor -----------
    let mut rolled_back = ModuleContainer::sign(
        &root,
        floor.saturating_sub(1),
        payload.clone(),
        meta.clone(),
        true,
        Some("valid signature, security counter below the kernel floor".into()),
    )?;
    // Cryptographically valid — the rollback gate, not the signature, refuses.
    module::verify_against_root(&rolled_back, &root_public_key)
        .map_err(|e| anyhow!("rolled-back module should still verify cryptographically: {e}"))?;
    rolled_back.security_counter = floor.saturating_sub(1);

    let sig_len = tier.signature_len();
    let payload_len = payload.len();

    let modules = vec![
        DemoModule {
            filename: "module-good.bin",
            payload_len,
            signature_len: good.signature.len(),
            bytes: good.encode(),
            role: "valid module; verifies under the trust root and loads",
            security_counter: floor,
            expected_verdict: "AUTHORIZED",
            refusal_reason: None,
        },
        DemoModule {
            filename: "module-unsigned.bin",
            payload_len,
            signature_len: unsigned.signature.len(),
            bytes: unsigned.encode(),
            role: "no valid signature; parse/length check rejects before any crypto",
            security_counter: floor,
            expected_verdict: "REFUSED",
            refusal_reason: Some("BadEncoding (signature length != tier signature_len)"),
        },
        DemoModule {
            filename: "module-tampered-payload.bin",
            payload_len,
            signature_len: sig_len,
            bytes: tampered_payload.encode(),
            role: "one bit flipped in PAYLOAD after signing; signature verdict rejects",
            security_counter: floor,
            expected_verdict: "REFUSED",
            refusal_reason: Some("InvalidSignature"),
        },
        DemoModule {
            filename: "module-tampered-meta.bin",
            payload_len,
            signature_len: sig_len,
            bytes: tampered_meta.encode(),
            role: "one signed metadata field changed after signing; signature verdict rejects",
            security_counter: floor,
            expected_verdict: "REFUSED",
            refusal_reason: Some("InvalidSignature"),
        },
        DemoModule {
            filename: "module-wrongkey.bin",
            payload_len,
            signature_len: sig_len,
            bytes: wrong_key.encode(),
            role: "valid signature under the wrong key; rejected under the anchored root",
            security_counter: floor,
            expected_verdict: "REFUSED",
            refusal_reason: Some("InvalidSignature"),
        },
        DemoModule {
            filename: "module-rolledback.bin",
            payload_len,
            signature_len: sig_len,
            bytes: rolled_back.encode(),
            role: "valid signature, stale version; anti-rollback floor rejects",
            security_counter: floor.saturating_sub(1),
            expected_verdict: "REFUSED",
            refusal_reason: Some("Rollback (security_counter below floor)"),
        },
    ];

    Ok(ModuleDemoSet {
        tier,
        root_public_key,
        root_digest,
        wrong_public_key,
        counter_floor: floor,
        modules,
    })
}

// ----------------------------------------------------------- manifest

/// The machine-readable manifest for a module demo set. The kernel lane and CI
/// read it to know which file is which, the verdict each must produce, and —
/// loudly — that the trust root modelled here is software, not silicon.
#[derive(Debug, Serialize)]
pub struct ModuleManifest {
    pub tool: String,
    pub container_format: String,
    pub phase: String,
    pub scheme: String,
    pub module_context: String,
    pub honesty: ModuleHonesty,
    pub trust_root: TrustRootEntry,
    pub counter_floor: u32,
    pub modules: Vec<ModuleEntry>,
}

/// The claims this tool refuses to let a module artifact set make.
#[derive(Debug, Serialize)]
pub struct ModuleHonesty {
    pub trust_root: String,
    pub emulation: String,
    pub signer: String,
    pub needs_silicon: String,
    pub timing_energy: String,
}

/// The trust-root key, as a public key and as a digest.
#[derive(Debug, Serialize)]
pub struct TrustRootEntry {
    pub file: String,
    pub digest_file: String,
    pub scheme: String,
    pub public_key_bytes: usize,
    pub public_key_sha256: String,
    pub software_modelled: bool,
    pub note: String,
    pub wrong_key_file: String,
    pub wrong_key_note: String,
}

/// One emitted module and its required verdict.
#[derive(Debug, Serialize)]
pub struct ModuleEntry {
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

/// Build the manifest for a module demo set. `root_file` / `digest_file` /
/// `wrong_key_file` are the names those files were written under.
#[must_use]
pub fn build_manifest(
    set: &ModuleDemoSet,
    root_file: &str,
    digest_file: &str,
    wrong_key_file: &str,
) -> ModuleManifest {
    let modules = set
        .modules
        .iter()
        .map(|m| ModuleEntry {
            file: m.filename.to_string(),
            role: m.role.to_string(),
            key_kind: set.tier.label().to_string(),
            security_counter: m.security_counter,
            expected_verdict: m.expected_verdict.to_string(),
            refusal_reason: m.refusal_reason.map(str::to_string),
            payload_bytes: m.payload_len,
            signature_bytes: m.signature_len,
            container_bytes: m.bytes.len(),
            sha256: hex_sha256(&m.bytes),
        })
        .collect();

    ModuleManifest {
        tool: format!("blockle-sign {}", env!("CARGO_PKG_VERSION")),
        container_format: format!("BLKIMG{}", crate::image::FORMAT_VERSION),
        phase: "Phase 4 — kernel-module loading (reference / emulated)".to_string(),
        scheme: format!("{} (FIPS 204), via fips204; verified through pqverify", set.tier.label()),
        module_context: format!(
            "{} (hex {})",
            String::from_utf8_lossy(module::MODULE_CONTEXT),
            hex::encode(module::MODULE_CONTEXT)
        ),
        honesty: ModuleHonesty {
            trust_root: SOFTWARE_MODELLED_LABEL.to_string(),
            emulation: "The kernel these modules load into is QEMU-emulated \
                        (PVH -kernel and UEFI+OVMF). Functional correctness and size only."
                .to_string(),
            signer: "NOT FOR SHIPPING. The ML-DSA signing key is a host value generated from a \
                     fixed demo seed. Production ML-DSA signing is the chain's HSM-backed signer, \
                     not this tool."
                .to_string(),
            needs_silicon: "A hardware root of trust (TPM/PCR measured boot), anti-rollback \
                            IRREVERSIBILITY (burned fuses / lock bits / OTP), W^X/NX/SMEP/SMAP/IOMMU \
                            ENFORCEMENT, and physical fault / side-channel margins are NOT modelled \
                            and NOT claimed."
                .to_string(),
            timing_energy: "No cycle, wall-clock, or energy figure is emitted or implied. Those \
                            are needs-silicon."
                .to_string(),
        },
        trust_root: TrustRootEntry {
            file: root_file.to_string(),
            digest_file: digest_file.to_string(),
            scheme: set.tier.label().to_string(),
            public_key_bytes: set.root_public_key.len(),
            public_key_sha256: hex::encode(set.root_digest),
            software_modelled: true,
            note: "The kernel compiles this in (or anchors its digest via the measured-boot \
                   chain) as its module trust root. Here it is a software-modelled demo key."
                .to_string(),
            wrong_key_file: wrong_key_file.to_string(),
            wrong_key_note: "The public key of the wrong-key negative. A module signed under it \
                             does not verify under the trust root — the dedicated wrong-key \
                             refusal."
                .to_string(),
        },
        counter_floor: set.counter_floor,
        modules,
    }
}
