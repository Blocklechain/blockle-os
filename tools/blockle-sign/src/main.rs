//! `blockle-sign` command-line entry point.
//!
//! Host-only tooling, outside the device trusted computing base. See the crate
//! docs (`lib.rs`) and `README.md` for the trust-boundary argument and the
//! not-for-shipping labelling of the fresh-key signer.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

use blockle_sign::image::{kind as image_kind, SignedImage};
use blockle_sign::mldsa_signer::{MlDsaSigningKey, MlDsaTier};
use blockle_sign::module::{self, cap, ModuleContainer, ModuleMeta};
use blockle_sign::module_demo::{
    build_manifest as build_module_manifest, build_module_demo_set, DEMO_MODULE_COUNTER_FLOOR,
    DEMO_TARGET_ABI,
};
use blockle_sign::provision::{ProvisionSpec, SlotSpec};
use blockle_sign::signer::LmsPrivateKey;
use blockle_sign::vectors::{build_demo_set, VectorInputs, DEMO_COUNTER_FLOOR};
use blockle_sign::{manifest, SOFTWARE_MODELLED_LABEL};

use blockle_rot::anchor::KeyKind;

#[derive(Parser)]
#[command(
    name = "blockle-sign",
    about = "Host-side signer and OTP provisioner for BlockleOS verified boot (outside the device TCB).",
    long_about = None,
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Package the committed RFC 8554 Appendix F vectors into the Phase 3 demo
    /// artifact set (OTP region, root key sector, four signed images, manifest).
    /// Introduces no new cryptography.
    Vectors(VectorsArgs),

    /// Print the BRoT anchor digest for a public key — the value to burn into an
    /// OTP key slot.
    OtpDigest(OtpDigestArgs),

    /// Generate a fresh, NOT-FOR-SHIPPING stateful LMS/HSS key.
    Keygen(KeygenArgs),

    /// Sign a payload with a fresh or stored key and emit a signed image.
    Sign(SignArgs),

    /// Package the Phase 4 kernel-module demo set (one correctly ML-DSA-signed
    /// module, the unsigned / tampered-payload / tampered-metadata / wrong-key
    /// negatives, a below-floor rollback negative, the trust-root public key +
    /// digest, and a manifest). EMULATED; the signer is not-for-shipping.
    Module(ModuleDemoArgs),

    /// Generate a fresh, NOT-FOR-SHIPPING ML-DSA module signing key.
    ModuleKeygen(ModuleKeygenArgs),

    /// Sign a payload as a loadable kernel module and emit a BLKIMG1 module
    /// container (PAYLOAD + MODULE_META + detached ML-DSA SIGNATURE).
    ModuleSign(ModuleSignArgs),
}

/// ML-DSA tier selector for the module lane.
#[derive(Clone, Copy, ValueEnum)]
enum MldsaTierArg {
    /// ML-DSA-44 (NIST category 2) — the kernel-module default.
    #[value(name = "44")]
    T44,
    /// ML-DSA-65 (NIST category 3).
    #[value(name = "65")]
    T65,
    /// ML-DSA-87 (NIST category 5).
    #[value(name = "87")]
    T87,
}

impl MldsaTierArg {
    fn to_tier(self) -> MlDsaTier {
        match self {
            MldsaTierArg::T44 => MlDsaTier::MlDsa44,
            MldsaTierArg::T65 => MlDsaTier::MlDsa65,
            MldsaTierArg::T87 => MlDsaTier::MlDsa87,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum KindArg {
    Hss,
    Lms,
}

impl KindArg {
    fn to_key_kind(self) -> KeyKind {
        match self {
            KindArg::Hss => KeyKind::Hss,
            KindArg::Lms => KeyKind::Lms,
        }
    }
    fn to_image_code(self) -> u8 {
        match self {
            KindArg::Hss => image_kind::HSS,
            KindArg::Lms => image_kind::LMS,
        }
    }
}

#[derive(Args)]
struct VectorsArgs {
    /// Directory holding the six committed RFC 8554 vector files
    /// (default: the committed `crates/pqverify/tests/vectors`).
    #[arg(long, default_value = "crates/pqverify/tests/vectors")]
    vector_dir: PathBuf,
    /// Output directory for the artifact set.
    #[arg(long, default_value = "phase3-artifacts")]
    out: PathBuf,
    /// If set, zero-pad the OTP region to this many bytes (e.g. 512 to match the
    /// STM32F405 OTP area). Padding is erased space the layout ignores.
    #[arg(long)]
    otp_pad: Option<usize>,
}

#[derive(Args)]
struct OtpDigestArgs {
    /// Raw public key file (60 bytes for HSS, 56 for LMS).
    #[arg(long)]
    pubkey: PathBuf,
    /// Key kind.
    #[arg(long, value_enum, default_value_t = KindArg::Hss)]
    kind: KindArg,
    /// Slot index the digest is bound to.
    #[arg(long, default_value_t = 0)]
    slot: u32,
}

#[derive(Args)]
struct KeygenArgs {
    /// Output private-key file (not-for-shipping test format).
    #[arg(long)]
    out_key: PathBuf,
    /// Output public-key file. Defaults to `<out_key>.pub`.
    #[arg(long)]
    out_pub: Option<PathBuf>,
    /// LMS typecode (5=H5, 6=H10, 7=H15, 8=H20, 9=H25).
    #[arg(long, default_value_t = 6)]
    lms_type: u32,
    /// LM-OTS typecode (1=W1, 2=W2, 3=W4, 4=W8).
    #[arg(long, default_value_t = 4)]
    lmots_type: u32,
}

#[derive(Args)]
struct SignArgs {
    /// Stored private-key file from `keygen`. If omitted, a fresh key is
    /// generated and written to `--save-key`.
    #[arg(long)]
    key: Option<PathBuf>,
    /// Where to save a freshly-generated key (required when `--key` is absent).
    #[arg(long)]
    save_key: Option<PathBuf>,
    /// Payload file to sign.
    #[arg(long)]
    payload: PathBuf,
    /// Output signed-image file.
    #[arg(long)]
    out: PathBuf,
    /// The image's anti-rollback security counter.
    #[arg(long, default_value_t = DEMO_COUNTER_FLOOR)]
    counter: u32,
    /// Explicit one-time-key index. Omit to consume the next unused index.
    /// Reusing an index breaks LMS — see the signer's module docs.
    #[arg(long)]
    index: Option<u32>,
    /// Also write the root-key sector and a software-modelled OTP region into
    /// this directory, anchoring this key in slot 0.
    #[arg(long)]
    emit_rot: Option<PathBuf>,
}

#[derive(Args)]
struct ModuleDemoArgs {
    /// Output directory for the module demo artifact set.
    #[arg(long, default_value = "phase4-module-artifacts")]
    out: PathBuf,
    /// ML-DSA tier for the module and trust root.
    #[arg(long, value_enum, default_value = "44")]
    tier: MldsaTierArg,
}

#[derive(Args)]
struct ModuleKeygenArgs {
    /// Output private signing-key file (not-for-shipping; carries the seed).
    #[arg(long)]
    out_key: PathBuf,
    /// Output public-key file. Defaults to `<out_key>.pub`.
    #[arg(long)]
    out_pub: Option<PathBuf>,
    /// ML-DSA tier.
    #[arg(long, value_enum, default_value = "44")]
    tier: MldsaTierArg,
    /// Optional 32-byte hex seed for a deterministic key. Omit for OS entropy.
    #[arg(long)]
    seed_hex: Option<String>,
}

#[derive(Args)]
struct ModuleSignArgs {
    /// Stored signing-key file from `module-keygen`. If omitted, a fresh key is
    /// generated and written to `--save-key`.
    #[arg(long)]
    key: Option<PathBuf>,
    /// Where to save a freshly-generated key (required when `--key` is absent).
    #[arg(long)]
    save_key: Option<PathBuf>,
    /// The relocatable module payload file to sign.
    #[arg(long)]
    payload: PathBuf,
    /// Output signed-module container file.
    #[arg(long)]
    out: PathBuf,
    /// Module name (ASCII, NUL-free, at most 32 bytes).
    #[arg(long)]
    name: String,
    /// ML-DSA tier (used only when generating a fresh key; a stored key sets
    /// its own tier).
    #[arg(long, value_enum, default_value = "44")]
    tier: MldsaTierArg,
    /// Anti-rollback security counter.
    #[arg(long, default_value_t = DEMO_MODULE_COUNTER_FLOOR)]
    counter: u32,
    /// Target kernel ABI version the module declares.
    #[arg(long, default_value_t = DEMO_TARGET_ABI)]
    target_abi: u16,
    /// `init` entry offset into the payload.
    #[arg(long, default_value_t = 0)]
    init_offset: u32,
    /// `exit` entry offset into the payload (omit for none).
    #[arg(long)]
    exit_offset: Option<u32>,
    /// Declared capabilities, any of: console, timer, mmio, alloc (repeatable).
    #[arg(long = "cap", value_enum)]
    caps: Vec<CapArg>,
}

#[derive(Clone, Copy, ValueEnum)]
enum CapArg {
    Console,
    Timer,
    Mmio,
    Alloc,
}

impl CapArg {
    fn bit(self) -> u64 {
        match self {
            CapArg::Console => cap::CONSOLE,
            CapArg::Timer => cap::TIMER,
            CapArg::Mmio => cap::MMIO,
            CapArg::Alloc => cap::ALLOC,
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Vectors(a) => cmd_vectors(a),
        Command::OtpDigest(a) => cmd_otp_digest(a),
        Command::Keygen(a) => cmd_keygen(a),
        Command::Sign(a) => cmd_sign(a),
        Command::Module(a) => cmd_module(a),
        Command::ModuleKeygen(a) => cmd_module_keygen(a),
        Command::ModuleSign(a) => cmd_module_sign(a),
    }
}

fn parse_seed_hex(s: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(s.trim()).map_err(|e| anyhow!("seed is not valid hex: {e}"))?;
    if raw.len() != 32 {
        return Err(anyhow!("seed must be 32 bytes (64 hex chars), got {}", raw.len()));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    Ok(seed)
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn cmd_vectors(a: VectorsArgs) -> Result<()> {
    let inputs = VectorInputs::load(&a.vector_dir)?;
    let mut set = build_demo_set(&inputs)?;

    if let Some(pad) = a.otp_pad {
        // Re-lay-out with padding so the manifest's byte count is right.
        let spec = ProvisionSpec {
            layout: set.otp_layout,
            policy: blockle_rot::layout::Policy::PERMISSIVE,
            image_counters: vec![set.image0_counter_floor],
            slots: vec![
                SlotSpec {
                    kind: KeyKind::Hss,
                    public_key: set.root_key.clone(),
                },
                SlotSpec {
                    kind: KeyKind::Hss,
                    public_key: set.wrong_key_sector.clone(),
                },
            ],
            pad_to: Some(pad),
        };
        set.otp_region = spec.build()?;
    }

    std::fs::create_dir_all(&a.out).with_context(|| format!("creating {}", a.out.display()))?;

    let otp_file = "otp-brot.bin";
    let root_file = "root-pubkey.bin";
    let wrong_key_file = "keysector-wrongkey.bin";
    let digest_file = "root-digest.hex";

    write_file(&a.out.join(otp_file), &set.otp_region)?;
    write_file(&a.out.join(root_file), &set.root_key)?;
    write_file(&a.out.join(wrong_key_file), &set.wrong_key_sector)?;
    write_file(
        &a.out.join(digest_file),
        format!("{}\n", hex::encode(set.slot0_digest)).as_bytes(),
    )?;
    for img in &set.images {
        write_file(&a.out.join(img.filename), &img.bytes)?;
    }

    let manifest = manifest::build(&set, otp_file, root_file, wrong_key_file);
    let json = serde_json::to_string_pretty(&manifest)?;
    write_file(&a.out.join("manifest.json"), json.as_bytes())?;

    println!("Wrote Phase 3 demo artifacts to {}", a.out.display());
    println!("  root of trust: {SOFTWARE_MODELLED_LABEL}");
    println!("  slot-0 anchor digest: {}", hex::encode(set.slot0_digest));
    println!(
        "  OTP region: {} bytes ({})",
        set.otp_region.len(),
        otp_file
    );
    for img in &set.images {
        let verdict = img.expected_verdict;
        match img.refusal_reason {
            Some(reason) => println!("  {}: {verdict} ({reason})", img.filename),
            None => println!("  {}: {verdict}", img.filename),
        }
    }
    Ok(())
}

fn cmd_otp_digest(a: OtpDigestArgs) -> Result<()> {
    let pubkey =
        std::fs::read(&a.pubkey).with_context(|| format!("reading {}", a.pubkey.display()))?;
    let spec = SlotSpec {
        kind: a.kind.to_key_kind(),
        public_key: pubkey,
    };
    let digest = ProvisionSpec::slot_digest(a.slot, &spec)?;
    println!("{}", hex::encode(digest));
    Ok(())
}

fn cmd_keygen(a: KeygenArgs) -> Result<()> {
    let mut key = LmsPrivateKey::generate(a.lms_type, a.lmots_type)?;
    let pub_bytes = key.hss_public_key();
    write_file(&a.out_key, &key.to_key_file())?;
    let out_pub = a
        .out_pub
        .unwrap_or_else(|| PathBuf::from(format!("{}.pub", a.out_key.display())));
    write_file(&out_pub, &pub_bytes)?;

    println!("NOT FOR SHIPPING: stateful LMS test key. The counter lives in a file.");
    println!("Wrote private key to {}", a.out_key.display());
    println!(
        "Wrote HSS public key ({} bytes) to {}",
        pub_bytes.len(),
        out_pub.display()
    );
    let digest = ProvisionSpec::slot_digest(
        0,
        &SlotSpec {
            kind: KeyKind::Hss,
            public_key: pub_bytes,
        },
    )?;
    println!("slot-0 anchor digest: {}", hex::encode(digest));
    Ok(())
}

fn cmd_sign(a: SignArgs) -> Result<()> {
    let payload =
        std::fs::read(&a.payload).with_context(|| format!("reading {}", a.payload.display()))?;

    let (mut key, key_path) = match &a.key {
        Some(path) => {
            let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            (LmsPrivateKey::from_key_file(&raw)?, path.clone())
        }
        None => {
            let path = a
                .save_key
                .clone()
                .ok_or_else(|| anyhow!("--save-key is required when --key is not given"))?;
            (LmsPrivateKey::generate(6, 4)?, path)
        }
    };

    let pub_bytes = key.hss_public_key();
    let signature = key.hss_sign(&payload, a.index)?;

    // Self-verify with the real verifier before writing anything. A signer bug
    // becomes a loud failure here, not a silent bad artifact on a device.
    pqverify::hss::verify(&pub_bytes, &payload, &signature)
        .map_err(|e| anyhow!("freshly-produced signature does not verify: {e:?}"))?;

    let image = SignedImage {
        key_kind: image_kind::HSS,
        security_counter: a.counter,
        software_modelled_rot: true,
        payload: payload.clone(),
        signature: signature.clone(),
        public_key: Some(pub_bytes.clone()),
        note: Some("fresh NOT-FOR-SHIPPING test image".into()),
    };
    write_file(&a.out, &image.encode())?;

    // Persist the advanced counter unless an explicit index was used.
    if a.index.is_none() {
        write_file(&key_path, &key.to_key_file())?;
    }

    // Optionally emit the root-of-trust artifacts anchoring this key.
    if let Some(dir) = &a.emit_rot {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let spec = ProvisionSpec {
            layout: blockle_rot::layout::Layout::DEFAULT,
            policy: blockle_rot::layout::Policy::PERMISSIVE,
            image_counters: vec![a.counter],
            slots: vec![SlotSpec {
                kind: KeyKind::Hss,
                public_key: pub_bytes.clone(),
            }],
            pad_to: None,
        };
        write_file(&dir.join("otp-brot.bin"), &spec.build()?)?;
        write_file(&dir.join("root-pubkey.bin"), &pub_bytes)?;
    }

    println!(
        "Signed {} bytes of payload with a NOT-FOR-SHIPPING test key.",
        payload.len()
    );
    println!(
        "  one-time key index: {}",
        a.index
            .unwrap_or_else(|| key.next_index().saturating_sub(1))
    );
    println!(
        "  image: {} ({} byte signature)",
        a.out.display(),
        signature.len()
    );
    println!("  verified through pqverify::hss::verify: OK");
    Ok(())
}

fn cmd_module(a: ModuleDemoArgs) -> Result<()> {
    let tier = a.tier.to_tier();
    let set = build_module_demo_set(tier)?;

    std::fs::create_dir_all(&a.out).with_context(|| format!("creating {}", a.out.display()))?;

    let root_file = "module-root-pubkey.bin";
    let digest_file = "module-root-digest.hex";
    let wrong_key_file = "module-wrongkey-pubkey.bin";

    write_file(&a.out.join(root_file), &set.root_public_key)?;
    write_file(
        &a.out.join(digest_file),
        format!("{}\n", hex::encode(set.root_digest)).as_bytes(),
    )?;
    write_file(&a.out.join(wrong_key_file), &set.wrong_public_key)?;
    for m in &set.modules {
        write_file(&a.out.join(m.filename), &m.bytes)?;
    }

    let manifest = build_module_manifest(&set, root_file, digest_file, wrong_key_file);
    let json = serde_json::to_string_pretty(&manifest)?;
    write_file(&a.out.join("manifest.json"), json.as_bytes())?;

    println!("Wrote Phase 4 kernel-module demo artifacts to {}", a.out.display());
    println!("  EMULATED kernel target; signer is NOT FOR SHIPPING.");
    println!("  scheme: {} (FIPS 204), self-verified through pqverify", tier.label());
    println!("  trust root: {SOFTWARE_MODELLED_LABEL}");
    println!(
        "  trust-root public key: {} bytes ({})",
        set.root_public_key.len(),
        root_file
    );
    println!("  trust-root digest (SHA-256): {}", hex::encode(set.root_digest));
    println!("  module context: {}", String::from_utf8_lossy(module::MODULE_CONTEXT));
    println!("  anti-rollback floor: {}", set.counter_floor);
    for m in &set.modules {
        match m.refusal_reason {
            Some(reason) => println!("  {}: {} ({reason})", m.filename, m.expected_verdict),
            None => println!("  {}: {}", m.filename, m.expected_verdict),
        }
    }
    Ok(())
}

fn cmd_module_keygen(a: ModuleKeygenArgs) -> Result<()> {
    let tier = a.tier.to_tier();
    let key = match &a.seed_hex {
        Some(s) => MlDsaSigningKey::from_seed(tier, parse_seed_hex(s)?),
        None => MlDsaSigningKey::generate(tier)?,
    };
    let pub_bytes = key.public_key();
    write_file(&a.out_key, &key.to_key_file())?;
    let out_pub = a
        .out_pub
        .unwrap_or_else(|| PathBuf::from(format!("{}.pub", a.out_key.display())));
    write_file(&out_pub, &pub_bytes)?;

    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(&pub_bytes);
    let digest = h.finalize();

    println!("NOT FOR SHIPPING: host ML-DSA module signing key ({}).", tier.label());
    println!("Wrote signing key to {}", a.out_key.display());
    println!(
        "Wrote {} public key ({} bytes) to {}",
        tier.label(),
        pub_bytes.len(),
        out_pub.display()
    );
    println!("trust-root digest (SHA-256): {}", hex::encode(digest));
    Ok(())
}

fn cmd_module_sign(a: ModuleSignArgs) -> Result<()> {
    let payload =
        std::fs::read(&a.payload).with_context(|| format!("reading {}", a.payload.display()))?;

    let (key, key_path) = match &a.key {
        Some(path) => {
            let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            (MlDsaSigningKey::from_key_file(&raw)?, Some(path.clone()))
        }
        None => {
            let path = a
                .save_key
                .clone()
                .ok_or_else(|| anyhow!("--save-key is required when --key is not given"))?;
            (MlDsaSigningKey::generate(a.tier.to_tier())?, Some(path))
        }
    };

    let caps = a.caps.iter().fold(0u64, |acc, c| acc | c.bit());
    let exit_offset = a.exit_offset.unwrap_or(module::NO_EXIT);
    let meta = ModuleMeta::for_payload(
        &a.name,
        a.target_abi,
        caps,
        a.init_offset,
        exit_offset,
        &payload,
    )?;

    let container = ModuleContainer::sign(
        &key,
        a.counter,
        payload.clone(),
        meta,
        true,
        Some("fresh NOT-FOR-SHIPPING kernel module".into()),
    )?;

    // Self-verify through the real verifier before writing anything.
    let pub_bytes = key.public_key();
    module::verify_against_root(&container, &pub_bytes)
        .map_err(|e| anyhow!("freshly-produced module does not verify: {e}"))?;

    write_file(&a.out, &container.encode())?;

    // Persist the key when it was freshly generated.
    if a.key.is_none() {
        if let Some(path) = &key_path {
            write_file(path, &key.to_key_file())?;
        }
    }

    println!(
        "Signed a {}-byte module payload ({}) with a NOT-FOR-SHIPPING {} key.",
        payload.len(),
        a.name,
        key.tier().label()
    );
    println!(
        "  module: {} ({} byte signature, counter {})",
        a.out.display(),
        container.signature.len(),
        a.counter
    );
    println!("  context: {}", String::from_utf8_lossy(module::MODULE_CONTEXT));
    println!("  verified through pqverify::mldsa::verify_with_context: OK");
    Ok(())
}
