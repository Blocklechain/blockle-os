//! `blockle-sign` command-line entry point.
//!
//! Host-only tooling, outside the device trusted computing base. See the crate
//! docs (`lib.rs`) and `README.md` for the trust-boundary argument and the
//! not-for-shipping labelling of the fresh-key signer.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

use blockle_sign::image::{kind as image_kind, SignedImage};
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Vectors(a) => cmd_vectors(a),
        Command::OtpDigest(a) => cmd_otp_digest(a),
        Command::Keygen(a) => cmd_keygen(a),
        Command::Sign(a) => cmd_sign(a),
    }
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
