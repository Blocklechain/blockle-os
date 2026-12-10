//! `blockle-log` — host-side RFC 6962 transparency-log tool for BlockleOS.
//!
//! Subcommands:
//!
//! * `sth`          — build a tree over entries and emit a signed Signed Tree Head.
//! * `inclusion`    — emit an inclusion (audit) proof in translog's wire format.
//! * `consistency`  — emit a consistency proof in translog's wire format.
//! * `fixtures`     — write a full set of STH + proof fixtures a test lane verifies.
//!
//! Everything emitted is self-verified through `translog` before it is written.
//! See the crate docs and README: this operates a LOCAL log, never a public one.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use blockle_log::manifest::{
    not_built, ConsistencyRecord, Fixtures, InclusionRecord, SthRecord, HONESTY,
};
use blockle_log::sign::{log_id_for, Scheme, SignedSth, SthSigner};
use blockle_log::tree::MerkleTree;
use blockle_log::wire::{frame_consistency, frame_inclusion};
use clap::{Parser, Subcommand};
use translog::{SignedTreeHead, STH_DOMAIN_TAG};

#[derive(Parser)]
#[command(
    name = "blockle-log",
    about = "Host-side RFC 6962 transparency-log tool (local log; builds the tree, signs the head, emits proofs translog verifies). NOT a public witnessed log.",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a tree over entries and emit a signed Signed Tree Head.
    Sth(SthArgs),
    /// Emit an inclusion (audit) proof for one leaf.
    Inclusion(InclusionArgs),
    /// Emit a consistency proof between two tree sizes.
    Consistency(ConsistencyArgs),
    /// Write a full set of STH + proof fixtures a test lane can verify.
    Fixtures(FixturesArgs),
}

#[derive(clap::Args)]
struct SthArgs {
    /// Entries file: one entry per line (UTF-8; the trailing newline is stripped).
    #[arg(long)]
    entries: PathBuf,
    /// Tree size to commit to (default: all entries).
    #[arg(long)]
    size: Option<usize>,
    /// Signature scheme.
    #[arg(long, value_enum, default_value_t = SchemeArg::Lms)]
    scheme: SchemeArg,
    /// 32-byte signing seed, hex (default: a fixed documented demo seed).
    #[arg(long)]
    seed: Option<String>,
    /// STH timestamp (seconds). Signed but not validated on device.
    #[arg(long, default_value_t = 1_765_000_000)]
    timestamp: u64,
    /// Directory to write sth.json, sth.msg (88 bytes) and sth.sig into.
    #[arg(long)]
    out_dir: PathBuf,
}

#[derive(clap::Args)]
struct InclusionArgs {
    /// Entries file (one per line).
    #[arg(long)]
    entries: PathBuf,
    /// 0-based leaf index to prove.
    #[arg(long)]
    index: usize,
    /// Tree size to prove against (default: all entries).
    #[arg(long)]
    size: Option<usize>,
    /// Write the framed wire bytes here.
    #[arg(long)]
    out: PathBuf,
    /// Also write a JSON record here.
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ConsistencyArgs {
    /// Entries file (one per line).
    #[arg(long)]
    entries: PathBuf,
    /// Older (smaller) size m.
    #[arg(long)]
    first: usize,
    /// Newer (larger) size n (default: all entries).
    #[arg(long)]
    second: Option<usize>,
    /// Write the framed wire bytes here.
    #[arg(long)]
    out: PathBuf,
    /// Also write a JSON record here.
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(clap::Args)]
struct FixturesArgs {
    /// Directory to write the fixtures into.
    #[arg(long)]
    out_dir: PathBuf,
    /// Signature scheme for the STH fixtures.
    #[arg(long, value_enum, default_value_t = SchemeArg::Lms)]
    scheme: SchemeArg,
    /// 32-byte signing seed, hex (default: a fixed documented demo seed).
    #[arg(long)]
    seed: Option<String>,
    /// Number of entries in the demo log.
    #[arg(long, default_value_t = 8)]
    count: usize,
    /// The older head size used for the consistency fixture (default: count-3).
    #[arg(long)]
    first: Option<usize>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum SchemeArg {
    Lms,
    #[value(name = "ml-dsa-44")]
    MlDsa44,
}

impl From<SchemeArg> for Scheme {
    fn from(s: SchemeArg) -> Self {
        match s {
            SchemeArg::Lms => Scheme::Lms,
            SchemeArg::MlDsa44 => Scheme::MlDsa44,
        }
    }
}

/// Fixed demo seeds, documented so fixtures are reproducible. Not secret: these
/// sign nothing real (the signers are not-for-shipping, as `blockle-sign` says).
const DEMO_SEED_LMS: [u8; 32] = [0x2a; 32];
const DEMO_SEED_MLDSA: [u8; 32] = [0x33; 32];

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Sth(a) => cmd_sth(&a),
        Command::Inclusion(a) => cmd_inclusion(&a),
        Command::Consistency(a) => cmd_consistency(&a),
        Command::Fixtures(a) => cmd_fixtures(&a),
    }
}

// --- entries / seeds --------------------------------------------------------

fn read_entries(path: &Path) -> Result<Vec<Vec<u8>>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("read entries file {}", path.display()))?;
    // One entry per line; a trailing newline does not create a final empty entry.
    let mut out: Vec<Vec<u8>> = text.lines().map(|l| l.as_bytes().to_vec()).collect();
    if out.is_empty() {
        // An empty file is a zero-entry log.
        out = Vec::new();
    }
    Ok(out)
}

fn resolve_seed(seed: &Option<String>, scheme: Scheme) -> Result<[u8; 32]> {
    match seed {
        Some(hex_str) => {
            let bytes = hex::decode(hex_str.trim()).context("decode --seed hex")?;
            if bytes.len() != 32 {
                bail!(
                    "--seed must be 32 bytes (64 hex chars), got {}",
                    bytes.len()
                );
            }
            let mut s = [0u8; 32];
            s.copy_from_slice(&bytes);
            Ok(s)
        }
        None => Ok(match scheme {
            Scheme::Lms => DEMO_SEED_LMS,
            Scheme::MlDsa44 => DEMO_SEED_MLDSA,
        }),
    }
}

fn resolve_size(requested: Option<usize>, available: usize) -> Result<usize> {
    match requested {
        Some(n) if n > available => {
            bail!("requested size {n} exceeds the {available} entries available")
        }
        Some(n) => Ok(n),
        None => Ok(available),
    }
}

// --- sth --------------------------------------------------------------------

fn build_signed_sth(
    tree: &MerkleTree,
    size: usize,
    scheme: Scheme,
    seed: [u8; 32],
    timestamp: u64,
) -> Result<(SignedTreeHead, SignedSth)> {
    let mut signer = SthSigner::from_seed(scheme, seed)?;
    let public_key = signer.public_key()?;
    let log_id = log_id_for(&public_key);
    let sth = SignedTreeHead {
        tree_size: size as u64,
        root_hash: tree.root_at(size),
        timestamp,
        log_id,
    };
    let signed = signer.sign(&sth)?;
    Ok((sth, signed))
}

fn sth_record(sth: &SignedTreeHead, signed: &SignedSth) -> SthRecord {
    let mut msg = [0u8; translog::STH_SIGNED_LEN];
    sth.serialize(&mut msg);
    SthRecord {
        scheme: signed.scheme.label().to_string(),
        tree_size: sth.tree_size,
        root_hash: hex::encode(sth.root_hash),
        timestamp: sth.timestamp,
        log_id: hex::encode(sth.log_id),
        domain_tag: String::from_utf8_lossy(&STH_DOMAIN_TAG).into_owned(),
        signed_message: hex::encode(msg),
        signing_public_key: hex::encode(&signed.public_key),
        signature: hex::encode(&signed.signature),
    }
}

fn cmd_sth(a: &SthArgs) -> Result<()> {
    let scheme: Scheme = a.scheme.into();
    let entries = read_entries(&a.entries)?;
    let tree = MerkleTree::from_entries(&entries);
    let size = resolve_size(a.size, tree.size())?;
    let seed = resolve_seed(&a.seed, scheme)?;
    let (sth, signed) = build_signed_sth(&tree, size, scheme, seed, a.timestamp)?;

    fs::create_dir_all(&a.out_dir)
        .with_context(|| format!("create out dir {}", a.out_dir.display()))?;
    let mut msg = [0u8; translog::STH_SIGNED_LEN];
    sth.serialize(&mut msg);
    write_file(&a.out_dir.join("sth.msg"), &msg)?;
    write_file(&a.out_dir.join("sth.sig"), &signed.signature)?;
    let record = sth_record(&sth, &signed);
    write_json(&a.out_dir.join("sth.json"), &record)?;

    println!(
        "wrote {scheme} STH over {size} entries (root {}, self-verified) to {}",
        &record.root_hash[..16],
        a.out_dir.display(),
        scheme = signed.scheme.label()
    );
    Ok(())
}

// --- inclusion --------------------------------------------------------------

fn build_inclusion(tree: &MerkleTree, index: usize, size: usize) -> Result<InclusionRecord> {
    if index >= size {
        bail!("leaf index {index} out of range for size {size}");
    }
    let entry_leaf = tree
        .leaf(index)
        .ok_or_else(|| anyhow!("no leaf at index {index}"))?;
    let nodes = tree.inclusion_path(index, size);
    let wire = frame_inclusion(index as u64, size as u64, &nodes)?;
    let root = tree.root_at(size);

    // Self-verify: parse the wire back and run translog over it.
    let proof = translog::parse_inclusion(&wire)
        .map_err(|e| anyhow!("own inclusion wire failed to parse: {e:?}"))?;
    translog::verify_inclusion(&proof, &entry_leaf, &root)
        .map_err(|e| anyhow!("self-verification of inclusion proof FAILED: {e:?}"))?;

    Ok(InclusionRecord {
        leaf_index: index as u64,
        tree_size: size as u64,
        entry: String::new(), // filled by the caller that has the raw entry
        leaf_hash: hex::encode(entry_leaf),
        expected_root: hex::encode(root),
        node_count: nodes.len(),
        wire: hex::encode(&wire),
    })
}

fn cmd_inclusion(a: &InclusionArgs) -> Result<()> {
    let entries = read_entries(&a.entries)?;
    let tree = MerkleTree::from_entries(&entries);
    let size = resolve_size(a.size, tree.size())?;
    let mut rec = build_inclusion(&tree, a.index, size)?;
    rec.entry = hex::encode(&entries[a.index]);

    let wire = hex::decode(&rec.wire).expect("own hex");
    write_file(&a.out, &wire)?;
    if let Some(json) = &a.json {
        write_json(json, &rec)?;
    }
    println!(
        "wrote inclusion proof for leaf {} of size {} ({} nodes, self-verified) to {}",
        a.index,
        size,
        rec.node_count,
        a.out.display()
    );
    Ok(())
}

// --- consistency ------------------------------------------------------------

fn build_consistency(tree: &MerkleTree, first: usize, second: usize) -> Result<ConsistencyRecord> {
    if first > second {
        bail!("first size {first} exceeds second size {second}");
    }
    let nodes = tree.consistency_path(first, second);
    let wire = frame_consistency(first as u64, second as u64, &nodes)?;
    let first_root = tree.root_at(first);
    let second_root = tree.root_at(second);

    let proof = translog::parse_consistency(&wire)
        .map_err(|e| anyhow!("own consistency wire failed to parse: {e:?}"))?;
    translog::verify_consistency(&proof, &first_root, &second_root)
        .map_err(|e| anyhow!("self-verification of consistency proof FAILED: {e:?}"))?;

    Ok(ConsistencyRecord {
        first_size: first as u64,
        second_size: second as u64,
        first_root: hex::encode(first_root),
        second_root: hex::encode(second_root),
        node_count: nodes.len(),
        wire: hex::encode(&wire),
    })
}

fn cmd_consistency(a: &ConsistencyArgs) -> Result<()> {
    let entries = read_entries(&a.entries)?;
    let tree = MerkleTree::from_entries(&entries);
    let second = resolve_size(a.second, tree.size())?;
    let rec = build_consistency(&tree, a.first, second)?;

    let wire = hex::decode(&rec.wire).expect("own hex");
    write_file(&a.out, &wire)?;
    if let Some(json) = &a.json {
        write_json(json, &rec)?;
    }
    println!(
        "wrote consistency proof {}->{} ({} nodes, self-verified) to {}",
        a.first,
        second,
        rec.node_count,
        a.out.display()
    );
    Ok(())
}

// --- fixtures ---------------------------------------------------------------

fn cmd_fixtures(a: &FixturesArgs) -> Result<()> {
    let scheme: Scheme = a.scheme.into();
    let seed = resolve_seed(&a.seed, scheme)?;
    let count = a.count;
    if count == 0 {
        bail!("--count must be at least 1");
    }
    let first = a.first.unwrap_or(count.saturating_sub(3).max(1));
    if first >= count {
        bail!("--first ({first}) must be less than --count ({count})");
    }

    // A reproducible demo log.
    let entries: Vec<Vec<u8>> = (0..count)
        .map(|i| format!("blockleos-log-entry-{i}").into_bytes())
        .collect();
    let tree = MerkleTree::from_entries(&entries);

    // Two signed heads: the older size `first`, and the newer size `count`.
    let (sth_old, signed_old) = build_signed_sth(&tree, first, scheme, seed, 1_765_000_000)?;
    let (sth_new, signed_new) = build_signed_sth(&tree, count, scheme, seed, 1_765_000_500)?;

    // Inclusion proofs: every leaf against the newer head.
    let mut inclusion = Vec::new();
    for (i, entry) in entries.iter().enumerate().take(count) {
        let mut rec = build_inclusion(&tree, i, count)?;
        rec.entry = hex::encode(entry);
        inclusion.push(rec);
    }

    // Consistency proof: older -> newer (the append-only check).
    let consistency = vec![build_consistency(&tree, first, count)?];

    let fixtures = Fixtures {
        kind: "blockle-log fixtures v1".to_string(),
        honesty: HONESTY.to_string(),
        not_built: not_built(),
        entries: entries.iter().map(hex::encode).collect(),
        sths: vec![
            sth_record(&sth_old, &signed_old),
            sth_record(&sth_new, &signed_new),
        ],
        inclusion,
        consistency,
    };

    fs::create_dir_all(&a.out_dir)
        .with_context(|| format!("create out dir {}", a.out_dir.display()))?;
    write_json(&a.out_dir.join("fixtures.json"), &fixtures)?;

    // Also drop the raw wire bytes next to the manifest for a transport demo.
    for rec in &fixtures.inclusion {
        let bytes = hex::decode(&rec.wire).expect("own hex");
        write_file(
            &a.out_dir.join(format!(
                "inclusion-{:02}-of-{}.bin",
                rec.leaf_index, rec.tree_size
            )),
            &bytes,
        )?;
    }
    for rec in &fixtures.consistency {
        let bytes = hex::decode(&rec.wire).expect("own hex");
        write_file(
            &a.out_dir.join(format!(
                "consistency-{}-{}.bin",
                rec.first_size, rec.second_size
            )),
            &bytes,
        )?;
    }

    println!(
        "wrote {scheme} fixtures: {} entries, 2 STHs (sizes {first} and {count}), \
{} inclusion proofs, 1 consistency proof -> {}",
        count,
        fixtures.inclusion.len(),
        a.out_dir.display(),
        scheme = scheme.label()
    );
    println!("  all proofs and STHs self-verified through translog before writing.");
    println!("  NOTE: this is a LOCAL log. {HONESTY}");
    Ok(())
}

// --- io helpers -------------------------------------------------------------

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).with_context(|| format!("write {}", path.display()))
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(value).context("serialize JSON")?;
    fs::write(path, text.as_bytes()).with_context(|| format!("write {}", path.display()))
}
