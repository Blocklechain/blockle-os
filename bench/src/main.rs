//! BlockleOS measurement harness.
//!
//! One command produces the whole table:
//!
//! ```sh
//! make -C bench measure
//! # or
//! cargo run --release -p blockle-os-bench -- measure
//! ```
//!
//! # The rule this tool exists to enforce
//!
//! The commercial claim for BlockleOS is "measured, not estimated". That claim
//! is worth exactly as much as the weakest number published under it, so this
//! tool is built so that it *cannot* publish an estimate:
//!
//! * Every quantity is a [`measured::Measured`], which is a reading with a
//!   stated method or an absence with a stated reason. There is no third
//!   variant, so there is nowhere for a guess to live.
//! * A run is discarded unless it completed, printed its terminating `END`,
//!   reported that the verification actually succeeded, reported that the
//!   painted stack window was not exhausted, and identified itself as the
//!   target and operation the driver asked for.
//! * Cycle counts are refused from emulation on principle even when the
//!   register reads back, because an emulator has no pipeline model. What is
//!   published instead is an executed-instruction count, which is a property of
//!   the compiled code rather than of the emulator.
//! * Energy per verification is a table with no numbers in it and a test that
//!   fails if one appears without a measurement basis.
//!
//! # What is measured, by what
//!
//! | quantity | instrument |
//! |---|---|
//! | `.text`, `.rodata`, flash total, and the delta against a no-verification control image | section headers of the linked ELF, read by `elf.rs` |
//! | stack high-water mark per verify operation | the firmware paints its own stack with `0xC0DEFACE` and scans for the watermark; `firmware/src/lib.rs` |
//! | instructions executed per verification | a QEMU TCG plugin counting between two marker symbols; `qemu-plugin/insncount.c` |
//! | host throughput | `std::time::Instant`, labelled as a host figure and fenced off |
//! | cycles, joules | nothing yet — both print `not measured`, with the reason |

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

mod collect;
mod elf;
mod energy;
mod firmware;
mod measured;
mod report;

/// Where the generated table is written by default.
const DEFAULT_OUTPUT: &str = "bench/RESULTS.md";

#[derive(Parser)]
#[command(
    name = "blockle-os-bench",
    about = "Measure the BlockleOS verifier. Prints a reading with its method, or `not measured` with a reason. Never an estimate."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// The whole sweep: flash, stack high-water, instruction counts, host
    /// throughput. Writes a markdown table fit to include verbatim.
    Measure {
        /// Where to write the markdown. Defaults to `bench/RESULTS.md`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print to stdout and write nothing.
        #[arg(long)]
        stdout_only: bool,
    },
    /// Flash sizes only: builds and reads the linked images, runs nothing.
    Size,
    /// Host throughput only.
    Throughput {
        /// Iterations to time, after a warm-up of the same count.
        #[arg(long, default_value_t = 2000)]
        iterations: u32,
    },
    /// Stack high-water marks only, from the emulated runs.
    Stack,
    /// Generate the locally-signed ML-DSA-44 vector the firmware needs.
    ///
    /// Not a test vector and not evidence of ML-DSA correctness — see
    /// `bench/firmware/src/vectors.rs`. It exists so the ML-DSA row measures a
    /// successful verification instead of an early reject.
    GenMldsaVector {
        /// Regenerate even if the files already exist.
        #[arg(long)]
        force: bool,
    },
}

fn main() -> Result<()> {
    let root = firmware::repo_root()?;

    match Cli::parse().command {
        Commands::Measure { out, stdout_only } => {
            ensure_mldsa_vector(&root, false)?;
            let results = collect::sweep(&root, collect::SweepOptions::default())?;
            let markdown = report::render(&results);
            print!("{markdown}");
            if !stdout_only {
                let path = out.unwrap_or_else(|| root.join(DEFAULT_OUTPUT));
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, &markdown)
                    .with_context(|| format!("writing {}", path.display()))?;
                eprintln!("\nwritten to {}", path.display());
            }
            Ok(())
        }
        Commands::Size => {
            ensure_mldsa_vector(&root, false)?;
            let results = collect::sweep(&root, collect::SweepOptions { run: false })?;
            print!("{}", report::render(&results));
            Ok(())
        }
        Commands::Throughput { iterations } => {
            if iterations == 0 {
                bail!("--iterations 0 would time nothing");
            }
            let results = collect::host_only(&root, iterations);
            print!("{}", report::render_host_only(&results));
            Ok(())
        }
        Commands::Stack => {
            ensure_mldsa_vector(&root, false)?;
            let results = collect::sweep(&root, collect::SweepOptions::default())?;
            print!("{}", report::render_stack_only(&results));
            Ok(())
        }
        Commands::GenMldsaVector { force } => {
            let written = ensure_mldsa_vector(&root, force)?;
            if written {
                println!("ML-DSA-44 measurement vector written to bench/firmware/vectors/");
            } else {
                println!("ML-DSA-44 measurement vector already present; --force to regenerate");
            }
            Ok(())
        }
    }
}

/// Make sure the firmware's ML-DSA-44 inputs exist, generating them if not.
///
/// The firmware `include_bytes!`s these, so they have to be on disk before the
/// ML-DSA image can be compiled — which is why the measure path calls this
/// first rather than failing with a confusing missing-file error from the
/// cross-build.
///
/// # Errors
///
/// Fails if key generation or signing fails, or if the produced signature does
/// not verify through `pqverify` — a vector that does not verify would make the
/// ML-DSA row measure a rejection and report it as the cost of acceptance.
fn ensure_mldsa_vector(root: &std::path::Path, force: bool) -> Result<bool> {
    use fips204::ml_dsa_44;
    use fips204::traits::{SerDes, Signer};

    let dir = root.join("bench").join("firmware").join("vectors");
    let public_path = dir.join("mldsa44_pub.bin");
    let message_path = dir.join("mldsa44_msg.bin");
    let signature_path = dir.join("mldsa44_sig.bin");

    if !force && public_path.exists() && message_path.exists() && signature_path.exists() {
        return Ok(false);
    }

    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    // The same message bytes as RFC 8554 Test Case 1, so the LMS and ML-DSA
    // rows are measured over an input of identical length. A different message
    // length would put a difference in the table that had nothing to do with
    // the scheme.
    let message: &[u8] =
        include_bytes!("../../crates/pqverify/tests/vectors/tc1_msg.bin").as_slice();

    let (public_key, private_key) =
        ml_dsa_44::try_keygen().map_err(|e| anyhow::anyhow!("ML-DSA-44 keygen failed: {e}"))?;
    let signature = private_key
        .try_sign(message, &[])
        .map_err(|e| anyhow::anyhow!("ML-DSA-44 signing failed: {e}"))?;
    let public_bytes = public_key.into_bytes();

    // Verify through the crate under measurement before writing. If this fails,
    // the fixture is wrong and writing it would silently turn the ML-DSA row
    // into a measurement of the reject path.
    pqverify::mldsa::verify_ml_dsa_44(&public_bytes, message, &signature).map_err(|e| {
        anyhow::anyhow!("the generated ML-DSA-44 vector does not verify through pqverify: {e}")
    })?;

    std::fs::write(&public_path, public_bytes)?;
    std::fs::write(&message_path, message)?;
    std::fs::write(&signature_path, signature)?;
    Ok(true)
}
