//! Per-board measurement harness for the BlockleOS Phase-2 STM32F405 bring-up.
//!
//! It turns a linked board image and the QEMU semihosting output of its runs
//! into a report of exactly four things — flash cost, stack high-water,
//! instructions per verification, and whether the image fits the STM32F405's
//! 1 MiB / 128 KiB budget — and **refuses** to emit the three an emulator
//! cannot honestly produce: cycles, wall-clock time, and energy. Those always
//! print `not measured` with the reason they need silicon.
//!
//! It deliberately does not build or run anything. The integrator and the
//! qemu-ci lane own building the firmware and spawning QEMU; feeding two
//! concurrent `cargo`/`make` builds would fight over the target lock. This tool
//! is the parser and the honesty gate on the far side of that, so it can run in
//! CI on captured artifacts.
//!
//! # Producing the inputs it reads
//!
//! Once the Phase-2 linker script and the netduinoplus2 runner exist (other
//! lanes), the two logs are captured like this:
//!
//! ```sh
//! # plain run: stack high-water, status, saturation
//! qemu-system-arm -machine netduinoplus2 -nographic \
//!   -semihosting-config enable=on,target=native \
//!   -kernel image.elf > run.log 2>&1
//!
//! # plugin run: instructions between the markers
//! qemu-system-arm -machine netduinoplus2 -nographic \
//!   -semihosting-config enable=on,target=native \
//!   -plugin ./insncount.so,start=0x<start>,stop=0x<stop> -d plugin \
//!   -kernel image.elf > insn.log 2>&1
//!
//! phase2-stm32f4-harness report --board netduinoplus2 \
//!   --elf image.elf --run run.log --insn insn.log \
//!   --expect-triple thumbv7em-none-eabihf --expect-op hss_verify_rfc8554_tc1
//! ```

use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

mod board;
mod elf;
mod measured;
mod report;
mod semihost;
mod verifier;

use board::Board;
use semihost::Expect;

#[derive(Parser)]
#[command(
    name = "phase2-stm32f4-harness",
    about = "Parse an STM32F405/netduinoplus2 board image and its QEMU semihosting output into \
             flash, stack high-water and instructions-per-verification. Refuses cycles, \
             wall-clock and energy.",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Assemble the per-board report from a linked image and captured logs.
    Report(ReportArgs),
    /// Run only the pqverify self-check (RFC 8554 Appendix F + tamper) through
    /// the unmodified public API. Exits non-zero if the linked verifier
    /// mis-handles a known vector.
    Selfcheck,
}

#[derive(clap::Args)]
struct ReportArgs {
    /// Which QEMU machine produced the runs.
    #[arg(long, default_value = "netduinoplus2")]
    board: String,
    /// The linked board image (ELF). Optional, but without it the flash and
    /// budget rows read `not measured`.
    #[arg(long)]
    elf: Option<PathBuf>,
    /// Captured plain-run semihosting output. `-` reads stdin.
    #[arg(long)]
    run: Option<String>,
    /// Captured plugin-run output (containing the `INSNCOUNT` line). `-` reads
    /// stdin.
    #[arg(long)]
    insn: Option<String>,
    /// Cross-check: the Rust triple the firmware must report.
    #[arg(long)]
    expect_triple: Option<String>,
    /// Cross-check: the operation id the firmware must report.
    #[arg(long)]
    expect_op: Option<String>,
    /// Output format.
    #[arg(long, default_value = "markdown")]
    format: Format,
    /// Write the report here instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Copy, Clone, ValueEnum)]
enum Format {
    Markdown,
    Json,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Commands::Report(args) => run_report(args),
        Commands::Selfcheck => run_selfcheck(),
    }
}

fn run_report(args: ReportArgs) -> Result<()> {
    let board = Board::parse(&args.board).map_err(anyhow::Error::msg)?;

    let image = match &args.elf {
        Some(path) => Some(elf::read(path).with_context(|| "reading the linked image")?),
        None => None,
    };
    let image_name = args
        .elf
        .as_ref()
        .and_then(|p| p.file_name())
        .map_or_else(|| "(no image)".to_string(), |n| n.to_string_lossy().into_owned());

    let run_text = args
        .run
        .as_deref()
        .map(read_source)
        .transpose()
        .context("reading the plain-run log")?;
    let insn_text = args
        .insn
        .as_deref()
        .map(read_source)
        .transpose()
        .context("reading the instruction-count log")?;

    let expect = Expect {
        triple: args.expect_triple,
        op: args.expect_op,
    };

    let report = report::build(report::Inputs {
        board,
        image,
        image_name,
        run_text,
        insn_text,
        expect,
    });

    let rendered = match args.format {
        Format::Markdown => report::render_markdown(&report),
        Format::Json => {
            let mut s = serde_json::to_string_pretty(&report::to_json(&report))
                .context("serializing the report to JSON")?;
            s.push('\n');
            s
        }
    };

    match &args.out {
        Some(path) => {
            std::fs::write(path, &rendered).with_context(|| format!("writing {}", path.display()))?;
            eprintln!("written to {}", path.display());
        }
        None => print!("{rendered}"),
    }

    // Exit status is a first-class signal for CI: if the linked verifier is not
    // sound, no board figure under it means anything, so the command fails even
    // though it printed a report.
    if !report.verifier_sound {
        anyhow::bail!(
            "the pqverify self-check FAILED: the linked verifier mis-handled an RFC 8554 \
             Appendix F vector, so the board figures are not trustworthy"
        );
    }
    Ok(())
}

fn run_selfcheck() -> Result<()> {
    let mut all_ok = true;
    for check in verifier::acceptance_checks() {
        match check.outcome.get() {
            Some(levels) => println!("PASS  {} — verified ({levels} HSS levels)", check.label),
            None => {
                all_ok = false;
                println!(
                    "FAIL  {} — {}",
                    check.label,
                    check.outcome.reason().unwrap_or("?")
                );
            }
        }
    }
    let rej = verifier::rejection_check();
    match rej.outcome.get() {
        Some(_) => println!("PASS  {} — rejected, as required", rej.label),
        None => {
            all_ok = false;
            println!("FAIL  {} — {}", rej.label, rej.outcome.reason().unwrap_or("?"));
        }
    }

    if all_ok {
        println!(
            "\npqverify (default features: LMS/HSS) is sound against the RFC 8554 Appendix F \
             vectors through its unmodified public API."
        );
        Ok(())
    } else {
        anyhow::bail!("pqverify self-check failed")
    }
}

/// Read a `--run` / `--insn` source: a path, or `-` for stdin.
fn read_source(source: &str) -> Result<String> {
    if source == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("reading stdin")?;
        Ok(buf)
    } else {
        std::fs::read_to_string(source).with_context(|| format!("reading {source}"))
    }
}
