//! Building, running and reading the on-target measurement images.
//!
//! Three things happen here and nowhere else:
//!
//! * the firmware in `bench/firmware` is cross-compiled, once per (target,
//!   feature set), into its own target directory so two feature sets cannot
//!   overwrite each other's artifacts;
//! * the linked ELF is read for section sizes and marker addresses;
//! * QEMU is run twice per image — once plain, to read the stack high-water
//!   mark the firmware itself reports, and once under the instruction-counting
//!   TCG plugin.
//!
//! Every failure path here produces a *reason string* rather than a panic or a
//! silent zero, because the reason is what gets printed in the table's
//! not-measured ledger.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// A target the verifier must build for.
pub struct Target {
    /// Rust target triple.
    pub triple: &'static str,
    /// The part the triple stands for, named so a reader knows what the numbers
    /// describe.
    pub part: &'static str,
    /// QEMU system binary and `-cpu`/`-machine` to run this target under, or
    /// `None` when no runner exists.
    pub runner: Option<Runner>,
}

/// How to run an image for a target under emulation.
pub struct Runner {
    /// QEMU system binary name.
    pub binary: &'static str,
    /// `-cpu` value: constrains the instruction set to the part being measured.
    /// `None` where the machine pins its own CPU and rejects an override.
    pub cpu: Option<&'static str>,
    /// `-machine` value.
    pub machine: &'static str,
    /// SRAM the board provides, as a human-readable string. It bounds what can
    /// be watermarked: an operation needing more stack than this faults instead
    /// of producing a figure, and the row says so.
    pub sram: &'static str,
}

impl Runner {
    /// How the runner should be described in a method string.
    #[must_use]
    pub fn describe(&self) -> String {
        match self.cpu {
            Some(cpu) => format!(
                "{} -machine {} -cpu {} ({} SRAM)",
                self.binary, self.machine, cpu, self.sram
            ),
            None => format!(
                "{} -machine {} ({} SRAM)",
                self.binary, self.machine, self.sram
            ),
        }
    }
}

/// The three required targets.
///
/// `x86_64-unknown-none` has no runner, and that is a measured limitation
/// rather than an oversight: QEMU's `-kernel` takes a Multiboot-1 32-bit image
/// or a Linux kernel, and the linked artifact is a 64-bit ELF with neither a
/// Multiboot header nor a long-mode entry stub. Its flash figures are real; its
/// run-based figures print "not measured" with that reason.
pub const TARGETS: &[Target] = &[
    Target {
        triple: "thumbv6m-none-eabi",
        part: "Cortex-M0+ (ARMv6-M)",
        // lm3s6965evb is the only Cortex-M machine QEMU models that accepts
        // `-cpu cortex-m0`, and its 64 KiB of SRAM is therefore the hard
        // ceiling on what can be watermarked for ARMv6-M. An operation needing
        // more than that faults, and the row reports the fault rather than a
        // number — which for ML-DSA-44 is itself the finding.
        runner: Some(Runner {
            binary: "qemu-system-arm",
            cpu: Some("cortex-m0"),
            machine: "lm3s6965evb",
            sram: "64 KiB",
        }),
    },
    Target {
        triple: "thumbv7em-none-eabihf",
        part: "Cortex-M4F (ARMv7E-M)",
        // mps2-an386 rather than lm3s6965evb: it is the Cortex-M4 machine QEMU
        // models with enough SRAM (4 MiB) to watermark an ML-DSA-44
        // verification. It pins its own CPU type and rejects `-cpu`.
        //
        // Changing the board does not change what is measured: the HSS stack
        // high-water figure is byte-identical on both boards. Verified, not
        // assumed.
        runner: Some(Runner {
            binary: "qemu-system-arm",
            cpu: None,
            machine: "mps2-an386",
            sram: "4 MiB",
        }),
    },
    Target {
        triple: "x86_64-unknown-none",
        part: "x86-64 (kernel target)",
        runner: None,
    },
];

/// One measured operation: a firmware binary and what it does.
pub struct Operation {
    /// Cargo binary name in `bench/firmware`.
    pub bin: &'static str,
    /// The `op=` identifier the firmware prints, cross-checked by the driver.
    pub id: &'static str,
    /// Human-readable description for the table.
    pub label: &'static str,
    /// True for the control image that performs no verification.
    pub is_baseline: bool,
    /// True if the operation needs the `mldsa` feature.
    pub needs_mldsa: bool,
}

/// The operations in the table.
pub const OPERATIONS: &[Operation] = &[
    Operation {
        bin: "fw-baseline",
        id: "baseline_no_verify",
        label: "harness only (control, no verification)",
        is_baseline: true,
        needs_mldsa: false,
    },
    Operation {
        bin: "fw-lms-tc1-inner",
        id: "lms_verify_single_level_h5_w8",
        label: "LMS verify, 1 level, h=5 w=8",
        is_baseline: false,
        needs_mldsa: false,
    },
    Operation {
        bin: "fw-hss-tc1",
        id: "hss_verify_rfc8554_tc1",
        label: "HSS verify, 2 levels, h=5 w=8 / h=5 w=8 (RFC 8554 TC1)",
        is_baseline: false,
        needs_mldsa: false,
    },
    Operation {
        bin: "fw-hss-tc2",
        id: "hss_verify_rfc8554_tc2",
        label: "HSS verify, 2 levels, h=10 w=4 / h=5 w=8 (RFC 8554 TC2)",
        is_baseline: false,
        needs_mldsa: false,
    },
    Operation {
        bin: "fw-mldsa44",
        id: "mldsa44_verify",
        label: "ML-DSA-44 verify (FIPS 204, via fips204)",
        is_baseline: false,
        needs_mldsa: true,
    },
];

/// A feature combination to measure.
pub struct FeatureSet {
    /// Directory-safe key, used for the per-feature-set target directory.
    pub key: &'static str,
    /// Column label.
    pub label: &'static str,
    /// Extra cargo arguments.
    pub cargo_args: &'static [&'static str],
    /// True if this set compiles ML-DSA in.
    pub mldsa: bool,
}

/// The feature combinations the size table reports.
///
/// Two, not more: the crate has exactly one optional feature, and inventing
/// combinations that do not exist would pad the table without adding
/// information.
pub const FEATURE_SETS: &[FeatureSet] = &[
    FeatureSet {
        key: "default",
        label: "default (LMS/HSS only)",
        cargo_args: &[],
        mldsa: false,
    },
    FeatureSet {
        key: "mldsa44",
        label: "+ ML-DSA-44 (`pqverify/mldsa-44`)",
        cargo_args: &["--features", "mldsa"],
        mldsa: true,
    },
];

/// Where the firmware workspace lives, relative to the repository root.
#[must_use]
pub fn firmware_dir(root: &Path) -> PathBuf {
    root.join("bench").join("firmware")
}

/// Per-feature-set target directory, so `default` and `mldsa` artifacts coexist.
#[must_use]
pub fn target_dir(root: &Path, features: &FeatureSet) -> PathBuf {
    root.join("target").join("bench").join(features.key)
}

/// Cross-compile every applicable firmware binary for one (target, feature set).
///
/// # Errors
///
/// Returns the compiler's own diagnostics on failure. The driver records that
/// text as the not-measured reason for every row that would have come from this
/// build — a build failure is a finding, and a row that silently vanishes hides
/// it.
pub fn build(root: &Path, target: &Target, features: &FeatureSet) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command
        .current_dir(firmware_dir(root))
        .env("CARGO_TARGET_DIR", target_dir(root, features))
        .args(["build", "--release", "--target", target.triple, "--bins"])
        .args(features.cargo_args);

    let output = command
        .output()
        .map_err(|e| format!("could not run cargo: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Only the error lines: the full cargo log is thousands of characters of
    // warnings from elsewhere in the workspace and would bury the reason.
    let condensed: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("error") || line.contains("undefined symbol"))
        .take(6)
        .collect();
    Err(if condensed.is_empty() {
        format!(
            "cargo build failed for {} ({})",
            target.triple, features.key
        )
    } else {
        condensed.join("; ")
    })
}

/// Path to a built firmware image.
#[must_use]
pub fn image_path(
    root: &Path,
    target: &Target,
    features: &FeatureSet,
    operation: &Operation,
) -> PathBuf {
    target_dir(root, features)
        .join(target.triple)
        .join("release")
        .join(operation.bin)
}

/// What one QEMU run produced.
#[derive(Debug, Default)]
pub struct RunReport {
    /// The firmware's `key=value` output.
    pub fields: std::collections::BTreeMap<String, String>,
    /// Instructions counted between the markers, if the plugin ran.
    pub insns: Option<u64>,
    /// Marker windows the plugin saw. Anything other than 1 invalidates the
    /// count.
    pub windows: Option<i64>,
    /// True if the firmware printed its terminating `END`.
    pub complete: bool,
    /// Raw combined output. Kept so that a run which fails a validation check
    /// can be inspected in `target/bench/logs/` without re-running it, which
    /// for a sixty-million-instruction emulated verification is worth the
    /// string.
    #[allow(dead_code)]
    pub raw: String,
}

/// Run one image under QEMU, optionally with the instruction-counting plugin.
///
/// # Errors
///
/// Fails if QEMU could not be started, timed out, or produced output the
/// firmware's own protocol says is incomplete.
pub fn run(
    qemu: &Path,
    target: &Target,
    image: &Path,
    plugin: Option<(&Path, u64, u64)>,
    log_dir: &Path,
    timeout: Duration,
) -> Result<RunReport, String> {
    let runner = target
        .runner
        .as_ref()
        .ok_or_else(|| format!("no runner configured for {}", target.triple))?;

    std::fs::create_dir_all(log_dir).map_err(|e| format!("creating {}: {e}", log_dir.display()))?;
    let tag = format!(
        "{}-{}{}",
        target.triple,
        image
            .file_name()
            .map_or_else(|| "image".to_string(), |n| n.to_string_lossy().into_owned()),
        if plugin.is_some() { "-insn" } else { "" }
    );
    let out_path = log_dir.join(format!("{tag}.out"));
    let err_path = log_dir.join(format!("{tag}.err"));

    let mut command = Command::new(qemu);
    command
        .args(["-machine", runner.machine])
        .arg("-nographic")
        .args(["-semihosting-config", "enable=on,target=native"]);
    if let Some(cpu) = runner.cpu {
        command.args(["-cpu", cpu]);
    }

    if let Some((plugin_path, start, stop)) = plugin {
        command
            .arg("-plugin")
            .arg(format!(
                "{},start=0x{start:x},stop=0x{stop:x}",
                plugin_path.display()
            ))
            .args(["-d", "plugin"]);
    }

    command.arg("-kernel").arg(image);

    // Output to files rather than pipes. With `-nographic` QEMU owns the
    // terminal, and a piped child whose output nobody drains until it exits can
    // deadlock; redirecting to files cannot. `stdin(null)` matters just as
    // much: `-nographic` wires the guest serial port to stdin, and a QEMU that
    // inherits the driver's stdin eats it.
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            File::create(&out_path).map_err(|e| format!("creating stdout log: {e}"))?,
        ))
        .stderr(Stdio::from(
            File::create(&err_path).map_err(|e| format!("creating stderr log: {e}"))?,
        ));

    let mut child = command
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", qemu.display()))?;

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    // How far the image got is the useful part. "Printed its
                    // header and never reached END" says the image booted and
                    // the operation did not return, which for an operation
                    // whose stack requirement exceeds the board's SRAM is what
                    // exhaustion looks like when the stack pointer lands
                    // somewhere that does not fault immediately.
                    let progress = std::fs::read_to_string(&err_path)
                        .unwrap_or_default()
                        .lines()
                        .take(4)
                        .collect::<Vec<_>>()
                        .join(" / ");
                    return Err(format!(
                        "timed out after {}s under {}. The image got as far as: {progress}. \
                         It never reached END, so nothing is reported for this row — no \
                         partial figure and no figure borrowed from another target.",
                        timeout.as_secs(),
                        runner.describe(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("waiting on qemu: {e}")),
        }
    };

    let stdout = std::fs::read_to_string(&out_path).unwrap_or_default();
    let stderr = std::fs::read_to_string(&err_path).unwrap_or_default();
    let raw = format!("{stdout}{stderr}");

    let mut report = RunReport {
        raw: raw.clone(),
        ..RunReport::default()
    };

    for line in raw.lines() {
        let line = line.trim();
        if line == "END" {
            report.complete = true;
        } else if let Some(rest) = line.strip_prefix("INSNCOUNT ") {
            for field in rest.split_whitespace() {
                match field.split_once('=') {
                    Some(("insns", value)) => report.insns = value.parse().ok(),
                    Some(("windows", value)) => report.windows = value.parse().ok(),
                    _ => {}
                }
            }
        } else if let Some((key, value)) = line.split_once('=') {
            report
                .fields
                .insert(key.trim().to_string(), value.trim().to_string());
        }
    }

    if !status.success() {
        // A Cortex-M "Lockup" is what a stack overflow looks like from the
        // outside: the stack pointer runs off the end of SRAM, the resulting
        // bus fault escalates, the fault handler cannot push its own frame
        // either, and the core locks up. Saying so is far more useful than
        // reporting a signal number, and it is the honest finding for an
        // operation whose stack requirement exceeds the board's SRAM.
        if raw.contains("Lockup") || raw.contains("can\'t escalate") {
            return Err(format!(
                "the operation exhausted the board's {} of SRAM and the core locked up, so \
                 no high-water figure exists for it here. The requirement is therefore \
                 greater than {}, which is the measurable statement; the exact value needs a \
                 board or a part with more RAM. Run under {}.",
                runner.sram,
                runner.sram,
                runner.describe()
            ));
        }
        return Err(format!(
            "qemu exited with {status}; output was: {}",
            raw.lines().take(4).collect::<Vec<_>>().join(" / ")
        ));
    }
    if !report.complete {
        return Err(format!(
            "run did not reach END, so the output is partial and is discarded: {}",
            raw.lines().take(4).collect::<Vec<_>>().join(" / ")
        ));
    }
    Ok(report)
}

/// Compile the instruction-counting TCG plugin against the installed QEMU's own
/// header.
///
/// # Errors
///
/// Returns a reason naming the missing piece — compiler, header, glib — so the
/// instruction-count rows can say which one.
pub fn build_plugin(root: &Path, qemu: &Path) -> Result<PathBuf, String> {
    let source = root.join("bench").join("qemu-plugin").join("insncount.c");
    if !source.exists() {
        return Err(format!("plugin source missing at {}", source.display()));
    }

    let output = root.join("target").join("bench").join("insncount.so");
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("creating {parent:?}: {e}"))?;
    }

    // The header ships with QEMU. Derive its location from the binary we are
    // actually going to run, so a machine with two QEMU installs cannot compile
    // against one API version and load into another.
    let include = qemu
        .parent()
        .and_then(Path::parent)
        .map(|prefix| prefix.join("include"))
        .filter(|dir| dir.join("qemu-plugin.h").exists())
        .ok_or_else(|| {
            format!(
                "qemu-plugin.h not found next to {}: the installed QEMU does not ship the \
                 plugin header, so an instruction-counting plugin cannot be built against it",
                qemu.display()
            )
        })?;

    let compiler = ["clang", "cc", "gcc"]
        .into_iter()
        .find(|name| which(name).is_some())
        .ok_or_else(|| "no C compiler (clang, cc, gcc) on PATH".to_string())?;

    // qemu-plugin.h includes glib.h.
    let glib_flags = Command::new("pkg-config")
        .args(["--cflags", "glib-2.0"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .ok_or_else(|| {
            "pkg-config could not describe glib-2.0, which qemu-plugin.h includes".to_string()
        })?;

    let mut command = Command::new(compiler);
    command
        .args(["-shared", "-fPIC", "-O2", "-std=c11"])
        .arg("-o")
        .arg(&output)
        .arg(&source)
        .arg(format!("-I{}", include.display()))
        .args(glib_flags.split_whitespace());

    // The qemu_plugin_* symbols are resolved from the loading QEMU process, so
    // they are legitimately undefined at link time. Linux allows that by
    // default; Mach-O needs to be told.
    if cfg!(target_os = "macos") {
        command.arg("-undefined").arg("dynamic_lookup");
    }

    let result = command
        .output()
        .map_err(|e| format!("could not run the C compiler: {e}"))?;
    if !result.status.success() {
        let stderr = String::from_utf8_lossy(&result.stderr);
        return Err(format!(
            "compiling the TCG plugin failed: {}",
            stderr.lines().take(4).collect::<Vec<_>>().join(" / ")
        ));
    }
    Ok(output)
}

/// Find an executable on `PATH`.
#[must_use]
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// First line of `--version` output, for the provenance block.
#[must_use]
pub fn version_of(program: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    let text = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr).into_owned()
    } else {
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    text.lines().next().map(|line| line.trim().to_string())
}

/// The repository root, from this crate's manifest directory.
///
/// # Errors
///
/// Fails if `bench/` has no parent, which cannot happen in a checkout.
pub fn repo_root() -> Result<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .map(Path::to_path_buf)
        .context("bench/ has no parent directory")
}
