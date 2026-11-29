//! Running the whole measurement sweep and turning it into rows.
//!
//! The sweep is (3 targets) × (2 feature sets) × (5 operations), minus the
//! combinations that do not exist. For each surviving combination it records:
//!
//! | quantity | instrument | transfers to real hardware? |
//! |---|---|---|
//! | `.text`, `.rodata`, flash total | section headers of the linked ELF | yes — the code size for a target is the code size for that target whatever machine ran the compiler |
//! | stack high-water | the firmware's own paint-and-scan, read over semihosting | yes — same image, same frames, same ABI |
//! | instructions between markers | QEMU TCG plugin | yes — the executed instruction stream is a property of the code and the input |
//! | cycles | DWT CYCCNT | **no** from an emulator; reported "not measured" |
//! | joules | nothing yet | n/a — see `energy.rs` |
//!
//! The row-level rule: a quantity is recorded only if the run that produced it
//! completed, printed its terminating `END`, reported `status=0` (the
//! verification actually succeeded), reported `saturated=0` (the painted window
//! was not exhausted), and identified itself as the operation and target the
//! driver asked for. Any of those failing makes the cell "not measured" with
//! the specific reason, never a number.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::elf;
use crate::firmware::{self, FeatureSet, Operation, Target, FEATURE_SETS, OPERATIONS, TARGETS};
use crate::measured::Measured;

/// How long one emulated verification may take before the run is abandoned.
///
/// Sized from the measurements themselves, not guessed: the slowest image that
/// completes — a Cortex-M0+ HSS verification of 66 million instructions, run
/// under the instruction-counting plugin — finishes in a couple of seconds, and
/// the whole sweep of sixteen runs takes well under a minute. Two minutes is
/// therefore two orders of magnitude of headroom for anything that works.
///
/// What the timeout is really for is the case where the operation's stack
/// requirement exceeds the board's SRAM. The stack pointer leaves SRAM, and
/// depending on where it lands the core either locks up immediately or wanders
/// and never returns. Neither produces a figure, so the only question is how
/// long the rig waits before saying so.
const RUN_TIMEOUT: Duration = Duration::from_secs(120);

/// Host-timing iteration count used by the full sweep.
const DEFAULT_HOST_ITERATIONS: u32 = 2_000;

/// How much stack may legitimately sit above the watermark ceiling.
///
/// The ceiling is the stack pointer inside the harness's `measure`, so the only
/// thing above it is the reset handler's frame plus `start`'s — a few hundred
/// bytes at most. Anything more means the operation's own frame has drifted
/// above the ceiling and the figure is an undercount. See `validate`.
const MAX_HEADROOM_BYTES: u64 = 1_024;

/// Everything needed to reproduce the numbers.
#[derive(Debug, Clone)]
pub struct Environment {
    /// `rustc -V`.
    pub rustc: String,
    /// Host triple the measurements were orchestrated from. Irrelevant to the
    /// flash, stack and instruction figures; stated anyway so a reader can see
    /// that it is irrelevant rather than assume it.
    pub host: String,
    /// Build profile the firmware was compiled with.
    pub profile: String,
    /// QEMU version, if a runner was found.
    pub qemu: Option<String>,
    /// C compiler used for the TCG plugin, if one was found.
    pub compiler: Option<String>,
    /// Provenance of the source tree these numbers were taken from: a revision
    /// of *this* tree, or a statement that there is none. Never a revision of a
    /// repository that does not track this tree — see [`git_revision`].
    pub git: String,
    /// When the sweep ran, UTC. The only handle on *which* code was measured
    /// when the tree carries no revision, so it is printed either way.
    pub measured_at: String,
    /// Plugin status: path, or the reason there is none.
    pub plugin: Result<PathBuf, String>,
}

/// One (target, feature set, operation) measurement.
#[derive(Debug, Clone)]
pub struct Row {
    /// Target triple.
    pub target: &'static str,
    /// Part the triple stands for.
    pub part: &'static str,
    /// Feature set label.
    pub features: &'static str,
    /// Operation label.
    pub operation: &'static str,
    /// Operation identifier as printed by the firmware.
    pub op_id: &'static str,
    /// True for the control image.
    pub is_baseline: bool,
    /// `.text` of the linked image.
    pub text: Measured<u64>,
    /// `.rodata` of the linked image.
    pub rodata: Measured<u64>,
    /// Everything that occupies flash.
    pub flash: Measured<u64>,
    /// `.text` minus the control image's `.text`, same target and feature set.
    pub text_delta: Option<i64>,
    /// Flash total minus the control image's flash total.
    pub flash_delta: Option<i64>,
    /// Stack high-water mark below the call site.
    pub stack: Measured<u64>,
    /// Guest instructions executed between the markers.
    pub insns: Measured<u64>,
    /// Cycles.
    pub cycles: Measured<u64>,
}

/// A host-side timing, labelled as host-only.
#[derive(Debug, Clone)]
pub struct HostTiming {
    /// Operation label.
    pub operation: &'static str,
    /// Nanoseconds per verification on this host.
    pub nanos_per_verify: Measured<u64>,
    /// Verifications per second on this host.
    pub per_second: Measured<u64>,
}

/// The full result set.
#[derive(Debug, Clone)]
pub struct Results {
    /// Provenance.
    pub environment: Environment,
    /// Every measured combination.
    pub rows: Vec<Row>,
    /// Host throughput, for the record and for nothing else.
    pub host: Vec<HostTiming>,
    /// Reasons, de-duplicated, for everything that is not measured.
    pub ledger: BTreeMap<String, Vec<String>>,
}

/// How much of the sweep to run.
#[derive(Debug, Clone, Copy)]
pub struct SweepOptions {
    /// Execute the images under the emulator. With this off, the flash columns
    /// are still measured and the stack, instruction and cycle columns say they
    /// were skipped — which is a reason, not an estimate.
    pub run: bool,
}

impl Default for SweepOptions {
    fn default() -> Self {
        Self { run: true }
    }
}

/// Run the sweep.
///
/// # Errors
///
/// Only for failures that make the whole run meaningless, such as not being
/// able to locate the repository root. A missing runner, a missing compiler or
/// a failing cross-build are all recorded as not-measured reasons and do not
/// abort the sweep — a table with honest gaps is the deliverable, a crash is
/// not.
pub fn sweep(root: &Path, options: SweepOptions) -> Result<Results> {
    let qemu_path = firmware::which("qemu-system-arm");
    let plugin = match (options.run, qemu_path.as_deref()) {
        (false, _) => Err("runs were skipped, so no plugin was built".to_string()),
        (true, Some(qemu)) => firmware::build_plugin(root, qemu),
        (true, None) => Err("qemu-system-arm is not on PATH".to_string()),
    };

    let environment = environment(root, qemu_path.as_deref(), plugin.clone());

    let log_dir = root.join("target").join("bench").join("logs");
    let mut rows = Vec::new();
    let mut ledger: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for target in TARGETS {
        for features in FEATURE_SETS {
            let build_error = firmware::build(root, target, features).err();
            if let Some(reason) = &build_error {
                note(
                    &mut ledger,
                    reason,
                    format!("{} / {}", target.triple, features.key),
                );
            }

            // The control image's figures, needed for the deltas in this
            // (target, feature set) block.
            let mut baseline_text: Option<u64> = None;
            let mut baseline_flash: Option<u64> = None;

            for operation in OPERATIONS {
                if operation.needs_mldsa && !features.mldsa {
                    continue;
                }
                let row = measure_one(
                    root,
                    target,
                    features,
                    operation,
                    if options.run {
                        qemu_path.as_deref()
                    } else {
                        None
                    },
                    plugin.as_deref().ok(),
                    &log_dir,
                    build_error.as_deref(),
                    options,
                    &mut ledger,
                );
                if operation.is_baseline {
                    baseline_text = row.text.get().copied();
                    baseline_flash = row.flash.get().copied();
                }
                rows.push(row);
            }

            // Second pass for the deltas: the control row is measured first in
            // OPERATIONS order, but computing deltas inside the loop would make
            // the ordering load-bearing. Doing it afterwards cannot get it
            // wrong.
            for row in rows
                .iter_mut()
                .filter(|r| r.target == target.triple && r.features == features.label)
            {
                if row.is_baseline {
                    continue;
                }
                row.text_delta = signed_delta(row.text.get().copied(), baseline_text);
                row.flash_delta = signed_delta(row.flash.get().copied(), baseline_flash);
            }
        }
    }

    Ok(Results {
        environment,
        rows,
        host: host_timings(DEFAULT_HOST_ITERATIONS),
        ledger,
    })
}

/// Host timings only, with no cross-building and no emulation.
///
/// Exists because the `throughput` subcommand predates the on-target rig and
/// the Makefile still calls it. It is the one figure this tool can produce
/// without any external toolchain at all.
#[must_use]
pub fn host_only(root: &Path, iterations: u32) -> Results {
    Results {
        environment: environment(
            root,
            None,
            Err("not needed for a host-only timing".to_string()),
        ),
        rows: Vec::new(),
        host: host_timings(iterations),
        ledger: BTreeMap::new(),
    }
}

fn environment(
    root: &Path,
    qemu_path: Option<&Path>,
    plugin: Result<PathBuf, String>,
) -> Environment {
    Environment {
        rustc: firmware::which("rustc")
            .and_then(|p| firmware::version_of(&p, &["-V"]))
            .unwrap_or_else(|| "unknown".to_string()),
        host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        profile: "release: opt-level=\"s\", lto=true, codegen-units=1, panic=\"abort\", \
                  overflow-checks=true (identical to the workspace release profile)"
            .to_string(),
        qemu: qemu_path.and_then(|p| firmware::version_of(p, &["--version"])),
        compiler: ["clang", "cc", "gcc"]
            .into_iter()
            .find_map(firmware::which)
            .and_then(|p| firmware::version_of(&p, &["--version"])),
        git: git_revision(root),
        measured_at: utc_timestamp(std::time::SystemTime::now()),
        plugin,
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` from a `SystemTime`, without a date dependency.
///
/// Civil-from-days after Howard Hinnant's `civil_from_days`, with the epoch
/// shifted to 0000-03-01 so leap years fall at the end of the cycle.
fn utc_timestamp(time: std::time::SystemTime) -> String {
    let Ok(since_epoch) = time.duration_since(std::time::UNIX_EPOCH) else {
        return "unknown (system clock is before the Unix epoch)".to_string();
    };
    let secs = since_epoch.as_secs();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let secs_of_day = secs % 86_400;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60,
        secs_of_day % 60,
    )
}

#[allow(clippy::too_many_arguments)]
fn measure_one(
    root: &Path,
    target: &Target,
    features: &FeatureSet,
    operation: &Operation,
    qemu: Option<&Path>,
    plugin: Option<&Path>,
    log_dir: &Path,
    build_error: Option<&str>,
    options: SweepOptions,
    ledger: &mut BTreeMap<String, Vec<String>>,
) -> Row {
    let where_ = format!("{} / {} / {}", target.triple, features.key, operation.bin);

    let mut row = Row {
        target: target.triple,
        part: target.part,
        features: features.label,
        operation: operation.label,
        op_id: operation.id,
        is_baseline: operation.is_baseline,
        text: Measured::absent("no linked image"),
        rodata: Measured::absent("no linked image"),
        flash: Measured::absent("no linked image"),
        text_delta: None,
        flash_delta: None,
        stack: Measured::absent("not run"),
        insns: Measured::absent("not run"),
        cycles: Measured::absent("not run"),
    };

    if let Some(reason) = build_error {
        let reason = format!("cross-build failed: {reason}");
        row.text = Measured::absent(reason.clone());
        row.rodata = Measured::absent(reason.clone());
        row.flash = Measured::absent(reason.clone());
        row.stack = Measured::absent(reason.clone());
        row.insns = Measured::absent(reason.clone());
        row.cycles = Measured::absent(reason);
        return row;
    }

    // --- flash, from the ELF -------------------------------------------
    let image_path = firmware::image_path(root, target, features, operation);
    let image = match elf::read(&image_path) {
        Ok(image) => image,
        Err(e) => {
            let reason = format!("could not read the linked image: {e}");
            note(ledger, &reason, where_.clone());
            row.text = Measured::absent(reason.clone());
            row.rodata = Measured::absent(reason.clone());
            row.flash = Measured::absent(reason.clone());
            row.stack = Measured::absent(reason.clone());
            row.insns = Measured::absent(reason.clone());
            row.cycles = Measured::absent(reason);
            return row;
        }
    };

    let method = format!(
        "section headers of {} ({}-bit ELF), linked with --gc-sections",
        image_path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
        image.class_bits
    );
    row.text = Measured::value(image.section(".text"), method.clone());
    row.rodata = Measured::value(image.section(".rodata"), method.clone());
    row.flash = Measured::value(image.flash_bytes(), method);

    // --- stack and instructions, from a run ----------------------------
    if !options.run {
        let reason = "runs were skipped for this invocation (`size` / `--no-run`), so only the \
                      flash columns were taken. Run `measure` for the stack and instruction \
                      figures."
            .to_string();
        row.stack = Measured::absent(reason.clone());
        row.insns = Measured::absent(reason.clone());
        row.cycles = Measured::absent(reason);
        return row;
    }

    let Some(runner) = target.runner.as_ref() else {
        let reason = "no runner for this target: QEMU's -kernel takes a Multiboot-1 32-bit \
                      image or a Linux kernel, and the artifact is a 64-bit ELF with no \
                      Multiboot header and no long-mode entry stub. Flash figures above are \
                      from the linked image and are unaffected."
            .to_string();
        note(ledger, &reason, where_.clone());
        row.stack = Measured::absent(reason.clone());
        row.insns = Measured::absent(reason.clone());
        row.cycles = Measured::absent(reason);
        return row;
    };

    let Some(qemu) = qemu else {
        let reason = format!(
            "{} not found on PATH, so nothing could be executed for this target",
            runner.binary
        );
        note(ledger, &reason, where_.clone());
        row.stack = Measured::absent(reason.clone());
        row.insns = Measured::absent(reason.clone());
        row.cycles = Measured::absent(reason);
        return row;
    };

    // Tracks whether the plain run produced a trustworthy reading. Every
    // failure path above returns early, so reaching the instruction count means
    // it did; the flag makes that explicit rather than implied by control flow.
    let plain_run_ok;
    match firmware::run(qemu, target, &image_path, None, log_dir, RUN_TIMEOUT) {
        Err(reason) => {
            note(ledger, &reason, where_.clone());
            row.stack = Measured::absent(reason.clone());
            row.cycles = Measured::absent(reason.clone());
            row.insns = Measured::absent(reason);
            return row;
        }
        Ok(report) => {
            let checks = validate(&report, target, operation);
            if let Err(reason) = checks {
                note(ledger, &reason, where_.clone());
                row.stack = Measured::absent(reason.clone());
                row.cycles = Measured::absent(reason.clone());
                // No second run. If the plain run did not produce a trustworthy
                // reading, an instruction count from the same image would be a
                // count of whatever went wrong.
                row.insns = Measured::absent(reason);
                return row;
            }
            plain_run_ok = true;
            {
                row.stack = match report
                    .fields
                    .get("stack_bytes")
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    Some(bytes) => Measured::value(
                        bytes,
                        format!(
                            "stack painted with 0xC0DEFACE from _paint_floor to SP, scanned \
                             for the lowest dirty word after the call; painted window {} \
                             bytes; run under {}",
                            report
                                .fields
                                .get("window_bytes")
                                .map_or("?", String::as_str),
                            runner.describe()
                        ),
                    ),
                    None => Measured::absent("firmware did not report stack_bytes".to_string()),
                };

                // Cycles. Reported as not measured on every emulated run, with
                // the specific reason, even when the counter reads back.
                let dwt = report
                    .fields
                    .get("dwt_cycles")
                    .cloned()
                    .unwrap_or_else(|| "absent".to_string());
                let dwt_reason = report
                    .fields
                    .get("dwt_reason")
                    .cloned()
                    .unwrap_or_else(|| "no reason reported".to_string());
                // The two cases are genuinely different and were once described
                // with the same sentence, which read as a contradiction on the
                // ARMv6-M rows: it claimed the firmware probed a counter the
                // architecture does not have.
                let what_happened = if dwt_reason.contains("has-no-dwt") {
                    format!(
                        "ARMv6-M has no DWT cycle counter in the architecture, so there was \
                         nothing to read ({dwt_reason}; the firmware reported `{dwt}`)"
                    )
                } else {
                    format!(
                        "the firmware probed the ARMv7-M DWT cycle counter ({dwt_reason}) and \
                         read back `{dwt}`"
                    )
                };
                let reason = format!(
                    "no Cortex-M hardware on this bench: {what_happened}. QEMU is a functional \
                     emulator with no pipeline, wait-state or bus model, so even a non-zero \
                     reading would describe the emulator rather than silicon and is refused. \
                     The instruction count in the next column is the figure that does \
                     transfer."
                );
                note(ledger, &reason, where_.clone());
                row.cycles = Measured::absent(reason);
            }
        }
    }

    // --- instruction count ---------------------------------------------
    assert!(
        plain_run_ok,
        "an instruction count must only be taken from an image whose plain run validated"
    );

    let Some(plugin) = plugin else {
        let reason = "the instruction-counting TCG plugin could not be built; see the \
                      environment block for which piece was missing"
            .to_string();
        note(ledger, &reason, where_.clone());
        row.insns = Measured::absent(reason);
        return row;
    };

    let markers = (
        image.function_address("bench_marker_start"),
        image.function_address("bench_marker_stop"),
    );
    let (start, stop) = match markers {
        (Ok(start), Ok(stop)) => (start, stop),
        _ => {
            let reason = "marker symbols bench_marker_start/bench_marker_stop are not in the \
                          image's symbol table, so the counting window cannot be bounded"
                .to_string();
            note(ledger, &reason, where_.clone());
            row.insns = Measured::absent(reason);
            return row;
        }
    };

    match firmware::run(
        qemu,
        target,
        &image_path,
        Some((plugin, start, stop)),
        log_dir,
        RUN_TIMEOUT,
    ) {
        Err(reason) => {
            note(ledger, &reason, where_.clone());
            row.insns = Measured::absent(reason);
        }
        Ok(report) => {
            if let Err(reason) = validate(&report, target, operation) {
                note(ledger, &reason, where_.clone());
                row.insns = Measured::absent(reason);
            } else if report.windows != Some(1) {
                let reason = format!(
                    "the instruction counter saw {:?} marker windows, not exactly 1, so the \
                     count would not be one verification",
                    report.windows
                );
                note(ledger, &reason, where_.clone());
                row.insns = Measured::absent(reason);
            } else {
                row.insns = match report.insns {
                    Some(count) => Measured::value(
                        count,
                        format!(
                            "QEMU TCG plugin, guest instructions executed between \
                             bench_marker_start (0x{start:x}) and bench_marker_stop \
                             (0x{stop:x}) under {}",
                            runner.describe()
                        ),
                    ),
                    None => Measured::absent("the plugin reported no count".to_string()),
                };
            }
        }
    }

    row
}

/// The run-level checks that stand between a number and the table.
fn validate(
    report: &firmware::RunReport,
    target: &Target,
    operation: &Operation,
) -> Result<(), String> {
    let field = |name: &str| report.fields.get(name).map(String::as_str);

    match field("target") {
        Some(reported) if reported == target.triple => {}
        other => {
            return Err(format!(
                "the image reported target `{other:?}` but the driver is attributing its \
                 numbers to `{}`; a mismatch means the table would credit the wrong part",
                target.triple
            ))
        }
    }
    match field("op") {
        Some(reported) if reported == operation.id => {}
        other => {
            return Err(format!(
                "the image reported op `{other:?}` but the driver asked for `{}`",
                operation.id
            ))
        }
    }
    match field("status") {
        Some("0") => {}
        other => {
            return Err(format!(
                "the operation returned status {other:?} instead of 0: the verification did \
                 not succeed, and the cost of a failing verification is not the cost of a \
                 succeeding one"
            ))
        }
    }
    match field("saturated") {
        Some("0") => {}
        _ => {
            return Err(format!(
                "the painted stack window was exhausted ({} bytes), so the high-water figure \
                 would be a lower bound and not a maximum",
                field("window_bytes").unwrap_or("?")
            ))
        }
    }

    // The anti-undercount check. See `Measurement::headroom_bytes` in the
    // firmware: the watermark can only see stack allocated *below* the ceiling,
    // so if an implausible amount was allocated above it, the operation's frame
    // has moved into the harness's prologue and the figure is a fraction of the
    // truth. This caught exactly that bug once — a stable, reproducible 6,228 B
    // for an ML-DSA-44 verification whose real requirement was an order of
    // magnitude larger — which is why it is a check and not a comment.
    match field("headroom_bytes").and_then(|v| v.parse::<u64>().ok()) {
        Some(headroom) if headroom <= MAX_HEADROOM_BYTES => {}
        Some(headroom) => {
            return Err(format!(
                "{headroom} bytes of stack were allocated above the watermark ceiling, which \
                 is more than the {MAX_HEADROOM_BYTES}-byte allowance for the reset and \
                 `start` frames. That means part of the operation's frame is above the \
                 ceiling and invisible to the scan, so the high-water figure would be an \
                 undercount. Rejected."
            ))
        }
        None => {
            return Err(
                "the image did not report headroom_bytes, so the anti-undercount check could \
                 not run and the figure is not trusted"
                    .to_string(),
            )
        }
    }
    Ok(())
}

fn signed_delta(value: Option<u64>, baseline: Option<u64>) -> Option<i64> {
    let value = i64::try_from(value?).ok()?;
    let baseline = i64::try_from(baseline?).ok()?;
    Some(value - baseline)
}

fn note(ledger: &mut BTreeMap<String, Vec<String>>, reason: &str, site: String) {
    ledger.entry(reason.to_string()).or_default().push(site);
}

/// What the provenance line says when there is no revision that contains the
/// measured code. It names no commit, on purpose.
const UNTRACKED_TREE: &str = "uncommitted working tree — no revision. \
     This source tree is not tracked by any git repository, so there is no commit that \
     contains the measured code. The enclosing checkout's HEAD describes other code and \
     is deliberately not quoted here.";

/// Describe the provenance of the source tree at `root`.
///
/// `git rev-parse HEAD` answers a question nobody asked: it reports the HEAD of
/// whatever repository *encloses* the current directory, which is not the same
/// thing as a revision of the code that was measured. This tree lives inside a
/// larger checkout that does not track it, so the naive call returns a commit
/// from unrelated work — and a report citing a revision that contains none of
/// the measured code is worse than a report citing no revision at all, because
/// it invites a reader to go and diff against it.
///
/// So the revision is only reported if the enclosing repository actually tracks
/// files under `root`. If it tracks none, the honest answer is that this is an
/// uncommitted working tree, and that is what is said.
fn git_revision(root: &Path) -> String {
    let git = |args: &[&str]| -> Option<std::process::Output> {
        let out = std::process::Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .ok()?;
        out.status.success().then_some(out)
    };

    // Does the enclosing repository track anything in this tree? If not, its
    // HEAD says nothing about what was measured.
    match git(&["ls-files", "--", "."]) {
        Some(out) if !out.stdout.is_empty() => {}
        _ => return UNTRACKED_TREE.to_string(),
    }

    let Some(out) = git(&["rev-parse", "--short", "HEAD"]) else {
        return UNTRACKED_TREE.to_string();
    };
    let revision = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if revision.is_empty() {
        return UNTRACKED_TREE.to_string();
    }

    // Dirtiness is scoped to this tree: edits elsewhere in a monorepo do not
    // change the code that was measured, and claiming otherwise would make the
    // qualifier meaningless.
    let dirty =
        git(&["status", "--porcelain", "--", "."]).is_some_and(|out| !out.stdout.is_empty());
    if dirty {
        format!("{revision} (this tree has uncommitted changes on top of it, so the numbers are not exactly reproducible from that commit)")
    } else {
        revision
    }
}

// --- host timings -----------------------------------------------------------

/// RFC 8554 Appendix F vectors, the same bytes the verifier's tests use.
const TC1_PUB: &[u8] = include_bytes!("../../crates/pqverify/tests/vectors/tc1_pub.bin");
const TC1_MSG: &[u8] = include_bytes!("../../crates/pqverify/tests/vectors/tc1_msg.bin");
const TC1_SIG: &[u8] = include_bytes!("../../crates/pqverify/tests/vectors/tc1_sig.bin");
const TC2_PUB: &[u8] = include_bytes!("../../crates/pqverify/tests/vectors/tc2_pub.bin");
const TC2_MSG: &[u8] = include_bytes!("../../crates/pqverify/tests/vectors/tc2_msg.bin");
const TC2_SIG: &[u8] = include_bytes!("../../crates/pqverify/tests/vectors/tc2_sig.bin");

/// Time the verifier on this host.
///
/// Present in the output, clearly fenced off, for one reason: it is the only
/// figure that tells a *server-side* integrator anything, and the chain's own
/// node is a server-side integrator. It says nothing whatsoever about a
/// Cortex-M0+ and the report says so next to the numbers.
fn host_timings(iterations: u32) -> Vec<HostTiming> {
    let iterations = iterations.max(1);

    /// One timed case: label, public key, message, signature.
    struct Case(&'static str, &'static [u8], &'static [u8], &'static [u8]);

    let cases: &[Case] = &[
        Case(
            "HSS verify, 2 levels, h=5 w=8 / h=5 w=8 (RFC 8554 TC1)",
            TC1_PUB,
            TC1_MSG,
            TC1_SIG,
        ),
        Case(
            "HSS verify, 2 levels, h=10 w=4 / h=5 w=8 (RFC 8554 TC2)",
            TC2_PUB,
            TC2_MSG,
            TC2_SIG,
        ),
    ];

    cases
        .iter()
        .map(|Case(label, public_key, message, signature)| {
            // Correctness before speed. Timing a verifier that returns the
            // wrong answer times nothing.
            if pqverify::hss::verify(public_key, message, signature).is_err() {
                return HostTiming {
                    operation: label,
                    nanos_per_verify: Measured::absent(
                        "the vector did not verify on this host, so there is nothing to time",
                    ),
                    per_second: Measured::absent(
                        "the vector did not verify on this host, so there is nothing to time",
                    ),
                };
            }

            for _ in 0..iterations {
                let _ = std::hint::black_box(pqverify::hss::verify(public_key, message, signature));
            }
            let started = Instant::now();
            for _ in 0..iterations {
                let _ = std::hint::black_box(pqverify::hss::verify(public_key, message, signature));
            }
            let elapsed = started.elapsed();

            let nanos = u64::try_from(elapsed.as_nanos() / u128::from(iterations)).unwrap_or(0);
            let method = format!(
                "{iterations} timed iterations after {iterations} warm-up iterations on \
                 {}-{}; host figure only",
                std::env::consts::ARCH,
                std::env::consts::OS
            );
            HostTiming {
                operation: label,
                nanos_per_verify: Measured::value(nanos, method.clone()),
                per_second: Measured::value(
                    // `checked_div` rather than a guard: a zero here would mean
                    // the timer could not resolve a single verification, which
                    // is a failure to measure and not a division to work
                    // around.
                    1_000_000_000u64.checked_div(nanos).unwrap_or(0),
                    method,
                ),
            }
        })
        .collect()
}

#[cfg(test)]
mod provenance_tests {
    use super::{git_revision, UNTRACKED_TREE};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .is_ok_and(|out| out.status.success())
    }

    fn scratch(name: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!("blockle-os-bench-{name}-{stamp}"));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// The bug this guards against actually shipped: a published RESULTS.md
    /// cited a commit from a *different* project, because the measured tree sat
    /// inside a larger checkout that does not track it and `git rev-parse HEAD`
    /// cheerfully answered with that checkout's HEAD. A revision that contains
    /// none of the measured code is worse than no revision at all.
    #[test]
    fn an_untracked_tree_inside_a_repository_never_borrows_that_repositorys_head() {
        let repo = scratch("enclosing-repo");
        if !git(&repo, &["init", "-q"]) {
            return; // no git on this machine; nothing to assert about git
        }
        std::fs::write(repo.join("unrelated.txt"), b"other work\n").expect("write");
        assert!(git(&repo, &["add", "unrelated.txt"]), "add");
        assert!(
            git(
                &repo,
                &[
                    "-c",
                    "user.name=bench",
                    "-c",
                    "user.email=bench@example.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "unrelated work",
                ]
            ),
            "commit"
        );

        // The measured tree: a subdirectory the repository tracks nothing in.
        let measured = repo.join("untracked-subtree");
        std::fs::create_dir_all(&measured).expect("subtree");
        std::fs::write(measured.join("src.rs"), b"// measured code\n").expect("write");

        let provenance = git_revision(&measured);
        assert_eq!(
            provenance, UNTRACKED_TREE,
            "an untracked subtree must report no revision, not the enclosing repository's HEAD"
        );

        // And the control: for a tree the repository does track, the revision
        // is reported, because there it is the right answer.
        let tracked = git_revision(&repo);
        assert_ne!(
            tracked, UNTRACKED_TREE,
            "a tracked tree should report its revision"
        );
        assert!(
            tracked.len() >= 7 && tracked.chars().take(7).all(|c| c.is_ascii_hexdigit()),
            "expected a short revision, got {tracked:?}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn a_directory_in_no_repository_at_all_reports_no_revision() {
        let dir = scratch("no-repo");
        assert_eq!(git_revision(&dir), UNTRACKED_TREE);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::utc_timestamp;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn known_instants_render_correctly() {
        // A timestamp nobody can check is as good as no timestamp, so the
        // conversion is pinned against instants that can be looked up.
        for (secs, expected) in [
            (0u64, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"), // leap day, century leap year
            (1_709_164_800, "2024-02-29T00:00:00Z"), // leap day
            (1_764_374_399, "2025-11-28T23:59:59Z"),
        ] {
            assert_eq!(
                utc_timestamp(UNIX_EPOCH + Duration::from_secs(secs)),
                expected,
                "at {secs}"
            );
        }
    }
}
