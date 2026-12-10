//! Parsing and validating the firmware's ARM-semihosting output.
//!
//! The Phase-1 bench firmware (`bench/firmware/src/out.rs`) prints its
//! measurement as `key=value` lines bracketed by `BENCHFW 1` and `END`, over
//! `SYS_WRITEC`. When run under the instruction-counting TCG plugin
//! (`bench/qemu-plugin/insncount.c`) QEMU also prints one `INSNCOUNT …` line.
//! This module turns that captured text into a validated reading.
//!
//! The division of labour with `bench` is deliberate: `bench` *orchestrates*
//! QEMU (it builds images and spawns the emulator). This harness does **not**
//! build or run anything — the integrator and the qemu-ci lane own that, so two
//! concurrent builds never fight over the target lock. The harness is handed
//! the already-captured output and is responsible only for parsing it honestly
//! and refusing a reading that does not meet the same bar `bench` enforces in
//! `collect::validate`:
//!
//! * the run reached its terminating `END`;
//! * `status=0` — the verification actually succeeded;
//! * `saturated=0` — the painted stack window was not exhausted, so the
//!   high-water figure is a maximum and not a lower bound;
//! * `headroom_bytes` is within the anti-undercount allowance;
//! * the op and target it reports match what the caller said it ran;
//! * for instructions, the plugin saw exactly one marker window.

use std::collections::BTreeMap;

/// How much stack may legitimately sit above the watermark ceiling before the
/// figure is treated as an undercount. Same allowance as `bench`
/// (`collect::MAX_HEADROOM_BYTES`): the ceiling is the SP inside the harness's
/// `measure`, so the only thing above it is the reset and `start` frames.
pub const MAX_HEADROOM_BYTES: u64 = 1_024;

/// The parsed firmware output of one run.
#[derive(Debug, Default, Clone)]
pub struct SemihostOutput {
    /// Every `key=value` field the firmware printed.
    pub fields: BTreeMap<String, String>,
    /// Instructions counted between the markers, if an `INSNCOUNT` line was
    /// present.
    pub insns: Option<u64>,
    /// Marker windows the plugin saw. Anything other than 1 invalidates the
    /// count.
    pub windows: Option<i64>,
    /// Whether counting was still active at exit (`active=1` means the stop
    /// marker never fired, so the count is open-ended).
    pub active: Option<i64>,
    /// True if the firmware printed its terminating `END`.
    pub complete: bool,
    /// True if an explicit fault/panic status line was seen (`status=panic`,
    /// `status=nmi`, `status=hardfault`). These share the `status` key with the
    /// numeric success path, so they also land in `fields`.
    pub faulted: bool,
}

impl SemihostOutput {
    /// Parse captured QEMU output. Lenient about surrounding noise (QEMU banner
    /// lines, the semihosting prefix), strict about the fields themselves.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let mut out = Self::default();
        for line in raw.lines() {
            let line = line.trim();
            if line == "END" {
                out.complete = true;
            } else if let Some(rest) = line.strip_prefix("INSNCOUNT ") {
                for field in rest.split_whitespace() {
                    match field.split_once('=') {
                        Some(("insns", v)) => out.insns = v.parse().ok(),
                        Some(("windows", v)) => out.windows = v.parse().ok(),
                        Some(("active", v)) => out.active = v.parse().ok(),
                        _ => {}
                    }
                }
            } else if let Some((key, value)) = line.split_once('=') {
                let key = key.trim().to_string();
                let value = value.trim().to_string();
                if key == "status" && matches!(value.as_str(), "panic" | "nmi" | "hardfault") {
                    out.faulted = true;
                }
                out.fields.insert(key, value);
            }
        }
        out
    }

    /// A field value, if present.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }

    /// A field parsed as `u64`, if present and numeric.
    #[must_use]
    pub fn field_u64(&self, name: &str) -> Option<u64> {
        self.field(name).and_then(|v| v.parse().ok())
    }
}

/// What the caller expected this run to be, for cross-checking.
#[derive(Debug, Clone, Default)]
pub struct Expect {
    /// The Rust target triple the firmware should report (e.g.
    /// `thumbv7em-none-eabihf`). `None` skips the check.
    pub triple: Option<String>,
    /// The operation id the firmware should report (e.g.
    /// `hss_verify_rfc8554_tc1`). `None` skips the check.
    pub op: Option<String>,
}

/// Validate a plain (no-plugin) run to the same bar `bench` uses.
///
/// # Errors
///
/// Returns the specific reason the run is not trustworthy. The caller turns
/// that into a `Measured::absent(reason)` so the table reads `not measured`
/// with the reason in the ledger — never a patched-up partial number.
pub fn validate_run(out: &SemihostOutput, expect: &Expect) -> Result<(), String> {
    if out.faulted {
        return Err(format!(
            "the firmware reported a fault/panic (`status={}`) instead of completing a \
             verification, so there is no cost-of-success figure in this run",
            out.field("status").unwrap_or("?")
        ));
    }
    if !out.complete {
        return Err(
            "the captured output never reached the terminating `END`, so it is partial and \
             is discarded rather than read as a measurement. (A run that times out or locks \
             up — e.g. a stack requirement exceeding the board's SRAM — looks like this.)"
                .to_string(),
        );
    }

    if let Some(triple) = &expect.triple {
        match out.field("target") {
            Some(reported) if reported == triple => {}
            other => {
                return Err(format!(
                    "the image reported target `{other:?}` but the caller is attributing its \
                     numbers to `{triple}`; a mismatch means the table would credit the wrong \
                     instruction set"
                ))
            }
        }
    }
    if let Some(op) = &expect.op {
        match out.field("op") {
            Some(reported) if reported == op => {}
            other => {
                return Err(format!(
                    "the image reported op `{other:?}` but the caller asked for `{op}`"
                ))
            }
        }
    }

    match out.field("status") {
        Some("0") => {}
        other => {
            return Err(format!(
                "the operation returned status {other:?} instead of 0: the verification did \
                 not succeed, and the cost of a failing verification is not the cost of a \
                 succeeding one"
            ))
        }
    }
    match out.field("saturated") {
        Some("0") => {}
        _ => {
            return Err(format!(
                "the painted stack window was exhausted ({} bytes), so the high-water figure \
                 would be a lower bound and not a maximum. Re-run on a board with a larger \
                 paint window (mps2-an386) to bound it.",
                out.field("window_bytes").unwrap_or("?")
            ))
        }
    }

    // The anti-undercount check. See `bench/firmware/src/lib.rs`
    // `Measurement::headroom_bytes`: the watermark can only see stack allocated
    // below the ceiling, so an implausible amount above it means the
    // operation's frame drifted into the harness prologue and the figure is a
    // fraction of the truth. This caught a real, stable, reproducible 6,228 B
    // undercount of an ML-DSA-44 verification once.
    match out.field_u64("headroom_bytes") {
        Some(h) if h <= MAX_HEADROOM_BYTES => {}
        Some(h) => {
            return Err(format!(
                "{h} bytes of stack were allocated above the watermark ceiling, more than the \
                 {MAX_HEADROOM_BYTES}-byte allowance for the reset and `start` frames. Part of \
                 the operation's frame is above the ceiling and invisible to the scan, so the \
                 high-water figure would be an undercount. Rejected."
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

/// Validate the instruction-count line from a plugin run.
///
/// Assumes [`validate_run`] already passed on the same captured output (the
/// plugin run must also complete and succeed, or the count is a count of
/// whatever went wrong). Checks only the plugin-specific invariant: exactly one
/// marker window, and the window closed.
///
/// # Errors
///
/// Returns the reason the count is not one clean verification.
pub fn validate_insns(out: &SemihostOutput) -> Result<u64, String> {
    match out.windows {
        Some(1) => {}
        other => {
            return Err(format!(
                "the instruction counter saw {other:?} marker windows, not exactly 1, so the \
                 count would not be the cost of one verification (0 = wrong marker addresses; \
                 >1 = the operation ran more than once)"
            ))
        }
    }
    if out.active == Some(1) {
        return Err(
            "the instruction counter was still active at exit (`active=1`): the stop marker \
             never fired, so the count is open-ended and is refused"
                .to_string(),
        );
    }
    out.insns.ok_or_else(|| {
        "an INSNCOUNT line with a window count was present but carried no `insns=` value"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_RUN: &str = "\
BENCHFW 1
target=thumbv7em-none-eabihf
op=hss_verify_rfc8554_tc1
status=0
paint_hi=0x2001ff00
dirty_lo=0x2001f900
stack_bytes=1536
window_bytes=130800
headroom_bytes=256
saturated=0
stack_top=0x20020000
dwt_cycles=unavailable
dwt_reason=emulator-no-pipeline-model
END
";

    #[test]
    fn a_clean_run_parses_and_validates() {
        let out = SemihostOutput::parse(GOOD_RUN);
        assert!(out.complete);
        assert!(!out.faulted);
        assert_eq!(out.field_u64("stack_bytes"), Some(1_536));
        let expect = Expect {
            triple: Some("thumbv7em-none-eabihf".into()),
            op: Some("hss_verify_rfc8554_tc1".into()),
        };
        assert!(validate_run(&out, &expect).is_ok());
    }

    #[test]
    fn a_run_without_end_is_discarded() {
        let truncated = GOOD_RUN.replace("END\n", "");
        let out = SemihostOutput::parse(&truncated);
        assert!(!out.complete);
        let err = validate_run(&out, &Expect::default()).unwrap_err();
        assert!(err.contains("END"));
    }

    #[test]
    fn a_nonzero_status_is_not_a_measurement() {
        let bad = GOOD_RUN.replace("status=0", "status=7");
        let out = SemihostOutput::parse(&bad);
        assert!(validate_run(&out, &Expect::default())
            .unwrap_err()
            .contains("status"));
    }

    #[test]
    fn a_saturated_window_is_refused_as_a_maximum() {
        let bad = GOOD_RUN.replace("saturated=0", "saturated=1");
        let out = SemihostOutput::parse(&bad);
        assert!(validate_run(&out, &Expect::default())
            .unwrap_err()
            .contains("exhausted"));
    }

    #[test]
    fn an_undercount_headroom_is_rejected() {
        let bad = GOOD_RUN.replace("headroom_bytes=256", "headroom_bytes=65536");
        let out = SemihostOutput::parse(&bad);
        assert!(validate_run(&out, &Expect::default())
            .unwrap_err()
            .contains("undercount"));
    }

    #[test]
    fn a_fault_line_is_not_a_success() {
        let bad = GOOD_RUN.replace("status=0", "status=hardfault");
        let out = SemihostOutput::parse(&bad);
        assert!(out.faulted);
        assert!(validate_run(&out, &Expect::default())
            .unwrap_err()
            .contains("fault"));
    }

    #[test]
    fn op_mismatch_is_caught() {
        let out = SemihostOutput::parse(GOOD_RUN);
        let expect = Expect {
            triple: None,
            op: Some("mldsa44_verify".into()),
        };
        assert!(validate_run(&out, &expect).unwrap_err().contains("op"));
    }

    #[test]
    fn exactly_one_window_is_required_for_a_count() {
        let mut out = SemihostOutput::parse(&format!(
            "{GOOD_RUN}INSNCOUNT insns=1200345 windows=1 active=0\n"
        ));
        assert_eq!(validate_insns(&out), Ok(1_200_345));

        out.windows = Some(2);
        assert!(validate_insns(&out).unwrap_err().contains("windows"));

        out.windows = Some(1);
        out.active = Some(1);
        assert!(validate_insns(&out).unwrap_err().contains("active"));
    }
}
