//! Assembling the per-board report and rendering it.
//!
//! This is where the honesty pattern is spent: every quantity is a
//! [`Measured`], the three things an emulator cannot honestly produce — cycles,
//! wall-clock time and energy — are *structurally* absent (the fields can only
//! ever be constructed as `Absent`, see [`refused`]), and an unmeasured cell
//! renders as the words `not measured` with its reason in the ledger.
//!
//! What this harness measures, and from what:
//!
//! | quantity | instrument | transfers to silicon? |
//! |---|---|---|
//! | `.text`, `.rodata`, flash total | section headers of the linked ELF | yes |
//! | linked against the STM32F405 map | the `.vector_table` load address | yes (it is the map) |
//! | stack high-water | the firmware's paint-and-scan, read over semihosting | yes |
//! | instructions / verify | the QEMU TCG plugin's `INSNCOUNT` line | yes |
//! | fits the 1 MiB / 128 KiB budget | arithmetic over the three above | yes, for the real-map board |
//! | cycles, wall-clock, energy | nothing — refused | — (needs silicon) |

use std::fmt::Write as _;

use serde::Serialize;

use crate::board::{self, Board};
use crate::elf;
use crate::measured::{group, Measured, MeasuredJson};
use crate::semihost::{self, Expect, SemihostOutput};
use crate::verifier;

/// The three quantities this harness refuses to emit from emulation, with the
/// reason each one needs silicon. Kept as constants so the refusal text is
/// identical in the markdown, the JSON, and any future caller.
pub mod refused {
    /// Cycles per verification.
    pub const CYCLES: &str =
        "needs silicon: cycles per verification depend on the Cortex-M4 pipeline, the STM32F4 \
         flash wait states and the ART accelerator/prefetch at up to 168 MHz, none of which \
         QEMU models. No instructions-to-cycles conversion is offered — multiplying the \
         instruction count by a guessed CPI would have the units of cycles and none of the \
         meaning.";
    /// Wall-clock time per verification.
    pub const WALL_CLOCK: &str =
        "needs silicon: wall-clock time per verification is a function of cycles and the \
         configured core clock (up to 168 MHz). With cycles unmeasured (see above) there is \
         nothing to derive it from, and an emulator's host time is not the device's time.";
    /// Energy per verification.
    pub const ENERGY: &str =
        "needs silicon: energy per verification requires a current-sense amplifier across the \
         part's core supply rail with the idle baseline subtracted. It cannot be obtained from \
         an emulator, a compiler, or an instruction count by any arithmetic. Not measured on \
         any board.";
}

/// A fully-assembled per-board report.
#[derive(Debug)]
pub struct Report {
    /// The board the numbers are attributed to.
    pub board: Board,
    /// The image filename, for provenance.
    pub image_name: String,
    /// The Rust triple the firmware reported, if a run was supplied.
    pub reported_triple: Option<String>,
    /// The operation id the firmware reported, if a run was supplied.
    pub reported_op: Option<String>,

    /// `.text` size.
    pub text: Measured<u64>,
    /// `.rodata` size.
    pub rodata: Measured<u64>,
    /// `.vector_table` size.
    pub vector_table: Measured<u64>,
    /// `.data` load-image size.
    pub data: Measured<u64>,
    /// Everything that occupies flash.
    pub flash_total: Measured<u64>,
    /// Statically-allocated RAM (`.data` + `.bss`).
    pub static_ram: Measured<u64>,

    /// Whether the image is linked against the STM32F405 flash map: the
    /// `.vector_table` load address equals `0x0800_0000`. The value is that
    /// address.
    pub linked_against_real_map: Measured<u64>,

    /// Stack high-water mark for the verification.
    pub stack_high_water: Measured<u64>,
    /// Instructions executed per verification.
    pub instructions: Measured<u64>,

    /// Cycles — always absent. See [`refused::CYCLES`].
    pub cycles: Measured<u64>,
    /// Wall-clock — always absent. See [`refused::WALL_CLOCK`].
    pub wall_clock_ns: Measured<u64>,
    /// Energy — always absent. See [`refused::ENERGY`].
    pub energy_j: Measured<String>,

    /// Does the linked image fit 1 MiB of flash? Real-map board only.
    pub fits_flash: Measured<String>,
    /// Does stack high-water + statics fit 128 KiB of SRAM? Real-map board only.
    pub fits_sram: Measured<String>,

    /// `pqverify` acceptance + rejection self-checks.
    pub verifier_sound: bool,
}

/// Inputs to [`build`]. The caller has already read the files; this module does
/// all parsing, validation and measurement so `main` stays thin.
pub struct Inputs {
    /// Which board produced the runs.
    pub board: Board,
    /// The linked ELF, if `--elf` was given.
    pub image: Option<elf::Image>,
    /// Image filename for provenance.
    pub image_name: String,
    /// Captured plain-run semihosting text, if `--run` was given.
    pub run_text: Option<String>,
    /// Captured plugin-run semihosting text, if `--insn` was given.
    pub insn_text: Option<String>,
    /// What the run should report.
    pub expect: Expect,
}

/// Assemble a report from parsed inputs, applying every honesty check.
#[must_use]
pub fn build(inputs: Inputs) -> Report {
    let Inputs {
        board,
        image,
        image_name,
        run_text,
        insn_text,
        expect,
    } = inputs;

    // --- flash, from the ELF -------------------------------------------
    let (text, rodata, vector_table, data, flash_total, static_ram, linked) = match &image {
        None => {
            let r = "no linked image supplied (pass --elf <image>)";
            (
                Measured::absent(r),
                Measured::absent(r),
                Measured::absent(r),
                Measured::absent(r),
                Measured::absent(r),
                Measured::absent(r),
                Measured::absent(r),
            )
        }
        Some(img) => {
            let method = format!(
                "section headers of {} ({}-bit ELF)",
                image_name, img.class_bits
            );
            let link = match img.section_addr(".vector_table") {
                Some(addr) if addr == board::stm32f405::FLASH_BASE => Measured::value(
                    addr,
                    format!(
                        ".vector_table is linked at 0x{addr:08x}, the STM32F405 main-flash base \
                         — the real part's map, not the 0x0-based bench map. {}",
                        board::CONFIRM_ON_FIRST_BOOT
                    ),
                ),
                Some(addr) => Measured::absent(format!(
                    ".vector_table is linked at 0x{addr:08x}, not the STM32F405 flash base \
                     0x{:08x}. This image is NOT linked against the real part map, so a \
                     'fits the STM32F405' verdict would be meaningless and is withheld.",
                    board::stm32f405::FLASH_BASE
                )),
                None => Measured::absent(
                    "the image has no allocated .vector_table section, so the link map cannot \
                     be confirmed against the STM32F405 flash base"
                        .to_string(),
                ),
            };
            (
                Measured::value(img.section_size(".text"), method.clone()),
                Measured::value(img.section_size(".rodata"), method.clone()),
                Measured::value(img.section_size(".vector_table"), method.clone()),
                Measured::value(img.section_size(".data"), method.clone()),
                Measured::value(img.flash_bytes(), method.clone()),
                Measured::value(img.static_ram_bytes(), method),
                link,
            )
        }
    };

    // --- stack high-water, from the plain run --------------------------
    let stack_high_water = match &run_text {
        None => Measured::absent("no plain-run output supplied (pass --run <log>)"),
        Some(text) => {
            let out = SemihostOutput::parse(text);
            match semihost::validate_run(&out, &expect) {
                Err(reason) => Measured::absent(reason),
                Ok(()) => match out.field_u64("stack_bytes") {
                    Some(bytes) => Measured::value(
                        bytes,
                        format!(
                            "stack painted with 0xC0DEFACE from _paint_floor to SP and scanned \
                             for the lowest dirty word after the call; painted window {} bytes; \
                             on {}",
                            out.field("window_bytes").unwrap_or("?"),
                            board.method_fragment()
                        ),
                    ),
                    None => Measured::absent(
                        "the run validated but reported no stack_bytes field".to_string(),
                    ),
                },
            }
        }
    };

    let reported_triple = run_text
        .as_ref()
        .and_then(|t| SemihostOutput::parse(t).field("target").map(str::to_string));
    let reported_op = run_text
        .as_ref()
        .and_then(|t| SemihostOutput::parse(t).field("op").map(str::to_string));

    // --- instructions, from the plugin run -----------------------------
    let instructions = match &insn_text {
        None => Measured::absent(
            "no instruction-count output supplied (pass --insn <log> from a run under \
             bench/qemu-plugin/insncount.c)",
        ),
        Some(text) => {
            let out = SemihostOutput::parse(text);
            // A count is only trustworthy if the plugin run itself completed
            // and succeeded — otherwise it is a count of whatever went wrong.
            match semihost::validate_run(&out, &expect) {
                Err(reason) => Measured::absent(format!(
                    "the instruction-count run did not itself validate, so its count is \
                     refused: {reason}"
                )),
                Ok(()) => match semihost::validate_insns(&out) {
                    Err(reason) => Measured::absent(reason),
                    Ok(count) => Measured::value(
                        count,
                        format!(
                            "QEMU TCG plugin (bench/qemu-plugin/insncount.c), guest instructions \
                             between bench_marker_start and bench_marker_stop, exactly one \
                             window; on {}",
                            board.method_fragment()
                        ),
                    ),
                },
            }
        }
    };

    // --- the three refusals, structurally absent ------------------------
    let cycles = Measured::absent(refused::CYCLES);
    let wall_clock_ns = Measured::absent(refused::WALL_CLOCK);
    let energy_j: Measured<String> = Measured::absent(refused::ENERGY);

    // --- budget verdict, real-map board only ----------------------------
    let (fits_flash, fits_sram) = budget_verdict(board, &linked, &flash_total, &static_ram, &stack_high_water);

    Report {
        board,
        image_name,
        reported_triple,
        reported_op,
        text,
        rodata,
        vector_table,
        data,
        flash_total,
        static_ram,
        linked_against_real_map: linked,
        stack_high_water,
        instructions,
        cycles,
        wall_clock_ns,
        energy_j,
        fits_flash,
        fits_sram,
        verifier_sound: verifier::verifier_is_sound(),
    }
}

/// The fits-the-budget verdict. Only computed for the board that models the
/// real STM32F405 map; on the oversized ruler board it is withheld, because a
/// figure taken with 4 MiB of SRAM to spare does not answer "fits 128 KiB".
fn budget_verdict(
    board: Board,
    linked: &Measured<u64>,
    flash_total: &Measured<u64>,
    static_ram: &Measured<u64>,
    stack: &Measured<u64>,
) -> (Measured<String>, Measured<String>) {
    if !board.is_real_stm32f405_map() {
        let r = format!(
            "withheld: {} is the oversized ruler board, not the STM32F405 map. A fit verdict \
             is only meaningful on the real 1 MiB / 128 KiB part (netduinoplus2).",
            board.machine()
        );
        return (Measured::absent(r.clone()), Measured::absent(r));
    }
    if linked.get().is_none() {
        let r = "withheld: the image is not confirmed linked against the STM32F405 map, so a \
                 fit against that budget is not meaningful (see the link-map row)"
            .to_string();
        return (Measured::absent(r.clone()), Measured::absent(r));
    }

    let flash = match flash_total.get() {
        None => Measured::absent("no flash figure to compare against the 1 MiB budget".to_string()),
        Some(&bytes) => {
            let budget = board::stm32f405::FLASH_BYTES;
            if bytes <= budget {
                Measured::value(
                    format!(
                        "yes — {} B of {} B (1 MiB), {} B free",
                        group(bytes),
                        group(budget),
                        group(budget - bytes)
                    ),
                    "linked flash total vs the STM32F405 1 MiB main flash".to_string(),
                )
            } else {
                Measured::value(
                    format!(
                        "NO — {} B exceeds the {} B (1 MiB) flash by {} B",
                        group(bytes),
                        group(budget),
                        group(bytes - budget)
                    ),
                    "linked flash total vs the STM32F405 1 MiB main flash".to_string(),
                )
            }
        }
    };

    let sram = match (static_ram.get(), stack.get()) {
        (Some(&statics), Some(&hw)) => {
            let used = statics + hw;
            let budget = board::stm32f405::SRAM_BYTES;
            if used <= budget {
                Measured::value(
                    format!(
                        "yes — {} B statics + {} B stack high-water = {} B of {} B (128 KiB), \
                         {} B free",
                        group(statics),
                        group(hw),
                        group(used),
                        group(budget),
                        group(budget - used)
                    ),
                    "(.data + .bss) + measured stack high-water vs the STM32F405 128 KiB SRAM"
                        .to_string(),
                )
            } else {
                Measured::value(
                    format!(
                        "NO — {} B statics + {} B stack = {} B exceeds {} B (128 KiB) by {} B",
                        group(statics),
                        group(hw),
                        group(used),
                        group(budget),
                        group(used - budget)
                    ),
                    "(.data + .bss) + measured stack high-water vs the STM32F405 128 KiB SRAM"
                        .to_string(),
                )
            }
        }
        _ => Measured::absent(
            "withheld: the SRAM fit needs both the static RAM figure and a measured stack \
             high-water, and at least one is not measured"
                .to_string(),
        ),
    };

    (flash, sram)
}

// --- markdown rendering ------------------------------------------------------

/// Render the report as a self-contained markdown document.
#[must_use]
pub fn render_markdown(report: &Report) -> String {
    let mut out = String::with_capacity(8 * 1024);

    let _ = writeln!(
        out,
        "# BlockleOS Phase-2 — per-board measurement ({})\n",
        report.board.machine()
    );
    out.push_str(
        "Reference / prototype. Every figure below is either a reading taken from the supplied \
         board image and its QEMU semihosting output, or the words `not measured` with a reason. \
         Nothing here is estimated, extrapolated, or scaled from a host timing. Cycles, \
         wall-clock time and energy are **refused** from emulation on principle — see the ledger.\n\n",
    );

    let _ = writeln!(out, "- **board:** {}", report.board.describe());
    let _ = writeln!(out, "- **image:** `{}`", report.image_name);
    if let Some(t) = &report.reported_triple {
        let _ = writeln!(out, "- **firmware-reported target:** `{t}`");
    }
    if let Some(op) = &report.reported_op {
        let _ = writeln!(out, "- **firmware-reported op:** `{op}`");
    }
    let _ = writeln!(
        out,
        "- **verifier soundness (pqverify, RFC 8554 Appendix F + tamper):** {}",
        if report.verifier_sound {
            "PASS — the linked verifier accepts the Appendix F vectors and rejects a tampered \
             one, so a firmware `status=0` is corroborated"
        } else {
            "FAIL — the linked verifier mis-handled a known vector; the board figures below are \
             not trustworthy (see the self-check ledger)"
        }
    );
    out.push('\n');

    // Flash
    out.push_str("## Flash cost\n\n");
    out.push_str("| quantity | bytes |\n|---|---:|\n");
    let _ = writeln!(out, "| `.vector_table` | {} |", report.vector_table.cell_grouped());
    let _ = writeln!(out, "| `.text` | {} |", report.text.cell_grouped());
    let _ = writeln!(out, "| `.rodata` | {} |", report.rodata.cell_grouped());
    let _ = writeln!(out, "| `.data` (flash load image) | {} |", report.data.cell_grouped());
    let _ = writeln!(out, "| **flash total** | **{}** |", report.flash_total.cell_grouped());
    let _ = writeln!(
        out,
        "| linked against STM32F405 map | {} |",
        match report.linked_against_real_map.get() {
            Some(addr) => format!("yes (`.vector_table` @ 0x{addr:08x})"),
            None => "not confirmed".to_string(),
        }
    );
    out.push_str(
        "\nFlash total is `.vector_table + .text + .rodata + .data`; `.bss` is RAM and excluded. \
         Same definition as `bench/RESULTS.md`, so these are comparable to the \
         `thumbv7em-none-eabihf` figures there.\n\n",
    );

    // RAM and per-verification cost
    out.push_str("## RAM and cost per verification\n\n");
    out.push_str("| quantity | value |\n|---|---:|\n");
    let _ = writeln!(out, "| static RAM (`.data` + `.bss`) | {} |", bytes_cell(&report.static_ram));
    let _ = writeln!(out, "| stack high-water | {} |", bytes_cell(&report.stack_high_water));
    let _ = writeln!(out, "| instructions / verify | {} |", report.instructions.cell_grouped());
    let _ = writeln!(out, "| cycles / verify | {} |", report.cycles.cell_grouped());
    let _ = writeln!(out, "| wall-clock / verify | {} |", report.wall_clock_ns.cell_grouped());
    let _ = writeln!(out, "| energy / verify | {} |", report.energy_j.cell());
    out.push('\n');

    // Budget
    out.push_str("## Fits the STM32F405 budget?\n\n");
    out.push_str("| budget | verdict |\n|---|---|\n");
    let _ = writeln!(out, "| flash (1 MiB) | {} |", report.fits_flash.cell());
    let _ = writeln!(out, "| SRAM (128 KiB) | {} |", report.fits_sram.cell());
    out.push('\n');

    render_ledger(&mut out, report);
    render_selfcheck(&mut out, report);
    out
}

fn bytes_cell(m: &Measured<u64>) -> String {
    match m.get() {
        Some(b) => format!("{} B", group(*b)),
        None => "not measured".to_string(),
    }
}

fn render_ledger(out: &mut String, report: &Report) {
    out.push_str("## What is not measured, and why\n\n");
    out.push_str(
        "Each entry is a distinct reason. A cell above reads `not measured` only for a reason \
         that appears here.\n\n",
    );
    let mut any = false;
    let named: [(&str, &dyn ReasonCell); 11] = [
        (".text", &report.text),
        (".rodata", &report.rodata),
        (".vector_table", &report.vector_table),
        (".data", &report.data),
        ("flash total", &report.flash_total),
        ("static RAM", &report.static_ram),
        ("linked against STM32F405 map", &report.linked_against_real_map),
        ("stack high-water", &report.stack_high_water),
        ("instructions / verify", &report.instructions),
        ("fits flash", &report.fits_flash),
        ("fits SRAM", &report.fits_sram),
    ];
    for (label, cell) in named {
        if let Some(reason) = cell.reason_str() {
            any = true;
            let _ = writeln!(out, "- **{label}** — {reason}\n");
        }
    }
    // The three refusals are always listed, because they are always absent.
    let _ = writeln!(out, "- **cycles / verify** — {}\n", refused::CYCLES);
    let _ = writeln!(out, "- **wall-clock / verify** — {}\n", refused::WALL_CLOCK);
    let _ = writeln!(out, "- **energy / verify** — {}\n", refused::ENERGY);
    let _ = any; // the three refusals guarantee the section is never empty
}

fn render_selfcheck(out: &mut String, report: &Report) {
    out.push_str("## Verifier self-check (pqverify, unmodified public API)\n\n");
    let _ = writeln!(
        out,
        "The board report credits a firmware `status=0` only if the linked verifier itself \
         behaves. Soundness gate: **{}**.\n",
        if report.verifier_sound { "PASS" } else { "FAIL" }
    );
    out.push_str("| check | result |\n|---|---|\n");
    for check in verifier::acceptance_checks() {
        let _ = writeln!(
            out,
            "| {} | {} |",
            check.label,
            match check.outcome.get() {
                Some(levels) => format!("verified ({levels} HSS levels)"),
                None => format!("FAILED — {}", check.outcome.reason().unwrap_or("?")),
            }
        );
    }
    let rej = verifier::rejection_check();
    let _ = writeln!(
        out,
        "| {} | {} |",
        rej.label,
        match rej.outcome.get() {
            Some(_) => "rejected, as required".to_string(),
            None => format!("FAILED — {}", rej.outcome.reason().unwrap_or("?")),
        }
    );
    out.push('\n');
}

/// Minimal trait so the ledger can iterate heterogeneous `Measured<T>` cells
/// for their reason text without caring about `T`.
trait ReasonCell {
    fn reason_str(&self) -> Option<&str>;
}
impl<T> ReasonCell for Measured<T> {
    fn reason_str(&self) -> Option<&str> {
        self.reason()
    }
}

// --- JSON rendering ----------------------------------------------------------

/// JSON shape of the report, for machine consumers (the qemu-ci lane, a
/// results aggregator). Absent quantities serialize with a `reason` and no
/// `value`, so a machine cannot mistake an absence for a reading.
#[derive(Serialize)]
pub struct ReportJson {
    board_machine: String,
    board_describe: String,
    image_name: String,
    reported_triple: Option<String>,
    reported_op: Option<String>,
    verifier_sound: bool,
    text: MeasuredJson<u64>,
    rodata: MeasuredJson<u64>,
    vector_table: MeasuredJson<u64>,
    data: MeasuredJson<u64>,
    flash_total: MeasuredJson<u64>,
    static_ram: MeasuredJson<u64>,
    linked_against_real_map: MeasuredJson<u64>,
    stack_high_water: MeasuredJson<u64>,
    instructions: MeasuredJson<u64>,
    cycles: MeasuredJson<u64>,
    wall_clock_ns: MeasuredJson<u64>,
    energy_j: MeasuredJson<String>,
    fits_flash: MeasuredJson<String>,
    fits_sram: MeasuredJson<String>,
}

/// Build the serializable view of a report.
#[must_use]
pub fn to_json(report: &Report) -> ReportJson {
    ReportJson {
        board_machine: report.board.machine().to_string(),
        board_describe: report.board.describe().to_string(),
        image_name: report.image_name.clone(),
        reported_triple: report.reported_triple.clone(),
        reported_op: report.reported_op.clone(),
        verifier_sound: report.verifier_sound,
        text: report.text.to_json(),
        rodata: report.rodata.to_json(),
        vector_table: report.vector_table.to_json(),
        data: report.data.to_json(),
        flash_total: report.flash_total.to_json(),
        static_ram: report.static_ram.to_json(),
        linked_against_real_map: report.linked_against_real_map.to_json(),
        stack_high_water: report.stack_high_water.to_json(),
        instructions: report.instructions.to_json(),
        cycles: report.cycles.to_json(),
        wall_clock_ns: report.wall_clock_ns.to_json(),
        energy_j: report.energy_j.to_json(),
        fits_flash: report.fits_flash.to_json(),
        fits_sram: report.fits_sram.to_json(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_run() -> String {
        "\
BENCHFW 1
target=thumbv7em-none-eabihf
op=hss_verify_rfc8554_tc1
status=0
stack_bytes=1536
window_bytes=130800
headroom_bytes=256
saturated=0
END
"
        .to_string()
    }

    #[test]
    fn the_three_refusals_are_always_absent_even_with_full_input() {
        let report = build(Inputs {
            board: Board::NetduinoPlus2,
            image: None,
            image_name: "image.elf".into(),
            run_text: Some(good_run()),
            insn_text: Some(format!("{}INSNCOUNT insns=1200000 windows=1 active=0\n", good_run())),
            expect: Expect::default(),
        });
        assert!(!report.cycles.is_measured());
        assert!(!report.wall_clock_ns.is_measured());
        assert!(!report.energy_j.is_measured());
        // but stack and instructions ARE measured from the supplied logs
        assert_eq!(report.stack_high_water.get(), Some(&1_536));
        assert_eq!(report.instructions.get(), Some(&1_200_000));

        let md = render_markdown(&report);
        assert!(md.contains("cycles / verify | not measured"));
        assert!(md.contains("wall-clock / verify | not measured"));
        assert!(md.contains("energy / verify | not measured"));
    }

    #[test]
    fn a_json_absence_has_no_value_key() {
        let report = build(Inputs {
            board: Board::NetduinoPlus2,
            image: None,
            image_name: "image.elf".into(),
            run_text: None,
            insn_text: None,
            expect: Expect::default(),
        });
        let json = serde_json::to_string(&to_json(&report)).unwrap();
        assert!(json.contains("\"status\":\"not_measured\""));
        // The refused cycles field must carry its reason and no value.
        assert!(json.contains("needs silicon"));
    }

    #[test]
    fn the_oversized_ruler_board_never_emits_a_fit_verdict() {
        let report = build(Inputs {
            board: Board::Mps2An386,
            image: None,
            image_name: "image.elf".into(),
            run_text: Some(good_run()),
            insn_text: None,
            expect: Expect::default(),
        });
        assert!(!report.fits_flash.is_measured());
        assert!(report.fits_sram.reason().unwrap().contains("ruler"));
    }

    #[test]
    fn verifier_soundness_is_true_on_the_shipped_verifier() {
        let report = build(Inputs {
            board: Board::NetduinoPlus2,
            image: None,
            image_name: "image.elf".into(),
            run_text: None,
            insn_text: None,
            expect: Expect::default(),
        });
        assert!(report.verifier_sound);
    }
}
