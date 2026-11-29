//! ENERGY PER VERIFICATION — THE HARDWARE HOOK.
//!
//! This module is deliberately a table with no numbers in it yet. It is the
//! single place a joules-per-verification figure may ever enter the BlockleOS
//! measurement output, and [`PROFILES`] is the only thing the report reads. If
//! an energy number appears anywhere in this repository and is not in this
//! table with a `basis` describing the instrument that produced it, it is
//! fabricated and should be deleted.
//!
//! # Why energy, and why it is worth the trouble
//!
//! On a battery- or harvester-powered device, the cost of verified boot is not
//! milliseconds, it is coulombs. "Verification costs 40 mJ" tells an integrator
//! whether a coin cell survives the product's warranty; "verification takes
//! 1.2 million instructions" does not.
//!
//! # Why a datasheet figure is not admitted here
//!
//! The tempting shortcut is the one every vendor takes: multiply the part's
//! quoted µA/MHz by the clock and the instruction count, and publish the
//! product as "energy per verification". That is arithmetic over two numbers
//! neither of which describes this workload. A datasheet's µA/MHz is a typical
//! figure for a stated peripheral configuration, and the instruction count is
//! a property of the compiled code with no model of flash wait states, bus
//! contention, or the current drawn while stalled. Dividing or multiplying
//! them produces something with the units of joules and none of the meaning.
//!
//! Figures derived from published specifications do have legitimate uses — a
//! *relative* weighting between two kinds of hardware can be defensible when
//! only the ratio matters and the basis is stated. This is not one of those
//! uses. A J/verification figure quoted to an integrator sizing a battery is
//! an absolute claim, so the bar is an instrument on a powered part, and two
//! structural rules keep it there:
//!
//! 1. **Every entry names its basis.** A J/verify figure without a part
//!    number, a core clock, a supply voltage and an instrument is not a
//!    measurement of anything, and is not admitted.
//! 2. **A gap falls back to something unflattering rather than something
//!    convenient.** The fallback is the words "not measured" and no number,
//!    enforced by [`check_profiles`]: a profile may carry a figure only if it
//!    also carries a basis, and that is checked by a test rather than by
//!    review.
//!
//! # The procedure, when hardware is available
//!
//! Per part, at a stated core clock and supply voltage:
//!
//! 1. Flash the measurement firmware from `bench/firmware`, which already
//!    brackets the verification between `bench_marker_start` and
//!    `bench_marker_stop`. Repurpose those markers to drive a GPIO high for the
//!    duration of the verification — one pin set and one pin clear, so the
//!    scope trace and the energy window are the same window the instruction
//!    count already uses.
//! 2. Put a current-sense amplifier (INA228-class) or a source-measure unit on
//!    the core supply rail, *not* on the board's input, so regulator losses and
//!    peripheral current are excluded. Sample at least 10 kHz.
//! 3. Integrate `V_core × I(t)` over the GPIO-high window. Repeat at least 100
//!    times and record the mean and the spread; a single capture of a flash-
//!    wait-state-sensitive workload is not a number.
//! 4. Subtract the idle baseline measured over an equal window with the
//!    verification replaced by the `fw-baseline` image's body, so the figure is
//!    the *marginal* energy of verifying rather than the energy of being
//!    powered on.
//! 5. Record the result here, with `basis` naming the part, the clock, the
//!    supply voltage, the instrument, and the number of repetitions.
//!
//! Until step 5 happens for a given part, its row prints "not measured".

use crate::measured::Measured;

/// One part's energy cost per verification.
#[derive(Debug, Clone)]
pub struct EnergyProfile {
    /// The part the figure describes, specifically enough to buy.
    pub part: &'static str,
    /// The Rust target the measured image was built for.
    pub target: &'static str,
    /// Core clock during the measurement, in hertz. `None` until measured.
    pub clock_hz: Option<u64>,
    /// Marginal energy of one verification, in joules. `None` until measured.
    pub joules_per_verify: Option<f64>,
    /// What produced the number: part, clock, supply voltage, instrument,
    /// repetitions. Empty string only while `joules_per_verify` is `None`.
    pub basis: &'static str,
    /// Which verify operation the figure is for.
    pub operation: &'static str,
}

/// The energy table. Empty of numbers, by design, until a part is on a bench
/// with a current-sense amplifier across its core rail.
///
/// The rows are present rather than omitted so that the published table shows
/// *which* parts have no energy figure yet, instead of leaving a reader to
/// assume the question was never considered.
pub const PROFILES: &[EnergyProfile] = &[
    EnergyProfile {
        part: "Cortex-M0+ class (e.g. RP2040, STM32C0, SAMD21)",
        target: "thumbv6m-none-eabi",
        clock_hz: None,
        joules_per_verify: None,
        basis: "",
        operation: "hss_verify_rfc8554_tc1",
    },
    EnergyProfile {
        part: "Cortex-M4F class (e.g. STM32F4, nRF52840)",
        target: "thumbv7em-none-eabihf",
        clock_hz: None,
        joules_per_verify: None,
        basis: "",
        operation: "hss_verify_rfc8554_tc1",
    },
    EnergyProfile {
        part: "x86-64 (BlockleOS kernel target)",
        target: "x86_64-unknown-none",
        clock_hz: None,
        joules_per_verify: None,
        basis: "",
        operation: "hss_verify_rfc8554_tc1",
    },
];

/// The invariant: a number may not be published without its basis.
///
/// This is the analogue of `pow::energy_lane_tests::max_energy_coeff_covers_every_lane`
/// — the table is checked by a test rather than by review, because the failure
/// mode (a plausible number with no provenance) is exactly the kind of thing
/// review misses and a customer's lab does not.
///
/// # Errors
///
/// Returns the offending part names if any profile carries a joules figure with
/// no basis, or a basis with no clock.
pub fn check_profiles() -> Result<(), Vec<&'static str>> {
    let bad: Vec<&'static str> = PROFILES
        .iter()
        .filter(|profile| {
            profile.joules_per_verify.is_some()
                && (profile.basis.trim().is_empty() || profile.clock_hz.is_none())
        })
        .map(|profile| profile.part)
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad)
    }
}

/// Render one profile as a measured-or-not cell value.
#[must_use]
pub fn reading(profile: &EnergyProfile) -> Measured<String> {
    match (profile.joules_per_verify, profile.clock_hz) {
        (Some(joules), Some(_)) if !profile.basis.trim().is_empty() => {
            Measured::value(format!("{joules:.6} J"), profile.basis)
        }
        _ => Measured::absent(
            "no hardware on this bench: energy per verification requires a current-sense \
             measurement across the part's core supply rail. Procedure and the table to fill \
             in are in bench/src/energy.rs.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_profile_carries_a_number_without_a_basis() {
        assert_eq!(check_profiles(), Ok(()));
    }

    #[test]
    fn every_profile_reads_as_not_measured_until_hardware_exists() {
        // Not an assertion that energy is unmeasurable — an assertion that the
        // table has not been quietly pre-filled with plausible values. The day
        // a real measurement lands, this test is the one that has to be
        // deliberately updated, which is the point.
        for profile in PROFILES {
            assert!(
                profile.joules_per_verify.is_none(),
                "{} has an energy figure; if it is a real measurement, update this test \
                 together with the basis string so the change is visible in review",
                profile.part
            );
        }
    }
}
