//! The boards this harness knows how to attribute a reading to.
//!
//! The one rule that earns this module its own file: **a reading is labelled
//! with the board that produced it, and the two boards are never conflated.**
//! The Phase-2 plan uses `netduinoplus2` as the real STM32F405 map and
//! `mps2-an386` only as a larger paint window for an operation whose stack need
//! overflows the real part. A stack figure taken on the 4 MiB `mps2-an386` is a
//! true figure for the *instruction set*, but it is not an answer to "does it
//! fit the STM32F405", so the fit verdict is only ever computed for the real
//! map and is explicitly withheld for the oversized board.

/// Which QEMU machine produced a run, and what part (if any) it faithfully
/// models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Board {
    /// `qemu-system-arm -machine netduinoplus2`: QEMU's `stm32f405_soc`, i.e. a
    /// faithful STM32F405 model with the real flash/SRAM map.
    NetduinoPlus2,
    /// `qemu-system-arm -machine mps2-an386`: ARM MPS2 AN386, a Cortex-M4 board
    /// with 4 MiB of SRAM. Not an STM32F405; used only as a bigger ruler.
    Mps2An386,
}

/// The STM32F405RGT6 memory budget, from the datasheet map in
/// `docs/phase2-stm32f4.md`.
///
/// These are the numbers the "fits-the-budget" verdict is checked against. Per
/// the repo's measured-or-says-so rule, the QEMU `stm32f405_soc` constants that
/// match them are flagged "confirm on first boot" until an image has actually
/// been seen to boot from the `0x0000_0000` flash alias on this machine — see
/// [`FLASH_ALIAS_BASE`] and [`CONFIRM_ON_FIRST_BOOT`].
pub mod stm32f405 {
    /// Main flash: 1 MiB, execute-in-place, at this base.
    pub const FLASH_BASE: u64 = 0x0800_0000;
    /// Flash size in bytes (1 MiB).
    pub const FLASH_BYTES: u64 = 1024 * 1024;
    /// The boot alias of main flash. BOOT0 selecting flash maps the main flash
    /// here, and the Cortex-M reset fetch of the initial SP and reset vector
    /// comes from address 0 — so an image linked for the real part places its
    /// vector table at [`FLASH_BASE`], not here, and the alias is where the
    /// core reads it from at reset.
    pub const FLASH_ALIAS_BASE: u64 = 0x0000_0000;
    /// Main SRAM (SRAM1 + SRAM2, contiguous): 128 KiB at this base.
    pub const SRAM_BASE: u64 = 0x2000_0000;
    /// SRAM size in bytes (128 KiB).
    pub const SRAM_BYTES: u64 = 128 * 1024;
    /// Top of the stack for the first-bring-up layout (`_estack`): SRAM base +
    /// size.
    pub const ESTACK: u64 = SRAM_BASE + SRAM_BYTES;
    /// CCM data RAM: 64 KiB at this base. CPU-only (no DMA). Not used for the
    /// stack on first bring-up so the paint-and-scan watermark stays on one
    /// contiguous window.
    pub const CCM_BASE: u64 = 0x1000_0000;
}

/// The honesty flag the plan carries into every STM32F405 verdict: the QEMU
/// model constants match the datasheet, but no image has been booted on this
/// machine for this part yet, so a "fits" verdict computed here is a datasheet
/// verdict confirmed under a model, not a silicon observation.
pub const CONFIRM_ON_FIRST_BOOT: &str =
    "QEMU stm32f405_soc flash/SRAM constants match the STM32F405 datasheet but are flagged \
     'confirm on first boot' per the repo's measured-or-says-so rule: no image has yet been \
     observed booting from the 0x00000000 flash alias on this machine for this part.";

impl Board {
    /// Parse the `--board` value.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "netduinoplus2" => Ok(Self::NetduinoPlus2),
            "mps2-an386" => Ok(Self::Mps2An386),
            other => Err(format!(
                "unknown board `{other}`: this harness knows `netduinoplus2` (the STM32F405 \
                 model, the real map) and `mps2-an386` (the 4 MiB ruler board)"
            )),
        }
    }

    /// The QEMU `-machine` value.
    #[must_use]
    pub const fn machine(self) -> &'static str {
        match self {
            Self::NetduinoPlus2 => "netduinoplus2",
            Self::Mps2An386 => "mps2-an386",
        }
    }

    /// Human-readable part / board description for the table.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::NetduinoPlus2 => {
                "STM32F405RGT6 (Cortex-M4F) via QEMU netduinoplus2 / stm32f405_soc — real map"
            }
            Self::Mps2An386 => {
                "ARM MPS2 AN386 (Cortex-M4F, 4 MiB SRAM) — oversized ruler, not an STM32F405"
            }
        }
    }

    /// The SRAM the board provides, as a human-readable string. It bounds what
    /// can be watermarked on that board.
    #[must_use]
    pub const fn sram(self) -> &'static str {
        match self {
            Self::NetduinoPlus2 => "128 KiB (STM32F405 main SRAM)",
            Self::Mps2An386 => "4 MiB (MPS2 AN386)",
        }
    }

    /// Whether this board models the STM32F405's real address map, and so
    /// whether a "fits the STM32F405 budget" verdict may be computed from a run
    /// on it.
    #[must_use]
    pub const fn is_real_stm32f405_map(self) -> bool {
        matches!(self, Self::NetduinoPlus2)
    }

    /// A method-string fragment naming the board, so every cell's provenance
    /// records which board the number came from.
    #[must_use]
    pub fn method_fragment(self) -> String {
        format!("qemu-system-arm -machine {} ({})", self.machine(), self.sram())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_boards_round_trip_through_their_machine_names() {
        assert_eq!(Board::parse("netduinoplus2"), Ok(Board::NetduinoPlus2));
        assert_eq!(Board::parse("mps2-an386"), Ok(Board::Mps2An386));
        assert!(Board::parse("lm3s6965evb").is_err());
    }

    #[test]
    fn only_the_real_map_board_gets_a_fit_verdict() {
        assert!(Board::NetduinoPlus2.is_real_stm32f405_map());
        assert!(!Board::Mps2An386.is_real_stm32f405_map());
    }

    #[test]
    fn the_datasheet_budget_is_the_classic_stm32f405_map() {
        assert_eq!(stm32f405::FLASH_BYTES, 1_048_576);
        assert_eq!(stm32f405::SRAM_BYTES, 131_072);
        assert_eq!(stm32f405::ESTACK, 0x2002_0000);
        assert_eq!(stm32f405::FLASH_BASE, 0x0800_0000);
    }
}
