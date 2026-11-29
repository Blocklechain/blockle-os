//! The type that keeps this tool honest.
//!
//! Every quantity in the output table is a [`Measured<T>`], which is either a
//! value *together with how it was obtained*, or an absence *together with why*.
//! There is no third case. In particular there is no `Estimated`, no
//! `Extrapolated`, and no `Default`, because the commercial claim this project
//! rests on is "measured, not estimated" and a type that cannot represent an
//! estimate cannot accidentally print one.
//!
//! The markdown renderer prints `not measured` for the absent case and puts the
//! reason in the ledger beneath the table, so a reader never has to work out
//! whether a blank cell means zero, unknown, or inapplicable.

use std::fmt::Display;

/// A measured quantity, or a stated reason there is none.
#[derive(Debug, Clone)]
pub enum Measured<T> {
    /// A real reading. `method` says what produced it, in enough detail to
    /// repeat: the instrument, the machine, the configuration.
    Value {
        /// The reading.
        value: T,
        /// How it was taken.
        method: String,
    },
    /// No reading. `reason` says what is missing — hardware, a counter, a
    /// bootable image — never "TODO".
    Absent {
        /// Why there is no number.
        reason: String,
    },
}

impl<T> Measured<T> {
    /// A reading from a named method.
    pub fn value(value: T, method: impl Into<String>) -> Self {
        Self::Value {
            value,
            method: method.into(),
        }
    }

    /// No reading, for a stated reason.
    pub fn absent(reason: impl Into<String>) -> Self {
        Self::Absent {
            reason: reason.into(),
        }
    }

    /// The reading, if there is one.
    pub const fn get(&self) -> Option<&T> {
        match self {
            Self::Value { value, .. } => Some(value),
            Self::Absent { .. } => None,
        }
    }

    /// The reason there is no reading, if there is none.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Value { .. } => None,
            Self::Absent { reason } => Some(reason),
        }
    }

    /// How the reading was taken, if there is one.
    pub fn method(&self) -> Option<&str> {
        match self {
            Self::Value { method, .. } => Some(method),
            Self::Absent { .. } => None,
        }
    }
}

impl<T: Display> Measured<T> {
    /// A markdown table cell. The absent case is spelled out in words; it is
    /// never an empty cell, a dash, or a zero, each of which a reader could
    /// mistake for a measurement.
    pub fn cell(&self) -> String {
        match self {
            Self::Value { value, .. } => format!("{value}"),
            Self::Absent { .. } => "not measured".to_string(),
        }
    }
}

impl Measured<u64> {
    /// A cell with thousands separators, for counts large enough that the
    /// digits stop being readable.
    pub fn cell_grouped(&self) -> String {
        match self {
            Self::Value { value, .. } => group(*value),
            Self::Absent { .. } => "not measured".to_string(),
        }
    }
}

/// `64808417` -> `64,808,417`.
#[must_use]
pub fn group(value: u64) -> String {
    let digits = value.to_string();
    let length = digits.len();
    let mut out = String::with_capacity(length + length / 3);
    for (index, ch) in digits.chars().enumerate() {
        // A separator goes before every digit whose distance from the end is a
        // positive multiple of three. Counting from the end is what makes this
        // right for every length; counting from the start needs a correction
        // term and gets it wrong when the correction is zero.
        if index != 0 && (length - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// A signed delta cell: `+1,234`, `-56`, or `not measured`.
#[must_use]
pub fn delta_cell(delta: Option<i64>) -> String {
    match delta {
        Some(value) if value >= 0 => format!("+{}", group(value.unsigned_abs())),
        Some(value) => format!("-{}", group(value.unsigned_abs())),
        None => "not measured".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This function was wrong on its first outing — it rendered 10,984 as
    /// `1,0,984` — and a measurement rig that misprints its own numbers is
    /// worse than one that prints none, because the digits are still all
    /// there and a reader will believe them. Hence a test per digit count.
    #[test]
    fn thousands_separators_land_in_the_right_places() {
        assert_eq!(group(0), "0");
        assert_eq!(group(8), "8");
        assert_eq!(group(33), "33");
        assert_eq!(group(840), "840");
        assert_eq!(group(1_448), "1,448");
        assert_eq!(group(10_984), "10,984");
        assert_eq!(group(100_000), "100,000");
        assert_eq!(group(1_000_000), "1,000,000");
        assert_eq!(group(66_400_730), "66,400,730");
        assert_eq!(group(u64::MAX), "18,446,744,073,709,551,615");
    }

    #[test]
    fn an_absent_reading_never_renders_as_a_number() {
        let absent: Measured<u64> = Measured::absent("no hardware");
        assert_eq!(absent.cell(), "not measured");
        assert_eq!(absent.cell_grouped(), "not measured");
        assert_eq!(absent.get(), None);
        assert_eq!(absent.reason(), Some("no hardware"));
        assert_eq!(absent.method(), None);
    }

    #[test]
    fn a_reading_always_carries_its_method() {
        let taken = Measured::value(1_448u64, "painted stack, scanned for the watermark");
        assert_eq!(taken.cell_grouped(), "1,448");
        assert_eq!(taken.get(), Some(&1_448));
        assert_eq!(taken.reason(), None);
        assert!(taken.method().is_some_and(|m| !m.is_empty()));
    }

    #[test]
    fn deltas_carry_their_sign_and_an_absence_stays_an_absence() {
        assert_eq!(delta_cell(Some(5_872)), "+5,872");
        assert_eq!(delta_cell(Some(0)), "+0");
        assert_eq!(delta_cell(Some(-48)), "-48");
        assert_eq!(delta_cell(None), "not measured");
    }
}
