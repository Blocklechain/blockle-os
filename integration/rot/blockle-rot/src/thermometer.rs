//! The monotone counter encoding, and why a plain integer cannot be used.
//!
//! # The problem
//!
//! A security counter has to increase, durably, in memory where **a bit can go
//! from 0 to 1 and never back**. Write a binary integer into fuses and the
//! second increment is already impossible:
//!
//! ```text
//! value  binary   programmable from the previous value?
//! 0      0000     —
//! 1      0001     yes: set bit 0
//! 2      0010     NO:  requires clearing bit 0
//! 3      0011     yes from 2, but 2 was unreachable
//! 4      0100     NO
//! ```
//!
//! Every carry needs a bit cleared. A binary counter in OTP can count to one.
//!
//! # The encoding
//!
//! Thermometer (unary) code: the value is the number of programmed bits, filled
//! from the least significant bit of the first byte upward.
//!
//! ```text
//! value  byte 0     byte 1
//! 0      0000_0000  0000_0000
//! 1      0000_0001  0000_0000
//! 2      0000_0011  0000_0000
//! 8      1111_1111  0000_0000
//! 9      1111_1111  0000_0001
//! ```
//!
//! Every increment sets exactly one more bit and clears nothing, so the
//! encoding is programmable all the way up. The cost is one bit of OTP per
//! countable event: a 32-bit field counts to 32. [`crate::Layout::max_counter`]
//! has the service-life argument for why 32 is usually enough and how to widen
//! it.
//!
//! This is what fuse-based monotonic counters in real parts do, and it is why
//! their maximum counts are small powers of two rather than `2^32`.
//!
//! # The failure mode that matters: a partial burn
//!
//! Programming a fuse takes time and current. Lose power in the middle of
//! advancing from 5 to 6 and the field can come back as `0001_1111` with the
//! sixth bit half-programmed — reading as 0 or 1 depending on temperature — or
//! as something that is not a prefix at all, such as `0010_1111`, if the
//! controller was writing a whole-byte pattern.
//!
//! A non-prefix pattern has no single correct value, so there is a choice, and
//! the choice is the whole of this module's security content:
//!
//! | reading | value of `0010_1111` | if wrong, what happens |
//! |---|---|---|
//! | population count | 5 | the device accepts version 5 again — **a rollback window** |
//! | highest set bit + 1 | 6 | the device may refuse a legitimate version 5 image — **an availability problem** |
//!
//! [`decode_conservative`] takes the second reading, and that is the default.
//! A rollback window is an attacker's goal; a refused downgrade is a support
//! call. When one of them has to be chosen by a device with no operator
//! present, it should be the support call.
//!
//! [`decode_strict`] refuses to decode a non-prefix pattern at all, returning
//! [`RotError::Malformed`]. It is reachable through
//! [`crate::layout::POLICY_STRICT_COUNTER`] for a product that would rather a
//! damaged counter stop the device than silently round it up. Note that it
//! stops the device *permanently*: OTP cannot be repaired, so a strict device
//! with a partially burned counter is scrap unless the advance can be completed
//! (which [`repair_pattern`] computes, and which only works if the region is
//! unlocked).
//!
//! Either way the anomaly is reported rather than smoothed over —
//! [`Reading::anomaly`] — so a fleet can see that it is happening and a device
//! can refuse to advance further until the field is clean.

use crate::RotError;

/// What a decode produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    value: u32,
    burned: u32,
    width: u32,
    anomaly: bool,
}

impl Reading {
    /// The counter value: the one a rollback comparison uses.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.value
    }

    /// How many bits are actually programmed, which for a clean field equals
    /// [`Reading::value`] and for a damaged one does not.
    #[must_use]
    pub const fn burned(self) -> u32 {
        self.burned
    }

    /// The field's width in bits — the maximum value it can hold.
    #[must_use]
    pub const fn width(self) -> u32 {
        self.width
    }

    /// Whether the programmed bits were not a clean prefix.
    ///
    /// `true` means this device's counter field is damaged. The value returned
    /// is still safe to compare against — it is the conservative, rounded-up
    /// reading — but the device should be flagged, and
    /// [`crate::SecurityCounter::advance`] on this crate's OTP counter refuses
    /// to add bits to a field in this state unless asked to repair it first.
    #[must_use]
    pub const fn anomaly(self) -> bool {
        self.anomaly
    }

    /// How many more advances the field can represent.
    ///
    /// Computed from [`Reading::value`], not from [`Reading::burned`]: on a
    /// damaged field the next legal value is the rounded-up one, so that is
    /// what the remaining room is measured from.
    #[must_use]
    pub const fn remaining(self) -> u32 {
        self.width.saturating_sub(self.value)
    }
}

/// Decode a thermometer field, rounding a damaged field **up**.
///
/// The value is `highest_set_bit_index + 1`, which equals the population count
/// exactly when the programmed bits form a clean prefix. See the module docs
/// for why up rather than down.
///
/// # Errors
///
/// [`RotError::BufferSize`] for an empty field or one wider than
/// [`MAX_FIELD_BYTES`].
pub fn decode_conservative(field: &[u8]) -> Result<Reading, RotError> {
    decode_inner(field, false)
}

/// Decode a thermometer field, refusing anything that is not a clean prefix.
///
/// # Errors
///
/// [`RotError::Malformed`] if the programmed bits are not a prefix;
/// [`RotError::BufferSize`] for an empty field or one wider than
/// [`MAX_FIELD_BYTES`].
pub fn decode_strict(field: &[u8]) -> Result<Reading, RotError> {
    decode_inner(field, true)
}

/// Widest thermometer field this module will decode, in bytes.
///
/// Bounds the bit counters so a long slice cannot make them wrap, and is far
/// above [`crate::layout::MAX_COUNTER_WORDS`] × 4.
pub const MAX_FIELD_BYTES: usize = 64;

fn decode_inner(field: &[u8], strict: bool) -> Result<Reading, RotError> {
    if field.is_empty() || field.len() > MAX_FIELD_BYTES {
        return Err(RotError::BufferSize);
    }
    let Ok(bytes) = u32::try_from(field.len()) else {
        return Err(RotError::BufferSize);
    };
    let Some(width) = bytes.checked_mul(8) else {
        return Err(RotError::BufferSize);
    };

    // One pass, counting three things that a clean prefix makes agree:
    //
    //   burned   how many bits are programmed
    //   highest  the index of the most significant programmed bit, plus one
    //   visited  how many bit positions were examined
    //
    // `visited` is the positional witness. A loop that is skipped or cut short
    // leaves `burned` and `highest` at zero, which reads as a counter of zero —
    // the most permissive value there is, and therefore the one a fault would
    // aim for. Requiring `visited == width` is what makes that detectable, and
    // it is the same construction as the positional representation in
    // `pqverify::fi::checked_bytes_eq`, for the same reason.
    let mut burned: u32 = 0;
    let mut highest: u32 = 0;
    let mut visited: u32 = 0;

    for (byte_index, byte) in field.iter().enumerate() {
        let Ok(byte_index) = u32::try_from(byte_index) else {
            return Err(RotError::BufferSize);
        };
        let Some(bit_base) = byte_index.checked_mul(8) else {
            return Err(RotError::BufferSize);
        };
        for bit in 0u32..8 {
            let set = (*byte >> bit) & 1 == 1;
            burned = burned.wrapping_add(u32::from(set));
            if set {
                let Some(position) = bit_base.checked_add(bit) else {
                    return Err(RotError::BufferSize);
                };
                let Some(candidate) = position.checked_add(1) else {
                    return Err(RotError::BufferSize);
                };
                if candidate > highest {
                    highest = candidate;
                }
            }
            visited = visited.wrapping_add(1);
        }
    }

    if visited != width {
        // The loop did not cover the field. Nothing read out of it means
        // anything.
        return Err(RotError::Fault);
    }

    let anomaly = burned != highest;
    if strict && anomaly {
        return Err(RotError::Malformed);
    }

    Ok(Reading {
        value: highest,
        burned,
        width,
        anomaly,
    })
}

/// The bit pattern for a given value: the first `value` bits programmed.
///
/// Writes into `field`, which must be exactly the field's width. The result is
/// what [`crate::OtpBackend::program`] should be handed — it is a superset of
/// whatever is already there for any value at or above the current one, so
/// programming it adds bits and clears none.
///
/// # Errors
///
/// [`RotError::BufferSize`] for an empty field or one wider than
/// [`MAX_FIELD_BYTES`]; [`RotError::CounterExhausted`] if `value` exceeds what
/// the field can hold.
pub fn encode(value: u32, field: &mut [u8]) -> Result<(), RotError> {
    if field.is_empty() || field.len() > MAX_FIELD_BYTES {
        return Err(RotError::BufferSize);
    }
    let Ok(bytes) = u32::try_from(field.len()) else {
        return Err(RotError::BufferSize);
    };
    let Some(width) = bytes.checked_mul(8) else {
        return Err(RotError::BufferSize);
    };
    if value > width {
        return Err(RotError::CounterExhausted);
    }

    for byte in field.iter_mut() {
        *byte = 0;
    }

    let mut remaining = value;
    for byte in field.iter_mut() {
        if remaining == 0 {
            break;
        }
        let take = core::cmp::min(remaining, 8);
        // `take` is 1..=8, so the shift is 1..=8 and the subtraction cannot
        // underflow. Written with checked forms anyway: the lint is on, and an
        // off-by-one here is a counter that encodes the wrong value, which is
        // the one bug in this file that would not show up as a crash.
        let Some(ones) = 1u32.checked_shl(take) else {
            return Err(RotError::BufferSize);
        };
        let Some(mask) = ones.checked_sub(1) else {
            return Err(RotError::BufferSize);
        };
        let Ok(mask) = u8::try_from(mask) else {
            return Err(RotError::BufferSize);
        };
        *byte = mask;
        remaining = remaining.saturating_sub(take);
    }

    Ok(())
}

/// The pattern that completes a damaged field to its conservative value.
///
/// For a field whose programmed bits are not a prefix, this is the clean prefix
/// of length [`Reading::value`] — programming it fills the holes and leaves the
/// value unchanged. After it, [`decode_strict`] succeeds and
/// [`Reading::anomaly`] is false.
///
/// It only works while the region is unlocked, which on a device that has left
/// the factory it will not be. That is not an oversight: a repair path
/// reachable from field firmware is a path that can be driven by an attacker,
/// and completing a half-burned bit is the one OTP operation whose legitimate
/// use is rare and whose illegitimate use — making a *lower* value look clean
/// — is the attack. So this function computes the pattern and it is up to the
/// port whether anything can program it.
///
/// # Errors
///
/// As [`decode_conservative`], plus [`RotError::BufferSize`] if `out` is not
/// the same length as `field`.
pub fn repair_pattern(field: &[u8], out: &mut [u8]) -> Result<Reading, RotError> {
    if field.len() != out.len() {
        return Err(RotError::BufferSize);
    }
    let reading = decode_conservative(field)?;
    encode(reading.value(), out)?;
    Ok(reading)
}
