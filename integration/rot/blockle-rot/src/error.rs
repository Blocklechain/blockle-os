//! The single error type this crate returns.

/// Everything that can go wrong in a rollback check, an anchor check, or a
/// provisioning operation.
///
/// ## Why the variants are not coarse
///
/// [`pqverify::Error`] is deliberately coarse, because a verifier that reports
/// *why* a signature failed hands an attacker an oracle. This enum is the
/// opposite, and for a reason that is specific to what it describes: these
/// failures are **operational**, and the person who has to act on them is a
/// technician holding a board that will not boot. "Slot 1 is revoked" and "the
/// OTP header has never been programmed" need different people to do different
/// things, and neither tells an attacker anything they could not establish by
/// reading the part's datasheet and looking at the OTP with a programmer.
///
/// The one place that rule stops is the rollback and anchor comparisons
/// themselves: [`RotError::Rollback`] says an older image was refused and
/// [`RotError::AnchorMismatch`] says the in-flash key is not the provisioned
/// one, and neither carries the values involved. A caller that wants to log the
/// numbers can read them off [`crate::CounterReading`]; this type does not
/// carry them so that a terse log line cannot accidentally become a
/// bit-by-bit feedback channel for someone grinding at the anchor.
///
/// ## There is a distinct `Fault`
///
/// `pqverify::fi` has to report a detected fault as `InvalidSignature`, because
/// the public error enum it must use has no fault variant and that file is
/// owned elsewhere (see `fi::fault_error`). This enum is owned here, so a
/// detected fault is [`RotError::Fault`] and an operator can tell "you were
/// handed an old image" apart from "this board's OTP read path disagreed with
/// itself twice in a row", which is a hardware or attack report and not a
/// firmware-version report.
///
/// ## Discriminants are stable
///
/// They are the values the C API returns, negated, and they start at 32 so that
/// a `pqverify` status code and a `blockle-rot` status code cannot be confused
/// in a field report: `pqverify` occupies `-1 ..= -31` and this crate occupies
/// `-32` and below. Append new variants; never renumber an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum RotError {
    /// The port's own read, program or lock call failed. Nothing about the
    /// contents of the OTP is known. Treated as fatal: an unreadable trust
    /// anchor is not a reason to continue, it is a reason to stop.
    Backend = 32,

    /// The OTP region has never been programmed: the header magic is absent, or
    /// the addressed key slot is still erased. A factory step was skipped.
    ///
    /// Distinct from [`RotError::Malformed`] because it is the expected state of
    /// a part that came out of the reel, and the action it calls for is
    /// "provision it", not "scrap it".
    NotProvisioned = 33,

    /// The OTP content is not a legal encoding of this layout: a status word
    /// that is neither erased nor one of the defined patterns, a reserved word
    /// that is not zero, a magic that is present but wrong, a layout version
    /// this build does not implement.
    ///
    /// Also what a stuck-at-ones read path produces, which is the point of
    /// having fixed patterns and must-be-zero words in the layout at all.
    Malformed = 34,

    /// The addressed key slot was provisioned and has since been revoked. The
    /// key in flash may well be genuine; it is no longer trusted.
    Revoked = 35,

    /// A slot or image index outside what this layout defines. Bounds are
    /// checked before any read, so an attacker-supplied index is an error
    /// rather than a read of whatever follows the region.
    IndexOutOfRange = 36,

    /// The counter cannot advance any further in the hardware encoding: every
    /// bit of the thermometer field is burned, or the secure element reports its
    /// counter is at its maximum.
    ///
    /// Not a boot failure. A device in this state still boots and still refuses
    /// rollbacks; it has simply run out of room to raise the floor again. It is
    /// a fleet-management event and wants to be visible as one.
    CounterExhausted = 37,

    /// A counter value that this crate reserves and will never treat as a real
    /// version: [`crate::COUNTER_RESERVED_MAX`] and above. Seen on a read, it
    /// means a stuck bus or a corrupt field; seen in an image header, it means
    /// a signing tool emitted a value outside the usable range.
    CounterReserved = 38,

    /// The image's security counter is below the device's. An older, correctly
    /// signed image was offered and refused.
    ///
    /// This is the honest, deterministic anti-rollback rejection. It is the
    /// whole reason this crate exists, and on a healthy device under attack it
    /// is the error you expect to see.
    Rollback = 39,

    /// The root public key held in flash does not hash to the digest programmed
    /// into the OTP slot. The key was substituted, the flash is corrupt, or the
    /// wrong slot was addressed.
    ///
    /// Like [`RotError::Rollback`], an honest rejection rather than a fault.
    AnchorMismatch = 40,

    /// Redundant paths disagreed. A double read of the counter returned two
    /// different values, a comparison's two representations did not agree, a
    /// verdict word was not one of the two legal encodings, or a re-check after
    /// an action failed.
    ///
    /// Never a firmware-version problem and never a corrupt-download problem.
    /// Something interfered with the decision while it was being made, or the
    /// hardware is failing. Both want a different response from an operator
    /// than a rejected image does, which is why this is its own variant.
    Fault = 41,

    /// The region is locked against further programming, and the requested
    /// operation would have programmed it. Expected on any device that has left
    /// the factory.
    Locked = 42,

    /// The requested slot already holds a provisioned key. Overwriting it is
    /// not possible in one-time-programmable memory and is not attempted;
    /// provision the next free slot.
    AlreadyProvisioned = 43,

    /// A caller-supplied buffer was the wrong size for what it has to hold.
    /// Carries no size: the required size is a function of the layout and is
    /// available from [`crate::Layout`] without a failed call.
    BufferSize = 44,

    /// The operation is not supported by this backend or not implemented by
    /// this build: a key kind the anchor does not encode, a lock on a part with
    /// no lock bit, a counter widened past what the layout reserves.
    Unsupported = 45,

    /// The image signature did not verify. Reported here rather than left to
    /// the verifier core's error because the combined boot decision has three
    /// independent inputs, and a caller reading one error code needs to know
    /// which of the three said no.
    ///
    /// A fault detected *inside* `pqverify::fi` also arrives as this: the
    /// verifier's public error enum has no fault variant, which
    /// `fi::fault_error` documents. A fault detected in this crate keeps its
    /// identity as [`RotError::Fault`].
    SignatureRejected = 46,
}

impl RotError {
    /// The stable numeric code for this error, as used by the C API.
    // The one `as` in the crate. `RotError` is a fieldless `#[repr(u32)]` enum
    // with every discriminant written out above, so this reads a value that is
    // already a `u32`: it cannot truncate and it cannot change meaning. Stable
    // Rust has no non-cast way to read a discriminant, and the alternative is a
    // match arm per variant kept in sync by hand.
    #[allow(clippy::as_conversions)]
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// A short, non-allocating description. Safe to print from a bootloader.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RotError::Backend => "OTP backend call failed",
            RotError::NotProvisioned => "not provisioned",
            RotError::Malformed => "malformed OTP content",
            RotError::Revoked => "key slot revoked",
            RotError::IndexOutOfRange => "index out of range",
            RotError::CounterExhausted => "security counter exhausted",
            RotError::CounterReserved => "reserved security counter value",
            RotError::Rollback => "rollback refused: image older than device",
            RotError::AnchorMismatch => "root key does not match OTP anchor",
            RotError::Fault => "fault detected: redundant paths disagreed",
            RotError::Locked => "OTP region locked",
            RotError::AlreadyProvisioned => "key slot already provisioned",
            RotError::BufferSize => "buffer wrong size",
            RotError::Unsupported => "unsupported operation",
            RotError::SignatureRejected => "image signature rejected",
        }
    }

    /// Whether this error is an honest, deterministic policy rejection as
    /// opposed to a fault or a broken device.
    ///
    /// Exists so a caller can decide what to put in front of a user —
    /// "this update is older than what is installed" is a sentence a technician
    /// can act on — without any call site re-deriving the classification and
    /// getting it wrong. Note that it is **not** a "safe to continue" predicate:
    /// nothing in this crate authorises a boot on any `Err`.
    #[must_use]
    pub const fn is_policy_rejection(self) -> bool {
        matches!(
            self,
            RotError::Rollback | RotError::AnchorMismatch | RotError::Revoked
        )
    }
}

impl core::fmt::Display for RotError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Map a verifier-core error into this crate's error space.
///
/// The verifier's `Error` has no fault variant — `pqverify::fi::fault_error()`
/// returns `InvalidSignature` and explains why — so a fault reported from down
/// there arrives here indistinguishable from a bad signature and is translated
/// as such. That loses information, and the comment in `fi::fault_error` is the
/// place where it would be regained. Faults detected in *this* crate keep their
/// identity; see [`RotError::Fault`].
impl From<pqverify::Error> for RotError {
    fn from(err: pqverify::Error) -> Self {
        match err {
            pqverify::Error::BufferTooSmall => RotError::BufferSize,
            pqverify::Error::UnsupportedParameterSet | pqverify::Error::NotCompiledIn => {
                RotError::Unsupported
            }
            // `InvalidSignature` is also what a fault detected inside
            // `pqverify::fi` comes back as, so this arm carries both meanings.
            pqverify::Error::InvalidSignature => RotError::SignatureRejected,
            // `BadEncoding` and `LevelMismatch`: the blob was not the shape its
            // own fields claim, which is a malformed input and not a verdict.
            _ => RotError::Malformed,
        }
    }
}
