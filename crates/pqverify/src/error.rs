//! The single error type the whole crate returns.

/// Everything that can go wrong in verification.
///
/// The variants are deliberately coarse. A verifier that reports *why* a
/// signature failed in fine detail is handing an attacker a free oracle, and on
/// a bootloader there is usually nobody to read the detail anyway. The split
/// that matters to a caller is: the input was malformed, the parameters are
/// unsupported, or the signature is simply not valid.
///
/// The discriminants are stable and are the values the C API returns (negated);
/// see `pqverify-ffi`. Append new variants, never renumber existing ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum Error {
    /// A buffer was truncated, over-long, or otherwise not the shape its own
    /// declared parameters require. Nothing cryptographic was attempted.
    BadEncoding = 1,

    /// A well-formed typecode naming a parameter set this build does not
    /// support. Distinct from [`Error::BadEncoding`] because it is the error a
    /// field device returns when it meets firmware signed by a newer scheme,
    /// which is an operational problem rather than a corrupt download.
    UnsupportedParameterSet = 2,

    /// The signature is not valid for this message under this public key.
    /// This is the only variant that means "reject the firmware".
    InvalidSignature = 3,

    /// An HSS public key and signature disagree about the number of tree
    /// levels, or the chain of levels did not have the length the key declared.
    LevelMismatch = 4,

    /// A caller-provided output or scratch buffer was too small. Carries no
    /// size, by design: the required size is a function of the parameter set
    /// and is available from the parameter accessors without a failed call.
    BufferTooSmall = 5,

    /// The requested scheme was not compiled into this build. Returned by
    /// [`crate::mldsa`] when the `mldsa` feature is off, so that a caller can
    /// distinguish "this device cannot check ML-DSA" from "this ML-DSA
    /// signature is bad".
    NotCompiledIn = 6,
}

impl Error {
    /// The stable numeric code for this error, as used by the C API.
    // The one `as` in the crate. `Error` is a fieldless `#[repr(u32)]` enum and
    // every discriminant is written out above, so this reads a value that is
    // already a u32 — it cannot truncate or change meaning. Stable Rust has no
    // non-cast way to read an enum discriminant, so the alternative is a match
    // arm per variant that would have to be kept in sync by hand.
    #[allow(clippy::as_conversions)]
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// A short, non-allocating description. Safe to print from a bootloader.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Error::BadEncoding => "malformed encoding",
            Error::UnsupportedParameterSet => "unsupported parameter set",
            Error::InvalidSignature => "invalid signature",
            Error::LevelMismatch => "HSS level mismatch",
            Error::BufferTooSmall => "buffer too small",
            Error::NotCompiledIn => "scheme not compiled in",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}
