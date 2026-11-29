//! Streaming access to a signature that does not fit in RAM.
//!
//! An LMS signature is between 1.2 KB and 9.3 KB depending on the parameter
//! set. A Cortex-M0+ with 8 KB of RAM cannot spare that, and an ATmega328 with
//! 2 KB cannot hold even the smallest one. So the verifier never takes the
//! signature as a slice it can index freely — it takes a cursor and pulls the
//! bytes it needs, in order, in pieces of at most 32 bytes.
//!
//! That is possible because RFC 8554's wire format happens to be in exactly the
//! order verification consumes it:
//!
//! ```text
//!   q            u32   leaf index          \
//!   lmots_type   u32   one-time typecode    |  LM-OTS signature,
//!   C            n     randomizer           |  read once, front to back
//!   y[0..p]      n*p   Winternitz chains   /
//!   lms_type     u32   tree typecode
//!   path[0..h]   m*h   Merkle siblings        read once, bottom to top
//! ```
//!
//! Nothing later is needed before something earlier, nothing is read twice, and
//! the largest single field is `n = 32` bytes. A verifier built on this trait
//! therefore needs RAM proportional to the *hash size*, not to the signature
//! size, and the signature can stay in external flash, on a bus, or behind a
//! `#[link_section]` in internal flash the whole time.
//!
//! ## Implementing the trait
//!
//! Two obligations, both of which the verifier relies on for correctness:
//!
//! 1. [`SignatureReader::len`] is the *exact* length of the signature blob, not
//!    an upper bound and not the size of the medium holding it. The verifier
//!    compares it against the one length the public key's parameter set allows
//!    and refuses to read anything if they disagree — that single comparison is
//!    what makes every later read in-bounds without a second check, and what
//!    rejects a truncated or padded download.
//! 2. [`SignatureReader::read_exact`] either fills the whole output buffer and
//!    advances the cursor by that much, or fails. A short read is a failure, not
//!    a partial success.
//!
//! A reader that cannot satisfy a read — a flash page that will not respond, a
//! blob shorter than it claimed — returns [`Error::BadEncoding`]. There is no
//! separate "I/O error" variant on purpose: from the verifier's position those
//! are the same event (the bytes that were promised are not there), and a
//! caller deciding whether to boot must treat every error identically anyway.

use crate::conv::take;
use crate::Error;

/// A forward-only cursor over the bytes of one signature.
///
/// See the [module docs](self) for the contract an implementation must meet.
pub trait SignatureReader {
    /// Exact total length of the signature blob, in bytes.
    ///
    /// Must not change between calls, and must not depend on how much has been
    /// read so far.
    fn len(&self) -> usize;

    /// Whether the blob is empty. An empty blob is never a valid signature.
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fill `out` from the current position and advance by `out.len()`.
    ///
    /// # Errors
    ///
    /// [`Error::BadEncoding`] if the requested bytes are not available, for any
    /// reason. Partial fills are failures: on an error the caller must assume
    /// both `out` and the cursor position are unusable.
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), Error>;

    /// Read RFC 8554's `u32str` — a big-endian `u32` — and advance four bytes.
    ///
    /// Provided rather than required: every typecode and index in the format is
    /// this shape, and no implementation can do it better than reading four
    /// bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::read_exact`].
    fn read_u32(&mut self) -> Result<u32, Error> {
        let mut buf = [0u8; 4];
        self.read_exact(&mut buf)?;
        Ok(u32::from_be_bytes(buf))
    }
}

/// A [`SignatureReader`] over a signature that is already in memory.
///
/// For hosts, tests, and the convenience entry points in this module — not for
/// the small-RAM case this trait exists to serve. If a signature is already in
/// a contiguous buffer, the memory has been spent; streaming it saves nothing.
///
/// It is also the reference implementation of the trait contract: a reader for
/// a real storage medium should behave exactly like this one.
#[derive(Debug, Clone)]
pub struct SliceReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> SliceReader<'a> {
    /// Wrap a buffer. The cursor starts at the first byte.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// How many bytes have been read so far.
    ///
    /// Exposed for tests that assert the verifier consumed the signature
    /// exactly once and completely.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }
}

impl SignatureReader for SliceReader<'_> {
    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let wanted = out.len();
        let source = take(self.bytes, self.position, wanted)?;
        // Lengths are equal by construction: `take` returned exactly `wanted`
        // bytes. Routed through `copy_exact` anyway so this file contains no
        // call that could panic on a length mismatch.
        super::scratch::copy_exact(out, source)?;
        self.position = self
            .position
            .checked_add(wanted)
            .ok_or(Error::BadEncoding)?;
        Ok(())
    }
}
