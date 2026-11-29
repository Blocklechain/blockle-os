//! The chunk source behind the streaming entry points.
//!
//! This is the only place in the project that does non-trivial unsafe
//! reasoning, so the reasoning is written out rather than left to a reader's
//! goodwill.
//!
//! ## Why the reader fills a buffer instead of returning a pointer
//!
//! The obvious C callback shape is "give me a pointer to the next chunk". It is
//! also unimplementable on the hardware this library targets. A firmware image
//! on SPI NOR flash has no address in the CPU's space; the driver's only
//! operation is `read(address, destination, length)`. A reader that must return
//! a pointer would have to allocate the destination itself — which is the
//! allocation this project does not do — or point into a static buffer, which
//! reintroduces global state.
//!
//! So [`PqvReadFn`] takes a destination and a capacity and reports how much it
//! wrote. The destination is the caller's scratch buffer, passed through
//! unchanged. That makes the memory budget the caller's decision, which is the
//! whole point.
//!
//! ## The soundness argument
//!
//! [`ChunkSource`] implements `Iterator<Item = &'a [u8]>`, where `'a` is the
//! lifetime of the caller's scratch buffer. Each `next()` asks the C reader to
//! overwrite that buffer and then hands out a shared slice of it. Two shared
//! slices from different `next()` calls would therefore disagree about the
//! bytes, and the second `next()` writes through a raw pointer while the first
//! slice may notionally still be alive. That is only sound if the consumer has
//! dropped each chunk before asking for the next one.
//!
//! The consumer is `pqverify`, and it does:
//!
//! ```text
//! for chunk in message {
//!     message_hash.update(chunk);
//! }
//! ```
//!
//! — `crates/pqverify/src/lms/lmots.rs`, inside RFC 8554 Algorithm 4b step 3.
//! Each chunk is absorbed into a SHA-256 state and the reference dies at the
//! end of the loop body. Nothing is stored, and the message iterator is driven
//! from exactly that one place: `hss::verify_chunked` passes it down to
//! `lms::verify_chunked`, which passes it to `recompute_root`, which passes it
//! to `public_key_candidate`, which runs the loop above. No level of an HSS
//! chain touches it except the bottom one.
//!
//! This is a cross-crate invariant, which is the uncomfortable part: it is a
//! property of the callee, enforced by review rather than by the type system.
//! Three things keep it honest.
//!
//! * `ChunkSource` hands out at most one live slice at a time *by
//!   construction*: it overwrites the buffer in `next()`, immediately before
//!   returning the slice, so a retained chunk from an earlier call is the only
//!   way to get two.
//! * `src/tests.rs` detects a retained chunk empirically. It poisons the
//!   scratch buffer after every chunk the reader produces; if the core had kept
//!   a reference and hashed it later, the digest would differ and the official
//!   RFC 8554 vector would stop verifying. It verifies, in chunk sizes from 1
//!   byte to larger than the message.
//! * The proper fix is in the core, not here: a lending-iterator parameter
//!   (`&mut dyn FnMut(&mut dyn FnMut(&[u8]))`, or a `LendingIterator` once one
//!   is settled) would make the single-live-chunk rule a type-level fact. That
//!   is a change to a crate this module does not own, and it is recorded in
//!   `README.md` as the known rough edge rather than quietly worked around.
//!
//! Everything else here is ordinary pointer hygiene: null checks before any
//! dereference, a capacity check on what the reader claims to have written, and
//! a sticky error flag so a reader failure cannot be mistaken for the end of
//! the message.

use core::ffi::{c_int, c_void};
use core::marker::PhantomData;

use crate::{PqvStatus, PQV_STREAM_SCRATCH_MIN};

/// Fills `dst` with the next chunk of the message.
///
/// Called repeatedly until it reports zero bytes. The contract, which the
/// library relies on and does not police beyond the capacity check:
///
/// * Write up to `dst_cap` bytes to `dst` and store the count in `*out_len`.
/// * Return `0` to continue. Any other value aborts the verification with
///   [`PqvStatus::PqvReaderFailed`]; the value itself is not interpreted, so a
///   negative errno is fine.
/// * Report `*out_len == 0` to signal end of message. A short-but-nonzero chunk
///   is *not* end of message — it is a short chunk, and reading continues. That
///   suits a driver whose reads stop at page boundaries.
/// * Writing more than `dst_cap` bytes is a contract violation this library
///   cannot detect; claiming to have written more than `dst_cap` is detected and
///   reported as [`PqvStatus::PqvReaderFailed`].
///
/// The chunks are concatenated. Where the boundaries fall does not change the
/// result, so they are free to follow the storage geometry.
///
/// # Safety
///
/// The implementation must not call back into any `pqverify_*` function with
/// the same scratch buffer, and must treat `dst` as valid only for the duration
/// of the call.
pub type PqvReadFn = unsafe extern "C" fn(
    context: *mut c_void,
    dst: *mut u8,
    dst_cap: usize,
    out_len: *mut usize,
) -> c_int;

/// Drives a [`PqvReadFn`] into the caller's scratch buffer and yields the
/// filled chunks.
pub(crate) struct ChunkSource<'a> {
    read: PqvReadFn,
    context: *mut c_void,
    scratch: *mut u8,
    scratch_len: usize,
    /// Set once and never cleared. A reader failure must not be reported as a
    /// clean end of message, because "the flash read failed" and "the image
    /// ended" lead to opposite decisions.
    failure: Option<PqvStatus>,
    /// Set when the reader has signalled end of message, so a consumer that
    /// politely calls `next()` again gets `None` instead of another read.
    finished: bool,
    /// Ties the yielded slices to the scratch buffer's lifetime, so a
    /// `ChunkSource` cannot outlive the memory it hands out.
    scratch_lifetime: PhantomData<&'a mut [u8]>,
}

impl ChunkSource<'_> {
    /// Validate the reader and scratch buffer a C caller supplied.
    ///
    /// # Safety
    ///
    /// `scratch` must point to `scratch_len` writable bytes that stay valid for
    /// the lifetime parameter of the returned `ChunkSource`, and
    /// `read`/`context` must satisfy the [`PqvReadFn`] contract.
    pub(crate) unsafe fn new(
        read: Option<PqvReadFn>,
        context: *mut c_void,
        scratch: *mut u8,
        scratch_len: usize,
    ) -> Result<Self, PqvStatus> {
        let Some(read) = read else {
            return Err(PqvStatus::PqvNullPointer);
        };
        if scratch.is_null() {
            return Err(PqvStatus::PqvNullPointer);
        }
        if scratch_len < PQV_STREAM_SCRATCH_MIN {
            return Err(PqvStatus::PqvBufferTooSmall);
        }
        Ok(Self {
            read,
            context,
            scratch,
            scratch_len,
            failure: None,
            finished: false,
            scratch_lifetime: PhantomData,
        })
    }

    /// Fold a reader failure into the verifier's own verdict.
    ///
    /// Reader failure wins. If the flash read broke part-way through, the
    /// verifier hashed a truncated image and will have concluded
    /// "invalid signature" — which would send someone looking for a tampered
    /// image instead of a failing flash part. The I/O error is the true cause
    /// and is the one reported.
    pub(crate) fn finish(&self, verdict: c_int) -> c_int {
        match self.failure {
            Some(code) => code.code(),
            None => verdict,
        }
    }
}

impl<'a> Iterator for ChunkSource<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.finished || self.failure.is_some() {
            return None;
        }

        let mut produced: usize = 0;
        // SAFETY: `read` is a non-null function pointer checked in `new`.
        // `self.scratch` points to `self.scratch_len` writable bytes for `'a`
        // (the contract on `new`), and `&mut produced` is a valid `usize*`.
        let rc = unsafe {
            (self.read)(
                self.context,
                self.scratch,
                self.scratch_len,
                &raw mut produced,
            )
        };

        if rc != 0 {
            self.failure = Some(PqvStatus::PqvReaderFailed);
            return None;
        }
        if produced == 0 {
            self.finished = true;
            return None;
        }
        if produced > self.scratch_len {
            // The reader is lying about how much it wrote. Trusting it would
            // mean hashing past the end of the caller's buffer.
            self.failure = Some(PqvStatus::PqvReaderFailed);
            return None;
        }

        // SAFETY: `produced <= scratch_len` was just checked, so the range is
        // inside the caller's buffer, and the reader has initialised it. The
        // lifetime is `'a`, the scratch buffer's own lifetime, which is correct
        // for how long the memory lives.
        //
        // The aliasing argument — that no earlier chunk is still alive when the
        // next `read` overwrites this buffer — is the module-level comment, and
        // is checked empirically by `tests/streaming.rs`.
        Some(unsafe { core::slice::from_raw_parts(self.scratch, produced) })
    }
}
