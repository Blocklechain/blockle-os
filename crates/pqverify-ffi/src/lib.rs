//! # pqverify-ffi — the C ABI for [`pqverify`]
//!
//! The embedded world is C and is going to stay C. A verifier that can only be
//! called from Rust is a verifier most firmware cannot use, so this crate is
//! the whole library as far as a vendor's bootloader is concerned: an archive
//! (`libpqverify.a`) and a header (`include/pqverify.h`), neither of which
//! requires a Rust toolchain to consume.
//!
//! ## What a C caller gets
//!
//! | Area | Functions |
//! |---|---|
//! | handshake | [`pqverify_init`], [`pqverify_abi_version`], [`pqverify_has_mldsa`], [`pqverify_selftest`] |
//! | one-shot verify | [`pqverify_lms_verify`], [`pqverify_hss_verify`], [`pqverify_mldsa44_verify`], [`pqverify_mldsa44_verify_ctx`] |
//! | streaming verify | [`pqverify_lms_verify_streaming`], [`pqverify_hss_verify_streaming`] |
//! | sizes, before you have the data | [`pqverify_lms_public_key_len`], [`pqverify_lms_signature_len`], [`pqverify_hss_levels`], [`pqverify_stream_scratch_min`] |
//! | diagnostics | [`pqverify_strerror`] |
//!
//! ## Contract
//!
//! * Every function returns `0` ([`PqvStatus::PqvOk`]) on success and a
//!   negative status on failure. There is no errno, no out-parameter for
//!   errors, and no partial success.
//! * A null pointer with a non-zero length is [`PqvStatus::PqvNullPointer`],
//!   not a crash. A null pointer with a zero length is an empty slice.
//! * Nothing is allocated. There is no `malloc`, no static scratch pool, and no
//!   context object to leak. Where the implementation needs working memory for
//!   the message, the caller passes it in — see [the scratch
//!   section](#the-scratch-buffer-interface).
//! * No pointer the caller passes in is retained past the call.
//! * No global or thread-local state is written, by any function, ever. The
//!   entry points are reentrant and safe to call before RAM is fully set up,
//!   from an interrupt, or from several cores at once.
//! * No Rust type crosses the boundary. Every parameter and return value is a
//!   C integer, a C pointer, a C function pointer, or a `#[repr(C)]` struct of
//!   those.
//!
//! ## Doc comments in this file are also a C header
//!
//! Every doc comment on a `#[no_mangle]` item, an exported constant, or an
//! exported type is copied verbatim into `include/pqverify.h` by cbindgen. So
//! those comments are written for a C reader: plain ASCII, C names rather than
//! Rust paths, and no intra-doc links, because `[`pqverify_init`]` renders as
//! noise in a header. The module-level prose you are reading now does not reach
//! the header and is free to be Rust-flavoured.
//!
//! ## No panic reaches C
//!
//! A Rust panic unwinding into a C frame is undefined behaviour, so this is
//! load-bearing rather than tidy. Four independent things stop it:
//!
//! 1. **The core cannot panic.** [`pqverify`] denies `clippy::unwrap_used`,
//!    `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`,
//!    `unreachable`, `todo` and `unimplemented` as errors, so a panicking
//!    construct in the LMS/HSS path is a build failure. Every fallible step
//!    returns [`pqverify::Error`], and this shim turns that into a status code.
//! 2. **The profile aborts.** The workspace sets `panic = "abort"` for both
//!    `release` and `dev`, and the three bare-metal targets are
//!    abort-by-default anyway. The `compile_error!` below turns a
//!    misconfiguration into a build failure rather than a runtime surprise, on
//!    the targets where it would matter.
//! 3. **`extern "C"` aborts on unwind.** A panic that reaches an `extern "C"`
//!    boundary aborts the process rather than continuing into the caller
//!    (RFC 2945, stable since Rust 1.71). So even with `panic = "unwind"` the
//!    outcome is a defined abort, not undefined behaviour.
//! 4. **Hosted builds also catch.** On a hosted target, where an abort in a
//!    test harness is merely annoying rather than a bricked device, each entry
//!    point runs inside [`catch_unwind`](std::panic::catch_unwind) and reports
//!    [`PqvStatus::PqvInternal`]. That is a diagnostic aid, not the mechanism —
//!    with `panic = "abort"` it cannot catch anything, which is why it is the
//!    fourth item and not the first.
//!
//! One honest caveat, stated here because it is the only gap: the ML-DSA path
//! calls into `fips204`, a third-party crate that is not built under the lints
//! in (1). Lengths are checked in [`pqverify::mldsa`] before the call, which is
//! where a length-driven panic would come from, but this project cannot assert
//! the absence of panicking paths in code it did not write. The LMS/HSS path —
//! the one intended for microcontrollers — has no such dependency: `sha2` with
//! `default-features = false` is the only crate under it.
//!
//! ## The scratch-buffer interface
//!
//! The one-shot entry points need no scratch: they take a message that is
//! already addressable, and the verifier holds a couple of SHA-256 states on
//! the stack.
//!
//! The streaming entry points are different, and they are the ones real
//! firmware wants. A firmware image in SPI NOR flash is not memory-mapped: the
//! only way to read it is `read(address, destination, length)`. So the caller
//! supplies a reader of exactly that shape ([`PqvReadFn`]) plus a buffer for it
//! to fill, and the verifier hashes each filled chunk and moves on. The library
//! never decides how much RAM the device can spare — on a part with 8 KB of
//! SRAM, 64 bytes may be the right answer, and that is the caller's call to
//! make. Minimum [`PQV_STREAM_SCRATCH_MIN`]; the buffer is `uint8_t` data with
//! no alignment requirement; chunk boundaries do not affect the result.
//!
//! The ML-DSA entry points deliberately take no scratch. `fips204`'s
//! `try_from_bytes` takes the public key by value as a `[u8; 1312]`, so the
//! working memory is inside a dependency's stack frame and is not this API's to
//! hand out. Pretending otherwise with an ignored `void *scratch` parameter
//! would be worse than the asymmetry.
//!
//! ## `no_std` on the target, `std` on the host
//!
//! This shim is `no_std` for bare-metal targets and a plain `std` crate for
//! hosted ones. That is what the two artifacts require:
//!
//! * A `cdylib` is a fully linked shared library. It has to resolve `memcpy`,
//!   `rust_eh_personality`, and the platform's dynamic-loader stub, none of
//!   which a freestanding crate provides — a `no_std` `cdylib` fails at link
//!   time on macOS and Linux alike. The fix is not to vendor a libc shim into a
//!   verifier; it is to notice that a `.dylib`/`.so` is a host artifact, and
//!   hosts have a libc.
//! * A `staticlib` is an archive. Undefined symbols are fine, because whoever
//!   links the final image resolves them. That is the artifact firmware uses,
//!   and on firmware targets this crate is `no_std` with the panic handler at
//!   the bottom of this file.
//!
//! None of this reaches [`pqverify`] itself, which is unconditionally `no_std`
//! with no `alloc` on every target including the host. The verifier is the same
//! code everywhere; only this shim's link requirements differ.

#![cfg_attr(target_os = "none", no_std)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]
#![warn(clippy::pedantic)]
#![allow(
    // Every status variant is prefixed `Pqv` on purpose: cbindgen renames them
    // to SCREAMING_SNAKE_CASE, so `PqvBadEncoding` is what produces the
    // `PQV_BAD_ENCODING` a C caller expects. Dropping the prefix for Rust's
    // benefit would give C bare `BAD_ENCODING` in the global namespace.
    clippy::enum_variant_names,
    // The module docs name parts and products — Cortex-M0+, SPI NOR,
    // BlockleOS — which clippy reads as unbackticked identifiers.
    clippy::doc_markdown
)]

mod selftest;
mod stream;

#[cfg(test)]
mod tests;

use core::ffi::{c_char, c_int, c_void};

use pqverify::{fi, hss, lms, mldsa, Error};

pub use stream::PqvReadFn;

// ---------------------------------------------------------------------------
// Build-time assertions
// ---------------------------------------------------------------------------

// `panic = "abort"` is part of this crate's safety story, so a build that loses
// it is a build that must fail.
//
// Scoped to `target_os = "none"` for two reasons. The bare-metal targets are
// where an unwinder genuinely does not exist, and the hosted build is exactly
// the configuration — `cargo test` — in which cargo forces `panic = "unwind"`
// regardless of the profile, because the test harness needs it.
#[cfg(all(target_os = "none", not(panic = "abort")))]
compile_error!(
    "pqverify-ffi must be built with panic = \"abort\" on bare-metal targets. \
     A Rust unwind reaching a C frame is undefined behaviour, and a bootloader \
     has no unwinder and nowhere to unwind to. Set panic = \"abort\" in the \
     profile (the BlockleOS workspace does this for both release and dev)."
);

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// ABI version. Bump on any change to a function signature, a struct layout,
/// or the meaning of a return code.
///
/// Pass the value you compiled against to pqverify_init(). That is cheaper
/// than discovering a header/library mismatch as a garbled argument list.
///
///   version 1  initial shape. Never released; the streaming entry point was a
///              declaration with nothing behind it.
///   version 2  streaming implemented. The chunk source changed from "return a
///              pointer that stays valid until the next call" to "fill the
///              buffer I gave you", because non-memory-mapped flash cannot
///              honour the former. pqverify_init() and the scratch parameters
///              were added.
pub const PQVERIFY_ABI_VERSION: u32 = 2;

/// Set in pqv_init_params.flags to run the known-answer self-test during
/// initialisation. Equivalent to calling pqverify_selftest() yourself.
pub const PQV_INIT_FLAG_SELFTEST: u32 = 1;

/// Length of a bare LMS public key, the same for every parameter set in the
/// RFC 8554 registry: uint32 lms_type, uint32 lmots_type, I[16], T[1][32].
pub const PQV_LMS_PUBLIC_KEY_LEN: usize = 56;

/// Length of an HSS public key: uint32 levels followed by an LMS public key.
pub const PQV_HSS_PUBLIC_KEY_LEN: usize = 60;

/// Length of the LMS key identifier I (RFC 8554 section 5.3).
pub const PQV_LMS_KEY_ID_LEN: usize = 16;

/// Maximum number of HSS tree levels (RFC 8554 section 6).
pub const PQV_HSS_MAX_LEVELS: u32 = 8;

/// ML-DSA-44 public key length in bytes (FIPS 204).
pub const PQV_MLDSA44_PUBLIC_KEY_LEN: usize = 1312;

/// ML-DSA-44 signature length in bytes (FIPS 204).
pub const PQV_MLDSA44_SIGNATURE_LEN: usize = 2420;

// Written as literals rather than as `mldsa::ML_DSA_44_*_LEN` because cbindgen
// reads this file's tokens and cannot evaluate a constant from another crate —
// an aliased constant would land in the header as a bare identifier no C caller
// can resolve. Drift becomes a compile error instead.
const _: () = {
    assert!(PQV_LMS_PUBLIC_KEY_LEN + 4 == PQV_HSS_PUBLIC_KEY_LEN);
    assert!(PQV_MLDSA44_PUBLIC_KEY_LEN == mldsa::ML_DSA_44_PUBLIC_KEY_LEN);
    assert!(PQV_MLDSA44_SIGNATURE_LEN == mldsa::ML_DSA_44_SIGNATURE_LEN);
    assert!(PQV_HSS_MAX_LEVELS == hss::MAX_LEVELS);
    assert!(PQV_LMS_KEY_ID_LEN == lms::KEY_ID_LEN);
};

/// Smallest streaming scratch buffer the library accepts, in bytes.
///
/// Deliberately tiny. A 32-byte chunk buffer is slower than a 4 KB one, since
/// the reader is called 128 times more often, but it is what lets this run on a
/// part with kilobytes rather than tens of kilobytes of RAM. Where the RAM
/// exists, 256 to 4096 bytes is the sensible range. Any size at or above the
/// minimum gives the same answer.
pub const PQV_STREAM_SCRATCH_MIN: usize = 32;

// ---------------------------------------------------------------------------
// Status codes
// ---------------------------------------------------------------------------

/// Status codes. 0 is success; every failure is negative.
///
/// Codes are append-only: a value, once assigned, keeps its meaning across ABI
/// versions, because field devices report these numbers and the people reading
/// the reports keep old notes.
///
/// Only PQV_OK means "proceed". A caller deciding whether to boot an image
/// should treat every other value identically, and should log the specific one.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqvStatus {
    /// The signature is valid for this message under this public key.
    PqvOk = 0,
    /// Malformed input: a buffer truncated, over-long, or not the shape its own
    /// declared parameters require. Nothing cryptographic was attempted.
    PqvBadEncoding = -1,
    /// A well-formed typecode naming a parameter set this build does not
    /// support. Distinct from PQV_BAD_ENCODING because it is what a field
    /// device reports when it meets firmware signed under a newer scheme: an
    /// operational problem, not a corrupt download.
    PqvUnsupportedParameterSet = -2,
    /// The signature is not valid. Reject the image.
    PqvInvalidSignature = -3,
    /// An HSS public key and signature disagree about the number of tree
    /// levels.
    PqvLevelMismatch = -4,
    /// A caller-supplied buffer was too small, including a streaming scratch
    /// buffer below PQV_STREAM_SCRATCH_MIN.
    PqvBufferTooSmall = -5,
    /// The scheme was not compiled into this build. Call pqverify_has_mldsa()
    /// at startup rather than inferring support from a failed verification.
    PqvNotCompiledIn = -6,
    /// A NULL pointer was passed with a non-zero length, or a required
    /// out-parameter was NULL.
    PqvNullPointer = -7,
    /// The abi_version the caller passed to pqverify_init() is not the one this
    /// library was built with, or flags had an unknown bit set.
    PqvAbiMismatch = -8,
    /// The caller's read callback reported failure, or broke its contract by
    /// claiming to have written more bytes than the buffer holds. This is an
    /// I/O failure, not a verdict: nothing is known about the signature.
    PqvReaderFailed = -9,
    /// An internal invariant broke. Should never be observed; if it is, it is a
    /// bug in this library and not a condition for a caller to handle.
    PqvInternal = -10,
}

impl From<Error> for PqvStatus {
    // The wildcard arm duplicates the `BadEncoding` body, which clippy reads as
    // a redundant arm. It is not: the named arm is a mapping, and the wildcard
    // is the policy for a variant that does not exist yet. Collapsing them
    // would lose the comment that says why, and the next variant added to
    // `Error` would silently inherit it without anyone deciding.
    #[allow(clippy::match_same_arms)]
    fn from(error: Error) -> Self {
        match error {
            Error::BadEncoding => PqvStatus::PqvBadEncoding,
            Error::UnsupportedParameterSet => PqvStatus::PqvUnsupportedParameterSet,
            Error::InvalidSignature => PqvStatus::PqvInvalidSignature,
            Error::LevelMismatch => PqvStatus::PqvLevelMismatch,
            Error::BufferTooSmall => PqvStatus::PqvBufferTooSmall,
            Error::NotCompiledIn => PqvStatus::PqvNotCompiledIn,
            // `Error` is #[non_exhaustive]. An unmapped variant must become a
            // failure, never a success — a verifier that defaults to "valid"
            // when it meets something new is not a verifier.
            _ => PqvStatus::PqvBadEncoding,
        }
    }
}

impl PqvStatus {
    /// The wire value, as C sees it.
    //
    // `as` on a fieldless `#[repr(i32)]` enum whose discriminants are all
    // written out above: this reads a value that is already an i32 and cannot
    // truncate. Stable Rust has no non-cast way to read a discriminant.
    #[allow(clippy::as_conversions)]
    #[must_use]
    pub const fn code(self) -> c_int {
        self as c_int
    }
}

/// Turn a core verification result into a C status code.
fn status(result: Result<(), Error>) -> c_int {
    match result {
        Ok(()) => PqvStatus::PqvOk.code(),
        Err(error) => PqvStatus::from(error).code(),
    }
}

// ---------------------------------------------------------------------------
// Panic containment
// ---------------------------------------------------------------------------

/// Run an entry point's body.
///
/// On bare metal this is a direct call: there is no unwinder, `panic = "abort"`
/// is asserted at compile time above, and the core is lint-proven not to panic.
#[cfg(target_os = "none")]
fn guard<F: FnOnce() -> c_int>(body: F) -> c_int {
    body()
}

/// Run an entry point's body, converting a panic into
/// [`PqvStatus::PqvInternal`].
///
/// Hosted builds only, and a diagnostic rather than a safety mechanism: under
/// `panic = "abort"` — which is what the shipped profiles use — this catches
/// nothing, because there is nothing to catch. It earns its place in `cargo
/// test`, where cargo forces the profile to `unwind` and a bug in a dependency
/// should show up as a failing assertion rather than as a dead harness.
///
/// `AssertUnwindSafe` is sound here for a structural reason, not a hopeful one:
/// these entry points hold no state across the boundary. There is no global, no
/// buffer owned by this crate, and no `&mut` to anything that outlives the
/// call, so there is no object an unwind could leave half-updated for a later
/// call to observe.
#[cfg(not(target_os = "none"))]
fn guard<F: FnOnce() -> c_int>(body: F) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(code) => code,
        Err(_) => PqvStatus::PqvInternal.code(),
    }
}

/// Build a slice from a C pointer and length.
///
/// # Safety
///
/// `ptr` must either be null (in which case `len` must be zero) or point to
/// `len` initialised, readable bytes that stay valid for the call.
unsafe fn slice_from<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], PqvStatus> {
    if ptr.is_null() {
        if len == 0 {
            return Ok(&[]);
        }
        return Err(PqvStatus::PqvNullPointer);
    }
    Ok(core::slice::from_raw_parts(ptr, len))
}

/// The three-slice unpack every one-shot verify entry point starts with.
///
/// # Safety
///
/// Each pointer/length pair must satisfy [`slice_from`].
#[allow(clippy::type_complexity)]
unsafe fn triple<'a>(
    key: *const u8,
    key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> Result<(&'a [u8], &'a [u8], &'a [u8]), PqvStatus> {
    Ok((
        slice_from(key, key_len)?,
        slice_from(message, message_len)?,
        slice_from(signature, signature_len)?,
    ))
}

// ---------------------------------------------------------------------------
// Handshake and introspection
// ---------------------------------------------------------------------------

/// What a caller passes to pqverify_init().
///
/// Extending this struct is an ABI break: bump PQVERIFY_ABI_VERSION, and the
/// version check will catch callers compiled against the old layout. That is
/// the whole reason the version is the first field.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PqvInitParams {
    /// The value of PQVERIFY_ABI_VERSION the caller compiled against.
    pub abi_version: u32,
    /// Bitwise OR of the PQV_INIT_FLAG_* constants, or 0. An unknown bit
    /// returns PQV_ABI_MISMATCH rather than being ignored: silently dropping a
    /// flag means silently skipping whatever the caller asked for.
    pub flags: u32,
}

/// Check that caller and library agree, and optionally run the self-test.
///
/// THIS LIBRARY NEEDS NO INITIALISATION. It holds no state, so there is nothing
/// to set up and nothing to tear down, and every other entry point works
/// whether or not this was called. pqverify_init() exists so that a mismatch
/// between the header a vendor compiled against and the archive they linked is
/// a clean status code at boot, instead of a garbled argument list at the first
/// verification.
///
/// Pass NULL for params to mean "defaults": the library's own ABI version and
/// no flags, which always succeeds. That is the right call for a caller who
/// only wants a liveness check.
///
/// Returns PQV_ABI_MISMATCH on a version or flag disagreement, PQV_OK
/// otherwise, or whatever the requested self-test returned.
///
/// # Safety
///
/// params must be NULL or point to a readable pqv_init_params.
#[no_mangle]
pub unsafe extern "C" fn pqverify_init(params: *const PqvInitParams) -> c_int {
    guard(|| {
        let requested = if params.is_null() {
            PqvInitParams {
                abi_version: PQVERIFY_ABI_VERSION,
                flags: 0,
            }
        } else {
            params.read()
        };

        if requested.abi_version != PQVERIFY_ABI_VERSION {
            return PqvStatus::PqvAbiMismatch.code();
        }
        let known_flags = PQV_INIT_FLAG_SELFTEST;
        if requested.flags & !known_flags != 0 {
            return PqvStatus::PqvAbiMismatch.code();
        }
        if requested.flags & PQV_INIT_FLAG_SELFTEST != 0 {
            return selftest::run();
        }
        PqvStatus::PqvOk.code()
    })
}

/// The ABI version this library was built with. Compare against
/// PQVERIFY_ABI_VERSION from the header.
#[no_mangle]
pub extern "C" fn pqverify_abi_version() -> u32 {
    PQVERIFY_ABI_VERSION
}

/// A static, NUL-terminated, ASCII description of a status code. Never NULL.
///
/// For logging from a bootloader that has a serial port. The strings live in
/// .rodata, are never freed, and must not be modified.
#[no_mangle]
pub extern "C" fn pqverify_strerror(code: c_int) -> *const c_char {
    let text: &'static str = match code {
        0 => "ok\0",
        -1 => "malformed encoding\0",
        -2 => "unsupported parameter set\0",
        -3 => "invalid signature\0",
        -4 => "HSS level mismatch\0",
        -5 => "buffer too small\0",
        -6 => "scheme not compiled in\0",
        -7 => "null pointer\0",
        -8 => "ABI version mismatch\0",
        -9 => "message reader failed\0",
        -10 => "internal error\0",
        _ => "unknown status\0",
    };
    text.as_ptr().cast::<c_char>()
}

/// Whether this build can verify ML-DSA-44. Returns 1 or 0.
///
/// Check this at startup. A device that cannot check ML-DSA should say so while
/// someone is watching, not reject a firmware image in the field with an error
/// that looks like tampering.
#[no_mangle]
pub extern "C" fn pqverify_has_mldsa() -> c_int {
    c_int::from(mldsa::is_available())
}

/// The smallest streaming scratch buffer this build accepts, in bytes.
///
/// The same value as PQV_STREAM_SCRATCH_MIN, available to code that has the
/// archive but not the header.
#[no_mangle]
pub extern "C" fn pqverify_stream_scratch_min() -> usize {
    PQV_STREAM_SCRATCH_MIN
}

/// Run a known-answer self-test: verify a signature whose answer is known,
/// through the same code path a real verification takes.
///
/// Available only in a build with the `selftest` Cargo feature, which compiles
/// in the RFC 8554 Appendix F Test Case 1 vector (2866 bytes of .rodata).
/// Without it this returns PQV_NOT_COMPILED_IN, which is deliberately a
/// different answer from a failing self-test.
///
/// This is a power-on health check for the code path, in the FIPS 140 sense: it
/// catches a corrupted flash image, a mis-linked archive, or a SHA-256 backend
/// that is not the one that was tested. It is NOT evidence that the
/// implementation is correct. That comes from the full RFC 8554 vector suite in
/// the core crate's tests, which runs in CI rather than on the device.
#[no_mangle]
pub extern "C" fn pqverify_selftest() -> c_int {
    guard(selftest::run)
}

// ---------------------------------------------------------------------------
// Sizes
// ---------------------------------------------------------------------------

/// Write the length of the LMS public key at the front of `bytes` into *out.
///
/// For walking an HSS signature, where keys and signatures are concatenated
/// with no length prefixes, so the only way to find the next field is to read
/// this one's typecodes. Trailing bytes are permitted: this is a length probe,
/// not a whole-buffer validation.
///
/// # Safety
///
/// `bytes` must be NULL with a zero length, or point to that many readable
/// bytes for the call. `out` must point to a writable size_t.
#[no_mangle]
pub unsafe extern "C" fn pqverify_lms_public_key_len(
    bytes: *const u8,
    bytes_len: usize,
    out: *mut usize,
) -> c_int {
    guard(|| {
        if out.is_null() {
            return PqvStatus::PqvNullPointer.code();
        }
        let slice = match slice_from(bytes, bytes_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        match lms::public_key_len(slice) {
            Ok(len) => {
                out.write(len);
                PqvStatus::PqvOk.code()
            }
            Err(error) => PqvStatus::from(error).code(),
        }
    })
}

/// Write the one signature length valid under this LMS public key into *out.
///
/// Lets a caller size a flash read, or reject an over-long download, before it
/// has the signature in hand. An LMS signature length is a function of the
/// key's parameter set alone: there is no range of acceptable lengths, and a
/// signature of any other length is malformed.
///
/// # Safety
///
/// As pqverify_lms_public_key_len().
#[no_mangle]
pub unsafe extern "C" fn pqverify_lms_signature_len(
    public_key: *const u8,
    public_key_len: usize,
    out: *mut usize,
) -> c_int {
    guard(|| {
        if out.is_null() {
            return PqvStatus::PqvNullPointer.code();
        }
        let key_bytes = match slice_from(public_key, public_key_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        match lms::PublicKey::parse(key_bytes) {
            Ok(parsed) => {
                out.write(parsed.signature_len());
                PqvStatus::PqvOk.code()
            }
            Err(error) => PqvStatus::from(error).code(),
        }
    })
}

/// Write the number of tree levels an HSS public key declares into *out.
///
/// A value of 1 means the key is a plain LMS key with a four-byte prefix, which
/// is the normal issuance for a constrained device.
///
/// # Safety
///
/// `public_key` must be NULL with a zero length, or point to that many readable
/// bytes for the call. `out` must point to a writable uint32_t.
#[no_mangle]
pub unsafe extern "C" fn pqverify_hss_levels(
    public_key: *const u8,
    public_key_len: usize,
    out: *mut u32,
) -> c_int {
    guard(|| {
        if out.is_null() {
            return PqvStatus::PqvNullPointer.code();
        }
        let key_bytes = match slice_from(public_key, public_key_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        match hss::levels(key_bytes) {
            Ok(levels) => {
                out.write(levels);
                PqvStatus::PqvOk.code()
            }
            Err(error) => PqvStatus::from(error).code(),
        }
    })
}

// ---------------------------------------------------------------------------
// One-shot verification
// ---------------------------------------------------------------------------

/// Verify an LMS signature (RFC 8554 section 5) over a message already in
/// memory.
///
/// public_key is a bare PQV_LMS_PUBLIC_KEY_LEN-byte LMS public key, NOT an HSS
/// key with a level prefix. Use pqverify_hss_verify() for that.
///
/// Returns PQV_OK only if the signature is valid. Every other return value
/// means do not proceed.
///
/// # Safety
///
/// Each pointer must be NULL with a zero length, or point to that many readable
/// bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn pqverify_lms_verify(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        let (key_bytes, message_bytes, signature_bytes) = match triple(
            public_key,
            public_key_len,
            message,
            message_len,
            signature,
            signature_len,
        ) {
            Ok(parts) => parts,
            Err(code) => return code.code(),
        };
        match lms::PublicKey::parse(key_bytes) {
            // THE C PATH GOES THROUGH THE HARDENED VERIFIER, NOT `lms::verify`.
            //
            // This used to call `lms::verify` directly, which meant none of the
            // fault-injection hardening in `pqverify::fi` was reachable from the
            // C ABI — and the C ABI is the whole library as far as a vendor's
            // bootloader is concerned. Shipping the mitigations in Rust while the
            // only interface anyone integrates skips them is worse than not
            // having them, because the datasheet claims protection the product
            // does not apply.
            //
            // `verify_lms_redundant_checked` verifies twice through independent
            // comparison paths and collapses the redundant verdict with
            // `to_result`, so a reject AND a detected fault are both `Err`. There
            // is no shape of this call that fails open, which is the property a
            // boot decision needs.
            //
            // `NoEntropy` disables only the timing jitter — the redundant
            // verification and the fail-closed verdict still apply. Jitter needs
            // a caller-supplied entropy source, and inventing one here would be
            // security theatre; a future entry point can accept a callback.
            Ok(parsed) => status(fi::verify_lms_redundant_checked(
                &parsed,
                message_bytes,
                signature_bytes,
                &mut fi::NoEntropy,
            )),
            Err(error) => PqvStatus::from(error).code(),
        }
    })
}

/// Verify an HSS signature (RFC 8554 section 6) over a message already in
/// memory.
///
/// public_key is a big-endian uint32 level count followed by an LMS public key,
/// so PQV_HSS_PUBLIC_KEY_LEN bytes.
///
/// # Safety
///
/// As pqverify_lms_verify().
#[no_mangle]
pub unsafe extern "C" fn pqverify_hss_verify(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        let (key_bytes, message_bytes, signature_bytes) = match triple(
            public_key,
            public_key_len,
            message,
            message_len,
            signature,
            signature_len,
        ) {
            Ok(parts) => parts,
            Err(code) => return code.code(),
        };
        status(hss::verify(key_bytes, message_bytes, signature_bytes))
    })
}

/// Verify an ML-DSA-44 signature (FIPS 204) with an empty context string.
///
/// The empty context is the "pure" variant of FIPS 204 section 5.2, which is
/// what the Blockle chain uses. pqverify_mldsa44_verify_ctx() takes an explicit
/// context.
///
/// Returns PQV_NOT_COMPILED_IN unless this library was built with the `mldsa`
/// Cargo feature. ML-DSA needs a 1312-byte public key, a 2420-byte signature
/// and several kilobytes of working stack, so it is off by default and is not
/// the scheme for a part with 8 KB of SRAM. Use LMS there.
///
/// Unlike the LMS C path (pqverify_lms_verify), this ML-DSA path performs no
/// redundant double-verification fault mitigation. ML-DSA's target is the
/// kernel tier (x86-64, ample RAM), not the glitch-exposed microcontroller the
/// LMS redundant path in fi.rs was written for.
///
/// # Safety
///
/// As pqverify_lms_verify().
#[no_mangle]
pub unsafe extern "C" fn pqverify_mldsa44_verify(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    pqverify_mldsa44_verify_ctx(
        public_key,
        public_key_len,
        message,
        message_len,
        signature,
        signature_len,
        core::ptr::null(),
        0,
    )
}

/// Verify an ML-DSA-44 signature with an explicit FIPS 204 context string.
///
/// context may be NULL with a zero length, which is identical to
/// pqverify_mldsa44_verify(). FIPS 204 encodes the context length in one byte,
/// so a context longer than 255 bytes returns PQV_BAD_ENCODING.
///
/// # Safety
///
/// As pqverify_lms_verify(), and context likewise.
#[no_mangle]
pub unsafe extern "C" fn pqverify_mldsa44_verify_ctx(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
    context: *const u8,
    context_len: usize,
) -> c_int {
    guard(|| {
        let (key_bytes, message_bytes, signature_bytes) = match triple(
            public_key,
            public_key_len,
            message,
            message_len,
            signature,
            signature_len,
        ) {
            Ok(parts) => parts,
            Err(code) => return code.code(),
        };
        let context_bytes = match slice_from(context, context_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        // FIPS 204 section 5.2 encodes the context length in one byte. Reject
        // an over-long one here, so the answer is "malformed input" rather than
        // whatever a dependency chooses to do with it.
        if context_bytes.len() > 255 {
            return PqvStatus::PqvBadEncoding.code();
        }
        status(mldsa::verify_ml_dsa_44_with_context(
            key_bytes,
            message_bytes,
            signature_bytes,
            context_bytes,
        ))
    })
}

// ---------------------------------------------------------------------------
// Streaming verification — the scratch-buffer interface
// ---------------------------------------------------------------------------
//
// The `read` parameter is written as an inline `Option<unsafe extern "C"
// fn(..)>` rather than as `Option<PqvReadFn>` because cbindgen 0.29 only
// recognises the nullable-function-pointer pattern when the function type is
// spelled out at the use site. Through the alias it emits an opaque struct
// passed by value, which is not an ABI a C caller could call. The alias is
// still exported for documentation and for Rust callers; see stream.rs.

/// Verify an LMS signature over a message delivered through a read callback.
///
/// This is the entry point for a firmware image larger than RAM, or one in
/// flash the core cannot address. `read` is called repeatedly to fill
/// `scratch`; each filled chunk is hashed and discarded. The image is read
/// exactly once, in order. Where the chunk boundaries fall does not change the
/// result, so they are free to follow the storage geometry.
///
/// The read callback has the shape of a flash driver:
///
///     int read(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len);
///
/// Write up to dst_cap bytes to dst, store the count in *out_len, and return 0
/// to continue. Report *out_len == 0 for end of message; a short but non-zero
/// chunk is a short chunk, not the end, which suits a driver whose reads stop
/// at page boundaries. Return any non-zero value to abort: the verification
/// then fails with PQV_READER_FAILED and the value itself is not interpreted,
/// so a negative errno is fine.
///
/// `scratch` must be at least PQV_STREAM_SCRATCH_MIN bytes. It has no alignment
/// requirement. Its contents on return are unspecified: it holds the tail of
/// the image, which is not secret, but nothing should be read out of it.
///
/// Errors specific to this path: PQV_BUFFER_TOO_SMALL for a scratch buffer
/// under the minimum, PQV_NULL_POINTER for a NULL `read` or `scratch`, and
/// PQV_READER_FAILED if the callback reported failure or claimed to have
/// written more than it was given. A reader failure takes precedence over the
/// cryptographic verdict, because a truncated read makes the signature look
/// invalid and that would send someone hunting a tampered image instead of a
/// failing flash part.
///
/// # Safety
///
/// `read` must be a valid function pointer honouring the contract above.
/// `context` is passed back to it unchanged and is never dereferenced here.
/// `scratch` must point to `scratch_len` writable bytes for the call. The key
/// and signature pointers are as pqverify_lms_verify(). The callback must not
/// re-enter any pqverify_* function with the same scratch buffer.
#[no_mangle]
pub unsafe extern "C" fn pqverify_lms_verify_streaming(
    public_key: *const u8,
    public_key_len: usize,
    read: Option<
        unsafe extern "C" fn(
            context: *mut c_void,
            dst: *mut u8,
            dst_cap: usize,
            out_len: *mut usize,
        ) -> c_int,
    >,
    context: *mut c_void,
    scratch: *mut u8,
    scratch_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        let key_bytes = match slice_from(public_key, public_key_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        let signature_bytes = match slice_from(signature, signature_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        let parsed = match lms::PublicKey::parse(key_bytes) {
            Ok(parsed) => parsed,
            Err(error) => return PqvStatus::from(error).code(),
        };
        let mut source = match stream::ChunkSource::new(read, context, scratch, scratch_len) {
            Ok(source) => source,
            Err(code) => return code.code(),
        };
        let outcome = lms::verify_chunked(&parsed, &mut source, signature_bytes);
        source.finish(status(outcome))
    })
}

/// Verify an HSS signature over a message delivered through a read callback.
///
/// Only the bottom tree in an HSS chain signs the message, so the read callback
/// is driven exactly once no matter how many levels the key has. The
/// intermediate levels authenticate fixed 56-byte public keys that are already
/// inside the signature.
///
/// Callback contract, scratch requirements and error codes are identical to
/// pqverify_lms_verify_streaming().
///
/// # Safety
///
/// As pqverify_lms_verify_streaming().
#[no_mangle]
pub unsafe extern "C" fn pqverify_hss_verify_streaming(
    public_key: *const u8,
    public_key_len: usize,
    read: Option<
        unsafe extern "C" fn(
            context: *mut c_void,
            dst: *mut u8,
            dst_cap: usize,
            out_len: *mut usize,
        ) -> c_int,
    >,
    context: *mut c_void,
    scratch: *mut u8,
    scratch_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        let key_bytes = match slice_from(public_key, public_key_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        let signature_bytes = match slice_from(signature, signature_len) {
            Ok(slice) => slice,
            Err(code) => return code.code(),
        };
        let mut source = match stream::ChunkSource::new(read, context, scratch, scratch_len) {
            Ok(source) => source,
            Err(code) => return code.code(),
        };
        let outcome = hss::verify_chunked(key_bytes, &mut source, signature_bytes);
        source.finish(status(outcome))
    })
}

// ---------------------------------------------------------------------------
// Panic handler for the final link artifact
// ---------------------------------------------------------------------------

/// Panic handler for the bare-metal `staticlib`.
///
/// Deliberately does nothing but spin. The verifier core cannot reach this —
/// `pqverify` denies `unwrap`, `expect`, `panic!`, panicking indexing and
/// unchecked arithmetic — so reaching it means an invariant in the core broke.
/// Spinning leaves the watchdog to reset the part, which is the only correct
/// response in a bootloader: it must not continue, and it must not report
/// success. Formatting a message here would cost flash for a string nobody is
/// positioned to read.
#[cfg(all(target_os = "none", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
