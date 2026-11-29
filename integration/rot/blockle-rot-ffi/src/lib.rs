//! # blockle-rot-ffi — the C ABI for [`blockle_rot`]
//!
//! MCUboot is C. Zephyr is C. Every vendor's board support package is C. A
//! security-counter interface that can only be implemented in Rust is an
//! interface that reaches none of them, so this crate is the whole library as
//! far as a vendor's bootloader is concerned: an archive
//! (`libblockle_rot.a`) and a header (`include/blockle_rot.h`), neither of
//! which needs a Rust toolchain to consume.
//!
//! ## The ABI is two-way, and that is the point
//!
//! Unlike the verifier's C ABI, this one is not only called from C — it is also
//! **implemented** in C. A vendor's port fills in four function pointers over
//! their part's OTP controller (`brot_otp_ops`), hands them over in a
//! `brot_device`, and the fail-closed logic above runs against their silicon.
//! That is how a port gets to be twenty lines in the board support package
//! rather than a fork of a bootloader.
//!
//! | Direction | Mechanism |
//! |---|---|
//! | C implements, Rust calls | `brot_otp_ops` — read, program, is_locked, lock |
//! | C calls, Rust implements | everything else in the header |
//! | C supplies a verdict | `brot_verify_fn`, returning a `brot_verdict` and not an `int` |
//!
//! ## Why the signature callback returns a verdict and not a bool
//!
//! `brot_authorize_boot` asks the caller to verify the image signature. If that
//! callback returned `int`, the whole fault-injection story would end at this
//! boundary: a single-bit result crossing the ABI is a single-bit result, and
//! the glitch-resistant verdict encoding behind it would be decoration.
//!
//! So the callback returns `brot_verdict`, the same two complementary words
//! `pqverify::fi::VerifyVerdict` uses, and the C side gets
//! `brot_verdict_from_pqv_status()` to convert a `pqverify` status code into
//! one. A caller that would rather double-verify can call the verifier twice
//! and combine with `brot_verdict_both()`.
//!
//! ## Contract
//!
//! * Every function returns `0` on success and a negative status on failure.
//!   Status codes occupy `-32` and below, so a `blockle-rot` failure and a
//!   `pqverify` failure (`-1 ..= -31`) cannot be confused in a field report.
//! * A null pointer where one is required is `BROT_NULL_POINTER`, not a crash.
//! * Nothing is allocated. No `malloc`, no static scratch pool, no context
//!   object to leak.
//! * No global or thread-local state is written by any function.
//! * No pointer passed in is retained past the call.
//! * No panic reaches C. The core crate denies every panicking construct, the
//!   profile is `panic = "abort"` (asserted at compile time below for bare
//!   metal), and an unwind reaching an `extern "C"` boundary aborts rather than
//!   continuing into the caller.
//!
//! ## Doc comments in this file are also a C header
//!
//! Every doc comment on a `#[no_mangle]` item, an exported constant, or an
//! exported type is copied verbatim into `include/blockle_rot.h` by cbindgen.
//! Those comments are written for a C reader: plain ASCII, C names, no
//! intra-doc links. This module-level prose does not reach the header.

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
    // Every status variant is prefixed `Brot` on purpose: cbindgen renames
    // them to SCREAMING_SNAKE_CASE, so `BrotRollback` is what produces the
    // `BROT_ROLLBACK` a C caller expects.
    clippy::enum_variant_names,
    // The docs name parts and standards — MCUboot, Cortex-M0+, ML-DSA — which
    // clippy reads as unbackticked identifiers.
    clippy::doc_markdown,
    // This is an FFI shim. Raw pointers and C integer types are the job.
    clippy::not_unsafe_ptr_arg_deref,
    clippy::missing_safety_doc
)]

// A Rust unwind reaching a C frame is undefined behaviour, and a bootloader has
// no unwinder and nowhere to unwind to. `cargo test` forces `panic = "unwind"`
// regardless of profile, hence the `test` exclusion.
#[cfg(all(target_os = "none", not(panic = "abort"), not(test)))]
compile_error!(
    "blockle-rot-ffi must be built with panic = \"abort\" on bare-metal \
     targets. Set panic = \"abort\" in the profile (the integration/rot \
     workspace does this for both release and dev)."
);

use core::ffi::{c_char, c_int, c_void};

use blockle_rot::{
    anchor, authorize, counter, layout, verdict, BackendClass, KeyAnchors, KeyAnchorsWrite,
    KeyKind, Layout, OtpAnchors, OtpAnchorsMut, OtpBackend, OtpCounter, OtpCounterMut, Policy,
    Region, RootKeyRecord, RotError, SecurityCounterWrite, SignedCounter,
};
use pqverify::fi::{FaultEntropy, VerifyVerdict};

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

/// ABI version. Bump on any change to a function signature, a struct layout,
/// the OTP byte map, or the meaning of a status code.
///
/// Pass the value you compiled against to brot_check_abi_version(). That is
/// cheaper than discovering a header/library mismatch as a garbled argument
/// list, and far cheaper than discovering an OTP layout mismatch as a device
/// that will not boot.
///
///   version 1  initial shape.
pub const BROT_ABI_VERSION: u32 = 1;

/// The OTP layout version this library reads and writes. A device provisioned
/// under a different one is refused rather than guessed at.
pub const BROT_LAYOUT_VERSION: u32 = 1;

/// Length of a key-anchor digest, in bytes. SHA-256.
pub const BROT_DIGEST_LEN: u32 = 32;

/// Bytes the default layout occupies in OTP: 2 key slots, 4 images, one 32-bit
/// counter word per image.
pub const BROT_DEFAULT_REGION_LEN: u32 = 104;

/// Bytes the minimal layout occupies: 1 key slot, 1 image, one counter word.
/// A single slot cannot be rotated — see PORTING.md before choosing it.
pub const BROT_MINIMAL_REGION_LEN: u32 = 56;

// ---------------------------------------------------------------------------
// Status codes
// ---------------------------------------------------------------------------

/// Status codes. 0 is success; every failure is negative.
///
/// Codes start at -32 so that they cannot be confused with pqverify's, which
/// occupy -1 to -31. Field devices report these numbers and the people reading
/// the reports keep old notes, so a value once assigned keeps its meaning.
///
/// Only BROT_OK means "proceed". A caller deciding whether to boot should treat
/// every other value identically and should log the specific one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum BrotStatus {
    /// The operation succeeded. For brot_authorize_boot(), the boot is
    /// authorised.
    BrotOk = 0,

    /// A required pointer was NULL.
    BrotNullPointer = -16,

    /// An ops table was missing a function pointer this operation needs.
    BrotIncompleteOps = -17,

    /// The caller's ABI version does not match this library's.
    BrotAbiMismatch = -18,

    /// The port's own read, program or lock call failed. Nothing about the
    /// contents of the OTP is known. An unreadable trust anchor is a reason to
    /// stop, not to continue.
    BrotBackend = -32,

    /// The OTP region has never been programmed: no header magic, or the
    /// addressed key slot is still erased. A factory step was skipped.
    BrotNotProvisioned = -33,

    /// The OTP content is not a legal encoding of this layout. Also what a
    /// stuck-at-ones read path produces.
    BrotMalformed = -34,

    /// The addressed key slot was provisioned and has since been revoked.
    BrotRevoked = -35,

    /// A slot or image index outside what this layout defines.
    BrotIndexOutOfRange = -36,

    /// The counter cannot advance further in the hardware encoding. Not a boot
    /// failure: the device still boots and still refuses rollbacks, it has run
    /// out of room to raise the floor again.
    BrotCounterExhausted = -37,

    /// A counter value this library reserves and will never treat as a version.
    /// On a read it means a stuck bus; in an image header it means a signing
    /// tool emitted a value outside the usable range.
    BrotCounterReserved = -38,

    /// The image's security counter is below the device's. An older, correctly
    /// signed image was offered and refused. This is the anti-rollback
    /// rejection.
    BrotRollback = -39,

    /// The root public key in flash does not hash to the digest programmed into
    /// the OTP slot. The key was substituted, the flash is corrupt, or the
    /// wrong slot was addressed.
    BrotAnchorMismatch = -40,

    /// Redundant paths disagreed: a double read returned two values, a
    /// comparison's representations did not agree, or a verdict word was not a
    /// legal encoding. Never a firmware-version problem. Something interfered
    /// with the decision, or the hardware is failing.
    BrotFault = -41,

    /// The region is locked against further programming.
    BrotLocked = -42,

    /// The slot already holds a provisioned key. Overwriting is not possible in
    /// one-time-programmable memory; provision the next free slot.
    BrotAlreadyProvisioned = -43,

    /// A caller-supplied buffer was the wrong size.
    BrotBufferSize = -44,

    /// Not supported by this backend or not implemented by this build.
    BrotUnsupported = -45,

    /// The image signature did not verify.
    BrotSignatureRejected = -46,
}

#[allow(clippy::as_conversions)]
const fn status_code(status: BrotStatus) -> c_int {
    status as c_int
}

#[allow(clippy::as_conversions, clippy::cast_possible_wrap)]
const fn error_code(err: RotError) -> c_int {
    // RotError's discriminants are the positive forms of these codes, by
    // construction: `RotError::Backend == 32` and `BROT_BACKEND == -32`. The
    // const assertion block at the bottom of this file checks every pair, so
    // the negation is a checked translation and not a coincidence.
    // Every `RotError` discriminant is a small positive integer written out in
    // `error.rs`, so the cast cannot wrap and the negation cannot overflow.
    // `cast_signed` would be the idiomatic form but is not const-stable on the
    // pinned toolchain.
    -(err.code() as c_int)
}

fn to_status(result: Result<(), RotError>) -> c_int {
    match result {
        Ok(()) => status_code(BrotStatus::BrotOk),
        Err(err) => error_code(err),
    }
}

/// A short, static description of a status code. Never NULL, never allocated,
/// NUL-terminated. Safe to print from a bootloader.
#[no_mangle]
pub extern "C" fn brot_strerror(code: c_int) -> *const c_char {
    let text: &'static str = match code {
        0 => "ok\0",
        -16 => "null pointer\0",
        -17 => "incomplete ops table\0",
        -18 => "ABI version mismatch\0",
        -32 => "OTP backend call failed\0",
        -33 => "not provisioned\0",
        -34 => "malformed OTP content\0",
        -35 => "key slot revoked\0",
        -36 => "index out of range\0",
        -37 => "security counter exhausted\0",
        -38 => "reserved security counter value\0",
        -39 => "rollback refused: image older than device\0",
        -40 => "root key does not match OTP anchor\0",
        -41 => "fault detected: redundant paths disagreed\0",
        -42 => "OTP region locked\0",
        -43 => "key slot already provisioned\0",
        -44 => "buffer wrong size\0",
        -45 => "unsupported operation\0",
        -46 => "image signature rejected\0",
        _ => "unknown status\0",
    };
    text.as_ptr().cast::<c_char>()
}

/// This library's ABI version.
#[no_mangle]
pub extern "C" fn brot_abi_version() -> u32 {
    BROT_ABI_VERSION
}

/// Check the caller's compiled-against ABI version against this library's.
///
/// Returns BROT_OK if they match and BROT_ABI_MISMATCH otherwise. Call it once
/// at startup, before anything else in this header.
#[no_mangle]
pub extern "C" fn brot_check_abi_version(caller_version: u32) -> c_int {
    if caller_version == BROT_ABI_VERSION {
        status_code(BrotStatus::BrotOk)
    } else {
        status_code(BrotStatus::BrotAbiMismatch)
    }
}

// ---------------------------------------------------------------------------
// Backend class
// ---------------------------------------------------------------------------

/// What kind of storage is answering reads. Set brot_device.backend_class to
/// one of these.
///
/// The honesty of every claim this library makes rests on this field being
/// right. BROT_CLASS_SOFTWARE_MOCK is 0 so that a zeroed brot_device reports
/// the conservative value rather than claiming a trust anchor nobody asserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BrotBackendClass {
    /// Not a root of trust. Anything whose bytes are writable by the code they
    /// are supposed to constrain: RAM, a file, an erasable flash page. Useful
    /// for bringing a port up; a device booting against it has no verified
    /// boot.
    BrotClassSoftwareMock = 0,

    /// One-time-programmable memory, fuses, or a region a hardware lock bit has
    /// made immutable, on the part that is booting.
    ///
    /// The claim this value makes: once programmed and locked, no code running
    /// on this device can change these bytes. If the region can be rewritten by
    /// firmware, by a debug probe, or by a bootROM command, it is not this.
    BrotClassOtp = 1,

    /// A separate security chip reached over a bus. The bytes are better
    /// protected and the bus is now in scope.
    BrotClassSecureElement = 2,
}

fn class_from_u32(value: u32) -> BackendClass {
    match value {
        1 => BackendClass::OneTimeProgrammable,
        2 => BackendClass::SecureElement,
        // Including 0, and including anything unrecognised. An unknown class is
        // reported as the one that is never a trust anchor.
        _ => BackendClass::SoftwareMock,
    }
}

#[allow(clippy::as_conversions)]
const fn class_to_u32(class: BackendClass) -> u32 {
    match class {
        BackendClass::OneTimeProgrammable => BrotBackendClass::BrotClassOtp as u32,
        BackendClass::SecureElement => BrotBackendClass::BrotClassSecureElement as u32,
        // `BackendClass::SoftwareMock`, and — because the enum is
        // #[non_exhaustive] — any class a later version adds that this build
        // does not know. Both report as the value that is never a trust anchor,
        // which is why they share an arm.
        _ => BrotBackendClass::BrotClassSoftwareMock as u32,
    }
}

/// Whether a backend class can serve as a trust anchor. Returns 1 for OTP and
/// secure element, 0 for the software mock and for anything unrecognised.
#[no_mangle]
pub extern "C" fn brot_class_is_trust_anchor(backend_class: u32) -> c_int {
    c_int::from(class_from_u32(backend_class).is_trust_anchor())
}

/// A short label for a boot log. Never NULL, NUL-terminated.
#[no_mangle]
pub extern "C" fn brot_class_name(backend_class: u32) -> *const c_char {
    let text: &'static str = match class_from_u32(backend_class) {
        BackendClass::OneTimeProgrammable => "OTP\0",
        BackendClass::SecureElement => "secure-element\0",
        _ => "SOFTWARE MOCK (not a root of trust)\0",
    };
    text.as_ptr().cast::<c_char>()
}

// ---------------------------------------------------------------------------
// Regions
// ---------------------------------------------------------------------------

/// Which part of the OTP region an operation addresses, as passed to
/// brot_otp_ops.is_locked and brot_otp_ops.lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BrotRegion {
    /// The header: magic, layout version, policy flags.
    BrotRegionHeader = 0,
    /// The security counters. Never locked on a device that still takes
    /// updates: locking this field ends anti-rollback for that device, because
    /// the floor can no longer be raised.
    BrotRegionCounters = 1,
    /// One key slot's digest and status. The index parameter names the slot.
    BrotRegionKeySlot = 2,
    /// Everything the layout covers.
    BrotRegionAll = 3,
}

#[allow(clippy::as_conversions)]
const fn region_to_parts(region: Region) -> (u32, u32) {
    match region {
        Region::Header => (BrotRegion::BrotRegionHeader as u32, 0),
        Region::Counters => (BrotRegion::BrotRegionCounters as u32, 0),
        Region::KeySlot(index) => (BrotRegion::BrotRegionKeySlot as u32, index),
        // `Region::All`, and — because the enum is #[non_exhaustive] — any
        // variant a later version adds. Both map to "everything", which is the
        // conservative reading for a lock query: a port answering it reports
        // the whole region's state. Shared arm, hence no separate `All`.
        _ => (BrotRegion::BrotRegionAll as u32, 0),
    }
}

// ---------------------------------------------------------------------------
// The port's ops table
// ---------------------------------------------------------------------------

/// Fill `out` with `len` bytes from `offset`.
///
/// Return 0 on success, BROT_INDEX_OUT_OF_RANGE if the read leaves the region,
/// or BROT_BACKEND for a hardware failure.
///
/// Must be side-effect free and repeatable. This library reads the same bytes
/// twice and compares; a backend that answers differently is reported as a
/// fault.
///
/// ERASED READS AS ZERO. If the part reads erased as 0xFF and programs to 0,
/// complement every byte here and in program. See PORTING.md, first test.
pub type BrotReadFn =
    unsafe extern "C" fn(ctx: *mut c_void, offset: u32, out: *mut u8, len: usize) -> c_int;

/// Program the 1 bits of `bits` at `offset`, within `region`, leaving 0 bits
/// alone.
///
/// The operation is `cell |= bits`. A 0 bit means "leave this bit alone", NOT
/// "set it to zero": there is no way to express the latter in one-time-
/// programmable memory and a port must not invent one.
///
/// `region` is one of brot_region and `index` names the key slot when region is
/// BROT_REGION_KEY_SLOT. They are passed so a port can refuse a write to a
/// locked region without having to map an offset back to a region — which
/// would mean replicating the layout arithmetic in every port.
///
/// A port whose programming granularity is wider than a byte must
/// read-modify-write within its granule and must not disturb bytes outside the
/// named range — a neighbouring byte may already hold a programmed digest.
///
/// Return 0 on success, BROT_LOCKED if the region is locked,
/// BROT_INDEX_OUT_OF_RANGE if the write leaves the region, BROT_BACKEND for a
/// programming failure, or BROT_MALFORMED if the pattern would require clearing
/// a programmed bit.
pub type BrotProgramFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    region: u32,
    index: u32,
    offset: u32,
    bits: *const u8,
    len: usize,
) -> c_int;

/// Report whether a region is locked against further programming.
///
/// Write 1 or 0 to *out_locked and return 0. On a part with no lock mechanism,
/// return BROT_UNSUPPORTED — that is a true answer the caller can act on. Do
/// NOT write 0 and return success to mean "I cannot tell".
pub type BrotIsLockedFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    region: u32,
    index: u32,
    out_locked: *mut c_int,
) -> c_int;

/// Lock a region against further programming, irreversibly.
///
/// Return 0 on success, BROT_UNSUPPORTED on a part with no lock mechanism, or
/// BROT_BACKEND for a failure.
pub type BrotLockFn = unsafe extern "C" fn(ctx: *mut c_void, region: u32, index: u32) -> c_int;

/// The four functions a board port implements over its OTP controller.
///
/// This is the whole of what a vendor has to write. read and program are
/// required; is_locked and lock may be NULL on a part with no lock mechanism,
/// in which case every lock query answers BROT_UNSUPPORTED.
///
/// The field types are written out rather than spelled with the brot_*_fn
/// typedefs above, because cbindgen renders a nullable function pointer
/// correctly when it can see the signature and renders an opaque struct when it
/// has to go through an alias. The typedefs are the documentation; these are
/// the same signatures.
#[repr(C)]
pub struct BrotOtpOps {
    /// Required. See brot_read_fn.
    pub read: Option<unsafe extern "C" fn(*mut c_void, u32, *mut u8, usize) -> c_int>,
    /// Required for the provisioning entry points; may be NULL in a bootloader
    /// that only reads, which is the recommended configuration — a bootloader
    /// with no program pointer cannot burn a fuse. See brot_program_fn.
    pub program:
        Option<unsafe extern "C" fn(*mut c_void, u32, u32, u32, *const u8, usize) -> c_int>,
    /// Optional. NULL means the part has no lock mechanism, and every lock
    /// query answers BROT_UNSUPPORTED. See brot_is_locked_fn.
    pub is_locked: Option<unsafe extern "C" fn(*mut c_void, u32, u32, *mut c_int) -> c_int>,
    /// Optional. NULL means the part has no lock mechanism. See brot_lock_fn.
    pub lock: Option<unsafe extern "C" fn(*mut c_void, u32, u32) -> c_int>,
}

/// A device's OTP region: the port's ops, its context, its size, and what kind
/// of storage it is.
///
/// The three layout fields must be the same on every device in a product line
/// and must match what the factory provisioned. A device provisioned with 2
/// slots and read with 1 is a device reading a digest from where a counter
/// lives, which is why the layout version in the OTP header is checked on
/// every boot.
#[repr(C)]
pub struct BrotDevice {
    /// The port's ops table. Must not be NULL.
    pub ops: *const BrotOtpOps,
    /// Passed back to every ops function. May be NULL if the port needs none.
    pub ctx: *mut c_void,
    /// How many bytes the port addresses, from offset 0. Checked against the
    /// layout before the first read.
    pub capacity: u32,
    /// One of brot_backend_class. 0 (software mock) is the conservative
    /// default, so a zeroed struct does not claim a trust anchor.
    pub backend_class: u32,
    /// Key slots. 2 for the default layout.
    pub slots: u32,
    /// Independently counted images. 4 for the default layout.
    pub images: u32,
    /// Counter width in 32-bit words. 1 for the default layout, giving 32
    /// advances per image.
    pub counter_words: u32,
}

/// The Rust-side adapter over a C ops table.
struct CBackend<'a> {
    ops: &'a BrotOtpOps,
    ctx: *mut c_void,
    capacity: u32,
    class: BackendClass,
}

fn status_to_error(code: c_int) -> RotError {
    match code {
        -32 => RotError::Backend,
        -33 => RotError::NotProvisioned,
        -34 => RotError::Malformed,
        -35 => RotError::Revoked,
        -36 => RotError::IndexOutOfRange,
        -37 => RotError::CounterExhausted,
        -38 => RotError::CounterReserved,
        -39 => RotError::Rollback,
        -40 => RotError::AnchorMismatch,
        -41 => RotError::Fault,
        -42 => RotError::Locked,
        -43 => RotError::AlreadyProvisioned,
        -44 => RotError::BufferSize,
        -45 => RotError::Unsupported,
        -46 => RotError::SignatureRejected,
        // A port that invents its own error numbers is reported as a backend
        // failure, which is the honest reading: the call failed and this
        // library does not know why.
        _ => RotError::Backend,
    }
}

impl OtpBackend for CBackend<'_> {
    // The conservative constant. The real answer is the runtime one below, read
    // from the device struct; a port that leaves `backend_class` zero gets the
    // value that is never a trust anchor.
    const CLASS: BackendClass = BackendClass::SoftwareMock;

    fn class(&self) -> BackendClass {
        self.class
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError> {
        let Some(read) = self.ops.read else {
            return Err(RotError::Backend);
        };
        // SAFETY: `out` is a live Rust slice, so the pointer and length are
        // valid for writes of `out.len()` bytes. The port is contracted to
        // write no more than `len` bytes, and `ctx` is whatever the caller put
        // in the device struct.
        let code = unsafe { read(self.ctx, offset, out.as_mut_ptr(), out.len()) };
        if code == 0 {
            Ok(())
        } else {
            Err(status_to_error(code))
        }
    }

    fn program(&mut self, region: Region, offset: u32, bits: &[u8]) -> Result<(), RotError> {
        let Some(program) = self.ops.program else {
            // A bootloader is expected to leave this NULL. Reporting it as
            // "locked" rather than "backend failure" says the true thing: this
            // device cannot be programmed through this handle.
            return Err(RotError::Locked);
        };
        let (region_code, index) = region_to_parts(region);
        // SAFETY: `bits` is a live Rust slice; the pointer and length are valid
        // for reads of `bits.len()` bytes for the duration of the call.
        let code = unsafe {
            program(
                self.ctx,
                region_code,
                index,
                offset,
                bits.as_ptr(),
                bits.len(),
            )
        };
        if code == 0 {
            Ok(())
        } else {
            Err(status_to_error(code))
        }
    }

    fn is_locked(&self, region: Region) -> Result<bool, RotError> {
        let Some(is_locked) = self.ops.is_locked else {
            return Err(RotError::Unsupported);
        };
        let (region_code, index) = region_to_parts(region);
        let mut out: c_int = 0;
        // SAFETY: `out` is a live local, valid for one `c_int` write.
        let code = unsafe { is_locked(self.ctx, region_code, index, core::ptr::addr_of_mut!(out)) };
        if code == 0 {
            Ok(out != 0)
        } else {
            Err(status_to_error(code))
        }
    }

    fn lock(&mut self, region: Region) -> Result<(), RotError> {
        let Some(lock) = self.ops.lock else {
            return Err(RotError::Unsupported);
        };
        let (region_code, index) = region_to_parts(region);
        // SAFETY: no pointers are passed beyond the caller's own `ctx`.
        let code = unsafe { lock(self.ctx, region_code, index) };
        if code == 0 {
            Ok(())
        } else {
            Err(status_to_error(code))
        }
    }

    fn capacity(&self) -> u32 {
        self.capacity
    }
}

/// Unpack a `*const BrotDevice` into a backend and a layout.
fn open<'a>(device: *const BrotDevice) -> Result<(CBackend<'a>, Layout), c_int> {
    if device.is_null() {
        return Err(status_code(BrotStatus::BrotNullPointer));
    }
    // SAFETY: checked non-null above; the caller contracts that it points at a
    // live `brot_device` for the duration of the call.
    let device = unsafe { &*device };
    if device.ops.is_null() {
        return Err(status_code(BrotStatus::BrotNullPointer));
    }
    // SAFETY: checked non-null above.
    let ops = unsafe { &*device.ops };
    if ops.read.is_none() {
        return Err(status_code(BrotStatus::BrotIncompleteOps));
    }
    let layout = match Layout::new(device.slots, device.images, device.counter_words) {
        Ok(layout) => layout,
        Err(err) => return Err(error_code(err)),
    };
    Ok((
        CBackend {
            ops,
            ctx: device.ctx,
            capacity: device.capacity,
            class: class_from_u32(device.backend_class),
        },
        layout,
    ))
}

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------

/// A caller-supplied entropy source for timing randomisation.
///
/// Every prototype below spells this signature out inline rather than using
/// this name: cbindgen 0.29 renders a nullable function pointer correctly when
/// it can see the signature and renders an opaque struct when it has to go
/// through an alias, and an opaque struct as a parameter type is a header that
/// declares a function nobody can call. The typedef is the documentation; the
/// prototypes are the same signature.
///
/// Quality required is low — this is schedule noise, not key material — but it
/// must not be constant, or there is no noise. NULL is accepted everywhere one
/// of these is taken, and means the timing mitigation is absent; every other
/// mitigation still applies.
pub type BrotEntropyFn = unsafe extern "C" fn(ctx: *mut c_void) -> u32;

struct CEntropy {
    func: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    ctx: *mut c_void,
}

impl FaultEntropy for CEntropy {
    fn next_u32(&mut self) -> u32 {
        match self.func {
            // SAFETY: the caller contracts that `func` is callable with `ctx`
            // for the duration of the call.
            Some(func) => unsafe { func(self.ctx) },
            None => 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Verdicts
// ---------------------------------------------------------------------------

/// A decision, in a redundant encoding: two 32-bit words that must be exact
/// bitwise complements and must match one of two fixed patterns.
///
/// There are 2^64 representable values and exactly two are legal, so the
/// overwhelmingly likely result of corrupting one is neither accept nor reject
/// but a third state, BROT_VERDICT_FAULT.
///
/// WHY THIS IS NOT AN INT. A verified-boot decision that crosses this ABI as a
/// single bit is a single bit, and a clock glitch or a voltage spike that flips
/// it flips the decision. Everything behind this header is built so that a
/// single well-placed fault produces a hard failure instead of an accept;
/// collapsing the result to an int here would undo that at the boundary.
///
/// Do not construct one by hand. Use brot_verdict_accept(),
/// brot_verdict_reject(), brot_verdict_from_pqv_status(), or
/// brot_verdict_both().
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct BrotVerdict {
    /// First word.
    pub a: u32,
    /// Second word. Must be the exact complement of a.
    pub b: u32,
}

impl BrotVerdict {
    fn from_inner(verdict: VerifyVerdict) -> Self {
        let (a, b) = verdict.raw_words();
        Self { a, b }
    }

    fn to_inner(self) -> VerifyVerdict {
        VerifyVerdict::from_words(self.a, self.b)
    }
}

/// The three states a verdict can be in, as returned by
/// brot_verdict_classify().
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum BrotVerdictState {
    /// Valid, and the encoding is intact.
    BrotVerdictAccept = 1,
    /// Not valid. The encoding is intact; an honest, deterministic rejection.
    BrotVerdictReject = 0,
    /// The encoding is not one of the two legal values. A fault was injected,
    /// redundant paths disagreed, or memory holding the verdict was corrupted.
    /// Never proceed.
    BrotVerdictFault = -1,
}

/// The accept verdict.
#[no_mangle]
pub extern "C" fn brot_verdict_accept() -> BrotVerdict {
    BrotVerdict::from_inner(verdict::accept())
}

/// The reject verdict.
#[no_mangle]
pub extern "C" fn brot_verdict_reject() -> BrotVerdict {
    BrotVerdict::from_inner(verdict::reject())
}

/// An explicitly faulted verdict. Returned by a signature callback that could
/// not make a trustworthy decision.
#[no_mangle]
pub extern "C" fn brot_verdict_fault() -> BrotVerdict {
    BrotVerdict::from_inner(verdict::fault())
}

/// Convert a pqverify status code into a verdict: 0 accepts, anything else
/// rejects.
///
/// NOTE WHAT THIS CANNOT DO. The int it is handed is already a single value
/// produced inside another function, and a fault that flipped it flipped the
/// decision before this call. What this does is stop the rest of the pipeline
/// from being another such point. To actually harden the signature step, verify
/// twice and combine with brot_verdict_both().
#[no_mangle]
pub extern "C" fn brot_verdict_from_pqv_status(pqv_status: c_int) -> BrotVerdict {
    BrotVerdict::from_inner(verdict::assemble(pqv_status == 0, pqv_status != 0))
}

/// Combine two verdicts: accept only if both accept, reject only if both
/// reject, fault otherwise.
///
/// For a caller that can afford to run the verifier twice. A glitch then has to
/// land identically in two separate invocations.
#[no_mangle]
pub extern "C" fn brot_verdict_both(first: BrotVerdict, second: BrotVerdict) -> BrotVerdict {
    BrotVerdict::from_inner(verdict::both(first.to_inner(), second.to_inner()))
}

/// Classify a verdict. Returns one of brot_verdict_state.
///
/// Anything that is not exactly an accept or exactly a reject is a fault. There
/// is no "probably fine" answer.
#[no_mangle]
pub extern "C" fn brot_verdict_classify(verdict: BrotVerdict) -> c_int {
    #[allow(clippy::as_conversions)]
    match verdict.to_inner().classify() {
        pqverify::fi::Verdict3::Accept => BrotVerdictState::BrotVerdictAccept as c_int,
        pqverify::fi::Verdict3::Reject => BrotVerdictState::BrotVerdictReject as c_int,
        pqverify::fi::Verdict3::Fault => BrotVerdictState::BrotVerdictFault as c_int,
    }
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

/// Where everything is in the OTP region, for a given layout.
///
/// A factory provisioning tool and a bootloader must agree about these offsets.
/// Asking the library rather than hard-coding them is how they stay agreed.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BrotLayoutInfo {
    /// Total bytes the layout occupies. The port's capacity must be at least
    /// this.
    pub total_len: u32,
    /// Offset of the 4-byte magic. Always 0.
    pub magic_offset: u32,
    /// Offset of the 4-byte layout-version word.
    pub version_offset: u32,
    /// Offset of the 4-byte policy-flags word.
    pub policy_offset: u32,
    /// Offset of the 4-byte reserved word, which must read as zero. This is the
    /// stuck-at-ones detector.
    pub reserved_offset: u32,
    /// Offset of image 0's security counter. Image n is at
    /// counters_offset + n * counter_len.
    pub counters_offset: u32,
    /// Bytes per security counter.
    pub counter_len: u32,
    /// The largest counter value the encoding can hold, which is also the
    /// number of advances a device gets over its whole life.
    pub max_counter: u32,
    /// Offset of key slot 0's digest. Slot n is at
    /// slots_offset + n * slot_len.
    pub slots_offset: u32,
    /// Bytes per key slot: a 32-byte digest followed by a 4-byte status word.
    pub slot_len: u32,
}

/// Compute the layout for a given profile.
///
/// Pass 2, 4, 1 for the default profile (104 bytes) or 1, 1, 1 for the minimal
/// one (56 bytes). Returns BROT_UNSUPPORTED for a zero or out-of-range
/// parameter.
#[no_mangle]
pub extern "C" fn brot_layout(
    slots: u32,
    images: u32,
    counter_words: u32,
    out: *mut BrotLayoutInfo,
) -> c_int {
    if out.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let layout = match Layout::new(slots, images, counter_words) {
        Ok(layout) => layout,
        Err(err) => return error_code(err),
    };
    let counters_offset = match layout.counter_offset(0) {
        Ok(offset) => offset,
        Err(err) => return error_code(err),
    };
    let info = BrotLayoutInfo {
        total_len: layout.total_len(),
        magic_offset: layout.magic_offset(),
        version_offset: layout.version_offset(),
        policy_offset: layout.policy_offset(),
        reserved_offset: layout.reserved_offset(),
        counters_offset,
        counter_len: layout.counter_len(),
        max_counter: layout.max_counter(),
        slots_offset: layout.slots_offset(),
        slot_len: layout::SLOT_LEN,
    };
    // SAFETY: checked non-null above; the caller contracts that it points at a
    // writable `brot_layout_info`.
    unsafe { out.write(info) };
    status_code(BrotStatus::BrotOk)
}

// ---------------------------------------------------------------------------
// Policy flags
// ---------------------------------------------------------------------------

/// Require a clean thermometer prefix when decoding a security counter instead
/// of the conservative rounded-up reading.
///
/// Makes a partially burned counter — the state a power failure during an
/// advance can leave — a hard BROT_MALFORMED, and the device will not boot. The
/// right choice where a refusal is cheaper than a rollback window; the wrong
/// choice for a device that cannot be recovered on a bench.
pub const BROT_POLICY_STRICT_COUNTER: u32 = 1 << 0;

/// Require an incoming update's counter to be strictly greater than the
/// device's, not greater-or-equal.
///
/// DO NOT SET THIS FOR A BOOT PATH. The installed image's counter equals the
/// device counter, so a device provisioned with this bit and a boot rule of
/// "strictly greater" boots once. It exists so a product can make the stricter
/// staging rule unalterable; the bootloader still applies the boot rule, which
/// is BROT_COUNTER_POLICY_BOOT.
pub const BROT_POLICY_UPDATE_STRICTLY_GREATER: u32 = 1 << 1;

/// Require every key slot to be locked before a boot is authorised.
///
/// Catches the most common factory escape: a device programmed correctly and
/// shipped with the lock step skipped, so the digests are right and also still
/// writable by anything that gets a foothold.
pub const BROT_POLICY_REQUIRE_SLOT_LOCK: u32 = 1 << 2;

/// Compare image >= device. THE BOOT POLICY.
///
/// Equality must be accepted or a device cannot boot the image installed on it:
/// the counter is raised to the installed image's value, so from then on they
/// are equal.
pub const BROT_COUNTER_POLICY_BOOT: u32 = 0;

/// Compare image > device. The staging policy, for authorising an incoming
/// update rather than a boot. Never use it for a boot decision.
pub const BROT_COUNTER_POLICY_UPDATE: u32 = 1;

fn counter_policy_from_u32(value: u32) -> Result<counter::CounterPolicy, c_int> {
    match value {
        BROT_COUNTER_POLICY_BOOT => Ok(counter::CounterPolicy::BootAtLeast),
        BROT_COUNTER_POLICY_UPDATE => Ok(counter::CounterPolicy::UpdateStrictlyGreater),
        _ => Err(error_code(RotError::Unsupported)),
    }
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

/// Read and validate the OTP header, writing the device's policy flags to
/// *out_policy.
///
/// Checks the magic, the layout version, the reserved-must-be-zero word, and
/// that every policy bit is one this build understands. Call it before anything
/// else: it is what distinguishes an unprovisioned part (BROT_NOT_PROVISIONED),
/// a stuck read path (BROT_MALFORMED) and a device with a trust anchor.
///
/// entropy may be NULL.
#[no_mangle]
pub extern "C" fn brot_validate_header(
    device: *const BrotDevice,
    entropy: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    entropy_ctx: *mut c_void,
    out_policy: *mut u32,
) -> c_int {
    if out_policy.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let (backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let mut rng = CEntropy {
        func: entropy,
        ctx: entropy_ctx,
    };
    match anchor::validate_header(&backend, layout, &mut rng) {
        Ok(policy) => {
            // SAFETY: checked non-null above.
            unsafe { out_policy.write(policy.to_word()) };
            status_code(BrotStatus::BrotOk)
        }
        Err(err) => error_code(err),
    }
}

/// Program the OTP header. A factory operation.
///
/// Returns BROT_ALREADY_PROVISIONED if the header is already programmed.
#[no_mangle]
pub extern "C" fn brot_provision_header(device: *const BrotDevice, policy_flags: u32) -> c_int {
    let (mut backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let policy = match Policy::from_word(policy_flags) {
        Ok(policy) => policy,
        Err(err) => return error_code(err),
    };
    to_status(anchor::provision_header(&mut backend, layout, policy))
}

// ---------------------------------------------------------------------------
// The security counter
// ---------------------------------------------------------------------------

/// What a security-counter read produced.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BrotCounterReading {
    /// The device's rollback floor.
    pub value: u32,
    /// How many more advances the hardware can represent. Meaningful only if
    /// remaining_known is 1.
    pub remaining: u32,
    /// 1 if remaining is meaningful, 0 if the backend cannot tell.
    pub remaining_known: c_int,
    /// 1 if the stored encoding is damaged — a partially burned thermometer
    /// field, the state a power failure during an advance can leave.
    ///
    /// The value is still safe to compare against: it is the conservative,
    /// rounded-up reading. The device wants flagging, and advancing it is
    /// refused until the field is repaired.
    pub anomaly: c_int,
}

/// Read image `image_index`'s security counter.
///
/// This is the read half of MCUboot's boot_nv_security_counter_get(); see
/// MCUBOOT.md for the mapping. Reads twice and cross-checks, so two different
/// values from one immutable field is BROT_FAULT rather than a version.
///
/// entropy may be NULL.
#[no_mangle]
pub extern "C" fn brot_counter_get(
    device: *const BrotDevice,
    image_index: u32,
    policy_flags: u32,
    entropy: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    entropy_ctx: *mut c_void,
    out: *mut BrotCounterReading,
) -> c_int {
    if out.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let (backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let policy = match Policy::from_word(policy_flags) {
        Ok(policy) => policy,
        Err(err) => return error_code(err),
    };
    let counter = match OtpCounter::open(&backend, layout, image_index, policy) {
        Ok(counter) => counter,
        Err(err) => return error_code(err),
    };
    let mut rng = CEntropy {
        func: entropy,
        ctx: entropy_ctx,
    };
    match counter::read_checked(&counter, &mut rng) {
        Ok(reading) => {
            let info = BrotCounterReading {
                value: reading.value(),
                remaining: reading.remaining().unwrap_or(0),
                remaining_known: c_int::from(reading.remaining().is_some()),
                anomaly: c_int::from(reading.anomaly()),
            };
            // SAFETY: checked non-null above.
            unsafe { out.write(info) };
            status_code(BrotStatus::BrotOk)
        }
        Err(err) => error_code(err),
    }
}

/// Raise image `image_index`'s security counter to `value`.
///
/// This is MCUboot's boot_nv_security_counter_update().
///
/// DO NOT CALL THIS FROM A BOOTLOADER. Advancing a counter before an image has
/// proven itself means a new image that boots once and then fails has
/// permanently blocked every older image including the one that worked: a
/// brick, in the field, with an impeccable security posture. Call it from the
/// application, after whatever "this image works" means for the product.
///
/// Refuses rather than clamps a backwards advance (BROT_ROLLBACK), refuses a
/// value the encoding cannot hold (BROT_COUNTER_EXHAUSTED), refuses to add bits
/// to a damaged field (BROT_MALFORMED), and is a no-op success at the current
/// value — the confirm path runs after a reboot and will be run twice.
#[no_mangle]
pub extern "C" fn brot_counter_update(
    device: *const BrotDevice,
    image_index: u32,
    policy_flags: u32,
    value: u32,
) -> c_int {
    let (mut backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let policy = match Policy::from_word(policy_flags) {
        Ok(policy) => policy,
        Err(err) => return error_code(err),
    };
    let mut counter = match OtpCounterMut::open(&mut backend, layout, image_index, policy) {
        Ok(counter) => counter,
        Err(err) => return error_code(err),
    };
    to_status(counter.advance(value))
}

/// What a rollback check decided, and on what numbers.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BrotRollbackInfo {
    /// The verdict. Classify it with brot_verdict_classify(); do not compare
    /// its words by hand.
    pub verdict: BrotVerdict,
    /// The device's floor.
    pub device_counter: u32,
    /// The image's claimed counter.
    pub image_counter: u32,
    /// 1 if the stored counter encoding is damaged.
    pub anomaly: c_int,
}

/// Compare an image's security counter against the device's.
///
/// THE IMAGE'S COUNTER MUST COME FROM THE REGION THE SIGNATURE COVERS. For
/// MCUboot that is the protected TLV area, not the unprotected one. If the
/// value is outside the signed bytes then an attacker who supplies an old image
/// also supplies the number it is judged by, and this check protects nothing
/// while appearing to work. Nothing in this library can detect that; MCUBOOT.md
/// says which field to read.
///
/// Returns BROT_OK with a verdict inside `out`. A rollback is a reject verdict,
/// not an error return: the decision belongs in one place at the end, combined
/// with the signature's. Use brot_authorize_boot() unless you are building that
/// combination yourself.
///
/// counter_policy is BROT_COUNTER_POLICY_BOOT or BROT_COUNTER_POLICY_UPDATE.
/// entropy may be NULL.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn brot_check_rollback(
    device: *const BrotDevice,
    image_index: u32,
    image_counter: u32,
    policy_flags: u32,
    counter_policy: u32,
    entropy: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    entropy_ctx: *mut c_void,
    out: *mut BrotRollbackInfo,
) -> c_int {
    if out.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let (backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let policy = match Policy::from_word(policy_flags) {
        Ok(policy) => policy,
        Err(err) => return error_code(err),
    };
    let comparison = match counter_policy_from_u32(counter_policy) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    let device_counter = match OtpCounter::open(&backend, layout, image_index, policy) {
        Ok(counter) => counter,
        Err(err) => return error_code(err),
    };
    let mut rng = CEntropy {
        func: entropy,
        ctx: entropy_ctx,
    };
    match counter::check_rollback(
        &device_counter,
        SignedCounter::from_signed_region(image_counter),
        comparison,
        &mut rng,
    ) {
        Ok(check) => {
            let info = BrotRollbackInfo {
                verdict: BrotVerdict::from_inner(check.verdict()),
                device_counter: check.device_counter(),
                image_counter: check.image_counter(),
                anomaly: c_int::from(check.anomaly()),
            };
            // SAFETY: checked non-null above.
            unsafe { out.write(info) };
            status_code(BrotStatus::BrotOk)
        }
        Err(err) => error_code(err),
    }
}

// ---------------------------------------------------------------------------
// Key anchors
// ---------------------------------------------------------------------------

/// What scheme a provisioned key is for. Burned into the slot's status word and
/// bound into the anchor digest, so a device knows which verifier to hand the
/// key to and an attacker cannot make it hand the bytes to a different one.
///
/// These bytes end up in parts in the field. A value, once assigned, keeps its
/// meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BrotKeyKind {
    /// A bare LMS public key, RFC 8554 section 5.3. 56 bytes.
    BrotKeyLms = 1,
    /// An HSS public key, RFC 8554 section 6.1. 60 bytes.
    BrotKeyHss = 2,
    /// ML-DSA-44, FIPS 204. 1312 bytes.
    BrotKeyMldsa44 = 3,
    /// ML-DSA-65, FIPS 204. 1952 bytes.
    BrotKeyMldsa65 = 4,
    /// ML-DSA-87, FIPS 204. 2592 bytes.
    BrotKeyMldsa87 = 5,
}

fn key_kind_from_u32(value: u32) -> Result<KeyKind, c_int> {
    let Ok(byte) = u8::try_from(value) else {
        return Err(error_code(RotError::Malformed));
    };
    KeyKind::from_code(byte).map_err(error_code)
}

/// What a key slot's status word says, as returned in brot_slot_info.state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum BrotSlotState {
    /// Erased. No key has been provisioned here. The expected state of a part
    /// that came off the reel.
    BrotSlotEmpty = 0,
    /// Provisioned and trusted.
    BrotSlotActive = 1,
    /// Provisioned and revoked. The key may be genuine; it is not trusted.
    BrotSlotRevoked = 2,
    /// Not a legal status word: a stuck-at-ones read, a partially programmed
    /// word, a wrong-polarity port, or a key kind this build does not define.
    BrotSlotMalformed = -1,
}

#[allow(clippy::as_conversions)]
const fn slot_state_code(state: anchor::SlotState) -> c_int {
    match state {
        anchor::SlotState::Empty => BrotSlotState::BrotSlotEmpty as c_int,
        anchor::SlotState::Active(_) => BrotSlotState::BrotSlotActive as c_int,
        anchor::SlotState::Revoked(_) => BrotSlotState::BrotSlotRevoked as c_int,
        anchor::SlotState::Malformed => BrotSlotState::BrotSlotMalformed as c_int,
    }
}

/// One key slot, as read from OTP.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BrotSlotInfo {
    /// One of brot_slot_state.
    pub state: c_int,
    /// One of brot_key_kind, or 0 if the slot names no scheme.
    pub kind: u32,
    /// 1 if locked, 0 if not. Meaningful only if locked_known is 1.
    pub locked: c_int,
    /// 1 if the lock state is known. 0 means the part has no lock mechanism,
    /// which is a fact about the product's security posture and not a
    /// missing feature of this library.
    pub locked_known: c_int,
    /// The provisioned digest.
    pub digest: [u8; 32],
}

/// Read key slot `slot`.
///
/// entropy may be NULL.
#[no_mangle]
pub extern "C" fn brot_slot_get(
    device: *const BrotDevice,
    slot: u32,
    entropy: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    entropy_ctx: *mut c_void,
    out: *mut BrotSlotInfo,
) -> c_int {
    if out.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let (backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let anchors = match OtpAnchors::open(&backend, layout) {
        Ok(anchors) => anchors,
        Err(err) => return error_code(err),
    };
    let mut rng = CEntropy {
        func: entropy,
        ctx: entropy_ctx,
    };
    match anchors.slot(slot, &mut rng) {
        Ok(record) => {
            let info = BrotSlotInfo {
                state: slot_state_code(record.state()),
                kind: record
                    .state()
                    .kind()
                    .map_or(0, |kind| u32::from(kind.code())),
                locked: c_int::from(record.locked() == Some(true)),
                locked_known: c_int::from(record.locked().is_some()),
                digest: record.digest(),
            };
            // SAFETY: checked non-null above.
            unsafe { out.write(info) };
            status_code(BrotStatus::BrotOk)
        }
        Err(err) => error_code(err),
    }
}

/// Compute the anchor digest for a key in a slot.
///
/// This is the function a factory provisioning tool and a booting device both
/// run, and the only reason they agree is that it is one function in one place.
///
/// The preimage is domain-separated and bound to the slot index, the scheme and
/// the key length:
///
///   "BlockleOS/rot/root-key/v1" || slot(u32 BE) || kind(u8) || 0x00
///                               || key_len(u32 BE) || key
///
/// Each field stops a specific substitution. The slot index means a digest
/// copied into another slot does not match. The kind means the same bytes
/// parsed as a different scheme are a different key. The length prefix makes
/// the encoding injective. The domain tag means a digest computed elsewhere in
/// this system cannot be used as a key anchor.
///
/// out must point at 32 writable bytes.
#[no_mangle]
pub extern "C" fn brot_anchor_digest(
    slot: u32,
    kind: u32,
    key: *const u8,
    key_len: usize,
    out: *mut u8,
) -> c_int {
    if key.is_null() || out.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let kind = match key_kind_from_u32(kind) {
        Ok(kind) => kind,
        Err(code) => return code,
    };
    // SAFETY: checked non-null above; the caller contracts that `key` is valid
    // for reads of `key_len` bytes.
    let key = unsafe { core::slice::from_raw_parts(key, key_len) };
    let record = match RootKeyRecord::new(kind, key) {
        Ok(record) => record,
        Err(err) => return error_code(err),
    };
    let digest = anchor::anchor_digest(slot, record);
    // SAFETY: the caller contracts that `out` is valid for 32 writes.
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    status_code(BrotStatus::BrotOk)
}

/// Hash the in-flash root key and compare it against the slot's OTP anchor.
///
/// Returns BROT_OK with a verdict inside `out_verdict`. A mismatch is a reject
/// verdict, not an error return. Conditions under which the comparison is
/// meaningless — an empty slot, a revoked slot, a malformed status word, an
/// unlocked slot when the policy requires a lock, a key for the wrong scheme —
/// are error returns, because a verdict about a slot holding nothing is not
/// something a caller can use.
///
/// entropy may be NULL.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn brot_verify_root_key(
    device: *const BrotDevice,
    slot: u32,
    kind: u32,
    key: *const u8,
    key_len: usize,
    policy_flags: u32,
    entropy: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    entropy_ctx: *mut c_void,
    out_verdict: *mut BrotVerdict,
) -> c_int {
    if key.is_null() || out_verdict.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let (backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let policy = match Policy::from_word(policy_flags) {
        Ok(policy) => policy,
        Err(err) => return error_code(err),
    };
    let kind = match key_kind_from_u32(kind) {
        Ok(kind) => kind,
        Err(code) => return code,
    };
    // SAFETY: checked non-null above; valid for `key_len` reads by contract.
    let key = unsafe { core::slice::from_raw_parts(key, key_len) };
    let record = match RootKeyRecord::new(kind, key) {
        Ok(record) => record,
        Err(err) => return error_code(err),
    };
    let anchors = match OtpAnchors::open(&backend, layout) {
        Ok(anchors) => anchors,
        Err(err) => return error_code(err),
    };
    let mut rng = CEntropy {
        func: entropy,
        ctx: entropy_ctx,
    };
    match anchor::verify_root_key(&anchors, slot, record, policy, &mut rng) {
        Ok(anchored) => {
            // SAFETY: checked non-null above.
            unsafe { out_verdict.write(BrotVerdict::from_inner(anchored.verdict())) };
            status_code(BrotStatus::BrotOk)
        }
        Err(err) => error_code(err),
    }
}

/// Program a key slot with a digest. A factory operation.
///
/// Programs the digest first and the status word last, so an interrupted run
/// leaves an untrusted slot rather than a trusted one over a partial digest.
/// Reads back afterwards and reports BROT_BACKEND if a fuse did not take.
///
/// Refuses an all-zero or all-ones digest (BROT_MALFORMED) — that is a
/// provisioning tool whose own key read failed, and it would otherwise ship a
/// device with no anchor and no error. Refuses a slot that is not empty
/// (BROT_ALREADY_PROVISIONED): overwriting is impossible in OTP, so provision
/// the next free slot.
///
/// digest must point at 32 bytes.
#[no_mangle]
pub extern "C" fn brot_provision_slot(
    device: *const BrotDevice,
    slot: u32,
    kind: u32,
    digest: *const u8,
) -> c_int {
    if digest.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let (mut backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let kind = match key_kind_from_u32(kind) {
        Ok(kind) => kind,
        Err(code) => return code,
    };
    let mut bytes = [0u8; 32];
    // SAFETY: checked non-null above; the caller contracts 32 readable bytes.
    unsafe { core::ptr::copy_nonoverlapping(digest, bytes.as_mut_ptr(), bytes.len()) };
    let mut anchors = match OtpAnchorsMut::open(&mut backend, layout) {
        Ok(anchors) => anchors,
        Err(err) => return error_code(err),
    };
    to_status(anchors.provision(slot, &bytes, kind))
}

/// Revoke a key slot, irreversibly. Idempotent: revoking a revoked slot
/// succeeds, because a revocation campaign across a fleet will be run twice by
/// somebody.
#[no_mangle]
pub extern "C" fn brot_revoke_slot(device: *const BrotDevice, slot: u32) -> c_int {
    let (mut backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let mut anchors = match OtpAnchorsMut::open(&mut backend, layout) {
        Ok(anchors) => anchors,
        Err(err) => return error_code(err),
    };
    to_status(anchors.revoke(slot))
}

/// Lock a key slot against further programming.
///
/// Do this in the factory, right after provisioning and verifying. A
/// provisioned-but-unlocked slot is the most common factory escape there is: the
/// digests are right, and they are also still writable.
#[no_mangle]
pub extern "C" fn brot_lock_slot(device: *const BrotDevice, slot: u32) -> c_int {
    let (mut backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let mut anchors = match OtpAnchorsMut::open(&mut backend, layout) {
        Ok(anchors) => anchors,
        Err(err) => return error_code(err),
    };
    to_status(anchors.lock(slot))
}

// ---------------------------------------------------------------------------
// The combined boot decision
// ---------------------------------------------------------------------------

/// Verify the image signature and return a verdict.
///
/// Called by brot_authorize_boot() with the root public key that has already
/// been checked against the OTP anchor, so a callback following this shape
/// cannot verify against a key that was never anchored.
///
/// Return brot_verdict_from_pqv_status(pqverify_hss_verify(...)) in the simple
/// case, or verify twice and combine with brot_verdict_both() to make a glitch
/// land identically in two separate invocations.
pub type BrotVerifyFn =
    unsafe extern "C" fn(ctx: *mut c_void, key: *const u8, key_len: usize) -> BrotVerdict;

/// Resolve the thing being authorised — an entry point, a region descriptor —
/// inside the commit gate.
///
/// Called only on an accepting combined verdict, between two re-checks of that
/// verdict. It must be something that can be thrown away: the gate can detect a
/// fault after the fact but cannot undo anything. DO NOT JUMP FROM HERE. The
/// jump belongs after brot_authorize_boot() returns BROT_OK, using the value in
/// brot_boot_authorization.entry.
pub type BrotResolveEntryFn = unsafe extern "C" fn(ctx: *mut c_void) -> u32;

/// What the device decided, and on what evidence.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BrotBootAuthorization {
    /// What brot_resolve_entry_fn returned, or 0 if none was supplied.
    pub entry: u32,
    /// One of brot_backend_class, as read from brot_device.backend_class.
    ///
    /// BROT_CLASS_SOFTWARE_MOCK here means THIS BOOT WAS AUTHORISED AGAINST
    /// SOMETHING THAT IS NOT A ROOT OF TRUST. Print it in the boot log; fail a
    /// release test on it.
    pub backend_class: u32,
    /// 1 if backend_class can be a trust anchor at all.
    pub is_trust_anchor: c_int,
    /// Which key slot verified the image.
    pub slot: u32,
    /// The device's rollback floor at the time of the check.
    pub device_counter: u32,
    /// The image's counter — what a later brot_counter_update() would raise the
    /// floor to.
    pub image_counter: u32,
    /// 1 if the stored counter encoding is damaged.
    pub counter_anomaly: c_int,
    /// Advances the counter hardware has left. Meaningful only if
    /// remaining_known is 1.
    pub remaining_advances: u32,
    /// 1 if remaining_advances is meaningful.
    pub remaining_known: c_int,
    /// 1 if the key slot is locked. Meaningful only if slot_locked_known is 1.
    pub slot_locked: c_int,
    /// 1 if the slot's lock state is known.
    pub slot_locked_known: c_int,
}

/// Check the anchor, check the counter, verify the signature, and combine the
/// three into one authorisation.
///
/// THE WHOLE SEQUENCE, in order:
///
///   read the key slot          double read, state and lock checks
///   hash the flash key         compare against the OTP digest -> verdict A
///   read the security counter  double read, cross-checked
///   compare image vs device    fail-closed comparison          -> verdict B
///   call verify               (your callback)                  -> verdict C
///   combine A, B, C            accept only if all three accept  -> verdict D
///   commit on D                re-check, resolve entry, re-check
///   take with D                a third re-check
///
/// Every step produces data. Nothing is authorised until the last two lines, so
/// the rollback check is complete before the signature result is acted on, and
/// there is no `if (signature_ok && counter_ok)` anywhere to glitch.
///
/// Returns BROT_OK and fills `out` if and only if the boot is authorised.
/// BROT_ROLLBACK, BROT_ANCHOR_MISMATCH and BROT_SIGNATURE_REJECTED say which
/// check said no; BROT_FAULT outranks all of them, because "something
/// interfered with this decision" must not be filed as "the customer tried to
/// install an old version".
///
/// image_counter MUST come from the region the signature covers. See
/// brot_check_rollback() and MCUBOOT.md.
///
/// resolve_entry and entropy may both be NULL.
#[no_mangle]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub extern "C" fn brot_authorize_boot(
    device: *const BrotDevice,
    slot: u32,
    image_index: u32,
    image_counter: u32,
    kind: u32,
    key: *const u8,
    key_len: usize,
    policy_flags: u32,
    counter_policy: u32,
    verify: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> BrotVerdict>,
    verify_ctx: *mut c_void,
    resolve_entry: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    resolve_ctx: *mut c_void,
    entropy: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    entropy_ctx: *mut c_void,
    out: *mut BrotBootAuthorization,
) -> c_int {
    if key.is_null() || out.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let Some(verify) = verify else {
        // No signature callback means no signature check, and a boot
        // authorisation without one is not something this function will
        // produce.
        return status_code(BrotStatus::BrotIncompleteOps);
    };
    let (backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let policy = match Policy::from_word(policy_flags) {
        Ok(policy) => policy,
        Err(err) => return error_code(err),
    };
    let comparison = match counter_policy_from_u32(counter_policy) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    let kind = match key_kind_from_u32(kind) {
        Ok(kind) => kind,
        Err(code) => return code,
    };
    // SAFETY: checked non-null above; valid for `key_len` reads by contract.
    let key_bytes = unsafe { core::slice::from_raw_parts(key, key_len) };
    let record = match RootKeyRecord::new(kind, key_bytes) {
        Ok(record) => record,
        Err(err) => return error_code(err),
    };

    let anchors = match OtpAnchors::open(&backend, layout) {
        Ok(anchors) => anchors,
        Err(err) => return error_code(err),
    };
    let device_counter = match OtpCounter::open(&backend, layout, image_index, policy) {
        Ok(counter) => counter,
        Err(err) => return error_code(err),
    };
    let mut rng = CEntropy {
        func: entropy,
        ctx: entropy_ctx,
    };

    let request = authorize::BootRequest {
        slot,
        image_counter: SignedCounter::from_signed_region(image_counter),
        root_key: record,
        counter_policy: comparison,
    };

    let commitment = authorize::authorize_boot(
        &anchors,
        &device_counter,
        &request,
        policy,
        &mut rng,
        |anchored| {
            let key = anchored.key();
            // SAFETY: the caller contracts that `verify` is callable with
            // `verify_ctx`. The key slice outlives the call.
            unsafe { verify(verify_ctx, key.bytes().as_ptr(), key.bytes().len()).to_inner() }
        },
        || match resolve_entry {
            // SAFETY: the caller contracts that `resolve_entry` is callable
            // with `resolve_ctx`.
            Some(resolve) => unsafe { resolve(resolve_ctx) },
            None => 0,
        },
    );

    let commitment = match commitment {
        Ok(commitment) => commitment,
        Err(err) => return error_code(err),
    };
    let (entry, authorization) = match commitment.take() {
        Ok(parts) => parts,
        Err(err) => return error_code(err),
    };

    let info = BrotBootAuthorization {
        entry,
        backend_class: class_to_u32(authorization.backend_class()),
        is_trust_anchor: c_int::from(authorization.is_trust_anchor()),
        slot: authorization.slot(),
        device_counter: authorization.device_counter(),
        image_counter: authorization.image_counter(),
        counter_anomaly: c_int::from(authorization.counter_anomaly()),
        remaining_advances: authorization.remaining_advances().unwrap_or(0),
        remaining_known: c_int::from(authorization.remaining_advances().is_some()),
        slot_locked: c_int::from(authorization.slot_locked() == Some(true)),
        slot_locked_known: c_int::from(authorization.slot_locked().is_some()),
    };
    // SAFETY: checked non-null above.
    unsafe { out.write(info) };
    status_code(BrotStatus::BrotOk)
}

/// Raise the device's rollback floor to the counter of the image that is
/// running, after that image has confirmed itself.
///
/// Takes the brot_boot_authorization produced at boot rather than a bare value,
/// so an application bug cannot raise the floor to an arbitrary number and
/// brick the device. That is the one irreversible operation here.
///
/// CALL THIS FROM THE APPLICATION, NOT THE BOOTLOADER, and only once the image
/// has satisfied whatever "this works" means for the product. The window between
/// installing a fix and confirming it is a window in which the fix can be rolled
/// back; that window is the price of not bricking devices, and shortening it is
/// a product decision.
///
/// Returns BROT_OK with AdvanceOutcome folded in: *out_advanced is 1 if a fuse
/// was burned and 0 if the floor was already there. The second case is a
/// success, because the confirm path runs after a reboot and will be run twice.
///
/// out_advanced and entropy may both be NULL.
#[no_mangle]
pub extern "C" fn brot_confirm_and_advance(
    device: *const BrotDevice,
    image_index: u32,
    policy_flags: u32,
    authorization: *const BrotBootAuthorization,
    entropy: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
    entropy_ctx: *mut c_void,
    out_advanced: *mut c_int,
) -> c_int {
    if authorization.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    // SAFETY: checked non-null above.
    let authorization = unsafe { &*authorization };
    let (mut backend, layout) = match open(device) {
        Ok(parts) => parts,
        Err(code) => return code,
    };
    let policy = match Policy::from_word(policy_flags) {
        Ok(policy) => policy,
        Err(err) => return error_code(err),
    };
    let mut counter = match OtpCounterMut::open(&mut backend, layout, image_index, policy) {
        Ok(counter) => counter,
        Err(err) => return error_code(err),
    };
    let mut rng = CEntropy {
        func: entropy,
        ctx: entropy_ctx,
    };

    // The Rust API takes a `BootAuthorization`, which is opaque across the ABI,
    // so the advance is expressed through the counter directly with the value
    // the authorisation recorded. The guards that matter — monotone, bounded,
    // refuses a damaged field, read-back verified — are in
    // `SecurityCounterWrite::advance` and apply either way.
    let target = authorization.image_counter;
    let current = match counter::read_checked(&counter, &mut rng) {
        Ok(reading) => reading.value(),
        Err(err) => return error_code(err),
    };
    if target < current {
        return error_code(RotError::Rollback);
    }
    if target == current {
        if !out_advanced.is_null() {
            // SAFETY: checked non-null.
            unsafe { out_advanced.write(0) };
        }
        return status_code(BrotStatus::BrotOk);
    }
    if let Err(err) = counter.advance(target) {
        return error_code(err);
    }
    match counter::read_checked(&counter, &mut rng) {
        Ok(reading) if reading.value() == target => {}
        Ok(_) => return error_code(RotError::Backend),
        Err(err) => return error_code(err),
    }
    if !out_advanced.is_null() {
        // SAFETY: checked non-null.
        unsafe { out_advanced.write(1) };
    }
    status_code(BrotStatus::BrotOk)
}

// ---------------------------------------------------------------------------
// ABI self-check
// ---------------------------------------------------------------------------

/// Sizes of every struct in this header, as the library sees them.
///
/// A C caller compares these against its own sizeof. A struct-layout mismatch
/// between a stale header and a newer library is otherwise invisible until a
/// field reads as garbage, and the ABI version check cannot catch a header that
/// was regenerated without the version being bumped.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BrotAbiSizes {
    /// sizeof(brot_otp_ops)
    pub otp_ops: usize,
    /// sizeof(brot_device)
    pub device: usize,
    /// sizeof(brot_verdict)
    pub verdict: usize,
    /// sizeof(brot_layout_info)
    pub layout_info: usize,
    /// sizeof(brot_counter_reading)
    pub counter_reading: usize,
    /// sizeof(brot_rollback_info)
    pub rollback_info: usize,
    /// sizeof(brot_slot_info)
    pub slot_info: usize,
    /// sizeof(brot_boot_authorization)
    pub boot_authorization: usize,
}

/// Fill in the library's view of every struct size. See brot_abi_sizes.
///
/// Named `_get` because C has one namespace for tags and functions and the
/// struct already has the plain name.
#[no_mangle]
pub extern "C" fn brot_abi_sizes_get(out: *mut BrotAbiSizes) -> c_int {
    if out.is_null() {
        return status_code(BrotStatus::BrotNullPointer);
    }
    let sizes = BrotAbiSizes {
        otp_ops: core::mem::size_of::<BrotOtpOps>(),
        device: core::mem::size_of::<BrotDevice>(),
        verdict: core::mem::size_of::<BrotVerdict>(),
        layout_info: core::mem::size_of::<BrotLayoutInfo>(),
        counter_reading: core::mem::size_of::<BrotCounterReading>(),
        rollback_info: core::mem::size_of::<BrotRollbackInfo>(),
        slot_info: core::mem::size_of::<BrotSlotInfo>(),
        boot_authorization: core::mem::size_of::<BrotBootAuthorization>(),
    };
    // SAFETY: checked non-null above.
    unsafe { out.write(sizes) };
    status_code(BrotStatus::BrotOk)
}

// Every status code in this header must be the negation of the Rust error's
// discriminant. Checked at compile time, so the two tables cannot drift.
#[allow(clippy::panic, clippy::as_conversions)]
const _: () = {
    assert!(error_code(RotError::Backend) == BrotStatus::BrotBackend as c_int);
    assert!(error_code(RotError::NotProvisioned) == BrotStatus::BrotNotProvisioned as c_int);
    assert!(error_code(RotError::Malformed) == BrotStatus::BrotMalformed as c_int);
    assert!(error_code(RotError::Revoked) == BrotStatus::BrotRevoked as c_int);
    assert!(error_code(RotError::IndexOutOfRange) == BrotStatus::BrotIndexOutOfRange as c_int);
    assert!(error_code(RotError::CounterExhausted) == BrotStatus::BrotCounterExhausted as c_int);
    assert!(error_code(RotError::CounterReserved) == BrotStatus::BrotCounterReserved as c_int);
    assert!(error_code(RotError::Rollback) == BrotStatus::BrotRollback as c_int);
    assert!(error_code(RotError::AnchorMismatch) == BrotStatus::BrotAnchorMismatch as c_int);
    assert!(error_code(RotError::Fault) == BrotStatus::BrotFault as c_int);
    assert!(error_code(RotError::Locked) == BrotStatus::BrotLocked as c_int);
    assert!(
        error_code(RotError::AlreadyProvisioned) == BrotStatus::BrotAlreadyProvisioned as c_int
    );
    assert!(error_code(RotError::BufferSize) == BrotStatus::BrotBufferSize as c_int);
    assert!(error_code(RotError::Unsupported) == BrotStatus::BrotUnsupported as c_int);
    assert!(error_code(RotError::SignatureRejected) == BrotStatus::BrotSignatureRejected as c_int);

    // The default layout's size is quoted in this header and on the porting
    // page. If an edit moves it, the build fails rather than the documentation
    // quietly becoming wrong.
    assert!(Layout::DEFAULT.total_len() == BROT_DEFAULT_REGION_LEN);
    assert!(Layout::MINIMAL.total_len() == BROT_MINIMAL_REGION_LEN);

    // A zeroed `brot_device` must report the class that is never a trust
    // anchor. This is the assertion behind "a port that forgets to set
    // backend_class gets the conservative answer".
    assert!(BrotBackendClass::BrotClassSoftwareMock as u32 == 0);

    // The constants above are written as literals rather than as references to
    // `blockle_rot::layout`, because cbindgen is configured with
    // `parse_deps = false` — a reference to another crate's constant is
    // emitted as nothing at all, and the header silently loses the #define. So
    // the literals are the declaration and these assertions are what keep them
    // equal to the Rust crate's.
    assert!(BROT_LAYOUT_VERSION == layout::LAYOUT_VERSION);
    assert!(BROT_DIGEST_LEN == layout::DIGEST_LEN);
    assert!(BROT_POLICY_STRICT_COUNTER == layout::POLICY_STRICT_COUNTER);
    assert!(BROT_POLICY_UPDATE_STRICTLY_GREATER == layout::POLICY_UPDATE_STRICTLY_GREATER);
    assert!(BROT_POLICY_REQUIRE_SLOT_LOCK == layout::POLICY_REQUIRE_SLOT_LOCK);
};

/// The panic handler for bare-metal builds.
///
/// Unreachable in practice: the core crate denies every panicking construct and
/// the profile is `panic = "abort"`, asserted at compile time at the top of this
/// file. It exists because a freestanding `staticlib` needs one to link.
///
/// It spins rather than resetting. A bootloader that resets on an internal
/// error reboots into the same error, and a device in a reset loop is harder to
/// diagnose than one that is simply stopped — and a watchdog, if the product has
/// one, will do something deliberate about it.
#[cfg(all(target_os = "none", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
