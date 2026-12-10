//! Mapping a verified module executable and running its `init`.
//!
//! [`map_and_run`] is the **only** function in the kernel that relocates module
//! bytes, maps them executable, and transfers control into them. It takes a
//! [`VerifiedModule`] **by value**. A [`VerifiedModule`] is constructible only
//! inside [`super::gate::authorize_module`] on a verify `Ok` (outside the
//! self-test feature), so a load path that skipped the gate has nothing to pass
//! here and does not compile — the same build-time guarantee `crates/boot` gets
//! from `VerifiedImage` gating its jump.
//!
//! # Why the mapping itself is behind a trait
//!
//! Turning bytes into executable memory under `W^X`, with the correct page
//! permissions, is arch- and kernel-specific: it needs the kernel's physical
//! frame allocator and its page tables. Rather than hard-wire one, this module
//! takes an [`ExecMapper`] the kernel supplies. That keeps the *gate discipline*
//! — the by-value token, the refuse-on-non-`Accept` rule — expressed in portable
//! code that is exercised in unit tests with a stub mapper, while the real
//! paging lives in the kernel's arch layer.
//!
//! **Honesty:** mapping `W^X` / `NX` / `SMEP` and calling `init` are exercised
//! *functionally* under QEMU-TCG. That a page marked non-writable-executable is
//! actually *enforced* against a hostile module is a hardware property
//! (**needs-silicon**), as is any real device interaction the module performs
//! beyond QEMU-modelled devices. No timing or energy figure is produced.

use crate::modld::container::ModuleImage;
use crate::modld::error::ModuleError;
use crate::modld::gate::VerifiedModule;

/// A module `init` entry: `extern "C" fn() -> i32`, returning `0` on success.
///
/// The ABI is fixed and minimal on purpose; a richer kernel-services handle is
/// passed out of band by the [`ExecMapper`] the kernel supplies, not through
/// this signature, so the loader does not bake a services struct layout into
/// the module ABI here.
pub type ModuleInit = unsafe extern "C" fn() -> i32;

/// The arch/kernel-supplied step that turns verified module bytes into an
/// executable mapping under `W^X`.
///
/// # Safety
///
/// An implementor must map the module's code read+execute and never
/// writable-and-executable at the same time, place it so that the metadata's
/// `init_offset` lands on a valid instruction boundary within the returned
/// region, and return a base pointer valid for at least `image.payload().len()`
/// bytes. The loader relies on all three; it cannot check them from here.
pub unsafe trait ExecMapper {
    /// Relocate (if the payload carries relocations) and map `image`'s payload
    /// as executable, returning the base address it was mapped at.
    ///
    /// # Errors
    ///
    /// A [`ModuleError`] if the kernel cannot allocate frames or map the range.
    ///
    /// # Safety
    ///
    /// The caller guarantees `image` is a [`VerifiedModule`]-backed image: its
    /// bytes verified under the trust root. The implementor still must uphold
    /// the `W^X` and bounds contract above.
    unsafe fn map_module(&mut self, image: &ModuleImage<'_>) -> Result<*const u8, ModuleError>;
}

/// A module that was mapped and whose `init` ran.
#[derive(Debug, Clone, Copy)]
pub struct Running {
    base: *const u8,
    payload_len: usize,
    init_result: i32,
}

impl Running {
    /// The base address the module was mapped at.
    #[must_use]
    pub const fn base(&self) -> *const u8 {
        self.base
    }

    /// The payload length that was mapped.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// The `i32` the module's `init` returned (`0` is success by convention).
    #[must_use]
    pub const fn init_result(&self) -> i32 {
        self.init_result
    }
}

/// Map a verified module executable and call its `init`.
///
/// Consumes the [`VerifiedModule`] token by value: this is the only way to reach
/// an executable mapping, and the token is the proof the bytes were verified.
///
/// The verdict is re-checked here, not merely trusted from construction: a token
/// whose fault-hardened verdict does not classify as `Accept` (a glitch, or the
/// two comparison paths disagreeing) is refused and nothing is mapped. The token
/// also carries the verified payload length, which must match the image handed
/// in, so a caller cannot verify one module and map another.
///
/// # Errors
///
/// * [`ModuleError::Faulted`] if the token's verdict is not a clean `Accept`.
/// * [`ModuleError::PayloadLenMismatch`] if `image` is not the one that was
///   verified (its payload length differs from the token's).
/// * [`ModuleError::BadMetadata`] if the metadata's `init_offset` does not land
///   inside the payload.
/// * whatever the [`ExecMapper`] returns if the mapping fails.
///
/// # Safety
///
/// Calling a freshly mapped module's `init` runs module-supplied machine code.
/// The verification gate establishes that code's *authenticity*; it does not and
/// cannot establish that the code is non-malicious, so capability enforcement
/// and memory isolation remain the kernel's job (and real isolation is
/// **needs-silicon**). This function is `unsafe` to make that transfer of
/// control explicit at every call site.
pub unsafe fn map_and_run<M: ExecMapper + ?Sized>(
    proof: VerifiedModule,
    image: &ModuleImage<'_>,
    mapper: &mut M,
) -> Result<Running, ModuleError> {
    // The fault-hardened re-check. Fault and Reject are both denied here.
    if !proof.authorizes_load() {
        return Err(ModuleError::Faulted);
    }

    // The token proves *which* module was verified. Refuse to map a different one.
    let payload = image.payload();
    if proof.payload_len() != payload.len() {
        return Err(ModuleError::PayloadLenMismatch);
    }

    let init_offset =
        usize::try_from(image.meta().init_offset()).map_err(|_| ModuleError::BadMetadata)?;
    if init_offset >= payload.len() {
        return Err(ModuleError::BadMetadata);
    }

    // SAFETY: `image` is backed by a `VerifiedModule`, so its bytes verified
    // under the trust root; the caller of `map_and_run` (also `unsafe`) upholds
    // that. The `ExecMapper` contract requires a `W^X` mapping valid for the
    // whole payload with `init_offset` on an instruction boundary.
    let base = unsafe { mapper.map_module(image)? };

    // SAFETY: `init_offset < payload.len()`, checked above, and the mapper
    // guarantees `base` is valid for `payload.len()` bytes, so `base +
    // init_offset` is within the mapped region. `wrapping_add` cannot overflow
    // UB-wise here and keeps the no-arithmetic-side-effects contract; the bound
    // check already ruled out an out-of-range offset.
    let entry_ptr = base.wrapping_add(init_offset);

    // SAFETY: the mapper placed a valid `extern "C" fn() -> i32` at
    // `init_offset` (its contract), the region is mapped executable, and the
    // ABI matches `ModuleInit`. Transmuting a code pointer to a matching fn
    // pointer and calling it is the handoff this function exists to perform;
    // it is the one point where verified module code starts executing.
    let init: ModuleInit = unsafe { core::mem::transmute::<*const u8, ModuleInit>(entry_ptr) };
    // SAFETY: as above — calling the module's verified `init`.
    let init_result = unsafe { init() };

    Ok(Running {
        base,
        payload_len: payload.len(),
        init_result,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::panic
)]
mod tests {
    use super::*;
    use crate::modld::container::Parsed;
    use pqverify::fi::VerifyVerdict;

    /// A stub mapper that records the call and returns a pointer into a
    /// caller-owned buffer, so `map_and_run`'s control flow is exercised on the
    /// host without real paging. It never actually jumps: the payload's
    /// `init_offset` points at a tiny host function we placed, so the call is to
    /// known-good host code. (On the kernel, the mapper maps the module's own
    /// `.text`.)
    struct StubMapper {
        base: *const u8,
        calls: u32,
    }

    // SAFETY: the stub returns a base pointing at a region the test keeps alive
    // for the duration of the call and whose `init_offset` is a valid host fn.
    unsafe impl ExecMapper for StubMapper {
        unsafe fn map_module(
            &mut self,
            _image: &ModuleImage<'_>,
        ) -> Result<*const u8, ModuleError> {
            self.calls += 1;
            Ok(self.base)
        }
    }

    extern "C" fn host_init_ok() -> i32 {
        0
    }

    /// Build a parseable container (4-byte payload) into the two buffers and
    /// return the container length.
    fn build(bodybuf: &mut [u8], buf: &mut [u8]) -> usize {
        let bl =
            crate::modld::container::tests::build_body(bodybuf, b"m", b"\x00\x00\x00\x00", 0, 0);
        crate::modld::container::tests::build_container(buf, 3, 0, &bodybuf[..bl], &[0u8; 2420])
    }

    #[test]
    fn faulted_token_is_refused_and_mapper_never_called() {
        let mut bodybuf = [0u8; 256];
        let mut buf = [0u8; 4096];
        let n = build(&mut bodybuf, &mut buf);
        let parsed = Parsed::parse(&buf[..n]).unwrap();
        let image = parsed.image().unwrap();

        let proof = VerifiedModule::with_injected_verdict_for_selftest(4, VerifyVerdict::fault());
        let mut mapper = StubMapper {
            base: host_init_ok as usize as *const u8,
            calls: 0,
        };
        // SAFETY: test; the stub mapper does not actually map.
        let r = unsafe { map_and_run(proof, &image, &mut mapper) };
        assert_eq!(r.err(), Some(ModuleError::Faulted));
        assert_eq!(mapper.calls, 0, "a faulted token must not reach the mapper");
    }

    #[test]
    fn length_mismatch_is_refused() {
        let mut bodybuf = [0u8; 256];
        let mut buf = [0u8; 4096];
        let n = build(&mut bodybuf, &mut buf);
        let parsed = Parsed::parse(&buf[..n]).unwrap();
        let image = parsed.image().unwrap();

        // Accept verdict, but the token claims a different payload length.
        let proof =
            VerifiedModule::with_injected_verdict_for_selftest(999, VerifyVerdict::accept());
        let mut mapper = StubMapper {
            base: host_init_ok as usize as *const u8,
            calls: 0,
        };
        // SAFETY: test.
        let r = unsafe { map_and_run(proof, &image, &mut mapper) };
        assert_eq!(r.err(), Some(ModuleError::PayloadLenMismatch));
        assert_eq!(mapper.calls, 0);
    }

    #[test]
    fn accepted_token_maps_and_calls_init() {
        // payload is 4 bytes; init_offset 0 maps to the start, where the stub's
        // base points at `host_init_ok`. This exercises the full call path.
        let mut bodybuf = [0u8; 256];
        let mut buf = [0u8; 4096];
        let n = build(&mut bodybuf, &mut buf);
        let parsed = Parsed::parse(&buf[..n]).unwrap();
        let image = parsed.image().unwrap();

        let proof = VerifiedModule::with_injected_verdict_for_selftest(4, VerifyVerdict::accept());
        let mut mapper = StubMapper {
            base: host_init_ok as usize as *const u8,
            calls: 0,
        };
        // SAFETY: the stub base points at a real `extern "C" fn() -> i32`
        // (`host_init_ok`) with init_offset 0, so the transmute+call lands on
        // valid host code for the test.
        let running = unsafe { map_and_run(proof, &image, &mut mapper) }.unwrap();
        assert_eq!(mapper.calls, 1);
        assert_eq!(running.init_result(), 0);
        assert_eq!(running.payload_len(), 4);
    }
}
