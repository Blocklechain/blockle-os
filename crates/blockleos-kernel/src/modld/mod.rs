//! `modld` — the BlockleOS Phase 4 PQ-verified module loader.
//!
//! **Reference / emulated.** Everything in this module runs under QEMU-TCG for
//! *functional correctness and size only*. There is no timing, cycle, or energy
//! figure here and none is implied — QEMU has no pipeline, bus, or power model.
//! The demo trust root is software-modelled, not silicon (see
//! [`container::FLAG_SOFTWARE_MODELLED_ROT`]); "verified before it ran" bottoms
//! out in firmware integrity, which is a hardware property. The honesty
//! discipline is the same one `docs/phase3-boot-image.md` carries.
//!
//! # What this module does
//!
//! It is the headline Phase 4 deliverable: parse a signed module blob, verify it
//! with ML-DSA through [`pqverify`] against the kernel trust root, and load/run
//! it **only** on a `#[must_use]` authorization that is unforgeable by
//! construction. A good module loads; an unsigned, tampered, wrong-key, or
//! glitched module is refused and never mapped executable.
//!
//! It consumes `pqverify`'s public API only. It does **not** modify
//! `crates/pqverify` or `crates/pqverify-ffi`: the module context string
//! ([`gate::MODULE_CONTEXT`]), the `#[must_use]` load token
//! ([`gate::VerifiedModule`]), and the `BLKIMG1`-extended container
//! ([`container`]) all live here and reach the verifier through
//! [`pqverify::mldsa::verify_with_context`].
//!
//! # The pieces
//!
//! | Module | Role |
//! |---|---|
//! | [`container`] | heapless reader for the `BLKIMG1`/`"BLKI"` signed-module format |
//! | [`meta`] | the fixed-layout, signed `MODULE_META` block |
//! | [`digest`] | SHA-256 for the payload self-consistency check (not the trust anchor) |
//! | [`gate`] | the one decision: [`gate::authorize_module`] → [`gate::LoadPermission`] |
//! | [`loader`] | [`loader::map_and_run`], the sole executable-mapping entry, by-value token |
//! | [`selftest`] | the positive + negative controls `kmain` prints over serial |
//!
//! # Why the gate cannot be skipped (build-time)
//!
//! The discipline is the one `crates/boot` uses for `VerifiedImage` and
//! `crates/uefi-loader` for its `Authorization`:
//!
//! * [`gate::VerifiedModule`] has no public constructor, no `Default`, and no
//!   `From<bool>`. Outside the `modld-selftest` feature, the only way to obtain
//!   one is [`gate::authorize_module`] returning
//!   [`gate::LoadPermission::Verified`], which happens only on a verify `Ok`.
//! * [`loader::map_and_run`] is the only function that relocates, maps
//!   executable, and jumps into a module, and it takes [`gate::VerifiedModule`]
//!   **by value**. A load path that never verified has no token to pass.
//!
//! So a `map_and_run`-without-verify spike does not type-check. The intended
//! usage, and the shape of the spike that must *fail* to build, are:
//!
//! ```text
//! // Compiles: the token flows from the gate, by value, into map_and_run.
//! let perm = authorize_module(&root, &container);
//! if let LoadPermission::Verified(proof) = perm {
//!     // proof: VerifiedModule — moved into map_and_run below
//!     let running = unsafe { map_and_run(proof, &image, &mut mapper)? };
//! }
//!
//! // Does NOT compile: there is no VerifiedModule to pass. `authorize_module`
//! // was never called, so nothing of that type exists at this call site.
//! let running = unsafe { map_and_run(/* ??? no token */, &image, &mut mapper)? };
//! ```
//!
//! The authoritative build-time proof is a `trybuild` compile-fail case the
//! integrator wires under `crates/blockleos-kernel/tests/ui/` (that path is
//! outside this lane); the reference source for it is in
//! `docs/phase4-kernel.md`. The type discipline above is what makes that case
//! fail to build.

pub mod container;
pub mod digest;
pub mod error;
pub mod gate;
pub mod loader;
pub mod meta;

#[cfg(any(test, feature = "modld-selftest"))]
pub mod selftest;

// -- the surface a caller (kmain / the UEFI loader) uses ---------------------

pub use container::{ModuleImage, Parsed};
pub use error::ModuleError;
pub use gate::{
    authorize_module, authorize_module_redundant, tier_for_key_kind, verdict_authorizes,
    LoadPermission, TrustRoot, VerifiedModule, MODULE_CONTEXT,
};
pub use loader::{map_and_run, ExecMapper, ModuleInit, Running};
pub use meta::{ModuleMeta, MAX_NAME_LEN};
