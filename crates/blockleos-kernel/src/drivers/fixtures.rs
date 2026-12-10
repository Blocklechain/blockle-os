//! Signed-driver fixtures for the Phase 4 verified-load demonstration.
//!
//! These bytes are *data*, embedded into the kernel image at build time, so the
//! driver-loading demonstration ([`super::sample`]) has a concrete signed
//! `BLKIMG1` module container to route through the gate and a trust root to
//! verify it against. The demo is **QEMU-emulated**: nothing here has run on
//! hardware, and no byte below is a measurement.
//!
//! The container is in the format [`crate::module`] reads: a `BLKIMG1` header
//! (`key_kind = 3`, ML-DSA-44) carrying a `PAYLOAD` record, a 110-byte
//! `MODULE_META` manifest (the slice the signature covers, binding the payload
//! by length and SHA-256), and a detached `SIGNATURE` record.
//!
//! # Provisioning (why the positive case is `SKIP` until you sign)
//!
//! An ML-DSA signature can only be produced by a signer, and signing lives in
//! the host tool `tools/blockle-sign` — never in the device, never in
//! `pqverify`. This file therefore ships a **well-formed but unsigned**
//! placeholder: correct `BLKIMG1` framing and a correct manifest (so the parser
//! and the gate's payload-digest check pass), but a 2420-byte `SIGNATURE` that
//! is all zeroes. A zero signature does not verify, so [`PROVISIONED`] is
//! `false`, the positive load is reported as `SKIP`, not a pass, and the demo
//! does not claim a verified driver it does not have.
//!
//! The negative controls do **not** need provisioning: the payload-tamper
//! control is caught by the gate's digest check before any signature, and the
//! others are honest structural refusals even against an unsigned base (the
//! harness labels them so).
//!
//! To provision the positive case, regenerate the three files in
//! `src/drivers/fixtures/` with the host signer's module lane and flip
//! [`PROVISIONED`] to `true` in the same change:
//!
//! ```text
//! # host, not the device — the signer self-verifies through pqverify at pack time:
//! blockle-sign module \
//!     --in  demo-console.payload.bin \
//!     --meta-name demo-console \
//!     --capabilities console \
//!     --tier ml-dsa-44 \
//!     --security-counter 1 \
//!     --context BlosMod1 \
//!     --out        crates/blockleos-kernel/src/drivers/fixtures/demo_console.blkmod \
//!     --emit-public-key crates/blockleos-kernel/src/drivers/fixtures/trust_root.mldsa44.pub
//! ```

/// The signed `BLKIMG1` module container for the demo-console driver.
///
/// Placeholder until provisioned (see the module docs): correct framing and
/// manifest, a zero 2420-byte signature. The parser accepts the framing and the
/// gate accepts the payload digest; the verifier rejects the zero signature.
pub const DEMO_CONSOLE_MODULE: &[u8] = include_bytes!("fixtures/demo_console.blkmod");

/// The ML-DSA-44 public key the demo module is signed under — the kernel's
/// module trust root for this demonstration.
///
/// On a product this is established by the measured-boot chain before `kmain`;
/// here it is a compiled-in development root, exactly as `crates/boot`'s
/// `DEVELOPMENT_SEED` identity and the UEFI loader's `TRUST_ROOT_PUB` are. It is
/// 1312 bytes (the ML-DSA-44 public-key length) so `crate::gate::TrustRoot::new`
/// parses it; the placeholder content is all zeroes.
pub const TRUST_ROOT_PUBLIC_KEY: &[u8] = include_bytes!("fixtures/trust_root.mldsa44.pub");

/// A correctly-sized but *different* ML-DSA-44 public key, used by the wrong-key
/// negative control: a container that verifies under the real root must be
/// refused under this one. 1312 bytes, distinct from [`TRUST_ROOT_PUBLIC_KEY`].
pub const WRONG_ROOT_PUBLIC_KEY: &[u8] = include_bytes!("fixtures/wrong_root.mldsa44.pub");

/// Whether [`DEMO_CONSOLE_MODULE`] carries a real signature produced by the
/// host signer.
///
/// `false` while the shipped placeholder (zero signature) is in place: the
/// positive load is then reported as `SKIP`, never a pass. Set to `true` in the
/// same change that drops a signer-produced container and its matching root
/// into `src/drivers/fixtures/`.
pub const PROVISIONED: bool = false;
