//! The driver-loading demonstration: a correctly-signed driver is loaded and
//! run, and tampered drivers are each refused and never run.
//!
//! This is the evidence for "driver loading goes through the ML-DSA gate". A
//! verifier that only ever accepts proves nothing; the proof is that this
//! harness routes one genuinely-signed driver to a *running* driver through
//! [`crate::gate::authorize_module`] → [`crate::gate::map_and_run`], and routes
//! four mutated containers to a refusal, with `map_and_run` never reached for
//! any of them (a refused load has no [`crate::gate::VerifiedModule`] token to
//! pass it).
//!
//! It is the packaged [`super`] `drivers/` counterpart to the generic
//! module demo in `hw::kmain`: a named driver ([`super::demo_console`]) with
//! declared capabilities, loaded through the same gate and run through
//! [`super::DemoModuleMapper`].
//!
//! Console markers, read by `ci-phase4/run-pvh.sh`:
//!
//! * `MODULE=accepted driver=<name>` — a correctly-signed driver verified,
//!   mapped, and its `init` ran;
//! * `MODULE=refused case=<control> err=<why>` — a container the gate refused;
//! * `MODULE=skipped ...` — the positive case when no signer is compiled in and
//!   the committed fixture is an unsigned placeholder. A skip is never a pass.
//!
//! No cycle, wall-clock, or energy figure is printed: QEMU-TCG has no timing
//! model and none is implied. Signing, when present, is the in-image demo seed
//! (`--features demo-sign`), a cleartext constant exactly like `crates/boot`'s
//! `DEVELOPMENT_SEED` — **not for shipping**; production module signing is the
//! chain's HSM signer.

use blockle_boot::fmt::Sink;

use super::put_line;

/// The anti-rollback floor the demo policy applies. The signed/placeholder
/// container's header counter is at or above it, so the good module clears it.
#[cfg(feature = "mldsa")]
const COUNTER_FLOOR: u32 = 1;

/// Print the demonstration banner (every build path).
fn banner(console: &mut dyn Sink) {
    put_line(console, "");
    put_line(
        console,
        "drivers: PQ-verified driver-load demonstration (QEMU-emulated)",
    );
    put_line(
        console,
        "drivers: a driver is a module; every load routes through authorize_module -> map_and_run",
    );
}

// ---------------------------------------------------------------------------
// Entry points, one per feature shape. Exactly one compiles.
// ---------------------------------------------------------------------------

/// Sign a demo driver in-image, then exercise the gate against it. Used in the
/// bootable kernel (`kernel-bin` pulls in `demo-sign`), so the positive driver
/// load actually runs under QEMU.
#[cfg(feature = "demo-sign")]
#[must_use]
pub fn run_driver_load_demo(console: &mut dyn Sink) -> bool {
    use crate::module::{self, Meta, NAME_MAX, NO_EXIT};

    banner(console);
    put_line(
        console,
        "drivers: signing a demo driver in-image (demo seed in .rodata; NOT a shipping key)",
    );

    // Two identities: the trust root, and a different key for the wrong-key
    // control.
    const DEMO_SEED: [u8; 32] = *b"BLOCKLE-OS DRIVER DEMO SEED v1\0\0";
    const WRONG_SEED: [u8; 32] = *b"BLOCKLE-OS DRIVER WRONG SEED v1\0";
    let (root_pk, sign) = identity(&DEMO_SEED);
    let (wrong_pk, _) = identity(&WRONG_SEED);

    // The driver payload. Arbitrary bytes: the emulated mapper dispatches to the
    // in-kernel demo driver rather than executing these, so no machine code is
    // needed here (the real arch mapper in `hw::mapper` executes real code — see
    // `hw::kmain`). The signature still binds these exact bytes via the manifest.
    let payload: &[u8] = b"blockleos::drivers::demo_console payload (emulated reference driver)";
    let digest = sha256(payload);

    let mut name = [0u8; NAME_MAX];
    let label = super::demo_console::NAME.as_bytes();
    match name.get_mut(..label.len()) {
        Some(slot) => slot.copy_from_slice(label),
        None => {
            put_line(
                console,
                "drivers: FAILED - driver name longer than the manifest allows",
            );
            return false;
        }
    }
    let meta = Meta {
        target_abi: 1,
        name,
        name_len: label.len(),
        payload_len: payload.len() as u64,
        payload_sha256: digest,
        init_offset: 0,
        exit_offset: NO_EXIT,
        capabilities: crate::capabilities::Capabilities::from_bits(
            super::demo_console::CAPABILITIES,
        ),
    };
    let meta_bytes = meta.encode();

    let signature = match sign(&meta_bytes) {
        Some(sig) => sig,
        None => {
            put_line(console, "drivers: FAILED - in-image signer failed");
            return false;
        }
    };

    let mut container = [0u8; 4096];
    let encoded = module::encode(
        &mut container,
        module::KEY_KIND_ML_DSA_44,
        COUNTER_FLOOR,
        true,
        payload,
        &meta_bytes,
        &signature,
    );
    let container = match encoded.and_then(|n| container.get(..n)) {
        Some(bytes) => bytes,
        None => {
            put_line(
                console,
                "drivers: FAILED - demo driver container did not encode",
            );
            return false;
        }
    };

    exercise_with_roots(
        console,
        container,
        root_pk.as_slice(),
        wrong_pk.as_slice(),
        true,
    )
}

/// ML-DSA is compiled in but no signer is: exercise the gate against the
/// committed placeholder fixture. The positive case is `SKIP` (the placeholder
/// is unsigned), the negative controls still run.
#[cfg(all(feature = "mldsa", not(feature = "demo-sign")))]
#[must_use]
pub fn run_driver_load_demo(console: &mut dyn Sink) -> bool {
    banner(console);
    exercise_with_roots(
        console,
        super::fixtures::DEMO_CONSOLE_MODULE,
        super::fixtures::TRUST_ROOT_PUBLIC_KEY,
        super::fixtures::WRONG_ROOT_PUBLIC_KEY,
        super::fixtures::PROVISIONED,
    )
}

/// Without ML-DSA there is no verifier to route a driver load through, so the
/// demonstration cannot run. Say so plainly rather than silently pass.
#[cfg(not(feature = "mldsa"))]
#[must_use]
pub fn run_driver_load_demo(console: &mut dyn Sink) -> bool {
    banner(console);
    put_line(
        console,
        "drivers: ML-DSA is not compiled in; the driver-load demo needs --features mldsa",
    );
    put_line(console, "MODULE=skipped reason=no-mldsa");
    true
}

// ---------------------------------------------------------------------------
// The shared harness (ML-DSA builds).
// ---------------------------------------------------------------------------

/// Parse the trust roots from raw key bytes and run [`exercise`]. Separated so
/// both entry points share the policy and root handling.
#[cfg(feature = "mldsa")]
fn exercise_with_roots(
    console: &mut dyn Sink,
    container: &[u8],
    root_key: &[u8],
    wrong_key: &[u8],
    provisioned: bool,
) -> bool {
    use crate::capabilities::Capabilities;
    use crate::gate::{Policy, TrustRoot};

    let root = match TrustRoot::new(root_key) {
        Ok(root) => root,
        Err(error) => {
            report_refused(console, "setup-root", error.as_str());
            put_line(console, "drivers: FAILED - module trust root did not parse");
            return false;
        }
    };
    let wrong_root = match TrustRoot::new(wrong_key) {
        Ok(root) => root,
        Err(error) => {
            report_refused(console, "setup-wrong-root", error.as_str());
            put_line(
                console,
                "drivers: FAILED - wrong-key control root did not parse",
            );
            return false;
        }
    };
    // Grant exactly what the demo driver declares, so the capability allowlist
    // is exercised rather than waved through.
    let policy = Policy {
        counter_floor: COUNTER_FLOOR,
        granted: Capabilities::from_bits(super::demo_console::CAPABILITIES),
    };

    exercise(console, container, &root, &wrong_root, &policy, provisioned)
}

/// Run the positive case and every negative control against `container`.
#[cfg(feature = "mldsa")]
fn exercise(
    console: &mut dyn Sink,
    container: &[u8],
    root: &crate::gate::TrustRoot<'_>,
    wrong_root: &crate::gate::TrustRoot<'_>,
    policy: &crate::gate::Policy,
    provisioned: bool,
) -> bool {
    let mut all_ok = true;
    all_ok &= positive_case(console, container, root, policy, provisioned);
    all_ok &= negative_case(
        console,
        container,
        root,
        policy,
        provisioned,
        Mutation::TamperPayload,
        "tamper-payload",
    );
    all_ok &= negative_case(
        console,
        container,
        root,
        policy,
        provisioned,
        Mutation::TamperManifest,
        "tamper-manifest",
    );
    all_ok &= negative_case(
        console,
        container,
        root,
        policy,
        provisioned,
        Mutation::CorruptSignature,
        "corrupt-signature",
    );
    all_ok &= negative_case(
        console,
        container,
        root,
        policy,
        provisioned,
        Mutation::ShortSignature,
        "short-signature",
    );
    all_ok &= wrong_key_case(console, container, wrong_root, policy, provisioned);

    if all_ok {
        put_line(
            console,
            "drivers: all driver-load controls behaved as required",
        );
    } else {
        put_line(
            console,
            "drivers: FAILED - a driver-load control misbehaved",
        );
    }
    all_ok
}

/// The positive case. When the container is unprovisioned (placeholder,
/// unsigned) this honestly reports `skipped`, not a pass, and counts as OK.
#[cfg(feature = "mldsa")]
fn positive_case(
    console: &mut dyn Sink,
    container: &[u8],
    root: &crate::gate::TrustRoot<'_>,
    policy: &crate::gate::Policy,
    provisioned: bool,
) -> bool {
    use crate::gate::{authorize_module, map_and_run, LoadPermission};
    use crate::module::Parsed;

    if !provisioned {
        put_line(
            console,
            "MODULE=skipped driver=demo-console reason=unprovisioned (build with --features demo-sign, or sign the fixture)",
        );
        return true;
    }

    let parsed = match Parsed::parse(container) {
        Ok(parsed) => parsed,
        Err(error) => {
            report_refused(console, "positive-parse", error.as_str());
            put_line(console, "drivers: FAIL (the good container did not parse)");
            return false;
        }
    };

    match authorize_module(root, &parsed, policy) {
        LoadPermission::Verified(proof) => {
            if !proof.authorizes_load() {
                put_line(
                    console,
                    "drivers: FAIL (verified token did not authorize the load)",
                );
                return false;
            }
            let payload = parsed.payload();
            // map_and_run demands the token BY VALUE and is the only path to an
            // executable mapping. The mapper runs the driver's init inside.
            let result = {
                let mut mapper = super::DemoModuleMapper::new(&mut *console);
                map_and_run(proof, payload, &mut mapper)
            };
            match result {
                Ok(_running) => {
                    super::put_str(console, "MODULE=accepted driver=");
                    put_line(console, super::demo_console::NAME);
                    true
                }
                Err(error) => {
                    report_refused(console, "positive-map", error.as_str());
                    put_line(
                        console,
                        "drivers: FAIL (map_and_run refused a verified module)",
                    );
                    false
                }
            }
        }
        LoadPermission::Rejected(error) => {
            report_refused(console, "positive-verify", error.as_str());
            put_line(
                console,
                "drivers: FAIL (the correctly-signed driver was refused)",
            );
            false
        }
    }
}

/// A negative control: mutate a copy of `container`, hand it to the gate, and
/// require a refusal. `map_and_run` is never called — a refused load has no
/// token to pass it.
#[cfg(feature = "mldsa")]
fn negative_case(
    console: &mut dyn Sink,
    container: &[u8],
    root: &crate::gate::TrustRoot<'_>,
    policy: &crate::gate::Policy,
    provisioned: bool,
    mutation: Mutation,
    case: &str,
) -> bool {
    use crate::gate::{authorize_module, LoadPermission};
    use crate::module::Parsed;

    let mut buf = [0u8; SCRATCH];
    let mutated = match build_mutated(&mut buf, container, mutation) {
        Some(bytes) => bytes,
        None => {
            super::put_str(console, "drivers: FAIL (could not build control case ");
            super::put_str(console, case);
            put_line(console, ")");
            return false;
        }
    };

    // A structural rejection at parse time is itself a valid refusal.
    let parsed = match Parsed::parse(mutated) {
        Ok(parsed) => parsed,
        Err(error) => {
            report_refused(console, case, error.as_str());
            note_structural_only(console, provisioned, case);
            return true;
        }
    };

    match authorize_module(root, &parsed, policy) {
        LoadPermission::Verified(_proof) => {
            // A mutated container verified. The one outcome that must never
            // happen; do NOT map or run it.
            super::put_str(console, "MODULE=ACCEPTED-A-BAD-ONE case=");
            put_line(console, case);
            put_line(
                console,
                "drivers: FAILED - a tampered driver was authorized",
            );
            false
        }
        LoadPermission::Rejected(error) => {
            report_refused(console, case, error.as_str());
            note_structural_only(console, provisioned, case);
            true
        }
    }
}

/// The wrong-key control: the unmodified good container under the wrong root.
#[cfg(feature = "mldsa")]
fn wrong_key_case(
    console: &mut dyn Sink,
    container: &[u8],
    wrong_root: &crate::gate::TrustRoot<'_>,
    policy: &crate::gate::Policy,
    provisioned: bool,
) -> bool {
    use crate::gate::{authorize_module, LoadPermission};
    use crate::module::Parsed;

    let parsed = match Parsed::parse(container) {
        Ok(parsed) => parsed,
        Err(error) => {
            report_refused(console, "wrong-key-parse", error.as_str());
            return true;
        }
    };
    match authorize_module(wrong_root, &parsed, policy) {
        LoadPermission::Verified(_proof) => {
            put_line(console, "MODULE=ACCEPTED-A-BAD-ONE case=wrong-key");
            put_line(
                console,
                "drivers: FAILED - a driver verified under the wrong key",
            );
            false
        }
        LoadPermission::Rejected(error) => {
            report_refused(console, "wrong-key", error.as_str());
            note_structural_only(console, provisioned, "wrong-key");
            true
        }
    }
}

/// When the base container is unprovisioned, a signature-dependent control
/// cannot distinguish "tamper broke a valid signature" from "the base was never
/// signed". Say so rather than overclaim. (The payload-tamper control is exempt:
/// the gate catches it on the payload digest, before the signature.)
#[cfg(feature = "mldsa")]
fn note_structural_only(console: &mut dyn Sink, provisioned: bool, case: &str) {
    if !provisioned && case != "tamper-payload" {
        super::put_str(console, "drivers: note case=");
        super::put_str(console, case);
        put_line(
            console,
            " base is an unsigned placeholder — this refusal is structural only",
        );
    }
}

/// Print a `MODULE=refused` marker with a case and a short reason.
#[cfg(feature = "mldsa")]
fn report_refused(console: &mut dyn Sink, case: &str, reason: &str) {
    super::put_str(console, "MODULE=refused case=");
    super::put_str(console, case);
    super::put_str(console, " err=");
    put_line(console, reason);
}

// ---------------------------------------------------------------------------
// In-image signing identity (demo-sign only). Mirrors `hw::kmain::identity`.
// ---------------------------------------------------------------------------

/// Derive an ML-DSA-44 identity from a 32-byte seed: its serialised public key
/// and a deterministic signer over a manifest under
/// [`crate::gate::MODULE_CONTEXT`]. The seed is a cleartext constant — a demo
/// identity, not a shipping key.
#[cfg(feature = "demo-sign")]
fn identity(
    seed: &[u8; 32],
) -> (
    [u8; pqverify::mldsa::ML_DSA_44_PUBLIC_KEY_LEN],
    impl Fn(&[u8; crate::module::META_LEN]) -> Option<[u8; pqverify::mldsa::ML_DSA_44_SIGNATURE_LEN]>,
) {
    use fips204::traits::{KeyGen, SerDes, Signer};

    let (public, private) = fips204::ml_dsa_44::KG::keygen_from_seed(seed);
    let public_bytes = public.into_bytes();
    let signer = move |manifest: &[u8; crate::module::META_LEN]| {
        // Deterministic (rnd = 32 zero bytes): no RNG on bare metal, and the
        // demo output is then reproducible run to run.
        private
            .try_sign_with_seed(&[0u8; 32], manifest, crate::gate::MODULE_CONTEXT)
            .ok()
    };
    (public_bytes, signer)
}

/// SHA-256 over `bytes`, for the manifest's payload binding.
#[cfg(feature = "demo-sign")]
fn sha256(bytes: &[u8]) -> [u8; crate::module::DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Byte-level helpers for the mutated control containers (ML-DSA builds).
//
// These only *locate and flip* bytes in a copy; they do not re-implement the
// container's semantics. All arithmetic is checked and all access is bounds-
// checked, under the crate's no-panic lint contract.
// ---------------------------------------------------------------------------

/// Fixed `BLKIMG1` header length.
#[cfg(feature = "mldsa")]
const HEADER_LEN: usize = 16;
/// Per-record TLV header length.
#[cfg(feature = "mldsa")]
const TLV_HEADER_LEN: usize = 8;
/// Offset of the big-endian u32 TLV-region length in the header.
#[cfg(feature = "mldsa")]
const TLV_LEN_OFF: usize = 12;
/// TLV type: the module payload.
#[cfg(feature = "mldsa")]
const TLV_PAYLOAD: u16 = 0x0001;
/// TLV type: the detached signature.
#[cfg(feature = "mldsa")]
const TLV_SIGNATURE: u16 = 0x0002;
/// TLV type: the signed manifest.
#[cfg(feature = "mldsa")]
const TLV_MODULE_META: u16 = 0x0010;
/// Byte within the manifest to flip for the manifest-tamper control: the
/// `name` region (manifest offset 14), which keeps the manifest decodable so
/// the refusal comes from the signature, not a structural decode.
#[cfg(feature = "mldsa")]
const META_NAME_DELTA: usize = 14;
/// A scratch buffer sized for any demo container.
#[cfg(feature = "mldsa")]
const SCRATCH: usize = 4096;

/// Which mutation a negative control applies to a copy of the good container.
#[cfg(feature = "mldsa")]
#[derive(Clone, Copy)]
enum Mutation {
    /// Flip one bit in the PAYLOAD — the gate catches it on the payload digest.
    TamperPayload,
    /// Flip one bit in the MODULE_META manifest — the signature catches it.
    TamperManifest,
    /// Flip one bit in the SIGNATURE — it no longer verifies.
    CorruptSignature,
    /// Shorten the SIGNATURE to a stub, so it is not the tier's length: an
    /// unsigned/short container, rejected as a bad encoding before crypto.
    ShortSignature,
}

/// Copy `source` into `buf`, apply `mutation`, and return the mutated slice.
#[cfg(feature = "mldsa")]
fn build_mutated<'b>(buf: &'b mut [u8], source: &[u8], mutation: Mutation) -> Option<&'b [u8]> {
    let len = source.len();
    buf.get_mut(..len)?.copy_from_slice(source);

    match mutation {
        Mutation::TamperPayload => {
            let (off, _n) = locate_tlv(buf.get(..len)?, TLV_PAYLOAD)?;
            flip_bit(buf, off)?;
        }
        Mutation::TamperManifest => {
            let (off, _n) = locate_tlv(buf.get(..len)?, TLV_MODULE_META)?;
            flip_bit(buf, off.checked_add(META_NAME_DELTA)?)?;
        }
        Mutation::CorruptSignature => {
            let (off, _n) = locate_tlv(buf.get(..len)?, TLV_SIGNATURE)?;
            flip_bit(buf, off)?;
        }
        Mutation::ShortSignature => {
            // Shrink the SIGNATURE record to a 16-byte stub and the TLV region
            // to end right after it; the trailing bytes fall outside the
            // declared region (the parser stops at tlv_len). The signature is
            // then not the tier's length — a bad encoding before any crypto.
            let (val_off, _n) = locate_tlv(buf.get(..len)?, TLV_SIGNATURE)?;
            let stub = 16u32;
            let rec_len_off = val_off.checked_sub(4)?;
            write_u32_be(buf, rec_len_off, stub)?;
            let region_to_val = val_off.checked_sub(HEADER_LEN)?;
            let new_tlv_len = u32::try_from(region_to_val).ok()?.checked_add(stub)?;
            write_u32_be(buf, TLV_LEN_OFF, new_tlv_len)?;
        }
    }

    buf.get(..len)
}

/// Find the `(value_offset, value_len)` of the first TLV record of `want`,
/// walking only the declared TLV region. `None` on any truncation or absence.
#[cfg(feature = "mldsa")]
fn locate_tlv(buf: &[u8], want: u16) -> Option<(usize, usize)> {
    let tlv_len = usize::try_from(read_u32_be(buf, TLV_LEN_OFF)?).ok()?;
    let region_end = HEADER_LEN.checked_add(tlv_len)?;
    if region_end > buf.len() {
        return None;
    }
    let mut pos = HEADER_LEN;
    loop {
        let header_end = pos.checked_add(TLV_HEADER_LEN)?;
        if header_end > region_end {
            return None;
        }
        let type_lo = pos.checked_add(1)?;
        let kind = u16::from_be_bytes([*buf.get(pos)?, *buf.get(type_lo)?]);
        let len_off = pos.checked_add(4)?;
        let value_len = usize::try_from(read_u32_be(buf, len_off)?).ok()?;
        let value_off = header_end;
        let value_end = value_off.checked_add(value_len)?;
        if value_end > region_end {
            return None;
        }
        if kind == want {
            return Some((value_off, value_len));
        }
        pos = value_end;
    }
}

/// Flip the low bit of the byte at `off`, or `None` if out of range.
#[cfg(feature = "mldsa")]
fn flip_bit(buf: &mut [u8], off: usize) -> Option<()> {
    let byte = buf.get_mut(off)?;
    *byte ^= 0x01;
    Some(())
}

/// Read a big-endian u32 at `off`.
#[cfg(feature = "mldsa")]
fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes = buf.get(off..end)?;
    Some(u32::from_be_bytes([
        *bytes.first()?,
        *bytes.get(1)?,
        *bytes.get(2)?,
        *bytes.get(3)?,
    ]))
}

/// Write a big-endian u32 at `off`.
#[cfg(feature = "mldsa")]
fn write_u32_be(buf: &mut [u8], off: usize, value: u32) -> Option<()> {
    let end = off.checked_add(4)?;
    let slot = buf.get_mut(off..end)?;
    slot.copy_from_slice(&value.to_be_bytes());
    Some(())
}
