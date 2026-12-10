//! The module-loader self-test: the evidence `kmain` prints over serial.
//!
//! A verifier that accepts everything passes every positive test, so the only
//! proof it works is that it *refuses*. This self-test runs one positive control
//! and a battery of negative controls against the real [`authorize_module`] gate
//! and prints a gate-readable marker for each, in the format `ci-phase4`'s
//! `run-pvh.sh` / `run-uefi.sh` grep for:
//!
//! * `MODULE=accepted` — a correctly signed module verified under the trust root;
//! * `MODULE=refused`  — a bad module was refused (one per negative control);
//! * `RESULT=PASS` / `RESULT=FAIL` — the overall verdict.
//!
//! It also prints `backend_class=SoftwareMock` so a reader (and the runner's
//! honesty check) can see the demo root is software-modelled, never silicon, and
//! it prints no cycle, wall-clock, or energy figure — none is measurable under
//! QEMU-TCG and the runner hard-fails if one appears.
//!
//! The negative controls are derived from one good, validly-signed fixture by
//! tampering a copy in a caller-supplied scratch buffer, so the only artifacts
//! the integrator must embed are the good container and the two public keys (the
//! trust root and a different, "wrong" key). No allocator is used.
//!
//! This module is behind the `modld-selftest` feature. A shipping kernel built
//! without it has no self-test and, with it off, no way to build a
//! [`VerifiedModule`] except through [`authorize_module`] on a verify `Ok`.

use crate::modld::container::Parsed;
use crate::modld::gate::{authorize_module, LoadPermission, TrustRoot, VerifiedModule};
use crate::modld::loader::{map_and_run, ExecMapper};
use pqverify::fi::VerifyVerdict;

/// A line sink for the self-test. The kernel passes a closure that writes a line
/// to the 16550 UART; the host tests pass one that pushes to a `Vec`.
pub type Emit<'a> = dyn FnMut(&str) + 'a;

/// ML-DSA-44 signature length, the signature-record size a module carries.
const SIG_LEN_44: usize = pqverify::mldsa::ML_DSA_44_SIGNATURE_LEN;

/// Everything the self-test needs, all borrowed — no allocator.
pub struct Fixtures<'a> {
    /// The established trust root (the correct ML-DSA public key + rollback floor).
    pub root: &'a TrustRoot,
    /// A different, valid ML-DSA public key of the same tier: the "wrong key"
    /// the good module must *not* verify under.
    pub wrong_root: &'a TrustRoot,
    /// A good, validly-signed module container (`BLKIMG1`, `key_kind` = ML-DSA).
    pub good: &'a [u8],
    /// Scratch at least `good.len()` bytes, for the tampered copies.
    pub scratch: &'a mut [u8],
}

/// Outcome of a run: how many controls passed, and whether all did.
#[derive(Debug, Clone, Copy, Default)]
pub struct Report {
    /// Controls that behaved as required.
    pub passed: u32,
    /// Controls that did not.
    pub failed: u32,
}

impl Report {
    /// Whether every control passed and at least one ran.
    #[must_use]
    pub const fn ok(&self) -> bool {
        self.failed == 0 && self.passed > 0
    }

    fn record(&mut self, ok: bool) {
        if ok {
            self.passed = self.passed.saturating_add(1);
        } else {
            self.failed = self.failed.saturating_add(1);
        }
    }
}

/// Run the gate self-test (verification only — no module code is executed).
///
/// Prints a marker per control and a final `RESULT=` line, and returns the
/// [`Report`]. This satisfies the runner's accept+refuse markers; to also map
/// and run the good module's `init`, call [`run_with_mapper`].
pub fn run(fixtures: &mut Fixtures<'_>, emit: &mut Emit<'_>) -> Report {
    let mut report = Report::default();
    preamble(emit);

    // Parse the good fixture once. If the embedded fixture is itself broken,
    // that is a build error, not a verifier result — say so and fail.
    let good = match Parsed::parse(fixtures.good) {
        Ok(parsed) => parsed,
        Err(error) => {
            emit("control=setup FAILED: good fixture did not parse");
            emit(error.as_str());
            report.record(false);
            emit("RESULT=FAIL");
            return report;
        }
    };

    // --- positive control -------------------------------------------------
    match authorize_module(fixtures.root, &good) {
        LoadPermission::Verified(module) if module.authorizes_load() => {
            emit("MODULE=accepted");
            emit("control=good verdict=VERIFIED");
            report.record(true);
        }
        other => {
            emit("control=good UNEXPECTEDLY not accepted");
            emit(reason_of(&other));
            report.record(false);
        }
    }

    // --- negative controls ------------------------------------------------
    // wrong key: the good container verified under a different root.
    report.record(expect_refused(
        "wrong-key",
        authorize_module(fixtures.wrong_root, &good),
        emit,
    ));

    // anti-rollback: the same key with a floor raised past the module's counter.
    report.record(anti_rollback_control(&good, fixtures.root, emit));

    // The tamper controls copy `good` into scratch and corrupt one region each.
    match offsets(fixtures.good, &good) {
        Some(off) => {
            report.record(run_tampered("unsigned", fixtures, emit, |buf| {
                wipe(buf, off.signature, SIG_LEN_44);
            }));
            report.record(run_tampered("tampered-payload", fixtures, emit, |buf| {
                flip(buf, off.payload);
            }));
            report.record(run_tampered("tampered-metadata", fixtures, emit, |buf| {
                flip(buf, off.metadata);
            }));
        }
        None => {
            emit("control=tamper SETUP FAILED: could not locate fixture offsets");
            report.record(false);
        }
    }

    // glitched decision: a VerifiedModule whose verdict was corrupted to Fault
    // must be denied by authorizes_load (and therefore by map_and_run).
    let glitched = VerifiedModule::with_injected_verdict_for_selftest(1, VerifyVerdict::fault());
    if glitched.authorizes_load() {
        emit("control=glitched-verdict UNEXPECTEDLY authorized");
        report.record(false);
    } else {
        emit("MODULE=refused");
        emit("control=glitched-verdict verdict=FAULT");
        report.record(true);
    }

    emit(result_line(&report));
    report
}

/// Run the self-test and additionally map and run the good module's `init`
/// through a kernel-supplied [`ExecMapper`], reporting its result.
///
/// # Safety
///
/// Maps verified module bytes executable and calls into them; see
/// [`map_and_run`]. The `mapper` must uphold the `W^X`/bounds contract.
pub unsafe fn run_with_mapper<M: ExecMapper + ?Sized>(
    fixtures: &mut Fixtures<'_>,
    mapper: &mut M,
    emit: &mut Emit<'_>,
) -> Report {
    let mut report = run(fixtures, emit);

    let good = match Parsed::parse(fixtures.good) {
        Ok(parsed) => parsed,
        Err(_) => return report,
    };
    if let LoadPermission::Verified(proof) = authorize_module(fixtures.root, &good) {
        match good.image() {
            Ok(image) => {
                // SAFETY: `proof` is a VerifiedModule for exactly this image,
                // and the caller's `mapper` upholds the W^X/bounds contract.
                match unsafe { map_and_run(proof, &image, mapper) } {
                    Ok(running) if running.init_result() == 0 => {
                        emit("MODULE=init-ran rc=0");
                        report.record(true);
                    }
                    Ok(_) => {
                        emit("control=init UNEXPECTED non-zero rc");
                        report.record(false);
                    }
                    Err(error) => {
                        emit("control=init map_and_run failed");
                        emit(error.as_str());
                        report.record(false);
                    }
                }
            }
            Err(_) => {
                emit("control=init could not split good image");
                report.record(false);
            }
        }
    }

    emit(result_line(&report));
    report
}

// ------------------------------------------------------------------ helpers

fn preamble(emit: &mut Emit<'_>) {
    emit("modld-selftest: BlockleOS Phase 4 module loader (QEMU-emulated)");
    emit("backend_class=SoftwareMock");
    emit("note=functional correctness and image size only; no performance figures");
}

const fn result_line(report: &Report) -> &'static str {
    if report.ok() {
        "RESULT=PASS"
    } else {
        "RESULT=FAIL"
    }
}

fn reason_of(perm: &LoadPermission) -> &'static str {
    match perm {
        LoadPermission::Verified(_) => "verdict=VERIFIED",
        LoadPermission::Rejected(error) => error.as_str(),
    }
}

/// Require a permission to be a refusal; emit the marker and return whether it was.
fn expect_refused(control: &str, perm: LoadPermission, emit: &mut Emit<'_>) -> bool {
    match perm {
        LoadPermission::Rejected(error) => {
            emit("MODULE=refused");
            emit(control);
            emit(error.as_str());
            true
        }
        LoadPermission::Verified(_) => {
            emit("control UNEXPECTEDLY accepted:");
            emit(control);
            false
        }
    }
}

/// Copy `good` into scratch, apply `tamper`, authorize, and require a refusal.
fn run_tampered<F: FnOnce(&mut [u8])>(
    control: &str,
    fixtures: &mut Fixtures<'_>,
    emit: &mut Emit<'_>,
    tamper: F,
) -> bool {
    let len = fixtures.good.len();
    let dst = match fixtures.scratch.get_mut(..len) {
        Some(dst) => dst,
        None => {
            emit("control scratch TOO SMALL:");
            emit(control);
            return false;
        }
    };
    dst.copy_from_slice(fixtures.good);
    tamper(dst);

    let perm = match Parsed::parse(dst) {
        Ok(parsed) => authorize_module(fixtures.root, &parsed),
        // A structural break from tampering is itself a refusal.
        Err(error) => LoadPermission::Rejected(error),
    };
    expect_refused(control, perm, emit)
}

fn anti_rollback_control(good: &Parsed<'_>, root: &TrustRoot, emit: &mut Emit<'_>) -> bool {
    let counter = match good.image() {
        Ok(image) => image.meta().security_counter(),
        Err(_) => {
            emit("control=anti-rollback SETUP FAILED");
            return false;
        }
    };
    let raised = counter.saturating_add(1);
    let strict = match TrustRoot::new_with_tier(root.as_bytes(), root.tier(), raised) {
        Ok(strict) => strict,
        Err(_) => {
            emit("control=anti-rollback SETUP FAILED");
            return false;
        }
    };
    expect_refused("anti-rollback", authorize_module(&strict, good), emit)
}

/// Absolute byte offsets into the good container, for in-place tampering.
struct Offsets {
    signature: usize,
    metadata: usize,
    payload: usize,
}

fn offsets(good_bytes: &[u8], good: &Parsed<'_>) -> Option<Offsets> {
    let image = good.image().ok()?;
    let base = good_bytes.as_ptr() as usize;
    let signature = (good.signature().as_ptr() as usize).checked_sub(base)?;
    let body = (good.signed_bytes().as_ptr() as usize).checked_sub(base)?;
    // Flip a metadata byte that leaves the block structurally valid (the ABI
    // version, offset 6), so the refusal comes from the signature no longer
    // covering the altered metadata rather than from a structural parse error.
    let metadata = body.checked_add(6)?;
    let payload = body.checked_add(image.meta().total_len())?;
    if signature >= good_bytes.len() || metadata >= good_bytes.len() || payload >= good_bytes.len()
    {
        return None;
    }
    Some(Offsets {
        signature,
        metadata,
        payload,
    })
}

fn flip(buf: &mut [u8], off: usize) {
    if let Some(byte) = buf.get_mut(off) {
        *byte ^= 0x01;
    }
}

fn wipe(buf: &mut [u8], off: usize, len: usize) {
    // Clamp the end to the buffer so a signature that runs to the very end is
    // still wiped (never silently skipped, which would make the "unsigned"
    // control accept and the self-test pass for the wrong reason).
    let want = off.saturating_add(len);
    let end = if want > buf.len() { buf.len() } else { want };
    if let Some(region) = buf.get_mut(off..end) {
        for byte in region.iter_mut() {
            *byte = 0;
        }
    }
}
