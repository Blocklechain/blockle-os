//! Codegen probe for `pqverify::fi`'s two-predicate fault check.
//!
//! `fi`'s claim is that `VerifyVerdict::accepts` and
//! `VerifyVerdict::accepts_alt` are two different instruction sequences, so a
//! fault that defeats one still has to defeat the other. That is a claim about
//! the *compiled* form, and `tests/fault_injection.rs` cannot check it: it
//! exercises the logic through one monomorphisation and asserts nothing about
//! what the optimiser kept.
//!
//! It did not keep it. An earlier `accepts_alt` carried a bit-for-bit equality
//! against the accept pattern, which made it logically implied by `accepts()`;
//! LLVM proved the implication and deleted the body, so the three commit paths
//! shipped one predicate while the documentation described two.
//!
//! This crate exposes the commit paths as `extern "C"` entry points with opaque
//! arguments and an opaque action, so the optimiser cannot fold the verdict to a
//! constant — which is the situation a real bootloader is in, and the situation
//! in which the predicate must survive. `tools/verify_fi_codegen.py` builds it
//! for each bare-metal target at the shipped release profile and fails if
//! `accepts_alt` is absent from any of the three.

#![no_std]
#![allow(unsafe_code)]

use pqverify::fi::{self, NoEntropy, VerdictCell, VerifyVerdict};

extern "C" {
    /// Defined nowhere. A `staticlib` is not linked, so an undefined symbol is
    /// fine, and an unknown callee is exactly the opaque action the probe needs.
    fn fi_probe_action(slot: *const u32) -> u32;
}

/// Both predicates, observed separately. The baseline: whatever instruction
/// signature `accepts_alt` has, it has it here.
#[no_mangle]
pub extern "C" fn fi_probe_both_predicates(a: u32, b: u32) -> u32 {
    let verdict = VerifyVerdict::from_words(a, b);
    (u32::from(verdict.accepts()) << 1) | u32::from(verdict.accepts_alt())
}

/// `commit_on_accept`, the by-value form.
#[no_mangle]
pub extern "C" fn fi_probe_commit(a: u32, b: u32) -> u32 {
    let verdict = VerifyVerdict::from_words(a, b);
    let mut entropy = NoEntropy;
    let committed = fi::commit_on_accept(verdict, &mut entropy, || unsafe {
        fi_probe_action(core::ptr::null())
    });
    match committed {
        Ok(commitment) => commitment.take(verdict).unwrap_or(0),
        Err(_) => 0,
    }
}

/// `commit_on_accept_cell`, with the cell escaping into the action — the shape
/// the module documentation points a bootloader at.
#[no_mangle]
pub extern "C" fn fi_probe_commit_cell(a: u32, b: u32) -> u32 {
    let verdict = VerifyVerdict::from_words(a, b);
    let cell = VerdictCell::new(verdict);
    let mut entropy = NoEntropy;
    let committed = {
        let escaping = &cell;
        fi::commit_on_accept_cell(escaping, &mut entropy, || unsafe {
            fi_probe_action((escaping as *const VerdictCell).cast::<u32>())
        })
    };
    match committed {
        Ok(commitment) => commitment.take(verdict).unwrap_or(0),
        Err(_) => 0,
    }
}

/// `Commitment::take`, the third check, reached without the two before it.
#[no_mangle]
pub extern "C" fn fi_probe_take(a: u32, b: u32, value: u32) -> u32 {
    let verdict = VerifyVerdict::from_words(a, b);
    let commitment = fi::Commitment::from_parts(value, verdict, verdict.checksum());
    commitment.take(verdict).unwrap_or(0)
}

/// The probe is `no_std` and never runs, so this handler is never reached. It
/// exists because a `staticlib` needs one.
#[panic_handler]
fn panicked(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
