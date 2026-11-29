//! Verdict assembly and combination, in the verifier core's encoding.
//!
//! Every decision in this crate — "the in-flash key matches the OTP digest",
//! "the image is not older than the device", "the signature verified" — is a
//! [`VerifyVerdict`] from `pqverify::fi`, not a `bool`. That is deliberate and
//! it is the single most important design choice in this layer.
//!
//! ## Why not `bool`
//!
//! A perfect signature check that ends in `if rollback_ok { boot() }` has
//! exactly the weakness `pqverify::fi` exists to remove, moved one level up. A
//! `bool` is one byte with one meaningful bit; flipping it flips the decision
//! and there is no representable value that means "something interfered". Every
//! mitigation in the verifier core would then be guarding the signature branch
//! while the rollback branch next to it sat undefended, which is the easier
//! target because it is reached sooner and takes a fixed number of cycles after
//! reset.
//!
//! So the anti-rollback comparison produces the same three-state, redundantly
//! encoded verdict the signature check does, and the two are combined by
//! [`unanimous`] rather than by `&&`.
//!
//! ## What this module adds to `pqverify::fi`
//!
//! `fi` keeps its mask-assembly helper private and exposes `combine_redundant`,
//! which is specific to the three-way cross-check inside a doubled LMS
//! verification. This module re-derives the assembly from `fi`'s public
//! constants and generalises the combination to N inputs with a positional
//! witness. The constants are `fi`'s, so a verdict built here is the same
//! object `fi::commit_on_accept` and `fi::Commitment::take` validate, and the
//! compile-time assertions below fail the build if that ever stops being true.

use pqverify::fi::{VerifyVerdict, ACCEPT_A, ACCEPT_B, REJECT_A, REJECT_B};

/// The largest number of verdicts [`unanimous`] will combine.
///
/// Small on purpose. The positional witness counts accepts in a `u32`, and a
/// bound far below `u32::MAX` means the count cannot be made to wrap by a long
/// slice. Three inputs covers the decision this crate actually makes — anchor,
/// rollback, signature — and the headroom to eight leaves room for
/// vendor-specific policy gates. A caller that wants more should combine in two
/// stages, so that each stage's witness is still checkable.
pub const MAX_COMBINE: usize = 8;

// Compile-time, so this is a build failure and not a runtime check.
#[allow(clippy::panic)]
const _: () = {
    // The two legal patterns must be complementary pairs and must not collide.
    // `fi` asserts this too; re-asserting it here is what makes "a verdict
    // built in this crate is the same object `fi` validates" a checked claim
    // rather than a comment.
    assert!(ACCEPT_A == !ACCEPT_B);
    assert!(REJECT_A == !REJECT_B);
    assert!(ACCEPT_A != REJECT_A);
    assert!(ACCEPT_A != REJECT_B);
    // An all-zero word pair must be neither. `assemble(false, false)` returns
    // it, and the whole default-deny story rests on it classifying as a fault.
    assert!(ACCEPT_A != 0 && ACCEPT_B != 0);
    assert!(REJECT_A != 0 && REJECT_B != 0);
    assert!(MAX_COMBINE <= 32);
};

/// Assemble a verdict from an accept condition and a reject condition without a
/// branch that can fall through to accept.
///
/// `accept_mask` is all-ones only when `accept` holds, `reject_mask` only when
/// `reject` holds, and the words are ORed together. Four cases, and only one of
/// them accepts:
///
/// | `accept` | `reject` | result |
/// |---|---|---|
/// | true | false | the accept pair |
/// | false | true | the reject pair |
/// | false | false | `(0, 0)` — a fault |
/// | true | true | a non-complementary pair — a fault |
///
/// The third row is the important one: it is what *disagreement between
/// redundant paths* produces, and it is also what a skipped computation that
/// left both conditions unset produces. Neither can accept.
///
/// This is the same construction as `pqverify::fi`'s private `assemble`, built
/// from the same public constants. It is duplicated rather than shared because
/// `fi` does not export it and `fi.rs` is owned by another part of the project;
/// the const block above is what keeps the duplicate honest.
#[inline]
pub fn assemble(accept: bool, reject: bool) -> VerifyVerdict {
    // 0 -> 0x0000_0000, 1 -> 0xFFFF_FFFF, with no branch.
    let accept_mask = 0u32.wrapping_sub(u32::from(accept));
    let reject_mask = 0u32.wrapping_sub(u32::from(reject));

    VerifyVerdict::from_words(
        (ACCEPT_A & accept_mask) | (REJECT_A & reject_mask),
        (ACCEPT_B & accept_mask) | (REJECT_B & reject_mask),
    )
}

/// The accept verdict. A named alias so call sites read as decisions.
#[inline]
pub fn accept() -> VerifyVerdict {
    VerifyVerdict::accept()
}

/// The reject verdict.
#[inline]
pub fn reject() -> VerifyVerdict {
    VerifyVerdict::reject()
}

/// An explicitly faulted verdict.
#[inline]
pub fn fault() -> VerifyVerdict {
    VerifyVerdict::fault()
}

/// Combine several verdicts: accept only if **every** one of them accepts.
///
/// ## Why this is not a fold of `&&`
///
/// `verdicts.iter().all(|v| v.accepts())` is one accumulator and one branch per
/// element, with an accumulator whose initial value is `true`. A fault that
/// shortens the loop — the classic glitch outcome — leaves the accumulator at
/// its initial value and the function returns accept having checked nothing.
/// That is accept-by-default, and it is the exact failure mode
/// `fi::checked_bytes_eq` is built to avoid.
///
/// So this function uses the same two-representations-with-opposite-defaults
/// discipline:
///
/// 1. **Bitwise**: XOR every verdict's words against the accept pattern and OR
///    the differences together. Zero means every verdict was bit-for-bit the
///    accept pair. Reads "accept" when its accumulator is zero, which is also
///    what it is if the loop never ran — accept-by-default on its own.
/// 2. **Positional**: count the verdicts that passed `accepts() && accepts_alt()`
///    and count the iterations taken, and require both to equal the input
///    length. Reads "accept" only after `len` successful iterations, so a
///    skipped or shortened loop cannot produce it.
///
/// Requiring both means a shortened loop makes the two disagree, and
/// disagreement is assembled as a fault.
///
/// Reject requires that every verdict was *either* a clean accept or a clean
/// reject and that at least one was a reject — an honest no. A slice containing
/// anything that is neither is a fault, so a corrupted verdict cannot be
/// laundered into a plain rejection either.
///
/// ## Guards
///
/// An empty slice is a **fault**, not a vacuous accept. A slice longer than
/// [`MAX_COMBINE`] is a fault. A combination that authorises a boot having
/// examined no evidence is the same bug as a skipped comparison, so there is no
/// input to this function that accepts without having looked at something.
pub fn unanimous(verdicts: &[VerifyVerdict]) -> VerifyVerdict {
    if verdicts.is_empty() || verdicts.len() > MAX_COMBINE {
        return fault();
    }
    let Ok(len) = u32::try_from(verdicts.len()) else {
        return fault();
    };

    // --- representation 1: bitwise difference from the accept pattern -------
    let mut diff: u32 = 0;
    // --- representation 2: positional counts --------------------------------
    let mut accepted: u32 = 0;
    let mut rejected: u32 = 0;
    let mut clean: u32 = 0;
    let mut visited: u32 = 0;

    for verdict in verdicts {
        let (a, b) = verdict.raw_words();
        diff |= a ^ ACCEPT_A;
        diff |= b ^ ACCEPT_B;

        // Both of `fi`'s accept predicates, as `fi` itself requires at every
        // one of its own call sites. `accepts_alt` is the one the optimiser
        // tried to delete once; `make verify-codegen` in the root workspace is
        // the guard that it is still in the compiled form, and this call site
        // inherits that guard because it is the same function.
        let is_accept = verdict.accepts() && core::hint::black_box(verdict.accepts_alt());
        let is_reject = verdict.rejects();

        accepted = accepted.wrapping_add(u32::from(is_accept));
        rejected = rejected.wrapping_add(u32::from(is_reject));
        clean = clean.wrapping_add(u32::from(is_accept || is_reject));
        visited = visited.wrapping_add(1);
    }

    let rep_bitwise_all_accept = diff == 0;
    let rep_positional_all_accept = ((accepted ^ len) | (visited ^ len)) == 0;

    // Every input was a legal verdict, the loop ran to completion, and at least
    // one input said no.
    let honest_reject = clean == len && visited == len && rejected > 0 && accepted < len;

    let all_accept = rep_bitwise_all_accept && rep_positional_all_accept;

    assemble(all_accept, honest_reject && !all_accept)
}

/// Combine two verdicts. [`unanimous`] for the common case, without the caller
/// having to name an array.
#[inline]
pub fn both(first: VerifyVerdict, second: VerifyVerdict) -> VerifyVerdict {
    unanimous(&[first, second])
}

/// Turn a verdict into this crate's result, attributing a rejection to a named
/// cause.
///
/// `on_reject` is the error for an honest no — [`crate::RotError::Rollback`],
/// [`crate::RotError::AnchorMismatch`] and so on. A faulted verdict ignores it
/// and returns [`crate::RotError::Fault`], so a fault can never be reported, or
/// logged, as a policy rejection.
///
/// # Errors
///
/// `on_reject` for a clean rejection; [`crate::RotError::Fault`] for anything
/// that is not one of the two legal verdict encodings.
pub fn to_result(
    verdict: VerifyVerdict,
    on_reject: crate::RotError,
) -> Result<(), crate::RotError> {
    match verdict.classify() {
        pqverify::fi::Verdict3::Accept => Ok(()),
        pqverify::fi::Verdict3::Reject => Err(on_reject),
        pqverify::fi::Verdict3::Fault => Err(crate::RotError::Fault),
    }
}
