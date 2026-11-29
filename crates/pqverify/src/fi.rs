//! Fault-injection hardening for the accept/reject decision.
//!
//! ## The instruction this module exists to protect
//!
//! A firmware verifier ends in one branch. Everything before it — the hash, the
//! Merkle climb, the parameter checks — is arithmetic that an attacker cannot
//! steer. The branch is different: it is a single machine instruction whose
//! input is a single bit, and the attacker is holding the device. A clock glitch,
//! a voltage spike, an EM pulse or a laser on the die can skip that instruction
//! or invert the flag it reads. When that works, the signature check is still
//! cryptographically perfect and the device boots the attacker's image anyway.
//!
//! This is not theoretical and it is not exotic. Glitching a comparison is the
//! standard entry move against a locked bootloader, the equipment is a few
//! hundred dollars, and most post-quantum bootloader work does not address it at
//! all — it stops at "we verified the signature correctly".
//!
//! ## What this module does
//!
//! | Mitigation | Mechanism |
//! |---|---|
//! | Verdict cannot be a bare bool | [`VerifyVerdict`] is two complementary 32-bit words with fixed patterns 16 bits apart; any single flip gives a third state |
//! | Default-deny with no accept fall-through | the verdict is assembled branchlessly from masks; an unset mask yields `(0, 0)`, which is a fault, not an accept |
//! | Independent comparison paths | [`checked_bytes_eq`] runs a forward OR-fold, a reverse rotate-and-sum fold, and the crate's reference `bytes_eq`; all three must be unanimous |
//! | Two different result representations | bitwise-difference-is-empty, *and* positional counts of visited/equal/unequal bytes |
//! | A skipped comparison cannot accept | the count representation's "equal" witness is `matched == len`, which a skipped or shortened loop cannot produce |
//! | Double verification of the whole signature | [`verify_lms_redundant`] recomputes the LMS root twice and cross-checks three ways |
//! | Re-check of the *caller's* verdict after the action | [`commit_on_accept`] re-validates the verdict it was handed after the action and gates the result behind [`Commitment::take`], which checks a third time. This is **not** a defence against a RAM glitch during the action — see below |
//! | Randomised timing | [`jitter`] burns a caller-entropy-derived number of iterations around each decision |
//!
//! ## What this module does not do, stated plainly
//!
//! * It does not make a glitch impossible. It makes a *single* well-placed
//!   glitch produce a hard failure instead of an accept. Converting a reject
//!   into an accept requires flipping at least [`MIN_FLIPS_REJECT_TO_ACCEPT`]
//!   bits across two words, consistently, in the same instant.
//! * No glitch campaign has been run against real silicon. Nothing here is
//!   backed by a measured success-rate reduction, because nothing has been
//!   measured. What is tested is the logic: `tests/fault_injection.rs` injects
//!   simulated faults at each seam and asserts each one is caught. That is a
//!   claim about the code, not about a device.
//! * **The post-action re-check is not effective against a glitch that lands on
//!   the verdict in RAM while the action runs, on any current target, in either
//!   form.** The crate forbids `unsafe`, so it has no volatile access, and
//!   [`core::hint::black_box`] and `Cell` are both optimisation-level
//!   constructs: neither compels the compiler to reload a value it has already
//!   proved. Measured on `thumbv6m-none-eabi` at the workspace release profile,
//!   each re-check site in [`commit_on_accept`] compiles to storing the
//!   constants the compiler proved must be in the verdict and loading them
//!   straight back, so a corrupted caller copy is not observable there.
//!   [`commit_on_accept_cell`] does emit real loads from the cell when the cell
//!   escapes into an opaque action, and its re-check's reads go through a
//!   barriered pointer so the loads cannot be forwarded from a known store —
//!   but "cannot be forwarded in the builds we disassembled" is not the same
//!   claim as "is a volatile access", and this module does not make the
//!   stronger one. What the re-checks *do* defend is a verdict corrupted
//!   between the decision and [`Commitment::take`] by anything the optimiser
//!   cannot see through: another core, a DMA engine, a debug probe, or an
//!   earlier boot stage. Closing the RAM-glitch gap needs a volatile cell,
//!   which needs one audited `unsafe` module, and that has not been written.
//! * Jitter is only as good as the entropy the caller supplies. [`NoEntropy`]
//!   exists so the API is usable before an RNG is up, and it provides no timing
//!   resistance whatsoever.
//! * The "two independent predicates" claim is only true if the optimiser keeps
//!   both. It did not, until [`VerifyVerdict::accepts_alt`] was rewritten; see
//!   that function for what went wrong and `make verify-codegen` for the guard
//!   that now checks it per target.
//!
//! ## Using it from a bootloader
//!
//! Illustrative shape, not a compilable example: `key`, `image`, `sig` and
//! `rng` are the caller's, and the `?`s need an enclosing function. Fenced as
//! `text` rather than `ignore` so rustdoc does not register it as a runnable
//! doctest — `cargo test -- --ignored` (which is how the exhaustive sweeps are
//! run) compiles `ignore`d blocks, and this one cannot compile.
//!
//! ```text
//! // `verify_lms_redundant_checked` is the default: `Ok(())` means accepted,
//! // which is the same shape as `lms::verify`. The verdict-returning
//! // `verify_lms_redundant` carries a *reject* in its `Ok` value, so
//! // `verify_lms_redundant(..)?;` means "accepted" and nothing else — only use
//! // it when you are going to classify the verdict yourself.
//! fi::verify_lms_redundant_checked(&key, image, sig, &mut rng)?;
//! let verdict = fi::VerifyVerdict::accept();
//! // Nothing has been authorised yet. The verdict is data, not control flow.
//! let commitment = fi::commit_on_accept(verdict, &mut rng, || entry_point_of(image))?;
//! // Still nothing. `take` is the third check, and it is the only way to get
//! // the address out.
//! let entry = commitment.take(verdict)?;
//! jump(entry);
//! ```
//!
//! The shape is deliberate: the expensive, attacker-visible work (`jump`) is
//! separated from the decision by two re-checks, so a glitch that lands on the
//! first branch still has to land on the other two.

use crate::conv::{bytes_eq, u32_at};
use crate::{hss, lms};
use crate::{Error, Verified};

// ---------------------------------------------------------------------------
// The verdict encoding
// ---------------------------------------------------------------------------

/// Word `a` of an accept verdict.
///
/// The four constants in this module are chosen, not arbitrary:
///
/// * Each has Hamming weight 16, so a fault that clears a register (`0x0000_0000`)
///   or sets one (`0xFFFF_FFFF`) — the two most common glitch outcomes, and what
///   erased flash reads as — is 16 bits away from every valid word.
/// * `ACCEPT_B == !ACCEPT_A` and `REJECT_B == !REJECT_A`, so the complement
///   invariant catches any single flip in either word.
/// * `REJECT_A != ACCEPT_B`. If the reject pattern were the accept pattern's
///   complement, a glitch that swapped the two registers would flip the verdict.
///   With these values a swap gives `a = ACCEPT_B`, which is not a legal `a`.
/// * Every cross Hamming distance among the four words is 16, so the minimum
///   number of bits that must flip to turn a reject into an accept is
///   [`MIN_FLIPS_REJECT_TO_ACCEPT`]. `tests/fault_injection.rs` proves that
///   number rather than asserting it.
pub const ACCEPT_A: u32 = 0xA5A5_5A5A;

/// Word `b` of an accept verdict — the bitwise complement of [`ACCEPT_A`].
pub const ACCEPT_B: u32 = !ACCEPT_A;

/// Word `a` of a reject verdict. See [`ACCEPT_A`] for why this value.
pub const REJECT_A: u32 = 0x3C3C_C3C3;

/// Word `b` of a reject verdict — the bitwise complement of [`REJECT_A`].
pub const REJECT_B: u32 = !REJECT_A;

/// Minimum number of bit flips that can turn a reject verdict into an accept
/// verdict: 32, across both words.
///
/// This is a property of the constants above, and the test suite computes it
/// from them instead of trusting this line.
pub const MIN_FLIPS_REJECT_TO_ACCEPT: u32 = 32;

/// Mixing constant for [`VerifyVerdict::checksum`]. Not a secret and not a MAC
/// — it exists so that a stored redundancy word is not simply a copy of the
/// verdict, and so an all-zero or all-ones memory region is not a valid pair.
const CHECKSUM_MIX: u32 = 0x6D2B_79F5;

/// Mixing constant for [`alt_witness`]. Different from [`CHECKSUM_MIX`] so the
/// alternate predicate and the redundancy word are not the same computation.
const ALT_MIX: u32 = 0x9E37_79B9;

/// Rotations [`alt_witness`] applies to `a` and `b` before mixing. Coprime with
/// each other and with 32, so a flipped bit in either word lands in a position
/// the other word's contribution does not occupy.
const ALT_ROT_A: u32 = 13;
/// See [`ALT_ROT_A`].
const ALT_ROT_B: u32 = 11;

/// The witness word [`VerifyVerdict::accepts_alt`] checks against.
///
/// Not a pattern comparison: `a` and `b` are rotated, multiplied and folded
/// into one another before the single equality, so this term is not
/// [`VerifyVerdict::accepts`]'s pattern check written with different operators.
/// That matters because a term of the form `a == ACCEPT_A` makes the alternate
/// predicate *logically implied* by the primary one, which is what lets an
/// optimiser delete it — see [`VerifyVerdict::accepts_alt`].
#[must_use]
const fn alt_witness(a: u32, b: u32) -> u32 {
    a.rotate_left(ALT_ROT_A)
        .wrapping_mul(ALT_MIX)
        .wrapping_add(b.rotate_right(ALT_ROT_B))
        ^ b.rotate_left(ALT_ROT_B).wrapping_mul(ALT_MIX)
}

/// The value [`alt_witness`] takes on a genuine accept.
const ACCEPT_WITNESS: u32 = alt_witness(ACCEPT_A, ACCEPT_B);

/// Combined Hamming weight of the two accept words.
const ACCEPT_WEIGHT: u32 = ACCEPT_A.count_ones() + ACCEPT_B.count_ones();

/// The longest byte string [`checked_bytes_eq`] will compare.
///
/// Comparisons in this crate are over 32-byte roots and, at the largest, a
/// 2420-byte ML-DSA signature. A bound well above that but far below the address
/// space means the positional counters cannot be made to wrap by a length field,
/// and keeps them in a `u32` on a 16-bit `usize` target.
pub const MAX_COMPARE_LEN: usize = 1 << 20;

/// Length of an LMS Merkle root, in bytes.
///
/// Stated here so the public signatures of this module do not depend on the
/// crate-private hash module. The const assertion below makes drift a compile
/// error.
pub const ROOT_LEN: usize = 32;

// `assert!` in a const block is evaluated at compile time; there is no runtime
// panic path. The lint cannot tell the difference, so it is turned off for this
// item only.
#[allow(clippy::panic)]
const _: () = {
    assert!(ROOT_LEN == crate::sha256::LEN);
    assert!(ACCEPT_A.count_ones() == 16);
    assert!(REJECT_A.count_ones() == 16);
    assert!(ACCEPT_A != REJECT_A);
    assert!(ACCEPT_A != REJECT_B);
    assert!(ACCEPT_B != REJECT_A);
    assert!(ACCEPT_B != REJECT_B);
    // The alternate predicate's witness must separate the two legal verdicts.
    // If a reject produced the accept witness, `accepts_alt` would be satisfied
    // by a reject and would stop being a second opinion.
    assert!(alt_witness(REJECT_A, REJECT_B) != ACCEPT_WITNESS);
    assert!(alt_witness(0, 0) != ACCEPT_WITNESS);
    assert!(alt_witness(u32::MAX, u32::MAX) != ACCEPT_WITNESS);
    // And it must not be the redundancy word under another name.
    assert!(ACCEPT_WITNESS != VerifyVerdict::accept().checksum());
};

/// A verification verdict in a redundant encoding.
///
/// Two 32-bit words that must be exact bitwise complements *and* must match one
/// of two fixed patterns. There are `2^64` representable values and exactly two
/// of them are legal, so the overwhelmingly likely result of corrupting a
/// verdict is the third state, [`Verdict3::Fault`] — not the opposite verdict.
///
/// ## Why this is not a `bool`
///
/// A `bool` is one byte with one meaningful bit. Flipping it flips the decision,
/// and there is no representable value that means "something went wrong". That
/// is the entire attack surface of a glitched verifier, and no amount of care in
/// the cryptography above it changes that.
///
/// ## Why it does not implement `PartialEq`
///
/// Comparing verdicts with `==` would reintroduce exactly the single-comparison
/// branch this type exists to remove. Use [`VerifyVerdict::classify`] to decide,
/// or [`VerifyVerdict::matches`] to compare two verdicts through an XOR fold of
/// all four words.
/// ## Why the type is `#[must_use]`
///
/// A verdict carries a *reject* in its value, not in an `Err`. That is the
/// opposite of the rest of the crate, where `Ok` means valid, so
/// `fi::verify_lms_redundant(..)?;` reads like "verified" and means "accepted,
/// rejected, or faulted — I did not look". Marking the type `must_use` turns
/// that into a warning at the call site. Use
/// [`verify_lms_redundant_checked`] if what you want is `Ok(()) == valid`.
#[must_use = "a verdict carries the reject in its value, not in an Err: classify it or call to_result()"]
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct VerifyVerdict {
    a: u32,
    b: u32,
}

/// The three states a verdict can be in.
///
/// The third state is the point. A verifier that can only say yes or no has
/// nowhere to put "I was tampered with while deciding".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict3 {
    /// The signature is valid and the verdict encoding is intact.
    Accept,
    /// The signature is not valid. The verdict encoding is intact; this is an
    /// honest, deterministic rejection.
    Reject,
    /// The verdict encoding is not one of the two legal values. Either a fault
    /// was injected, or the two comparison paths disagreed, or memory holding
    /// the verdict was corrupted. Never proceed.
    Fault,
}

impl Verdict3 {
    /// Whether this verdict authorises the caller to proceed.
    ///
    /// The only `true` is [`Verdict3::Accept`]. Written as one function so there
    /// is one place in the codebase that answers the question, and so a reader
    /// can check by eye that [`Verdict3::Fault`] is on the deny side.
    #[must_use]
    pub const fn boot_authorized(self) -> bool {
        matches!(self, Verdict3::Accept)
    }
}

impl VerifyVerdict {
    /// The accept verdict.
    pub const fn accept() -> Self {
        Self {
            a: ACCEPT_A,
            b: ACCEPT_B,
        }
    }

    /// The reject verdict.
    pub const fn reject() -> Self {
        Self {
            a: REJECT_A,
            b: REJECT_B,
        }
    }

    /// An explicitly faulted verdict.
    ///
    /// `(0, 0)` — chosen so that a zeroed structure, a zeroed register pair and
    /// an explicit fault are the same value. There is no way to construct a
    /// faulted verdict that is mistaken for an accept.
    pub const fn fault() -> Self {
        Self { a: 0, b: 0 }
    }

    /// Build a verdict from raw words.
    ///
    /// No validation: the words are whatever the caller passes, and
    /// [`Self::classify`] reports what they mean. This is the constructor the
    /// fault-injection harness uses to simulate corrupted verdicts, and it is
    /// also what a caller would use to read a verdict back out of a register or
    /// a shared memory word.
    pub const fn from_words(a: u32, b: u32) -> Self {
        Self { a, b }
    }

    /// The raw words, for logging, cross-core transport, and the test harness.
    #[must_use]
    pub const fn raw_words(self) -> (u32, u32) {
        (self.a, self.b)
    }

    /// Whether this verdict accepts, by the primary predicate.
    ///
    /// One accumulation and one comparison against zero: the complement
    /// invariant and both pattern checks are folded together, so there is no
    /// early exit on which of the three conditions failed and no sequence of
    /// branches to glitch individually.
    #[must_use]
    pub fn accepts(self) -> bool {
        let complement = self.a ^ self.b ^ u32::MAX;
        let pattern_a = self.a ^ ACCEPT_A;
        let pattern_b = self.b ^ ACCEPT_B;
        (complement | pattern_a | pattern_b) == 0
    }

    /// Whether this verdict accepts, by an independently computed predicate.
    ///
    /// Any sound accept predicate is *logically* equivalent to [`Self::accepts`]
    /// — both have to be true exactly on the accept pair. The property this
    /// function needs is weaker and more specific: the compiler must not be able
    /// to **prove** that equivalence, or it deletes the second check and the
    /// "two independent instruction sequences" claim becomes one sequence in the
    /// shipped binary.
    ///
    /// An earlier version of this function failed that test. It carried a
    /// `(a.wrapping_sub(ACCEPT_A) | b.wrapping_sub(ACCEPT_B)) == 0` term, which
    /// is bit-for-bit equality with the accept pattern and therefore implies
    /// every other term it checked. LLVM proved the implication from the
    /// caller's already-established `accepts()` and removed this body entirely:
    /// measured on `thumbv6m-none-eabi` at the workspace release profile,
    /// `commit_on_accept`, `commit_on_accept_cell` and `Commitment::take`
    /// contained no trace of it — `count_ones` on ARMv6-M compiles to a SWAR
    /// multiply with the constants `0x5555_5555`/`0x3333_3333`/`0x0F0F_0F0F`/
    /// `0x0101_0101`, and none of those four appeared in any of the three.
    ///
    /// Two things fix that, and both are load-bearing:
    ///
    /// 1. The words are re-read through [`core::hint::black_box`] *before* any
    ///    of the arithmetic. The barrier makes them opaque, so the result cannot
    ///    be folded out of what `accepts()` established about them.
    /// 2. No term is an equality against `a` or `b`. The complement invariant is
    ///    an addition, the weight check is a summed `count_ones`, and the
    ///    pattern witness is `alt_witness` — both words rotated, multiplied
    ///    and folded into each other before a single comparison. A term of the
    ///    form `a == ACCEPT_A` is what made the old version provably redundant.
    ///
    /// `tools/verify_fi_codegen.py` (`make verify-codegen`, and part of
    /// `make ci`) disassembles a release build of `tools/fi-codegen-probe` for
    /// each bare-metal target and fails if this function is not reachable from
    /// `commit_on_accept`, `commit_on_accept_cell` or `Commitment::take`. The
    /// property is checked mechanically rather than re-argued, because arguing
    /// it is what let it be wrong.
    ///
    /// Soundness still comes from [`Self::accepts`]: every call site in this
    /// module requires `accepts() && accepts_alt()`, so this function is a
    /// necessary condition computed a second way, not a second authority.
    #[must_use]
    pub fn accepts_alt(self) -> bool {
        let a = core::hint::black_box(self.a);
        let b = core::hint::black_box(self.b);

        // The complement invariant as an addition: `x + !x == u32::MAX`, with no
        // carry, which is a different instruction from the XOR in `accepts`.
        let sum_ok = a.wrapping_add(b) == u32::MAX;
        // Hamming weight of both words at once. Neither of the other two terms
        // implies this one.
        let weight_ok = a.count_ones().wrapping_add(b.count_ones()) == ACCEPT_WEIGHT;
        // The pattern, as a mixed witness rather than a comparison against the
        // pattern. See `alt_witness`.
        let witness_ok = alt_witness(a, b) == ACCEPT_WITNESS;

        sum_ok & weight_ok & witness_ok
    }

    /// Whether this verdict rejects, with the same folded form as
    /// [`Self::accepts`].
    #[must_use]
    pub fn rejects(self) -> bool {
        let complement = self.a ^ self.b ^ u32::MAX;
        let pattern_a = self.a ^ REJECT_A;
        let pattern_b = self.b ^ REJECT_B;
        (complement | pattern_a | pattern_b) == 0
    }

    /// Classify the verdict into one of [`Verdict3`]'s three states.
    ///
    /// Anything that is not exactly an accept or exactly a reject is a fault.
    /// There is no "probably fine" arm.
    #[must_use]
    pub fn classify(self) -> Verdict3 {
        // Both predicates must agree before this reports Accept. `accepts` and
        // `accepts_alt` are computed from different instructions, so this single
        // call site already contains the double check.
        //
        // Both are evaluated before the branch, and the second result goes
        // through an optimisation barrier, so neither short-circuiting nor GVN
        // can collapse the pair back into one comparison.
        let primary = self.accepts();
        let alternate = core::hint::black_box(self.accepts_alt());
        if primary && alternate {
            Verdict3::Accept
        } else if self.rejects() {
            Verdict3::Reject
        } else {
            Verdict3::Fault
        }
    }

    /// A redundancy word over this verdict, in a representation that is not a
    /// copy of it.
    ///
    /// Stored alongside a verdict that is held across an action (see
    /// [`Commitment`]) so that corrupting the verdict without also corrupting a
    /// differently-derived word is detected. Rotations mean a single flip in
    /// either input moves a bit the words do not share, and the mix constant
    /// means an all-zero or all-ones pair does not produce a matching checksum.
    #[must_use]
    pub const fn checksum(self) -> u32 {
        self.a
            .rotate_left(13)
            .wrapping_add(self.b.rotate_right(7))
            .wrapping_mul(CHECKSUM_MIX)
            ^ self.a.rotate_right(17)
            ^ self.b.rotate_left(3)
    }

    /// Whether two verdicts are the same value, via an XOR fold of all four
    /// words rather than a pair of comparisons.
    #[must_use]
    pub fn matches(self, other: Self) -> bool {
        ((self.a ^ other.a) | (self.b ^ other.b)) == 0
    }

    /// Convert to the crate's [`Verified`] result.
    ///
    /// # Errors
    ///
    /// Both [`Verdict3::Reject`] and [`Verdict3::Fault`] return an error, so
    /// every non-accept path is a denial. They currently return the *same*
    /// error — see [`fault_error`] for why, and for the single line that would
    /// change if the public error enum gained a dedicated variant.
    pub fn to_result(self) -> Verified {
        match self.classify() {
            Verdict3::Accept => Ok(()),
            Verdict3::Reject => Err(Error::InvalidSignature),
            Verdict3::Fault => Err(fault_error()),
        }
    }
}

impl Default for VerifyVerdict {
    /// Reject.
    ///
    /// A default-constructed verdict denies. There is no state of this type that
    /// a caller can reach without asking for it that authorises anything.
    fn default() -> Self {
        Self::reject()
    }
}

/// The error a detected fault is reported as.
///
/// A fault is reported as [`Error::InvalidSignature`], which hard-fails
/// correctly, but does not tell an operator that the device was glitched rather
/// than handed a bad image. The right fix is a `FaultDetected` variant appended
/// to [`Error`] — the enum is `#[non_exhaustive]`, so appending one is not a
/// breaking change. `error.rs` is owned by another agent, so this module routes
/// every fault through this one function instead, and changing it is a one-line
/// edit once that variant exists.
#[must_use]
pub const fn fault_error() -> Error {
    Error::InvalidSignature
}

// ---------------------------------------------------------------------------
// The checked comparison
// ---------------------------------------------------------------------------

/// Where a comparison is happening, so a fault-injection hook can target one
/// specific site.
///
/// In a shipped build this is a compile-time constant that the monomorphised
/// [`NoHook`] discards entirely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompareSite {
    /// The accept/reject comparison at the tail of `lms::verify_chunked`.
    LmsRoot,
    /// The accept/reject comparison at the tail of `mldsa`'s verifier.
    MlDsaResult,
    /// First recomputation in [`verify_lms_redundant`], against the trusted root.
    RedundantPassA,
    /// Second recomputation in [`verify_lms_redundant`], against the trusted root.
    RedundantPassB,
    /// The two recomputations in [`verify_lms_redundant`], against each other.
    RedundantCross,
    /// A call site with no particular identity.
    Unlabelled,
}

/// A seam for injecting simulated faults into a comparison.
///
/// ## Why this is a generic parameter and not a `cfg`
///
/// A `#[cfg(test)]` fault-injection path tests code that is not the code the
/// device runs, which is close to useless for this particular property — the
/// whole question is whether the *shipped* instruction sequence fails closed.
/// So the seam is always compiled, and the production entry points instantiate
/// it with [`NoHook`]: a zero-sized type whose methods are empty, which
/// monomorphisation removes completely. `make measure` can confirm the code size
/// against a build without it.
///
/// The hook is called a handful of times per comparison, never per byte, so even
/// a non-trivial hook does not make the inner loops indirect.
pub trait CompareHook {
    /// Adjust how many byte positions the comparison loops will visit.
    ///
    /// Returning less than `planned` simulates the classic glitch outcome: a
    /// loop that exits early or is skipped entirely. The comparison is required
    /// to catch that, which is the reason the loops count their own iterations.
    fn trip_count(&mut self, _site: CompareSite, planned: usize) -> usize {
        planned
    }

    /// Corrupt the forward OR-fold path's accumulators after it runs.
    fn after_or_fold(&mut self, _site: CompareSite, _diff_or: &mut u32, _matched: &mut u32) {}

    /// Corrupt the reverse sum-fold path's accumulators after it runs.
    fn after_sum_fold(&mut self, _site: CompareSite, _diff_sum: &mut u32, _mismatched: &mut u32) {}

    /// Corrupt the reference path's single boolean after it runs.
    fn after_reference(&mut self, _site: CompareSite, _equal: &mut bool) {}

    /// Corrupt the assembled verdict before it is returned.
    fn after_encode(&mut self, _site: CompareSite, _verdict: &mut VerifyVerdict) {}

    /// Corrupt a recomputed LMS root inside [`verify_lms_redundant_with`],
    /// simulating a glitch landing in the Merkle climb of one pass.
    fn after_recompute(&mut self, _site: CompareSite, _root: &mut [u8; ROOT_LEN]) {}
}

/// The production hook: does nothing, costs nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHook;

impl CompareHook for NoHook {}

/// Compare two byte strings and return a redundantly-encoded verdict.
///
/// This is the function every accept/reject decision in the crate goes through.
/// See [`checked_bytes_eq_with`] for what it actually does; this is that with
/// [`NoHook`] and [`CompareSite::Unlabelled`].
pub fn checked_bytes_eq(lhs: &[u8], rhs: &[u8]) -> VerifyVerdict {
    checked_bytes_eq_with(CompareSite::Unlabelled, lhs, rhs, &mut NoHook)
}

/// As [`checked_bytes_eq`], tagged with a call site.
pub fn checked_bytes_eq_at(site: CompareSite, lhs: &[u8], rhs: &[u8]) -> VerifyVerdict {
    checked_bytes_eq_with(site, lhs, rhs, &mut NoHook)
}

/// Compare two byte strings through two independent paths, cross-check the two
/// results in two different representations, and assemble the verdict
/// branchlessly.
///
/// ## Guards
///
/// Mismatched lengths, an empty input, or a length above [`MAX_COMPARE_LEN`] all
/// return a reject. Empty-versus-empty is specifically *not* an accept: a
/// vacuous comparison that authorises a boot is the same bug as a skipped one.
///
/// ## Path 1 — forward OR-fold
///
/// Walks forward accumulating `diff_or |= lhs[i] ^ rhs[i]`, and counts the
/// positions that were equal. No early exit, so the cost does not depend on
/// where the first difference is.
///
/// ## Path 2 — reverse rotate-and-sum fold
///
/// Walks *backward* accumulating `diff_sum = diff_sum.rotate_left(7) + (lhs[i] ^ rhs[i])`,
/// and counts the positions that were unequal. Different direction, different
/// operator, different accumulator width behaviour. A fault that biases one fold
/// does not naturally bias the other.
///
/// ## Path 3 — the reference comparison
///
/// `conv::bytes_eq`, the crate's plain constant-time byte comparison, called on
/// the full slices and outside the trip-count seam. It is a separate function
/// with its own instruction stream and its own loop, and its answer must agree
/// with the other two. It is the path that catches a fault which forges *both*
/// of the accumulator representations at once.
///
/// ## The two representations
///
/// 1. **Bitwise**: `diff_or | diff_sum == 0`, cross-checked against path 3.
/// 2. **Positional**: every position was visited by both loops and every one of
///    them was equal — `matched == len`, `mismatched == 0`, and both loops'
///    own iteration counters equal `len`.
///
/// These two have *opposite* failure defaults, and that is the load-bearing
/// property of this function. Representation 1 reads "equal" when its
/// accumulators are zero, which is also what they are if the loop never ran — on
/// its own it is accept-by-default and worthless under glitching.
/// Representation 2 reads "equal" only after `len` successful iterations, so a
/// skipped or shortened loop cannot produce it. Requiring both means:
///
/// * loop skipped → representation 1 says equal, representation 2 says not →
///   the two disagree → fault;
/// * difference accumulator cleared mid-flight → same disagreement → fault;
/// * counters forced to full → same disagreement → fault;
/// * both accumulator paths forged → path 3 disagrees → fault;
/// * genuine mismatch → all three say not equal → honest reject;
/// * genuine match → all three say equal → accept.
///
/// ## Assembly
///
/// The verdict is built from two masks rather than a `match`, so there is no arm
/// that falls through to accept. If neither mask is set — which is what
/// disagreement produces — the result is `(0, 0)`, [`VerifyVerdict::fault`]. If
/// a fault somehow sets *both* masks, the words OR together into a non-complementary
/// pair, which is also a fault.
pub fn checked_bytes_eq_with<H: CompareHook + ?Sized>(
    site: CompareSite,
    lhs: &[u8],
    rhs: &[u8],
    hook: &mut H,
) -> VerifyVerdict {
    if lhs.len() != rhs.len() || lhs.is_empty() || lhs.len() > MAX_COMPARE_LEN {
        return VerifyVerdict::reject();
    }
    let Ok(len) = u32::try_from(lhs.len()) else {
        return VerifyVerdict::reject();
    };

    let trips = hook.trip_count(site, lhs.len());

    // --- path 1: forward, OR-fold, counts equal positions -------------------
    let mut diff_or: u32 = 0;
    let mut matched: u32 = 0;
    let mut visited_fwd: u32 = 0;
    for (x, y) in lhs.iter().zip(rhs.iter()).take(trips) {
        let delta = x ^ y;
        diff_or |= u32::from(delta);
        matched = matched.wrapping_add(u32::from(delta == 0));
        visited_fwd = visited_fwd.wrapping_add(1);
    }
    hook.after_or_fold(site, &mut diff_or, &mut matched);

    // --- path 2: reverse, rotate-and-sum, counts unequal positions ----------
    let mut diff_sum: u32 = 0;
    let mut mismatched: u32 = 0;
    let mut visited_rev: u32 = 0;
    for (x, y) in lhs.iter().rev().zip(rhs.iter().rev()).take(trips) {
        let delta = x ^ y;
        // The rotation is what stops two differences cancelling in the sum.
        diff_sum = diff_sum.rotate_left(7).wrapping_add(u32::from(delta));
        mismatched = mismatched.wrapping_add(u32::from(delta != 0));
        visited_rev = visited_rev.wrapping_add(1);
    }
    hook.after_sum_fold(site, &mut diff_sum, &mut mismatched);

    // --- path 3: the crate's reference comparison, over the full slices -----
    let mut reference_equal = bytes_eq(lhs, rhs);
    hook.after_reference(site, &mut reference_equal);

    // --- representation 1: bitwise difference is empty ----------------------
    let rep_bitwise_equal = (diff_or | diff_sum) == 0;

    // --- representation 2: positional counts prove a full, clean pass -------
    let rep_positional_equal =
        ((matched ^ len) | mismatched | (visited_fwd ^ len) | (visited_rev ^ len)) == 0;

    // Unanimity in both directions. Anything else is a fault, including the
    // case where two paths say equal and one does not.
    let all_equal = rep_bitwise_equal && rep_positional_equal && reference_equal;
    let all_unequal = !rep_bitwise_equal && !rep_positional_equal && !reference_equal;

    let mut verdict = assemble(all_equal, all_unequal);
    hook.after_encode(site, &mut verdict);
    verdict
}

/// Assemble a verdict from an accept condition and a reject condition, without a
/// branch that can fall through to accept.
///
/// `accept_mask` is all-ones only when `accept` holds; `reject_mask` only when
/// `reject` holds. The caller is expected to pass mutually exclusive
/// conditions — if neither holds, which is what disagreement between redundant
/// paths produces, the result is `(0, 0)`, a fault. If a fault contrives to set
/// both, the two words OR into a non-complementary pair, which is also a fault.
/// There is no input to this function that produces an accept by accident.
#[inline]
fn assemble(accept: bool, reject: bool) -> VerifyVerdict {
    // 0 -> 0x0000_0000, 1 -> 0xFFFF_FFFF, with no branch.
    let accept_mask = 0u32.wrapping_sub(u32::from(accept));
    let reject_mask = 0u32.wrapping_sub(u32::from(reject));

    VerifyVerdict::from_words(
        (ACCEPT_A & accept_mask) | (REJECT_A & reject_mask),
        (ACCEPT_B & accept_mask) | (REJECT_B & reject_mask),
    )
}

/// Turn a plain `bool` from an external verifier into a redundant verdict,
/// branchlessly.
///
/// For [`crate::mldsa`], where the underlying `fips204` API returns a `bool` and
/// this crate does not reimplement ML-DSA. **The bool itself is a single point
/// of failure and this function cannot fix that** — it is one bit, produced
/// inside a dependency, and a glitch that flips it flips the verdict. What this
/// does is stop the *rest* of the pipeline from being another such point:
/// downstream of here the decision is redundantly encoded and gets the
/// post-branch re-check like everything else.
///
/// The way to actually harden the ML-DSA path is [`verify_bool_redundant`],
/// which calls the verifier twice.
pub fn verdict_from_bool(accepted: bool) -> VerifyVerdict {
    assemble(accepted, !accepted)
}

/// Combine two independent `bool` results from the same external verifier into
/// one verdict.
///
/// Both must say accept to accept, both must say reject to reject, and
/// disagreement is a fault. Intended for callers that can afford to run a
/// bool-returning verifier (such as ML-DSA via `fips204`) twice; a glitch then
/// has to land identically in two separate invocations.
pub fn verify_bool_redundant(first: bool, second: bool) -> VerifyVerdict {
    assemble(first && second, !first && !second)
}

// ---------------------------------------------------------------------------
// Randomised delay
// ---------------------------------------------------------------------------

/// A caller-supplied entropy source for timing randomisation.
///
/// The verifier core has no RNG and will not grow one: on the targets this crate
/// serves, entropy comes from a hardware TRNG, a ring-oscillator peripheral, or
/// an SRAM-startup measurement, and which one is a board decision. So the
/// interface is one method and the caller owns the source.
///
/// Quality required is low — this is schedule noise, not key material — but it
/// must not be constant, or there is no noise.
pub trait FaultEntropy {
    /// The next entropy word. May be of any quality; must vary between calls.
    fn next_u32(&mut self) -> u32;
}

/// An entropy source that supplies none.
///
/// Here so the hardened API is callable from the earliest boot stages, before
/// any peripheral is up. **Using it means the timing mitigation is absent**:
/// [`jitter`] becomes a no-op and every decision happens at a fixed offset from
/// reset, which is exactly the condition a glitch campaign wants. All the other
/// mitigations in this module still apply.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEntropy;

impl FaultEntropy for NoEntropy {
    fn next_u32(&mut self) -> u32 {
        0
    }
}

/// Upper bound mask on jitter iterations: 0 to 63 inclusive.
///
/// Small on purpose. The point is to decorrelate the decision from a fixed
/// trigger offset, not to burn a visible amount of a bootloader's budget. The
/// cycle cost per iteration is target-dependent and has not been measured.
pub const JITTER_MASK: u32 = 0x3F;

/// How many iterations [`jitter`] will run for a given entropy word.
///
/// Exposed as a pure function so the harness can check that the count actually
/// varies with the input rather than collapsing to a constant.
///
/// The word is folded into itself before masking, so a source whose low bits are
/// stuck — common for a TRNG that has not finished warming up — still produces a
/// varying count if any bits vary.
#[must_use]
pub fn jitter_iterations(entropy_word: u32) -> u32 {
    (entropy_word ^ entropy_word.rotate_right(13) ^ entropy_word.rotate_right(23)) & JITTER_MASK
}

/// Burn a variable, entropy-derived number of iterations.
///
/// Call around a decision so that the instant the branch executes is not a fixed
/// number of cycles after a signal an attacker can see. Returns the number of
/// iterations run, which is useful for tests and harmless to leak — it is
/// derived from non-secret noise.
///
/// The loop body is wrapped in [`core::hint::black_box`] so that LLVM cannot
/// delete it as dead. That is an optimisation barrier, not a guarantee: the
/// crate forbids `unsafe`, so a volatile write is not available. Whether the
/// loop survives on each of the three targets is a disassembly question that has
/// not been checked.
pub fn jitter<E: FaultEntropy + ?Sized>(entropy: &mut E) -> u32 {
    let iterations = jitter_iterations(entropy.next_u32());
    let mut sink: u32 = iterations;
    let mut i: u32 = 0;
    while i < iterations {
        sink = core::hint::black_box(sink.rotate_left(1) ^ 0x9E37_79B9);
        i = i.wrapping_add(1);
    }
    let _ = core::hint::black_box(sink);
    iterations
}

// ---------------------------------------------------------------------------
// Post-branch re-check
// ---------------------------------------------------------------------------

/// A verdict held in a memory location, with a redundancy word, rather than in
/// a value the compiler is free to keep in a register.
///
/// Prefer this form over passing a verdict by value, and read the limit below
/// before relying on it for anything.
///
/// [`commit_on_accept`] takes the verdict by value. A `Copy` value in a local is
/// something LLVM may legitimately keep in a register and prove invariant across
/// the call, in which case its post-action re-check re-reads a register — or, as
/// measured on `thumbv6m-none-eabi` at the workspace release profile, re-reads a
/// stack slot the compiler has just filled with the constants it proved must be
/// there. Corruption of the caller's copy by anything the optimiser *can* see
/// through is therefore not detected in that form.
///
/// ## What a `Cell` does and does not buy
///
/// A `Cell` is not volatile. It permits interior mutation; it does not constrain
/// codegen, and there is no construct in safe Rust that does. What it buys is
/// aliasing: once the cell's address escapes — into an opaque action closure,
/// across an FFI boundary, to another core — the compiler can no longer prove
/// what the location holds, so [`commit_on_accept_cell`]'s re-check emits a real
/// load. This module passes the cell reference through [`core::hint::black_box`]
/// before each read for the same reason, so a known store cannot be forwarded
/// into the re-read.
///
/// That is a codegen *observation*, repeated per target by
/// `make verify-codegen`, not a guarantee. **Do not treat either form as a
/// defence against a glitch that lands on the verdict in RAM during the action.**
/// Closing that gap needs `read_volatile`, which needs one audited `unsafe`
/// module, which this crate does not have.
///
/// The cell is also what the fault-injection harness needs in order to simulate
/// the event at all: the action closure can write to the cell through
/// [`Self::inject_verdict`] and [`Self::inject_coherent`], and the re-check
/// catches that.
#[derive(Debug)]
pub struct VerdictCell {
    verdict: core::cell::Cell<VerifyVerdict>,
    checksum: core::cell::Cell<u32>,
}

impl VerdictCell {
    /// Place a verdict in memory, recording its redundancy word alongside it.
    #[must_use]
    pub fn new(verdict: VerifyVerdict) -> Self {
        Self {
            verdict: core::cell::Cell::new(verdict),
            checksum: core::cell::Cell::new(verdict.checksum()),
        }
    }

    /// Load the verdict.
    pub fn read(&self) -> VerifyVerdict {
        self.verdict.get()
    }

    /// Load the stored redundancy word.
    #[must_use]
    pub fn stored_checksum(&self) -> u32 {
        self.checksum.get()
    }

    /// Whether the stored verdict and the stored redundancy word still agree.
    ///
    /// A fault that rewrites one but not the other is caught here. A fault that
    /// rewrites both consistently is not, and nothing in a single memory
    /// location can catch that — which is why the verdict pattern itself is
    /// redundant as well.
    #[must_use]
    pub fn is_self_consistent(&self) -> bool {
        self.verdict.get().checksum() == self.checksum.get()
    }

    /// Overwrite the stored verdict *without* updating the redundancy word.
    ///
    /// This is the fault-injection seam for the post-branch re-check: it is what
    /// a glitch landing on the verdict in RAM looks like. It is `#[doc(hidden)]`
    /// because no production caller has a reason to desynchronise a cell, and it
    /// cannot forge an authorisation — [`is_self_consistent`](Self::is_self_consistent)
    /// then fails, and every consumer of a cell checks it.
    #[doc(hidden)]
    pub fn inject_verdict(&self, verdict: VerifyVerdict) {
        self.verdict.set(verdict);
    }

    /// Overwrite the stored verdict *and* its redundancy word, keeping the cell
    /// self-consistent.
    ///
    /// The stronger simulated fault: a glitch (or a compromised earlier stage)
    /// that rewrites both words coherently. The redundancy word cannot catch
    /// this; the verdict pattern is what has to, and does — a coherent rewrite
    /// to anything other than the exact accept pair is still a fault.
    #[doc(hidden)]
    pub fn inject_coherent(&self, verdict: VerifyVerdict) {
        self.verdict.set(verdict);
        self.checksum.set(verdict.checksum());
    }
}

/// As [`commit_on_accept`], but reading the verdict from a memory location
/// before and after the action.
///
/// This is the form to prefer. The difference is step 7: the post-branch
/// re-check reads the verdict out of `cell` again rather than re-examining a
/// value the compiler owns, so a *visible* write to those words while
/// `on_accept` ran — by the closure itself, by another core, by DMA, by a debug
/// probe — is detected and the value is dropped instead of returned. The cell's
/// self-consistency (verdict versus redundancy word) is checked before and after
/// as well.
///
/// It is **not** a defence against a glitch landing on the cell in RAM. A `Cell`
/// is not a volatile access and neither is [`core::hint::black_box`]; see
/// [`VerdictCell`] for exactly what the two buy and what they do not.
///
/// # Errors
///
/// [`Error::InvalidSignature`] if the verdict rejects, and [`fault_error`] if
/// any redundant check disagrees — including a verdict that was an accept before
/// the action and is not one after it.
pub fn commit_on_accept_cell<R, F, E>(
    cell: &VerdictCell,
    entropy: &mut E,
    on_accept: F,
) -> Result<Commitment<R>, Error>
where
    F: FnOnce() -> R,
    E: FaultEntropy + ?Sized,
{
    if !cell.is_self_consistent() {
        return Err(fault_error());
    }
    let snapshot = cell.read();
    let checksum = cell.stored_checksum();

    jitter(entropy);

    match snapshot.classify() {
        Verdict3::Accept => {}
        Verdict3::Reject => return Err(Error::InvalidSignature),
        Verdict3::Fault => return Err(fault_error()),
    }

    jitter(entropy);

    if !cell_check(cell, snapshot, checksum) {
        return Err(fault_error());
    }

    let value = on_accept();

    // The post-branch re-check, as a fresh load from the cell. This is the
    // check that a glitch timed to land during `on_accept` has to survive.
    if !cell_check(cell, snapshot, checksum) {
        return Err(fault_error());
    }

    jitter(entropy);

    Ok(Commitment::from_parts(value, cell.read(), checksum))
}

/// The redundant re-check for a memory-resident verdict, used identically
/// before and after the action.
///
/// The cell *reference* goes through `black_box` before the read, not just the
/// value that comes back. Barriering the value only stops the result being
/// folded; barriering the pointer is what stops a store to a known address being
/// forwarded into the load, which is the transformation that made the by-value
/// form's re-check vacuous. This is still a codegen observation and not a
/// volatile access — see [`VerdictCell`].
#[inline]
fn cell_check(cell: &VerdictCell, snapshot: VerifyVerdict, checksum: u32) -> bool {
    let cell = core::hint::black_box(cell);
    let live = core::hint::black_box(cell.read());
    let saved = core::hint::black_box(snapshot);
    live.accepts()
        && live.accepts_alt()
        && saved.accepts()
        && saved.accepts_alt()
        && live.matches(saved)
        && live.checksum() == core::hint::black_box(checksum)
        && cell.stored_checksum() == checksum
        && cell.is_self_consistent()
}

/// An authorisation that has survived the decision branch but not yet been
/// handed over.
///
/// The thing a bootloader wants on an accept is usually a pointer: an entry
/// address, a region descriptor, a key handle. If that value is returned
/// directly by the function that took the branch, then one glitch on one branch
/// buys the attacker the value.
///
/// So the value is held here, with the verdict it was derived from and a
/// redundancy word over that verdict, and [`Self::take`] is the only way out.
/// `take` re-checks all of it. The attacker therefore has to glitch the branch
/// inside [`commit_on_accept`], then the post-action re-check in the same
/// function, then `take` — three separate checks over two different predicates,
/// with [`jitter`] between them.
#[must_use = "a Commitment that is never taken authorises nothing, which is correct but probably not what you meant"]
#[derive(Debug)]
pub struct Commitment<R> {
    value: R,
    verdict: VerifyVerdict,
    checksum: u32,
}

impl<R> Commitment<R> {
    /// Build a commitment from parts.
    ///
    /// Exists for the fault-injection harness, which needs to construct
    /// internally-inconsistent commitments to prove [`Self::take`] rejects them.
    /// It cannot be used to forge an authorisation: `take` validates the parts,
    /// so a commitment whose verdict is not a genuine accept yields an error
    /// rather than the value.
    #[doc(hidden)]
    pub fn from_parts(value: R, verdict: VerifyVerdict, checksum: u32) -> Self {
        Self {
            value,
            verdict,
            checksum,
        }
    }

    /// Release the value, re-checking the verdict for the third time.
    ///
    /// `verdict` is the caller's own copy, ideally one held somewhere different
    /// from the commitment's — a different register bank, a different memory
    /// region. All four of these must hold:
    ///
    /// 1. the stored verdict accepts by [`VerifyVerdict::accepts`];
    /// 2. it also accepts by [`VerifyVerdict::accepts_alt`], a different
    ///    instruction sequence;
    /// 3. the stored redundancy word still matches a freshly computed one;
    /// 4. the caller's copy is the same value as the stored one.
    ///
    /// # Errors
    ///
    /// [`fault_error`] if any check fails. The value is dropped, not returned.
    pub fn take(self, verdict: VerifyVerdict) -> Result<R, Error> {
        let stored = core::hint::black_box(self.verdict);
        let supplied = core::hint::black_box(verdict);

        if !stored.accepts() {
            return Err(fault_error());
        }
        if !stored.accepts_alt() {
            return Err(fault_error());
        }
        if stored.checksum() != core::hint::black_box(self.checksum) {
            return Err(fault_error());
        }
        if !stored.matches(supplied) {
            return Err(fault_error());
        }
        Ok(self.value)
    }

    /// The verdict this commitment was built from.
    pub const fn verdict(&self) -> VerifyVerdict {
        self.verdict
    }
}

/// Run an action only on an accept verdict, re-check the verdict afterwards, and
/// return the result wrapped so that it must be checked once more.
///
/// The sequence, in order, is the mitigation:
///
/// 1. snapshot the verdict and compute a redundancy word over it;
/// 2. [`jitter`];
/// 3. the branch — [`VerifyVerdict::classify`], which itself requires both the
///    primary and the alternate predicate;
/// 4. [`jitter`];
/// 5. re-read the verdict through [`core::hint::black_box`] and require
///    [`VerifyVerdict::accepts_alt`] again, plus the snapshot and redundancy
///    word to be unchanged;
/// 6. **run the action**;
/// 7. the post-branch re-check: all of step 5 again. A verdict that was an
///    accept before the action and is not one after it hard-fails without
///    returning the value;
/// 8. [`jitter`], then hand back a [`Commitment`] which checks a third time on
///    [`Commitment::take`].
///
/// ## Limit of step 7 in this form
///
/// `verdict` is a `Copy` value the compiler owns. On `thumbv6m-none-eabi` at the
/// workspace release profile, step 7 compiles to storing the constants the
/// compiler proved the verdict must hold and loading them straight back, so a
/// glitch on the caller's copy during the action is **not** observable here.
/// Use [`commit_on_accept_cell`] if the verdict needs to survive an opaque
/// action, and read [`VerdictCell`] for what that does and does not buy. Neither
/// form defends against a RAM glitch; safe Rust has no volatile access.
///
/// ## What the action may be
///
/// It must be something that can be thrown away. Step 7 can detect a fault but
/// cannot undo anything, so `on_accept` should *compute* an authorisation
/// (resolve an entry point, derive a region descriptor) rather than *exercise*
/// one. Do the irreversible part after [`Commitment::take`] returns. Putting the
/// jump inside `on_accept` would defeat the whole arrangement, and no API can
/// stop a caller doing that — only this paragraph can.
///
/// # Errors
///
/// [`Error::InvalidSignature`] if the verdict rejects, and [`fault_error`] if
/// any of the redundant checks disagree.
pub fn commit_on_accept<R, F, E>(
    verdict: VerifyVerdict,
    entropy: &mut E,
    on_accept: F,
) -> Result<Commitment<R>, Error>
where
    F: FnOnce() -> R,
    E: FaultEntropy + ?Sized,
{
    let snapshot = verdict;
    let checksum = verdict.checksum();

    jitter(entropy);

    // Step 3: the branch. Default-deny — anything that is not Accept returns.
    match verdict.classify() {
        Verdict3::Accept => {}
        Verdict3::Reject => return Err(Error::InvalidSignature),
        Verdict3::Fault => return Err(fault_error()),
    }

    jitter(entropy);

    // Step 5: pre-action re-check, through the alternate predicate.
    if !pre_and_post_check(verdict, snapshot, checksum) {
        return Err(fault_error());
    }

    // Step 6.
    let value = on_accept();

    // Step 7: post-branch re-check. See the "Limit of step 7" section above:
    // this catches a verdict corrupted by something outside the optimiser's
    // view, not a RAM glitch on a value it owns.
    if !pre_and_post_check(verdict, snapshot, checksum) {
        return Err(fault_error());
    }

    jitter(entropy);

    Ok(Commitment::from_parts(value, verdict, checksum))
}

/// The redundant re-check used before and after the action.
///
/// Factored out so the two call sites are provably the same checks: a
/// post-branch re-check that is weaker than the pre-branch one is a gap, and
/// that is easy to introduce by editing one of two copies.
#[inline]
fn pre_and_post_check(verdict: VerifyVerdict, snapshot: VerifyVerdict, checksum: u32) -> bool {
    let live = core::hint::black_box(verdict);
    let saved = core::hint::black_box(snapshot);
    live.accepts()
        && live.accepts_alt()
        && saved.accepts()
        && saved.accepts_alt()
        && live.matches(saved)
        && live.checksum() == core::hint::black_box(checksum)
}

// ---------------------------------------------------------------------------
// Double verification of a whole LMS signature
// ---------------------------------------------------------------------------

/// Verify an LMS signature twice, through two independent recomputations, and
/// cross-check the results three ways.
///
/// `lms::verify` performs one Merkle recomputation and one comparison. That
/// comparison is hardened (it goes through [`checked_bytes_eq_at`]), but the
/// recomputation itself is not redundant: a glitch landing in the Merkle climb
/// that happened to produce the trusted root would be accepted. This function
/// closes that by doing the whole computation twice, with [`jitter`] between, and
/// requiring:
///
/// * pass A's root equals the trusted root, **and**
/// * pass B's root equals the trusted root, **and**
/// * pass A's root equals pass B's root.
///
/// All three accept → accept. All three honest rejects (both passes disagree
/// with the root but agree with each other) → reject. Anything else — one pass
/// accepting and the other not, or any individual comparison faulting — is a
/// fault. See [`combine_redundant`] for that logic, which is public so it can be
/// tested on hand-made inputs.
///
/// ## Cost
///
/// Two full verifications, so roughly twice the SHA-256 work. On a bootloader
/// that is normally the right trade; `verify_lms_redundant` is a separate
/// function rather than the default so the caller decides. The actual cycle cost
/// has not been measured on any target.
///
/// ## Why this takes a contiguous message
///
/// The chunked form consumes its iterator, so it cannot be replayed. A caller
/// with a message too large to hold contiguously should re-create the iterator
/// and call this module's pieces directly.
///
/// ## `Ok` does not mean valid
///
/// This function returns `Ok(verdict)` for an **invalid** signature: the reject
/// is in the value, and `Err` is reserved for a structural problem (a malformed
/// blob, an unsupported parameter set) that stopped the comparison from being
/// made at all. That is the opposite of `lms::verify`, so
/// `verify_lms_redundant(&key, msg, sig, &mut rng)?;` compiles and does **not**
/// mean the signature verified. [`VerifyVerdict`] is `#[must_use]` so that
/// pattern warns, and [`verify_lms_redundant_checked`] is the form to reach for
/// unless you are going to classify the verdict yourself.
///
/// # Errors
///
/// As `lms::verify`, plus [`fault_error`] if the two passes disagree.
pub fn verify_lms_redundant<E: FaultEntropy + ?Sized>(
    public_key: &lms::PublicKey<'_>,
    message: &[u8],
    signature: &[u8],
    entropy: &mut E,
) -> Result<VerifyVerdict, Error> {
    verify_lms_redundant_with(public_key, message, signature, entropy, &mut NoHook)
}

/// Verify an LMS signature twice and report the result the way the rest of the
/// crate does: `Ok(())` means the signature is valid.
///
/// This is the documented default and the one a bootloader should call. It is
/// [`verify_lms_redundant`] with [`VerifyVerdict::to_result`] applied, so a
/// reject and a detected fault are both `Err` and there is no shape of this call
/// that fails open.
///
/// # Errors
///
/// [`Error::InvalidSignature`] if the signature does not verify, [`fault_error`]
/// if any redundant check disagreed, and otherwise as `lms::verify`.
pub fn verify_lms_redundant_checked<E: FaultEntropy + ?Sized>(
    public_key: &lms::PublicKey<'_>,
    message: &[u8],
    signature: &[u8],
    entropy: &mut E,
) -> Verified {
    verify_lms_redundant(public_key, message, signature, entropy)?.to_result()
}

/// As [`verify_lms_redundant`], with a fault-injection hook.
///
/// `Ok` does not mean valid here either — see [`verify_lms_redundant`].
///
/// # Errors
///
/// As [`verify_lms_redundant`].
pub fn verify_lms_redundant_with<E, H>(
    public_key: &lms::PublicKey<'_>,
    message: &[u8],
    signature: &[u8],
    entropy: &mut E,
    hook: &mut H,
) -> Result<VerifyVerdict, Error>
where
    E: FaultEntropy + ?Sized,
    H: CompareHook + ?Sized,
{
    let expected = public_key.root()?;

    jitter(entropy);
    let mut root_a = lms::recompute_root(public_key, &mut core::iter::once(message), signature)?;
    hook.after_recompute(CompareSite::RedundantPassA, &mut root_a);

    jitter(entropy);
    let mut root_b = lms::recompute_root(public_key, &mut core::iter::once(message), signature)?;
    hook.after_recompute(CompareSite::RedundantPassB, &mut root_b);

    jitter(entropy);

    let a_vs_expected = checked_bytes_eq_with(CompareSite::RedundantPassA, &root_a, expected, hook);
    let b_vs_expected = checked_bytes_eq_with(CompareSite::RedundantPassB, &root_b, expected, hook);
    let a_vs_b = checked_bytes_eq_with(CompareSite::RedundantCross, &root_a, &root_b, hook);

    Ok(combine_redundant(a_vs_expected, b_vs_expected, a_vs_b))
}

/// Combine the three comparisons of a double verification into one verdict.
///
/// Public and separate from [`verify_lms_redundant`] so the harness can feed it
/// hand-made verdicts — "pass B glitched to accept", "the cross-check faulted" —
/// without needing to produce an actual glitch inside SHA-256.
///
/// Accept requires all three to accept. Reject requires both passes to reject
/// *and* the two passes to agree with each other, which is what an honestly bad
/// signature looks like. Every other combination is a fault, including the case
/// where both passes reject but the cross-check says they differ — that means
/// the two computations of the same function produced different answers, which
/// is a hardware problem whatever the signature was.
pub fn combine_redundant(
    a_vs_expected: VerifyVerdict,
    b_vs_expected: VerifyVerdict,
    a_vs_b: VerifyVerdict,
) -> VerifyVerdict {
    let accept = a_vs_expected.accepts()
        && a_vs_expected.accepts_alt()
        && b_vs_expected.accepts()
        && b_vs_expected.accepts_alt()
        && a_vs_b.accepts()
        && a_vs_b.accepts_alt();

    let reject = a_vs_expected.rejects() && b_vs_expected.rejects() && a_vs_b.accepts();

    assemble(accept, reject && !accept)
}

/// Read the leaf index a **bare LMS** signature claims, for a caller that wants
/// to apply an anti-rollback or monotonic-counter policy before spending the
/// cycles on verification.
///
/// Not a fault-injection mitigation, but it belongs next to one: on a device
/// with a monotonic counter, refusing a leaf index below the counter is the
/// cheapest defence against replaying an older correctly-signed image, and that
/// replay is otherwise a complete bypass of everything in this module.
///
/// ## This is the wrong function for an HSS signature
///
/// It reads the `u32` at offset 0, which is `q` only for a bare LMS signature
/// (RFC 8554 §5.4). Offset 0 of an **HSS** signature is `Nspk` (§6.2) — the
/// level count minus one, a constant for a given key. Every shipped path in this
/// workspace is HSS: `pqverify_hss_verify`, the `verify_boot.c` example, and the
/// on-device self-test. On the RFC 8554 Test Case 1 blob the first four bytes
/// are `1`, while the real leaf indices are 5 at the top level and 10 at the
/// bottom.
///
/// So an anti-rollback policy that fed an HSS signature to this function would
/// be comparing its counter against a constant and would accept every replayed
/// older image — the exact bypass the paragraph above says it prevents. Use
/// [`claimed_hss_leaf_index`] for an HSS blob. There is no way to tell the two
/// formats apart from the bytes alone, so the caller has to know which it holds;
/// that is why this function is named for the format it reads.
///
/// # Errors
///
/// [`Error::BadEncoding`] if the signature is shorter than four bytes.
pub fn claimed_lms_leaf_index(signature: &[u8]) -> Result<u32, Error> {
    u32_at(signature, 0)
}

/// Read the bottom-level leaf index an **HSS** signature claims — the one that
/// signed the message, and therefore the one an anti-rollback counter has to be
/// compared against.
///
/// Walks the level chain the way `hss::verify_chunked` does, using each inner
/// signature's and public key's own typecodes for their lengths, and reads `q`
/// from the front of the bottom-level LMS signature. Nothing is hashed and no
/// signature is checked: this is a cheap pre-verification policy read, and a
/// value it returns is attacker-controlled until `hss::verify` has succeeded.
/// Reject on it, never accept on it.
///
/// For a one-level key (`Nspk == 0`) the bottom-level signature starts at offset
/// 4, so the answer is the `u32` at offset 4 — which is why
/// [`claimed_lms_leaf_index`] is wrong even in the simplest HSS case.
///
/// # Errors
///
/// [`Error::BadEncoding`] for a blob too short or too malformed to walk,
/// [`Error::LevelMismatch`] if the signature's `Nspk` disagrees with the public
/// key's level count, and [`Error::UnsupportedParameterSet`] for an unregistered
/// typecode.
pub fn claimed_hss_leaf_index(public_key: &[u8], signature: &[u8]) -> Result<u32, Error> {
    // Same Nspk-versus-L check as hss::verify_chunked, for the same reason: a
    // signature that drops a level must not be walkable as a shorter one.
    let declared_levels = hss::levels(public_key)?;
    let signed_keys = u32_at(signature, 0)?;
    let expected_signed_keys = declared_levels.checked_sub(1).ok_or(Error::LevelMismatch)?;
    if signed_keys != expected_signed_keys {
        return Err(Error::LevelMismatch);
    }

    let mut cursor: usize = 4;
    for _ in 0..signed_keys {
        let remaining = signature.get(cursor..).ok_or(Error::BadEncoding)?;
        let inner_sig_len = lms::signature_len(remaining)?;
        let next_key_offset = cursor
            .checked_add(inner_sig_len)
            .ok_or(Error::BadEncoding)?;

        let next_key_region = signature.get(next_key_offset..).ok_or(Error::BadEncoding)?;
        let next_key_len = lms::public_key_len(next_key_region)?;
        cursor = next_key_offset
            .checked_add(next_key_len)
            .ok_or(Error::BadEncoding)?;
    }

    // `cursor` is now the start of the bottom-level LMS signature, whose first
    // field is `q`.
    u32_at(signature, cursor)
}
