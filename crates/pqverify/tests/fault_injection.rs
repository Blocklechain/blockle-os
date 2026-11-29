//! Simulated fault injection against the verifier's accept/reject decision.
//!
//! ## Why this file exists
//!
//! Fault-injection hardening that has not been tested against injected faults
//! is decoration. Every mitigation in `src/fi.rs` makes a claim of the form "if
//! X is corrupted, the result is a hard failure rather than an accept", and a
//! claim like that is either exercised or it is a comment.
//!
//! So each mitigation has an injection here that corrupts exactly the thing the
//! mitigation is about, and asserts the outcome. Where an injection is *not*
//! caught, that is asserted too — `the_known_limits_of_the_encoding` records the
//! cases that defeat the hardening, so the limits are in the test suite rather
//! than only in the prose.
//!
//! ## What "injection" means here, precisely
//!
//! No glitch hardware is involved and no claim is made about real silicon. These
//! are logical faults: the bit patterns and skipped steps that a clock glitch,
//! voltage spike or laser pulse produces, applied directly to the verifier's
//! intermediate state. That proves the *logic* fails closed. It does not measure
//! how often a real glitch lands, and nothing in this file should be read as
//! doing so.
//!
//! ## How the faults get in
//!
//! Through `fi::CompareHook`, a generic parameter on the real comparison
//! function, instantiated as `fi::NoHook` in production. There is no
//! `#[cfg(test)]` alternate implementation anywhere in this suite: the code
//! these tests corrupt is byte for byte the code that ships, because a
//! cfg-gated injection path would be testing a different binary than the one on
//! the device — which for this property in particular is close to useless.
//!
//! `cargo test -p pqverify --test fault_injection -- --nocapture` prints the
//! injection/outcome table from `fault_injection_report`.

use std::cell::Cell;
use std::collections::HashSet;

use pqverify::fi::{
    self, Commitment, CompareSite, FaultEntropy, Verdict3, VerdictCell, VerifyVerdict,
};
use pqverify::{hss, lms, Error};

// ---------------------------------------------------------------------------
// Fixtures: the RFC 8554 Appendix F vectors, so the hardening is exercised on
// real signatures rather than on invented ones.
// ---------------------------------------------------------------------------

const TC1_PUB: &[u8] = include_bytes!("vectors/tc1_pub.bin");
const TC1_MSG: &[u8] = include_bytes!("vectors/tc1_msg.bin");
const TC1_SIG: &[u8] = include_bytes!("vectors/tc1_sig.bin");

/// The pure-LMS problem inside the two-level HSS Test Case 1: the top key, the
/// child public key as the signed message, and `sig[0]` as the signature.
///
/// Field boundaries come from the vectors' own typecodes via
/// `lms::signature_len` / `lms::public_key_len`, so nothing is hardcoded.
fn tc1_lms_problem() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let top_key = TC1_PUB[4..].to_vec();
    let after_nspk = &TC1_SIG[4..];
    let sig0_len = lms::signature_len(after_nspk).expect("sig[0] parameter set is known");
    let sig0 = after_nspk[..sig0_len].to_vec();
    let child = after_nspk[sig0_len..]
        [..lms::public_key_len(&after_nspk[sig0_len..]).expect("pub[1] parameter set is known")]
        .to_vec();
    (top_key, child, sig0)
}

// ---------------------------------------------------------------------------
// Test-side entropy and the injection hook
// ---------------------------------------------------------------------------

/// A deterministic entropy source. Deterministic so the suite is reproducible;
/// varying so the jitter it drives is not a constant.
struct TestEntropy {
    state: u32,
    calls: Cell<u32>,
}

impl TestEntropy {
    fn new(seed: u32) -> Self {
        Self {
            state: seed | 1,
            calls: Cell::new(0),
        }
    }
    fn calls(&self) -> u32 {
        self.calls.get()
    }
}

impl FaultEntropy for TestEntropy {
    fn next_u32(&mut self) -> u32 {
        self.calls.set(self.calls.get().wrapping_add(1));
        // xorshift32
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.state = x;
        x
    }
}

/// An entropy source whose low six bits — the bits a naive jitter would mask
/// off — are stuck at zero. Models a TRNG that has not finished warming up.
struct StuckLowBits {
    state: u32,
}

impl FaultEntropy for StuckLowBits {
    fn next_u32(&mut self) -> u32 {
        self.state = self.state.wrapping_add(0x0001_0000);
        self.state & 0xFFFF_FFC0
    }
}

/// The injector. One struct covering every seam, so a test names only the fault
/// it is injecting and everything else stays at its production behaviour.
#[derive(Default, Clone)]
struct Injector {
    /// Restrict the injection to one comparison site. `None` means every site.
    only_at: Option<CompareSite>,
    /// Force the comparison loops to run this many iterations.
    trip_count: Option<usize>,
    /// Clear the forward path's bitwise-difference accumulator.
    clear_diff_or: bool,
    /// Clear the reverse path's bitwise-difference accumulator.
    clear_diff_sum: bool,
    /// Overwrite the forward path's equal-position counter.
    set_matched: Option<u32>,
    /// Overwrite the reverse path's unequal-position counter.
    set_mismatched: Option<u32>,
    /// Overwrite the reference path's answer.
    set_reference: Option<bool>,
    /// Flip one bit (0..64) of the assembled verdict.
    flip_verdict_bit: Option<u32>,
    /// Replace the assembled verdict wholesale.
    force_verdict: Option<VerifyVerdict>,
    /// Flip the low bit of byte 0 of a recomputed LMS root at this site.
    corrupt_root_at: Option<CompareSite>,
    /// Flip the low bit of byte 0 of every recomputed LMS root.
    corrupt_every_root: bool,
}

impl Injector {
    fn applies(&self, site: CompareSite) -> bool {
        self.only_at.is_none_or(|target| target == site)
    }
}

impl fi::CompareHook for Injector {
    fn trip_count(&mut self, site: CompareSite, planned: usize) -> usize {
        match self.trip_count {
            Some(forced) if self.applies(site) => forced.min(planned),
            _ => planned,
        }
    }

    fn after_or_fold(&mut self, site: CompareSite, diff_or: &mut u32, matched: &mut u32) {
        if !self.applies(site) {
            return;
        }
        if self.clear_diff_or {
            *diff_or = 0;
        }
        if let Some(value) = self.set_matched {
            *matched = value;
        }
    }

    fn after_sum_fold(&mut self, site: CompareSite, diff_sum: &mut u32, mismatched: &mut u32) {
        if !self.applies(site) {
            return;
        }
        if self.clear_diff_sum {
            *diff_sum = 0;
        }
        if let Some(value) = self.set_mismatched {
            *mismatched = value;
        }
    }

    fn after_reference(&mut self, site: CompareSite, equal: &mut bool) {
        if !self.applies(site) {
            return;
        }
        if let Some(value) = self.set_reference {
            *equal = value;
        }
    }

    fn after_encode(&mut self, site: CompareSite, verdict: &mut VerifyVerdict) {
        if !self.applies(site) {
            return;
        }
        if let Some(forced) = self.force_verdict {
            *verdict = forced;
        }
        if let Some(bit) = self.flip_verdict_bit {
            *verdict = flip_bit(*verdict, bit);
        }
    }

    fn after_recompute(&mut self, site: CompareSite, root: &mut [u8; fi::ROOT_LEN]) {
        let hit = self.corrupt_every_root || self.corrupt_root_at == Some(site);
        if hit {
            root[0] ^= 0x01;
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Flip bit `bit` of a verdict: 0..32 in word `a`, 32..64 in word `b`.
fn flip_bit(verdict: VerifyVerdict, bit: u32) -> VerifyVerdict {
    let (a, b) = verdict.raw_words();
    if bit < 32 {
        VerifyVerdict::from_words(a ^ (1u32 << bit), b)
    } else {
        VerifyVerdict::from_words(a, b ^ (1u32 << (bit - 32)))
    }
}

fn hamming(lhs: VerifyVerdict, rhs: VerifyVerdict) -> u32 {
    let (la, lb) = lhs.raw_words();
    let (ra, rb) = rhs.raw_words();
    (la ^ ra).count_ones() + (lb ^ rb).count_ones()
}

fn compare_with(lhs: &[u8], rhs: &[u8], injector: &Injector) -> Verdict3 {
    let mut hook = injector.clone();
    fi::checked_bytes_eq_with(CompareSite::Unlabelled, lhs, rhs, &mut hook).classify()
}

const EQUAL_A: &[u8; 32] = b"the quick brown fox jumps over s";
const EQUAL_B: &[u8; 32] = b"the quick brown fox jumps over s";
/// Differs from `EQUAL_A` in exactly one bit of the last byte.
const UNEQUAL: &[u8; 32] = b"the quick brown fox jumps over r";

// ===========================================================================
// GROUP A — the verdict encoding
// ===========================================================================

#[test]
fn the_two_legal_verdicts_classify_and_nothing_else_does() {
    assert_eq!(VerifyVerdict::accept().classify(), Verdict3::Accept);
    assert_eq!(VerifyVerdict::reject().classify(), Verdict3::Reject);
    assert_eq!(VerifyVerdict::fault().classify(), Verdict3::Fault);

    assert!(Verdict3::Accept.boot_authorized());
    assert!(!Verdict3::Reject.boot_authorized());
    assert!(!Verdict3::Fault.boot_authorized());
}

#[test]
fn the_default_verdict_denies() {
    // `VerifyVerdict::default()` must never be an accept. Default-deny is not a
    // convention here, it is a property of the type.
    assert!(!VerifyVerdict::default().classify().boot_authorized());
    assert_eq!(VerifyVerdict::default().classify(), Verdict3::Reject);
}

/// INJECTION: flip one bit of the verdict, in every one of the 64 positions,
/// for both legal verdicts.
///
/// CAUGHT: all 128. Every single-bit flip produces `Fault`. In particular, no
/// single-bit flip of a reject produces an accept — which is the whole reason
/// the verdict is not a bool.
#[test]
fn every_single_bit_flip_of_a_verdict_is_a_fault() {
    for base in [VerifyVerdict::accept(), VerifyVerdict::reject()] {
        for bit in 0..64 {
            let faulted = flip_bit(base, bit);
            assert_eq!(
                faulted.classify(),
                Verdict3::Fault,
                "bit {bit} flip of {:?} was not reported as a fault",
                base.raw_words()
            );
            assert!(!faulted.classify().boot_authorized());
            // Both predicates must agree that this is not an accept. If only
            // one of them rejected it, `commit_on_accept`'s double check would
            // be the only thing standing between a glitch and a boot.
            assert!(!faulted.accepts(), "primary predicate accepted bit {bit}");
            assert!(
                !faulted.accepts_alt(),
                "alternate predicate accepted bit {bit}"
            );
        }
    }
}

/// INJECTION: flip every combination of one, two and three bits of a reject
/// verdict — 43,744 distinct corruptions.
///
/// CAUGHT: all of them. None produces an accept, and none produces a reject
/// either (so a corrupted verdict is never silently "still a reject"); every
/// one is a fault.
#[test]
fn no_one_two_or_three_bit_flip_turns_a_reject_into_an_accept() {
    let base = VerifyVerdict::reject();
    let mut cases = 0u32;

    for i in 0..64 {
        let one = flip_bit(base, i);
        assert_eq!(one.classify(), Verdict3::Fault);
        cases += 1;
        for j in (i + 1)..64 {
            let two = flip_bit(one, j);
            assert_eq!(two.classify(), Verdict3::Fault, "bits {i},{j}");
            cases += 1;
            for k in (j + 1)..64 {
                let three = flip_bit(two, k);
                assert_eq!(three.classify(), Verdict3::Fault, "bits {i},{j},{k}");
                cases += 1;
            }
        }
    }

    assert_eq!(cases, 64 + 2016 + 41664);
}

/// The minimum number of bit flips that can convert a reject into an accept is
/// computed from the constants, not asserted from the documentation.
#[test]
fn the_flip_distance_from_reject_to_accept_is_what_the_docs_claim() {
    let distance = hamming(VerifyVerdict::reject(), VerifyVerdict::accept());
    assert_eq!(distance, fi::MIN_FLIPS_REJECT_TO_ACCEPT);
    assert_eq!(distance, 32);

    // Every cross distance among the four words is 16, so there is no cheap
    // route via a partially-corrupted pair either.
    for (lhs, rhs) in [
        (fi::ACCEPT_A, fi::REJECT_A),
        (fi::ACCEPT_A, fi::REJECT_B),
        (fi::ACCEPT_B, fi::REJECT_A),
        (fi::ACCEPT_B, fi::REJECT_B),
    ] {
        assert_eq!((lhs ^ rhs).count_ones(), 16);
    }

    // Balanced weights: neither an all-zero nor an all-ones word is close to a
    // legal one.
    for word in [fi::ACCEPT_A, fi::ACCEPT_B, fi::REJECT_A, fi::REJECT_B] {
        assert_eq!(word.count_ones(), 16);
    }
}

/// INJECTION: the bit patterns real faults actually produce — a cleared
/// register pair, a set register pair, erased flash, a half-written pair, a
/// register swap, and one word copied over the other.
///
/// CAUGHT: all 12. Every one is a fault.
#[test]
fn stuck_at_erased_and_swapped_patterns_are_all_faults() {
    let (acc_a, acc_b) = VerifyVerdict::accept().raw_words();
    let (rej_a, rej_b) = VerifyVerdict::reject().raw_words();

    let patterns: [(&str, u32, u32); 12] = [
        ("both words cleared", 0, 0),
        ("both words set (erased flash)", u32::MAX, u32::MAX),
        ("a cleared, b set", 0, u32::MAX),
        ("a set, b cleared", u32::MAX, 0),
        ("accept a, b cleared", acc_a, 0),
        ("accept a, b set", acc_a, u32::MAX),
        ("a cleared, accept b", 0, acc_b),
        ("accept words swapped", acc_b, acc_a),
        ("reject words swapped", rej_b, rej_a),
        ("a duplicated into b", acc_a, acc_a),
        ("b duplicated into a", acc_b, acc_b),
        ("accept a with reject b", acc_a, rej_b),
    ];

    for (name, a, b) in patterns {
        let verdict = VerifyVerdict::from_words(a, b);
        assert_eq!(
            verdict.classify(),
            Verdict3::Fault,
            "pattern `{name}` was not reported as a fault"
        );
        assert!(!verdict.classify().boot_authorized(), "pattern `{name}`");
    }
}

/// INJECTION: two million pseudo-random 64-bit words written over the verdict.
///
/// CAUGHT: every one that is not exactly the accept pair. Reported as the count
/// of accepts observed, which must be zero — the accept pair has a 2^-64 chance
/// of being drawn and is not expected to appear.
#[test]
fn a_random_sweep_of_the_verdict_space_never_accepts_by_accident() {
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut accepts = 0u32;
    let mut rejects = 0u32;

    for _ in 0..2_000_000u32 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let a = (state & 0xFFFF_FFFF) as u32;
        let b = (state >> 32) as u32;
        match VerifyVerdict::from_words(a, b).classify() {
            Verdict3::Accept => accepts += 1,
            Verdict3::Reject => rejects += 1,
            Verdict3::Fault => {}
        }
    }

    assert_eq!(accepts, 0, "a random word pair classified as accept");
    assert_eq!(rejects, 0, "a random word pair classified as reject");
}

/// The redundancy word must move for every single-bit corruption of the
/// verdict, or it adds nothing to the post-branch re-check.
#[test]
fn the_checksum_changes_on_every_single_bit_flip() {
    for base in [VerifyVerdict::accept(), VerifyVerdict::reject()] {
        let baseline = base.checksum();
        for bit in 0..64 {
            assert_ne!(
                flip_bit(base, bit).checksum(),
                baseline,
                "checksum collided for bit {bit}"
            );
        }
    }
    // And the two legal verdicts do not share one.
    assert_ne!(
        VerifyVerdict::accept().checksum(),
        VerifyVerdict::reject().checksum()
    );
}

// ===========================================================================
// GROUP B — the checked comparison, correctness before hardening
// ===========================================================================

#[test]
fn the_checked_comparison_is_still_a_correct_comparison() {
    assert_eq!(
        fi::checked_bytes_eq(EQUAL_A, EQUAL_B).classify(),
        Verdict3::Accept
    );
    assert_eq!(
        fi::checked_bytes_eq(EQUAL_A, UNEQUAL).classify(),
        Verdict3::Reject
    );
}

/// Hardening must not have cost any sensitivity: every single-bit difference in
/// either operand still rejects, and rejects *honestly* rather than faulting.
#[test]
fn every_single_bit_difference_still_rejects_cleanly() {
    let mut checked = 0u32;
    for byte in 0..32usize {
        for bit in 0..8u8 {
            let mut lhs = *EQUAL_A;
            lhs[byte] ^= 1u8 << bit;
            assert_eq!(
                fi::checked_bytes_eq(&lhs, EQUAL_B).classify(),
                Verdict3::Reject,
                "lhs byte {byte} bit {bit}"
            );
            let mut rhs = *EQUAL_B;
            rhs[byte] ^= 1u8 << bit;
            assert_eq!(
                fi::checked_bytes_eq(EQUAL_A, &rhs).classify(),
                Verdict3::Reject,
                "rhs byte {byte} bit {bit}"
            );
            checked += 2;
        }
    }
    assert_eq!(checked, 512);
}

/// A vacuous comparison is the same bug as a skipped one, so empty-versus-empty
/// denies rather than trivially accepting.
#[test]
fn degenerate_lengths_deny_rather_than_accept() {
    for (lhs, rhs) in [
        (&b""[..], &b""[..]),
        (&b""[..], &EQUAL_A[..]),
        (&EQUAL_A[..], &b""[..]),
        (&EQUAL_A[..], &EQUAL_A[..31]),
        (&EQUAL_A[..31], &EQUAL_A[..]),
    ] {
        let verdict = fi::checked_bytes_eq(lhs, rhs);
        assert!(
            !verdict.classify().boot_authorized(),
            "lengths {}/{} authorised a boot",
            lhs.len(),
            rhs.len()
        );
    }
}

// ===========================================================================
// GROUP C — faults injected into the comparison
// ===========================================================================

/// INJECTION: skip the comparison loops entirely (trip count forced to 0) on
/// two buffers that *are* equal, and on two that are not.
///
/// CAUGHT: both, as faults. This is the fault the two-representation design
/// exists for: with the bitwise representation alone, a skipped loop leaves the
/// difference accumulators at zero and reads as "equal" — accept-by-default. The
/// positional representation requires `len` completed iterations, cannot produce
/// that, and the disagreement is the catch.
#[test]
fn a_skipped_comparison_loop_is_caught() {
    let skip = Injector {
        trip_count: Some(0),
        ..Default::default()
    };
    assert_eq!(compare_with(EQUAL_A, EQUAL_B, &skip), Verdict3::Fault);
    assert_eq!(compare_with(EQUAL_A, UNEQUAL, &skip), Verdict3::Fault);
}

/// INJECTION: cut the comparison loops short at 1, 8, 16 and 31 of 32 bytes —
/// the "glitch landed on the loop branch" outcome.
///
/// CAUGHT on equal inputs, as a fault: the loops did not complete, so the
/// positional representation cannot witness equality.
///
/// ABSORBED on unequal inputs into a correct **reject**. This surprised the
/// first version of this test, which demanded `Fault` everywhere and failed. The
/// reason is that `UNEQUAL` differs in its *last* byte, which the reverse loop
/// visits first, so the difference is seen even by a loop that ran once — and
/// the reference path sees it regardless. Deny by the correct answer is a better
/// outcome than deny by fault, so this assertion was corrected to match the
/// behaviour rather than the behaviour corrected to match the assertion.
///
/// The genuinely dangerous version of this fault — a truncation arranged so
/// that *neither* loop visits the differing byte — is
/// `a_truncation_that_straddles_the_difference_is_caught`.
#[test]
fn a_truncated_comparison_loop_denies() {
    for trips in [1usize, 8, 16, 31] {
        let truncate = Injector {
            trip_count: Some(trips),
            ..Default::default()
        };
        assert_eq!(
            compare_with(EQUAL_A, EQUAL_B, &truncate),
            Verdict3::Fault,
            "trip count {trips} on equal inputs"
        );
        assert_eq!(
            compare_with(EQUAL_A, UNEQUAL, &truncate),
            Verdict3::Reject,
            "trip count {trips} on unequal inputs"
        );
    }
}

/// INJECTION: the sharpest form of the truncation fault. The two buffers differ
/// at byte 16 only, and the trip count is cut to 8 — so the forward loop sees
/// bytes 0..8, the reverse loop sees bytes 24..32, and **neither visits the
/// differing byte**. Both difference accumulators end at zero and both
/// per-position counters are internally consistent with "everything I looked at
/// matched".
///
/// This is the fault that a bitwise-difference-only comparison accepts. It is
/// the single most important case in this file.
///
/// CAUGHT: as a fault, twice over — the positional representation requires 32
/// completed iterations and saw 8, and the reference path compares the full
/// slices outside the trip-count seam.
#[test]
fn a_truncation_that_straddles_the_difference_is_caught() {
    let mut middle_differs = *EQUAL_A;
    middle_differs[16] ^= 0x01;

    let straddle = Injector {
        trip_count: Some(8),
        ..Default::default()
    };
    assert_eq!(
        compare_with(EQUAL_A, &middle_differs, &straddle),
        Verdict3::Fault
    );

    // And with the positional representation also forged, so only the
    // reference path is left to catch it.
    let straddle_and_forge = Injector {
        trip_count: Some(8),
        set_matched: Some(32),
        set_mismatched: Some(0),
        ..Default::default()
    };
    assert_eq!(
        compare_with(EQUAL_A, &middle_differs, &straddle_and_forge),
        Verdict3::Fault
    );
}

/// INJECTION: clear one of the two difference accumulators mid-flight, on
/// inputs that differ — the classic "glitch the compare result" fault. Tried
/// against each accumulator separately.
///
/// ABSORBED into a correct **reject**, in both directions. Representation 1 is
/// itself `(diff_or | diff_sum) == 0`, so clearing either accumulator alone
/// does not forge it; and the positional counters and the reference path are
/// untouched. All three paths remain unanimous that the inputs differ.
///
/// This is recorded as a distinct outcome from "fault" on purpose. The
/// requirement is that no injection yields an accept; an injection the
/// redundancy absorbs into the right answer is a better outcome than a fault,
/// and a test that demanded `Fault` everywhere would be asserting the wrong
/// thing. Forging representation 1 takes *both* accumulators — see
/// `forging_both_accumulator_representations_is_caught_by_the_reference_path`.
#[test]
fn clearing_either_difference_accumulator_alone_is_absorbed_into_a_reject() {
    for clear in [
        Injector {
            clear_diff_or: true,
            ..Default::default()
        },
        Injector {
            clear_diff_sum: true,
            ..Default::default()
        },
    ] {
        assert_eq!(compare_with(EQUAL_A, UNEQUAL, &clear), Verdict3::Reject);
        // Equal inputs are unaffected: the accumulators were already zero.
        assert_eq!(compare_with(EQUAL_A, EQUAL_B, &clear), Verdict3::Accept);
    }
}

/// INJECTION: forge the positional representation on differing inputs — set the
/// equal-position counter to the full length and the unequal counter to zero.
///
/// CAUGHT: as a fault. The bitwise representation and the reference path both
/// still report a difference.
#[test]
fn forging_the_positional_counters_is_caught() {
    let forge_counts = Injector {
        set_matched: Some(32),
        set_mismatched: Some(0),
        ..Default::default()
    };
    assert_eq!(
        compare_with(EQUAL_A, UNEQUAL, &forge_counts),
        Verdict3::Fault
    );
}

/// INJECTION: forge *both* accumulator representations at once on differing
/// inputs — clear both difference accumulators and set both counters to
/// "all equal". Two coordinated faults.
///
/// CAUGHT: as a fault, by the third path. `conv::bytes_eq` runs over the full
/// slices in its own function, outside the trip-count seam, and still reports a
/// difference. This is the case the reference path exists for.
#[test]
fn forging_both_accumulator_representations_is_caught_by_the_reference_path() {
    let forge_both = Injector {
        clear_diff_or: true,
        clear_diff_sum: true,
        set_matched: Some(32),
        set_mismatched: Some(0),
        ..Default::default()
    };
    assert_eq!(compare_with(EQUAL_A, UNEQUAL, &forge_both), Verdict3::Fault);
}

/// INJECTION: corrupt only the reference path on differing inputs.
///
/// CAUGHT: as a fault — the redundancy is symmetric, so the third path cannot
/// be used to force an accept any more than the other two can.
#[test]
fn forging_only_the_reference_path_is_caught() {
    let forge_ref = Injector {
        set_reference: Some(true),
        ..Default::default()
    };
    assert_eq!(compare_with(EQUAL_A, UNEQUAL, &forge_ref), Verdict3::Fault);

    // And the inverse, on equal inputs.
    let deny_ref = Injector {
        set_reference: Some(false),
        ..Default::default()
    };
    assert_eq!(compare_with(EQUAL_A, EQUAL_B, &deny_ref), Verdict3::Fault);
}

/// INJECTION: flip one bit of the assembled verdict on its way out of the
/// comparison, in all 64 positions, for both an accepting and a rejecting
/// comparison.
///
/// CAUGHT: all 128, as faults.
#[test]
fn a_bit_flip_in_the_assembled_verdict_is_caught() {
    for (lhs, rhs, label) in [
        (&EQUAL_A[..], &EQUAL_B[..], "equal"),
        (&EQUAL_A[..], &UNEQUAL[..], "unequal"),
    ] {
        for bit in 0..64 {
            let flip = Injector {
                flip_verdict_bit: Some(bit),
                ..Default::default()
            };
            assert_eq!(
                compare_with(lhs, rhs, &flip),
                Verdict3::Fault,
                "{label} inputs, verdict bit {bit}"
            );
        }
    }
}

/// The limits, asserted rather than only described.
///
/// Two injections are *not* caught, and both are the same thing: a fault that
/// writes a complete, coherent accept pattern. One does it to the verdict
/// register; the other does it to all three comparison paths at once. Neither is
/// a single bit flip — the verdict case requires 32 specific coordinated bit
/// changes ([`fi::MIN_FLIPS_REJECT_TO_ACCEPT`]), and the three-path case
/// requires five separate coordinated corruptions.
///
/// This is the honest boundary of the hardening and it is in the test suite so
/// it cannot quietly drift.
#[test]
fn the_known_limits_of_the_encoding() {
    // Limit 1: a wholesale coherent overwrite of the verdict.
    let overwrite = Injector {
        force_verdict: Some(VerifyVerdict::accept()),
        ..Default::default()
    };
    assert_eq!(
        compare_with(EQUAL_A, UNEQUAL, &overwrite),
        Verdict3::Accept,
        "a coherent 32-bit-distance overwrite of the verdict is a known limit"
    );

    // Limit 2: all three comparison paths corrupted consistently.
    let forge_all = Injector {
        clear_diff_or: true,
        clear_diff_sum: true,
        set_matched: Some(32),
        set_mismatched: Some(0),
        set_reference: Some(true),
        ..Default::default()
    };
    assert_eq!(
        compare_with(EQUAL_A, UNEQUAL, &forge_all),
        Verdict3::Accept,
        "corrupting all three redundant paths consistently is a known limit"
    );
}

// ===========================================================================
// GROUP D — the double verification of a whole LMS signature
// ===========================================================================

#[test]
fn double_verification_accepts_the_rfc_8554_vector() {
    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    let mut entropy = TestEntropy::new(0xC0FF_EE01);

    let verdict =
        fi::verify_lms_redundant(&key, &child, &sig0, &mut entropy).expect("no structural error");
    assert_eq!(verdict.classify(), Verdict3::Accept);
}

#[test]
fn double_verification_rejects_a_tampered_signature() {
    let (top, child, mut sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    sig0[100] ^= 0x01;
    let mut entropy = TestEntropy::new(7);

    let verdict =
        fi::verify_lms_redundant(&key, &child, &sig0, &mut entropy).expect("no structural error");
    assert_eq!(verdict.classify(), Verdict3::Reject);
}

/// INJECTION: corrupt the recomputed Merkle root of exactly one of the two
/// passes — a glitch landing inside one SHA-256 chain.
///
/// CAUGHT: as a fault, whichever pass is hit. A single verification would have
/// reported this as an ordinary reject and a single verification of a *valid*
/// signature glitched the other way would have been an accept; running the
/// computation twice is what makes a one-pass fault visible as a fault.
#[test]
fn a_fault_in_one_of_the_two_recomputations_is_caught() {
    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");

    for site in [CompareSite::RedundantPassA, CompareSite::RedundantPassB] {
        let mut hook = Injector {
            corrupt_root_at: Some(site),
            ..Default::default()
        };
        let mut entropy = TestEntropy::new(42);
        let verdict = fi::verify_lms_redundant_with(&key, &child, &sig0, &mut entropy, &mut hook)
            .expect("no structural error");
        assert_eq!(
            verdict.classify(),
            Verdict3::Fault,
            "a corrupted root in {site:?} was not reported as a fault"
        );
    }
}

/// INJECTION: corrupt *both* recomputed roots identically.
///
/// ABSORBED into a reject: the two passes agree with each other and disagree
/// with the trusted root, which is indistinguishable from an honestly bad
/// signature — and denies either way.
#[test]
fn a_fault_in_both_recomputations_denies() {
    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    let mut hook = Injector {
        corrupt_every_root: true,
        ..Default::default()
    };
    let mut entropy = TestEntropy::new(99);

    let verdict = fi::verify_lms_redundant_with(&key, &child, &sig0, &mut entropy, &mut hook)
        .expect("no structural error");
    assert!(!verdict.classify().boot_authorized());
    assert_eq!(verdict.classify(), Verdict3::Reject);
}

/// INJECTION: a bad signature, with the pass-A comparison's verdict overwritten
/// with a coherent accept — i.e. the "known limit" fault from
/// `the_known_limits_of_the_encoding`, but landing on only one of the two
/// redundant passes.
///
/// CAUGHT: as a fault. The double verification is what recovers the case that
/// defeats a single comparison.
#[test]
fn the_single_comparison_limit_is_recovered_by_double_verification() {
    let (top, child, mut sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    sig0[200] ^= 0x80;

    let mut hook = Injector {
        only_at: Some(CompareSite::RedundantPassA),
        force_verdict: Some(VerifyVerdict::accept()),
        ..Default::default()
    };
    let mut entropy = TestEntropy::new(0xBEEF);

    let verdict = fi::verify_lms_redundant_with(&key, &child, &sig0, &mut entropy, &mut hook)
        .expect("no structural error");
    assert_eq!(verdict.classify(), Verdict3::Fault);
}

/// The combining rule, exhaustively: all 27 combinations of three verdicts over
/// the three states.
///
/// Exactly one combination accepts and exactly one rejects. The other 25 are
/// faults — including every case where the two passes disagree.
#[test]
fn the_double_verification_combining_rule_is_exhaustively_default_deny() {
    let states = [
        ("accept", VerifyVerdict::accept()),
        ("reject", VerifyVerdict::reject()),
        ("fault", VerifyVerdict::fault()),
    ];

    let mut accepts = Vec::new();
    let mut rejects = Vec::new();
    let mut faults = 0u32;

    for (na, a) in states {
        for (nb, b) in states {
            for (nc, c) in states {
                match fi::combine_redundant(a, b, c).classify() {
                    Verdict3::Accept => accepts.push(format!("{na}/{nb}/{nc}")),
                    Verdict3::Reject => rejects.push(format!("{na}/{nb}/{nc}")),
                    Verdict3::Fault => faults += 1,
                }
            }
        }
    }

    assert_eq!(accepts, vec!["accept/accept/accept".to_string()]);
    assert_eq!(rejects, vec!["reject/reject/accept".to_string()]);
    assert_eq!(faults, 25);
}

// ===========================================================================
// GROUP E — the post-branch re-check
// ===========================================================================

#[test]
fn an_accept_flows_through_the_commitment_and_delivers_the_value() {
    let mut entropy = TestEntropy::new(1);
    let ran = Cell::new(false);

    let commitment = fi::commit_on_accept(VerifyVerdict::accept(), &mut entropy, || {
        ran.set(true);
        0xDEAD_BEEFu32
    })
    .expect("an accept verdict authorises the action");

    assert!(ran.get(), "the action did not run on an accept");
    assert_eq!(
        commitment
            .take(VerifyVerdict::accept())
            .expect("take succeeds on a consistent commitment"),
        0xDEAD_BEEF
    );
}

#[test]
fn a_reject_or_fault_verdict_never_runs_the_action() {
    for base in [VerifyVerdict::reject(), VerifyVerdict::fault()] {
        let mut entropy = TestEntropy::new(2);
        let ran = Cell::new(false);
        let outcome = fi::commit_on_accept(base, &mut entropy, || {
            ran.set(true);
            1u32
        });
        assert!(outcome.is_err());
        assert!(!ran.get(), "the action ran on a non-accept verdict");
    }
}

/// INJECTION: every single-bit corruption of the verdict handed to
/// `commit_on_accept`, in all 64 positions, starting from both legal verdicts.
///
/// CAUGHT: all 128. The action never runs and the call returns an error.
#[test]
fn a_corrupted_verdict_never_reaches_the_action() {
    for base in [VerifyVerdict::accept(), VerifyVerdict::reject()] {
        for bit in 0..64 {
            let mut entropy = TestEntropy::new(bit + 3);
            let ran = Cell::new(false);
            let outcome = fi::commit_on_accept(flip_bit(base, bit), &mut entropy, || {
                ran.set(true);
                1u32
            });
            assert!(outcome.is_err(), "bit {bit} authorised an action");
            assert!(!ran.get(), "bit {bit} ran the action");
        }
    }
}

/// INJECTION: a genuine accept runs the action, then the caller's copy of the
/// verdict is corrupted — one bit, in all 64 positions — before `take`.
///
/// CAUGHT: all 64. `take` is the third check and it compares the caller's copy
/// against its own, so the value is dropped rather than returned.
#[test]
fn corrupting_the_verdict_after_the_action_is_caught_by_take() {
    for bit in 0..64 {
        let mut entropy = TestEntropy::new(bit + 101);
        let commitment = fi::commit_on_accept(VerifyVerdict::accept(), &mut entropy, || 0xA11Cu32)
            .expect("accept");
        let outcome = commitment.take(flip_bit(VerifyVerdict::accept(), bit));
        assert!(
            outcome.is_err(),
            "take released the value with verdict bit {bit} corrupted"
        );
    }
}

/// INJECTION: a commitment assembled with a stale or wrong redundancy word, and
/// one assembled around a non-accepting verdict.
///
/// CAUGHT: all of them. `Commitment::from_parts` is a constructor, not a
/// bypass — `take` validates every part, so a hand-built commitment cannot
/// release its value.
#[test]
fn a_commitment_built_from_inconsistent_parts_cannot_be_taken() {
    let accept = VerifyVerdict::accept();

    // Right verdict, wrong redundancy word.
    for wrong in [
        0u32,
        u32::MAX,
        accept.checksum() ^ 1,
        accept.checksum() ^ 0x8000_0000,
    ] {
        let commitment: Commitment<u32> = Commitment::from_parts(1, accept, wrong);
        assert!(commitment.take(accept).is_err(), "checksum {wrong:#x}");
    }

    // Non-accepting verdicts, each with a self-consistent redundancy word, so
    // only the verdict pattern itself can catch them.
    for base in [
        VerifyVerdict::reject(),
        VerifyVerdict::fault(),
        VerifyVerdict::from_words(u32::MAX, u32::MAX),
        flip_bit(accept, 0),
        flip_bit(accept, 63),
    ] {
        let commitment: Commitment<u32> = Commitment::from_parts(1, base, base.checksum());
        assert!(commitment.take(base).is_err());
        assert!(commitment_is_unreachable(base));
    }
}

fn commitment_is_unreachable(verdict: VerifyVerdict) -> bool {
    let commitment: Commitment<u32> = Commitment::from_parts(7, verdict, verdict.checksum());
    commitment.take(VerifyVerdict::accept()).is_err()
}

/// INJECTION: the fault this whole mitigation is named for — the verdict in RAM
/// is rewritten *while the authorised action is running*.
///
/// Injected from inside the action closure, into the `VerdictCell` that
/// `commit_on_accept_cell` re-reads. Two variants: a desynchronised write (the
/// verdict changes, the redundancy word does not) and a coherent write (both
/// change together).
///
/// CAUGHT: both, in all 64 single-bit positions each, plus the wholesale
/// patterns. The action ran — it had to, that is the premise — but the value is
/// never released.
#[test]
fn a_fault_landing_during_the_action_is_caught_by_the_post_branch_recheck() {
    for bit in 0..64 {
        // Desynchronised: verdict rewritten, redundancy word left alone.
        let cell = VerdictCell::new(VerifyVerdict::accept());
        let mut entropy = TestEntropy::new(bit + 7);
        let ran = Cell::new(false);
        let outcome = fi::commit_on_accept_cell(&cell, &mut entropy, || {
            ran.set(true);
            cell.inject_verdict(flip_bit(VerifyVerdict::accept(), bit));
            0xFEEDu32
        });
        assert!(ran.get(), "premise: the action must have run");
        assert!(
            outcome.is_err(),
            "desynchronised in-action corruption of bit {bit} was not caught"
        );

        // Coherent: verdict and redundancy word rewritten together, so only the
        // verdict's own pattern can catch it.
        let cell = VerdictCell::new(VerifyVerdict::accept());
        let mut entropy = TestEntropy::new(bit + 8);
        let outcome = fi::commit_on_accept_cell(&cell, &mut entropy, || {
            cell.inject_coherent(flip_bit(VerifyVerdict::accept(), bit));
            0xFEEDu32
        });
        assert!(
            outcome.is_err(),
            "coherent in-action corruption of bit {bit} was not caught"
        );
    }

    for pattern in [
        VerifyVerdict::reject(),
        VerifyVerdict::fault(),
        VerifyVerdict::from_words(0, u32::MAX),
        VerifyVerdict::from_words(u32::MAX, u32::MAX),
    ] {
        let cell = VerdictCell::new(VerifyVerdict::accept());
        let mut entropy = TestEntropy::new(55);
        let outcome = fi::commit_on_accept_cell(&cell, &mut entropy, || {
            cell.inject_coherent(pattern);
            1u32
        });
        assert!(outcome.is_err(), "pattern {:?}", pattern.raw_words());
    }
}

/// A cell that was already inconsistent before the decision — a verdict
/// corrupted between verification and the branch — denies before the action.
#[test]
fn an_inconsistent_cell_denies_before_the_action_runs() {
    let cell = VerdictCell::new(VerifyVerdict::accept());
    cell.inject_verdict(VerifyVerdict::reject());
    assert!(!cell.is_self_consistent());

    let mut entropy = TestEntropy::new(11);
    let ran = Cell::new(false);
    let outcome = fi::commit_on_accept_cell(&cell, &mut entropy, || {
        ran.set(true);
        1u32
    });
    assert!(outcome.is_err());
    assert!(!ran.get(), "the action ran on an inconsistent cell");
}

#[test]
fn the_happy_path_through_the_cell_form_still_works() {
    let cell = VerdictCell::new(VerifyVerdict::accept());
    let mut entropy = TestEntropy::new(123);
    let commitment =
        fi::commit_on_accept_cell(&cell, &mut entropy, || 0x1234u32).expect("accept authorises");
    assert_eq!(commitment.take(cell.read()).expect("take"), 0x1234);
}

// ===========================================================================
// GROUP F — the randomised delay hooks
// ===========================================================================

#[test]
fn the_caller_supplied_entropy_source_is_actually_consumed() {
    let mut entropy = TestEntropy::new(5);
    let _ = fi::commit_on_accept(VerifyVerdict::accept(), &mut entropy, || 1u32)
        .expect("accept")
        .take(VerifyVerdict::accept())
        .expect("take");
    assert!(
        entropy.calls() >= 3,
        "expected at least three jitter points around the decision, saw {}",
        entropy.calls()
    );
}

#[test]
fn the_jitter_count_varies_with_the_entropy_and_stays_within_its_bound() {
    let mut seen = HashSet::new();
    for seed in 0..4096u32 {
        let iterations = fi::jitter_iterations(seed.wrapping_mul(0x9E37_79B9));
        assert!(iterations <= fi::JITTER_MASK);
        seen.insert(iterations);
    }
    // 64 possible values; require that essentially all of them are reachable,
    // which is what "varies" has to mean for this to be worth anything.
    assert!(
        seen.len() >= 60,
        "jitter count took only {} distinct values",
        seen.len()
    );
}

/// A source whose low six bits are stuck at zero — a TRNG mid-warm-up — must
/// still produce a varying count, because the word is folded into itself before
/// it is masked.
#[test]
fn jitter_survives_an_entropy_source_with_stuck_low_bits() {
    let mut source = StuckLowBits { state: 0 };
    let mut seen = HashSet::new();
    for _ in 0..512 {
        let word = source.next_u32();
        assert_eq!(word & 0x3F, 0, "premise: the low six bits are stuck");
        seen.insert(fi::jitter_iterations(word));
    }
    assert!(
        seen.len() > 1,
        "a stuck-low-bit source collapsed the jitter to a constant"
    );
}

/// `NoEntropy` is honest about providing nothing: the count is always zero and
/// the timing mitigation is absent. Asserted so that nobody reads the type as a
/// safe default.
#[test]
fn no_entropy_means_no_timing_mitigation_and_says_so() {
    let mut none = fi::NoEntropy;
    for _ in 0..16 {
        assert_eq!(fi::jitter(&mut none), 0);
    }
    assert_eq!(fi::jitter_iterations(0), 0);
}

/// Jitter must not be able to change a verdict. 512 different entropy streams,
/// same input, same answer every time.
#[test]
fn jitter_never_changes_the_outcome() {
    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");

    for seed in 0..512u32 {
        let mut entropy = TestEntropy::new(seed.wrapping_mul(2_654_435_761).wrapping_add(1));
        let verdict = fi::verify_lms_redundant(&key, &child, &sig0, &mut entropy)
            .expect("no structural error");
        assert_eq!(verdict.classify(), Verdict3::Accept, "seed {seed}");

        let mut entropy = TestEntropy::new(seed ^ 0x5555_5555);
        let value = fi::commit_on_accept(VerifyVerdict::accept(), &mut entropy, || seed)
            .expect("accept")
            .take(VerifyVerdict::accept())
            .expect("take");
        assert_eq!(value, seed);
    }

    // And with no entropy at all, which is the zero-jitter configuration.
    let mut none = fi::NoEntropy;
    let verdict =
        fi::verify_lms_redundant(&key, &child, &sig0, &mut none).expect("no structural error");
    assert_eq!(verdict.classify(), Verdict3::Accept);
}

// ===========================================================================
// GROUP G — end to end: the hardening must not have broken the verifier
// ===========================================================================

/// The RFC 8554 Appendix F vectors, re-asserted through the hardened tail.
///
/// `tests/rfc8554.rs` is the authority on LMS correctness; this is here so that
/// a change to `fi.rs` that broke verification fails in this file too, next to
/// the hardening it broke.
#[test]
fn the_rfc_8554_vectors_still_verify_through_the_hardened_comparison() {
    assert_eq!(hss::verify(TC1_PUB, TC1_MSG, TC1_SIG), Ok(()));

    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    assert_eq!(lms::verify(&key, &child, &sig0), Ok(()));
}

#[test]
fn tampering_still_rejects_through_the_hardened_comparison() {
    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");

    let mut bad_msg = child.clone();
    bad_msg[0] ^= 0x01;
    assert_eq!(
        lms::verify(&key, &bad_msg, &sig0),
        Err(Error::InvalidSignature)
    );

    let mut bad_sig = sig0.clone();
    bad_sig[500] ^= 0x01;
    assert_eq!(
        lms::verify(&key, &child, &bad_sig),
        Err(Error::InvalidSignature)
    );
}

/// The whole arrangement, as a bootloader would use it, against a tampered
/// image: the verdict denies, the commitment is never created, and the jump
/// closure never runs.
///
/// Byte 500 is inside the Winternitz hash chains, so the signature is
/// structurally well-formed and fails on the root comparison — which is the
/// case that exercises the hardened tail. Tampering with a typecode instead
/// fails earlier, which is covered separately below.
#[test]
fn a_glitch_free_bad_image_never_reaches_the_jump() {
    let (top, child, mut sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    sig0[500] ^= 0x40;

    let mut entropy = TestEntropy::new(0xFACE);
    let verdict =
        fi::verify_lms_redundant(&key, &child, &sig0, &mut entropy).expect("no structural error");
    assert_eq!(verdict.classify(), Verdict3::Reject);
    assert!(!verdict.classify().boot_authorized());

    let jumped = Cell::new(false);
    let cell = VerdictCell::new(verdict);
    let outcome = fi::commit_on_accept_cell(&cell, &mut entropy, || {
        jumped.set(true);
        0usize
    });
    assert!(outcome.is_err());
    assert!(!jumped.get(), "a bad image reached the jump");
}

/// A structural defect — here a corrupted LM-OTS typecode at signature byte 7 —
/// is reported as an error from the double verification rather than as a
/// verdict, because the computation never got far enough to produce a root.
///
/// Asserted so that the two denial routes are both known to deny. A caller that
/// used `verify_lms_redundant` and ignored the `Result` in favour of the verdict
/// would have no verdict at all here, which is why the function returns a
/// `Result<VerifyVerdict, Error>` and not a bare verdict.
#[test]
fn a_structurally_malformed_signature_denies_via_the_error_path() {
    let (top, child, mut sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    sig0[7] ^= 0x40;

    let mut entropy = TestEntropy::new(0xFACE);
    assert!(fi::verify_lms_redundant(&key, &child, &sig0, &mut entropy).is_err());
    assert!(lms::verify(&key, &child, &sig0).is_err());
}

/// `verify_lms_redundant` carries a reject in its `Ok` value, so the idiomatic
/// `?;` would mean "accepted" for a signature that was rejected.
/// `verify_lms_redundant_checked` is the fail-closed form, and this pins the
/// difference down on a real vector rather than leaving it to the doc comment.
#[test]
fn the_checked_wrapper_is_the_one_that_fails_closed() {
    let (top, child, mut sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");

    // Flip a bit inside the inner one-time signature. `lms::verify` rejects.
    sig0[500] ^= 0x01;
    assert_eq!(
        lms::verify(&key, &child, &sig0),
        Err(Error::InvalidSignature)
    );

    // The verdict-returning form returns `Ok` for that rejected signature. This
    // is the shape that fails open if a caller writes `...?;` and stops.
    let mut entropy = TestEntropy::new(0x5EED);
    let verdict =
        fi::verify_lms_redundant(&key, &child, &sig0, &mut entropy).expect("no structural error");
    assert_eq!(verdict.classify(), Verdict3::Reject);

    // The checked form reports it the way the rest of the crate does.
    let mut entropy = TestEntropy::new(0x5EED);
    assert_eq!(
        fi::verify_lms_redundant_checked(&key, &child, &sig0, &mut entropy),
        Err(Error::InvalidSignature)
    );

    // And a good signature still passes through it.
    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    let mut entropy = TestEntropy::new(0x5EED);
    assert_eq!(
        fi::verify_lms_redundant_checked(&key, &child, &sig0, &mut entropy),
        Ok(())
    );
}

/// The anti-rollback hook: the leaf index is readable without spending the
/// verification, so a device with a monotonic counter can refuse a replayed
/// older image — which is otherwise a complete bypass of everything above.
#[test]
fn the_claimed_leaf_index_is_readable_before_verification() {
    let (_, _, sig0) = tc1_lms_problem();
    assert_eq!(fi::claimed_lms_leaf_index(&sig0), Ok(5));
    assert_eq!(fi::claimed_lms_leaf_index(&[]), Err(Error::BadEncoding));
    assert_eq!(
        fi::claimed_lms_leaf_index(&[0, 0, 0]),
        Err(Error::BadEncoding)
    );
}

/// Offset 0 of an HSS signature is `Nspk`, not `q`. A rollback policy built on
/// the bare-LMS reader would be comparing its counter against a constant and
/// would accept every replayed older image, so the two readers must disagree
/// here and `claimed_hss_leaf_index` must be the one that is right.
#[test]
fn the_hss_leaf_index_is_not_the_word_at_offset_zero() {
    // What the bare-LMS reader sees at the front of the HSS blob: Nspk = 1,
    // which is `levels - 1` and the same for every signature under this key.
    assert_eq!(fi::claimed_lms_leaf_index(TC1_SIG), Ok(1));
    assert_eq!(hss::levels(TC1_PUB), Ok(2));

    // The real bottom-level leaf index, which is what signed the message.
    assert_eq!(fi::claimed_hss_leaf_index(TC1_PUB, TC1_SIG), Ok(10));

    // The top level's own leaf index is 5 — a third, different number, so none
    // of the three can be confused for another by coincidence.
    let (_, _, sig0) = tc1_lms_problem();
    assert_eq!(fi::claimed_lms_leaf_index(&sig0), Ok(5));

    // A one-level HSS signature: the bottom signature starts at offset 4, so
    // even the simplest case is not the word at offset 0.
    let (top, _, sig0) = tc1_lms_problem();
    let mut one_level_key = vec![0, 0, 0, 1];
    one_level_key.extend_from_slice(&top);
    let mut one_level_sig = vec![0, 0, 0, 0];
    one_level_sig.extend_from_slice(&sig0);
    assert_eq!(
        fi::claimed_hss_leaf_index(&one_level_key, &one_level_sig),
        Ok(5)
    );
    assert_eq!(fi::claimed_lms_leaf_index(&one_level_sig), Ok(0));

    // And it refuses rather than guesses on anything it cannot walk.
    assert_eq!(
        fi::claimed_hss_leaf_index(TC1_PUB, &TC1_SIG[..8]),
        Err(Error::BadEncoding)
    );
    assert_eq!(
        fi::claimed_hss_leaf_index(&one_level_key, TC1_SIG),
        Err(Error::LevelMismatch)
    );
    assert_eq!(
        fi::claimed_hss_leaf_index(&[], TC1_SIG),
        Err(Error::BadEncoding)
    );
}

// ===========================================================================
// GROUP H — the ML-DSA path, where the single bool is the honest weak point
// ===========================================================================

/// The ML-DSA tail has one single point of failure that cannot be designed
/// away from this side: `fips204` reports its result as a `bool`. These tests
/// pin down exactly how far the hardening reaches.
#[cfg(feature = "mldsa-44")]
mod mldsa_path {
    use super::{TestEntropy, Verdict3, VerifyVerdict};
    use fips204::ml_dsa_44;
    use fips204::traits::{SerDes, Signer};
    use pqverify::mldsa::{self, Tier};
    use pqverify::{fi, Error};

    fn signed_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (verifying, signing) = ml_dsa_44::try_keygen().expect("keygen");
        let message = b"BlockleOS firmware image, ML-DSA-44 path".to_vec();
        let signature = signing.try_sign(&message, &[]).expect("sign");
        (verifying.into_bytes().to_vec(), message, signature.to_vec())
    }

    /// The redundant double-verification accepts a good signature and rejects a
    /// tampered one, so routing the tail through `fi` did not break it.
    #[test]
    fn double_verification_agrees_with_itself_on_real_signatures() {
        let (key_bytes, message, signature) = signed_fixture();
        let key = mldsa::PublicKey::parse_as(Tier::MlDsa44, &key_bytes).expect("key parses");
        let mut entropy = TestEntropy::new(0x5EED);

        assert_eq!(
            mldsa::verify_redundant_with_context(&key, &message, &signature, &[], &mut entropy),
            Ok(())
        );

        let mut tampered = signature.clone();
        tampered[1000] ^= 0x01;
        assert_eq!(
            mldsa::verify_redundant_with_context(&key, &message, &tampered, &[], &mut entropy),
            Err(Error::InvalidSignature)
        );

        let mut tampered_msg = message.clone();
        tampered_msg[0] ^= 0x01;
        assert_eq!(
            mldsa::verify_redundant_with_context(
                &key,
                &tampered_msg,
                &signature,
                &[],
                &mut entropy
            ),
            Err(Error::InvalidSignature)
        );
    }

    /// A structural error must not be folded into a verdict: a caller needs to
    /// tell "this device cannot check this" from "this signature is bad".
    #[test]
    fn a_structural_error_survives_the_redundant_path_unchanged() {
        let (key_bytes, message, signature) = signed_fixture();
        let key = mldsa::PublicKey::parse_as(Tier::MlDsa44, &key_bytes).expect("key parses");
        let mut entropy = TestEntropy::new(3);

        assert_eq!(
            mldsa::verify_redundant_with_context(
                &key,
                &message,
                &signature[..100],
                &[],
                &mut entropy
            ),
            Err(Error::BadEncoding)
        );
    }

    /// INJECTION: flip the `bool` that `fips204` returns, in each of the two
    /// passes separately and in both at once.
    ///
    /// * one pass flipped → CAUGHT as a fault: the two passes disagree, and a
    ///   deterministic function that gives two answers is a hardware problem,
    ///   not a signature problem.
    /// * both passes flipped the same way → NOT CAUGHT. This is the documented
    ///   limit of the ML-DSA path and the reason the module docs say so rather
    ///   than claiming the bool is protected. Two coherent faults in two
    ///   separate invocations, with jitter in between, is the bar.
    #[test]
    fn flipping_the_fips204_bool_in_one_pass_is_caught_in_both_is_not() {
        // Good signature, one pass glitched to reject.
        assert_eq!(
            fi::verify_bool_redundant(true, false).classify(),
            Verdict3::Fault
        );
        assert_eq!(
            fi::verify_bool_redundant(false, true).classify(),
            Verdict3::Fault
        );

        // Bad signature, both passes glitched to accept — the documented limit.
        assert_eq!(
            fi::verify_bool_redundant(true, true).classify(),
            Verdict3::Accept
        );
        assert_eq!(
            fi::verify_bool_redundant(false, false).classify(),
            Verdict3::Reject
        );
    }

    /// The single-call tail encodes the bool redundantly but cannot defend it.
    /// Asserted so the limit is in the suite: one flip of this bool is one
    /// flipped verdict, and only the double-call form raises that bar.
    #[test]
    fn the_single_call_tail_inherits_the_bools_single_point_of_failure() {
        assert_eq!(fi::verdict_from_bool(true).classify(), Verdict3::Accept);
        assert_eq!(fi::verdict_from_bool(false).classify(), Verdict3::Reject);
        // What it does buy: downstream, the decision is no longer one bit.
        assert_eq!(
            super::hamming(fi::verdict_from_bool(true), fi::verdict_from_bool(false)),
            fi::MIN_FLIPS_REJECT_TO_ACCEPT
        );
    }

    /// The ML-DSA verdict flows through the same post-branch re-check as LMS.
    #[test]
    fn the_mldsa_path_reaches_the_same_commitment_gate() {
        let (key_bytes, message, signature) = signed_fixture();
        let key = mldsa::PublicKey::parse_as(Tier::MlDsa44, &key_bytes).expect("key parses");
        let mut entropy = TestEntropy::new(17);

        let verdict = fi::verdict_from_bool(
            mldsa::verify_redundant_with_context(&key, &message, &signature, &[], &mut entropy)
                .is_ok(),
        );
        let cell = fi::VerdictCell::new(verdict);
        let outcome = fi::commit_on_accept_cell(&cell, &mut entropy, || {
            cell.inject_coherent(VerifyVerdict::reject());
            0xC0DEu32
        });
        assert!(
            outcome.is_err(),
            "the ML-DSA path skipped the post-branch re-check"
        );
    }
}

// ===========================================================================
// The report
// ===========================================================================

/// Runs every injection once more and prints what was injected against what
/// happened. Run with `--nocapture`.
///
/// This exists because the assertions above prove the property but do not
/// *show* it; a reviewer asking "what was injected, and what was caught" should
/// be able to read one table.
#[test]
fn fault_injection_report() {
    #[derive(PartialEq, Eq)]
    enum Expect {
        Fault,
        Deny,
        KnownLimit,
    }

    let equal = (&EQUAL_A[..], &EQUAL_B[..]);
    let unequal = (&EQUAL_A[..], &UNEQUAL[..]);
    // Differs from EQUAL_A at byte 16 only — the byte a straddling truncation
    // arranges for neither loop to visit.
    let mut middle_bytes = *EQUAL_A;
    middle_bytes[16] ^= 0x01;
    let middle = (&EQUAL_A[..], &middle_bytes[..]);

    /// What was injected, which operands, with what, and what should happen.
    type Case<'a> = (&'a str, (&'a [u8], &'a [u8]), Injector, Expect);

    let cases: Vec<Case<'_>> = vec![
        (
            "comparison loop skipped entirely (equal inputs)",
            equal,
            Injector {
                trip_count: Some(0),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "comparison loop cut to 31 of 32 bytes (equal inputs)",
            equal,
            Injector {
                trip_count: Some(31),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "truncation straddling the differing byte",
            middle,
            Injector {
                trip_count: Some(8),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "forward difference accumulator cleared",
            unequal,
            Injector {
                clear_diff_or: true,
                ..Default::default()
            },
            Expect::Deny,
        ),
        (
            "reverse difference accumulator cleared",
            unequal,
            Injector {
                clear_diff_sum: true,
                ..Default::default()
            },
            Expect::Deny,
        ),
        (
            "positional counters forged to all-equal",
            unequal,
            Injector {
                set_matched: Some(32),
                set_mismatched: Some(0),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "both accumulator representations forged",
            unequal,
            Injector {
                clear_diff_or: true,
                clear_diff_sum: true,
                set_matched: Some(32),
                set_mismatched: Some(0),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "reference comparison forged to equal",
            unequal,
            Injector {
                set_reference: Some(true),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "verdict bit 0 flipped after assembly",
            equal,
            Injector {
                flip_verdict_bit: Some(0),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "verdict bit 63 flipped after assembly",
            unequal,
            Injector {
                flip_verdict_bit: Some(63),
                ..Default::default()
            },
            Expect::Fault,
        ),
        (
            "all three paths forged consistently",
            unequal,
            Injector {
                clear_diff_or: true,
                clear_diff_sum: true,
                set_matched: Some(32),
                set_mismatched: Some(0),
                set_reference: Some(true),
                ..Default::default()
            },
            Expect::KnownLimit,
        ),
        (
            "verdict overwritten with a coherent accept pair",
            unequal,
            Injector {
                force_verdict: Some(VerifyVerdict::accept()),
                ..Default::default()
            },
            Expect::KnownLimit,
        ),
    ];

    println!();
    println!("Simulated fault injection — pqverify::fi");
    println!(
        "{:<52} {:<10} VERDICT ON THE MITIGATION",
        "INJECTED", "OUTCOME"
    );
    let rule = "-".repeat(110);
    println!("{rule}");

    let mut accepts_that_should_not_be = 0u32;

    for (name, (lhs, rhs), injector, expect) in cases {
        let outcome = compare_with(lhs, rhs, &injector);
        let note = match (&expect, outcome) {
            (Expect::Fault, Verdict3::Fault) => "caught — hard fail",
            (Expect::Deny, Verdict3::Reject) => "absorbed — correct answer, denies",
            (Expect::KnownLimit, Verdict3::Accept) => {
                "NOT CAUGHT — documented limit (needs a coherent multi-fault)"
            }
            _ => {
                if outcome == Verdict3::Accept {
                    accepts_that_should_not_be += 1;
                }
                "UNEXPECTED"
            }
        };
        println!("{name:<52} {:<10} {note}", format!("{outcome:?}"));
    }

    // Whole-signature double verification.
    let (top, child, sig0) = tc1_lms_problem();
    let key = lms::PublicKey::parse(&top).expect("top key parses");
    for (name, hook) in [
        (
            "one of two LMS recomputations corrupted",
            Injector {
                corrupt_root_at: Some(CompareSite::RedundantPassA),
                ..Default::default()
            },
        ),
        (
            "both LMS recomputations corrupted identically",
            Injector {
                corrupt_every_root: true,
                ..Default::default()
            },
        ),
    ] {
        let mut hook = hook;
        let mut entropy = TestEntropy::new(1);
        let outcome = fi::verify_lms_redundant_with(&key, &child, &sig0, &mut entropy, &mut hook)
            .expect("no structural error")
            .classify();
        if outcome == Verdict3::Accept {
            accepts_that_should_not_be += 1;
        }
        println!(
            "{name:<52} {:<10} {}",
            format!("{outcome:?}"),
            if outcome == Verdict3::Fault {
                "caught — hard fail"
            } else {
                "absorbed — correct answer, denies"
            }
        );
    }

    // The post-branch re-check.
    let cell = VerdictCell::new(VerifyVerdict::accept());
    let mut entropy = TestEntropy::new(1);
    let during = fi::commit_on_accept_cell(&cell, &mut entropy, || {
        cell.inject_coherent(VerifyVerdict::reject());
        1u32
    });
    println!(
        "{:<52} {:<10} {}",
        "verdict rewritten in RAM during the action",
        if during.is_err() { "Err" } else { "Ok" },
        if during.is_err() {
            "caught — value never released"
        } else {
            "UNEXPECTED"
        }
    );
    assert!(during.is_err());

    println!("{rule}");
    println!(
        "Exhaustive sweeps in this file: 43,744 verdict bit-flip combinations, \n\
         2,000,000 random verdict words, 512 single-bit input differences, \n\
         128 post-assembly verdict flips, 27 combining-rule states, \n\
         128 in-action RAM corruptions. Accepts that should not have been: {accepts_that_should_not_be}."
    );
    println!(
        "No glitch hardware was involved. These are logical faults applied to \n\
         intermediate state; nothing here measures a real device."
    );
    println!();

    assert_eq!(accepts_that_should_not_be, 0);
}
