//! The tie to the Phase-1 verifier, through its real public API.
//!
//! This harness does not re-implement, fork or wrap any crypto. It links
//! `pqverify` as a crate and calls its published entry points —
//! [`pqverify::hss::verify`] and [`pqverify::hss::levels`] — on the RFC 8554
//! Appendix F vectors, the same bytes the verifier's own test suite uses.
//!
//! Why a host-side verification belongs in a *board* harness: the headline
//! thing the netduinoplus2 bring-up adds is "the image verifies the RFC 8554
//! Appendix F vectors and refuses a tampered one". The firmware reports
//! `status=0` to claim it did. This self-check confirms, on the host, that the
//! very vectors the firmware is fed actually verify through the *unmodified*
//! verifier — so a `status=0` from a hypothetically-broken verifier cannot be
//! taken at face value. If this self-check fails, the whole board report is
//! suspect and the caller is told so, rather than the harness blessing a
//! `status=0` it never corroborated.

use crate::measured::Measured;

/// RFC 8554 Appendix F vectors, embedded from the verifier's own test corpus.
/// Same files as `bench` uses; not generated or derived here.
const TC1_PUB: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc1_pub.bin");
const TC1_MSG: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc1_msg.bin");
const TC1_SIG: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc1_sig.bin");
const TC2_PUB: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc2_pub.bin");
const TC2_MSG: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc2_msg.bin");
const TC2_SIG: &[u8] = include_bytes!("../../../../crates/pqverify/tests/vectors/tc2_sig.bin");

/// One self-check case run through the real API.
#[derive(Debug)]
pub struct Check {
    /// What was checked.
    pub label: &'static str,
    /// `Ok` with the HSS level count, or the verifier's own rejection reason.
    pub outcome: Measured<u32>,
}

/// Run the acceptance checks: both Appendix F vectors must verify, and the
/// level count must read back, through `pqverify`'s public API.
#[must_use]
pub fn acceptance_checks() -> Vec<Check> {
    let cases: &[(&'static str, &[u8], &[u8], &[u8])] = &[
        ("RFC 8554 Appendix F Test Case 1 (HSS, 2 levels)", TC1_PUB, TC1_MSG, TC1_SIG),
        ("RFC 8554 Appendix F Test Case 2 (HSS, 2 levels)", TC2_PUB, TC2_MSG, TC2_SIG),
    ];

    cases
        .iter()
        .map(|(label, pk, msg, sig)| {
            let outcome = match pqverify::hss::verify(pk, msg, sig) {
                Ok(()) => match pqverify::hss::levels(pk) {
                    Ok(levels) => Measured::value(
                        levels,
                        "pqverify::hss::verify returned Ok, and pqverify::hss::levels read the \
                         declared level count — both unmodified public API",
                    ),
                    Err(e) => Measured::absent(format!(
                        "pqverify::hss::verify accepted the vector but pqverify::hss::levels \
                         rejected the key: {e}"
                    )),
                },
                Err(e) => Measured::absent(format!(
                    "pqverify::hss::verify REJECTED an RFC 8554 Appendix F vector: {e}. The \
                     linked verifier is wrong; no board figure under it is trustworthy."
                )),
            };
            Check { label, outcome }
        })
        .collect()
}

/// The rejection half of the headline claim: a verifier that accepts everything
/// proves nothing. Flip one byte of a known-good signature and confirm the real
/// API refuses it.
#[must_use]
pub fn rejection_check() -> Check {
    let mut tampered = TC1_SIG.to_vec();
    // Flip a bit well inside the signature body, past the 4-byte Nspk header,
    // so the change is to signature material rather than to the level framing.
    if let Some(byte) = tampered.get_mut(64) {
        *byte ^= 0x01;
    }
    let outcome = match pqverify::hss::verify(TC1_PUB, TC1_MSG, &tampered) {
        Err(_) => Measured::value(
            1,
            "pqverify::hss::verify rejected a single-bit-flipped TC1 signature, as a verified \
             boot must — unmodified public API",
        ),
        Ok(()) => Measured::absent(
            "pqverify::hss::verify ACCEPTED a tampered TC1 signature. This is a critical \
             verifier failure; the board report is void.",
        ),
    };
    Check {
        label: "Tamper rejection (single bit flipped in TC1 signature)",
        outcome,
    }
}

/// True when every self-check is a reading (all vectors verified and the
/// tamper was rejected), i.e. the linked verifier behaved. The board report
/// prints this as a precondition on trusting any `status=0`.
#[must_use]
pub fn verifier_is_sound() -> bool {
    acceptance_checks().iter().all(|c| c.outcome.is_measured())
        && rejection_check().outcome.is_measured()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_appendix_f_vectors_verify_through_the_real_api() {
        for check in acceptance_checks() {
            assert!(
                check.outcome.is_measured(),
                "{} failed: {:?}",
                check.label,
                check.outcome.reason()
            );
            assert_eq!(check.outcome.get(), Some(&2), "{} level count", check.label);
        }
    }

    #[test]
    fn a_tampered_signature_is_rejected_through_the_real_api() {
        assert!(rejection_check().outcome.is_measured());
    }

    #[test]
    fn soundness_gate_is_green_on_this_verifier() {
        assert!(verifier_is_sound());
    }
}
