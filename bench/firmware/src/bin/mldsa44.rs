//! ML-DSA-44 verification, via the `fips204` crate.
//!
//! This row is in the table to answer one question with a number instead of an
//! opinion: how much flash and how much stack does ML-DSA cost on a small part,
//! compared with LMS. The crate's position — LMS first, ML-DSA where there is
//! room — is only honest if that comparison is measured, and measured on the
//! same instruction set, which is what this image does.
//!
//! The vector is generated locally rather than taken from an official source;
//! see `vectors::MLDSA44_PUB` for why that is adequate for a cost measurement
//! and is not a correctness claim about ML-DSA.

#![no_std]
#![no_main]

use bench_fw::{bench_main, vectors};

// `#[inline(never)]` is load-bearing, not decoration. If this function is
// inlined into `bench_fw::measure`, its stack frame is allocated above the
// watermark ceiling and the reported high-water mark is an undercount. See
// `Measurement::headroom_bytes`.
#[inline(never)]
extern "C" fn op() -> u32 {
    vectors::pin();
    match pqverify::mldsa::verify_ml_dsa_44(
        vectors::MLDSA44_PUB,
        vectors::MLDSA44_MSG,
        vectors::MLDSA44_SIG,
    ) {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

bench_main!("mldsa44_verify", op);
