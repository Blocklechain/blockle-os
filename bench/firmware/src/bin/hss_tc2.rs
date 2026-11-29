//! HSS verification of RFC 8554 Appendix F Test Case 2.
//!
//! Top level `LMS_SHA256_M32_H10` over `LMOTS_SHA256_N32_W4`, bottom level
//! `LMS_SHA256_M32_H5` over `LMOTS_SHA256_N32_W8`. It is in the table because
//! `w = 4` doubles the number of Winternitz chains relative to `w = 8` and
//! `h = 10` adds five more Merkle steps, so the two rows together show how the
//! parameter set moves the cost — which is the question an integrator choosing
//! a parameter set actually has.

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
    match pqverify::hss::verify(vectors::TC2_PUB, vectors::TC2_MSG, vectors::TC2_SIG) {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

bench_main!("hss_verify_rfc8554_tc2", op);
