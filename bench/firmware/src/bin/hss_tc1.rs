//! HSS verification of RFC 8554 Appendix F Test Case 1.
//!
//! Two levels, both `LMS_SHA256_M32_H5` over `LMOTS_SHA256_N32_W8`. This is the
//! configuration the crate's primary test vector uses, so the operation being
//! measured is one whose correct answer is fixed by the RFC.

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
    match pqverify::hss::verify(vectors::TC1_PUB, vectors::TC1_MSG, vectors::TC1_SIG) {
        // A verification that returned the wrong answer would still have a
        // stack and instruction cost, and reporting that cost as if it were the
        // success path would be a lie by omission. The driver fails the row on
        // any non-zero status.
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

bench_main!("hss_verify_rfc8554_tc1", op);
