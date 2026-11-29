//! Single-level LMS verification — the configuration a small device should be
//! issued.
//!
//! A one-level HSS key is a plain LMS key with a four-byte prefix, and that is
//! what a bootloader on an 8 KB part wants: one tree, no chain to walk. This
//! row exists so the table shows the cost of *one* LMS level rather than only
//! the two-level HSS figure, and so the difference between them is visible
//! instead of asserted.
//!
//! The inputs are the level-0 LMS signature and the exact message it signs,
//! both lifted out of the RFC 8554 Test Case 1 HSS signature. See
//! `vectors::TC1_LMS_SIG` for why that is the same verification the HSS walk
//! already performs and not a new, unchecked vector.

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
    let key = match pqverify::lms::PublicKey::parse(vectors::TC1_LMS_PUB) {
        Ok(key) => key,
        Err(e) => return e.code(),
    };
    match pqverify::lms::verify(&key, vectors::TC1_LMS_MSG, vectors::TC1_LMS_SIG) {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

bench_main!("lms_verify_single_level_h5_w8", op);
