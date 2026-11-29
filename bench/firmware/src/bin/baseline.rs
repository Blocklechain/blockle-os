//! Baseline image: the harness, with no verification in it.
//!
//! This is the control. Two numbers come from it and from nothing else:
//!
//! * The harness's own `.text`/`.rodata`, so every other image's flash figure
//!   can be reported as a difference and therefore attributed to the verifier
//!   rather than to the measurement scaffolding.
//! * The scaffolding's own stack usage below the recorded stack pointer — the
//!   `extern "C"` wrapper frame and the two marker calls — so a reader can see
//!   how much of each stack figure is instrument and how much is verifier.
//!
//! It pins the same vectors as every other image, so the `.rodata` difference
//! shows the verifier's constant tables rather than 2.6 KiB of test data.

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
    0
}

bench_main!("baseline_no_verify", op);
