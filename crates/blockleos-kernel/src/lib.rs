//! # blockleos-kernel — the BlockleOS Phase-4 kernel
//!
//! **Reference / emulated.** This crate boots an `x86_64-unknown-none` kernel
//! under QEMU, brings up a serial console, measures itself, installs a minimal
//! GDT/IDT, re-protects its image `W^X`, and — the point of Phase 4 — loads a
//! **post-quantum-verified** kernel module through one `#[must_use]`
//! permission gate. Under QEMU-TCG this establishes **functional correctness
//! and size only**: there is no pipeline, bus, or power model, so no cycle,
//! wall-clock, or energy figure is produced or implied. See
//! `docs/phase4-kernel.md` and §*What this does not establish* below.
//!
//! ## What is here, and what it builds on
//!
//! Phase 4 adds only this crate, a module lane in `tools/blockle-sign`, and CI
//! scaffolding. Per the project's phase rule it **consumes** `pqverify` and
//! never modifies it: the module trust-root context string, the `#[must_use]`
//! load token, and the `BLKIMG1`-extended container all live here and reach the
//! verifier only through its public API.
//!
//! * **Entry.** The kernel reuses the proven PVH handover from
//!   [`blockle_boot::arch`]: the image carries the PVH ELF note, a loader jumps
//!   to `_blockle_start32`, the trampoline reaches 64-bit Rust and calls
//!   `blockle_boot_main(hvm_start_info_phys)`, which this crate's bin defines.
//!   The UEFI end-state (Phase 3's deferred step) jumps instead to
//!   [`boot_info::KERNEL_UEFI_ENTRY_SYMBOL`] with a [`boot_info::KernelBootInfo`]
//!   in place of `hvm_start_info`; the console and `kmain` are identical, only
//!   the boot-info source differs.
//! * **The gate.** [`gate::authorize_module`] is the one decision function.
//!   It returns [`gate::LoadPermission`], whose permissive
//!   [`gate::VerifiedModule`] is constructible only on a verify `Ok` and is
//!   demanded **by value** by the sole executable-mapping entry
//!   [`gate::map_and_run`]. A load path that skipped verification has no token
//!   to pass and does not compile — the same discipline as `crates/boot`'s
//!   `VerifiedImage` gating the handoff.
//! * **The format.** [`module`] parses the `BLKIMG1` container extended with a
//!   `MODULE_META` record, allocator-free, exactly as the device lanes must.
//!
//! ## Host vs. device
//!
//! Everything in [`module`], [`gate`], [`mm`], [`capabilities`] and
//! [`boot_info`]'s types is pure and unit-tested on the host. The
//! hardware-touching code (console, IDT, paging, the module mapper, the PVH
//! boot-info reader) lives in [`hw`], compiled only for
//! `target_os = "none"`.
//!
//! ## What this does not establish (read before trusting it)
//!
//! * No cycle / wall-clock / energy figure, on any target. QEMU-TCG models none
//!   of them.
//! * No hardware root of trust. The PVH bring-up's module key is a development
//!   root compiled into the image; OVMF is unmeasured. "Verified before it ran"
//!   bottoms out in firmware integrity, a silicon question.
//! * `W^X`/NX are *configured and functionally exercised* here, not *enforced*
//!   — real enforcement and its microarchitectural guarantees are hardware
//!   properties.
//! * Anti-rollback is a software-held floor; an irreversible fuse/OTP region is
//!   needs-silicon.
//! * `pqverify::fi` hardens the accept/reject *logic* against a single glitch;
//!   surviving real voltage/clock/EM glitching is a bench-silicon measurement
//!   this crate does not make.

#![no_std]
#![deny(missing_docs)]
// The same no-panic contract `crates/boot` and `pqverify` hold. A panic in a
// kernel is a dead machine. `unsafe` is permitted (port I/O, control registers,
// page tables cannot be reached otherwise) and every block carries a `SAFETY:`
// note.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::pedantic)]
#![allow(
    // Prose names products and parts — BlockleOS, ML-DSA, W^X — which clippy
    // reads as unbackticked identifiers.
    clippy::doc_markdown,
    // `gate::Error` beside `pqverify::Error` reads better than a bare `Error`.
    clippy::module_name_repetitions
)]

pub mod boot_info;
pub mod capabilities;
pub mod gate;
pub mod mm;
pub mod module;

// Hardware support: console, IDT, paging/W^X, the module mapper, and the PVH
// boot-info reader. Only for the bare-metal kernel target; excluded on the host
// so the library above it still unit-tests with `cargo test`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod hw;
