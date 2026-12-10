//! x86-64 bare-metal support for the kernel: the pieces that touch real
//! hardware and so exist only on `target_os = "none"`.
//!
//! The split mirrors `crates/boot`'s `x86` module. The decisions this platform
//! serves — the verifier gate, the module format, the allocator — live in the
//! pure library above and know nothing about ports, control registers, or page
//! tables. Everything here is support:
//!
//! * [`console`] — the 16550 serial console (reused from `blockle_boot`);
//! * [`idt`] — a minimal interrupt descriptor table so a CPU fault is a printed
//!   failure, not a silent triple fault;
//! * [`paging`] — enabling NX and applying a coarse `W^X` over the identity map;
//! * [`mapper`] — the [`crate::gate::ModuleMapper`] that places a verified
//!   module's code read-execute and calls its `init`;
//! * [`pvh`] — reading the PVH `hvm_start_info` into a [`crate::boot_info::BootInfo`];
//! * [`kmain`] — the module-loading demonstration and its negative controls.

pub mod console;
pub mod idt;
pub mod kmain;
pub mod mapper;
pub mod paging;
pub mod pvh;
