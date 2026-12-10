//! The loader -> kernel handoff ABI: `BootInfo`, the structure the UEFI loader
//! hands the kernel in place of the PVH `hvm_start_info`.
//!
//! # The two boot-info sources, one kernel
//!
//! The BlockleOS kernel (`crates/kernel`, the kernel-entry lane) is reached two
//! ways, and the only difference between them is where its boot information
//! comes from (`docs/phase4-kernel.md` §1):
//!
//! * **PVH `-kernel`** — QEMU reads `XEN_ELFNOTE_PHYS32_ENTRY` and jumps to
//!   `_blockle_start32` with `%ebx` = physical address of an `hvm_start_info`.
//! * **UEFI + OVMF** — `crates/uefi-loader` verifies the kernel ELF, loads its
//!   `PT_LOAD` segments, calls `ExitBootServices`, and jumps to the kernel's
//!   entry with the first `extern "C"` argument (RDI) = physical address of a
//!   [`BootInfo`] built here.
//!
//! The kernel's console and `kmain` are identical on both paths; only this
//! source differs. The kernel tells the two apart by the leading magic: PVH's
//! `hvm_start_info` begins with the `u32` `0x336E_C578`, while a [`BootInfo`]
//! begins with the `u64` [`BOOTINFO_MAGIC`], whose low 32 bits are not that
//! value. A kernel that reads the first 8 bytes can dispatch without ambiguity.
//!
//! # Stability
//!
//! This is a cross-crate binary contract: the loader writes it, the kernel reads
//! it, and the two are built separately. Every field is fixed-width, the structs
//! are `#[repr(C)]`, and the layout is frozen by [`BOOTINFO_VERSION`]. The
//! kernel-entry lane must define a matching `#[repr(C)]` `BootInfo`/`MemoryRegion`
//! (or include this module's definition) and check both the magic and the
//! version before trusting the rest. A loader and a kernel that disagree on this
//! layout is a build-graph bug, not a runtime negotiation.
//!
//! Nothing here allocates or depends on boot services; it is plain data written
//! into a buffer the loader reserves *before* `ExitBootServices` and fills
//! *after* it.

// This module is a binary ABI definition: the loader *writes* these fields and
// constants, and the kernel in `crates/kernel` *reads* them out of raw memory
// on the other side of the handoff. Fields the loader only writes (padding, the
// reserved word, fields consumed solely by the kernel) are therefore not "read"
// within this crate, and the `UEFI_CONVENTIONAL_MEMORY` constant documents a
// value for the kernel's allocator rather than one the loader branches on. That
// is the nature of a frozen cross-crate contract, not dead code.
#![allow(dead_code)]

/// Magic at the start of a [`BootInfo`]: the ASCII bytes `BLOSBIN1`, read as a
/// little-endian `u64`. Chosen so its low 32 bits (`0x534F_4C42`, the bytes
/// `B L O S` read little-endian) cannot be mistaken for the PVH
/// `hvm_start_info` magic `0x336E_C578`.
pub const BOOTINFO_MAGIC: u64 = u64::from_le_bytes(*b"BLOSBIN1");

/// Layout version of the handoff ABI. Bumped on any change to the field layout
/// of [`BootInfo`] or [`MemoryRegion`]. The kernel refuses a version it does not
/// know rather than misreading fields.
pub const BOOTINFO_VERSION: u32 = 1;

/// UEFI `MemoryType` value for ordinary usable RAM (`EFI_CONVENTIONAL_MEMORY`).
/// The kernel's physical-frame allocator seeds itself from regions whose
/// [`MemoryRegion::uefi_type`] equals this (and, if it chooses, the
/// boot-services types it may reclaim after it has consumed this `BootInfo`).
pub const UEFI_CONVENTIONAL_MEMORY: u32 = 7;

/// One entry of the firmware memory map, snapshotted from the `MemoryMapOwned`
/// that `ExitBootServices` returns. Fixed 32-byte layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryRegion {
    /// Physical start address of the range.
    pub phys_start: u64,
    /// Number of 4 KiB pages in the range.
    pub page_count: u64,
    /// The UEFI `MemoryType` of the range (raw `u32`; `7` == conventional RAM,
    /// see [`UEFI_CONVENTIONAL_MEMORY`]). Kept raw rather than re-bucketed so the
    /// kernel can apply its own policy to boot-services, ACPI, and loader types.
    pub uefi_type: u32,
    /// Padding to an 8-byte boundary; always zero.
    pub _pad: u32,
    /// The UEFI `MemoryAttribute` capability bits of the range.
    pub attribute: u64,
}

/// The boot information the UEFI loader hands the kernel. Fixed 64-byte header
/// (nine fields, no tail padding) followed, in a separate buffer at
/// [`BootInfo::regions_phys`], by
/// [`BootInfo::region_count`] [`MemoryRegion`] entries.
///
/// The loader reserves the header and the region array in one allocation made
/// *before* `ExitBootServices` (so it uses the boot-services allocator, which is
/// gone afterward), then fills the region array from the returned memory map and
/// writes this header last.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BootInfo {
    /// [`BOOTINFO_MAGIC`]. The kernel checks this first.
    pub magic: u64,
    /// [`BOOTINFO_VERSION`].
    pub version: u32,
    /// Reserved; always zero.
    pub _reserved: u32,
    /// Number of valid [`MemoryRegion`] entries at [`BootInfo::regions_phys`].
    pub region_count: u64,
    /// Capacity (in entries) of the region array the loader reserved. Lets the
    /// kernel tell "the map had exactly this many regions" from "the map was
    /// truncated to the reserved capacity" (`region_count == region_capacity`
    /// is the loader's signal that it may have dropped entries; it also logs it).
    pub region_capacity: u64,
    /// Physical address of the [`MemoryRegion`] array.
    pub regions_phys: u64,
    /// Physical base the kernel's `PT_LOAD` segments were loaded at (page
    /// aligned). The kernel can mark `[kernel_phys_base, +kernel_phys_pages)` as
    /// in-use in its own allocator.
    pub kernel_phys_base: u64,
    /// Number of 4 KiB pages reserved for the kernel image at
    /// [`BootInfo::kernel_phys_base`].
    pub kernel_phys_pages: u64,
    /// The kernel ELF entry point the loader jumped to (`e_entry`). Informational
    /// — the kernel is already running at it.
    pub kernel_entry: u64,
}
