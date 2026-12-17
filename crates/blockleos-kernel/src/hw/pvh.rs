//! Reading the PVH `hvm_start_info` into a [`BootInfo`].
//!
//! At PVH handover `%ebx` held the physical address of an `hvm_start_info`.
//! Under the trampoline's identity map, that physical address is also a
//! readable virtual address, so this walks the structure and its memory-map
//! table directly. The table entries share the `{ addr, size, kind, reserved }`
//! layout the UEFI handoff uses, so [`crate::boot_info::decode_memmap`] parses
//! both.
//!
//! Everything here treats the handover structure as **untrusted input from
//! outside the measurement**: a bad magic, a null table pointer, a zero count,
//! or a map with no usable RAM all fall back to the conservative window rather
//! than trusting a field. That is the one correct posture for data a hypervisor
//! placed.

use crate::boot_info::{
    decode_memmap, BootInfo, BootSource, HVM_START_MAGIC, MAX_REGIONS,
};

// Field offsets into `hvm_start_info` (x86/HVM direct boot ABI).
const OFF_MAGIC: u64 = 0;
const OFF_MEMMAP_PADDR: u64 = 40;
const OFF_MEMMAP_ENTRIES: u64 = 48;
const MEMMAP_ENTRY_LEN: usize = 24;

/// Read a `u32` from physical address `phys` (identity-mapped), unaligned-safe.
///
/// # Safety
///
/// `phys` must point at 4 readable, identity-mapped bytes.
unsafe fn read_u32(phys: u64) -> u32 {
    // SAFETY: the caller guarantees 4 readable bytes at `phys`; `read_unaligned`
    // needs no alignment.
    unsafe { core::ptr::read_unaligned(phys as *const u32) }
}

/// Read a `u64` from physical address `phys` (identity-mapped), unaligned-safe.
///
/// # Safety
///
/// `phys` must point at 8 readable, identity-mapped bytes.
unsafe fn read_u64(phys: u64) -> u64 {
    // SAFETY: as `read_u32`, for 8 bytes.
    unsafe { core::ptr::read_unaligned(phys as *const u64) }
}

/// Build a [`BootInfo`] from the PVH `hvm_start_info` at `start_info_phys`.
///
/// # Safety
///
/// `start_info_phys` must be the handover value the trampoline passed (or 0),
/// and the identity map must cover it and the memory-map table it points at —
/// both hold on the PVH path this kernel is entered through.
#[must_use]
pub unsafe fn read_boot_info(start_info_phys: u64) -> BootInfo {
    if start_info_phys == 0 {
        return BootInfo::fallback();
    }
    // SAFETY: forwarded — `start_info_phys` is the identity-mapped handover
    // structure.
    let magic = unsafe { read_u32(start_info_phys.wrapping_add(OFF_MAGIC)) };
    if magic != HVM_START_MAGIC {
        return BootInfo::fallback();
    }

    let memmap_paddr = unsafe { read_u64(start_info_phys.wrapping_add(OFF_MEMMAP_PADDR)) };
    let entries = unsafe { read_u32(start_info_phys.wrapping_add(OFF_MEMMAP_ENTRIES)) } as usize;
    if memmap_paddr == 0 || entries == 0 {
        return BootInfo::fallback();
    }

    let n = entries.min(MAX_REGIONS);
    let bytes_len = n.saturating_mul(MEMMAP_ENTRY_LEN);

    // SAFETY: the memory-map table is `entries` records of 24 bytes at
    // `memmap_paddr`, identity-mapped; `n <= entries` bounds the slice.
    let table = unsafe { core::slice::from_raw_parts(memmap_paddr as *const u8, bytes_len) };

    let mut info = BootInfo::new(BootSource::Pvh);
    decode_memmap(&mut info, table, n);

    if info.regions().iter().any(|region| region.usable) {
        info
    } else {
        BootInfo::fallback()
    }
}
