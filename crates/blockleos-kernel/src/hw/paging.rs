//! Enabling NX and applying a coarse `W^X` over the boot identity map.
//!
//! The PVH trampoline (`blockle_boot::arch`) built a 4 GiB identity map out of
//! 2 MiB pages, all present+writable and — because it never enabled NX —
//! executable. That is the right trade for a stub that measures itself and
//! hands over, and the linker script says in as many words that a kernel which
//! intends to keep running must re-protect these ranges **after** taking its
//! measurement. This module is that step.
//!
//! ## What is enforced, and at what granularity — stated honestly
//!
//! * **NX on data.** [`apply_wx`] enables `EFER.NXE` and sets the NX bit on
//!   every 2 MiB page **except** the one(s) holding the kernel image, so no
//!   heap, stack, or page-table page is executable.
//! * **The kernel image stays executable.** The image and its 1 MiB boot stack
//!   share one or two 2 MiB identity pages (the linker script exports no finer
//!   boundary and this plan does not modify it), so that page is left
//!   executable **and** writable — byte-granular `W^X` over the image itself
//!   needs 4 KiB section boundaries the script would have to export, which is
//!   future work.
//! * **Module code is read-execute.** [`set_region_rx`] clears NX **and** the
//!   writable bit on the 2 MiB page a verified module's code occupies, so the
//!   loaded module is genuinely `W^X`: executable and not writable.
//!
//! These are **configured and functionally exercised** under QEMU. Real
//! enforcement — and the microarchitectural guarantees behind NX/SMEP/SMAP —
//! is a hardware property; see the crate honesty note.
//!
//! The tables are edited in place by walking `CR3`; nothing is allocated, and
//! the page-table pages themselves are in the identity-mapped `.bss`, so they
//! are reachable as plain physical addresses.

use core::arch::asm;

/// Present bit.
const PRESENT: u64 = 1 << 0;
/// Writable bit.
const WRITABLE: u64 = 1 << 1;
/// Page-size bit (a PD entry maps a 2 MiB page).
const PAGE_SIZE: u64 = 1 << 7;
/// No-execute bit (requires `EFER.NXE`).
const NO_EXECUTE: u64 = 1 << 63;
/// Mask selecting the physical base out of a paging entry.
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Bytes mapped by one 2 MiB page.
const TWO_MIB: u64 = 2 * 1024 * 1024;
/// Bytes mapped by one PDPT entry's page directory (1 GiB).
const ONE_GIB: u64 = 1024 * 1024 * 1024;
/// Entries per table.
const ENTRIES: usize = 512;
/// PDPT entries the boot trampoline populated (4 GiB of identity map).
const PDPT_USED: usize = 4;

/// `IA32_EFER` MSR number.
const IA32_EFER: u32 = 0xC000_0080;
/// `EFER.NXE` bit (bit 11).
const EFER_NXE: u32 = 1 << 11;

/// Enable `EFER.NXE` so NX bits in paging entries are honoured rather than
/// faulting as reserved-bit violations.
///
/// # Safety
///
/// Writes `IA32_EFER`. Ring 0 only, which holds for all kernel code. Must be
/// called before any paging entry sets [`NO_EXECUTE`].
unsafe fn enable_nxe() {
    let mut low: u32 = 0;
    let mut high: u32 = 0;
    // SAFETY: rdmsr of IA32_EFER in ring 0 has no side effects beyond reading
    // edx:eax from the MSR named in ecx.
    unsafe {
        asm!("rdmsr", in("ecx") IA32_EFER, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    low |= EFER_NXE;
    // SAFETY: wrmsr of IA32_EFER with NXE set; the other bits are preserved
    // (LME/LMA were set by the trampoline and are read back here unchanged).
    unsafe {
        asm!("wrmsr", in("ecx") IA32_EFER, in("eax") low, in("edx") high, options(nomem, nostack, preserves_flags));
    }
}

/// Read the PML4 physical base out of `CR3`.
///
/// # Safety
///
/// Reads `CR3`; ring 0 only.
unsafe fn read_pml4() -> u64 {
    let cr3: u64;
    // SAFETY: reading CR3 in ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & ADDR_MASK
}

/// Flush the whole TLB by reloading `CR3` with itself.
///
/// # Safety
///
/// Reads and writes `CR3` with the value it already holds; ring 0 only. Safe so
/// long as the tables it points at are valid for the code that continues — the
/// callers here edit flags only and never change a mapping the current
/// instruction stream or stack depends on.
unsafe fn flush_tlb() {
    // SAFETY: CR3 is reloaded with its current value; this invalidates the TLB
    // without changing the active page-table hierarchy.
    unsafe {
        asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags));
    }
}

/// Read entry `index` of the table at physical base `table`.
///
/// # Safety
///
/// `table` must be a valid, identity-mapped page-table base and `index < 512`.
unsafe fn read_entry(table: u64, index: usize) -> u64 {
    let ptr = (table as *const u64).wrapping_add(index);
    // SAFETY: the caller guarantees `table` is a mapped page-table base and the
    // index is in range, so this reads one aligned, present 8-byte entry.
    unsafe { core::ptr::read_volatile(ptr) }
}

/// Write entry `index` of the table at physical base `table`.
///
/// # Safety
///
/// As [`read_entry`]; and the written value must be a valid paging entry for
/// the range `index` covers.
unsafe fn write_entry(table: u64, index: usize, value: u64) {
    let ptr = (table as *mut u64).wrapping_add(index);
    // SAFETY: as `read_entry`; writing a well-formed entry to a mapped table.
    unsafe { core::ptr::write_volatile(ptr, value) }
}

/// Whether `[a0, a1)` and `[b0, b1)` overlap.
const fn overlaps(a0: u64, a1: u64, b0: u64, b1: u64) -> bool {
    a0 < b1 && b0 < a1
}

/// A closure applied to every 2 MiB identity page: given the page's base
/// address and current entry, return the new entry.
fn for_each_2mib_page<F: Fn(u64, u64) -> u64>(pml4: u64, f: F) {
    // SAFETY (whole function): `pml4` came from CR3, PML4[0] and the four PDPT
    // entries were built by the trampoline and are present, and each PD holds
    // 512 present 2 MiB entries. Every table is inside the identity-mapped
    // `.bss`. Indices are bounded by the loop limits.
    let pdpt = unsafe { read_entry(pml4, 0) } & ADDR_MASK;
    for pdpt_i in 0..PDPT_USED {
        let pd = unsafe { read_entry(pdpt, pdpt_i) } & ADDR_MASK;
        let gib_base = (pdpt_i as u64).wrapping_mul(ONE_GIB);
        for pd_j in 0..ENTRIES {
            let addr = gib_base.wrapping_add((pd_j as u64).wrapping_mul(TWO_MIB));
            let entry = unsafe { read_entry(pd, pd_j) };
            if entry & PRESENT == 0 || entry & PAGE_SIZE == 0 {
                continue;
            }
            let updated = f(addr, entry);
            if updated != entry {
                unsafe { write_entry(pd, pd_j, updated) };
            }
        }
    }
}

/// Apply the kernel `W^X` configuration over the boot identity map.
///
/// `image_base..image_end` is the loaded kernel image (from
/// `blockle_boot::x86::image::bounds`). The 2 MiB page(s) that overlap it stay
/// executable and writable (image + stack share them); every other 2 MiB page
/// is marked non-executable. See the module docs for why this granularity.
///
/// # Safety
///
/// Enables NX and edits the live page tables, then flushes the TLB. The caller
/// must be the only thing touching these tables, and `image_base..image_end`
/// must be the range the current code and stack actually live in — otherwise a
/// page the running code needs could be marked non-executable.
pub unsafe fn apply_wx(image_base: u64, image_end: u64) {
    // SAFETY: forwarded. NXE first, so the NX bits set below are honoured.
    unsafe { enable_nxe() };
    let pml4 = unsafe { read_pml4() };

    for_each_2mib_page(pml4, |addr, entry| {
        let page_end = addr.wrapping_add(TWO_MIB);
        if overlaps(addr, page_end, image_base, image_end) {
            // Kernel image (and its stack): keep executable + writable.
            (entry & !NO_EXECUTE) | PRESENT | WRITABLE
        } else {
            // Everything else: writable data, but never executable.
            (entry | NO_EXECUTE | WRITABLE) | PRESENT
        }
    });

    // SAFETY: only flag bits changed; the active hierarchy and the pages the
    // running code and stack occupy stay mapped and executable/writable.
    unsafe { flush_tlb() };
}

/// Mark every 2 MiB page overlapping `[base, base + len)` read-execute: clear
/// NX (so code there may run) and clear the writable bit (so it cannot be
/// modified). This is how a verified module's code page becomes genuine `W^X`.
///
/// # Safety
///
/// Edits the live page tables and flushes the TLB. `[base, base + len)` must be
/// a region the kernel owns (a freshly allocated module block), not one holding
/// data the kernel will later write — it becomes read-only.
pub unsafe fn set_region_rx(base: u64, len: u64) {
    // SAFETY: forwarded.
    let pml4 = unsafe { read_pml4() };
    let hi = base.wrapping_add(len);
    for_each_2mib_page(pml4, |addr, entry| {
        let page_end = addr.wrapping_add(TWO_MIB);
        if overlaps(addr, page_end, base, hi) {
            (entry & !NO_EXECUTE & !WRITABLE) | PRESENT
        } else {
            entry
        }
    });
    // SAFETY: flag-only edits; the running code's pages are untouched.
    unsafe { flush_tlb() };
}
