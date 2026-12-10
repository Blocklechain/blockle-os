//! Phase-4 kernel handoff: load the *verified* kernel ELF and jump to it.
//!
//! This is the step Phase 3 deferred. Phase 3 verified the next-stage image
//! through `pqverify`, called `ExitBootServices`, and then reported the verdict
//! and the verified entry — it handed off *nothing* and said so. This module
//! completes the chain: once `main::run` has verified the image and confirmed
//! every negative control refused, it hands that same verified image here, and
//! this module:
//!
//! 1. parses it as an x86-64 kernel ELF ([`crate::elf`]) — if it is not one
//!    (the default build's RFC 8554 known-answer vector is not an ELF), returns
//!    [`Handoff::NotKernel`] and the caller falls back to the Phase-3 report;
//! 2. reserves the kernel's physical load span **and** a [`BootInfo`] buffer
//!    using the boot-services page allocator — while boot services still exist;
//! 3. copies each `PT_LOAD` segment into place and zeroes the bss tail;
//! 4. calls `ExitBootServices`, which returns the final `MemoryMapOwned`;
//! 5. snapshots that memory map into the [`MemoryRegion`] array, writes the
//!    [`BootInfo`] header, disables interrupts, and jumps to the kernel entry
//!    with RDI = physical address of the `BootInfo` — which never returns.
//!
//! ## The ordering that matters, and why it is safe
//!
//! **Verify happens before any of this, and before `ExitBootServices`.** The
//! `image` argument is the already-verified payload; this module does not
//! re-verify and does not weaken the decision — it is reached only on the
//! all-checks-passed path of `main::run`. The bytes loaded are exactly the bytes
//! the signature covered, so "what was verified" and "what runs" are the same
//! object. A build that tried to call this before the verifier would have no
//! verified image to pass.
//!
//! All boot-services calls (both `allocate_pages`) happen *before*
//! `exit_boot_services`; nothing here allocates, logs through the firmware
//! console, or calls a boot service afterward. After `ExitBootServices` only the
//! raw [`crate::serial`] writer (fixed buffers, no allocator) is used, exactly
//! as in the Phase-3 handoff banner.
//!
//! ## Honesty
//!
//! This runs under QEMU-TCG: functional correctness and image size only, no
//! cycle/wall-clock/energy figure. The load span is mapped RWX because the
//! firmware identity map is what is in force until the kernel installs its own
//! paging and re-protects itself `W^X`; real NX/W^X enforcement is a hardware
//! property the kernel establishes, not something this loader can guarantee
//! (`docs/phase4-kernel.md` §6). OVMF itself is unmeasured.

use core::arch::asm;

use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryMap;

use crate::bootinfo::{BootInfo, MemoryRegion, BOOTINFO_MAGIC, BOOTINFO_VERSION};
use crate::elf::{self, KernelElf};
use crate::serial;

/// 4 KiB UEFI page.
const PAGE_SIZE: u64 = 4096;

/// How many [`MemoryRegion`] entries the loader reserves. A QEMU/OVMF memory map
/// is a few dozen descriptors; 192 is comfortable headroom. If the real map is
/// larger the loader records the first 192, sets `region_count == region_capacity`
/// as the kernel's truncation signal, and logs it over serial.
const MAX_REGIONS: usize = 192;

/// The outcome when the handoff does **not** take over. On success this module
/// diverges (jumps to the kernel) and never returns, so there is no `Ok`
/// variant: a returned value always means "the loader keeps control".
#[derive(Debug)]
#[must_use = "a handoff outcome that is ignored is a kernel that silently did not boot"]
pub enum Handoff {
    /// The verified image is not a loadable kernel ELF (e.g. the default RFC
    /// 8554 vector). The caller should report the Phase-3 verdict instead.
    NotKernel,
    /// The image *is* a kernel ELF but it could not be loaded (allocation at its
    /// physical base failed, a segment was inconsistent, …). After a successful
    /// verification this is a hard failure, not a fallback: the caller must stop
    /// with `RESULT=FAIL` rather than pretend the Phase-3 demo passed.
    Failed(&'static str),
}

/// Try to load and boot `image` as a kernel. See the module docs for the flow.
///
/// Returns [`Handoff::NotKernel`] when `image` is not an ELF (fall back to the
/// Phase-3 report) and [`Handoff::Failed`] when it is an ELF that could not be
/// loaded. On success this **does not return** — it jumps to the kernel.
pub fn try_kernel_handoff(image: &[u8]) -> Handoff {
    // --- (1) parse the verified ELF -------------------------------------
    let kernel: KernelElf = match elf::parse(image) {
        Ok(kernel) => kernel,
        Err(error) => {
            log::info!("    handoff: image is not a kernel ELF ({}); falling back", error.as_str());
            return Handoff::NotKernel;
        }
    };

    let (base, pages) = match kernel.load_span() {
        Some(span) => span,
        // `parse` already proved the span computes, so this is unreachable for a
        // parsed kernel; handled rather than unwrapped to stay panic-free.
        None => return Handoff::Failed("kernel ELF has no computable load span"),
    };

    log::info!("[5] kernel handoff: verified image is a loadable x86-64 kernel ELF");
    log::info!("    entry        = {:#x}", kernel.entry);
    log::info!("    PT_LOAD segs = {}", kernel.segment_count());
    log::info!("    load span    = [{:#x}, {:#x}) ({} x 4KiB pages)", base, base.saturating_add(pages.saturating_mul(PAGE_SIZE)), pages);

    // --- (2a) reserve the kernel's physical load span -------------------
    //
    // `AllocateType::Address` asks the firmware for these exact pages. A kernel
    // links to a physical base the firmware leaves free (0x200000 for the
    // BlockleOS stub, above the sub-2 MiB region OVMF uses); if the firmware has
    // already claimed it, this fails and the loader stops rather than scribble
    // over firmware memory.
    let span_pages = match usize::try_from(pages) {
        Ok(count) => count,
        Err(_) => return Handoff::Failed("kernel load span page count overflows usize"),
    };
    let load_ptr = match boot::allocate_pages(AllocateType::Address(base), MemoryType::LOADER_DATA, span_pages) {
        Ok(ptr) => ptr,
        Err(_) => return Handoff::Failed("could not reserve the kernel load span at its physical base"),
    };

    // Zero the whole span first: this covers every segment's bss tail
    // (`[p_filesz, p_memsz)`) and any linker padding between segments, so the
    // kernel's `.bss` and page tables start from a known-zero state regardless of
    // what the firmware left in these pages.
    //
    // SAFETY: `allocate_pages(Address(base), ..)` returned a region of exactly
    // `span_pages` pages starting at `base`; we own it exclusively and nothing
    // else references it yet.
    unsafe {
        core::ptr::write_bytes(load_ptr.as_ptr(), 0, span_pages.saturating_mul(PAGE_SIZE as usize));
    }

    // --- (3) copy each PT_LOAD segment ----------------------------------
    for seg in kernel.segments() {
        // Re-validate against the image and the reserved span, defensively — the
        // bytes were verified, but a loader that trusts offsets without checking
        // them is one firmware quirk away from a wild copy.
        let end = match seg.file_off.checked_add(seg.file_size) {
            Some(end) if end <= image.len() => end,
            _ => return Handoff::Failed("PT_LOAD file range outside the verified image"),
        };
        let src = match image.get(seg.file_off..end) {
            Some(src) => src,
            None => return Handoff::Failed("PT_LOAD source slice out of bounds"),
        };
        let dst_off = match seg.phys_addr.checked_sub(base) {
            Some(off) => off,
            None => return Handoff::Failed("PT_LOAD below the computed load base"),
        };
        let seg_end = match dst_off.checked_add(seg.mem_size) {
            Some(end) => end,
            None => return Handoff::Failed("PT_LOAD span overflow"),
        };
        if seg_end > pages.saturating_mul(PAGE_SIZE) {
            return Handoff::Failed("PT_LOAD above the reserved load span");
        }

        // SAFETY: `dst_off + file_size <= dst_off + mem_size <= span bytes`
        // (checked just above and `file_size <= mem_size` in `elf::parse`), so
        // the destination is inside the region we reserved; `src` is a slice of
        // the verified image and the two regions do not overlap (image is our
        // own static/heap bytes, the span is freshly allocated firmware pages).
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                load_ptr.as_ptr().add(dst_off as usize),
                seg.file_size,
            );
        }
        log::info!("    loaded seg   -> {:#x} ({} file / {} mem bytes, flags {:#x})", seg.phys_addr, seg.file_size, seg.mem_size, seg.flags);
    }

    // --- (2b) reserve the BootInfo + region-array buffer ----------------
    //
    // Allocated now, before ExitBootServices, because afterward there is no
    // allocator. The header and the region array share one allocation: header at
    // offset 0, region array immediately after (both 8-byte aligned; the page is
    // page-aligned and `size_of::<BootInfo>()` is a multiple of 8).
    let header_bytes = core::mem::size_of::<BootInfo>();
    let regions_bytes = MAX_REGIONS.saturating_mul(core::mem::size_of::<MemoryRegion>());
    let info_bytes = header_bytes.saturating_add(regions_bytes);
    let info_pages = info_bytes
        .saturating_add(PAGE_SIZE as usize - 1)
        .checked_div(PAGE_SIZE as usize)
        .unwrap_or(0)
        .max(1);
    let info_ptr = match boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, info_pages) {
        Ok(ptr) => ptr,
        Err(_) => return Handoff::Failed("could not reserve the BootInfo buffer"),
    };
    // SAFETY: freshly allocated, exclusively owned, `info_pages * PAGE_SIZE`
    // bytes.
    unsafe {
        core::ptr::write_bytes(info_ptr.as_ptr(), 0, info_pages.saturating_mul(PAGE_SIZE as usize));
    }
    let info_base = info_ptr.as_ptr() as usize as u64;
    let regions_base = info_base.saturating_add(header_bytes as u64);

    log::info!("[5] all boot-services allocations done; calling ExitBootServices");

    // --- (4) ExitBootServices -------------------------------------------
    //
    // SAFETY: every boot-services call the loader needed is complete (both
    // `allocate_pages` above); nothing below allocates, logs through the firmware
    // console, or calls a boot service. `exit_boot_services` performs the
    // get-map / exit retry internally and returns the final owned memory map.
    let memory_map = unsafe { boot::exit_boot_services(MemoryType::LOADER_DATA) };

    // From here on: no allocator, no `log`. Only `serial` (fixed buffers).

    // --- (5) snapshot the memory map into the region array --------------
    //
    // SAFETY: `regions_base` starts the region array inside the buffer we
    // reserved, which holds `MAX_REGIONS` entries; `write` to index `< count <=
    // MAX_REGIONS` stays inside it. The entries are plain POD written once.
    let regions_ptr = regions_base as usize as *mut MemoryRegion;
    let mut count: usize = 0;
    let mut truncated = false;
    for desc in memory_map.entries() {
        if count >= MAX_REGIONS {
            truncated = true;
            break;
        }
        let region = MemoryRegion {
            phys_start: desc.phys_start,
            page_count: desc.page_count,
            uefi_type: desc.ty.0,
            _pad: 0,
            attribute: desc.att.bits(),
        };
        // SAFETY: `count < MAX_REGIONS`, so this slot is within the reserved
        // array; the pointer is derived from a live allocation and well aligned.
        unsafe {
            regions_ptr.add(count).write(region);
        }
        count = count.saturating_add(1);
    }

    // --- write the BootInfo header --------------------------------------
    let info = BootInfo {
        magic: BOOTINFO_MAGIC,
        version: BOOTINFO_VERSION,
        _reserved: 0,
        region_count: count as u64,
        region_capacity: MAX_REGIONS as u64,
        regions_phys: regions_base,
        kernel_phys_base: base,
        kernel_phys_pages: pages,
        kernel_entry: kernel.entry,
    };
    // SAFETY: `info_base` is the start of the reserved buffer, 8-byte aligned and
    // large enough for the header; written once before the jump.
    unsafe {
        (info_base as usize as *mut BootInfo).write(info);
    }

    // --- the handoff banner (post-ExitBootServices, serial only) --------
    serial::write_line("");
    serial::write_line("BLOCKLE-UEFI: ExitBootServices complete (Phase-4 kernel handoff).");
    serial::write_str("BLOCKLE-UEFI: kernel loaded at phys 0x");
    serial::write_hex(base);
    serial::write_str(" (");
    serial::write_dec(pages as usize);
    serial::write_line(" x 4KiB pages).");
    serial::write_str("BLOCKLE-UEFI: memory map regions captured = ");
    serial::write_dec(count);
    if truncated {
        serial::write_str(" (TRUNCATED at capacity ");
        serial::write_dec(MAX_REGIONS);
        serial::write_str(")");
    }
    serial::write_line(".");
    serial::write_str("BLOCKLE-UEFI: BootInfo at phys 0x");
    serial::write_hex(info_base);
    serial::write_line("");
    serial::write_str("BLOCKLE-UEFI: jumping to verified kernel entry 0x");
    serial::write_hex(kernel.entry);
    serial::write_line("");
    serial::write_line("BLOCKLE-UEFI: QEMU-emulated handoff; no cycle/energy figure. Kernel prints its own RESULT=/END.");

    // --- jump -----------------------------------------------------------
    //
    // SAFETY: `kernel.entry` is `e_entry` of the ELF we just loaded into the
    // reserved span; the UEFI handoff ABI is `extern "C" fn(*const BootInfo) ->
    // !` with the BootInfo pointer in RDI (System V). Interrupts are masked so no
    // stale firmware interrupt fires before the kernel installs its own IDT. The
    // firmware identity map is still in force, which maps both the kernel span
    // and the BootInfo buffer. The kernel never returns; if it somehow did there
    // is nothing to return to, so we park.
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
        let entry: extern "C" fn(*const BootInfo) -> ! =
            core::mem::transmute(kernel.entry as usize);
        entry(info_base as usize as *const BootInfo);
    }
}
