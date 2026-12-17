//! Boot information: the memory map, abstracted over how the kernel was
//! entered.
//!
//! Under PVH the loader hands over `%ebx` = the physical address of an
//! `hvm_start_info`, whose `memmap` is a table of
//! `hvm_memmap_table_entry { addr, size, type, reserved }`. Under UEFI the
//! Phase-3 loader, after `ExitBootServices`, passes a [`KernelBootInfo`] in
//! place of `hvm_start_info`. Either way the kernel ends up with the same
//! [`BootInfo`]: a list of [`MemoryRegion`]s and a source label. Only the
//! reader differs (see `hw::pvh` for the PVH one); everything downstream —
//! the frame allocator window, `kmain` — is identical.
//!
//! The types and the window computation here are pure and host-tested. Reading
//! raw guest memory to fill them is the platform reader's job.

use crate::mm::{align_up, FrameAllocator, BLOCK_SIZE};

/// The symbol a UEFI loader jumps to, passing a `*const KernelBootInfo` as the
/// first SysV argument: `extern "C" fn(*const KernelBootInfo) -> !`. Named here
/// so the loader lane and the kernel agree on one string.
pub const KERNEL_UEFI_ENTRY_SYMBOL: &str = "blockle_kernel_uefi_main";

/// Magic in a [`KernelBootInfo`] (`"BLK0BOOT"` big-endian in a `u64`), so the
/// kernel can reject a handoff structure it does not recognise.
pub const KERNEL_BOOT_INFO_MAGIC: u64 = u64::from_be_bytes(*b"BLK0BOOT");

/// The [`KernelBootInfo`] layout version.
pub const KERNEL_BOOT_INFO_VERSION: u32 = 1;

/// PVH `hvm_start_info` magic (`"xEn3"` little-endian), per the x86/HVM boot
/// ABI.
pub const HVM_START_MAGIC: u32 = 0x336e_c578;

/// `hvm_memmap_table_entry.type` for ordinary RAM (E820 type 1).
pub const E820_RAM: u32 = 1;

/// Maximum regions [`BootInfo`] records. More than any real PVH/UEFI map needs
/// for this kernel; extra entries are ignored with a note by the reader.
pub const MAX_REGIONS: usize = 32;

/// The handoff structure a UEFI loader fills and passes to the kernel in place
/// of `hvm_start_info`. `#[repr(C)]` and fixed-width so the loader (a separate
/// crate) can produce it without sharing Rust types.
///
/// `memmap_paddr` points at `memmap_entries` records of
/// [`KernelMemmapEntry`]; the kernel reads them the same way it reads a PVH
/// memmap. This is the ABI Phase 3 deferred and Phase 4 defines.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KernelBootInfo {
    /// [`KERNEL_BOOT_INFO_MAGIC`].
    pub magic: u64,
    /// [`KERNEL_BOOT_INFO_VERSION`].
    pub version: u32,
    /// Number of [`KernelMemmapEntry`] records at `memmap_paddr`.
    pub memmap_entries: u32,
    /// Physical address of the memory-map table.
    pub memmap_paddr: u64,
    /// Physical base of the kernel image as the loader placed it (so the kernel
    /// can exclude itself from the allocator window).
    pub kernel_base: u64,
    /// Length in bytes of the loaded kernel image.
    pub kernel_len: u64,
}

/// One memory-map entry in a [`KernelBootInfo`] table. Same shape as a PVH
/// `hvm_memmap_table_entry`, deliberately, so one reader serves both.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KernelMemmapEntry {
    /// Physical base of the region.
    pub addr: u64,
    /// Length of the region in bytes.
    pub size: u64,
    /// Region type ([`E820_RAM`] is usable RAM).
    pub kind: u32,
    /// Reserved; zero.
    pub reserved: u32,
}

/// How the kernel was entered. Reported in the banner so a boot log says which
/// path ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSource {
    /// PVH `-kernel`: `%ebx` held an `hvm_start_info`.
    Pvh,
    /// UEFI + OVMF: the loader passed a [`KernelBootInfo`].
    Uefi,
    /// No usable map was handed over; the window is a conservative fallback.
    Fallback,
}

impl BootSource {
    /// A short label for the banner.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            BootSource::Pvh => "PVH -kernel (hvm_start_info)",
            BootSource::Uefi => "UEFI+OVMF (KernelBootInfo)",
            BootSource::Fallback => "fallback (no usable memory map)",
        }
    }
}

/// One usable (or reserved) physical memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    /// Physical base.
    pub base: u64,
    /// Length in bytes.
    pub len: u64,
    /// Whether this region is ordinary usable RAM.
    pub usable: bool,
}

impl MemoryRegion {
    /// One past the last byte, saturating.
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.base.saturating_add(self.len)
    }
}

/// The memory map plus where it came from.
#[derive(Debug, Clone, Copy)]
pub struct BootInfo {
    regions: [MemoryRegion; MAX_REGIONS],
    count: usize,
    /// Physical base of the loaded kernel image, excluded from the allocator
    /// window so the allocator never hands back the kernel's own memory.
    pub kernel_base: u64,
    /// Length of the loaded kernel image.
    pub kernel_len: u64,
    /// Which path produced this.
    pub source: BootSource,
}

impl BootInfo {
    /// An empty map from `source`, to be filled with [`BootInfo::push`].
    #[must_use]
    pub const fn new(source: BootSource) -> Self {
        Self {
            regions: [MemoryRegion {
                base: 0,
                len: 0,
                usable: false,
            }; MAX_REGIONS],
            count: 0,
            kernel_base: 0,
            kernel_len: 0,
            source,
        }
    }

    /// Record where the loaded kernel image sits, so it is excluded from the
    /// allocator window.
    pub fn set_kernel_image(&mut self, base: u64, len: u64) {
        self.kernel_base = base;
        self.kernel_len = len;
    }

    /// Append a region. Regions past [`MAX_REGIONS`] are dropped (the window
    /// computation only needs the usable ones, and a map longer than this is
    /// not something this kernel needs to enumerate fully).
    pub fn push(&mut self, region: MemoryRegion) {
        if let Some(slot) = self.regions.get_mut(self.count) {
            *slot = region;
            self.count = self.count.saturating_add(1);
        }
    }

    /// The regions recorded so far.
    #[must_use]
    pub fn regions(&self) -> &[MemoryRegion] {
        self.regions.get(..self.count).unwrap_or(&[])
    }

    /// A conservative fallback window used when no usable map was handed over:
    /// `[4 MiB, 16 MiB)`, which under QEMU's default RAM is real memory, is
    /// above the kernel image and its boot `.bss`, and is covered by the boot
    /// trampoline's identity map.
    #[must_use]
    pub fn fallback() -> Self {
        let mut info = Self::new(BootSource::Fallback);
        info.push(MemoryRegion {
            base: 4 * 1024 * 1024,
            len: 12 * 1024 * 1024,
            usable: true,
        });
        info
    }

    /// Choose the frame-allocator window.
    ///
    /// The strongest usable RAM region whose end is above `floor`, clamped to
    /// start at `max(floor, region.base)` and to end at the 4 GiB boundary the
    /// boot trampoline's identity map covers. The kernel image, if recorded, is
    /// stepped over: the window starts after `kernel_base + kernel_len` when
    /// that falls inside the chosen region. Returns an empty allocator if
    /// nothing qualifies.
    ///
    /// `floor` is the lowest address the kernel is willing to allocate from —
    /// typically 4 MiB, to stay clear of the sub-1 MiB legacy hole and the
    /// image's own 2 MiB page.
    #[must_use]
    pub fn allocator(&self, floor: u64) -> FrameAllocator {
        const IDENTITY_MAP_TOP: u64 = 0x1_0000_0000; // 4 GiB

        let image_end = self.kernel_base.saturating_add(self.kernel_len);
        let mut best: Option<(u64, u64)> = None;

        for region in self.regions() {
            if !region.usable {
                continue;
            }
            let end = region.end().min(IDENTITY_MAP_TOP);
            let mut start = region.base.max(floor);
            // Step over the loaded kernel image if it sits in this region.
            if self.kernel_base < end && image_end > start {
                start = start.max(image_end);
            }
            let start = align_up(start, BLOCK_SIZE);
            if end <= start {
                continue;
            }
            let len = end.saturating_sub(start);
            let better = match best {
                None => true,
                Some((_, best_len)) => len > best_len,
            };
            if better {
                best = Some((start, len));
            }
        }

        match best {
            Some((start, len)) => FrameAllocator::new(start, start.saturating_add(len)),
            None => FrameAllocator::new(0, 0),
        }
    }
}

/// Decode `count` fixed-size memory-map entries from `bytes` into `info`.
///
/// Entry layout is the shared `{ addr: u64, size: u64, kind: u32, reserved:
/// u32 }` (24 bytes, little-endian — PVH and the UEFI handoff both use the
/// native order). Used by the platform readers after they have located and
/// mapped the table; pure so it is host-tested.
pub fn decode_memmap(info: &mut BootInfo, bytes: &[u8], count: usize) {
    const ENTRY_LEN: usize = 24;
    for i in 0..count {
        let Some(off) = i.checked_mul(ENTRY_LEN) else {
            break;
        };
        let Some(end) = off.checked_add(ENTRY_LEN) else {
            break;
        };
        let Some(entry) = bytes.get(off..end) else {
            break;
        };
        let addr = le_u64(entry, 0);
        let size = le_u64(entry, 8);
        let kind = le_u32(entry, 16);
        info.push(MemoryRegion {
            base: addr,
            len: size,
            usable: kind == E820_RAM,
        });
    }
}

fn le_u32(bytes: &[u8], off: usize) -> u32 {
    match off.checked_add(4).and_then(|end| bytes.get(off..end)) {
        Some(s) => s.try_into().map(u32::from_le_bytes).unwrap_or(0),
        None => 0,
    }
}

fn le_u64(bytes: &[u8], off: usize) -> u64 {
    match off.checked_add(8).and_then(|end| bytes.get(off..end)) {
        Some(s) => s.try_into().map(u64::from_le_bytes).unwrap_or(0),
        None => 0,
    }
}
