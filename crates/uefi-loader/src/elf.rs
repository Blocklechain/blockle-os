//! A minimal, bounds-checked ELF64 program-header reader — just enough to load
//! a verified x86-64 kernel's `PT_LOAD` segments and find its entry point.
//!
//! This is the Phase-4 piece Phase 3 deferred: Phase 3 verified the next-stage
//! image and reported the verdict, but handed off *nothing*. To actually boot a
//! kernel the loader must read where the kernel wants its bytes placed and where
//! execution begins. That is what this module does, and nothing more — it does
//! not relocate, does not resolve symbols, does not touch section headers, and
//! allocates nothing. It is a reader over a byte slice.
//!
//! ## Why hand-written rather than a crate
//!
//! The `object`/`goblin` ELF crates are large, pull transitive dependencies,
//! and parse far more of the format than a loader needs. A loader that runs
//! before `ExitBootServices` — and whose output is executed as the kernel —
//! should read the smallest, most auditable surface that answers two questions:
//! *which bytes go where*, and *where does it start*. Every field access below
//! is a `get(..)`-checked slice read folded into an `Option`; a truncated or
//! malformed header is an `Err`, never a panic and never an out-of-bounds read.
//!
//! ## What this trusts, and what verified it
//!
//! The bytes parsed here are the **same bytes the `pqverify` gate already
//! verified** in `main::run` — the ELF passed in is the verified payload, so a
//! tampered program header would have failed the signature before this code ran.
//! This module therefore does structural validation (it is an ELF64, it is for
//! x86-64, its segments fit inside the image) rather than trust establishment;
//! the trust was established by the signature check that precedes it. That
//! ordering — verify, *then* parse and load — is the whole point of Phase 4 and
//! is enforced by where `handoff::try_kernel_handoff` is called from.

/// ELF identification magic: `0x7F 'E' 'L' 'F'`.
const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

/// `EI_CLASS` value for a 64-bit object.
const ELFCLASS64: u8 = 2;
/// `EI_DATA` value for a little-endian object.
const ELFDATA2LSB: u8 = 1;
/// `e_machine` value for x86-64 (`EM_X86_64`).
const EM_X86_64: u16 = 62;
/// `e_type` for an executable; `ET_DYN` (3) is also accepted for a static-PIE
/// kernel whose segments carry absolute physical addresses.
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

/// `p_type` for a loadable segment.
const PT_LOAD: u32 = 1;

/// Size of the ELF64 file header, and the offsets into it this reader needs.
const EHDR_SIZE: usize = 64;
const E_TYPE_OFF: usize = 16;
const E_MACHINE_OFF: usize = 18;
const E_ENTRY_OFF: usize = 24;
const E_PHOFF_OFF: usize = 32;
const E_PHENTSIZE_OFF: usize = 54;
const E_PHNUM_OFF: usize = 56;

/// Size of one ELF64 program header, and the offsets into it.
const PHDR_SIZE: usize = 56;
const P_TYPE_OFF: usize = 0;
const P_FLAGS_OFF: usize = 4;
const P_OFFSET_OFF: usize = 8;
const P_PADDR_OFF: usize = 24;
const P_FILESZ_OFF: usize = 32;
const P_MEMSZ_OFF: usize = 40;

/// Page size the physical load span is rounded to. 4 KiB is the UEFI page
/// granularity (`allocate_pages` counts 4 KiB pages).
const PAGE_SIZE: u64 = 4096;

/// The most `PT_LOAD` segments this reader will record. The BlockleOS kernel
/// links to a single `PT_LOAD` (see `crates/boot/link/pvh-x86_64.ld`); a handful
/// of headroom covers a kernel that splits R/RX/RW without inviting an
/// unbounded loop over a malformed `e_phnum`.
pub const MAX_SEGMENTS: usize = 16;

/// Why an image is not a loadable x86-64 kernel ELF.
///
/// A loader distinguishes "this is not a kernel, fall back to the Phase-3
/// verdict report" (`BadMagic`, `TooSmall`, …) from "this claims to be a kernel
/// but is malformed, refuse" — but every variant here is a refusal to *load*;
/// the caller decides whether a non-ELF payload is an error or an expected
/// known-answer vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// Fewer bytes than an ELF64 header.
    TooSmall,
    /// The first four bytes are not the ELF magic.
    BadMagic,
    /// Not `ELFCLASS64` / `ELFDATA2LSB`.
    NotElf64Le,
    /// `e_machine` is not `EM_X86_64`.
    NotX86_64,
    /// `e_type` is neither `ET_EXEC` nor `ET_DYN`.
    NotExecutable,
    /// `e_phentsize` is not the ELF64 program-header size.
    BadPhdrSize,
    /// The program-header table runs past the end of the image.
    PhdrTableOutOfBounds,
    /// A `PT_LOAD` segment's file range runs past the end of the image.
    SegmentFileOutOfBounds,
    /// A `PT_LOAD` segment has `p_filesz > p_memsz` (nonsensical).
    SegmentFileExceedsMem,
    /// More `PT_LOAD` segments than [`MAX_SEGMENTS`].
    TooManySegments,
    /// No `PT_LOAD` segment at all — nothing to load.
    NoLoadSegments,
    /// The loadable segments' physical span overflows a `u64`.
    SpanOverflow,
}

impl ElfError {
    /// A short, allocation-free reason for the serial log.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            ElfError::TooSmall => "image smaller than an ELF64 header",
            ElfError::BadMagic => "not an ELF (bad magic)",
            ElfError::NotElf64Le => "not a little-endian 64-bit ELF",
            ElfError::NotX86_64 => "not an x86-64 ELF",
            ElfError::NotExecutable => "ELF is neither ET_EXEC nor ET_DYN",
            ElfError::BadPhdrSize => "unexpected program-header entry size",
            ElfError::PhdrTableOutOfBounds => "program-header table out of bounds",
            ElfError::SegmentFileOutOfBounds => "PT_LOAD file range out of bounds",
            ElfError::SegmentFileExceedsMem => "PT_LOAD p_filesz exceeds p_memsz",
            ElfError::TooManySegments => "too many PT_LOAD segments",
            ElfError::NoLoadSegments => "no PT_LOAD segment to load",
            ElfError::SpanOverflow => "PT_LOAD physical span overflow",
        }
    }
}

/// One loadable segment: where its bytes are in the image, and where they go in
/// physical memory.
#[derive(Debug, Clone, Copy)]
pub struct LoadSegment {
    /// Byte offset of the segment's data within the ELF image.
    pub file_off: usize,
    /// Number of bytes to copy from the image (`p_filesz`).
    pub file_size: usize,
    /// Physical address to place the segment at (`p_paddr`).
    pub phys_addr: u64,
    /// Total in-memory size (`p_memsz`); `[file_size, mem_size)` is zeroed (bss).
    pub mem_size: u64,
    /// `p_flags` (PF_X=1, PF_W=2, PF_R=4), recorded for the log and for a future
    /// W^X mapping. This loader maps the whole span readable/writable/executable
    /// under QEMU; real per-segment NX is a hardware-enforced property the kernel
    /// establishes once it owns paging (see `docs/phase4-kernel.md` §6).
    pub flags: u32,
}

/// A parsed kernel image: its entry point and its loadable segments.
#[derive(Debug, Clone, Copy)]
pub struct KernelElf {
    /// Virtual/physical entry address (`e_entry`) — the address the loader jumps
    /// to. For the UEFI handoff this is the kernel's `extern "C"
    /// fn(*const BootInfo) -> !` entry (see `docs/phase4-kernel.md` §1).
    pub entry: u64,
    segments: [LoadSegment; MAX_SEGMENTS],
    segment_count: usize,
}

impl KernelElf {
    /// The recorded `PT_LOAD` segments, in program-header order.
    #[must_use]
    pub fn segments(&self) -> &[LoadSegment] {
        // `segment_count <= MAX_SEGMENTS` is an invariant established in `parse`;
        // `get(..).unwrap_or(&[])` keeps this panic-free even if that ever broke.
        self.segments.get(..self.segment_count).unwrap_or(&[])
    }

    /// Number of recorded `PT_LOAD` segments.
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.segment_count
    }

    /// The contiguous physical span `[base, base + pages*4KiB)` that covers every
    /// loadable segment, page-aligned outward. `base` is page-aligned down from
    /// the lowest `p_paddr`; `pages` covers up to the highest `p_paddr+p_memsz`.
    ///
    /// The loader allocates this one span and copies each segment into it, which
    /// matches how a PVH loader places a single-`PT_LOAD` image: contiguous, with
    /// the linker's own inter-section padding preserved.
    ///
    /// Returns `None` only on arithmetic overflow or when there are no segments —
    /// `parse` rejects both, so a parsed `KernelElf` always yields `Some`.
    #[must_use]
    pub fn load_span(&self) -> Option<(u64, u64)> {
        let segments = self.segments();
        let first = segments.first()?;
        let mut lo = first.phys_addr;
        let mut hi = first.phys_addr.checked_add(first.mem_size)?;
        for seg in segments {
            lo = lo.min(seg.phys_addr);
            hi = hi.max(seg.phys_addr.checked_add(seg.mem_size)?);
        }
        let base = lo & !(PAGE_SIZE - 1);
        let end = hi.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
        let bytes = end.checked_sub(base)?;
        let pages = bytes / PAGE_SIZE;
        Some((base, pages))
    }
}

/// Read a little-endian `u16` at `off`, bounds-checked.
fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// Read a little-endian `u32` at `off`, bounds-checked.
fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Read a little-endian `u64` at `off`, bounds-checked.
fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Parse `image` as a loadable x86-64 kernel ELF.
///
/// Reads only the file header and the program-header table; records every
/// `PT_LOAD` segment and the entry point. Everything is bounds-checked, so a
/// malformed or truncated image returns an [`ElfError`] rather than faulting.
///
/// # Errors
///
/// See [`ElfError`]: structural problems (not an ELF, wrong architecture, a
/// segment that does not fit in the image, no loadable segment).
pub fn parse(image: &[u8]) -> Result<KernelElf, ElfError> {
    // --- file header ----------------------------------------------------
    let header = image.get(..EHDR_SIZE).ok_or(ElfError::TooSmall)?;

    if header.get(..4) != Some(&ELF_MAGIC[..]) {
        return Err(ElfError::BadMagic);
    }
    if header.get(4).copied() != Some(ELFCLASS64)
        || header.get(5).copied() != Some(ELFDATA2LSB)
    {
        return Err(ElfError::NotElf64Le);
    }
    if read_u16(header, E_MACHINE_OFF) != Some(EM_X86_64) {
        return Err(ElfError::NotX86_64);
    }
    let e_type = read_u16(header, E_TYPE_OFF).ok_or(ElfError::TooSmall)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(ElfError::NotExecutable);
    }

    let entry = read_u64(header, E_ENTRY_OFF).ok_or(ElfError::TooSmall)?;
    let phoff = read_u64(header, E_PHOFF_OFF).ok_or(ElfError::TooSmall)?;
    let phentsize = read_u16(header, E_PHENTSIZE_OFF).ok_or(ElfError::TooSmall)?;
    let phnum = read_u16(header, E_PHNUM_OFF).ok_or(ElfError::TooSmall)?;

    if usize::from(phentsize) != PHDR_SIZE {
        return Err(ElfError::BadPhdrSize);
    }

    // --- program-header table bounds ------------------------------------
    let phoff = usize::try_from(phoff).map_err(|_| ElfError::PhdrTableOutOfBounds)?;
    let table_bytes = usize::from(phnum)
        .checked_mul(PHDR_SIZE)
        .ok_or(ElfError::PhdrTableOutOfBounds)?;
    let table_end = phoff
        .checked_add(table_bytes)
        .ok_or(ElfError::PhdrTableOutOfBounds)?;
    if table_end > image.len() {
        return Err(ElfError::PhdrTableOutOfBounds);
    }

    // --- walk the program headers ---------------------------------------
    let mut segments = [LoadSegment {
        file_off: 0,
        file_size: 0,
        phys_addr: 0,
        mem_size: 0,
        flags: 0,
    }; MAX_SEGMENTS];
    let mut count = 0usize;

    for index in 0..usize::from(phnum) {
        let base = phoff
            .checked_add(index.checked_mul(PHDR_SIZE).ok_or(ElfError::PhdrTableOutOfBounds)?)
            .ok_or(ElfError::PhdrTableOutOfBounds)?;
        let phdr = image
            .get(base..base.checked_add(PHDR_SIZE).ok_or(ElfError::PhdrTableOutOfBounds)?)
            .ok_or(ElfError::PhdrTableOutOfBounds)?;

        let p_type = read_u32(phdr, P_TYPE_OFF).ok_or(ElfError::PhdrTableOutOfBounds)?;
        if p_type != PT_LOAD {
            continue;
        }

        let p_flags = read_u32(phdr, P_FLAGS_OFF).ok_or(ElfError::PhdrTableOutOfBounds)?;
        let p_offset = read_u64(phdr, P_OFFSET_OFF).ok_or(ElfError::PhdrTableOutOfBounds)?;
        let p_paddr = read_u64(phdr, P_PADDR_OFF).ok_or(ElfError::PhdrTableOutOfBounds)?;
        let p_filesz = read_u64(phdr, P_FILESZ_OFF).ok_or(ElfError::PhdrTableOutOfBounds)?;
        let p_memsz = read_u64(phdr, P_MEMSZ_OFF).ok_or(ElfError::PhdrTableOutOfBounds)?;

        if p_filesz > p_memsz {
            return Err(ElfError::SegmentFileExceedsMem);
        }

        // The segment's bytes must lie inside the image we were handed (and
        // verified). A header that points past the end is a refusal.
        let file_off = usize::try_from(p_offset).map_err(|_| ElfError::SegmentFileOutOfBounds)?;
        let file_size = usize::try_from(p_filesz).map_err(|_| ElfError::SegmentFileOutOfBounds)?;
        let file_end = file_off
            .checked_add(file_size)
            .ok_or(ElfError::SegmentFileOutOfBounds)?;
        if file_end > image.len() {
            return Err(ElfError::SegmentFileOutOfBounds);
        }

        let slot = segments.get_mut(count).ok_or(ElfError::TooManySegments)?;
        *slot = LoadSegment {
            file_off,
            file_size,
            phys_addr: p_paddr,
            mem_size: p_memsz,
            flags: p_flags,
        };
        count = count.checked_add(1).ok_or(ElfError::TooManySegments)?;
    }

    if count == 0 {
        return Err(ElfError::NoLoadSegments);
    }

    let kernel = KernelElf {
        entry,
        segments,
        segment_count: count,
    };

    // Confirm the physical span is computable now, so `load_span` on the
    // returned value cannot be the first place an overflow is noticed.
    kernel.load_span().ok_or(ElfError::SpanOverflow)?;

    Ok(kernel)
}
