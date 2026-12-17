//! A tiny physical-frame allocator, initialised from the boot memory map.
//!
//! This is a **bump allocator**: it hands out 4 KiB frames (and 2 MiB blocks)
//! from a single usable window and never frees. That is enough for Phase 4 —
//! the kernel sets up page tables and maps one verified module — and a bump
//! allocator has no free-list to corrupt, which is the right complexity for
//! code with no allocator under it. A reclaiming allocator is later work.
//!
//! Pure and host-tested: it computes with addresses and never dereferences
//! them. Turning a frame number into memory is the page-table code's job
//! (`hw::paging`), not this module's.

/// Bytes in a 4 KiB page frame.
pub const FRAME_SIZE: u64 = 4096;

/// Bytes in a 2 MiB block (one large-page mapping).
pub const BLOCK_SIZE: u64 = 2 * 1024 * 1024;

/// A bump allocator over `[next, end)`.
#[derive(Debug, Clone, Copy)]
pub struct FrameAllocator {
    next: u64,
    end: u64,
}

impl FrameAllocator {
    /// A new allocator over `[start, end)`, with `start` rounded up to a frame
    /// boundary. An empty or inverted range yields an allocator that hands out
    /// nothing rather than a panic.
    #[must_use]
    pub const fn new(start: u64, end: u64) -> Self {
        let next = align_up(start, FRAME_SIZE);
        // Saturate rather than wrap: an inverted range becomes empty.
        let end = if end < next { next } else { end };
        Self { next, end }
    }

    /// The next address this allocator will hand out.
    #[must_use]
    pub const fn next_addr(&self) -> u64 {
        self.next
    }

    /// Bytes still available.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.end.saturating_sub(self.next)
    }

    /// Allocate one 4 KiB frame, returning its physical base, or `None` if the
    /// window is exhausted.
    pub fn alloc_frame(&mut self) -> Option<u64> {
        self.alloc_bytes(FRAME_SIZE, FRAME_SIZE)
    }

    /// Allocate `count` contiguous 4 KiB frames, returning the base of the
    /// first.
    pub fn alloc_frames(&mut self, count: u64) -> Option<u64> {
        let bytes = count.checked_mul(FRAME_SIZE)?;
        self.alloc_bytes(bytes, FRAME_SIZE)
    }

    /// Allocate one 2 MiB-aligned 2 MiB block, returning its physical base.
    ///
    /// Used for the module's code region so a single large-page mapping can be
    /// flipped read-execute under `W^X` without splitting a shared page.
    pub fn alloc_block(&mut self) -> Option<u64> {
        self.alloc_bytes(BLOCK_SIZE, BLOCK_SIZE)
    }

    /// Allocate `size` bytes aligned to `align`, both of which must be nonzero;
    /// `align` is expected to be a power of two.
    fn alloc_bytes(&mut self, size: u64, align: u64) -> Option<u64> {
        let base = align_up(self.next, align);
        let new_next = base.checked_add(size)?;
        if new_next > self.end {
            return None;
        }
        self.next = new_next;
        Some(base)
    }
}

/// Round `value` up to a multiple of `align`, saturating rather than wrapping
/// if it would overflow. `align == 0` is a no-op. Written with `checked_rem` /
/// `saturating_*` so no arithmetic in this crate can panic.
#[must_use]
pub const fn align_up(value: u64, align: u64) -> u64 {
    match value.checked_rem(align) {
        None | Some(0) => value,
        Some(rem) => value.saturating_add(align.saturating_sub(rem)),
    }
}

/// Round `value` down to a multiple of `align`. `align == 0` is a no-op.
#[must_use]
pub const fn align_down(value: u64, align: u64) -> u64 {
    match value.checked_rem(align) {
        None | Some(0) => value,
        Some(rem) => value.saturating_sub(rem),
    }
}
