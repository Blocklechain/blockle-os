//! The platform [`crate::gate::ModuleMapper`]: place a verified module's code
//! read-execute and call its `init`.
//!
//! The payload this kernel loads is **position-independent machine code** (the
//! demo driver emits only `mov`/`out`/`ret`, no absolute or RIP-relative data
//! references), so "relocate" here is the identity relocation: copy the bytes
//! into a freshly allocated 2 MiB block, flip that block read-execute under
//! `W^X` ([`crate::hw::paging::set_region_rx`]), and the entry is
//! `base + init_offset`. A format that needed fixups would apply them in
//! [`X86ModuleMapper::map_executable`] before the `set_region_rx` call, while
//! the block is still writable; nothing else about the gate would change.
//!
//! Only [`crate::gate::map_and_run`] reaches this, and only with a
//! [`crate::gate::VerifiedModule`] it was handed by value — so unverified code
//! never gets here.

use crate::gate::{Error, ModuleMapper};
use crate::hw::paging;
use crate::capabilities::Capabilities;
use crate::mm::{FrameAllocator, BLOCK_SIZE};

/// Maps module code into allocator-provided 2 MiB blocks.
pub struct X86ModuleMapper<'a> {
    alloc: &'a mut FrameAllocator,
    last_base: u64,
}

impl<'a> X86ModuleMapper<'a> {
    /// A mapper backed by `alloc`.
    #[must_use]
    pub fn new(alloc: &'a mut FrameAllocator) -> Self {
        Self {
            alloc,
            last_base: 0,
        }
    }

    /// The base the most recent module was placed at (for logging).
    #[must_use]
    pub const fn last_base(&self) -> u64 {
        self.last_base
    }
}

impl ModuleMapper for X86ModuleMapper<'_> {
    fn map_executable(&mut self, payload: &[u8], _caps: Capabilities) -> Result<u64, Error> {
        if payload.len() as u64 > BLOCK_SIZE {
            return Err(Error::MapFailed);
        }
        let base = self.alloc.alloc_block().ok_or(Error::MapFailed)?;

        // Copy the payload in while the block is still writable. After
        // `apply_wx` every non-image page is RW+NX, so a copy (a data write) is
        // allowed and the bytes are not yet executable.
        //
        // SAFETY: `base` is a freshly allocated, 2 MiB-aligned block inside the
        // identity-mapped RAM window, large enough for `payload` (checked
        // above), and owned by this mapper — nothing else writes it.
        unsafe {
            core::ptr::copy_nonoverlapping(payload.as_ptr(), base as *mut u8, payload.len());
        }

        // Flip the whole block read-execute: NX cleared (may run), writable
        // cleared (cannot be modified) — the module is now genuinely W^X.
        //
        // SAFETY: `base..base + BLOCK_SIZE` is the block just allocated and
        // written; it holds no data the kernel will write again.
        unsafe {
            paging::set_region_rx(base, BLOCK_SIZE);
        }

        self.last_base = base;
        Ok(base)
    }

    fn run_init(&mut self, entry: u64) -> Result<(), Error> {
        // SAFETY: `entry` is `base + init_offset` inside the block just mapped
        // read-execute, holding the verified payload whose declared init offset
        // `map_and_run` already bounds-checked against the payload length. The
        // demo payload is `extern "C"`-callable position-independent code that
        // returns; calling it runs the module's init.
        let init: extern "C" fn() = unsafe { core::mem::transmute::<u64, extern "C" fn()>(entry) };
        init();
        Ok(())
    }
}
