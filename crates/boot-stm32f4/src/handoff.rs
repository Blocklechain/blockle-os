//! The Cortex-M handoff: the three architectural steps that jump from the
//! verified stage-0 stub to the stage-1 image at the slot (plan §4.1).
//!
//! Each is the kind of thing that must be a volatile register write or
//! assembly, and all three live here, reached only from the `Verified` arm of
//! [`crate::stage0_run`] — there is no other path to this code:
//!
//! 1. point the vector table base at the slot:  `SCB->VTOR = slot_base`;
//! 2. load the new main stack pointer from the slot's first word:
//!    `MSP = *(u32*)slot_base`;
//! 3. branch to the slot's reset handler, the second word:
//!    `bx *(u32*)(slot_base + 4)`, with interrupts disabled across the switch.
//!
//! On silicon the application (stage 1), not the bootloader, later raises the
//! rollback floor via `blockle_rot::confirm_and_advance` — the stub holds only
//! the read capability (`SecurityCounter`, not `SecurityCounterWrite`), so it
//! physically cannot burn the counter. Glitch resistance of this handoff is
//! **needs-silicon**; QEMU runs no fault-injection campaign.

/// SCB Vector Table Offset Register (ARMv7-M), `0xE000ED08`.
const SCB_VTOR: *mut u32 = 0xE000_ED08 as *mut u32;

/// Set `VTOR`/`MSP` and branch to the slot's reset handler. Does not return.
///
/// # Safety
///
/// `slot_base` must be the base of a valid Cortex-M vector table in XIP memory
/// whose word 0 is a usable initial MSP and whose word 1 is a reset handler.
/// Here it is always `crate::SLOT_BASE` (the linker-placed stage-1 table) and is
/// reached only after a `Verified` `BootCommitment` was taken.
pub unsafe fn jump_to_slot(slot_base: u32) -> ! {
    // SAFETY: the whole sequence runs with interrupts masked from here on; the
    // register writes and the final branch are the documented Cortex-M vector
    // relocation + stack switch. Preconditions are the caller's per the doc. The
    // body is an unsafe context (the fn is unsafe), so no inner block is needed.

    // Interrupts off across the switch: a fault here has no handler yet,
    // because the active table is about to change out from under the core.
    core::arch::asm!("cpsid i", options(nomem, nostack, preserves_flags));

    // 1. Relocate the vector table to the slot.
    core::ptr::write_volatile(SCB_VTOR, slot_base);

    // 2 & 3. Read the slot's MSP and reset handler, then switch and branch.
    let new_msp = core::ptr::read_volatile(slot_base as *const u32);
    let reset = core::ptr::read_volatile((slot_base.wrapping_add(4)) as *const u32);

    core::arch::asm!(
        "dsb",                 // VTOR write must land before the fetch
        "isb",                 // flush any prefetched (stale) vectors
        "msr msp, {msp}",      // install the slot's main stack pointer
        "bx  {reset}",         // branch to the slot's reset handler
        msp = in(reg) new_msp,
        reset = in(reg) reset,
        options(noreturn, nostack),
    );
}
