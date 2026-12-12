//! A minimal interrupt descriptor table, so a CPU fault is a printed failure
//! and a clean QEMU exit rather than a silent triple fault + reboot.
//!
//! The kernel installs 32 gates, one per architectural CPU fault vector, all
//! pointing at a stub that records the vector and jumps to [`blockle_trap_entry`].
//! The handler prints a gate-readable `RESULT=FAIL` line and the `END` sentinel,
//! then exits QEMU with the failing status — so a fault during the module demo
//! turns into a red CI result with a reason, not a reboot loop the harness reads
//! as a timeout.
//!
//! The GDT is the one the PVH trampoline already loaded (null / 64-bit code at
//! selector `0x08` / data), which is adequate for ring-0 execution; this module
//! adds only the IDT.
//!
//! This is error reporting, not interrupt handling: the stubs never `iret`.
//! External interrupts are not enabled (the PIC/APIC are left masked and `IF`
//! is clear), so the only things that reach these gates are faults, and a fault
//! in a verified-boot kernel is a stop-and-report condition.

use core::arch::global_asm;

use crate::hw::console::{self, write_dec_u64, write_line, write_str};

// 32 fault stubs and a table of their addresses. Each stub disables
// interrupts, loads its vector number into the SysV first-argument register,
// and tail-jumps to the common path, which calls the diverging Rust handler.
//
// Intel syntax (global_asm's default). `.irp` is expanded by the LLVM
// integrated assembler. The stubs do not decode the CPU-pushed error code: the
// handler diverges, so the exact frame layout does not matter.
global_asm!(
    r#"
    .section .text.blockle_isr, "ax"
    .code64
    .irp vec,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    .global blockle_isr_\vec
    blockle_isr_\vec:
        cli
        mov rdi, \vec
        jmp blockle_isr_common
    .endr

    blockle_isr_common:
        call blockle_trap_entry
    blockle_isr_park:
        cli
        hlt
        jmp blockle_isr_park

    .section .rodata.blockle_isr, "a"
    .align 8
    .global blockle_isr_stubs
    blockle_isr_stubs:
    .irp vec,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
        .quad blockle_isr_\vec
    .endr
"#
);

extern "C" {
    /// The 32 fault-stub entry addresses, emitted by the assembly above.
    static blockle_isr_stubs: [u64; 32];
}

/// Number of fault vectors this IDT describes.
const VECTORS: usize = 32;

/// Kernel code selector — index 1 of the trampoline's GDT (64-bit code).
const KERNEL_CS: u16 = 0x08;

/// Gate type/attributes: present, DPL 0, 64-bit interrupt gate.
const GATE_INTERRUPT: u8 = 0x8E;

/// One 16-byte IDT gate descriptor.
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Gate {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl Gate {
    const fn empty() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    const fn new(handler: u64) -> Self {
        // Split via `to_le_bytes` so there is no truncating `as` and no shift
        // the no-panic lints would flag.
        let [b0, b1, b2, b3, b4, b5, b6, b7] = handler.to_le_bytes();
        Self {
            offset_low: u16::from_le_bytes([b0, b1]),
            selector: KERNEL_CS,
            ist: 0,
            type_attr: GATE_INTERRUPT,
            offset_mid: u16::from_le_bytes([b2, b3]),
            offset_high: u32::from_le_bytes([b4, b5, b6, b7]),
            zero: 0,
        }
    }
}

/// The IDTR operand for `lidt`.
#[repr(C, packed)]
struct Idtr {
    limit: u16,
    base: u64,
}

/// The table itself, in `.bss`, so `lidt` has something that outlives this
/// function.
static mut IDT: [Gate; VECTORS] = [Gate::empty(); VECTORS];

/// Build the IDT from the fault stubs and load it.
///
/// # Safety
///
/// Writes the kernel's single static IDT and executes `lidt`. Ring 0 only, and
/// it must be called once, before anything that could fault relies on a handler
/// being present.
pub unsafe fn install() {
    let table = core::ptr::addr_of_mut!(IDT).cast::<Gate>();
    let stubs = core::ptr::addr_of!(blockle_isr_stubs).cast::<u64>();

    for index in 0..VECTORS {
        // SAFETY: `stubs` is the 32-entry address table from the assembly;
        // `index < VECTORS` keeps the read in bounds.
        let handler = unsafe { core::ptr::read(stubs.wrapping_add(index)) };
        // SAFETY: `table` is the 32-entry static IDT; `index < VECTORS` keeps
        // the write in bounds, and `Gate` is plain data.
        unsafe { core::ptr::write(table.wrapping_add(index), Gate::new(handler)) };
    }

    let limit = u16::try_from(VECTORS.saturating_mul(16).saturating_sub(1)).unwrap_or(u16::MAX);
    let idtr = Idtr {
        limit,
        base: table as u64,
    };

    // SAFETY: `idtr` describes the static IDT just filled; `lidt` loads it into
    // the IDTR. The structure only needs to live across this instruction.
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
}

/// The common fault handler. Reached from any of the 32 stubs with the vector
/// number in `rdi`. Prints a gate-readable failure and stops.
///
/// `#[no_mangle]` / `extern "C"` so the assembly can `call` it. Diverges: there
/// is nothing to return to from a fault in a verified-boot kernel.
#[no_mangle]
pub extern "C" fn blockle_trap_entry(vector: u64) -> ! {
    // SAFETY: a fault means the normal flow is abandoned, so the console
    // constructed in the boot path is no longer in use; re-taking COM1 is the
    // last useful action.
    let mut con = unsafe { console::com1() };
    write_line(&mut con, "");
    write_str(&mut con, "BLOCKLE-KERNEL: CPU FAULT, vector ");
    write_dec_u64(&mut con, vector);
    write_line(&mut con, " -- halting.");
    write_line(&mut con, "RESULT=FAIL (cpu fault)");
    write_line(&mut con, "END");

    // SAFETY: the kernel image is built with the `qemu-exit` feature only for
    // the QEMU bring-up; on hardware or without the device the write is a no-op
    // and control falls through to the park loop in `hang`.
    #[cfg(feature = "qemu-exit")]
    // SAFETY: the kernel image is built with the `qemu-exit` feature only for
    // the QEMU bring-up; `qemu::exit` writes the isa-debug-exit port and then
    // diverges, so this is the end of the function on that build.
    unsafe {
        blockle_boot::x86::qemu::exit(blockle_boot::x86::qemu::Status::Failure);
    }

    // On a hardware/non-qemu-exit build there is no exit device, so park the
    // CPU instead. Gated so the `qemu-exit` build does not carry an unreachable
    // tail after the diverging exit above.
    #[cfg(not(feature = "qemu-exit"))]
    hang()
}

/// Park the CPU. A kernel that has faulted has nowhere to go.
#[cfg(not(feature = "qemu-exit"))]
fn hang() -> ! {
    loop {
        // SAFETY: `hlt` in ring 0 parks until an interrupt; with the PIC masked
        // and IF clear this simply stops the CPU instead of spinning hot.
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
