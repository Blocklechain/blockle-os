//! Architecture entry code: the few instructions that have to be assembly.
//!
//! Everything here is emitted with [`core::arch::global_asm!`] and only for the
//! architectures BlockleOS actually targets. A host build (macOS/aarch64, say)
//! compiles the Rust in this crate and skips the assembly — which is what lets
//! `cargo test` run on a developer machine.
//!
//! ## What counts as "genuinely requires assembly"
//!
//! This is the whole list, and it is short on purpose:
//!
//! * **Data at a fixed address.** A Cortex-M part boots by loading two words
//!   from address 0. Rust has no way to say "these bytes, here".
//! * **The processor mode you are running in.** You cannot write the
//!   instruction that leaves 32-bit protected mode in a language whose
//!   compiler assumed you were already in 64-bit mode.
//! * **Control registers and the stack pointer.** `cr0`, `cr3`, `cr4`, `efer`,
//!   `gdtr`, `rsp` — there is no Rust expression that names them.
//! * **Port I/O.** `in`/`out` are instructions, not memory accesses. Those
//!   live in [`crate::x86::port`] as `asm!` one-liners rather than here.
//!
//! Everything else — the page table *contents*, the measurement, the
//! signature, the console — is Rust. The x86-64 entry below is about sixty
//! instructions and its only job is to make Rust callable.

// ---------------------------------------------------------------------------
// Cortex-M
// ---------------------------------------------------------------------------

// A Cortex-M part boots by loading two words from address 0: the initial stack
// pointer, then the reset handler's address. That is the entire boot protocol
// at this level, and it is why this is assembly — the values have to be *data
// at a fixed address*, which Rust has no way to express.
//
// `_estack` is left undefined here on purpose. It is supplied by the linker
// script for a specific part, and this crate does not know which part. Until
// Phase 3 chooses one, this section only has to assemble, which it does; it
// will not link, which is correct, because a link that succeeded would mean
// some default had been silently invented for where this device's RAM ends.
#[cfg(all(target_arch = "arm", target_os = "none"))]
core::arch::global_asm!(
    r#"
    .section .vector_table, "a"
    .global __blockle_vector_table
    .type   __blockle_vector_table, %object
__blockle_vector_table:
    .word _estack                 /* initial stack pointer   */
    .word reset                   /* reset handler, in lib.rs */
    .size __blockle_vector_table, . - __blockle_vector_table
"#
);

// ---------------------------------------------------------------------------
// x86-64: PVH entry, long mode, and the handover to Rust
// ---------------------------------------------------------------------------

// The boot protocol implemented here is PVH (the x86/HVM direct boot ABI). A
// loader that understands it — QEMU's `-kernel`, cloud-hypervisor, Firecracker
// — reads XEN_ELFNOTE_PHYS32_ENTRY out of the image's PT_NOTE, loads the
// PT_LOAD segments at their physical addresses, and jumps to that entry with:
//
//   * 32-bit protected mode, paging DISABLED
//   * interrupts disabled, a flat 4 GiB code/data GDT loaded
//   * %ebx = physical address of an `hvm_start_info` structure
//   * nothing else promised: no stack, no page tables, no console
//
// PVH rather than UEFI, for this stub, for one reason: under UEFI the firmware
// has already built a stack and identity-mapped page tables, so "set up a
// stack and page tables, reach no_std Rust" would reduce to accepting what
// someone else did and writing a comment about it. PVH hands over with paging
// off, so the code below is the real article — and `qemu-system-x86_64 -kernel
// <elf>` is the entire run command, with no firmware image and no FAT
// filesystem in the way. `crate::efi_main` remains as the UEFI entry for
// Phase 4, where running under firmware is the point.
//
// Written in AT&T syntax because of one instruction: the far jump that
// actually enters 64-bit mode. `ljmp $0x08, $target` is unambiguous in AT&T
// and assembles correctly inside `.code32`; the Intel-syntax spellings for a
// far jump are inconsistent across assemblers, and this is not an instruction
// to be clever about.
//
// Undefined symbols here (`__bss_start`, `__bss_end`, `blockle_boot_main`) are
// supplied by `link/pvh-x86_64.ld` and by the boot image's own crate. As with
// `_estack` above, an rlib-only build assembles this and never links it, which
// is why `cargo build -p blockle-boot --target x86_64-unknown-none` type-checks
// the whole crate without needing a linker script.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
core::arch::global_asm!(
    r#"
    /*
     * The PVH note. namesz=4 ("Xen\0"), descsz=4, type=18
     * (XEN_ELFNOTE_PHYS32_ENTRY). The descriptor is the *physical* address the
     * loader jumps to; link address and load address are equal in this image,
     * so the symbol value is already that address.
     */
    .section .note.Xen, "a", @note
    .align 4
    .long 4
    .long 4
    .long 18
    .asciz "Xen"
    .align 4
    .long _blockle_start32
    .align 4

    .section .boot32, "ax", @progbits
    .code32
    .global _blockle_start32
    .type   _blockle_start32, @function
_blockle_start32:
    cli                                 /* no IDT yet; an interrupt here is fatal */
    cld                                 /* rep stosl below must ascend            */

    /*
     * Zero .bss before touching anything in it. A PVH loader is asked to zero
     * p_memsz past p_filesz for us, and QEMU does, but the page tables and the
     * stack live here and "the loader probably zeroed it" is not a basis for
     * building a page table. Costs a few thousand cycles once.
     *
     * No stack is needed for any of this, which is why the stack pointer is
     * not set up until 64-bit mode: nothing below pushes, calls, or faults.
     */
    movl $__bss_start, %edi
    movl $__bss_end, %ecx
    subl %edi, %ecx
    shrl $2, %ecx
    xorl %eax, %eax
    rep stosl

    /*
     * Build a 4 GiB identity map with 2 MiB pages:
     *
     *   PML4[0]       -> PDPT
     *   PDPT[0..4]    -> PD[0..4]
     *   PD[i][j]      -> 2 MiB page at (i * 1 GiB + j * 2 MiB), present|rw|PS
     *
     * Identity, because this stub measures and hands over; it has no use for a
     * virtual layout of its own, and an identity map means the physical
     * addresses in the attestation record are also the addresses the hashing
     * code read from. Four GiB, because that covers every address a 32-bit
     * PVH handover can have put anything at, with 6 pages of tables (24 KiB)
     * and no runtime allocator.
     *
     * 2 MiB pages, not 4 KiB: 2048 entries instead of 1048576, which is a
     * 24 KiB table set rather than 8 MiB, and one loop instead of two.
     */
    movl $__blockle_pdpt, %eax
    orl  $0x03, %eax                    /* present | writable */
    movl %eax, __blockle_pml4

    movl $__blockle_pd, %eax
    orl  $0x03, %eax
    xorl %ecx, %ecx
1:
    movl %eax, __blockle_pdpt(,%ecx,8)
    addl $4096, %eax                    /* next page directory */
    incl %ecx
    cmpl $4, %ecx
    jb 1b

    /*
     * 2048 page-directory entries of 2 MiB each == 4 GiB.
     *
     * The high dword of each entry stays zero: the largest address written is
     * 2047 << 21 == 0xFFE00000, so every physical address fits in the low
     * dword and the zeroing loop above has already set the high one. The
     * entries are 8 bytes apart, hence the (,%ecx,8) scaling with a dword
     * store.
     */
    xorl %ecx, %ecx
2:
    movl %ecx, %eax
    shll $21, %eax                      /* * 2 MiB */
    orl  $0x83, %eax                    /* present | writable | page-size */
    movl %eax, __blockle_pd(,%ecx,8)
    incl %ecx
    cmpl $2048, %ecx
    jb 2b

    /*
     * The documented order for entering long mode: PAE on, CR3 loaded,
     * EFER.LME set, then paging on. Setting CR0.PG before EFER.LME lands in
     * 32-bit paged mode instead, and loading CR3 after enabling paging
     * dereferences whatever CR3 happened to hold.
     */
    movl %cr4, %eax
    orl  $0x20, %eax                    /* CR4.PAE */
    movl %eax, %cr4

    movl $__blockle_pml4, %eax
    movl %eax, %cr3

    movl $0xC0000080, %ecx              /* IA32_EFER */
    rdmsr
    orl  $0x100, %eax                   /* EFER.LME */
    wrmsr

    movl %cr0, %eax
    orl  $0x80000000, %eax              /* CR0.PG */
    movl %eax, %cr0

    /*
     * Now in IA-32e compatibility mode: 64-bit paging is active but the code
     * segment still says 32-bit. The far jump through a descriptor with the L
     * bit set is the instruction that makes it 64-bit, and there is no other
     * way to do it. The loader's GDT has no such descriptor, so load ours
     * first.
     */
    lgdt __blockle_gdt_ptr
    ljmp $0x08, $_blockle_start64

    .code64
    .global _blockle_start64
    .type   _blockle_start64, @function
_blockle_start64:
    /*
     * Reload the data segments from our own GDT. In 64-bit mode their bases
     * and limits are ignored, but the selectors still have to name a valid
     * descriptor, and the ones the loader left behind refer to a GDT that is
     * no longer loaded.
     */
    movw $0x10, %ax
    movw %ax, %ss
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs

    /*
     * First stack. It lives in .bss, which is outside the measured region on
     * purpose: a stack that was inside it would change the digest depending on
     * how deep the hashing code had recursed when it read its own frame.
     *
     * %rbp is cleared so a debugger walking the frame chain stops here rather
     * than following a garbage pointer out of the image.
     */
    movq $__blockle_stack_top, %rsp
    xorq %rbp, %rbp

    /*
     * %ebx held the hvm_start_info pointer from the loader, zero-extended into
     * %rbx by the mode switch. Pass it as the first SysV argument. This stub
     * only reports it; a kernel would read the memory map and the command line
     * out of it.
     */
    movq %rbx, %rdi
    callq blockle_boot_main

    /*
     * blockle_boot_main is `-> !`. If it ever returns, the only safe thing is
     * to stop: there is no caller to return to and no OS to report to.
     */
3:
    cli
    hlt
    jmp 3b
    .size _blockle_start64, . - _blockle_start64

    /*
     * The smallest GDT that can enter long mode: a null descriptor, a 64-bit
     * code segment, and a data segment.
     *
     *   0x00AF9B000000FFFF  code: present, ring 0, exec/read, L=1, G=1, A=1
     *   0x00CF93000000FFFF  data: present, ring 0, read/write, D/B=1, G=1, A=1
     *
     * It is in .rodata, inside the measured region, so a change to the
     * descriptor that defines ring 0 changes the reported digest. That is the
     * point — and it is also why the accessed bit (bit 0 of the access byte,
     * the trailing 1 in 0x9B and 0x93) is set here in the image rather than
     * left to the processor.
     *
     * The processor sets that bit itself, in memory, the first time a selector
     * is loaded into a segment register. With the descriptors written as 0x9A
     * and 0x92 the hardware therefore edits one byte of this table during the
     * `ljmp` and the `mov %ax, %ss` below — inside the range being measured,
     * after the loader placed the image and before any Rust runs. The
     * measurement then disagreed with the same bytes hashed from the ELF by
     * exactly one bit, which is how this was found: `make verify` compares the
     * two and failed on `0x208505: file 0x92, memory 0x93`.
     *
     * Pre-setting A is the standard fix (it is also what lets a descriptor
     * table live in genuinely read-only memory), and the general rule it stands
     * for is worth stating: anything the *hardware* writes must be outside a
     * measured region, or already in the state the hardware will write. A
     * self-measurement is only reproducible if the measured bytes are
     * stationary, and "the CPU does not modify my data structures" is an
     * assumption that needs checking rather than asserting.
     */
    .section .rodata.blockle_gdt, "a", @progbits
    .align 16
__blockle_gdt:
    .quad 0x0000000000000000
    .quad 0x00AF9B000000FFFF
    .quad 0x00CF93000000FFFF
__blockle_gdt_ptr:
    .word 23                            /* 3 descriptors * 8 - 1 */
    .long __blockle_gdt

    /*
     * Page tables and the boot stack. NOBITS, so none of this is in the file
     * and none of it is in the measurement; see the linker script.
     *
     * The stack is 1 MiB because ML-DSA-44 is on it. `fips204` holds its
     * expanded key material and signing temporaries by value — tens of
     * kilobytes of i32 polynomial coefficients per key — and a bootloader that
     * runs off the end of its stack with paging already enabled does not get a
     * diagnostic, it gets a page fault with no IDT. One MiB of .bss costs
     * nothing in the image and is measured against the real figure by
     * `--report-stack`; see `crate::x86::stack`.
     */
    .section .bss.blockle_boot, "aw", @nobits
    .align 4096
__blockle_pml4:
    .skip 4096
__blockle_pdpt:
    .skip 4096
__blockle_pd:
    .skip 16384
    .global __blockle_stack_bottom
__blockle_stack_bottom:
    .skip 1048576
    .global __blockle_stack_top
__blockle_stack_top:
"#,
    options(att_syntax)
);

/// Name of the Cortex-M vector table symbol, for a linker script to place.
pub const CORTEX_M_VECTOR_TABLE_SYMBOL: &str = "__blockle_vector_table";

/// Name of the x86-64 PVH entry symbol — the address published in the image's
/// `XEN_ELFNOTE_PHYS32_ENTRY` note and the one a PVH loader jumps to.
pub const X86_64_PVH_ENTRY_SYMBOL: &str = "_blockle_start32";

/// Name of the symbol the x86-64 entry code calls once Rust is reachable.
///
/// A boot image linked against this crate must define it as
/// `extern "C" fn(u64) -> !`; the argument is the physical address of the
/// loader's `hvm_start_info`. See `src/bin/pvh_stub.rs`.
pub const X86_64_RUST_ENTRY_SYMBOL: &str = "blockle_boot_main";
