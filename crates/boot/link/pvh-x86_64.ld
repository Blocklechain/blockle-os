/*
 * BlockleOS boot stub — linker script for the x86-64 PVH boot image.
 *
 * This script exists to make one property true: the bytes this image measures
 * are exactly the bytes a loader put in RAM, with nothing undefined in between.
 * Everything below is in service of that.
 *
 * ---------------------------------------------------------------------------
 * Why one PT_LOAD, declared by hand
 * ---------------------------------------------------------------------------
 *
 * Left to itself, the linker emits one PT_LOAD segment per permission class
 * (R, RX, RW) and page-aligns each one. The gaps between those segments are
 * not file-backed, so a loader never writes them, so their contents at run
 * time are whatever the firmware or hypervisor happened to leave there. A
 * measurement taken across such a gap is a measurement of someone else's
 * leftovers, and it is not reproducible.
 *
 * The explicit PHDRS block below puts every loadable section into a single
 * PT_LOAD. Within one segment the linker writes its own padding into the file,
 * so [__image_start, __image_end) is contiguous, file-backed, and byte-for-byte
 * reproducible from the ELF. `tools/image_digest.py` recomputes the same digest
 * on the host from the ELF alone, and `make verify` fails the build if the two
 * disagree.
 *
 * The cost is that this image is mapped RWX. That is a deliberate trade for a
 * stub whose entire job is to measure itself and hand over; a kernel that
 * intends to keep running must split and re-protect these ranges once paging
 * is under its own control, and must do so *after* taking its measurement.
 *
 * ---------------------------------------------------------------------------
 * Why 2 MiB, and why identity-mapped
 * ---------------------------------------------------------------------------
 *
 * 0x200000 is the conventional load address for an x86 kernel image: it is
 * above the legacy sub-1 MiB hole and the 1-2 MiB region that firmware and
 * option ROMs scribble in, and it is 2 MiB aligned, which means the identity
 * map the entry assembly builds can use 2 MiB pages with no special case for
 * the page the image itself lives in.
 *
 * Load address and link address are the same here. `x86_64-unknown-none` is
 * built with LLVM's "kernel" code model, which assumes every symbol is
 * reachable with a sign-extended 32-bit displacement; 0x200000 satisfies that,
 * so a higher-half virtual base (and the relocation gymnastics it needs in
 * 32-bit entry code) buys nothing a self-measuring stub can use. A kernel that
 * wants the top of the address space for itself can add it later; this script
 * is for the stub.
 *
 * ---------------------------------------------------------------------------
 * Build flags this script assumes
 * ---------------------------------------------------------------------------
 *
 * `-C relocation-model=static`. The target defaults to static-PIE, which makes
 * the linker reject the absolute relocations the 32-bit entry code needs — a
 * PIE expects to relocate itself at startup, and the first instructions after a
 * hypervisor hands over control are not a place to run a relocation loop. The
 * ASSERT at the bottom is what catches it if that flag is ever dropped.
 *
 * See `crates/boot/Makefile` for the exact invocation.
 */

ENTRY(_blockle_start32)

PHDRS
{
    /*
     * PT_NOTE must be its own program header: QEMU's PVH loader walks program
     * headers looking for a PT_NOTE containing XEN_ELFNOTE_PHYS32_ENTRY, and
     * will not find a note that is only reachable through a PT_LOAD. The note
     * section is assigned to both segments below, which is the standard way to
     * have one set of bytes appear in a PT_NOTE and still be loaded into RAM.
     */
    note  PT_NOTE FLAGS(4);
    image PT_LOAD FLAGS(7);
}

SECTIONS
{
    . = 0x200000;

    /*
     * Start of the measured region. This is both the link address and the
     * physical address the loader is asked to place the image at, so the
     * runtime measurement and the host-side one are over the same addresses.
     */
    __image_start = .;

    .note.Xen : { KEEP(*(.note.Xen)) } :image :note

    /* 32-bit entry, long-mode trampoline, and the GDT it loads. */
    .boot : ALIGN(16) { KEEP(*(.boot32)) } :image

    .text : ALIGN(16) { *(.text .text.*) } :image

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
        /*
         * `.data.rel.ro` should be empty under `-C relocation-model=static`;
         * it is named here so that if it is ever non-empty the bytes land
         * inside the measured region rather than in a section the script does
         * not mention, which the linker would place after __image_end.
         */
        *(.data.rel.ro .data.rel.ro.*)
    } :image

    .data : ALIGN(16) {
        *(.data .data.*)
        *(.got .got.plt)
    } :image

    /*
     * No ALIGN here, deliberately. An alignment pad after the last loadable
     * section would push __image_end past the end of the segment's file
     * contents, and the measurement would then cover bytes no loader ever
     * wrote. __image_end must land exactly on the last file-backed byte.
     */
    __image_end = .;

    /*
     * Everything from here down is NOLOAD: zero bytes in the file, and
     * therefore outside the measurement. That is the point. The stack, the
     * page tables, and every zero-initialised static are written during boot,
     * so including them in a self-measurement would make the digest depend on
     * when it was taken.
     *
     * It stays inside the `image` PT_LOAD so that p_memsz exceeds p_filesz,
     * which is how a loader is told to zero this range for us. The entry
     * assembly zeroes it again rather than relying on that — a loader that
     * does not honour p_memsz would otherwise hand us page tables full of
     * garbage.
     */
    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __bss_end = .;
    } :image

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.comment)
        *(.note.GNU-stack)
        *(.gcc_except_table*)
    }

    /*
     * A non-empty GOT means the image expects to be relocated before it runs,
     * which nothing in the boot path does. Fail the link rather than fail in
     * QEMU.
     */
    ASSERT(SIZEOF(.got) == 0,
           "non-empty GOT: build without -C relocation-model=static?")

    /* The .bss zero loop in the entry assembly copies 4 bytes at a time. */
    ASSERT((__bss_end - __bss_start) % 4 == 0, "bss size must be a multiple of 4")

    /* The identity map the entry assembly builds covers the first 4 GiB. */
    ASSERT(__bss_end < 0x100000000, "image does not fit in the identity map")
}
