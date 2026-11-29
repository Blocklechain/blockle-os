/*
 * cortex-m0plus.ld — linker script for the bare-metal example.
 *
 * A generic small Cortex-M0+ class part: 256 KB of flash at 0x00000000 and
 * 32 KB of SRAM at 0x20000000. Those are also the memory regions of QEMU's
 * lm3s6965evb machine, which is what lets this same ELF be run under emulation
 * (`make qemu`) rather than only linked.
 *
 * The RAM figure is the generous one on purpose. The interesting number is not
 * how much RAM the part has, it is how much the verifier uses — and that is the
 * scratch buffer the caller passes plus the verifier's stack, which `make size`
 * reports. If you want to know whether this fits an 8 KB part, shrink RAM here
 * and see what the linker says; the answer will be about your scratch buffer
 * and your stack reservation, not about this library's static footprint, which
 * is zero.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 256K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 32K
}

/*
 * 4 KB of stack. The verifier's own stack use is bounded and small — LM-OTS
 * holds two SHA-256 states and a 34-byte digit buffer, and the Merkle climb is
 * a loop and not recursion — but "bounded and small" is a structural claim from
 * reading the algorithm, not a measured figure, so this reservation is
 * deliberately loose. Measure with a stack-painting pass before trusting a
 * tighter number on real hardware.
 */
_stack_size = 4K;

ENTRY(Reset_Handler)

SECTIONS
{
    .vector_table ORIGIN(FLASH) :
    {
        KEEP(*(.isr_vector))
    } > FLASH

    .text :
    {
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > FLASH

    /* ARM EH tables. The Rust staticlib is built with panic = "abort", so
     * these should be empty; keeping the sections means a build that somehow
     * acquired unwinding machinery links and can be inspected, rather than
     * failing with an unhelpful orphan-section error. */
    .ARM.exidx :
    {
        *(.ARM.exidx*)
    } > FLASH

    _sidata = LOADADDR(.data);

    .data :
    {
        . = ALIGN(4);
        _sdata = .;
        *(.data .data.*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > FLASH

    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        _sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM

    /* The example's scratch buffer and the host-side counters live here. */
    .uninit (NOLOAD) :
    {
        . = ALIGN(4);
        *(.uninit .uninit.*)
        . = ALIGN(4);
    } > RAM

    _end = .;

    .stack (NOLOAD) :
    {
        . = ALIGN(8);
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(8);
        _estack = .;
    } > RAM

    /DISCARD/ :
    {
        *(.note.GNU-stack)
        *(.comment)
    }
}

ASSERT(_estack <= ORIGIN(RAM) + LENGTH(RAM),
       "RAM overflowed: .data + .bss + scratch + stack do not fit")
