/* Linker script for the x86-64 freestanding measurement image.
 *
 * HONEST SCOPE NOTE. This script exists so the x86-64 kernel target produces a
 * *linked* ELF, which is what makes its `.text` and `.rodata` figures real
 * rather than rlib sizes. The image is NOT bootable: QEMU's `-kernel` option
 * takes a Multiboot-1 (32-bit) or Linux image, and this is a 64-bit ELF with no
 * Multiboot header and no long-mode entry stub. So the run-based measurements
 * (stack high-water, instruction count) are reported as "not measured" for this
 * target, with that reason, until a Multiboot shim exists.
 *
 * Load address 1 MiB is conventional for a kernel image and does not affect any
 * measured quantity.
 */

ENTRY(_start)

SECTIONS
{
  . = 0x100000;

  .text : ALIGN(4096)
  {
    *(.text .text.*);
  }

  .rodata : ALIGN(4096)
  {
    *(.rodata .rodata.*);
  }

  .data : ALIGN(4096)
  {
    _sdata = .;
    *(.data .data.*);
    _edata = .;
  }

  .bss (NOLOAD) : ALIGN(4096)
  {
    _sbss = .;
    *(.bss .bss.*);
    *(COMMON);
    . = ALIGN(16);
    _ebss = .;
  }

  /* The harness reads these on every target; the Cortex-M script gets them
   * from a real memory map, and here they bound a reserved region so the same
   * source compiles. Nothing executes, so nothing uses them. */
  _paint_floor = ALIGN(_ebss, 16);
  _stack_top = _paint_floor + 64K;

  /DISCARD/ :
  {
    *(.eh_frame .eh_frame.*);
    *(.note .note.*);
    *(.comment);
  }
}
