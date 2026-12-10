/* Linker script for the STM32F405RGT6 (Cortex-M4F) Phase-2 bring-up image.
 *
 * This is the real part's datasheet memory map, not the generic 0x00000000-based
 * map `bench/firmware/link/thumb.ld.in` uses for the `mps2-an386` ruler board.
 * Linking against *this* map is the headline thing `netduinoplus2` adds over the
 * generic bench board: an image that is wrong for an STM32F405 fails to boot
 * here instead of booting on a map no real part has.
 *
 * ---------------------------------------------------------------------------
 * Boot via the flash alias
 * ---------------------------------------------------------------------------
 * Main flash is XIP at 0x08000000 and is *aliased* at 0x00000000 when BOOT0
 * selects flash. A Cortex-M part boots by fetching two words from address 0:
 * the initial stack pointer, then the reset handler address. Those land in the
 * alias, i.e. in this image's `.vector_table` placed at 0x08000000 below — the
 * same physical bytes. So the table is LINKED at 0x08000000 and the reset
 * fetch at 0x00000000 reads it through the alias. Nothing is placed at
 * 0x00000000 explicitly; that would be a second copy of the same flash.
 *
 * ---------------------------------------------------------------------------
 * QEMU-model facts to confirm on first boot (per the repo's measured-or-says-so
 * rule — no image has been booted on `netduinoplus2` for this part yet):
 *   - Flash 1 MiB @ 0x08000000, aliased @ 0x00000000.
 *   - Main SRAM 128 KiB @ 0x20000000.
 *   - CCM 64 KiB @ 0x10000000 (not used here; see the RAM-budget note in the
 *     plan — the stack is kept in main SRAM so the paint-and-scan watermark
 *     stays on one contiguous window).
 * If any of these differs in the installed QEMU build, THIS script is what has
 * to change and the first boot is what reveals it.
 *
 * ---------------------------------------------------------------------------
 * Flash sector geometry (non-uniform), for reference — the image slot and the
 * write-protected stub boundary the plan proposes:
 *   sectors 0-3  16 KiB each  0x08000000-0x0800FFFF  (stub lives in sector 0)
 *   sector  4    64 KiB       0x08010000-0x0801FFFF
 *   sectors 5-11 128 KiB each 0x08020000-0x080FFFFF  (reflashable image slot @
 *                                                      the 128 KiB boundary)
 * This bring-up image is a single blob from 0x08000000 and does not yet split
 * stub from slot; that split is a later work item (see README).
 */

ENTRY(reset)

MEMORY
{
  /* STM32F405RGT6: 1 MiB main flash, 128 KiB contiguous SRAM1+SRAM2. */
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 1024K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}

/* _estack = 0x20020000. Two spellings: `_stack_top` for the watermark harness
 * here, `_estack` for the boot-stub vector-table convention in
 * `crates/boot::arch` that a later Phase-3 image on this part will use. */
_stack_top = ORIGIN(RAM) + LENGTH(RAM);
_estack    = _stack_top;

SECTIONS
{
  /* ARMv7E-M vector table: initial SP word, reset, NMI, HardFault. The two
   * exception handlers are not decoration — a fault during bring-up (a bad
   * access, an unaligned load) then prints a line a reader can see instead of
   * the run hanging until a timeout with no explanation. */
  .vector_table ORIGIN(FLASH) :
  {
    LONG(_stack_top);
    KEEP(*(.vector_table.reset_vector));
    KEEP(*(.vector_table.exceptions));
  } > FLASH

  .text : ALIGN(4)
  {
    _stext = .;
    *(.text .text.*);
    . = ALIGN(4);
    _etext = .;
  } > FLASH

  .rodata : ALIGN(4)
  {
    _srodata = .;
    *(.rodata .rodata.*);
    . = ALIGN(4);
    _erodata = .;
  } > FLASH

  /* .data: lives in RAM at runtime, loaded from its flash copy at _sidata by
   * the reset handler. XIP flash means _sidata is a real flash address. */
  _sidata = LOADADDR(.data);
  .data : ALIGN(4)
  {
    _sdata = .;
    *(.data .data.*);
    . = ALIGN(4);
    _edata = .;
  } > RAM AT > FLASH

  .bss (NOLOAD) : ALIGN(4)
  {
    _sbss = .;
    *(.bss .bss.*);
    *(COMMON);
    . = ALIGN(8);
    _ebss = .;
  } > RAM

  /* Everything from here to _stack_top is stack and nothing else, which is what
   * makes the watermark scan unambiguous: a dirty word in that range was
   * dirtied by the stack, not by a static. 8-byte aligned because AAPCS
   * requires an 8-byte-aligned SP at a public interface. */
  _paint_floor = ALIGN(_ebss, 8);

  /DISCARD/ :
  {
    *(.ARM.exidx .ARM.exidx.*);
    *(.ARM.extab .ARM.extab.*);
  }
}

/* If the paintable window is small the high-water measurement can saturate and
 * report a floor instead of a maximum. The LMS/HSS path needs ~1.5 KiB, so on
 * 128 KiB of SRAM this is never tight — but fail the build rather than ever
 * emit a number that is quietly a lower bound. The firmware also reports
 * saturation at run time; this catches the pathological case at link time. */
ASSERT(_stack_top - _paint_floor > 16K,
       "less than 16 KiB of paintable stack: the watermark could saturate");
