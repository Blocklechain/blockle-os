/* Phase-3 stub linker script for the STM32F405RGT6 (Cortex-M4F).
 *
 * This is the per-part stub script docs/phase3-boot-image.md §4.0(1) calls for.
 * It is the real part's datasheet memory map (the same map as the Phase-2
 * `crates/board-stm32f4/memory.x`), but it carves flash into the two stages of
 * the chain of trust instead of a single blob:
 *
 *   STAGE 0 — the verified-boot stub, in sector 0 (16 KiB at 0x08000000). On a
 *             real part this sector is write-protected via the option-byte WRP
 *             so the thing that runs the verifier cannot itself be replaced.
 *             QEMU does NOT enforce WRP (see README / plan §6 — needs-silicon),
 *             so here "write-protected" is asserted, not demonstrated.
 *   STAGE 1 — the reflashable image, at the 128 KiB sector boundary
 *             (0x08020000), with its OWN independent vector table. It runs only
 *             after stage 0 authorises it.
 *
 * -------------------------------------------------------------------------
 * Boot via the flash alias (identical to the board crate)
 * -------------------------------------------------------------------------
 * Main flash is XIP at 0x08000000 and aliased at 0x00000000 when BOOT0 selects
 * flash. A Cortex-M part boots by fetching two words from address 0: the initial
 * stack pointer, then the reset handler address. Those land in the alias, i.e.
 * in stage 0's `.stage0_vectors` placed at 0x08000000 below.
 *
 * -------------------------------------------------------------------------
 * QEMU-model facts to confirm on first boot (per the repo's measured-or-says-so
 * rule): flash 1 MiB @ 0x08000000 aliased @ 0x00000000, SRAM 128 KiB @
 * 0x20000000. If any differs in the installed QEMU build, THIS script changes.
 *
 * The OTP root-of-trust region the plan puts at 0x1FFF7800 is NOT carved here:
 * under emulation the root is provided through a `blockle_rot` software mock in
 * RAM (README / plan §2), because QEMU models no fuse. No sector below is
 * write-protected in hardware; WRP is needs-silicon.
 */

ENTRY(stage0_reset)

MEMORY
{
  /* STM32F405RGT6: 1 MiB main flash, 128 KiB contiguous SRAM1+SRAM2. */
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 1024K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}

/* Top of SRAM, the initial MSP for BOTH stages. `_estack` is the name the
 * boot-stub vector-table convention uses. */
_estack = ORIGIN(RAM) + LENGTH(RAM);

/* The reflashable image slot, at the 128 KiB sector-5 boundary. Exported as a
 * symbol so the stub's handoff and the ASSERT below both name one value. */
_slot_base = 0x08020000;

/* Sector 0 is 16 KiB. The stub is meant to live inside it; whether it actually
 * does once the verifier is linked in is a REPORTED figure, not a hard link
 * error (plan §5 lists it as an open measurable). The collision ASSERT at the
 * bottom is the hard check — stage 0 must not overrun the slot. */
_sector0_limit = ORIGIN(FLASH) + 16K;

SECTIONS
{
  /* --- STAGE 0 -----------------------------------------------------------
   * The ARMv7E-M vector table: initial SP word, reset, NMI, HardFault. The two
   * exception handlers are not decoration — a fault during the stub (a bad
   * access, an unaligned load) prints a line a reader can see instead of the
   * run hanging until a timeout. */
  .stage0_vectors ORIGIN(FLASH) :
  {
    LONG(_estack);
    KEEP(*(.stage0.vectors.reset));
    KEEP(*(.stage0.vectors.exceptions));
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
   * the stage-0 reset handler. XIP flash means _sidata is a real flash
   * address. */
  _sidata = LOADADDR(.data);
  .data : ALIGN(4)
  {
    _sdata = .;
    *(.data .data.*);
    . = ALIGN(4);
    _edata = .;
  } > RAM AT > FLASH

  /* Stage 0's extent in FLASH: from the image base to just past .data's flash
   * copy. Everything the stub pulled in — including the linked verifier and the
   * blockle-rot layer — is below this. Exported so the image can REPORT whether
   * it fits sector 0's 16 KiB; the ASSERT below is the hard overrun check. */
  _stage0_flash_start = ORIGIN(FLASH);
  _stage0_flash_end   = LOADADDR(.data) + SIZEOF(.data);

  .bss (NOLOAD) : ALIGN(4)
  {
    _sbss = .;
    *(.bss .bss.*);
    *(COMMON);
    . = ALIGN(8);
    _ebss = .;
  } > RAM

  /* --- STAGE 1 -----------------------------------------------------------
   * The reflashable image's OWN vector table at the slot boundary, plus its
   * entry code. On silicon this is a SEPARATELY LINKED image flashed into
   * sector 5+; here it shares the ELF so a single `qemu -kernel` load exercises
   * the whole chain end to end. The handoff reads word 0 (MSP) and word 1 (the
   * reset handler) of this table from _slot_base. */
  .stage1_vectors _slot_base :
  {
    LONG(_estack);
    KEEP(*(.stage1.vectors.reset));
  } > FLASH

  .stage1_text : ALIGN(4)
  {
    *(.stage1.text .stage1.text.*);
    . = ALIGN(4);
  } > FLASH

  /DISCARD/ :
  {
    *(.ARM.exidx .ARM.exidx.*);
    *(.ARM.extab .ARM.extab.*);
  }
}

/* The hard check: stage 0 (stub + linked verifier + rot layer) must not grow
 * into the image slot at 0x08020000, or the handoff would read the stub's own
 * tail as a vector table. 128 KiB of headroom below the slot makes this
 * comfortable; the ASSERT is the backstop that keeps it true. */
ASSERT(_stage0_flash_end <= _slot_base,
       "stage 0 (stub + linked verifier) overruns the 0x08020000 image slot");
