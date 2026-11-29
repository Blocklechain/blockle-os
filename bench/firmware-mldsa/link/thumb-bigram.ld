/* MPS2-AN386 (Cortex-M4) / AN385 memory map as QEMU models it:
 *   SSRAM1  0x00000000  4 MiB   -- code
 *   SSRAM2+3 0x20000000 4 MiB   -- data and stack
 * A 4 MiB stack window is deliberately far larger than any part ships, because
 * the measurement has to be able to report a number rather than saturate. */
ENTRY(reset)
MEMORY {
  FLASH : ORIGIN = 0x00000000, LENGTH = 4M
  RAM   : ORIGIN = 0x20000000, LENGTH = 4M
}
_stack_top = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
  .vector_table ORIGIN(FLASH) : {
    LONG(_stack_top);
    KEEP(*(.vector_table.reset_vector));
    KEEP(*(.vector_table.exceptions));
  } > FLASH
  .text : ALIGN(4) { *(.text .text.*); . = ALIGN(4); } > FLASH
  .rodata : ALIGN(4) { *(.rodata .rodata.*); . = ALIGN(4); } > FLASH
  _sidata = LOADADDR(.data);
  .data : ALIGN(4) { _sdata = .; *(.data .data.*); . = ALIGN(4); _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : ALIGN(4) { _sbss = .; *(.bss .bss.*); *(COMMON); . = ALIGN(8); _ebss = .; } > RAM
  _paint_floor = ALIGN(_ebss, 8);
  /DISCARD/ : { *(.ARM.exidx .ARM.exidx.*); *(.ARM.extab .ARM.extab.*); }
}
ASSERT(_stack_top - _paint_floor > 1M, "need a big paintable window");
