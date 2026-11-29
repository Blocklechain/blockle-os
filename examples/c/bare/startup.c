/*
 * startup.c — minimal Cortex-M reset path for the bare-metal example.
 *
 * Just enough to get from reset to main() with a valid C environment: a vector
 * table with the initial stack pointer and reset handler, .data copied from
 * flash to RAM, .bss zeroed. No clock setup, no peripheral init, no
 * interrupts — none of which the verifier needs.
 *
 * This file exists so the link is a real link. Linking the Rust archive into a
 * complete ELF is what proves there are no unresolved symbols, no relocations
 * the target cannot represent, and no accidental dependency on a hosted libc.
 * A `cargo build --target thumbv6m-none-eabi` alone proves none of that: it
 * produces an archive, and an archive with a missing symbol builds fine and
 * fails at the point someone links a product.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <stdint.h>

/* Provided by the linker script. */
extern uint32_t _sidata; /* .data, in flash  */
extern uint32_t _sdata;  /* .data, in RAM    */
extern uint32_t _edata;
extern uint32_t _sbss;
extern uint32_t _ebss;
extern uint32_t _sstack;
extern uint32_t _estack;

extern int main(void);

#ifdef EXAMPLE_STACK_PAINT
/* An unlikely-to-occur-naturally word, and how much of the top of the stack is
 * left unpainted so this function's own frame survives. */
#define EXAMPLE_PAINT_PATTERN 0xC0DEC0DEu
#define EXAMPLE_PAINT_MARGIN_WORDS 16u
#endif

void Reset_Handler(void);

static void Default_Handler(void)
{
    /*
     * Any fault reaching here is a bug, and a bootloader's correct response to
     * a bug is to stop. Spinning lets the watchdog reset the part, which is
     * strictly better than continuing into an unverified image.
     */
    for (;;) {
    }
}

/*
 * A vector table entry.
 *
 * The union is not decoration. Word 0 of an ARM vector table is the initial
 * stack pointer (an address) and words 1..n are handler addresses (function
 * pointers), and ISO C does not let you convert between the two pointer kinds
 * -- `-Wall -Wextra -Werror -pedantic` rejects the usual `(void *)handler`
 * cast outright. A union stores each entry as what it actually is.
 */
typedef void (*isr_handler)(void);

typedef union {
    isr_handler handler;
    void *address;
    uint32_t word;
} vector_entry;

/*
 * The first 16 words of an ARMv6-M vector table. Only the first two are needed
 * to boot; the rest point at the stop-and-wait handler so a fault cannot run
 * off into whatever follows in flash.
 */
__attribute__((section(".isr_vector"), used))
const vector_entry g_vector_table[16] = {
    {.address = &_estack},          /*  0: initial stack pointer   */
    {.handler = Reset_Handler},     /*  1: reset                   */
    {.handler = Default_Handler},   /*  2: NMI                     */
    {.handler = Default_Handler},   /*  3: HardFault               */
    {.word = 0},                    /*  4: reserved on ARMv6-M     */
    {.word = 0},                    /*  5: reserved                */
    {.word = 0},                    /*  6: reserved                */
    {.word = 0},                    /*  7: reserved                */
    {.word = 0},                    /*  8: reserved                */
    {.word = 0},                    /*  9: reserved                */
    {.word = 0},                    /* 10: reserved                */
    {.handler = Default_Handler},   /* 11: SVCall                  */
    {.word = 0},                    /* 12: reserved                */
    {.word = 0},                    /* 13: reserved                */
    {.handler = Default_Handler},   /* 14: PendSV                  */
    {.handler = Default_Handler},   /* 15: SysTick                 */
};

void Reset_Handler(void)
{
    /* .data: initialised variables, copied from flash to RAM. */
    uint32_t *src = &_sidata;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) {
        *dst++ = *src++;
    }

    /* .bss: zeroed. The verifier has no static state, but libgcc may. */
    for (dst = &_sbss; dst < &_ebss; dst++) {
        *dst = 0;
    }

#ifdef EXAMPLE_STACK_PAINT
    /*
     * Stack painting, so the stack high-water mark can be MEASURED rather than
     * estimated. Fill the unused part of the stack with a pattern; after the
     * verification, main() walks up from the base and the first word that is
     * no longer the pattern is as deep as execution went.
     *
     * The painting stops a margin below the current stack pointer so it does
     * not overwrite this function's own frame. The margin is subtracted back
     * out when the figure is reported, so the number is not flattered by it.
     *
     * This is a development build (-DEXAMPLE_STACK_PAINT). It is not in the
     * shipping path: painting several KB at every boot costs time a bootloader
     * does not need to spend.
     */
    {
        uint32_t *sp;
        __asm__ volatile("mov %0, sp" : "=r"(sp));
        for (uint32_t *w = &_sstack; w + EXAMPLE_PAINT_MARGIN_WORDS < sp; w++) {
            *w = EXAMPLE_PAINT_PATTERN;
        }
    }
#endif

    (void)main();

    /*
     * A bootloader returns from its verification by jumping to the application
     * or by resetting. There is nothing to return to, so stop here rather than
     * falling off the end of the reset handler.
     */
    for (;;) {
    }
}
