/*
 * main.c — the bare-metal entry point for the verified-boot example.
 *
 * Verifies the RFC 8554 Appendix F Test Case 1 vector on the target, using the
 * same verify_boot.c the host build uses, and then reports in the two ways a
 * part with no operating system can:
 *
 *   1. A result block in RAM at a fixed, known symbol, for a debugger or a
 *      test harness to read. This works on real silicon with nothing but SWD.
 *   2. Semihosting writes, when built with -DEXAMPLE_SEMIHOSTING. That is how
 *      `make qemu` gets output, and it is also what a bench setup with a
 *      debugger attached can use. Semihosting halts the core on every call, so
 *      it is a development aid and must not be in a shipped bootloader.
 *
 * What a real bootloader would do at the end of this file is jump to the
 * application's reset vector on PQV_OK and stay in recovery otherwise. That
 * last step is deliberately not written here: it is part-specific (vector table
 * relocation, stack pointer handover, MPU and clock state) and a plausible-
 * looking generic version of it would be the wrong thing to copy.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#include "pqverify.h"
#include "rfc8554_tc1.h"
#include "verify_boot.h"

/* 64 bytes: a plausible page size, and small enough to make the point that the
 * verifier does not need the image in RAM. Sized by this example, not by the
 * library, which is the whole idea of a caller-provided buffer. */
#define EXAMPLE_SCRATCH_LEN 64u

/*
 * The result block. `volatile` and non-static so it survives optimisation and
 * keeps a symbol a debugger can find: `info variables g_boot_result`, or
 * `arm-none-eabi-gdb -ex 'p g_boot_result'`.
 */
struct boot_result {
    uint32_t magic;          /* 0x50515642 'PQVB' once written            */
    int32_t status;          /* a pqv_status; 0 means the image is good   */
    uint32_t abi_version;    /* what the archive reports                 */
    uint32_t image_bytes;    /* bytes the reader actually delivered      */
    uint32_t reads;          /* how many times the reader was called     */
    uint32_t has_mldsa;      /* 1 if this build can check ML-DSA         */
    uint32_t stack_used;     /* bytes, if built with -DEXAMPLE_STACK_PAINT */
};

volatile struct boot_result g_boot_result;

#ifdef EXAMPLE_STACK_PAINT
extern uint32_t _sstack;
extern uint32_t _estack;
#define EXAMPLE_PAINT_PATTERN 0xC0DEC0DEu
#define EXAMPLE_PAINT_MARGIN_WORDS 16u

/*
 * Stack high-water mark, measured.
 *
 * startup.c painted the unused stack before calling main(); the first word from
 * the base that is no longer the pattern is as deep as execution went. The
 * unpainted margin at the top is subtracted out, so the figure is not flattered
 * by the words the painter itself skipped.
 *
 * Caveats worth stating with the number: this measures THIS build (-Os,
 * thumbv6m, these chunk sizes), it includes main()'s own frame and the
 * example's reader, and a pattern that legitimately appeared in a stack slot
 * would make it read low. It is a measurement, not a bound. A guaranteed bound
 * needs static analysis of the call graph.
 */
static uint32_t stack_high_water(void)
{
    const uint32_t *base = &_sstack;
    const uint32_t *top = &_estack;
    const uint32_t *w = base;
    while (w < top && *w == EXAMPLE_PAINT_PATTERN) {
        w++;
    }
    uint32_t unpainted = EXAMPLE_PAINT_MARGIN_WORDS * (uint32_t)sizeof(uint32_t);
    uint32_t used = (uint32_t)((size_t)(top - w) * sizeof(uint32_t));
    return (used > unpainted) ? (used - unpainted) : 0u;
}

/* Minimal unsigned-to-decimal, because there is no printf here. */
static const char *u32_to_decimal(uint32_t value, char *buffer, size_t len)
{
    size_t i = len - 1;
    buffer[i] = '\0';
    do {
        buffer[--i] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u && i > 0u);
    return &buffer[i];
}
#endif /* EXAMPLE_STACK_PAINT */

#ifdef EXAMPLE_SEMIHOSTING
/*
 * ARM semihosting. Two operations are used: SYS_WRITE0 (0x04) prints a
 * NUL-terminated string, SYS_EXIT (0x18) stops the emulator with a status.
 *
 * Written as one helper with explicit `mov`s into r0 and r1 rather than with
 * GCC's `register ... __asm__("r0")` variables. The register-asm form is not
 * reliable here: at -Os the compiler is free to decide the variable is dead
 * before the asm block and leave the register holding something else, which
 * presents as the emulator rejecting an operation number that was never the
 * one intended. Moving the values in as asm operands and clobbering r0/r1
 * states the dependency the asm actually has.
 *
 * Semihosting halts the core on every call and requires a debug host, so it is
 * a development aid. It must not be in a shipped bootloader.
 */
static long semihost_call(long op, void *arg)
{
    /*
     * The canonical ARM semihosting call: r0 holds the operation, r1 the
     * argument block, and BKPT 0xAB traps to the debug host.
     *
     * r0 is an in/out operand ("+r") rather than an input. That is what forces
     * the compiler to have it loaded at the breakpoint; with an input-only
     * constraint it is free to compute the r1 value through r0 afterwards, and
     * the symptom is the host being handed an operation number nobody wrote.
     */
    register long r0 __asm__("r0") = op;
    register void *r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

static void semihost_write0(const char *text)
{
    (void)semihost_call(0x04, (void *)(const void *)text);
}

static void semihost_exit(int ok)
{
    /*
     * SYS_EXIT. On a 32-bit ARM target the reason code goes in r1 DIRECTLY --
     * it is not a pointer to a block. (The block form is SYS_EXIT_EXTENDED,
     * 0x20, and the 64-bit variant.) Passing a pointer here is accepted by the
     * ABI's type system and then interpreted as a reason code, which is how a
     * run that printed the right answer can still exit non-zero.
     *
     * A debug host maps ADP_Stopped_ApplicationExit (0x20026) to a successful
     * exit and anything else to a failure, which is exactly the two outcomes
     * this example has.
     */
    void *reason = (void *)(uintptr_t)(ok ? 0x20026u   /* ApplicationExit */
                                          : 0x20023u); /* RunTimeError    */
    (void)semihost_call(0x18, reason);
    for (;;) {
    }
}
#endif /* EXAMPLE_SEMIHOSTING */

#ifdef EXAMPLE_TAMPER
/*
 * The negative case, on the target.
 *
 * A "verifier" implemented as `return 0;` passes the positive test, so the
 * positive test on its own proves nothing. This build copies the image into RAM
 * and flips one bit, and the run is expected to FAIL. `make qemu-negative`
 * asserts that it does.
 */
static uint8_t g_tampered_image[RFC8554_TC1_MESSAGE_LEN];

static const uint8_t *tampered_image(void)
{
    for (size_t i = 0; i < RFC8554_TC1_MESSAGE_LEN; i++) {
        g_tampered_image[i] = RFC8554_TC1_MESSAGE[i];
    }
    g_tampered_image[RFC8554_TC1_MESSAGE_LEN / 2] ^= 0x01;
    return g_tampered_image;
}
#endif /* EXAMPLE_TAMPER */

int main(void)
{
    /* The scratch buffer. On a real part this would be a slice of the
     * bootloader's own RAM region, not a global. */
    static uint8_t scratch[EXAMPLE_SCRATCH_LEN];

#ifdef EXAMPLE_TAMPER
    const uint8_t *image_bytes = tampered_image();
#else
    const uint8_t *image_bytes = RFC8554_TC1_MESSAGE;
#endif

    blockle_flash_reader reader;
    blockle_flash_reader_init(&reader, image_bytes, RFC8554_TC1_MESSAGE_LEN,
                              EXAMPLE_SCRATCH_LEN);

    blockle_boot_image image = {
        .public_key = RFC8554_TC1_PUBLIC_KEY,
        .public_key_len = RFC8554_TC1_PUBLIC_KEY_LEN,
        .signature = RFC8554_TC1_SIGNATURE,
        .signature_len = RFC8554_TC1_SIGNATURE_LEN,
        .read = blockle_flash_read,
        .read_context = &reader,
        .scratch = scratch,
        .scratch_len = sizeof scratch,
    };

    int status = blockle_verify_boot_image(&image);

    g_boot_result.status = (int32_t)status;
    g_boot_result.abi_version = pqverify_abi_version();
    g_boot_result.image_bytes = (uint32_t)reader.bytes_read;
    g_boot_result.reads = (uint32_t)reader.reads;
    g_boot_result.has_mldsa = (uint32_t)pqverify_has_mldsa();
    g_boot_result.magic = 0x50515642u;

#ifdef EXAMPLE_STACK_PAINT
    g_boot_result.stack_used = stack_high_water();
#endif

#ifdef EXAMPLE_SEMIHOSTING
    semihost_write0("pqverify on Cortex-M, RFC 8554 Appendix F Test Case 1: ");
    semihost_write0(pqverify_strerror(status));
    semihost_write0(status == PQV_OK ? " -- would boot\r\n" : " -- would NOT boot\r\n");
#ifdef EXAMPLE_STACK_PAINT
    {
        char digits[12];
        semihost_write0("stack high-water mark, measured by painting: ");
        semihost_write0(u32_to_decimal(g_boot_result.stack_used, digits, sizeof digits));
        semihost_write0(" bytes (this build, -Os, thumbv6m)\r\n");
    }
#endif
    semihost_exit(status == PQV_OK);
#endif

    /*
     * No semihosting: stop, with the verdict in g_boot_result for a debugger.
     * A real bootloader branches here — application on PQV_OK, recovery
     * otherwise — and must never fall through to "boot anyway".
     */
    for (;;) {
    }
}
