/*
 * verify_boot.h — a verified-boot check, as a C bootloader would write it.
 *
 * This is the shape of the integration, not a toy. The routine below is the
 * whole of what a second-stage bootloader needs: hand it the trust anchor, a
 * way to read the image, and a buffer, and it answers one question with one
 * integer.
 *
 * Deliberate properties, because each one is a thing a bootloader cannot do:
 *   - no malloc            there is no heap before the application starts
 *   - no printf            there may be no UART, and <stdio.h> is kilobytes
 *   - no static state      the routine is reentrant and ROM-able
 *   - no image buffer      the image is read in chunks the caller sizes
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#ifndef BLOCKLE_EXAMPLE_VERIFY_BOOT_H
#define BLOCKLE_EXAMPLE_VERIFY_BOOT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Everything the check needs. In a real bootloader every field comes from
 * somewhere specific, noted below; nothing here should be a compiled-in
 * constant except the trust anchor.
 */
typedef struct {
    /*
     * The trust anchor: an HSS public key (uint32 levels, then an LMS key).
     *
     * This is the one field that must NOT be read from the thing being
     * verified. On real hardware it belongs in OTP, a locked flash sector, or
     * a boot ROM — somewhere an attacker who can rewrite the firmware image
     * cannot also rewrite the key. A verified boot whose public key sits in
     * the same writable flash as the image verifies nothing.
     */
    const uint8_t *public_key;
    size_t public_key_len;

    /*
     * The signature over the image, typically from a header or trailer in the
     * image slot. Its length is not a free parameter: ask
     * pqverify_lms_signature_len() what this key's signatures must be, and
     * reject anything else before reading further.
     */
    const uint8_t *signature;
    size_t signature_len;

    /*
     * The image reader. Called repeatedly; fills `dst` with up to `dst_cap`
     * bytes, stores the count in *out_len, returns 0 to continue, and reports
     * *out_len == 0 at end of image. Non-zero return aborts.
     *
     * This is where a real bootloader calls its QSPI driver.
     */
    int (*read)(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len);
    void *read_context;

    /*
     * Working buffer for the reader. The library allocates nothing, so this is
     * the RAM budget for verification and it is yours to set. At least
     * PQV_STREAM_SCRATCH_MIN bytes; a flash page size is the natural choice.
     */
    uint8_t *scratch;
    size_t scratch_len;
} blockle_boot_image;

/*
 * Verify `image`. Returns PQV_OK (0) and nothing else on success; any other
 * value means do not boot.
 *
 * The return value is a pqv_status, so pqverify_strerror() will name it. Log
 * the specific code — "invalid signature" and "the flash read failed" send a
 * field engineer to completely different places — but branch only on
 * "is it PQV_OK".
 */
int blockle_verify_boot_image(const blockle_boot_image *image);

/*
 * A worked example of a reader, modelling a page-oriented SPI flash.
 *
 * Reads from `base` in chunks of at most `page_size`, never crossing a page
 * boundary, which is the constraint a real QSPI driver has and the reason the
 * library must accept short chunks.
 */
typedef struct {
    const uint8_t *base;
    size_t length;
    size_t offset;
    size_t page_size;
    /* Counters, so a caller can see the reader really was driven. */
    unsigned long reads;
    size_t bytes_read;
} blockle_flash_reader;

void blockle_flash_reader_init(blockle_flash_reader *reader,
                               const uint8_t *base,
                               size_t length,
                               size_t page_size);

int blockle_flash_read(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len);

#endif /* BLOCKLE_EXAMPLE_VERIFY_BOOT_H */
