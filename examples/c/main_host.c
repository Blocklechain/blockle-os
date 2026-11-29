/*
 * main_host.c — run the verified-boot example on a development machine.
 *
 * Same verify_boot.c the firmware build uses; this file is only the part that
 * cannot exist on a microcontroller, which is the printing. It verifies the
 * official RFC 8554 Appendix F Test Case 1 vector, then checks that the
 * failures a bootloader must detect are in fact detected.
 *
 * Exit status is 0 if every case behaved as documented and 1 otherwise, so this
 * is usable as a CI step and not only as something to read.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <stdio.h>
#include <string.h>

#include "pqverify.h"
#include "rfc8554_tc1.h"
#include "verify_boot.h"

/* A flash page, which is also the verifier's entire RAM budget here. */
#define SCRATCH_LEN 256u

static int failures = 0;

static void expect(const char *what, int got, int want)
{
    int ok = (got == want);
    printf("  %-44s %4d  %-26s %s\n", what, got, pqverify_strerror(got),
           ok ? "ok" : "FAIL");
    if (!ok) {
        printf("      expected %d (%s)\n", want, pqverify_strerror(want));
        failures++;
    }
}

/*
 * Build the image descriptor. `message` and `message_len` stand in for the
 * firmware image; in the official vector they are the 162 bytes RFC 8554 signs.
 */
static int run(const uint8_t *public_key, size_t public_key_len,
               const uint8_t *message, size_t message_len,
               const uint8_t *signature, size_t signature_len,
               size_t page_size, size_t scratch_len,
               blockle_flash_reader *reader_out)
{
    static uint8_t scratch[SCRATCH_LEN];
    blockle_flash_reader reader;
    blockle_flash_reader_init(&reader, message, message_len, page_size);

    blockle_boot_image image = {
        .public_key = public_key,
        .public_key_len = public_key_len,
        .signature = signature,
        .signature_len = signature_len,
        .read = blockle_flash_read,
        .read_context = &reader,
        .scratch = scratch,
        .scratch_len = scratch_len,
    };

    int status = blockle_verify_boot_image(&image);
    if (reader_out != NULL) {
        *reader_out = reader;
    }
    return status;
}

int main(void)
{
    printf("BlockleOS verified-boot example\n");
    printf("  pqverify ABI                  library %u, header %u\n",
           pqverify_abi_version(), PQVERIFY_ABI_VERSION);
    if (pqverify_abi_version() != PQVERIFY_ABI_VERSION) {
        printf("  ABI MISMATCH: the header and the archive disagree\n");
        failures++;
    }
    printf("  ML-DSA compiled in            %s\n",
           pqverify_has_mldsa() ? "yes" : "no (LMS only)");
    printf("  minimum scratch               %zu bytes\n", pqverify_stream_scratch_min());
    printf("  self-test                     %s\n", pqverify_strerror(pqverify_selftest()));
    printf("\n  vector: RFC 8554 Appendix F Test Case 1 "
           "(2-level HSS, %u-byte image)\n\n", RFC8554_TC1_MESSAGE_LEN);

    /* The official vector must verify, and the reader must really have run. */
    blockle_flash_reader reader;
    expect("official RFC 8554 vector, 64-byte pages",
           run(RFC8554_TC1_PUBLIC_KEY, RFC8554_TC1_PUBLIC_KEY_LEN,
               RFC8554_TC1_MESSAGE, RFC8554_TC1_MESSAGE_LEN,
               RFC8554_TC1_SIGNATURE, RFC8554_TC1_SIGNATURE_LEN,
               64, SCRATCH_LEN, &reader),
           PQV_OK);
    printf("      image read in %lu chunks, %zu bytes total\n",
           reader.reads, reader.bytes_read);
    if (reader.bytes_read != RFC8554_TC1_MESSAGE_LEN) {
        printf("      FAIL: the whole image was not read\n");
        failures++;
    }

    /*
     * Chunking must not change the answer. A driver whose pages are 1, 7 or 256
     * bytes has to get the same verdict, or the verifier is sensitive to
     * something that is not the data.
     */
    static const size_t pages[] = {1, 2, 7, 31, 32, 63, 64, 161, 162, 163, 4096};
    int chunking_stable = 1;
    for (size_t i = 0; i < sizeof pages / sizeof pages[0]; i++) {
        int status = run(RFC8554_TC1_PUBLIC_KEY, RFC8554_TC1_PUBLIC_KEY_LEN,
                         RFC8554_TC1_MESSAGE, RFC8554_TC1_MESSAGE_LEN,
                         RFC8554_TC1_SIGNATURE, RFC8554_TC1_SIGNATURE_LEN,
                         pages[i], SCRATCH_LEN, NULL);
        if (status != PQV_OK) {
            printf("      FAIL: page size %zu gave %s\n", pages[i],
                   pqverify_strerror(status));
            chunking_stable = 0;
        }
    }
    expect("same verdict at 11 different page sizes", chunking_stable ? PQV_OK : -1,
           PQV_OK);

    /* One flipped bit anywhere in the image must be rejected. */
    static uint8_t tampered[RFC8554_TC1_MESSAGE_LEN];
    memcpy(tampered, RFC8554_TC1_MESSAGE, sizeof tampered);
    tampered[sizeof tampered / 2] ^= 0x01;
    expect("one flipped bit in the image",
           run(RFC8554_TC1_PUBLIC_KEY, RFC8554_TC1_PUBLIC_KEY_LEN,
               tampered, sizeof tampered,
               RFC8554_TC1_SIGNATURE, RFC8554_TC1_SIGNATURE_LEN,
               64, SCRATCH_LEN, NULL),
           PQV_INVALID_SIGNATURE);

    /* A flipped bit in the signature, likewise. */
    static uint8_t bad_sig[RFC8554_TC1_SIGNATURE_LEN];
    memcpy(bad_sig, RFC8554_TC1_SIGNATURE, sizeof bad_sig);
    bad_sig[sizeof bad_sig - 1] ^= 0x80;
    expect("one flipped bit in the signature",
           run(RFC8554_TC1_PUBLIC_KEY, RFC8554_TC1_PUBLIC_KEY_LEN,
               RFC8554_TC1_MESSAGE, RFC8554_TC1_MESSAGE_LEN,
               bad_sig, sizeof bad_sig,
               64, SCRATCH_LEN, NULL),
           PQV_INVALID_SIGNATURE);

    /*
     * A wrong trust anchor. Flipping a bit in the key's root hash is the
     * "someone swapped the public key" case, and it must fail — if it passed,
     * the key would not be what authorises the image.
     */
    static uint8_t bad_key[RFC8554_TC1_PUBLIC_KEY_LEN];
    memcpy(bad_key, RFC8554_TC1_PUBLIC_KEY, sizeof bad_key);
    bad_key[sizeof bad_key - 1] ^= 0x01;
    expect("wrong trust anchor (root hash altered)",
           run(bad_key, sizeof bad_key,
               RFC8554_TC1_MESSAGE, RFC8554_TC1_MESSAGE_LEN,
               RFC8554_TC1_SIGNATURE, RFC8554_TC1_SIGNATURE_LEN,
               64, SCRATCH_LEN, NULL),
           PQV_INVALID_SIGNATURE);

    /* A truncated signature is caught by the length check, before any hashing. */
    expect("truncated signature",
           run(RFC8554_TC1_PUBLIC_KEY, RFC8554_TC1_PUBLIC_KEY_LEN,
               RFC8554_TC1_MESSAGE, RFC8554_TC1_MESSAGE_LEN,
               RFC8554_TC1_SIGNATURE, RFC8554_TC1_SIGNATURE_LEN - 1,
               64, SCRATCH_LEN, NULL),
           PQV_BAD_ENCODING);

    /* A scratch buffer under the minimum is refused rather than worked around. */
    expect("scratch buffer below the minimum",
           run(RFC8554_TC1_PUBLIC_KEY, RFC8554_TC1_PUBLIC_KEY_LEN,
               RFC8554_TC1_MESSAGE, RFC8554_TC1_MESSAGE_LEN,
               RFC8554_TC1_SIGNATURE, RFC8554_TC1_SIGNATURE_LEN,
               64, PQV_STREAM_SCRATCH_MIN - 1, NULL),
           PQV_BUFFER_TOO_SMALL);

    /* The documented minimum must actually work. */
    expect("scratch buffer at exactly the minimum",
           run(RFC8554_TC1_PUBLIC_KEY, RFC8554_TC1_PUBLIC_KEY_LEN,
               RFC8554_TC1_MESSAGE, RFC8554_TC1_MESSAGE_LEN,
               RFC8554_TC1_SIGNATURE, RFC8554_TC1_SIGNATURE_LEN,
               64, PQV_STREAM_SCRATCH_MIN, NULL),
           PQV_OK);

    /*
     * ML-DSA. On a build without the feature this must report "not compiled in"
     * and not "invalid", so an operator can tell a configuration problem from a
     * rejected image.
     */
    {
        static const uint8_t zero_key[PQV_MLDSA44_PUBLIC_KEY_LEN] = {0};
        static const uint8_t zero_sig[PQV_MLDSA44_SIGNATURE_LEN] = {0};
        int want = pqverify_has_mldsa() ? PQV_INVALID_SIGNATURE : PQV_NOT_COMPILED_IN;
        expect("ML-DSA-44 entry point reports its state",
               pqverify_mldsa44_verify(zero_key, sizeof zero_key,
                                       (const uint8_t *)"x", 1,
                                       zero_sig, sizeof zero_sig),
               want);
    }

    printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "PASSED", failures,
           failures == 1 ? "" : "s");
    return failures != 0;
}
