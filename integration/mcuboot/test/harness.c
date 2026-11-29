/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * Host harness for MCUboot's LMS image validation.
 *
 * It calls the real, unmodified-except-by-the-patch bootutil_img_validate()
 * on a real imgtool-format image, with a flash port that cannot be
 * memory-mapped, and reports:
 *
 *   - the verdict, as fih_ret
 *   - how many bytes the verifier pulled out of flash, and the largest single
 *     read, which is where the "streaming, not buffering" claim is checked
 *
 * It then runs a set of negative cases: each must be rejected. A harness that
 * only shows a good image passing shows nothing -- `return FIH_SUCCESS` would
 * pass it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <flash_map_backend/flash_map_backend.h>

#include "bootutil/bootutil.h"
#include "bootutil/fault_injection_hardening.h"
#include "bootutil/image.h"
#include "bootutil_priv.h"

#include "csupport/harness_flash.h"
#include "csupport/harness_sha256.h"

#define SLOT_SIZE 0x20000u

/* The buffer bootutil_img_validate() uses for hashing, and -- on the streamed
 * Pure path -- as the verifier's chunk buffer. Sized from the command line so
 * the chunking can be varied; MCUboot's own Zephyr port uses 1024 or the
 * slot's write-block size.
 */
static uint8_t tmp_buf[4096];

/* Locate a TLV by type, using MCUboot's own iterator rather than arithmetic
 * on the header, so the harness cannot drift from the layout the bootloader
 * actually walks.
 */
static int find_tlv(const struct image_header *hdr, const struct flash_area *fap,
                    uint16_t type, uint32_t *off, uint16_t *len)
{
    struct image_tlv_iter it;

    if (bootutil_tlv_iter_begin(&it, hdr, fap, type, false) != 0) {
        return -1;
    }
    if (bootutil_tlv_iter_next(&it, off, len, NULL) != 0) {
        return -1;
    }
    return 0;
}

struct read_stats {
    unsigned long total_bytes;
    unsigned long total_calls;
    unsigned long region_bytes;
    unsigned long region_calls;
    unsigned long region_max;
};

static int run_one(const char *label, const char *path, uint32_t tmp_sz,
                   int expect_ok, struct read_stats *stats)
{
    const struct flash_area *fap = NULL;
    struct image_header hdr;
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    int rc;
    int ok;

    if (harness_flash_load(path, SLOT_SIZE) != 0) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s cannot load %s\n", label, path);
        return 1;
    }

    if (flash_area_open(1, &fap) != 0) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s flash_area_open\n", label);
        return 1;
    }

    rc = flash_area_read(fap, 0, &hdr, sizeof(hdr));
    if (rc != 0) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s header read\n", label);
        return 1;
    }
    /* Reads below this offset are the signed region; above it, the TLV area. */
    harness_flash_set_region((uint32_t)hdr.ih_hdr_size + hdr.ih_img_size +
                             hdr.ih_protect_tlv_size);
    harness_flash_reset_counters();

    if (hdr.ih_magic != IMAGE_MAGIC) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s bad image magic 0x%08x\n", label,
                (unsigned)hdr.ih_magic);
        return 1;
    }

    FIH_CALL(bootutil_img_validate, fih_rc, NULL, &hdr, fap, tmp_buf, tmp_sz,
             NULL, 0, NULL);

    ok = FIH_EQ(fih_rc, FIH_SUCCESS) ? 1 : 0;

    if (stats != NULL) {
        stats->total_bytes = harness_flash_bytes_read;
        stats->total_calls = harness_flash_read_calls;
        stats->region_bytes = harness_flash_region_bytes;
        stats->region_calls = harness_flash_region_calls;
        stats->region_max = harness_flash_region_max;
    }

    if (ok != expect_ok) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s expected %s, got %s\n", label,
                expect_ok ? "accept" : "reject", ok ? "accept" : "reject");
        return 1;
    }

    printf("  ok   %-34s %s\n", label, ok ? "accepted" : "rejected");
    return 0;
}

/* Reject case: corrupt one byte at a given offset and re-validate. */
static int run_corrupt(const char *label, const char *path, uint32_t tmp_sz,
                       uint32_t off)
{
    const struct flash_area *fap = NULL;
    struct image_header hdr;
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    uint8_t orig;

    if (harness_flash_load(path, SLOT_SIZE) != 0) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s cannot load %s\n", label, path);
        return 1;
    }
    if (flash_area_open(1, &fap) != 0 ||
        flash_area_read(fap, 0, &hdr, sizeof(hdr)) != 0) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s setup\n", label);
        return 1;
    }
    harness_flash_set_region((uint32_t)hdr.ih_hdr_size + hdr.ih_img_size +
                             hdr.ih_protect_tlv_size);
    if (harness_flash_peek(off, &orig) != 0 ||
        harness_flash_poke(off, (uint8_t)(orig ^ 0x01)) != 0) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s cannot corrupt offset %u\n", label,
                (unsigned)off);
        return 1;
    }
    harness_flash_reset_counters();

    FIH_CALL(bootutil_img_validate, fih_rc, NULL, &hdr, fap, tmp_buf, tmp_sz,
             NULL, 0, NULL);

    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        fflush(stdout);
        fprintf(stderr, "FAIL %-34s accepted a corrupt image (offset %u)\n",
                label, (unsigned)off);
        return 1;
    }

    printf("  ok   %-34s rejected (bit flipped at offset %u)\n", label,
           (unsigned)off);
    return 0;
}

int main(int argc, char **argv)
{
    const char *good;
    const char *wrong_key;
    struct read_stats stats = {0, 0, 0, 0, 0};
    unsigned long signed_region;
    uint32_t tmp_sz = sizeof(tmp_buf);
    int failures = 0;

    if (argc < 3 || argc > 4) {
        fprintf(stderr,
                "usage: %s <good.bin> <wrong-key.bin> [tmp_buf_size]\n",
                argv[0]);
        return 2;
    }
    good = argv[1];
    wrong_key = argv[2];
    if (argc == 4) {
        long v = strtol(argv[3], NULL, 0);
        if (v < 32 || (unsigned long)v > sizeof(tmp_buf)) {
            fprintf(stderr, "tmp_buf_size must be 32..%zu\n", sizeof(tmp_buf));
            return 2;
        }
        tmp_sz = (uint32_t)v;
    }

    if (harness_sha256_selftest() != 0) {
        fflush(stdout);
        fprintf(stderr, "FAIL harness SHA-256 does not match FIPS 180-4\n");
        return 1;
    }
    printf("  ok   harness SHA-256                 matches FIPS 180-4\n");

    failures += run_one("valid image", good, tmp_sz, 1, &stats);
    failures += run_one("image signed with another key", wrong_key, tmp_sz, 0,
                        NULL);

    /* Offset 64 is inside the firmware body for every image this harness
     * builds. The signature offsets below come from MCUboot's own TLV
     * iterator, not from arithmetic here.
     */
    failures += run_corrupt("one flipped bit in the payload", good, tmp_sz, 64);

    {
        const struct flash_area *fap = NULL;
        struct image_header hdr;
        uint32_t sig_off = 0;
        uint16_t sig_len = 0;

        if (harness_flash_load(good, SLOT_SIZE) == 0 &&
            flash_area_open(1, &fap) == 0 &&
            flash_area_read(fap, 0, &hdr, sizeof(hdr)) == 0 &&
            find_tlv(&hdr, fap, IMAGE_TLV_LMS, &sig_off, &sig_len) == 0) {
            printf("  ok   LMS signature TLV (0x26)          %u bytes at offset %u\n",
                   (unsigned)sig_len, (unsigned)sig_off);
            /* The Merkle path is at the end of the signature; the one-time
             * part at the start. Flip a bit in each.
             */
            failures += run_corrupt("flipped bit in the LM-OTS part", good,
                                    tmp_sz, sig_off + 8);
            failures += run_corrupt("flipped bit in the Merkle path", good,
                                    tmp_sz, sig_off + sig_len - 8);
            failures += run_corrupt("flipped bit in the key hash TLV", good,
                                    tmp_sz, sig_off - 8);
        } else {
            fflush(stdout);
        fprintf(stderr, "FAIL could not locate the LMS signature TLV\n");
            failures++;
        }
    }

    /* The measurement the streamed path exists to support. */
    if (harness_flash_load(good, SLOT_SIZE) == 0) {
        const struct flash_area *fap = NULL;
        struct image_header hdr;

        if (flash_area_open(1, &fap) == 0 &&
            flash_area_read(fap, 0, &hdr, sizeof(hdr)) == 0) {
            signed_region = (unsigned long)hdr.ih_hdr_size + hdr.ih_img_size +
                            hdr.ih_protect_tlv_size;
            printf("\n  measured, this run:\n");
            printf("    signed region                   %lu bytes\n",
                   signed_region);
            printf("    read from it during verify      %lu bytes"
                   " in %lu reads\n", stats.region_bytes, stats.region_calls);
            printf("    largest read of it              %lu bytes"
                   " (tmp_buf is %u)\n", stats.region_max, (unsigned)tmp_sz);
            printf("    whole-image flash traffic       %lu bytes"
                   " in %lu reads (region + TLV area)\n",
                   stats.total_bytes, stats.total_calls);
            if (stats.region_bytes != signed_region) {
                fflush(stdout);
                fprintf(stderr,
                        "FAIL signed region read %lu times over\n",
                        stats.region_bytes / (signed_region ? signed_region : 1));
                failures++;
            }
            if (stats.region_max > tmp_sz) {
                fflush(stdout);
                fprintf(stderr,
                        "FAIL a read of the signed region exceeded tmp_buf\n");
                failures++;
            }
        }
    }

    printf("\n%s\n", failures == 0 ? "all cases behaved as required"
                                   : "FAILURES PRESENT");
    return failures == 0 ? 0 : 1;
}
