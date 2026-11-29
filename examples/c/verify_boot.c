/*
 * verify_boot.c — the verified-boot check from verify_boot.h.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include "verify_boot.h"

#include "pqverify.h"

/*
 * A small portable memcpy, so this translation unit needs no libc at all.
 *
 * Not an optimisation and not a flourish: a bootloader that has not yet set up
 * the C runtime may not have a usable memcpy, and on some parts the libc one is
 * in a region that is not mapped until later. Eight lines here removes the
 * question. Replace it with your platform's DMA-backed copy if you have one.
 */
static void copy_bytes(uint8_t *dst, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

void blockle_flash_reader_init(blockle_flash_reader *reader,
                               const uint8_t *base,
                               size_t length,
                               size_t page_size)
{
    reader->base = base;
    reader->length = length;
    reader->offset = 0;
    reader->page_size = (page_size == 0) ? 1 : page_size;
    reader->reads = 0;
    reader->bytes_read = 0;
}

int blockle_flash_read(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    blockle_flash_reader *reader = (blockle_flash_reader *)context;

    size_t remaining = reader->length - reader->offset;
    if (remaining == 0) {
        /* End of image. The library stops here; it does not keep asking. */
        *out_len = 0;
        return 0;
    }

    /*
     * Three limits, and the smallest wins: what the caller's buffer holds, what
     * is left in the image, and how far it is to the next page boundary. The
     * third is the interesting one — it is why the library had to accept a
     * chunk shorter than the buffer without treating it as end-of-image.
     */
    size_t to_page_end = reader->page_size - (reader->offset % reader->page_size);
    size_t take = dst_cap;
    if (remaining < take) {
        take = remaining;
    }
    if (to_page_end < take) {
        take = to_page_end;
    }

    copy_bytes(dst, reader->base + reader->offset, take);
    reader->offset += take;
    reader->reads += 1;
    reader->bytes_read += take;

    *out_len = take;
    return 0;
}

int blockle_verify_boot_image(const blockle_boot_image *image)
{
    if (image == NULL) {
        return PQV_NULL_POINTER;
    }

    /*
     * Step 1: agree with the library about the ABI.
     *
     * The library needs no initialisation and this call does nothing but check
     * numbers. It is here because the failure it catches — a header from one
     * version compiled against an archive from another — otherwise shows up as
     * arguments landing in the wrong registers, and a verifier that reads the
     * signature pointer as a length is a verifier that might return PQV_OK for
     * the wrong reason.
     */
    pqv_init_params init = {
        .abi_version = PQVERIFY_ABI_VERSION,
        .flags = 0,
    };
    int status = pqverify_init(&init);
    if (status != PQV_OK) {
        return status;
    }

    /*
     * Step 2: check the signature length against the key before reading the
     * image.
     *
     * An LMS signature has exactly one valid length under a given key, so this
     * is a real check and not a sanity nicety: it rejects a truncated or padded
     * download on a length comparison, without hashing the image at all. Note the
     * offset of 4 — the HSS public key carries a uint32 level count in front of
     * the LMS key, and this query wants the LMS key.
     */
    if (image->public_key_len < 4u + PQV_LMS_PUBLIC_KEY_LEN) {
        return PQV_BAD_ENCODING;
    }
    size_t expected_signature_len = 0;
    status = pqverify_lms_signature_len(image->public_key + 4,
                                        PQV_LMS_PUBLIC_KEY_LEN,
                                        &expected_signature_len);
    if (status != PQV_OK) {
        return status;
    }

    /*
     * One level of HSS means the signature is exactly one LMS signature. Deeper
     * keys add an authenticated public key and a signature per extra level, so
     * the total is larger and is not worth re-deriving here — the library
     * checks it exactly either way. The point of the check below is to reject
     * the common, cheap-to-detect failure before doing any work.
     */
    uint32_t levels = 0;
    status = pqverify_hss_levels(image->public_key, image->public_key_len, &levels);
    if (status != PQV_OK) {
        return status;
    }
    if (levels == 1u && image->signature_len != expected_signature_len) {
        return PQV_BAD_ENCODING;
    }
    if (image->signature_len < expected_signature_len) {
        return PQV_BAD_ENCODING;
    }

    /*
     * Step 3: verify, streaming the image through the caller's buffer.
     *
     * The image is hashed exactly once, in order, however deep the key is: only
     * the bottom HSS tree signs the message. Nothing is buffered beyond
     * `scratch`, so peak RAM here is `scratch_len` plus the verifier's stack.
     */
    return pqverify_hss_verify_streaming(image->public_key,
                                         image->public_key_len,
                                         image->read,
                                         image->read_context,
                                         image->scratch,
                                         image->scratch_len,
                                         image->signature,
                                         image->signature_len);
}
