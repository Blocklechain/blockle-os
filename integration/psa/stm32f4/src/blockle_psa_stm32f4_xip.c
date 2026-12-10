/*
 * blockle_psa_stm32f4_xip.c — reference strong platform hooks that read the
 * documented STM32F405 memory-mapped (XIP) addresses directly.
 *
 * A SEPARATE translation unit from blockle_psa_stm32f4_platform.c on purpose:
 * these are STRONG definitions of three hooks that file defines WEAKLY, so the
 * linker picks these when this object is in the link and falls back to the weak
 * "fail loudly" stubs when it is not. Two definitions of one symbol in a single
 * file would be a redefinition error; across two files, strong overrides weak.
 *
 * It is guarded by BPA_STM32F4_XIP_DEFAULTS so that building it WITHOUT the
 * flag yields an empty object (harmless to link), and building it WITH the flag
 * pulls in the reference reads. Off by default because it dereferences
 * addresses that do not exist on a host and are "confirm on first boot" on
 * silicon — no image has been booted on this part yet.
 *
 * The on-flash layout these assume is a PROPOSAL (see README.md), to be fixed
 * by the Phase-2 linker script and the provisioning step, not a committed
 * format:
 *   - the 60-byte HSS trust-root key near the top of the write-protected stub
 *     sector (sector 0, 16 KiB);
 *   - a 60-byte full-key anchor copy at the base of the OTP area (0x1FFF7800);
 *   - an image slot at 0x08020000 whose first 4 bytes are a big-endian image
 *     length, then the image, then a 4-byte big-endian signature length, then
 *     the detached HSS signature.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include "blockle_psa_attest_stm32f4.h"

#ifdef BPA_STM32F4_XIP_DEFAULTS

/* Offset of the HSS key within the write-protected stub sector (proposal). */
#ifndef BPA_STM32F4_TRUST_ROOT_OFFSET
#define BPA_STM32F4_TRUST_ROOT_OFFSET 0x3F00u  /* last 256 B of the 16 KiB sector */
#endif

bpa_status_t bpa_plat_trust_root_key(const uint8_t **key, size_t *key_len)
{
    if (key == NULL || key_len == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *key = (const uint8_t *)(BPA_STM32F405_STUB_SECTOR_BASE + BPA_STM32F4_TRUST_ROOT_OFFSET);
    *key_len = BPA_HSS_PUBLIC_KEY_LEN;
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_otp_anchor(bpa_anchor_kind_t *kind,
                                 const uint8_t **anchor, size_t *anchor_len)
{
    if (kind == NULL || anchor == NULL || anchor_len == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *kind = BPA_ANCHOR_FULL_KEY;
    *anchor = (const uint8_t *)BPA_STM32F405_OTP_BASE;
    *anchor_len = BPA_HSS_PUBLIC_KEY_LEN;
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_image_slot(bpa_image_slot_t *slot)
{
    const uint8_t *base = (const uint8_t *)BPA_STM32F405_IMAGE_SLOT_BASE;
    uint32_t image_len;

    if (slot == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* First 4 bytes: big-endian image length (proposal). */
    image_len = ((uint32_t)base[0] << 24) | ((uint32_t)base[1] << 16) |
                ((uint32_t)base[2] << 8)  | (uint32_t)base[3];

    slot->image = base + 4;
    slot->image_len = (size_t)image_len;
    /* Detached HSS signature follows the image, length-prefixed. For HSS the
     * whole-signature length is not recoverable from a single probe, so a
     * provisioned slot stores it; this reference uses a 4-byte big-endian word
     * just past the image. */
    {
        const uint8_t *p = slot->image + slot->image_len;
        uint32_t sig_len = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
        slot->signature = p + 4;
        slot->signature_len = (size_t)sig_len;
    }
    return PSA_SUCCESS;
}

#else

/* Keep the translation unit non-empty when the flag is off, so a toolchain
 * that warns on an empty object (or -pedantic on a stray semicolon) stays
 * quiet. A file-scope declaration, not a definition. */
extern int blockle_psa_stm32f4_xip_disabled;

#endif /* BPA_STM32F4_XIP_DEFAULTS */
