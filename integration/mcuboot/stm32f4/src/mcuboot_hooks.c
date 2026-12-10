/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * The STM32F405 platform hooks MCUboot calls, wired onto integration/rot. This
 * is the thin file MCUboot/MCUBOOT.md describes: implement the three security-
 * counter functions and the hardware-key-hash function by calling the brot_*
 * ones, which read the OTP through the port in rot_otp_port.c.
 *
 * WHERE THE VERIFIER FITS. MCUboot does the signature check itself, inside
 * bootutil_img_validate(), through integration/mcuboot/src/image_lms.c ->
 * pqverify_hss_verify (the default XIP one-shot over the slot at
 * 0x0802_0000). This file supplies the two things a correct verified boot
 * needs AROUND that check:
 *
 *   anti-rollback   boot_nv_security_counter_{init,get,update}  -> brot_counter_*
 *   key in hardware boot_retrieve_public_key_hash (MCUBOOT_HW_KEY) -> brot_slot_get
 *
 * So the decision an attacker must beat is not one signature check but: the
 * root key hashes to the OTP anchor, the image's protected counter is >= the
 * device's, AND the signature verifies. (The all-in-one brot_authorize_boot()
 * is the crates/boot path for a custom bootloader; MCUboot keeps the three
 * interfaces separate, and this file respects that split.)
 *
 * SIGNATURES MOVE. MCUboot's security_cnt.h / sign_key.h return and parameter
 * types differ across releases and vendor forks. The shapes below match recent
 * upstream (fih_ret / fih_int). CONFIRM them against your checkout's headers
 * before building -- MCUBOOT.md says the same, and means it.
 *
 * NEEDS SILICON: the counter's anti-rollback property is only as real as the
 * OTP's irreversibility, which QEMU does not model. See rot_otp_port.c.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* MCUboot headers (from the checkout `make apply` produced). */
#include "bootutil/fault_injection_hardening.h"
#include "bootutil/security_cnt.h"
#include "bootutil/sign_key.h"

#include "blockle_rot.h"
#include "stm32f4_rot.h"

/* Image 0's security counter uses key slot 0 as its root anchor on this board.
 * A product with a rotated key provisions slot 1 and tries both; a single-key
 * device uses slot 0 only. */
#define STM32F4_ROT_BOOT_SLOT 0u

/* Cached across the boot: the device descriptor and the policy flags read from
 * the OTP header by boot_nv_security_counter_init(). A bootloader is single-
 * threaded, so a file-static cache is safe and avoids re-reading the header on
 * every counter query. */
static struct brot_device s_dev;
static uint32_t s_policy;
static int s_ready;

/*
 * boot_nv_security_counter_init(). Maps onto brot_check_abi_version +
 * brot_validate_header: there is no counter state to set up, only the ABI and
 * header to validate before anything trusts the OTP.
 */
fih_ret boot_nv_security_counter_init(void)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    s_ready = 0;
    s_policy = 0u;

    if (brot_check_abi_version(BROT_ABI_VERSION) != BROT_OK) {
        FIH_RET(fih_rc);
    }

    stm32f4_rot_device(&s_dev);

    if (brot_validate_header(&s_dev, NULL, NULL, &s_policy) != BROT_OK) {
        FIH_RET(fih_rc);
    }

    s_ready = 1;
    FIH_SET(fih_rc, FIH_SUCCESS);
    FIH_RET(fih_rc);
}

/*
 * boot_nv_security_counter_get(). The read half: brot_counter_get, with its
 * reading narrowed to MCUboot's fih_int.
 *
 * A damaged or disagreeing OTP read comes back from brot as a non-OK status (a
 * BROT_FAULT among them); all of them map to FIH_FAILURE here, but the brot
 * status is the thing worth logging distinctly -- "the OTP read path disagreed
 * with itself" and "the image is old" want different operator responses.
 */
fih_ret boot_nv_security_counter_get(uint32_t image_index, fih_int *security_cnt)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    struct brot_counter_reading reading;

    if (!s_ready || security_cnt == NULL) {
        FIH_RET(fih_rc);
    }

    if (brot_counter_get(&s_dev, image_index, s_policy, NULL, NULL, &reading) != BROT_OK) {
        FIH_RET(fih_rc);
    }

    *security_cnt = fih_int_encode(reading.value);
    FIH_SET(fih_rc, FIH_SUCCESS);
    FIH_RET(fih_rc);
}

/*
 * boot_nv_security_counter_update(). The write half: brot_counter_update.
 *
 * DO NOT expect the bootloader to call this. Raising the floor before an image
 * has proven itself bricks the device on a bad update (brot's own warning). On
 * this board the bootloader's OTP device has program == NULL, so a call here
 * returns an error by construction. The confirm-and-advance belongs in the
 * application, built with STM32F4_ROT_PROVISIONING against the write device.
 */
int32_t boot_nv_security_counter_update(uint32_t image_index, uint32_t img_security_cnt)
{
    if (!s_ready) {
        return -1;
    }
    /* s_dev.ops->program is NULL in the bootloader, so brot_counter_update
     * returns BROT_INCOMPLETE_OPS -- the correct "a bootloader cannot burn a
     * fuse" answer. Returns 0 on success, negative otherwise. */
    return (brot_counter_update(&s_dev, image_index, s_policy, img_security_cnt) == BROT_OK)
               ? 0
               : -1;
}

#if defined(MCUBOOT_HW_KEY)
/*
 * boot_retrieve_public_key_hash(): the MCUBOOT_HW_KEY hook. The image carries
 * its public key in a TLV and MCUboot checks that key's hash against the one
 * this returns from OTP.
 *
 * DIGEST CONVENTION -- DECIDE BEFORE PROVISIONING THE FIRST PART (MCUBOOT.md):
 * brot's anchor digest is domain-separated and bound to the slot index, scheme
 * and key length, which is the stronger binding but is NOT a plain SHA-256 of
 * the key bytes, so MCUboot's own hashing of the key TLV will not match it.
 * Two honest options:
 *   (a) provision the slot with a plain SHA-256 of the key bytes (what this
 *       function returns, unchanged); MCUboot's compare then works as-is, at
 *       the cost of the slot/scheme binding. Fine for one slot, one scheme.
 *   (b) provision brot_anchor_digest and verify on OUR side with
 *       brot_verify_root_key(), using this hook only for slot state. Stronger,
 *       but needs the compare moved out of MCUboot.
 * This board ships option (a): the factory tool hashes the key and passes the
 * 32 bytes to brot_provision_slot (which does not care where they came from).
 */
int boot_retrieve_public_key_hash(uint8_t image_index, uint8_t *public_key_hash,
                                  size_t *key_hash_size)
{
    struct brot_slot_info slot;
    (void)image_index;

    if (public_key_hash == NULL || key_hash_size == NULL) {
        return -1;
    }
    if (!s_ready) {
        return -1;
    }
    if (*key_hash_size < BROT_DIGEST_LEN) {
        return -1;
    }

    if (brot_slot_get(&s_dev, STM32F4_ROT_BOOT_SLOT, NULL, NULL, &slot) != BROT_OK) {
        return -1;
    }
    if (slot.state != BROT_SLOT_ACTIVE) { /* empty, revoked, or malformed */
        return -1;
    }

    memcpy(public_key_hash, slot.digest, BROT_DIGEST_LEN);
    *key_hash_size = BROT_DIGEST_LEN;
    return 0;
}
#endif /* MCUBOOT_HW_KEY */
