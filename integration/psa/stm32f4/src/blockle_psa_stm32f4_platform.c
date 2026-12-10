/*
 * blockle_psa_stm32f4_platform.c — weak default platform hooks for the
 * STM32F405 verified-boot/attestation shim.
 *
 * Every hook here is a WEAK definition that returns
 * BPA_ERROR_PLATFORM_UNIMPLEMENTED (or BPA_ERROR_NO_HASH for the optional hash
 * hook). That is deliberate: a board port that forgets to implement one fails
 * loudly at boot instead of silently trusting an uninitialised buffer. A
 * silicon port and a host test each supply STRONG definitions that override
 * these.
 *
 * WHY WEAK STUBS AND NOT REAL READS. On the real STM32F405 every one of these
 * reads is a memory-mapped load — the flash key blob, the OTP anchor, the
 * option bytes are all addressable (XIP), so a real hook is a pointer return,
 * not a copy. But the exact linker placement of the trust root and the OTP
 * provisioning are Phase-2/3 work items that do not exist yet (no per-part
 * linker script is in the tree). Rather than hard-code a guess at an address
 * that has never been booted, the production read bodies live in the vendor's
 * port, and this file documents, in each stub, the datasheet address the real
 * body loads from. When the Phase-2 linker script lands, a strong
 * implementation of these moves in beside it.
 *
 * The one concrete thing this layer CAN offer without that script is the set
 * of STM32F405 addresses themselves, which are the BPA_STM32F405_* constants in
 * the header. A reference strong implementation that simply reads those
 * addresses lives in blockle_psa_stm32f4_xip.c (a SEPARATE translation unit, so
 * that its strong definitions override these weak ones at link time rather than
 * colliding in one file), compiled only with -DBPA_STM32F4_XIP_DEFAULTS, for a
 * bring-up build that has provisioned the part per the documented layout. It is
 * OFF by default because it dereferences addresses that are meaningless on a
 * host and unconfirmed on silicon.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include "blockle_psa_attest_stm32f4.h"

/* Portable "weak" attribute for GCC/Clang (the ARM bare-metal toolchain and
 * the host compilers this directory uses). */
#if defined(__GNUC__) || defined(__clang__)
#define BPA_WEAK __attribute__((weak))
#else
#define BPA_WEAK
#endif

/* ------------------------------------------------------------------------- */
/* Weak defaults — a port overrides each with a strong definition            */
/* ------------------------------------------------------------------------- */

/*
 * The HSS public key blob in the write-protected flash sector (sector 0,
 * 16 KiB, at BPA_STM32F405_STUB_SECTOR_BASE). Real body:
 *     *key = (const uint8_t *)&__trust_root_start;   // placed by linker script
 *     *key_len = BPA_HSS_PUBLIC_KEY_LEN;
 *     return PSA_SUCCESS;
 */
BPA_WEAK bpa_status_t bpa_plat_trust_root_key(const uint8_t **key, size_t *key_len)
{
    (void)key;
    (void)key_len;
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

/*
 * The OTP anchor at BPA_STM32F405_OTP_BASE (0x1FFF7800). Real body returns a
 * pointer into the memory-mapped OTP area and the kind the part was
 * provisioned with (full 60-byte key copy, or 32-byte SHA-256 digest).
 */
BPA_WEAK bpa_status_t bpa_plat_otp_anchor(bpa_anchor_kind_t *kind,
                                          const uint8_t **anchor, size_t *anchor_len)
{
    (void)kind;
    (void)anchor;
    (void)anchor_len;
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

/*
 * The image slot at BPA_STM32F405_IMAGE_SLOT_BASE (0x08020000) and its detached
 * signature. Real body derives image_len and the signature offset from the
 * image header the build tool wrote into the slot.
 */
BPA_WEAK bpa_status_t bpa_plat_image_slot(bpa_image_slot_t *slot)
{
    (void)slot;
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

/*
 * PSA security lifecycle from the option bytes at BPA_STM32F405_OPTION_BYTES.
 * RDP level 0 -> a debug/test state, RDP level 2 -> SECURED, and so on. Default
 * to UNKNOWN until a port maps the part's option bytes to the PSA states.
 */
BPA_WEAK bpa_status_t bpa_plat_lifecycle(bpa_lifecycle_t *out)
{
    if (out != NULL) {
        *out = BPA_LIFECYCLE_UNKNOWN;
    }
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

/*
 * Anti-rollback counter. NOT enforced by this shim — reported into the claim
 * set only. Enforcement is integration/rot's brot_* path, which owns the
 * monotonic OTP counter.
 */
BPA_WEAK bpa_status_t bpa_plat_security_counter(uint32_t *out)
{
    if (out != NULL) {
        *out = 0u;
    }
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

BPA_WEAK bpa_status_t bpa_plat_implementation_id(uint8_t out[BPA_IMPL_ID_LEN])
{
    (void)out;
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

BPA_WEAK bpa_status_t bpa_plat_boot_seed(uint8_t out[BPA_BOOT_SEED_LEN])
{
    (void)out;
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

BPA_WEAK bpa_status_t bpa_plat_instance_id(uint8_t out[BPA_INSTANCE_ID_LEN])
{
    (void)out;
    return BPA_ERROR_PLATFORM_UNIMPLEMENTED;
}

/*
 * Optional SHA-256. On a part whose PSA implementation has a hash accelerator
 * this should route to psa_hash_compute(PSA_ALG_SHA_256, ...) — the reason
 * this shim sits on the PSA API at all. The weak default reports "no hash":
 * full-key anchor mode still works, and the measurement claim is honestly left
 * as BPA_MEASUREMENT_NONE.
 */
BPA_WEAK bpa_status_t bpa_plat_sha256(const uint8_t *data, size_t len,
                                      uint8_t out[BPA_DIGEST_LEN])
{
    (void)data;
    (void)len;
    (void)out;
    return BPA_ERROR_NO_HASH;
}
