/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * STM32F405RGT6 OTP WRITE side: the program and lock halves of brot_otp_ops,
 * for a FACTORY PROVISIONING tool -- not for a bootloader.
 *
 * Compiled only when STM32F4_ROT_PROVISIONING is defined, so there is no path
 * by which a bootloader links a function that can burn a fuse. The read-only
 * device in rot_otp_port.c is what a shipped image uses.
 *
 * What a provisioning run does, through integration/rot (see rot's README /
 * PORTING.md): brot_provision_header, brot_provision_slot (the root-key anchor
 * digest), brot_lock_slot, then read back. The bytes land in the OTP area at
 * STM32F4_OTP_BASE and, once the covering lock bytes are programmed, cannot be
 * changed -- which is the whole point, and the one property QEMU cannot model.
 *
 * NEEDS SILICON: fuse irreversibility and lock-byte one-way behaviour are not
 * modeled by QEMU's stm32f405_soc. These sequences are correct per RM0090 but
 * their irreversibility is confirm-on-silicon. Run a provisioning dry-run
 * against a mock brot_device before pointing this at a real reel.
 */

#if defined(STM32F4_ROT_PROVISIONING)

#include <stddef.h>
#include <stdint.h>

#include "blockle_rot.h"
#include "stm32f405_map.h"
#include "stm32f4_flash.h"
#include "stm32f4_rot.h"

static int prov_wait_ready(void)
{
    while (STM32F4_FLASH_SR & STM32F4_FLASH_SR_BSY) {
        /* spin */
    }
    if (STM32F4_FLASH_SR & STM32F4_FLASH_SR_ERR_MASK) {
        STM32F4_FLASH_SR = STM32F4_FLASH_SR_ERR_MASK; /* write-1-to-clear */
        return -1;
    }
    return 0;
}

static void prov_unlock(void)
{
    if (STM32F4_FLASH_CR & STM32F4_FLASH_CR_LOCK) {
        STM32F4_FLASH_KEYR = STM32F4_FLASH_KEY1;
        STM32F4_FLASH_KEYR = STM32F4_FLASH_KEY2;
    }
}

static void prov_lock(void)
{
    STM32F4_FLASH_CR |= STM32F4_FLASH_CR_LOCK;
}

/* Byte-program the bytes at absolute flash address `addr`. Flash programming
 * can only clear bits (1 -> 0); writing a value that would set a cleared bit
 * fails the read-back and is reported, never silently dropped. */
static int prov_program_bytes(uint32_t addr, const uint8_t *vals, size_t len)
{
    volatile uint8_t *dst = (volatile uint8_t *)(uintptr_t)addr;
    size_t i;
    int rc = 0;

    prov_unlock();
    if (prov_wait_ready() != 0) {
        prov_lock();
        return BROT_BACKEND;
    }

    STM32F4_FLASH_CR = (STM32F4_FLASH_CR & ~STM32F4_FLASH_CR_PSIZE_Msk) |
                       STM32F4_FLASH_CR_PSIZE_BYTE;
    STM32F4_FLASH_CR |= STM32F4_FLASH_CR_PG;

    for (i = 0u; i < len; i++) {
        dst[i] = vals[i];
        if (prov_wait_ready() != 0) {
            rc = BROT_BACKEND;
            break;
        }
        if (dst[i] != vals[i]) {
            rc = BROT_BACKEND; /* a fuse did not take, or a set-bit was asked */
            break;
        }
    }

    STM32F4_FLASH_CR &= ~STM32F4_FLASH_CR_PG;
    prov_lock();
    return rc;
}

/*
 * brot_program_fn. Program the logical 1 bits of `bits` at OTP-region `offset`,
 * leaving 0 bits alone (the operation is logical cell |= bits).
 *
 * The OTP is complemented on read (erased 0xFF reads as logical 0), so setting
 * logical bits means CLEARING the corresponding raw bits. Flash programming
 * clears bits, so the value written to each cell is ~bits: raw_new = raw_old &
 * ~bits, hence logical_new = logical_old | bits. region/index are checked only
 * for lock refusal; `offset` is OTP-region relative, as in the read op.
 */
static int stm32f4_otp_program(void *ctx, uint32_t region, uint32_t index,
                               uint32_t offset, const uint8_t *bits, size_t len)
{
    uint8_t buf[STM32F4_OTP_DATA_LEN];
    uint32_t rstart = 0u;
    uint32_t rend = 0u;
    int locked = 0;
    size_t i;

    (void)ctx;
    if (bits == NULL) {
        return BROT_NULL_POINTER;
    }
    if (offset > STM32F4_OTP_DATA_LEN || len > (size_t)(STM32F4_OTP_DATA_LEN - offset)) {
        return BROT_INDEX_OUT_OF_RANGE;
    }
    if (len == 0u) {
        return BROT_OK;
    }
    if (len > sizeof(buf)) {
        return BROT_BUFFER_SIZE;
    }

    /* Refuse a write to a locked region rather than letting the fuse controller
     * report a late WRPERR. */
    if (stm32f4_rot_region_range(region, index, &rstart, &rend) == 0) {
        if (stm32f4_otp_is_locked(ctx, region, index, &locked) == BROT_OK && locked) {
            return BROT_LOCKED;
        }
    }

    for (i = 0u; i < len; i++) {
        buf[i] = (uint8_t)~bits[i]; /* raw value: clears the logical-set bits */
    }
    return prov_program_bytes(STM32F4_OTP_BASE + offset, buf, len);
}

/*
 * brot_lock_fn. Lock every OTP block covering `region`/`index` by programming
 * its lock byte to 0x00 (STM32F4: a lock byte of 0x00 makes its 32-byte block
 * permanently read-only).
 */
static int stm32f4_otp_lock(void *ctx, uint32_t region, uint32_t index)
{
    uint32_t start = 0u;
    uint32_t end = 0u;
    uint32_t block;
    uint32_t last;
    const uint8_t zero = 0x00u;

    (void)ctx;
    if (stm32f4_rot_region_range(region, index, &start, &end) != 0) {
        return BROT_INDEX_OUT_OF_RANGE;
    }
    if (end == start) {
        return BROT_OK;
    }
    block = start / STM32F4_OTP_BLOCK_LEN;
    last = (end - 1u) / STM32F4_OTP_BLOCK_LEN;
    if (last >= STM32F4_OTP_LOCK_COUNT) {
        return BROT_INDEX_OUT_OF_RANGE;
    }

    for (; block <= last; block++) {
        int rc = prov_program_bytes(STM32F4_OTP_LOCK_BASE + block, &zero, 1u);
        if (rc != BROT_OK) {
            return rc;
        }
    }
    return BROT_OK;
}

static const struct brot_otp_ops stm32f4_prov_ops = {
    .read = stm32f4_otp_read,
    .program = stm32f4_otp_program,
    .is_locked = stm32f4_otp_is_locked,
    .lock = stm32f4_otp_lock,
};

void stm32f4_rot_provisioning_device(struct brot_device *out)
{
    if (out == NULL) {
        return;
    }
    out->ops = &stm32f4_prov_ops;
    out->ctx = NULL;
    out->capacity = STM32F4_OTP_DATA_LEN;
    out->backend_class = BROT_CLASS_OTP;
    out->slots = STM32F4_ROT_SLOTS;
    out->images = STM32F4_ROT_IMAGES;
    out->counter_words = STM32F4_ROT_COUNTER_WORDS;
}

#endif /* STM32F4_ROT_PROVISIONING */
