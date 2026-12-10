/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * STM32F405RGT6 OTP port for integration/rot: the four-function brot_otp_ops
 * table over the part's one-time-programmable area, in the read-only shape a
 * bootloader uses.
 *
 * This is the hardware anchor the image-verification hook rests on. pqverify
 * answers "is this signature valid for this key", but a valid OLD image still
 * has a valid signature, and a substituted key still verifies against itself.
 * integration/rot closes both gaps with (1) a monotonic security counter and
 * (2) a root-key digest, BOTH in OTP. This file is how those bytes are read on
 * an STM32F405: the digest at STM32F4_OTP_BASE, hashed-and-compared against the
 * in-flash key before pqverify is ever handed it.
 *
 * Read-only by design. A bootloader with no program pointer cannot burn a
 * fuse (MCUBOOT.md / PORTING.md). program and lock are NULL here; provisioning
 * is a separate factory tool -- see rot_provision.c, compiled only with
 * STM32F4_ROT_PROVISIONING defined.
 *
 * ERASED-READS-AS-0xFF. The STM32F4 reads erased OTP as 0xFF and programs bits
 * to 0, the opposite of the "erased reads as zero" convention brot expects, so
 * the read op complements every byte (PORTING.md, first test). The lock bytes
 * are read raw by is_locked, which is comparing against the hardware's own
 * "programmed == 0x00" sense, not against brot's logical view.
 *
 * NEEDS SILICON: QEMU's stm32f405_soc exposes the OTP address range but does
 * not model fuse irreversibility or the lock bytes' one-way behaviour. The read
 * and classify paths run under netduinoplus2; the "cannot be un-programmed"
 * property is confirm-on-silicon. backend_class is still reported as BROT_CLASS
 * _OTP, because that is what the bytes are on the real part -- a boot log that
 * printed SOFTWARE_MOCK on hardware would be the lie this field exists to
 * prevent.
 */

#include <stddef.h>
#include <stdint.h>

#include "blockle_rot.h"
#include "stm32f405_map.h"
#include "stm32f4_rot.h"

/*
 * brot_read_fn. Fill `out` with `len` bytes from `offset` within the OTP data
 * area, complemented so the brot layer sees erased as zero.
 *
 * Side-effect free and repeatable: brot reads the same bytes twice and
 * compares, so a plain memory read is exactly right.
 */
int stm32f4_otp_read(void *ctx, uint32_t offset, uint8_t *out, size_t len)
{
    const volatile uint8_t *otp = (const volatile uint8_t *)(uintptr_t)STM32F4_OTP_BASE;
    size_t i;

    (void)ctx;
    if (out == NULL) {
        return BROT_NULL_POINTER;
    }
    if (offset > STM32F4_OTP_DATA_LEN || len > (size_t)(STM32F4_OTP_DATA_LEN - offset)) {
        return BROT_INDEX_OUT_OF_RANGE;
    }
    for (i = 0u; i < len; i++) {
        out[i] = (uint8_t)~otp[offset + i];
    }
    return BROT_OK;
}

/*
 * Map a brot region (and key-slot index) to the [start, end) byte range it
 * occupies in the OTP data area, using the library's own layout so the two
 * never drift. Returns 0 and writes the range, or -1 for an index out of range.
 */
int stm32f4_rot_region_range(uint32_t region, uint32_t index,
                             uint32_t *start, uint32_t *end)
{
    struct brot_layout_info li;

    if (brot_layout(STM32F4_ROT_SLOTS, STM32F4_ROT_IMAGES,
                    STM32F4_ROT_COUNTER_WORDS, &li) != BROT_OK) {
        return -1;
    }

    switch (region) {
    case BROT_REGION_HEADER:
        *start = li.magic_offset;
        *end = li.reserved_offset + 4u;
        return 0;
    case BROT_REGION_COUNTERS:
        *start = li.counters_offset;
        *end = li.counters_offset + li.counter_len * STM32F4_ROT_IMAGES;
        return 0;
    case BROT_REGION_KEY_SLOT:
        if (index >= STM32F4_ROT_SLOTS) {
            return -1;
        }
        *start = li.slots_offset + index * li.slot_len;
        *end = *start + li.slot_len;
        return 0;
    case BROT_REGION_ALL:
        *start = 0u;
        *end = li.total_len;
        return 0;
    default:
        return -1;
    }
}

/*
 * brot_is_locked_fn. A region is locked iff every OTP lock byte covering its
 * byte range is programmed. On the STM32F4 a lock byte at
 * STM32F4_OTP_LOCK_BASE + block reads 0x00 when block `block` (32 bytes) is
 * locked and 0xFF when it is not.
 */
int stm32f4_otp_is_locked(void *ctx, uint32_t region, uint32_t index,
                          int *out_locked)
{
    const volatile uint8_t *locks =
        (const volatile uint8_t *)(uintptr_t)STM32F4_OTP_LOCK_BASE;
    uint32_t start = 0u;
    uint32_t end = 0u;
    uint32_t block;
    uint32_t last;

    (void)ctx;
    if (out_locked == NULL) {
        return BROT_NULL_POINTER;
    }
    if (stm32f4_rot_region_range(region, index, &start, &end) != 0) {
        return BROT_INDEX_OUT_OF_RANGE;
    }
    if (end == start) {
        *out_locked = 0;
        return BROT_OK;
    }

    block = start / STM32F4_OTP_BLOCK_LEN;
    last = (end - 1u) / STM32F4_OTP_BLOCK_LEN;
    if (last >= STM32F4_OTP_LOCK_COUNT) {
        return BROT_INDEX_OUT_OF_RANGE;
    }

    *out_locked = 1;
    for (; block <= last; block++) {
        if (locks[block] != 0x00u) { /* any covering block still writable */
            *out_locked = 0;
            break;
        }
    }
    return BROT_OK;
}

/* The read-only ops table a bootloader uses. program and lock are deliberately
 * NULL: a bootloader that cannot write OTP cannot be tricked into burning one. */
static const struct brot_otp_ops stm32f4_otp_ops = {
    .read = stm32f4_otp_read,
    .program = NULL,
    .is_locked = stm32f4_otp_is_locked,
    .lock = NULL,
};

/*
 * Fill `out` with the brot_device for this part's OTP. Call brot_check_abi_
 * version(BROT_ABI_VERSION) first (once at startup); this only populates the
 * descriptor and reads nothing.
 */
void stm32f4_rot_device(struct brot_device *out)
{
    if (out == NULL) {
        return;
    }
    out->ops = &stm32f4_otp_ops;
    out->ctx = NULL;
    out->capacity = STM32F4_OTP_DATA_LEN;
    out->backend_class = BROT_CLASS_OTP;
    out->slots = STM32F4_ROT_SLOTS;
    out->images = STM32F4_ROT_IMAGES;
    out->counter_words = STM32F4_ROT_COUNTER_WORDS;
}
