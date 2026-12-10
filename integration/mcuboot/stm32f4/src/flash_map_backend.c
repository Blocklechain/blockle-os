/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * STM32F405RGT6 flash-map backend for MCUboot: the platform half of
 * boot/bootutil's flash_map port, implemented over the part's internal XIP
 * flash controller.
 *
 * THIS IS THE BOARD HALF OF THE IMAGE-VERIFICATION HOOK. MCUboot's
 * bootutil_img_validate() reaches the pqverify verifier (integration/mcuboot/
 * src/image_lms.c -> pqverify_hss_verify / _streaming) in one of two ways, and
 * both bottom out here:
 *
 *   * Pure, mapped (the default on this part). Internal flash is memory-mapped
 *     and execute-in-place, so the primary slot is addressable at
 *     STM32F4_SLOT_PRIMARY_BASE (0x0802_0000). MCUboot hands pqverify a pointer
 *     into it and no reader is needed -- this is the "one-shot hss::verify over
 *     the XIP slot" the plan recommends. flash_device_base() below is what
 *     makes that pointer land on 0x0800_0000.
 *
 *   * Pure, streamed. The verifier pulls the signed region through
 *     flash_area_read() a chunk at a time (image_lms.c's lms_image_read). That
 *     path never calls flash_device_base() and so works on a slot that is not
 *     in the address space; here it still is, so the read is a bounds-checked
 *     memcpy from the mapped slot. Reserved for the later external-QSPI variant.
 *
 * The partition table matches docs/phase2-stm32f4.md section 3 and
 * include/stm32f405_map.h. Nothing in this file is proportional to the image
 * size.
 *
 * NEEDS SILICON: erase/program drive the real FLASH controller sequences from
 * RM0090, but QEMU's stm32f405_soc does not model flash wait states, the ART
 * accelerator, or write/erase timing. The read path (all bootutil_img_validate
 * needs) is fully exercisable under netduinoplus2; the write/erase paths are
 * for the swap/upgrade flow and are confirm-on-silicon.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <storage/flash_map.h>
#include <flash_map_backend/flash_map_backend.h>
#include <sysflash/sysflash.h>

#include "stm32f405_map.h"
#include "stm32f4_flash.h"

/* ------------------------------------------------------------------ table --
 *
 * Offsets are relative to the flash device base (STM32F4_FLASH_BASE), which is
 * what flash_device_base() returns, so an absolute address is base + fa_off.
 */
static const struct flash_area stm32f4_areas[] = {
    {
        .fa_id = FLASH_AREA_IMAGE_0,
        .fa_device_id = FLASH_DEVICE_ID,
        .pad16 = 0u,
        .fa_off = STM32F4_SLOT_PRIMARY_BASE - STM32F4_FLASH_BASE,   /* 0x20000 */
        .fa_size = STM32F4_SLOT_PRIMARY_SIZE,                       /* 0x60000 */
    },
    {
        .fa_id = FLASH_AREA_IMAGE_1,
        .fa_device_id = FLASH_DEVICE_ID,
        .pad16 = 0u,
        .fa_off = STM32F4_SLOT_SECONDARY_BASE - STM32F4_FLASH_BASE, /* 0x80000 */
        .fa_size = STM32F4_SLOT_SECONDARY_SIZE,                     /* 0x60000 */
    },
    {
        .fa_id = FLASH_AREA_IMAGE_SCRATCH,
        .fa_device_id = FLASH_DEVICE_ID,
        .pad16 = 0u,
        .fa_off = STM32F4_SCRATCH_BASE - STM32F4_FLASH_BASE,        /* 0xE0000 */
        .fa_size = STM32F4_SCRATCH_SIZE,                            /* 0x20000 */
    },
};

#define STM32F4_AREA_COUNT (sizeof(stm32f4_areas) / sizeof(stm32f4_areas[0]))

static const struct flash_area *area_by_id(uint8_t id)
{
    size_t i;
    for (i = 0u; i < STM32F4_AREA_COUNT; i++) {
        if (stm32f4_areas[i].fa_id == id) {
            return &stm32f4_areas[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------- controller --
 *
 * Minimal unlock / wait / lock around the embedded flash controller. Kept
 * local so the read path -- the only path bootutil_img_validate needs -- pulls
 * none of it in when the linker garbage-collects unused sections.
 */
static int stm32f4_wait_ready(void)
{
    while (STM32F4_FLASH_SR & STM32F4_FLASH_SR_BSY) {
        /* spin; a real board feeds its watchdog here */
    }
    if (STM32F4_FLASH_SR & STM32F4_FLASH_SR_ERR_MASK) {
        STM32F4_FLASH_SR = STM32F4_FLASH_SR_ERR_MASK; /* write-1-to-clear */
        return -1;
    }
    return 0;
}

static void stm32f4_flash_unlock(void)
{
    if (STM32F4_FLASH_CR & STM32F4_FLASH_CR_LOCK) {
        STM32F4_FLASH_KEYR = STM32F4_FLASH_KEY1;
        STM32F4_FLASH_KEYR = STM32F4_FLASH_KEY2;
    }
}

static void stm32f4_flash_lock(void)
{
    STM32F4_FLASH_CR |= STM32F4_FLASH_CR_LOCK;
}

/* ------------------------------------------------------- MCUboot port API -- */

int flash_device_base(uint8_t fd_id, uintptr_t *ret)
{
    if (ret == NULL) {
        return -1;
    }
    if (fd_id != FLASH_DEVICE_ID) {
        return -1;
    }
    *ret = (uintptr_t)STM32F4_FLASH_BASE;
    return 0;
}

int flash_area_open(uint8_t id, const struct flash_area **fa)
{
    const struct flash_area *a;
    if (fa == NULL) {
        return -1;
    }
    a = area_by_id(id);
    if (a == NULL) {
        return -1;
    }
    *fa = a;
    return 0;
}

void flash_area_close(const struct flash_area *fa)
{
    (void)fa; /* the areas are static; nothing to release */
}

int flash_area_read(const struct flash_area *fa, uint32_t off, void *dst,
                    uint32_t len)
{
    uint32_t end;
    const void *src;

    if (fa == NULL || dst == NULL) {
        return -1;
    }
    /* Bounds check against the area; wrap-safe. */
    if (off > fa->fa_size || len > fa->fa_size - off) {
        return -1;
    }
    if (len == 0u) {
        return 0;
    }

    /* XIP: the slot is memory-mapped, so a read is a copy from the mapped
     * address. This is also the pointer the mapped one-shot verify path uses
     * directly, without going through here.
     */
    end = STM32F4_FLASH_BASE + fa->fa_off + off;
    src = (const void *)(uintptr_t)end;
    memcpy(dst, src, (size_t)len);
    return 0;
}

int flash_area_write(const struct flash_area *fa, uint32_t off, const void *src,
                     uint32_t len)
{
    const uint8_t *s = (const uint8_t *)src;
    volatile uint8_t *d;
    uint32_t i;
    int rc = 0;

    if (fa == NULL || src == NULL) {
        return -1;
    }
    if (off > fa->fa_size || len > fa->fa_size - off) {
        return -1;
    }

    d = (volatile uint8_t *)(uintptr_t)(STM32F4_FLASH_BASE + fa->fa_off + off);

    stm32f4_flash_unlock();
    if (stm32f4_wait_ready() != 0) {
        stm32f4_flash_lock();
        return -1;
    }

    /* Byte programming (PSIZE=x8) is valid at any supply voltage. */
    STM32F4_FLASH_CR = (STM32F4_FLASH_CR & ~STM32F4_FLASH_CR_PSIZE_Msk) |
                       STM32F4_FLASH_CR_PSIZE_BYTE;
    STM32F4_FLASH_CR |= STM32F4_FLASH_CR_PG;

    for (i = 0u; i < len; i++) {
        d[i] = s[i];
        if (stm32f4_wait_ready() != 0) {
            rc = -1;
            break;
        }
        if (d[i] != s[i]) { /* read-back verify */
            rc = -1;
            break;
        }
    }

    STM32F4_FLASH_CR &= ~STM32F4_FLASH_CR_PG;
    stm32f4_flash_lock();
    return rc;
}

int flash_area_erase(const struct flash_area *fa, uint32_t off, uint32_t len)
{
    uint32_t abs_start;
    uint32_t abs_end;
    unsigned sector;
    int rc = 0;

    if (fa == NULL) {
        return -1;
    }
    if (off > fa->fa_size || len > fa->fa_size - off) {
        return -1;
    }
    if (len == 0u) {
        return 0;
    }

    abs_start = STM32F4_FLASH_BASE + fa->fa_off + off;
    abs_end = abs_start + len;

    stm32f4_flash_unlock();
    if (stm32f4_wait_ready() != 0) {
        stm32f4_flash_lock();
        return -1;
    }

    /* Erase every sector that overlaps [abs_start, abs_end). MCUboot erases on
     * sector boundaries, but overlap is the safe rule. */
    for (sector = stm32f4_sector_of(abs_start);
         sector < STM32F4_SECTOR_COUNT && stm32f4_sector_base(sector) < abs_end;
         sector++) {
        STM32F4_FLASH_CR = (STM32F4_FLASH_CR & ~STM32F4_FLASH_CR_SNB_Msk) |
                           STM32F4_FLASH_CR_SER |
                           ((uint32_t)sector << STM32F4_FLASH_CR_SNB_Pos);
        STM32F4_FLASH_CR |= STM32F4_FLASH_CR_STRT;
        if (stm32f4_wait_ready() != 0) {
            rc = -1;
            break;
        }
        STM32F4_FLASH_CR &= ~STM32F4_FLASH_CR_SER;
    }

    STM32F4_FLASH_CR &= ~STM32F4_FLASH_CR_SER;
    stm32f4_flash_lock();
    return rc;
}

uint32_t flash_area_align(const struct flash_area *fa)
{
    (void)fa;
    return 1u; /* byte-programmable */
}

uint8_t flash_area_erased_val(const struct flash_area *fa)
{
    (void)fa;
    return 0xFFu;
}

/* ---- sector enumeration --------------------------------------------------
 *
 * Reported as absolute offsets within the area, derived from the real
 * non-uniform sector geometry (sectors 5-11 are 128 KiB each, so every slot
 * here is made of 128 KiB sectors).
 */
int flash_area_get_sectors(int fa_id, uint32_t *count, struct flash_sector *sectors)
{
    const struct flash_area *fa = area_by_id((uint8_t)fa_id);
    uint32_t abs_base;
    uint32_t n = 0u;
    unsigned s;

    if (fa == NULL || count == NULL || sectors == NULL) {
        return -1;
    }
    abs_base = STM32F4_FLASH_BASE + fa->fa_off;

    for (s = stm32f4_sector_of(abs_base);
         s < STM32F4_SECTOR_COUNT && stm32f4_sector_base(s) < abs_base + fa->fa_size;
         s++) {
        if (n >= *count) {
            return -1; /* caller's array is too small */
        }
        sectors[n].fs_off = stm32f4_sector_base(s) - abs_base;
        sectors[n].fs_size = stm32f4_sector_size(s);
        n++;
    }
    *count = n;
    return 0;
}

int flash_area_get_sector(const struct flash_area *fa, uint32_t off,
                          struct flash_sector *sector)
{
    uint32_t abs;
    unsigned s;

    if (fa == NULL || sector == NULL) {
        return -1;
    }
    if (off >= fa->fa_size) {
        return -1;
    }
    abs = STM32F4_FLASH_BASE + fa->fa_off + off;
    s = stm32f4_sector_of(abs);
    if (s >= STM32F4_SECTOR_COUNT) {
        return -1;
    }
    sector->fs_off = stm32f4_sector_base(s) - (STM32F4_FLASH_BASE + fa->fa_off);
    sector->fs_size = stm32f4_sector_size(s);
    return 0;
}

int flash_area_sector_from_off(uint32_t off, struct flash_sector *sector)
{
    /* `off` here is relative to the flash device base. */
    uint32_t abs = STM32F4_FLASH_BASE + off;
    unsigned s = stm32f4_sector_of(abs);

    if (sector == NULL || s >= STM32F4_SECTOR_COUNT) {
        return -1;
    }
    sector->fs_off = stm32f4_sector_base(s) - STM32F4_FLASH_BASE;
    sector->fs_size = stm32f4_sector_size(s);
    return 0;
}

/* ---- slot <-> area id ----------------------------------------------------
 *
 * One image. Slot 0 is the primary, slot 1 the secondary.
 */
int flash_area_id_from_image_slot(int slot)
{
    switch (slot) {
    case 0: return FLASH_AREA_IMAGE_0;
    case 1: return FLASH_AREA_IMAGE_1;
    default: return -1;
    }
}

int flash_area_id_from_multi_image_slot(int image_index, int slot)
{
    if (image_index != 0) {
        return -1;
    }
    return flash_area_id_from_image_slot(slot);
}

int flash_area_id_to_multi_image_slot(int image_index, int area_id)
{
    if (image_index != 0) {
        return -1;
    }
    switch (area_id) {
    case FLASH_AREA_IMAGE_0: return 0;
    case FLASH_AREA_IMAGE_1: return 1;
    default: return -1;
    }
}
