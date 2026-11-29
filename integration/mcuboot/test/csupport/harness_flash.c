/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * A flash-map port over a RAM buffer, for the host harness.
 *
 * Two things about it matter to the test:
 *
 *  1. flash_device_base() fails. That is not laziness -- it is the condition
 *     the streamed Pure path exists for. A port that cannot map its storage
 *     into the address space is exactly the part MCUboot's existing Pure
 *     verification cannot serve, so a harness whose flash *is* mappable would
 *     not be testing the thing under test.
 *
 *  2. Every read is counted, with the largest single read recorded, so the
 *     harness can state as a measurement that the image was read once and in
 *     chunks bounded by the temporary buffer rather than whole.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <storage/flash_map.h>

#include "harness_flash.h"

unsigned long harness_flash_bytes_read;
unsigned long harness_flash_read_calls;
unsigned long harness_flash_max_read;
unsigned long harness_flash_region_end;
unsigned long harness_flash_region_bytes;
unsigned long harness_flash_region_calls;
unsigned long harness_flash_region_max;

static uint8_t *slot_data;
static uint32_t slot_len;

static struct flash_area primary_area = {
    .fa_id = 1,
    .fa_device_id = 0,
    .pad16 = 0,
    .fa_off = 0x8000,
    .fa_size = 0,
};

int harness_flash_load(const char *path, uint32_t slot_size)
{
    FILE *f = fopen(path, "rb");
    long len;

    if (f == NULL) {
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    len = ftell(f);
    if (len < 0 || (uint32_t)len > slot_size) {
        fclose(f);
        return -1;
    }
    rewind(f);

    free(slot_data);
    slot_data = malloc(slot_size);
    if (slot_data == NULL) {
        fclose(f);
        return -1;
    }
    /* Erased flash reads as 0xff; anything the image does not cover must look
     * erased, not zeroed, or a TLV walk off the end of the image would find a
     * plausible-looking zero length instead of stopping.
     */
    memset(slot_data, 0xff, slot_size);
    if (fread(slot_data, 1, (size_t)len, f) != (size_t)len) {
        fclose(f);
        return -1;
    }
    fclose(f);

    slot_len = slot_size;
    primary_area.fa_size = slot_size;
    harness_flash_reset_counters();

    return 0;
}

void harness_flash_reset_counters(void)
{
    harness_flash_bytes_read = 0;
    harness_flash_read_calls = 0;
    harness_flash_max_read = 0;
    harness_flash_region_bytes = 0;
    harness_flash_region_calls = 0;
    harness_flash_region_max = 0;
}

void harness_flash_set_region(uint32_t end)
{
    harness_flash_region_end = end;
}

int harness_flash_poke(uint32_t off, uint8_t value)
{
    if (slot_data == NULL || off >= slot_len) {
        return -1;
    }
    slot_data[off] = value;
    return 0;
}

int harness_flash_peek(uint32_t off, uint8_t *value)
{
    if (slot_data == NULL || off >= slot_len) {
        return -1;
    }
    *value = slot_data[off];
    return 0;
}

/* -- the port ---------------------------------------------------------- */

int flash_device_base(uint8_t fd_id, uintptr_t *ret)
{
    (void)fd_id;
    (void)ret;
    /* No memory-mapped view. See the note at the top of this file. */
    return -1;
}

int flash_area_open(uint8_t id, const struct flash_area **fa)
{
    if (id != primary_area.fa_id || slot_data == NULL) {
        return -1;
    }
    *fa = &primary_area;
    return 0;
}

void flash_area_close(const struct flash_area *fa)
{
    (void)fa;
}

int flash_area_read(const struct flash_area *fa, uint32_t off, void *dst,
                    uint32_t len)
{
    if (fa != &primary_area || slot_data == NULL) {
        return -1;
    }
    if (off > slot_len || len > slot_len - off) {
        return -1;
    }

    memcpy(dst, slot_data + off, len);

    harness_flash_read_calls++;
    harness_flash_bytes_read += len;
    if (len > harness_flash_max_read) {
        harness_flash_max_read = len;
    }

    if (off < harness_flash_region_end) {
        harness_flash_region_calls++;
        harness_flash_region_bytes += len;
        if (len > harness_flash_region_max) {
            harness_flash_region_max = len;
        }
    }

    return 0;
}

int flash_area_write(const struct flash_area *fa, uint32_t off, const void *src,
                     uint32_t len)
{
    if (fa != &primary_area || slot_data == NULL) {
        return -1;
    }
    if (off > slot_len || len > slot_len - off) {
        return -1;
    }
    memcpy(slot_data + off, src, len);
    return 0;
}

int flash_area_erase(const struct flash_area *fa, uint32_t off, uint32_t len)
{
    if (fa != &primary_area || slot_data == NULL) {
        return -1;
    }
    if (off > slot_len || len > slot_len - off) {
        return -1;
    }
    memset(slot_data + off, 0xff, len);
    return 0;
}

uint32_t flash_area_align(const struct flash_area *fa)
{
    (void)fa;
    return 4;
}

uint8_t flash_area_erased_val(const struct flash_area *fa)
{
    (void)fa;
    return 0xff;
}

int flash_area_get_sectors(int fa_id, uint32_t *count,
                           struct flash_sector *sectors)
{
    (void)fa_id;
    (void)count;
    (void)sectors;
    return -1;
}

int flash_area_sector_from_off(uint32_t off, struct flash_sector *sector)
{
    (void)off;
    (void)sector;
    return -1;
}

int flash_area_get_sector(const struct flash_area *fa, uint32_t off,
                          struct flash_sector *sector)
{
    (void)fa;
    (void)off;
    (void)sector;
    return -1;
}

int flash_area_id_from_image_slot(int slot)
{
    return slot == 0 ? primary_area.fa_id : 2;
}

int flash_area_id_from_multi_image_slot(int image_index, int slot)
{
    (void)image_index;
    return flash_area_id_from_image_slot(slot);
}

int flash_area_id_to_multi_image_slot(int image_index, int area_id)
{
    (void)image_index;
    return area_id == primary_area.fa_id ? 0 : 1;
}
