/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * The subset of MCUboot's flash-map port interface that image validation
 * touches. Kept deliberately small: if bootutil_img_validate() ever starts
 * needing more of it, this file failing to compile is the signal.
 */
#ifndef H_HARNESS_FLASH_MAP_
#define H_HARNESS_FLASH_MAP_

#include <inttypes.h>

struct flash_area {
    uint8_t fa_id;
    uint8_t fa_device_id;
    uint16_t pad16;
    uint32_t fa_off;
    uint32_t fa_size;
};

struct flash_sector {
    uint32_t fs_off;
    uint32_t fs_size;
};

int flash_device_base(uint8_t fd_id, uintptr_t *ret);
int flash_area_open(uint8_t id, const struct flash_area **);
void flash_area_close(const struct flash_area *);
int flash_area_read(const struct flash_area *, uint32_t off, void *dst, uint32_t len);
int flash_area_write(const struct flash_area *, uint32_t off, const void *src, uint32_t len);
int flash_area_erase(const struct flash_area *, uint32_t off, uint32_t len);
uint32_t flash_area_align(const struct flash_area *);
uint8_t flash_area_erased_val(const struct flash_area *);
int flash_area_get_sectors(int fa_id, uint32_t *count, struct flash_sector *sectors);
int flash_area_sector_from_off(uint32_t off, struct flash_sector *sector);
int flash_area_get_sector(const struct flash_area *fa, uint32_t off, struct flash_sector *sector);
int flash_area_id_from_image_slot(int slot);
int flash_area_id_from_multi_image_slot(int image_index, int slot);
int flash_area_id_to_multi_image_slot(int image_index, int area_id);

/* Counts every byte the verifier pulled out of flash, so the harness can show
 * that the streamed path reads the image exactly once and no more.
 */
extern unsigned long harness_flash_bytes_read;
extern unsigned long harness_flash_read_calls;
extern unsigned long harness_flash_max_read;

/* The same three, counted only for reads that fall inside the signed region
 * (offset < harness_flash_region_end). Reads past it are the TLV area -- the
 * key hash and the signature -- which are fetched whole by design and would
 * otherwise mask the chunk size the image itself was read in.
 */
extern unsigned long harness_flash_region_end;
extern unsigned long harness_flash_region_bytes;
extern unsigned long harness_flash_region_calls;
extern unsigned long harness_flash_region_max;

#endif /* H_HARNESS_FLASH_MAP_ */
