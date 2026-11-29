/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * One image, two slots. The harness never swaps; it validates whatever is in
 * the area it was handed.
 */
#ifndef __SYSFLASH_H__
#define __SYSFLASH_H__

#define FLASH_AREA_IMAGE_0  1
#define FLASH_AREA_IMAGE_1  2

#define FLASH_AREA_IMAGE_PRIMARY(x)   (((void)(x)), FLASH_AREA_IMAGE_0)
#define FLASH_AREA_IMAGE_SECONDARY(x) (((void)(x)), FLASH_AREA_IMAGE_1)
#define FLASH_AREA_IMAGE_SCRATCH      3

#endif /* __SYSFLASH_H__ */
