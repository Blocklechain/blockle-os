/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * STM32F405 root-of-trust port: the board-specific surface the MCUboot hooks
 * and the factory provisioning tool share. The OTP ops themselves are over
 * the part's one-time-programmable area at STM32F4_OTP_BASE; see
 * src/rot_otp_port.c (read side) and src/rot_provision.c (write side).
 */
#ifndef STM32F4_ROT_H
#define STM32F4_ROT_H

#include <stddef.h>
#include <stdint.h>

#include "blockle_rot.h"

/* The blockle-rot profile this board provisions: 2 key slots, 4 images, 1
 * counter word (the 104-byte default layout). */
#define STM32F4_ROT_SLOTS         2u
#define STM32F4_ROT_IMAGES        4u
#define STM32F4_ROT_COUNTER_WORDS 1u

#ifdef __cplusplus
extern "C" {
#endif

/* brot_read_fn over the STM32F4 OTP data area, complemented so brot sees
 * erased as zero. Side-effect free and repeatable. */
int stm32f4_otp_read(void *ctx, uint32_t offset, uint8_t *out, size_t len);

/* brot_is_locked_fn: a region is locked iff every OTP lock byte covering its
 * range is programmed (0x00). */
int stm32f4_otp_is_locked(void *ctx, uint32_t region, uint32_t index,
                          int *out_locked);

/* Map a brot region (+ key-slot index) to its [start,end) byte range in the
 * OTP data area, using the library's own layout. Returns 0 on success. */
int stm32f4_rot_region_range(uint32_t region, uint32_t index,
                             uint32_t *start, uint32_t *end);

/* Populate the read-only brot_device a bootloader uses (program/lock NULL).
 * Reads nothing; call brot_check_abi_version() once before using it. */
void stm32f4_rot_device(struct brot_device *out);

#if defined(STM32F4_ROT_PROVISIONING)
/* Populate the read/write brot_device a factory provisioning tool uses. Only
 * available when built with STM32F4_ROT_PROVISIONING; a bootloader must never
 * link this. */
void stm32f4_rot_provisioning_device(struct brot_device *out);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STM32F4_ROT_H */
