/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * The minimal STM32F4 embedded-flash-controller register view the flash-map
 * backend and the OTP provisioning port need. Offsets and bit positions are
 * from RM0090 section 3 (embedded flash memory). Nothing here is a vendor HAL:
 * it is the few registers these two files touch, written out so the glue has
 * no external header dependency on a specific STM32 HAL/CMSIS version.
 *
 * NOTE (needs silicon): QEMU's stm32f405_soc does not model flash wait states,
 * the ART accelerator, or -- decisively for OTP -- fuse irreversibility. Erase
 * and program sequences below are correct for the part per the reference
 * manual, but their one-way behaviour cannot be exercised under emulation. See
 * docs/phase2-stm32f4.md section 5.
 */
#ifndef STM32F4_FLASH_H
#define STM32F4_FLASH_H

#include <stdint.h>

#define STM32F4_FLASH_R_BASE   0x40023C00u

#define STM32F4_FLASH_ACR     (*(volatile uint32_t *)(STM32F4_FLASH_R_BASE + 0x00u))
#define STM32F4_FLASH_KEYR    (*(volatile uint32_t *)(STM32F4_FLASH_R_BASE + 0x04u))
#define STM32F4_FLASH_OPTKEYR (*(volatile uint32_t *)(STM32F4_FLASH_R_BASE + 0x08u))
#define STM32F4_FLASH_SR      (*(volatile uint32_t *)(STM32F4_FLASH_R_BASE + 0x0Cu))
#define STM32F4_FLASH_CR      (*(volatile uint32_t *)(STM32F4_FLASH_R_BASE + 0x10u))
#define STM32F4_FLASH_OPTCR   (*(volatile uint32_t *)(STM32F4_FLASH_R_BASE + 0x14u))

/* KEYR / OPTKEYR unlock sequences (RM0090). */
#define STM32F4_FLASH_KEY1    0x45670123u
#define STM32F4_FLASH_KEY2    0xCDEF89ABu
#define STM32F4_FLASH_OPTKEY1 0x08192A3Bu
#define STM32F4_FLASH_OPTKEY2 0x4C5D6E7Fu

/* FLASH_CR bits. */
#define STM32F4_FLASH_CR_PG      (1u << 0)
#define STM32F4_FLASH_CR_SER     (1u << 1)
#define STM32F4_FLASH_CR_MER     (1u << 2)
#define STM32F4_FLASH_CR_SNB_Pos 3u
#define STM32F4_FLASH_CR_SNB_Msk (0x1Fu << STM32F4_FLASH_CR_SNB_Pos)
#define STM32F4_FLASH_CR_PSIZE_Pos 8u
#define STM32F4_FLASH_CR_PSIZE_Msk (0x3u << STM32F4_FLASH_CR_PSIZE_Pos)
#define STM32F4_FLASH_CR_PSIZE_BYTE (0u << STM32F4_FLASH_CR_PSIZE_Pos) /* x8, any Vdd */
#define STM32F4_FLASH_CR_STRT    (1u << 16)
#define STM32F4_FLASH_CR_LOCK    (1u << 31)

/* FLASH_SR bits. */
#define STM32F4_FLASH_SR_EOP     (1u << 0)
#define STM32F4_FLASH_SR_OPERR   (1u << 1)
#define STM32F4_FLASH_SR_WRPERR  (1u << 4)
#define STM32F4_FLASH_SR_PGAERR  (1u << 5)
#define STM32F4_FLASH_SR_PGPERR  (1u << 6)
#define STM32F4_FLASH_SR_PGSERR  (1u << 7)
#define STM32F4_FLASH_SR_BSY     (1u << 16)

#define STM32F4_FLASH_SR_ERR_MASK \
    (STM32F4_FLASH_SR_OPERR | STM32F4_FLASH_SR_WRPERR | STM32F4_FLASH_SR_PGAERR | \
     STM32F4_FLASH_SR_PGPERR | STM32F4_FLASH_SR_PGSERR)

#endif /* STM32F4_FLASH_H */
