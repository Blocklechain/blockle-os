/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * STM32F405RGT6 address map, as a single header both the flash-map backend and
 * the root-of-trust port include, so the two never disagree about where a slot
 * or the OTP region lives.
 *
 * Source of every constant: the STM32F405/415 datasheet and RM0090 reference
 * manual, transcribed into docs/phase2-stm32f4.md section 3. QEMU's
 * `netduinoplus2` machine (its `stm32f405_soc`) models the same map, but the
 * repo's rule is "a number is confirmed or it says so": none of these has been
 * observed booting on this machine for this part yet, so the flash/SRAM/CCM
 * bases below are marked CONFIRM-ON-FIRST-BOOT in the doc. If QEMU differs, the
 * linker script and this header are what change; the first boot is the check.
 *
 * This header is pure constants and inline helpers. It pulls in nothing and
 * writes nothing, so it is safe to include from a reset path before RAM setup.
 */
#ifndef STM32F405_MAP_H
#define STM32F405_MAP_H

#include <stdint.h>

/* ---- Flash (main), XIP ---------------------------------------------------
 *
 * 1 MiB at 0x0800_0000, execute-in-place. Aliased to 0x0000_0000 when BOOT0
 * selects flash, which is where the Cortex-M core fetches the initial stack
 * pointer and reset vector. Non-uniform sector geometry, which is why the
 * bootloader and the image slots land where they do (below).
 */
#define STM32F4_FLASH_BASE        0x08000000u
#define STM32F4_FLASH_SIZE        0x00100000u   /* 1 MiB */
#define STM32F4_FLASH_END         (STM32F4_FLASH_BASE + STM32F4_FLASH_SIZE)
#define STM32F4_FLASH_ALIAS_BASE  0x00000000u   /* boot alias of main flash */

/* ---- SRAM ----------------------------------------------------------------
 *
 * SRAM1 (112 KiB) + SRAM2 (16 KiB) are contiguous: one 128 KiB window at
 * 0x2000_0000. .data/.bss/stack live here; _estack is the top. CCM (64 KiB at
 * 0x1000_0000, CPU-only) is deliberately NOT used for the stack during first
 * bring-up, so the paint-and-scan watermark stays on one contiguous window --
 * see docs/phase2-stm32f4.md section 3.
 */
#define STM32F4_SRAM_BASE   0x20000000u
#define STM32F4_SRAM_SIZE   0x00020000u          /* 128 KiB */
#define STM32F4_ESTACK      (STM32F4_SRAM_BASE + STM32F4_SRAM_SIZE)
#define STM32F4_CCM_BASE    0x10000000u
#define STM32F4_CCM_SIZE    0x00010000u          /* 64 KiB, no DMA */

/* ---- OTP: the root-of-trust anchor lives here ----------------------------
 *
 * 512 bytes of one-time-programmable memory at 0x1FFF_7800, plus 16 lock bytes
 * at 0x1FFF_7A00 -- one lock byte per 32-byte OTP block. The blockle-rot OTP
 * layout (104 bytes for the default profile) is programmed into the start of
 * this region; see src/rot_otp_port.c.
 */
#define STM32F4_OTP_BASE        0x1FFF7800u
#define STM32F4_OTP_DATA_LEN    512u
#define STM32F4_OTP_LOCK_BASE   0x1FFF7A00u
#define STM32F4_OTP_LOCK_COUNT  16u
#define STM32F4_OTP_BLOCK_LEN   32u              /* bytes per lock-byte block */

#define STM32F4_OPTION_BYTES    0x1FFFC000u
#define STM32F4_SYSTEM_MEMORY   0x1FFF0000u      /* ST ROM bootloader (DFU) */

/* ---- Flash sector geometry (non-uniform) ---------------------------------
 *
 * Sectors 0-3 are 16 KiB, sector 4 is 64 KiB, sectors 5-11 are 128 KiB. A
 * write-protected bootloader must end on a sector boundary, and a reflashable
 * image slot must begin on one, which is what drives the partition layout.
 */
#define STM32F4_SECTOR_COUNT    12u

/* Base (absolute) of each of the 12 sectors, then the end of flash. */
static inline uint32_t stm32f4_sector_base(unsigned sector)
{
    static const uint32_t bases[STM32F4_SECTOR_COUNT + 1u] = {
        0x08000000u, 0x08004000u, 0x08008000u, 0x0800C000u, /* 0-3: 16 KiB */
        0x08010000u,                                        /* 4:   64 KiB */
        0x08020000u, 0x08040000u, 0x08060000u, 0x08080000u, /* 5-8: 128 KiB */
        0x080A0000u, 0x080C0000u, 0x080E0000u,              /* 9-11:128 KiB */
        0x08100000u                                         /* end */
    };
    if (sector > STM32F4_SECTOR_COUNT) {
        return STM32F4_FLASH_END;
    }
    return bases[sector];
}

static inline uint32_t stm32f4_sector_size(unsigned sector)
{
    if (sector >= STM32F4_SECTOR_COUNT) {
        return 0u;
    }
    return stm32f4_sector_base(sector + 1u) - stm32f4_sector_base(sector);
}

/* Sector that contains an absolute flash address, or STM32F4_SECTOR_COUNT if
 * the address is outside main flash. */
static inline unsigned stm32f4_sector_of(uint32_t addr)
{
    unsigned s;
    if (addr < STM32F4_FLASH_BASE || addr >= STM32F4_FLASH_END) {
        return STM32F4_SECTOR_COUNT;
    }
    for (s = 0u; s < STM32F4_SECTOR_COUNT; s++) {
        if (addr < stm32f4_sector_base(s + 1u)) {
            return s;
        }
    }
    return STM32F4_SECTOR_COUNT;
}

/* ---- Partition layout (docs/phase2-stm32f4.md section 3, extended for the
 *      MCUboot two-slot swap model) ----------------------------------------
 *
 *   sectors 0-4   128 KiB  @ 0x0800_0000  verified-boot stub, write-protected
 *   sectors 5-7   384 KiB  @ 0x0802_0000  primary slot   (image + sig TLVs)
 *   sectors 8-10  384 KiB  @ 0x0808_0000  secondary slot (staged update)
 *   sector  11    128 KiB  @ 0x080E_0000  swap scratch
 *
 * The slots begin at 128 KiB sector boundaries so a slot erase never touches a
 * neighbour. The primary slot base (0x0802_0000) is the XIP address the
 * default one-shot verify path hands straight to pqverify as a &[u8]; see the
 * README.
 */
#define STM32F4_BOOT_BASE        0x08000000u
#define STM32F4_BOOT_SIZE        0x00020000u   /* sectors 0-4: 128 KiB */

#define STM32F4_SLOT_PRIMARY_BASE  0x08020000u /* sector 5 */
#define STM32F4_SLOT_PRIMARY_SIZE  0x00060000u /* sectors 5-7: 384 KiB */

#define STM32F4_SLOT_SECONDARY_BASE 0x08080000u /* sector 8 */
#define STM32F4_SLOT_SECONDARY_SIZE 0x00060000u /* sectors 8-10: 384 KiB */

#define STM32F4_SCRATCH_BASE     0x080E0000u   /* sector 11 */
#define STM32F4_SCRATCH_SIZE     0x00020000u   /* 128 KiB */

#endif /* STM32F405_MAP_H */
