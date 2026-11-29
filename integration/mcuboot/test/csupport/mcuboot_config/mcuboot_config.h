/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * Host harness configuration. Every MCUBOOT_* feature macro is passed on the
 * compiler command line by the Makefile, exactly as MCUboot's own simulator
 * does, so this header only has to exist and provide the port hooks.
 */
#ifndef __MCUBOOT_CONFIG_H__
#define __MCUBOOT_CONFIG_H__

#if defined(MCUBOOT_USE_CUSTOM_CRYPTO)
#include "mcuboot_custom_crypto.h"
#endif

#define MCUBOOT_WATCHDOG_FEED() do { } while (0)
#define MCUBOOT_CPU_IDLE()      do { } while (0)

#endif /* __MCUBOOT_CONFIG_H__ */
