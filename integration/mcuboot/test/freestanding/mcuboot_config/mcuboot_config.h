/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * Footprint-measurement configuration. Logging is OFF: a size measurement
 * taken with the log strings compiled in would be measuring the format
 * strings, which a product build sets independently of the signature type.
 */
#ifndef __MCUBOOT_CONFIG_H__
#define __MCUBOOT_CONFIG_H__
#if defined(MCUBOOT_USE_CUSTOM_CRYPTO)
#include "mcuboot_custom_crypto.h"
#endif
#define MCUBOOT_WATCHDOG_FEED() do { } while (0)
#define MCUBOOT_CPU_IDLE()      do { } while (0)
#endif
