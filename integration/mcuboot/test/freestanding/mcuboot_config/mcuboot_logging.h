/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 * MCUBOOT_HAVE_LOGGING is not defined, so bootutil_log.h routes every
 * BOOT_LOG_* to IGNORE() and none of the strings reach .rodata. */
#ifndef __MCUBOOT_LOGGING_H__
#define __MCUBOOT_LOGGING_H__
#define MCUBOOT_LOG_MODULE_DECLARE(domain)
#define MCUBOOT_LOG_MODULE_REGISTER(domain)
#endif
