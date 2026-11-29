/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 */
#ifndef __MCUBOOT_LOGGING_H__
#define __MCUBOOT_LOGGING_H__

#include <stdio.h>
#include <stdlib.h>

#define MCUBOOT_LOG_MODULE_DECLARE(domain)
#define MCUBOOT_LOG_MODULE_REGISTER(domain)

#define MCUBOOT_LOG_ERR(...) do { fprintf(stderr, "[err] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define MCUBOOT_LOG_WRN(...) do { fprintf(stderr, "[wrn] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define MCUBOOT_LOG_INF(...) do { fprintf(stderr, "[inf] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define MCUBOOT_LOG_DBG(...) do { if (getenv("HARNESS_DEBUG")) { fprintf(stderr, "[dbg] " __VA_ARGS__); fputc('\n', stderr); } } while (0)
#define MCUBOOT_LOG_SIM(...) do { } while (0)

#endif /* __MCUBOOT_LOGGING_H__ */
