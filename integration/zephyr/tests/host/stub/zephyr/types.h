/*
 * Stand-in for <zephyr/types.h>, which is where src/flash_reader.c gets off_t.
 *
 * Zephyr gets it from its libc. On the host it is in <sys/types.h>. A bare
 * arm-none-eabi toolchain with no newlib has neither, which is exactly the
 * configuration the cross-compile check in ../Makefile uses — a freestanding
 * compile with no hosted headers at all — so off_t is declared here when there
 * is nothing to include it from.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef PQVERIFY_TEST_STUB_ZEPHYR_TYPES_H
#define PQVERIFY_TEST_STUB_ZEPHYR_TYPES_H

#include <stdint.h>

#if defined(__has_include)
#if __has_include(<sys/types.h>)
#include <sys/types.h>
#define PQVERIFY_STUB_HAVE_OFF_T 1
#endif
#endif

#ifndef PQVERIFY_STUB_HAVE_OFF_T
/* Zephyr's own off_t is a signed integer type wide enough for a flash offset.
 * `long` is that on every target this module maps. */
typedef long off_t;
#endif

#endif
