/*
 * Stand-in for <errno.h>, used ONLY by the freestanding cross-compile check in
 * ../Makefile.
 *
 * Zephyr always provides a real errno.h, so src/flash_reader.c including it is
 * correct. The arm-none-eabi toolchain used for the cross-compile check has no
 * newlib and therefore no headers at all, which is deliberate: it is what
 * proves the glue needs no hosted environment. The three values below are the
 * ones the reader returns, with their usual numbers.
 *
 * This directory is on the include path for that one check and nothing else. It
 * must never be on the include path of a host build (which has a real errno.h)
 * or of a Zephyr build.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef PQVERIFY_TEST_STUB_BARE_ERRNO_H
#define PQVERIFY_TEST_STUB_BARE_ERRNO_H

#define EIO    5
#define ENODEV 19
#define EINVAL 22

#endif
