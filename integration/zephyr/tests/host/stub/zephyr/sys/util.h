/*
 * Stand-in for the one macro the sample uses from <zephyr/sys/util.h>.
 *
 * IS_ENABLED() is reproduced exactly as Zephyr defines it, because the whole
 * point of the macro is that it evaluates an undefined CONFIG_* to 0 inside a C
 * expression rather than failing to compile. A simplified version would test
 * something other than what the board tests.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef PQVERIFY_TEST_STUB_ZEPHYR_SYS_UTIL_H
#define PQVERIFY_TEST_STUB_ZEPHYR_SYS_UTIL_H

#define IS_ENABLED(config_macro) Z_IS_ENABLED1(config_macro)
#define Z_IS_ENABLED1(config_macro) Z_IS_ENABLED2(_XXXX##config_macro)
#define _XXXX1 _YYYY,
#define Z_IS_ENABLED2(one_or_two_args) Z_IS_ENABLED3(one_or_two_args 1, 0)
#define Z_IS_ENABLED3(ignore_this, val, ...) val

#endif
