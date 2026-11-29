/*
 * Stand-in for <zephyr/sys/printk.h>. On a board printk() goes to the console;
 * here it is printf, which is what makes the sample runnable on the host.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef PQVERIFY_TEST_STUB_ZEPHYR_SYS_PRINTK_H
#define PQVERIFY_TEST_STUB_ZEPHYR_SYS_PRINTK_H

#include <stdio.h>

#define printk printf

#endif
