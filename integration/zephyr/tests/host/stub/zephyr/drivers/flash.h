/*
 * Stand-in for <zephyr/drivers/flash.h>, declaring the one function
 * src/flash_reader.c calls. The host test defines it over a RAM array, and can
 * make it fail on demand.
 *
 * The signature is Zephyr's: a disagreement with the real header would be a
 * compile error in a Zephyr build, which is the check that keeps this stub
 * honest.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef PQVERIFY_TEST_STUB_ZEPHYR_DRIVERS_FLASH_H
#define PQVERIFY_TEST_STUB_ZEPHYR_DRIVERS_FLASH_H

#include <stddef.h>

#include <zephyr/device.h>
#include <zephyr/types.h>

int flash_read(const struct device *dev, off_t offset, void *data, size_t len);

#endif
