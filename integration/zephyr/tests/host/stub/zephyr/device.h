/*
 * Minimal stand-in for <zephyr/device.h>, for the host test only.
 *
 * src/flash_reader.c uses `const struct device *` as an opaque handle and never
 * dereferences it, so an opaque struct is the whole of what it needs. This is
 * NOT a model of Zephyr's device model and must never be on an include path
 * that a real Zephyr build can see.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef PQVERIFY_TEST_STUB_ZEPHYR_DEVICE_H
#define PQVERIFY_TEST_STUB_ZEPHYR_DEVICE_H

struct device {
	const char *name;
};

#endif
