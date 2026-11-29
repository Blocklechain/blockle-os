/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * The bootutil_keys table, built from imgtool's generated public key arrays.
 *
 * MCUboot's own boot/zephyr/keys.c does this with Zephyr's LISTIFY macros;
 * this harness has no Zephyr, so it spells the two entries out. The symbol
 * names -- lms_pub_key / lms_pub_key_len, and _2 for a second key -- are the
 * ones `imgtool getpub` emits, which is the point: nothing here renames
 * anything.
 */

#include <bootutil/sign_key.h>

extern const unsigned char lms_pub_key[];
extern unsigned int lms_pub_key_len;

const struct bootutil_key bootutil_keys[] = {
    { .key = lms_pub_key, .len = &lms_pub_key_len },
};

const int bootutil_key_cnt = sizeof(bootutil_keys) / sizeof(bootutil_keys[0]);
