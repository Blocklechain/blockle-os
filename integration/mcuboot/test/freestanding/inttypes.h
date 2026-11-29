/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 * Minimal declarations; see README.md in this directory.
 * The width-specific format macros MCUboot's log statements use. */
#ifndef FREESTANDING_INTTYPES_H
#define FREESTANDING_INTTYPES_H
#include <stdint.h>
#define PRId8   "d"
#define PRIu8   "u"
#define PRIx8   "x"
#define PRId16  "d"
#define PRIu16  "u"
#define PRIx16  "x"
#define PRId32  "ld"
#define PRIu32  "lu"
#define PRIx32  "lx"
#define PRId64  "lld"
#define PRIu64  "llu"
#define PRIx64  "llx"
#define PRIdPTR "d"
#define PRIuPTR "u"
#endif
