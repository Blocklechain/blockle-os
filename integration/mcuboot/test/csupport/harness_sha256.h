/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * SHA-256 for the host harness. FIPS 180-4. Self-checked at startup against
 * the two single-block examples from the standard, because a harness whose
 * hash is wrong reports a signature failure that looks like a bug in the code
 * under test.
 */
#ifndef HARNESS_SHA256_H
#define HARNESS_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} harness_sha256_ctx;

void harness_sha256_init(harness_sha256_ctx *ctx);
void harness_sha256_update(harness_sha256_ctx *ctx, const void *data, size_t len);
void harness_sha256_finish(harness_sha256_ctx *ctx, uint8_t out[32]);

/* 0 if the FIPS 180-4 known answers reproduce, non-zero otherwise. */
int harness_sha256_selftest(void);

#endif /* HARNESS_SHA256_H */
