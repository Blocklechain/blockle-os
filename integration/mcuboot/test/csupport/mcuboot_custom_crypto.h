/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * MCUBOOT_USE_CUSTOM_CRYPTO backend for the host harness.
 *
 * The LMS signature type needs no asymmetric primitive from MCUboot -- the
 * verifier library owns that -- so the whole crypto contract this harness has
 * to satisfy is SHA-256, used for the image digest TLV and for the key hash.
 * It is supplied by harness_sha256.c rather than by mbedTLS so the harness has
 * no third-party dependency at all, and harness_sha256.c is checked against
 * the FIPS 180-4 examples before anything else runs.
 */
#ifndef MCUBOOT_CUSTOM_CRYPTO_H
#define MCUBOOT_CUSTOM_CRYPTO_H

#include <stdint.h>

#include "harness_sha256.h"

typedef harness_sha256_ctx bootutil_sha_context;

static inline int bootutil_sha_init(bootutil_sha_context *ctx)
{
    harness_sha256_init(ctx);
    return 0;
}

static inline int bootutil_sha_drop(bootutil_sha_context *ctx)
{
    (void)ctx;
    return 0;
}

static inline int bootutil_sha_update(bootutil_sha_context *ctx,
                                      const void *data, uint32_t data_len)
{
    harness_sha256_update(ctx, data, data_len);
    return 0;
}

static inline int bootutil_sha_finish(bootutil_sha_context *ctx,
                                      uint8_t *output)
{
    harness_sha256_finish(ctx, output);
    return 0;
}

#endif /* MCUBOOT_CUSTOM_CRYPTO_H */
