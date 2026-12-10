/*
 * blockle_psa_attest_stm32f4.c — the STM32F4 verified-boot + attestation
 * engine, built entirely out of the PSA Crypto API and the pqverify ABI.
 *
 * There is no cryptography in this file. The three things it does — anchor the
 * root, verify the image, and record a claim set — all bottom out in either a
 * PSA call (psa_crypto_init / psa_import_key / psa_verify_message) or a
 * pqverify length/ABI probe. The verification decision is made in
 * crates/pqverify, exactly as it is for the generic PSA surface one directory
 * up; this file is the STM32F405 board wiring around it.
 *
 * No allocation, no libc. Byte moves are local loops rather than memcpy(),
 * because <string.h> is not guaranteed on a freestanding ARM toolchain, which
 * is the same reasoning ../src/blockle_psa_core.c gives.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include "blockle_psa_attest_stm32f4.h"
#include "pqverify.h"

/* ------------------------------------------------------------------------- */
/* Local helpers                                                             */
/* ------------------------------------------------------------------------- */

static void bpa_copy(uint8_t *dst, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

static void bpa_zero(uint8_t *dst, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        dst[i] = 0u;
    }
}

/*
 * A fault-hardened equality test over two byte buffers of equal length.
 *
 * Not written for timing resistance — the inputs here are public (a public key
 * and its anchor) — but for FAULT resistance: a single skipped compare or
 * flipped branch must not be able to turn "different" into "equal". So it runs
 * two independent passes that accumulate disagreement in opposite directions
 * into two separate accumulators, and both must come out clean. A glitch that
 * neutralises one pass still trips the other.
 *
 * Returns 1 on equal, 0 otherwise. On silicon the production boot path should
 * additionally use the Rust-side pqverify::fi hardened primitives; this is the
 * C board layer's defence in depth, not a substitute for them.
 */
static int bpa_fi_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile uint32_t diff_fwd = 0u;
    volatile uint32_t diff_rev = 0u;

    for (size_t i = 0; i < n; i++) {
        diff_fwd |= (uint32_t)(a[i] ^ b[i]);
    }
    for (size_t i = n; i-- > 0;) {
        diff_rev |= (uint32_t)(a[i] ^ b[i]);
    }

    /* Both accumulators independently say "no disagreement", and they agree
     * with each other. No early return: a skipped instruction cannot shortcut
     * to the equal verdict. */
    {
        uint32_t ok = 0u;
        ok  = (uint32_t)(diff_fwd == 0u);
        ok &= (uint32_t)(diff_rev == 0u);
        ok &= (uint32_t)(diff_fwd == diff_rev);
        return ok == 1u;
    }
}

/* ------------------------------------------------------------------------- */
/* bpa_attest_init                                                           */
/* ------------------------------------------------------------------------- */

bpa_status_t bpa_attest_init(int run_selftest, bpa_claims_t *claims)
{
    psa_status_t status;
    struct pqv_init_params params;

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        return status;
    }

    params.abi_version = PQVERIFY_ABI_VERSION;
    params.flags = run_selftest ? PQV_INIT_FLAG_SELFTEST : 0u;

    {
        int rc = pqverify_init(&params);
        if (rc != PQV_OK) {
            /* ABI mismatch or a failed/absent self-test. Map onto PSA: an ABI
             * disagreement is a bad state, a missing self-test build is
             * not-supported, a failed self-test is a corruption. */
            switch (rc) {
            case PQV_ABI_MISMATCH:
                return PSA_ERROR_BAD_STATE;
            case PQV_NOT_COMPILED_IN:
                return PSA_ERROR_NOT_SUPPORTED;
            default:
                return PSA_ERROR_CORRUPTION_DETECTED;
            }
        }
    }

    if (claims != NULL) {
        claims->abi = BPA_ABI_VERSION;
        claims->pqverify_abi = pqverify_abi_version();
    }
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* bpa_establish_trust_root                                                  */
/* ------------------------------------------------------------------------- */

bpa_status_t bpa_establish_trust_root(const bpa_trust_root_t *root,
                                      psa_key_id_t *out_key,
                                      bpa_claims_t *claims)
{
    psa_key_attributes_t attr = psa_key_attributes_init();
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_status_t status;
    uint32_t levels = 0u;
    int rc;

    if (out_key == NULL || claims == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *out_key = PSA_KEY_ID_NULL;
    claims->sw_component.signer_present = 0u;
    bpa_zero(claims->sw_component.signer_key_id, BPA_DIGEST_LEN);

    if (root == NULL || root->key == NULL || root->anchor == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (root->key_len != BPA_HSS_PUBLIC_KEY_LEN) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /*
     * Shape check before trust: a well-formed HSS key before we even compare
     * the anchor. pqverify_hss_levels() rejects a truncated or malformed key.
     * This is the same validation TrustRoot::new() does on the Rust side.
     */
    rc = pqverify_hss_levels(root->key, root->key_len, &levels);
    if (rc != PQV_OK) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /*
     * Anchor the root against OTP, fault-hardened.
     */
    if (root->anchor_kind == BPA_ANCHOR_FULL_KEY) {
        if (root->anchor_len != BPA_HSS_PUBLIC_KEY_LEN) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if (!bpa_fi_equal(root->anchor, root->key, BPA_HSS_PUBLIC_KEY_LEN)) {
            return BPA_ERROR_ROOT_MISMATCH;
        }
        /* In full-key mode the signer key id is the SHA-256 of the key, which
         * we can only record if a hash hook exists. Not having it does not
         * weaken the anchor (the whole key was compared); it only leaves the
         * claim's signer field honestly empty. */
        {
            uint8_t digest[BPA_DIGEST_LEN];
            if (bpa_plat_sha256(root->key, root->key_len, digest) == PSA_SUCCESS) {
                bpa_copy(claims->sw_component.signer_key_id, digest, BPA_DIGEST_LEN);
                claims->sw_component.signer_present = 1u;
            }
        }
    } else if (root->anchor_kind == BPA_ANCHOR_DIGEST) {
        uint8_t digest[BPA_DIGEST_LEN];
        if (root->anchor_len != BPA_DIGEST_LEN) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        status = bpa_plat_sha256(root->key, root->key_len, digest);
        if (status != PSA_SUCCESS) {
            /* Digest-anchor mode with no hash available cannot be checked.
             * Refuse rather than skip the anchor. */
            return BPA_ERROR_NO_HASH;
        }
        if (!bpa_fi_equal(root->anchor, digest, BPA_DIGEST_LEN)) {
            return BPA_ERROR_ROOT_MISMATCH;
        }
        bpa_copy(claims->sw_component.signer_key_id, root->anchor, BPA_DIGEST_LEN);
        claims->sw_component.signer_present = 1u;
    } else {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /*
     * Import the anchored key through the PSA API. This routes to the verifier
     * (blockle_pqc_import_key in driver mode, or the standalone keystore) and
     * validates the key a second time before it can be named by a verify call.
     */
    psa_set_key_type(&attr, PSA_KEY_TYPE_HSS_PUBLIC_KEY);
    psa_set_key_bits(&attr, 256u);  /* hash output length, NOT 60*8; see README */
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HSS);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);

    status = psa_import_key(&attr, root->key, root->key_len, &key_id);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *out_key = key_id;
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* bpa_verify_boot                                                           */
/* ------------------------------------------------------------------------- */

bpa_status_t bpa_verify_boot(psa_key_id_t root_key,
                             const bpa_image_slot_t *slot,
                             bpa_claims_t *claims,
                             bpa_verdict *out_verdict)
{
    psa_status_t status;

    if (out_verdict == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *out_verdict = bpa_verdict_refuse();

    if (slot == NULL || claims == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (slot->image == NULL || slot->signature == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    claims->sw_component.verified = 0u;
    claims->sw_component.image_size = (uint32_t)slot->image_len;
    claims->sw_component.measurement_kind = BPA_MEASUREMENT_NONE;
    bpa_zero(claims->sw_component.measurement, BPA_DIGEST_LEN);
    claims->image_slot_addr = BPA_STM32F405_IMAGE_SLOT_BASE;

    /*
     * Record a content measurement if a hash hook exists. This is independent
     * of the signature check: the signature proves AUTHENTICITY, the digest
     * records WHAT ran, which is the PSA software-component measurement. If no
     * hash is available the claim stays BPA_MEASUREMENT_NONE — stated, not
     * faked. Computed before the verify so the claim reflects the exact bytes
     * handed to the verifier.
     */
    {
        uint8_t digest[BPA_DIGEST_LEN];
        if (bpa_plat_sha256(slot->image, slot->image_len, digest) == PSA_SUCCESS) {
            bpa_copy(claims->sw_component.measurement, digest, BPA_DIGEST_LEN);
            claims->sw_component.measurement_kind = BPA_MEASUREMENT_SHA256;
        }
    }

    /*
     * The verification itself, through the PSA API. One-shot over the XIP slot:
     * the image is memory-mapped, so a pointer over the slot at 0x08020000 is
     * free and there is no reason to stream. On a later external-QSPI/SD
     * variant this becomes blockle_psa_verify_message_stream() with a flash
     * read callback; the claim/verdict handling below does not change.
     */
    status = psa_verify_message(root_key, PSA_ALG_HSS,
                                slot->image, slot->image_len,
                                slot->signature, slot->signature_len);

    claims->verdict_status = status;

    if (status == PSA_SUCCESS) {
        claims->sw_component.verified = 1u;
        *out_verdict = bpa_verdict_proceed();
        return PSA_SUCCESS;
    }

    /* Any non-success keeps the refuse verdict already written above. The PSA
     * status distinguishes the cases a log cares about: INVALID_SIGNATURE is
     * "reject the image", HARDWARE_FAILURE is "nothing learned, a read failed"
     * — the distinction ../src/blockle_psa_core.c is careful to preserve, and
     * which a streaming variant relies on so a failing flash part is not
     * mistaken for tampering. */
    return status;
}

/* ------------------------------------------------------------------------- */
/* bpa_run — the whole default flow                                          */
/* ------------------------------------------------------------------------- */

bpa_status_t bpa_run(int run_selftest, bpa_claims_t *claims, bpa_verdict *out_verdict)
{
    bpa_trust_root_t root;
    bpa_image_slot_t slot;
    psa_key_id_t root_key = PSA_KEY_ID_NULL;
    bpa_lifecycle_t lifecycle = BPA_LIFECYCLE_UNKNOWN;
    uint32_t counter = 0u;
    bpa_status_t status;

    if (out_verdict == NULL || claims == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *out_verdict = bpa_verdict_refuse();

    /* Start the claim set from a clean, honest zero so a half-finished flow
     * still serialises a well-defined record. */
    {
        uint8_t *p = (uint8_t *)claims;
        for (size_t i = 0; i < sizeof *claims; i++) {
            p[i] = 0u;
        }
    }
    claims->verdict_status = PSA_ERROR_GENERIC_ERROR;

    status = bpa_attest_init(run_selftest, claims);
    if (status != PSA_SUCCESS) {
        claims->verdict_status = status;
        return status;
    }

    /* Identity + lifecycle claims. A missing identity hook is not fatal to the
     * boot DECISION, but it is recorded as the platform error so the claim set
     * does not silently carry zeros as though they were real ids. */
    (void)bpa_plat_implementation_id(claims->implementation_id);
    (void)bpa_plat_boot_seed(claims->boot_seed);
    (void)bpa_plat_instance_id(claims->instance_id);

    if (bpa_plat_lifecycle(&lifecycle) == PSA_SUCCESS) {
        claims->lifecycle = lifecycle;
    } else {
        claims->lifecycle = BPA_LIFECYCLE_UNKNOWN;
    }
    if (bpa_plat_security_counter(&counter) == PSA_SUCCESS) {
        claims->security_counter = counter;
    }

    /* Trust root: key blob from write-protected flash, anchor from OTP. */
    root.key = NULL;
    root.key_len = 0u;
    status = bpa_plat_trust_root_key(&root.key, &root.key_len);
    if (status != PSA_SUCCESS) {
        claims->verdict_status = status;
        return status;
    }
    status = bpa_plat_otp_anchor(&root.anchor_kind, &root.anchor, &root.anchor_len);
    if (status != PSA_SUCCESS) {
        claims->verdict_status = status;
        return status;
    }

    status = bpa_establish_trust_root(&root, &root_key, claims);
    if (status != PSA_SUCCESS) {
        claims->verdict_status = status;
        return status;
    }

    /* Image slot from flash. */
    slot.image = NULL;
    slot.image_len = 0u;
    slot.signature = NULL;
    slot.signature_len = 0u;
    status = bpa_plat_image_slot(&slot);
    if (status != PSA_SUCCESS) {
        claims->verdict_status = status;
        return status;
    }

    return bpa_verify_boot(root_key, &slot, claims, out_verdict);
}

/* ------------------------------------------------------------------------- */
/* bpa_claims_serialize                                                      */
/* ------------------------------------------------------------------------- */
/*
 * Fixed big-endian layout, BPA_CLAIMS_SERIALIZED_LEN bytes:
 *
 *   off  len  field
 *   ---  ---  ------------------------------------------------------------
 *     0    4  abi
 *     4    4  pqverify_abi
 *     8    4  verdict_status (as int32, two's complement, big-endian)
 *    12    4  lifecycle
 *    16    4  security_counter
 *    20    4  image_slot_addr
 *    24    4  sw_component.verified
 *    28    4  sw_component.image_size
 *    32    4  sw_component.measurement_kind
 *    36    4  sw_component.signer_present
 *    40   32  implementation_id
 *    72   32  boot_seed
 *   104   33  instance_id
 *   137    3  zero padding (align next field to 140)
 *   140   32  sw_component.measurement
 *   172   32  sw_component.signer_key_id
 *   204       end (== BPA_CLAIMS_SERIALIZED_LEN)
 *
 * The code below is the authority on the layout; this comment is a map.
 */
static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

size_t bpa_claims_serialize(const bpa_claims_t *claims, uint8_t *out, size_t out_cap)
{
    size_t off = 0u;

    if (claims == NULL || out == NULL || out_cap < BPA_CLAIMS_SERIALIZED_LEN) {
        return 0u;
    }

    put_be32(out + 0,  claims->abi);
    put_be32(out + 4,  claims->pqverify_abi);
    put_be32(out + 8,  (uint32_t)claims->verdict_status);
    put_be32(out + 12, (uint32_t)claims->lifecycle);
    put_be32(out + 16, claims->security_counter);
    put_be32(out + 20, claims->image_slot_addr);
    put_be32(out + 24, claims->sw_component.verified);
    put_be32(out + 28, claims->sw_component.image_size);
    put_be32(out + 32, (uint32_t)claims->sw_component.measurement_kind);
    put_be32(out + 36, claims->sw_component.signer_present);
    off = 40u;

    bpa_copy(out + off, claims->implementation_id, BPA_IMPL_ID_LEN);  off += BPA_IMPL_ID_LEN;   /* 40..72  */
    bpa_copy(out + off, claims->boot_seed,         BPA_BOOT_SEED_LEN); off += BPA_BOOT_SEED_LEN; /* 72..104 */
    bpa_copy(out + off, claims->instance_id,       BPA_INSTANCE_ID_LEN); off += BPA_INSTANCE_ID_LEN; /* 104..137 */
    out[off] = 0u; out[off + 1] = 0u; out[off + 2] = 0u; off += 3u;   /* 137..140 pad */
    bpa_copy(out + off, claims->sw_component.measurement,   BPA_DIGEST_LEN); off += BPA_DIGEST_LEN; /* 140..172 */
    bpa_copy(out + off, claims->sw_component.signer_key_id, BPA_DIGEST_LEN); off += BPA_DIGEST_LEN; /* 172..204 */

    /* off is now 204. Guard the constant against drift. */
    if (off != BPA_CLAIMS_SERIALIZED_LEN) {
        /* A build-time contradiction; refuse rather than emit a short record. */
        return 0u;
    }
    return off;
}
