/*
 * psa_verify_test.c — drive pqverify through the PSA Crypto API entry points.
 *
 * The question this test answers is not "does the verifier work" — that is
 * settled by the RFC 8554 Appendix F vectors in crates/pqverify/tests. It is
 * "does a vendor who calls psa_import_key() and psa_verify_message() get the
 * right answers, including the right wrong answers". A translation layer that
 * returns PSA_ERROR_INVALID_ARGUMENT where PSA_ERROR_INVALID_SIGNATURE belongs
 * is a layer that turns a rejected image into a retry loop, and no amount of
 * correct cryptography underneath fixes that.
 *
 * So the bulk of what follows is the failure paths, and every expected status
 * is spelled out rather than being "not success".
 *
 * Input is the official RFC 8554 Appendix F Test Case 1 vector: a two-level
 * HSS public key, a 162-byte message and a 2644-byte signature. The vector
 * directory is argv[1]. Run via `make test` in this directory.
 *
 * This test is a host program. It uses stdio and exits with a count of
 * failures; the library it exercises uses neither.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blockle_psa.h"

#ifndef BLOCKLE_PSA_STANDALONE
#error "this test exercises standalone mode; build with -DBLOCKLE_PSA_STANDALONE"
#endif

#define MAX_VECTOR 8192

/*
 * Test Case 1's inner LMS signature length: LMS_SHA256_M32_H5 with
 * LMOTS_SHA256_N32_W8 is 4 + 1124 + 4 + 5*32 = 1292. The vector's layout is
 *
 *     Nspk(4) | sig[0](1292) | pub[1](56) | sig[1](1292)
 *
 * so sig[0] is a genuine single-level LMS signature by the top-level key over
 * the 56-byte level-1 public key — an official LMS vector lifted out of an
 * official HSS one, which is the only way to get one, since RFC 8554 prints no
 * bare LMS test case.
 */
#define INNER_SIG_LEN 1292u

/* ------------------------------------------------------------------------- */
/* Harness                                                                   */
/* ------------------------------------------------------------------------- */

static int failures;
static int checks;

static void check(const char *what, psa_status_t got, psa_status_t want)
{
    checks++;
    if (got == want) {
        printf("  ok    %-52s %s\n", what, blockle_psa_strstatus(got));
    } else {
        failures++;
        printf("  FAIL  %-52s got %s (%d), wanted %s (%d)\n",
               what,
               blockle_psa_strstatus(got), (int)got,
               blockle_psa_strstatus(want), (int)want);
    }
}

static void check_sz(const char *what, size_t got, size_t want)
{
    checks++;
    if (got == want) {
        printf("  ok    %-52s %zu\n", what, got);
    } else {
        failures++;
        printf("  FAIL  %-52s got %zu, wanted %zu\n", what, got, want);
    }
}

static void check_true(const char *what, int cond)
{
    checks++;
    if (cond) {
        printf("  ok    %-52s\n", what);
    } else {
        failures++;
        printf("  FAIL  %-52s\n", what);
    }
}

static void section(const char *name)
{
    printf("\n%s\n", name);
}

static size_t load(const char *dir, const char *name, uint8_t *out, size_t cap)
{
    char path[1024];
    FILE *f;
    size_t n;

    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        exit(2);
    }
    n = fread(out, 1, cap, f);
    fclose(f);
    if (n == 0) {
        fprintf(stderr, "%s is empty\n", path);
        exit(2);
    }
    return n;
}

/* ------------------------------------------------------------------------- */
/* A reader for the streaming extension, shaped like a flash driver           */
/* ------------------------------------------------------------------------- */

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t offset;
    size_t step;          /* bytes per call, before clamping to dst_cap     */
    unsigned long calls;
    int fail_at;          /* call number to fail on, or -1                  */
    int overstate;        /* claim to have written more than we did         */
} reader_state;

static void reader_init(reader_state *s, const uint8_t *data, size_t len, size_t step)
{
    s->data = data;
    s->len = len;
    s->offset = 0;
    s->step = step;
    s->calls = 0;
    s->fail_at = -1;
    s->overstate = 0;
}

static int reader(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    reader_state *s = (reader_state *)context;
    size_t remaining;
    size_t take;

    if (s->fail_at >= 0 && s->calls >= (unsigned long)s->fail_at) {
        return -5; /* errno-shaped; the value is not interpreted */
    }
    s->calls++;

    remaining = s->len - s->offset;
    take = s->step;
    if (take > dst_cap) {
        take = dst_cap;
    }
    if (take > remaining) {
        take = remaining;
    }
    memcpy(dst, s->data + s->offset, take);
    s->offset += take;

    *out_len = s->overstate ? dst_cap + 1 : take;
    return 0;
}

/* ------------------------------------------------------------------------- */

static psa_key_attributes_t hss_attributes(void)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_HSS_PUBLIC_KEY);
    psa_set_key_algorithm(&a, PSA_ALG_HSS);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_MESSAGE | PSA_KEY_USAGE_EXPORT);
    return a;
}

static psa_key_attributes_t lms_attributes(void)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_LMS_PUBLIC_KEY);
    psa_set_key_algorithm(&a, PSA_ALG_LMS);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_MESSAGE);
    return a;
}

int main(int argc, char **argv)
{
    static uint8_t pub[MAX_VECTOR];
    static uint8_t msg[MAX_VECTOR];
    static uint8_t sig[MAX_VECTOR];
    static uint8_t scratch[512];
    static uint8_t exported[MAX_VECTOR];
    static uint8_t tampered[MAX_VECTOR];
    const char *dir;
    size_t pub_len;
    size_t msg_len;
    size_t sig_len;
    psa_key_id_t hss_key = PSA_KEY_ID_NULL;
    psa_key_id_t lms_key = PSA_KEY_ID_NULL;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <vector-dir>\n", argv[0]);
        return 2;
    }
    dir = argv[1];

    pub_len = load(dir, "tc1_pub.bin", pub, sizeof pub);
    msg_len = load(dir, "tc1_msg.bin", msg, sizeof msg);
    sig_len = load(dir, "tc1_sig.bin", sig, sizeof sig);

    printf("PSA Crypto API surface over pqverify\n");
    printf("  pqverify ABI                 %u (header %u)\n",
           pqverify_abi_version(), PQVERIFY_ABI_VERSION);
    printf("  ML-DSA compiled in           %s\n",
           pqverify_has_mldsa() ? "yes" : "no");
    printf("  key slots / max key bytes    %d / %d\n",
           (int)BLOCKLE_PSA_KEY_SLOTS, (int)BLOCKLE_PSA_MAX_KEY_BYTES);
    printf("  RFC 8554 TC1 vector          pub=%zu msg=%zu sig=%zu\n",
           pub_len, msg_len, sig_len);

    /* --------------------------------------------------------------------- */
    section("Identifiers, against the PSA Certified Crypto API 1.3 PQC Extension");
    /* --------------------------------------------------------------------- */

    /*
     * Transcribed values, asserted. A typo in an identifier produces a clean
     * PSA_ERROR_NOT_SUPPORTED from a conforming core rather than a visible
     * failure, so the numbers are checked here where a mistake is loud.
     */
    check_sz("PSA_KEY_TYPE_LMS_PUBLIC_KEY", PSA_KEY_TYPE_LMS_PUBLIC_KEY, 0x4007);
    check_sz("PSA_KEY_TYPE_HSS_PUBLIC_KEY", PSA_KEY_TYPE_HSS_PUBLIC_KEY, 0x4008);
    check_sz("PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY", PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY, 0x4002);
    check_sz("PSA_KEY_TYPE_ML_DSA_KEY_PAIR", PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 0x7002);
    check_sz("PSA_ALG_LMS", PSA_ALG_LMS, 0x06004800);
    check_sz("PSA_ALG_HSS", PSA_ALG_HSS, 0x06004900);
    check_sz("PSA_ALG_ML_DSA", PSA_ALG_ML_DSA, 0x06004400);
    check_sz("PSA_ALG_DETERMINISTIC_ML_DSA", PSA_ALG_DETERMINISTIC_ML_DSA, 0x06004500);
    check_sz("PSA_ALG_HASH_ML_DSA(SHA-512)", PSA_ALG_HASH_ML_DSA(0x0a), 0x0600460a);

    /* Not in a vendor-defined range. Both flags must be clear. */
    check_true("no key type uses PSA_KEY_TYPE_VENDOR_FLAG",
               (PSA_KEY_TYPE_LMS_PUBLIC_KEY & 0x8000u) == 0
               && (PSA_KEY_TYPE_HSS_PUBLIC_KEY & 0x8000u) == 0
               && (PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY & 0x8000u) == 0);
    check_true("no algorithm uses PSA_ALG_VENDOR_FLAG",
               (PSA_ALG_LMS & 0x80000000u) == 0
               && (PSA_ALG_HSS & 0x80000000u) == 0
               && (PSA_ALG_ML_DSA & 0x80000000u) == 0);

    /* key_bits is a security strength / hash length, not a key length. */
    check_sz("LMS key_bits", BLOCKLE_PSA_LMS_KEY_BITS, 256);
    check_sz("ML-DSA-44 key_bits", BLOCKLE_PSA_ML_DSA_44_KEY_BITS, 128);

    /* --------------------------------------------------------------------- */
    section("The pqverify -> PSA status mapping");
    /* --------------------------------------------------------------------- */

    check("PQV_OK", blockle_psa_status_from_pqv(PQV_OK), PSA_SUCCESS);
    check("PQV_INVALID_SIGNATURE",
          blockle_psa_status_from_pqv(PQV_INVALID_SIGNATURE),
          PSA_ERROR_INVALID_SIGNATURE);
    /* A malformed signature must reject the image, not look like a bad call. */
    check("PQV_BAD_ENCODING is a bad signature, not a bad arg",
          blockle_psa_status_from_pqv(PQV_BAD_ENCODING),
          PSA_ERROR_INVALID_SIGNATURE);
    check("PQV_LEVEL_MISMATCH",
          blockle_psa_status_from_pqv(PQV_LEVEL_MISMATCH),
          PSA_ERROR_INVALID_SIGNATURE);
    /* An I/O failure is not a verdict on the signature. */
    check("PQV_READER_FAILED is not INVALID_SIGNATURE",
          blockle_psa_status_from_pqv(PQV_READER_FAILED),
          PSA_ERROR_HARDWARE_FAILURE);
    check("PQV_UNSUPPORTED_PARAMETER_SET",
          blockle_psa_status_from_pqv(PQV_UNSUPPORTED_PARAMETER_SET),
          PSA_ERROR_NOT_SUPPORTED);
    check("PQV_NOT_COMPILED_IN",
          blockle_psa_status_from_pqv(PQV_NOT_COMPILED_IN),
          PSA_ERROR_NOT_SUPPORTED);
    check("PQV_ABI_MISMATCH",
          blockle_psa_status_from_pqv(PQV_ABI_MISMATCH),
          PSA_ERROR_BAD_STATE);
    check("PQV_INTERNAL",
          blockle_psa_status_from_pqv(PQV_INTERNAL),
          PSA_ERROR_CORRUPTION_DETECTED);
    /* A code from a newer pqverify must never come back as success. */
    check("an unknown pqverify code",
          blockle_psa_status_from_pqv(-9999),
          PSA_ERROR_GENERIC_ERROR);

    /* --------------------------------------------------------------------- */
    section("Before psa_crypto_init()");
    /* --------------------------------------------------------------------- */

    {
        psa_key_attributes_t a = hss_attributes();
        psa_key_id_t k = PSA_KEY_ID_NULL;
        check("import before init", psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_BAD_STATE);
        check("verify before init",
              psa_verify_message(1, PSA_ALG_HSS, msg, msg_len, sig, sig_len),
              PSA_ERROR_BAD_STATE);
    }

    check("psa_crypto_init", psa_crypto_init(), PSA_SUCCESS);

    /* --------------------------------------------------------------------- */
    section("Import: HSS, the RFC 8554 TC1 public key");
    /* --------------------------------------------------------------------- */

    {
        psa_key_attributes_t a = hss_attributes();
        check("import", psa_import_key(&a, pub, pub_len, &hss_key), PSA_SUCCESS);
        check_true("key id is not PSA_KEY_ID_NULL", hss_key != PSA_KEY_ID_NULL);
        check_true("key id is in the vendor range",
                   hss_key >= PSA_KEY_ID_VENDOR_MIN && hss_key <= PSA_KEY_ID_VENDOR_MAX);
    }

    {
        psa_key_attributes_t got = PSA_KEY_ATTRIBUTES_INIT;
        check("get_key_attributes", psa_get_key_attributes(hss_key, &got), PSA_SUCCESS);
        check_sz("  type round-trips", psa_get_key_type(&got),
                 PSA_KEY_TYPE_HSS_PUBLIC_KEY);
        check_sz("  algorithm round-trips", psa_get_key_algorithm(&got), PSA_ALG_HSS);
        /* bits was left at 0 by the caller and deduced from the key data. */
        check_sz("  bits deduced from the key data", psa_get_key_bits(&got), 256);
        check_sz("  id matches", psa_get_key_id(&got), hss_key);
    }

    {
        size_t out_len = 0;
        check("export_public_key",
              psa_export_public_key(hss_key, exported, sizeof exported, &out_len),
              PSA_SUCCESS);
        check_sz("  exported length", out_len, pub_len);
        check_true("  exported bytes are the imported bytes",
                   memcmp(exported, pub, pub_len) == 0);

        check("export into a 10-byte buffer",
              psa_export_public_key(hss_key, exported, 10, &out_len),
              PSA_ERROR_BUFFER_TOO_SMALL);
    }

    /* --------------------------------------------------------------------- */
    section("psa_verify_message: HSS");
    /* --------------------------------------------------------------------- */

    check("verify the official vector",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, sig, sig_len),
          PSA_SUCCESS);

    memcpy(tampered, msg, msg_len);
    tampered[msg_len / 2] ^= 0x01u;
    check("one bit flipped in the message",
          psa_verify_message(hss_key, PSA_ALG_HSS, tampered, msg_len, sig, sig_len),
          PSA_ERROR_INVALID_SIGNATURE);

    memcpy(tampered, sig, sig_len);
    tampered[sig_len / 2] ^= 0x01u;
    check("one bit flipped in the signature",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, tampered, sig_len),
          PSA_ERROR_INVALID_SIGNATURE);

    /* A truncated signature is a rejected image, not a misuse of the API. If
     * this were PSA_ERROR_INVALID_ARGUMENT a caller retrying on anything other
     * than INVALID_SIGNATURE would loop on a corrupt download. */
    check("signature truncated by one byte",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, sig, sig_len - 1),
          PSA_ERROR_INVALID_SIGNATURE);
    check("signature with one byte too many",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, sig, sig_len + 1),
          PSA_ERROR_INVALID_SIGNATURE);
    check("zero-length signature",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, sig, 0),
          PSA_ERROR_INVALID_SIGNATURE);
    check("empty message against a real signature",
          psa_verify_message(hss_key, PSA_ALG_HSS, NULL, 0, sig, sig_len),
          PSA_ERROR_INVALID_SIGNATURE);
    check("NULL message with a non-zero length",
          psa_verify_message(hss_key, PSA_ALG_HSS, NULL, msg_len, sig, sig_len),
          PSA_ERROR_INVALID_ARGUMENT);
    check("NULL signature with a non-zero length",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, NULL, sig_len),
          PSA_ERROR_INVALID_ARGUMENT);

    /* The key type and the algorithm must agree. */
    check("HSS key, LMS algorithm",
          psa_verify_message(hss_key, PSA_ALG_LMS, msg, msg_len, sig, sig_len),
          PSA_ERROR_INVALID_ARGUMENT);
    check("HSS key, ML-DSA algorithm",
          psa_verify_message(hss_key, PSA_ALG_ML_DSA, msg, msg_len, sig, sig_len),
          PSA_ERROR_INVALID_ARGUMENT);
    check("HSS key, an algorithm from no registry",
          psa_verify_message(hss_key, 0x06004f00u, msg, msg_len, sig, sig_len),
          PSA_ERROR_INVALID_ARGUMENT);

    /* --------------------------------------------------------------------- */
    section("psa_verify_hash: message-only schemes say so");
    /* --------------------------------------------------------------------- */

    {
        uint8_t digest[32];
        memset(digest, 0x5a, sizeof digest);

        /* The PQC Extension: PSA_ALG_LMS and PSA_ALG_HSS "can only be used
         * with the psa_verify_message() function". */
        check("verify_hash with PSA_ALG_HSS",
              psa_verify_hash(hss_key, PSA_ALG_HSS, digest, sizeof digest,
                              sig, sig_len),
              PSA_ERROR_INVALID_ARGUMENT);
        /* A HashML-DSA algorithm against an HSS key is a type/algorithm
         * mismatch first and foremost, and that is what gets reported. */
        check("verify_hash, HSS key, HashML-DSA algorithm",
              psa_verify_hash(hss_key, PSA_ALG_HASH_ML_DSA(0x0a), digest,
                              sizeof digest, sig, sig_len),
              PSA_ERROR_INVALID_ARGUMENT);

        /*
         * HashML-DSA against an ML-DSA key is the case that has to be
         * distinguishable: the combination is legal and usable with
         * psa_verify_hash(), and this build simply cannot do it. Driven
         * through the driver entry point because it needs ML-DSA attributes,
         * and PSA_ERROR_NOT_SUPPORTED is also what tells a PSA core to try
         * another driver that may know how.
         */
        {
            psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
            psa_set_key_type(&a, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
            psa_set_key_algorithm(&a, PSA_ALG_HASH_ML_DSA(0x0a));
            psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
            check("verify_hash, ML-DSA key, HashML-DSA algorithm",
                  blockle_pqc_verify_hash(&a, pub, pub_len,
                                          PSA_ALG_HASH_ML_DSA(0x0a),
                                          digest, sizeof digest, sig, sig_len),
                  PSA_ERROR_NOT_SUPPORTED);
            /* And pure ML-DSA is message-only, like LMS and HSS. */
            check("verify_hash, ML-DSA key, pure ML-DSA algorithm",
                  blockle_pqc_verify_hash(&a, pub, pub_len, PSA_ALG_ML_DSA,
                                          digest, sizeof digest, sig, sig_len),
                  PSA_ERROR_INVALID_ARGUMENT);
        }
    }

    /* --------------------------------------------------------------------- */
    section("Import: LMS, the inner single-level vector");
    /* --------------------------------------------------------------------- */

    /*
     * The top-level LMS key is pub+4; it signs the 56-byte level-1 public key
     * that sits inside the signature. That pair is an LMS vector with the same
     * provenance as the HSS one.
     */
    {
        psa_key_attributes_t a = lms_attributes();
        check("import the top-level LMS key",
              psa_import_key(&a, pub + 4, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE, &lms_key),
              PSA_SUCCESS);
    }

    check("verify the inner LMS signature",
          psa_verify_message(lms_key, PSA_ALG_LMS,
                             sig + 4 + INNER_SIG_LEN, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE,
                             sig + 4, INNER_SIG_LEN),
          PSA_SUCCESS);

    /*
     * An LMS signature has exactly one valid length for a given key, and the
     * layer rejects any other length before hashing a byte. That is what lets
     * a bootloader refuse an over-long download instead of streaming it.
     */
    check("LMS signature one byte short",
          psa_verify_message(lms_key, PSA_ALG_LMS,
                             sig + 4 + INNER_SIG_LEN, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE,
                             sig + 4, INNER_SIG_LEN - 1),
          PSA_ERROR_INVALID_SIGNATURE);
    check("LMS signature one byte long",
          psa_verify_message(lms_key, PSA_ALG_LMS,
                             sig + 4 + INNER_SIG_LEN, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE,
                             sig + 4, INNER_SIG_LEN + 1),
          PSA_ERROR_INVALID_SIGNATURE);
    check("LMS key, HSS algorithm",
          psa_verify_message(lms_key, PSA_ALG_HSS,
                             sig + 4 + INNER_SIG_LEN, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE,
                             sig + 4, INNER_SIG_LEN),
          PSA_ERROR_INVALID_ARGUMENT);

    /* --------------------------------------------------------------------- */
    section("Import validation");
    /* --------------------------------------------------------------------- */

    {
        psa_key_attributes_t a;
        psa_key_id_t k = PSA_KEY_ID_NULL;
        static uint8_t bad[MAX_VECTOR];

        a = lms_attributes();
        check("LMS key one byte short",
              psa_import_key(&a, pub + 4, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE - 1, &k),
              PSA_ERROR_INVALID_ARGUMENT);

        /* A 60-byte HSS key offered as an LMS key. */
        a = lms_attributes();
        check("HSS key data with the LMS key type",
              psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_INVALID_ARGUMENT);

        /* A 56-byte LMS key offered as an HSS key. */
        a = hss_attributes();
        check("LMS key data with the HSS key type",
              psa_import_key(&a, pub + 4, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE, &k),
              PSA_ERROR_INVALID_ARGUMENT);

        /*
         * A well-formed LMS key naming a parameter set that is not in the RFC
         * 8554 registry. Caught at import, which is the whole reason the
         * typecodes are parsed here rather than the length being checked: this
         * failure happens while somebody is watching, not at the first
         * firmware update in the field.
         */
        memcpy(bad, pub + 4, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE);
        bad[0] = 0x00; bad[1] = 0x00; bad[2] = 0x00; bad[3] = 0xff;
        a = lms_attributes();
        check("LMS typecode outside the RFC 8554 registry",
              psa_import_key(&a, bad, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE, &k),
              PSA_ERROR_NOT_SUPPORTED);

        /* Same, inside an HSS key: the inner LMS typecodes are checked too. */
        memcpy(bad, pub, pub_len);
        bad[4] = 0x00; bad[5] = 0x00; bad[6] = 0x00; bad[7] = 0xff;
        a = hss_attributes();
        check("HSS key whose inner LMS typecode is unknown",
              psa_import_key(&a, bad, pub_len, &k),
              PSA_ERROR_NOT_SUPPORTED);

        /* An HSS level count of zero, and one above RFC 8554's maximum of 8. */
        memcpy(bad, pub, pub_len);
        bad[0] = 0; bad[1] = 0; bad[2] = 0; bad[3] = 0;
        a = hss_attributes();
        check("HSS key declaring zero levels",
              psa_import_key(&a, bad, pub_len, &k),
              PSA_ERROR_INVALID_ARGUMENT);

        memcpy(bad, pub, pub_len);
        bad[0] = 0; bad[1] = 0; bad[2] = 0; bad[3] = 9;
        a = hss_attributes();
        check("HSS key declaring nine levels",
              psa_import_key(&a, bad, pub_len, &k),
              PSA_ERROR_INVALID_ARGUMENT);

        /* A declared size that disagrees with the key data is reported, not
         * quietly corrected. */
        a = hss_attributes();
        psa_set_key_bits(&a, 192);
        check("declared bits of 192 on a SHA-256 key",
              psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_INVALID_ARGUMENT);

        a = hss_attributes();
        psa_set_key_bits(&a, 256);
        check("declared bits of 256 agree", psa_import_key(&a, pub, pub_len, &k),
              PSA_SUCCESS);
        check("  destroy it again", psa_destroy_key(k), PSA_SUCCESS);

        /* A policy naming an algorithm the key type cannot use. */
        a = hss_attributes();
        psa_set_key_algorithm(&a, PSA_ALG_LMS);
        check("HSS key type with an LMS policy",
              psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_INVALID_ARGUMENT);

        /* Key types this library does not implement. */
        a = hss_attributes();
        psa_set_key_type(&a, PSA_KEY_TYPE_ML_DSA_KEY_PAIR);
        check("a key pair type (there is no signing here)",
              psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_NOT_SUPPORTED);

        a = hss_attributes();
        psa_set_key_type(&a, (psa_key_type_t)0x400b); /* XMSS, per the extension */
        check("PSA_KEY_TYPE_XMSS_PUBLIC_KEY (not implemented)",
              psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_NOT_SUPPORTED);

        /* No persistent storage in this build, so say so rather than lie. */
        a = hss_attributes();
        psa_set_key_lifetime(&a, PSA_KEY_LIFETIME_PERSISTENT);
        check("a persistent lifetime",
              psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_NOT_SUPPORTED);

        a = hss_attributes();
        psa_set_key_id(&a, 0x100);
        check("a caller-chosen key identifier",
              psa_import_key(&a, pub, pub_len, &k),
              PSA_ERROR_NOT_SUPPORTED);

        check("NULL out-parameter", psa_import_key(&a, pub, pub_len, NULL),
              PSA_ERROR_INVALID_ARGUMENT);
    }

    /* --------------------------------------------------------------------- */
    section("Key policy");
    /* --------------------------------------------------------------------- */

    {
        psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_id_t k = PSA_KEY_ID_NULL;
        size_t out_len = 0;

        /* A key that may be exported but not used to verify. */
        psa_set_key_type(&a, PSA_KEY_TYPE_HSS_PUBLIC_KEY);
        psa_set_key_algorithm(&a, PSA_ALG_HSS);
        psa_set_key_usage_flags(&a, PSA_KEY_USAGE_EXPORT);
        check("import an export-only key", psa_import_key(&a, pub, pub_len, &k),
              PSA_SUCCESS);
        check("  verify with it",
              psa_verify_message(k, PSA_ALG_HSS, msg, msg_len, sig, sig_len),
              PSA_ERROR_NOT_PERMITTED);
        check("  export with it",
              psa_export_public_key(k, exported, sizeof exported, &out_len),
              PSA_SUCCESS);
        check("  destroy", psa_destroy_key(k), PSA_SUCCESS);

        /* And the reverse: verify-only, no export. */
        psa_reset_key_attributes(&a);
        psa_set_key_type(&a, PSA_KEY_TYPE_HSS_PUBLIC_KEY);
        psa_set_key_algorithm(&a, PSA_ALG_HSS);
        psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_MESSAGE);
        check("import a verify-only key", psa_import_key(&a, pub, pub_len, &k),
              PSA_SUCCESS);
        check("  verify with it",
              psa_verify_message(k, PSA_ALG_HSS, msg, msg_len, sig, sig_len),
              PSA_SUCCESS);
        check("  export with it",
              psa_export_public_key(k, exported, sizeof exported, &out_len),
              PSA_ERROR_NOT_PERMITTED);
        check("  destroy", psa_destroy_key(k), PSA_SUCCESS);
    }

    /* --------------------------------------------------------------------- */
    section("Vendor extension: streaming verification");
    /* --------------------------------------------------------------------- */

    {
        reader_state st;
        static const size_t steps[] = {1, 2, 7, 32, 33, 161, 162, 163, 1024};
        int stable = 1;
        size_t i;

        reader_init(&st, msg, msg_len, 64);
        check("HSS, 64-byte chunks",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, sizeof scratch,
                                                sig, sig_len),
              PSA_SUCCESS);
        check_true("  the reader was actually driven", st.calls > 0);
        printf("        reader called %lu times\n", st.calls);

        /* Where the chunk boundaries fall must not change the answer: that is
         * what lets them follow the flash geometry. */
        for (i = 0; i < sizeof steps / sizeof steps[0]; i++) {
            psa_status_t got;
            reader_init(&st, msg, msg_len, steps[i]);
            got = blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                    reader, &st,
                                                    scratch, sizeof scratch,
                                                    sig, sig_len);
            if (got != PSA_SUCCESS) {
                printf("        chunk size %zu gave %s\n", steps[i],
                       blockle_psa_strstatus(got));
                stable = 0;
            }
        }
        check_true("same verdict at 9 chunk sizes", stable);

        /* The smallest scratch buffer the verifier accepts, which is the case
         * that matters on a part with kilobytes of RAM. */
        reader_init(&st, msg, msg_len, 4096);
        check("HSS with a 32-byte scratch buffer",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, PQV_STREAM_SCRATCH_MIN,
                                                sig, sig_len),
              PSA_SUCCESS);

        reader_init(&st, msg, msg_len, 8);
        check("scratch below the minimum",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, PQV_STREAM_SCRATCH_MIN - 1,
                                                sig, sig_len),
              PSA_ERROR_BUFFER_TOO_SMALL);
        check_true("  and the reader was never called", st.calls == 0);

        /*
         * The assertion this whole extension exists for. A flash read that
         * fails half way through must not be reported as a bad signature: the
         * operator who reads that log goes looking for an attacker instead of
         * a failing part.
         */
        reader_init(&st, msg, msg_len, 8);
        st.fail_at = 3;
        check("a reader that fails part-way is not a bad signature",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, sizeof scratch,
                                                sig, sig_len),
              PSA_ERROR_HARDWARE_FAILURE);

        reader_init(&st, msg, msg_len, 8);
        st.fail_at = 0;
        check("a reader that fails immediately",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, sizeof scratch,
                                                sig, sig_len),
              PSA_ERROR_HARDWARE_FAILURE);

        reader_init(&st, msg, msg_len, 8);
        st.overstate = 1;
        check("a reader that overstates what it wrote",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, sizeof scratch,
                                                sig, sig_len),
              PSA_ERROR_HARDWARE_FAILURE);

        /* Tampering still reads as tampering through the streaming path. */
        memcpy(tampered, msg, msg_len);
        tampered[0] ^= 0x80u;
        reader_init(&st, tampered, msg_len, 16);
        check("a tampered message, streamed",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, sizeof scratch,
                                                sig, sig_len),
              PSA_ERROR_INVALID_SIGNATURE);

        /* Argument handling. */
        reader_init(&st, msg, msg_len, 16);
        check("NULL read callback",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                NULL, &st,
                                                scratch, sizeof scratch,
                                                sig, sig_len),
              PSA_ERROR_INVALID_ARGUMENT);
        check("NULL scratch",
              blockle_psa_verify_message_stream(hss_key, PSA_ALG_HSS,
                                                reader, &st,
                                                NULL, sizeof scratch,
                                                sig, sig_len),
              PSA_ERROR_INVALID_ARGUMENT);
        check("a key identifier that was never issued",
              blockle_psa_verify_message_stream(0xdeadbeef, PSA_ALG_HSS,
                                                reader, &st,
                                                scratch, sizeof scratch,
                                                sig, sig_len),
              PSA_ERROR_INVALID_HANDLE);

        /* LMS through the streaming path, on the inner vector. */
        reader_init(&st, sig + 4 + INNER_SIG_LEN, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE, 9);
        check("LMS, 9-byte chunks",
              blockle_psa_verify_message_stream(lms_key, PSA_ALG_LMS,
                                                reader, &st,
                                                scratch, sizeof scratch,
                                                sig + 4, INNER_SIG_LEN),
              PSA_SUCCESS);
    }

    /* --------------------------------------------------------------------- */
    section("Driver entry points, called directly with no key store");
    /* --------------------------------------------------------------------- */

    /*
     * This is the path a vendor's existing PSA implementation takes: the core
     * holds the key and passes the bytes and the attributes to the driver.
     * Exercising it here proves that driver mode and standalone mode share one
     * engine, rather than there being a second implementation nobody tests.
     */
    {
        psa_key_attributes_t a = hss_attributes();
        static uint8_t key_buffer[64];
        size_t key_len = 0;
        size_t bits = 0;
        size_t out_len = 0;

        check("blockle_pqc_import_key",
              blockle_pqc_import_key(&a, pub, pub_len,
                                     key_buffer, sizeof key_buffer,
                                     &key_len, &bits),
              PSA_SUCCESS);
        check_sz("  reported key length", key_len, pub_len);
        check_sz("  reported bits", bits, 256);
        check_true("  internal representation is the PSA export format",
                   memcmp(key_buffer, pub, pub_len) == 0);

        check("blockle_pqc_import_key into a 10-byte buffer",
              blockle_pqc_import_key(&a, pub, pub_len, key_buffer, 10,
                                     &key_len, &bits),
              PSA_ERROR_BUFFER_TOO_SMALL);

        psa_set_key_bits(&a, bits);
        check("blockle_pqc_verify_message",
              blockle_pqc_verify_message(&a, key_buffer, pub_len, PSA_ALG_HSS,
                                         msg, msg_len, sig, sig_len),
              PSA_SUCCESS);

        check("blockle_pqc_export_public_key",
              blockle_pqc_export_public_key(&a, key_buffer, pub_len,
                                            exported, sizeof exported, &out_len),
              PSA_SUCCESS);
        check_sz("  exported length", out_len, pub_len);

        check("blockle_pqc_verify_message with NULL attributes",
              blockle_pqc_verify_message(NULL, key_buffer, pub_len, PSA_ALG_HSS,
                                         msg, msg_len, sig, sig_len),
              PSA_ERROR_INVALID_ARGUMENT);

        /* The deterministic/hedged equivalence rule, checked on the policy
         * path: a policy naming one must permit verification with the other.
         * Tested on the mismatch it is NOT allowed to excuse, too. */
        psa_reset_key_attributes(&a);
        psa_set_key_type(&a, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
        psa_set_key_algorithm(&a, PSA_ALG_ML_DSA);
        psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_MESSAGE);
        {
            /* Both reach key validation rather than being refused by the
             * policy, so the status is whatever ML-DSA availability dictates —
             * never PSA_ERROR_NOT_PERMITTED. */
            psa_status_t hedged = blockle_pqc_verify_message(
                &a, key_buffer, pub_len, PSA_ALG_ML_DSA, msg, msg_len, sig, sig_len);
            psa_status_t det = blockle_pqc_verify_message(
                &a, key_buffer, pub_len, PSA_ALG_DETERMINISTIC_ML_DSA,
                msg, msg_len, sig, sig_len);
            check_true("deterministic ML-DSA is permitted by a hedged policy",
                       det != PSA_ERROR_NOT_PERMITTED);
            check_true("hedged and deterministic agree on the outcome",
                       hedged == det);
        }
    }

    /* --------------------------------------------------------------------- */
    section("ML-DSA gating");
    /* --------------------------------------------------------------------- */

    /*
     * There is no ML-DSA known-answer vector in this repository: FIPS 204 has
     * no printed test case the way RFC 8554 Appendix F does, and the Rust
     * suite's ML-DSA coverage (crates/pqverify/tests/mldsa.rs) signs with the
     * `fips204` crate as a test fixture, which this C test cannot do.
     *
     * So there is NO positive ML-DSA test here, and that gap is stated rather
     * than papered over. What is tested below is every gating decision that
     * does not need a valid signature: parameter-set availability, key length,
     * algorithm applicability, and the feature switch.
     */
    {
        psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_id_t k = PSA_KEY_ID_NULL;
        static uint8_t fake[2592];
        int have_mldsa = pqverify_has_mldsa();

        memset(fake, 0, sizeof fake);
        psa_set_key_type(&a, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
        psa_set_key_algorithm(&a, PSA_ALG_ML_DSA);
        psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_MESSAGE);

        printf("        (no positive ML-DSA vector exists here; see the comment)\n");

        /* ML-DSA-65 and ML-DSA-87 are implemented in the Rust core but are not
         * exposed by the pqverify C ABI, so they are NOT_SUPPORTED either
         * way. */
        check("ML-DSA-65 key length (1952)",
              psa_import_key(&a, fake, 1952, &k), PSA_ERROR_NOT_SUPPORTED);
        check("ML-DSA-87 key length (2592)",
              psa_import_key(&a, fake, 2592, &k), PSA_ERROR_NOT_SUPPORTED);

        if (have_mldsa) {
            check("ML-DSA-44 key length (1312) imports",
                  psa_import_key(&a, fake, 1312, &k), PSA_SUCCESS);
            {
                psa_key_attributes_t got = PSA_KEY_ATTRIBUTES_INIT;
                check("  attributes", psa_get_key_attributes(k, &got), PSA_SUCCESS);
                check_sz("  bits is the security strength, not the key length",
                         psa_get_key_bits(&got), 128);
            }
            /* A signature of the wrong length is rejected on length alone. */
            check("  a 100-byte ML-DSA signature",
                  psa_verify_message(k, PSA_ALG_ML_DSA, msg, msg_len, fake, 100),
                  PSA_ERROR_INVALID_SIGNATURE);
            /* A correctly sized but bogus signature is a bad signature. */
            check("  a correctly sized all-zero signature",
                  psa_verify_message(k, PSA_ALG_ML_DSA, msg, msg_len,
                                     fake, PQV_MLDSA44_SIGNATURE_LEN),
                  PSA_ERROR_INVALID_SIGNATURE);
            /* No streaming ML-DSA entry point exists in the C ABI. */
            {
                reader_state st;
                reader_init(&st, msg, msg_len, 16);
                check("  ML-DSA has no streaming path",
                      blockle_psa_verify_message_stream(k, PSA_ALG_ML_DSA,
                                                        reader, &st,
                                                        scratch, sizeof scratch,
                                                        fake, PQV_MLDSA44_SIGNATURE_LEN),
                      PSA_ERROR_NOT_SUPPORTED);
            }
            check("  destroy", psa_destroy_key(k), PSA_SUCCESS);

            check("a key length that is no ML-DSA parameter set",
                  psa_import_key(&a, fake, 1000, &k), PSA_ERROR_INVALID_ARGUMENT);
        } else {
            /* The default build. A device that cannot check ML-DSA says so at
             * import, while someone is watching. */
            check("ML-DSA-44 key, mldsa feature off",
                  psa_import_key(&a, fake, 1312, &k), PSA_ERROR_NOT_SUPPORTED);
            check("any ML-DSA key, mldsa feature off",
                  psa_import_key(&a, fake, 1000, &k), PSA_ERROR_NOT_SUPPORTED);
        }

        /* Independent of the feature switch: HashML-DSA is not implemented. */
        psa_set_key_algorithm(&a, PSA_ALG_HASH_ML_DSA(0x0a));
        check("a HashML-DSA policy",
              psa_import_key(&a, fake, 1312, &k), PSA_ERROR_NOT_SUPPORTED);
        psa_set_key_algorithm(&a, PSA_ALG_DETERMINISTIC_HASH_ML_DSA(0x0a));
        check("a deterministic HashML-DSA policy",
              psa_import_key(&a, fake, 1312, &k), PSA_ERROR_NOT_SUPPORTED);
    }

    /* --------------------------------------------------------------------- */
    section("Handles and slots");
    /* --------------------------------------------------------------------- */

    check_true("the two live keys have distinct identifiers", hss_key != lms_key);

    check("destroy PSA_KEY_ID_NULL is a no-op",
          psa_destroy_key(PSA_KEY_ID_NULL), PSA_SUCCESS);
    check("destroy an identifier never issued",
          psa_destroy_key(0xdeadbeef), PSA_ERROR_INVALID_HANDLE);
    check("verify with an identifier never issued",
          psa_verify_message(0xdeadbeef, PSA_ALG_HSS, msg, msg_len, sig, sig_len),
          PSA_ERROR_INVALID_HANDLE);

    check("destroy the LMS key", psa_destroy_key(lms_key), PSA_SUCCESS);
    check("  verify with it afterwards",
          psa_verify_message(lms_key, PSA_ALG_LMS,
                             sig + 4 + INNER_SIG_LEN, BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE,
                             sig + 4, INNER_SIG_LEN),
          PSA_ERROR_INVALID_HANDLE);
    check("  destroy it twice", psa_destroy_key(lms_key), PSA_ERROR_INVALID_HANDLE);

    {
        /* Fill every remaining slot, then one more. */
        psa_key_attributes_t a = hss_attributes();
        psa_key_id_t ids[BLOCKLE_PSA_KEY_SLOTS + 1];
        size_t n = 0;
        psa_status_t last = PSA_SUCCESS;
        size_t i;

        for (i = 0; i < sizeof ids / sizeof ids[0]; i++) {
            ids[i] = PSA_KEY_ID_NULL;
        }
        while (n < sizeof ids / sizeof ids[0]) {
            last = psa_import_key(&a, pub, pub_len, &ids[n]);
            if (last != PSA_SUCCESS) {
                break;
            }
            n++;
        }
        check("filling the slot table fails cleanly", last,
              PSA_ERROR_INSUFFICIENT_MEMORY);
        check_true("  and only after every free slot was used",
                   n == BLOCKLE_PSA_KEY_SLOTS - 1);
        printf("        imported %zu more keys alongside the live one\n", n);

        for (i = 0; i < n; i++) {
            if (psa_destroy_key(ids[i]) != PSA_SUCCESS) {
                failures++;
                printf("  FAIL  could not destroy slot-fill key %zu\n", i);
            }
        }
        checks++;
    }

    /* --------------------------------------------------------------------- */
    section("Re-initialisation");
    /* --------------------------------------------------------------------- */

    check("the HSS key still verifies",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, sig, sig_len),
          PSA_SUCCESS);
    check("psa_crypto_init again", psa_crypto_init(), PSA_SUCCESS);
    check("volatile keys did not survive it",
          psa_verify_message(hss_key, PSA_ALG_HSS, msg, msg_len, sig, sig_len),
          PSA_ERROR_INVALID_HANDLE);

    /* --------------------------------------------------------------------- */

    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
