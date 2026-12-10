/*
 * attest_stm32f4_test.c — drive the STM32F4 verified-boot/attestation shim on
 * the host, with the real RFC 8554 Appendix F Test Case 1 vector.
 *
 * The verifier's correctness is settled by crates/pqverify's own vector suite.
 * The question HERE is whether the STM32F4 board layer around it does the right
 * thing: that a genuine image boots, that a tampered image and a wrong trust
 * root are refused, that the anchor compare catches an OTP that disagrees with
 * the flash key, that the two-word verdict only ever says "proceed" on a real
 * success, and that the claim set records what actually happened.
 *
 * The RFC 8554 TC1 vector plays the roles of a provisioned part:
 *   tc1_pub.bin (60 B HSS public key)   -> the trust root, in both the flash
 *                                          key blob and the OTP anchor
 *   tc1_msg.bin (162 B)                 -> the firmware image in the XIP slot
 *   tc1_sig.bin (2644 B)                -> the detached image signature
 *
 * Host program: stdio, exits with the failure count. The library it exercises
 * uses neither. The platform hooks below are STRONG definitions that override
 * the weak defaults in blockle_psa_stm32f4_platform.c.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blockle_psa_attest_stm32f4.h"
#include "pqverify.h"   /* PQVERIFY_ABI_VERSION, for the claim-set assertion */

#ifndef BLOCKLE_PSA_STANDALONE
#error "build this test with -DBLOCKLE_PSA_STANDALONE (it drives the standalone PSA subset)"
#endif

/* ------------------------------------------------------------------------- */
/* Simulated provisioned part — the strong platform hooks read from here      */
/* ------------------------------------------------------------------------- */

#define MAX_VEC 8192u

static uint8_t g_key[BPA_HSS_PUBLIC_KEY_LEN];
static uint8_t g_otp[BPA_HSS_PUBLIC_KEY_LEN];     /* full-key anchor */
static uint8_t g_otp_digest[BPA_DIGEST_LEN];
static bpa_anchor_kind_t g_anchor_kind = BPA_ANCHOR_FULL_KEY;

static uint8_t g_image[MAX_VEC];
static size_t  g_image_len;
static uint8_t g_sig[MAX_VEC];
static size_t  g_sig_len;

static int g_have_hash = 0;   /* 1 to make bpa_plat_sha256 answer */

/* A tiny self-contained SHA-256 so the test can exercise digest-anchor mode
 * and the measurement claim WITHOUT pulling a crypto dependency into the
 * shipped library — it lives only in this host test. Public domain style,
 * compact. The library itself never hashes; see the README. */
typedef struct { uint32_t h[8]; uint64_t n; uint8_t b[64]; size_t bl; } sha256_t;

static uint32_t ror(uint32_t x, int s) { return (x >> s) | (x << (32 - s)); }

static void sha256_blk(sha256_t *c, const uint8_t *p)
{
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u };
    uint32_t w[64], a,b,cc,d,e,f,g,h; int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|(uint32_t)p[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = ror(e,6)^ror(e,11)^ror(e,25);
        uint32_t ch = (e&f)^((~e)&g);
        uint32_t t1 = h+S1+ch+K[i]+w[i];
        uint32_t S0 = ror(a,2)^ror(a,13)^ror(a,22);
        uint32_t maj = (a&b)^(a&cc)^(b&cc);
        uint32_t t2 = S0+maj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    sha256_t c;
    uint64_t bits = (uint64_t)len * 8u;
    size_t i;
    uint8_t pad = 0x80u, zero = 0u, lenb[8];
    c.h[0]=0x6a09e667u;c.h[1]=0xbb67ae85u;c.h[2]=0x3c6ef372u;c.h[3]=0xa54ff53au;
    c.h[4]=0x510e527fu;c.h[5]=0x9b05688cu;c.h[6]=0x1f83d9abu;c.h[7]=0x5be0cd19u;
    c.n=0;c.bl=0;
    for (i = 0; i < len; i++) { c.b[c.bl++] = data[i]; if (c.bl==64){sha256_blk(&c,c.b);c.bl=0;} }
    c.b[c.bl++] = pad; if (c.bl>56){ while(c.bl<64)c.b[c.bl++]=zero; sha256_blk(&c,c.b); c.bl=0; }
    while (c.bl<56) c.b[c.bl++]=zero;
    for (i = 0; i < 8; i++) lenb[i]=(uint8_t)(bits>>(56-8*i));
    for (i = 0; i < 8; i++) c.b[c.bl++]=lenb[i];
    sha256_blk(&c,c.b);
    for (i = 0; i < 8; i++) { out[i*4]=(uint8_t)(c.h[i]>>24);out[i*4+1]=(uint8_t)(c.h[i]>>16);out[i*4+2]=(uint8_t)(c.h[i]>>8);out[i*4+3]=(uint8_t)c.h[i]; }
}

/* ---- strong platform hook overrides -------------------------------------- */

bpa_status_t bpa_plat_trust_root_key(const uint8_t **key, size_t *key_len)
{
    *key = g_key;
    *key_len = BPA_HSS_PUBLIC_KEY_LEN;
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_otp_anchor(bpa_anchor_kind_t *kind,
                                 const uint8_t **anchor, size_t *anchor_len)
{
    *kind = g_anchor_kind;
    if (g_anchor_kind == BPA_ANCHOR_FULL_KEY) {
        *anchor = g_otp;
        *anchor_len = BPA_HSS_PUBLIC_KEY_LEN;
    } else {
        *anchor = g_otp_digest;
        *anchor_len = BPA_DIGEST_LEN;
    }
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_image_slot(bpa_image_slot_t *slot)
{
    slot->image = g_image;
    slot->image_len = g_image_len;
    slot->signature = g_sig;
    slot->signature_len = g_sig_len;
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_lifecycle(bpa_lifecycle_t *out)
{
    *out = BPA_LIFECYCLE_SECURED;
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_security_counter(uint32_t *out)
{
    *out = 7u;
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_implementation_id(uint8_t out[BPA_IMPL_ID_LEN])
{
    for (size_t i = 0; i < BPA_IMPL_ID_LEN; i++) out[i] = (uint8_t)(0xA0u + i);
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_boot_seed(uint8_t out[BPA_BOOT_SEED_LEN])
{
    for (size_t i = 0; i < BPA_BOOT_SEED_LEN; i++) out[i] = (uint8_t)(0x10u + i);
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_instance_id(uint8_t out[BPA_INSTANCE_ID_LEN])
{
    out[0] = 0x01u;
    for (size_t i = 1; i < BPA_INSTANCE_ID_LEN; i++) out[i] = (uint8_t)(0x20u + i);
    return PSA_SUCCESS;
}

bpa_status_t bpa_plat_sha256(const uint8_t *data, size_t len, uint8_t out[BPA_DIGEST_LEN])
{
    if (!g_have_hash) return BPA_ERROR_NO_HASH;
    sha256(data, len, out);
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Harness                                                                   */
/* ------------------------------------------------------------------------- */

static int failures;
static int checks;

static void check(const char *what, bpa_status_t got, bpa_status_t want)
{
    checks++;
    if (got == want) {
        printf("  ok    %-48s %d\n", what, (int)got);
    } else {
        failures++;
        printf("  FAIL  %-48s got %d, wanted %d\n", what, (int)got, (int)want);
    }
}

static void check_true(const char *what, int cond)
{
    checks++;
    if (cond) {
        printf("  ok    %-48s\n", what);
    } else {
        failures++;
        printf("  FAIL  %-48s\n", what);
    }
}

static void section(const char *name) { printf("\n%s\n", name); }

static size_t load(const char *dir, const char *name, uint8_t *out, size_t cap)
{
    char path[1024];
    FILE *f;
    size_t n;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "rb");
    if (f == NULL) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    n = fread(out, 1, cap, f);
    fclose(f);
    if (n == 0) { fprintf(stderr, "%s is empty\n", path); exit(2); }
    return n;
}

/* Reset the simulated part to a clean, genuine provisioning. */
static void provision_genuine(void)
{
    g_anchor_kind = BPA_ANCHOR_FULL_KEY;
    memcpy(g_otp, g_key, BPA_HSS_PUBLIC_KEY_LEN);
    sha256(g_key, BPA_HSS_PUBLIC_KEY_LEN, g_otp_digest);
    g_have_hash = 0;
}

int main(int argc, char **argv)
{
    const char *dir;
    uint8_t keybuf[256];
    size_t keyn;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <vector-dir>\n", argv[0]);
        return 2;
    }
    dir = argv[1];

    keyn = load(dir, "tc1_pub.bin", keybuf, sizeof keybuf);
    if (keyn != BPA_HSS_PUBLIC_KEY_LEN) {
        fprintf(stderr, "tc1_pub.bin is %zu bytes, expected %u\n",
                keyn, (unsigned)BPA_HSS_PUBLIC_KEY_LEN);
        return 2;
    }
    memcpy(g_key, keybuf, BPA_HSS_PUBLIC_KEY_LEN);
    g_image_len = load(dir, "tc1_msg.bin", g_image, sizeof g_image);
    g_sig_len   = load(dir, "tc1_sig.bin", g_sig, sizeof g_sig);

    printf("STM32F4 PSA verified-boot / attestation shim — host test\n");
    printf("image %zu bytes, signature %zu bytes\n", g_image_len, g_sig_len);

    /* --------------------------------------------------------------------- */
    section("1. genuine image boots, full-key anchor, no hash hook");
    {
        bpa_claims_t claims;
        bpa_verdict verdict = bpa_verdict_refuse();
        bpa_status_t st;

        provision_genuine();
        st = bpa_run(0 /*no selftest build assumed*/, &claims, &verdict);
        check("bpa_run returns success", st, PSA_SUCCESS);
        check_true("verdict is proceed", bpa_verdict_is_proceed(&verdict));
        check_true("sw_component.verified set", claims.sw_component.verified == 1u);
        check_true("image_size recorded", claims.sw_component.image_size == (uint32_t)g_image_len);
        check_true("measurement honestly NONE (no hash hook)",
                   claims.sw_component.measurement_kind == BPA_MEASUREMENT_NONE);
        check_true("lifecycle recorded as SECURED", claims.lifecycle == BPA_LIFECYCLE_SECURED);
        check_true("security counter recorded (not enforced)", claims.security_counter == 7u);
        check_true("pqverify abi recorded", claims.pqverify_abi == PQVERIFY_ABI_VERSION);
        check_true("image slot addr is 0x08020000",
                   claims.image_slot_addr == BPA_STM32F405_IMAGE_SLOT_BASE);
    }

    /* --------------------------------------------------------------------- */
    section("2. genuine image boots, with a hash hook (measurement + signer)");
    {
        bpa_claims_t claims;
        bpa_verdict verdict = bpa_verdict_refuse();
        uint8_t expect_meas[32], expect_signer[32];

        provision_genuine();
        g_have_hash = 1;
        check("bpa_run success", bpa_run(0, &claims, &verdict), PSA_SUCCESS);
        check_true("verdict is proceed", bpa_verdict_is_proceed(&verdict));
        check_true("measurement kind is SHA256",
                   claims.sw_component.measurement_kind == BPA_MEASUREMENT_SHA256);
        sha256(g_image, g_image_len, expect_meas);
        check_true("measurement equals SHA256(image)",
                   memcmp(claims.sw_component.measurement, expect_meas, 32) == 0);
        check_true("signer present", claims.sw_component.signer_present == 1u);
        sha256(g_key, BPA_HSS_PUBLIC_KEY_LEN, expect_signer);
        check_true("signer key id equals SHA256(root key)",
                   memcmp(claims.sw_component.signer_key_id, expect_signer, 32) == 0);
    }

    /* --------------------------------------------------------------------- */
    section("3. tampered image is refused (INVALID_SIGNATURE, verdict refuses)");
    {
        bpa_claims_t claims;
        bpa_verdict verdict = bpa_verdict_proceed();  /* start poisoned */
        bpa_status_t st;

        provision_genuine();
        g_image[0] ^= 0x01u;                          /* flip one bit of the image */
        st = bpa_run(0, &claims, &verdict);
        check("tampered image -> INVALID_SIGNATURE", st, PSA_ERROR_INVALID_SIGNATURE);
        check_true("verdict refuses", !bpa_verdict_is_proceed(&verdict));
        check_true("sw_component.verified clear", claims.sw_component.verified == 0u);
        g_image[0] ^= 0x01u;                          /* restore */
    }

    /* --------------------------------------------------------------------- */
    section("4. wrong trust root is refused (signature does not verify)");
    {
        bpa_claims_t claims;
        bpa_verdict verdict = bpa_verdict_proceed();
        bpa_status_t st;

        provision_genuine();
        /* Corrupt the key's LMS T[1] root hash but keep it well-formed (same
         * typecodes): the anchor still matches (OTP == flash key), so this
         * tests the VERIFY path rejecting a key that is not the signer, not the
         * anchor path. */
        g_key[59] ^= 0x01u;
        memcpy(g_otp, g_key, BPA_HSS_PUBLIC_KEY_LEN);
        st = bpa_run(0, &claims, &verdict);
        check("wrong root -> INVALID_SIGNATURE", st, PSA_ERROR_INVALID_SIGNATURE);
        check_true("verdict refuses", !bpa_verdict_is_proceed(&verdict));
        g_key[59] ^= 0x01u;
    }

    /* --------------------------------------------------------------------- */
    section("5. OTP anchor disagrees with flash key -> ROOT_MISMATCH");
    {
        bpa_claims_t claims;
        bpa_verdict verdict = bpa_verdict_proceed();
        bpa_status_t st;

        provision_genuine();
        g_otp[0] ^= 0x01u;                            /* OTP no longer matches flash key */
        st = bpa_run(0, &claims, &verdict);
        check("anchor mismatch -> ROOT_MISMATCH", st, BPA_ERROR_ROOT_MISMATCH);
        check_true("verdict refuses", !bpa_verdict_is_proceed(&verdict));
        check_true("no verify was attempted (verified clear)",
                   claims.sw_component.verified == 0u);
    }

    /* --------------------------------------------------------------------- */
    section("6. digest-anchor mode: matches with hash, fails cleanly without");
    {
        bpa_claims_t claims;
        bpa_verdict verdict = bpa_verdict_refuse();

        provision_genuine();
        g_anchor_kind = BPA_ANCHOR_DIGEST;
        sha256(g_key, BPA_HSS_PUBLIC_KEY_LEN, g_otp_digest);

        g_have_hash = 1;
        check("digest anchor + hash -> success", bpa_run(0, &claims, &verdict), PSA_SUCCESS);
        check_true("verdict proceeds", bpa_verdict_is_proceed(&verdict));

        verdict = bpa_verdict_proceed();
        g_have_hash = 0;
        check("digest anchor + no hash -> NO_HASH", bpa_run(0, &claims, &verdict),
              BPA_ERROR_NO_HASH);
        check_true("verdict refuses", !bpa_verdict_is_proceed(&verdict));
    }

    /* --------------------------------------------------------------------- */
    section("7. two-word verdict rejects forged single-word patterns");
    {
        bpa_verdict v;
        v = bpa_verdict_proceed();
        check_true("genuine proceed accepted", bpa_verdict_is_proceed(&v));
        v.word_b = 0u;                     /* flip the complement word only */
        check_true("proceed_a with zero_b rejected", !bpa_verdict_is_proceed(&v));
        v.word_a = 0xFFFFFFFFu; v.word_b = 0xFFFFFFFFu;
        check_true("all-ones rejected", !bpa_verdict_is_proceed(&v));
        v.word_a = 0u; v.word_b = 0u;
        check_true("all-zero rejected", !bpa_verdict_is_proceed(&v));
        v.word_a = BPA_PROCEED_A; v.word_b = BPA_PROCEED_A;  /* b not complement */
        check_true("matching words (not complement) rejected", !bpa_verdict_is_proceed(&v));
    }

    /* --------------------------------------------------------------------- */
    section("8. claim set serialises to the fixed-length record");
    {
        bpa_claims_t claims;
        bpa_verdict verdict = bpa_verdict_refuse();
        uint8_t rec[BPA_CLAIMS_SERIALIZED_LEN + 8];
        uint8_t small[8];

        provision_genuine();
        g_have_hash = 1;
        (void)bpa_run(0, &claims, &verdict);

        check_true("serialize writes the fixed length",
                   bpa_claims_serialize(&claims, rec, sizeof rec) == BPA_CLAIMS_SERIALIZED_LEN);
        check_true("serialize rejects a short buffer",
                   bpa_claims_serialize(&claims, small, sizeof small) == 0u);
        /* verdict_status at offset 8, big-endian, should be PSA_SUCCESS (0). */
        check_true("record carries verdict_status=SUCCESS",
                   rec[8]==0u && rec[9]==0u && rec[10]==0u && rec[11]==0u);
        /* image_slot_addr at offset 20. */
        check_true("record carries slot addr 0x08020000",
                   rec[20]==0x08u && rec[21]==0x02u && rec[22]==0x00u && rec[23]==0x00u);
    }

    /* --------------------------------------------------------------------- */
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
