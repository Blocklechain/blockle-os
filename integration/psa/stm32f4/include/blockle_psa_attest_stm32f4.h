/*
 * blockle_psa_attest_stm32f4.h — a PSA Crypto + PSA-Initial-Attestation-style
 * verified-boot shim for the STM32F405 (Cortex-M4F).
 *
 * WHAT THIS IS
 * ------------
 * One file above integration/psa/ already puts the BlockleOS verifier behind
 * the PSA Crypto API (psa_verify_message / the four blockle_pqc_* driver
 * entry points). This directory is the STM32F4 *board* layer on top of that
 * surface: it takes a reset handler from "I have a PSA verify API" to "I have
 * a verified-boot decision and a PSA-Initial-Attestation-style claim set that
 * records how it was reached", wired to the STM32F405 memory map.
 *
 * It adds NO cryptography. Every signature decision is still made in
 * crates/pqverify, reached through the PSA API declared in blockle_psa.h,
 * reached in turn through the C ABI in
 * crates/pqverify-ffi/include/pqverify.h. This header introduces no new
 * verification primitive; it introduces the board plumbing and the attestation
 * record that surround one.
 *
 * The flow a reset handler runs (bpa_run()):
 *
 *     1. bpa_attest_init()         psa_crypto_init() + pqverify_init() ABI
 *                                  check (+ optional power-on self-test)
 *     2. bpa_establish_trust_root  anchor the HSS root: fault-hardened compare
 *                                  of the OTP anchor at 0x1FFF7800 against the
 *                                  key blob in the write-protected flash
 *                                  sector, then import it as a PSA key
 *     3. bpa_verify_boot           psa_verify_message() over the XIP image
 *                                  slot at 0x08020000; fill the SW-component
 *                                  claim and the two-word verdict
 *
 * Only bpa_verdict_is_proceed(&verdict) authorises the jump. The decision
 * crosses every internal boundary as two complementary 32-bit words, not as a
 * bool, so a single injected bit-flip does not turn a refusal into a boot.
 *
 *
 * WHAT THIS IS NOT, STATED PLAINLY (the repo's honest-claims rule)
 * ----------------------------------------------------------------
 *  - It does not SIGN the attestation token. This library is verify-only: it
 *    holds no key it could sign with, by design. bpa_claims_t is the claim
 *    SET that a PSA Initial Attestation token would carry; turning it into a
 *    signed COSE_Sign1 EAT with the device's Initial Attestation Key is the
 *    job of the platform's PSA crypto (psa_sign_message with the IAK) or of
 *    TF-M's attestation partition, and is deliberately out of scope here. A
 *    claim set this layer hands up is evidence of what the verifier decided,
 *    not a hardware-rooted attestation on its own.
 *  - It does not implement the anti-rollback security counter. A valid OLD
 *    signed image carries a valid signature; stopping it needs a monotonic
 *    counter in write-once memory, which is integration/rot's job (brot_*).
 *    bpa_claims_t carries the counter value it was TOLD, via the platform
 *    hook, so the claim set can record it; it does not enforce it.
 *  - The STM32F405 flash/SRAM/OTP constants below match the datasheet and
 *    QEMU's stm32f405_soc model, but no image has been booted on silicon or
 *    on netduinoplus2 for this part yet. They are marked "confirm on first
 *    boot": measured-under-emulation-pending-silicon, per the repo rule.
 *
 * Reference / prototype. Not certified; this project makes no PSA
 * certification claim.
 *
 * No allocation, no libc, reentrant: the engine writes no static state. The
 * only stateful part reached from here is the standalone PSA key slot table
 * in ../src/blockle_psa_keystore.c, pulled in only in standalone mode.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#ifndef BLOCKLE_PSA_ATTEST_STM32F4_H
#define BLOCKLE_PSA_ATTEST_STM32F4_H

#include <stddef.h>
#include <stdint.h>

/* The PSA surface this shim sits on. In standalone mode this also declares
 * psa_crypto_init(), psa_import_key(), psa_verify_message() and the PSA types;
 * in driver mode it includes <psa/crypto.h>. Either way bpa_* only ever calls
 * the PSA API and the pqverify length/ABI probes. */
#include "blockle_psa.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* ABI version                                                               */
/* ------------------------------------------------------------------------- */

/*
 * Bump on any change to a function signature, a struct layout, or the meaning
 * of a status code. Field devices report bpa_claims_t.abi over a wire; the
 * people reading those reports keep old notes.
 */
#define BPA_ABI_VERSION 1u

/* ------------------------------------------------------------------------- */
/* STM32F405RGT6 memory map — datasheet, confirm on first boot               */
/* ------------------------------------------------------------------------- */
/*
 * These are the addresses the Phase-2 linker script targets and the addresses
 * this shim's default platform hooks read. They match ST's RM0090/datasheet
 * map and QEMU's stm32f405_soc model. QEMU parity is flagged "confirm on first
 * boot" because no image has yet been booted on netduinoplus2 for this part.
 *
 * Flash is NON-UNIFORM: sectors 0-3 are 16 KiB, sector 4 is 64 KiB, sectors
 * 5-11 are 128 KiB. The write-protected verified-boot stub + trust root live
 * in sector 0 (16 KiB); the reflashable image slot starts at the first
 * 128 KiB sector boundary.
 */
#define BPA_STM32F405_FLASH_BASE        0x08000000u   /* main flash, 1 MiB, XIP          */
#define BPA_STM32F405_FLASH_LEN         0x00100000u   /* 1 MiB                            */
#define BPA_STM32F405_FLASH_ALIAS       0x00000000u   /* reset vector fetched here (BOOT0)*/
#define BPA_STM32F405_STUB_SECTOR_BASE  0x08000000u   /* sector 0, 16 KiB, write-protected*/
#define BPA_STM32F405_STUB_SECTOR_LEN   0x00004000u   /* 16 KiB                           */
#define BPA_STM32F405_IMAGE_SLOT_BASE   0x08020000u   /* sector 5 boundary, reflashable   */
#define BPA_STM32F405_SRAM_BASE         0x20000000u   /* SRAM1+SRAM2, 128 KiB contiguous  */
#define BPA_STM32F405_SRAM_LEN          0x00020000u   /* 128 KiB                          */
#define BPA_STM32F405_ESTACK            0x20020000u   /* top of SRAM                      */
#define BPA_STM32F405_CCM_BASE          0x10000000u   /* CCM data RAM, 64 KiB, CPU-only   */
#define BPA_STM32F405_CCM_LEN           0x00010000u   /* 64 KiB                           */
#define BPA_STM32F405_OTP_BASE          0x1FFF7800u   /* OTP area, 512 B + 16 lock bytes  */
#define BPA_STM32F405_OTP_LEN           0x00000200u   /* 512 B                            */
#define BPA_STM32F405_OPTION_BYTES      0x1FFFC000u   /* RDP level etc.                   */
#define BPA_STM32F405_ROM_BOOTLOADER    0x1FFF0000u   /* ST system memory bootloader      */

/* ------------------------------------------------------------------------- */
/* Fixed lengths                                                             */
/* ------------------------------------------------------------------------- */

#define BPA_HSS_PUBLIC_KEY_LEN  60u   /* uint32 levels + 56-byte LMS key (PQV_HSS_PUBLIC_KEY_LEN) */
#define BPA_DIGEST_LEN          32u   /* SHA-256                                                  */
#define BPA_IMPL_ID_LEN         32u   /* PSA implementation id                                    */
#define BPA_BOOT_SEED_LEN       32u   /* PSA boot seed                                            */
#define BPA_INSTANCE_ID_LEN     33u   /* PSA instance id: 0x01 type byte + 32-byte identifier     */

/* ------------------------------------------------------------------------- */
/* Status codes                                                              */
/* ------------------------------------------------------------------------- */
/*
 * The engine's own entry points return psa_status_t, so a caller already in a
 * PSA world sees PSA codes end to end. These extra codes name the board-layer
 * conditions PSA has no vocabulary for, and sit in the PSA vendor error range
 * so they never collide with a real PSA code.
 */
typedef psa_status_t bpa_status_t;

#define BPA_PSA_ERROR_BASE              ((psa_status_t)-1000)
/* OTP anchor and the flash key blob disagree: the root was tampered with, or
 * the part was never provisioned. Deliberately distinct from an invalid
 * signature — this is a root-of-trust failure, logged and never auto-retried. */
#define BPA_ERROR_ROOT_MISMATCH         ((psa_status_t)(BPA_PSA_ERROR_BASE - 1))
/* A required platform hook is not implemented on this port. On a host build
 * the test provides strong definitions; on silicon the vendor must. The weak
 * defaults return this rather than guessing, so a missing hook fails loudly. */
#define BPA_ERROR_PLATFORM_UNIMPLEMENTED ((psa_status_t)(BPA_PSA_ERROR_BASE - 2))
/* Digest-anchor mode was selected but no SHA-256 hook is available to hash the
 * key blob down to the 32-byte OTP anchor. Use full-key anchor mode, or wire
 * psa_hash_compute() / a hardware hash through bpa_plat_sha256(). */
#define BPA_ERROR_NO_HASH               ((psa_status_t)(BPA_PSA_ERROR_BASE - 3))

/* ------------------------------------------------------------------------- */
/* Two-word verdict                                                          */
/* ------------------------------------------------------------------------- */
/*
 * A verified-boot decision that crosses a boundary as one bit is one glitch
 * away from inverting. bpa_verdict carries it as two complementary words. Only
 * the exact proceed pattern in BOTH words authorises a jump; every other bit
 * pattern, including all-zero and all-one, means refuse. Build one only with
 * the constructors below, and gate the jump on bpa_verdict_is_proceed().
 */
typedef struct bpa_verdict {
    uint32_t word_a;
    uint32_t word_b;
} bpa_verdict;

/* Not 0 and not all-ones: the two states a stuck bus or a cleared register
 * land on. word_b is the ones-complement, checked independently. */
#define BPA_PROCEED_A  0x9E3779B9u
#define BPA_PROCEED_B  0x61C88646u   /* ~0x9E3779B9 */

/* A verdict that refuses. The safe default for an uninitialised decision. */
static inline bpa_verdict bpa_verdict_refuse(void)
{
    bpa_verdict v;
    v.word_a = 0u;
    v.word_b = 0u;
    return v;
}

/* The ONLY proceed constructor. Internal callers build it only on the success
 * path of a real verification; it is exposed so a test can assert the encoding. */
static inline bpa_verdict bpa_verdict_proceed(void)
{
    bpa_verdict v;
    v.word_a = BPA_PROCEED_A;
    v.word_b = BPA_PROCEED_B;
    return v;
}

/* Both words must independently carry the proceed pattern and be exact
 * complements. Returns 1 to proceed, 0 to refuse. Written without an early
 * return so a skipped-instruction fault cannot shortcut to "proceed". */
static inline int bpa_verdict_is_proceed(const bpa_verdict *v)
{
    uint32_t ok = 0u;
    if (v == NULL) {
        return 0;
    }
    ok  = (uint32_t)(v->word_a == BPA_PROCEED_A);
    ok &= (uint32_t)(v->word_b == BPA_PROCEED_B);
    ok &= (uint32_t)((v->word_a ^ v->word_b) == 0xFFFFFFFFu);
    return ok == 1u;
}

/* ------------------------------------------------------------------------- */
/* PSA security lifecycle (PSA Attestation API, "security lifecycle" claim)  */
/* ------------------------------------------------------------------------- */
typedef enum bpa_lifecycle {
    BPA_LIFECYCLE_UNKNOWN                     = 0x0000u,
    BPA_LIFECYCLE_ASSEMBLY_AND_TEST           = 0x1000u,
    BPA_LIFECYCLE_PSA_ROT_PROVISIONING        = 0x2000u,
    BPA_LIFECYCLE_SECURED                     = 0x3000u,
    BPA_LIFECYCLE_NON_PSA_ROT_DEBUG           = 0x4000u,
    BPA_LIFECYCLE_RECOVERABLE_PSA_ROT_DEBUG   = 0x5000u,
    BPA_LIFECYCLE_DECOMMISSIONED              = 0x6000u
} bpa_lifecycle_t;

/* ------------------------------------------------------------------------- */
/* Trust root                                                                */
/* ------------------------------------------------------------------------- */

typedef enum bpa_anchor_kind {
    /* The OTP area holds a full copy of the 60-byte HSS public key. The
     * compare is byte-for-byte; no hash is needed. This is the default for a
     * part whose OTP has room (STM32F405's 512 B OTP does), because it removes
     * a hash from the trusted compute base of the anchor check. */
    BPA_ANCHOR_FULL_KEY = 0,
    /* The OTP area holds the 32-byte SHA-256 digest of the HSS public key. The
     * key blob is hashed with bpa_plat_sha256() and the digest compared. Use
     * when OTP space is scarce; requires a SHA-256 hook. */
    BPA_ANCHOR_DIGEST   = 1
} bpa_anchor_kind_t;

typedef struct bpa_trust_root {
    /* The HSS public key blob, as it sits in the write-protected flash sector.
     * XIP, so this is a pointer into flash; nothing is copied. */
    const uint8_t    *key;
    size_t            key_len;      /* must be BPA_HSS_PUBLIC_KEY_LEN */
    /* The anchor read out of OTP at BPA_STM32F405_OTP_BASE: either a 60-byte
     * key copy (BPA_ANCHOR_FULL_KEY) or a 32-byte digest (BPA_ANCHOR_DIGEST). */
    bpa_anchor_kind_t anchor_kind;
    const uint8_t    *anchor;
    size_t            anchor_len;
} bpa_trust_root_t;

/* ------------------------------------------------------------------------- */
/* Image slot                                                                */
/* ------------------------------------------------------------------------- */

typedef struct bpa_image_slot {
    /* The firmware image, memory-mapped (XIP) at BPA_STM32F405_IMAGE_SLOT_BASE.
     * The one-shot verify reads it through this pointer; nothing is copied into
     * RAM, which is why one-shot (not streaming) is the default for this part. */
    const uint8_t *image;
    size_t         image_len;
    /* The detached HSS signature over the image, typically stored just past
     * the image in the same slot. */
    const uint8_t *signature;
    size_t         signature_len;
} bpa_image_slot_t;

/* ------------------------------------------------------------------------- */
/* Software component measurement (PSA "software components" claim)          */
/* ------------------------------------------------------------------------- */

typedef enum bpa_measurement_kind {
    /* digest[] is unfilled. The image's AUTHENTICITY was checked by the
     * signature, but no independent content digest was computed, because no
     * SHA-256 hook was supplied. The claim records this honestly rather than
     * pretending to a measurement it does not have. */
    BPA_MEASUREMENT_NONE   = 0,
    /* digest[] is the SHA-256 of the image bytes, from bpa_plat_sha256(). */
    BPA_MEASUREMENT_SHA256 = 1
} bpa_measurement_kind_t;

typedef struct bpa_sw_component {
    uint32_t               verified;      /* 1 iff the signature verified         */
    uint32_t               image_size;    /* bytes of image covered by the signature */
    bpa_measurement_kind_t measurement_kind;
    uint8_t                measurement[BPA_DIGEST_LEN];  /* valid iff kind==SHA256 */
    /* Signer identity: the SHA-256 digest of the trust-root HSS public key. In
     * digest-anchor mode this is exactly the OTP anchor; in full-key mode it is
     * computed if a hash hook exists, else left zero with signer_present==0. */
    uint32_t               signer_present;
    uint8_t                signer_key_id[BPA_DIGEST_LEN];
} bpa_sw_component_t;

/* ------------------------------------------------------------------------- */
/* The claim set (what a PSA Initial Attestation token would carry)          */
/* ------------------------------------------------------------------------- */
/*
 * A fixed-layout, no-alloc struct. It is the UNSIGNED claim set. Signing it
 * into a COSE_Sign1 EAT with the device's Initial Attestation Key is the
 * platform's job; see the header banner.
 */
typedef struct bpa_claims {
    uint32_t           abi;                /* BPA_ABI_VERSION                        */
    uint32_t           pqverify_abi;       /* pqverify_abi_version() at init         */
    bpa_status_t       verdict_status;     /* the PSA status the verify returned     */
    bpa_lifecycle_t    lifecycle;          /* PSA security lifecycle claim           */
    uint32_t           security_counter;   /* anti-rollback value the platform reported (NOT enforced here) */
    uint8_t            implementation_id[BPA_IMPL_ID_LEN];
    uint8_t            boot_seed[BPA_BOOT_SEED_LEN];
    uint8_t            instance_id[BPA_INSTANCE_ID_LEN];
    uint32_t           image_slot_addr;    /* where the verified image lives (XIP)   */
    bpa_sw_component_t sw_component;        /* the measured/verified image            */
} bpa_claims_t;

/* Bytes bpa_claims_serialize() writes. A fixed, documented pre-encoding of the
 * claim set — NOT CBOR, NOT a COSE EAT. See the .c file for the field map. */
#define BPA_CLAIMS_SERIALIZED_LEN 204u

/* ------------------------------------------------------------------------- */
/* Platform hooks — a board port implements these; weak defaults fail loudly */
/* ------------------------------------------------------------------------- */
/*
 * Each returns PSA_SUCCESS and fills its out-params, or an error. The default
 * (weak) definitions in blockle_psa_stm32f4_platform.c return
 * BPA_ERROR_PLATFORM_UNIMPLEMENTED so that a port which forgets one fails at
 * boot instead of silently trusting zero. A host test overrides them with
 * strong definitions; a silicon port replaces them with real OTP / flash /
 * option-byte reads. On the real part the read bodies are trivial because
 * flash and OTP are memory-mapped (XIP): a hook returns a pointer, not a copy.
 */

/* The HSS public key blob in the write-protected flash sector. */
bpa_status_t bpa_plat_trust_root_key(const uint8_t **key, size_t *key_len);

/* The OTP anchor at BPA_STM32F405_OTP_BASE and whether it is a full key or a
 * digest. */
bpa_status_t bpa_plat_otp_anchor(bpa_anchor_kind_t *kind,
                                 const uint8_t **anchor, size_t *anchor_len);

/* The image slot at BPA_STM32F405_IMAGE_SLOT_BASE and its detached signature. */
bpa_status_t bpa_plat_image_slot(bpa_image_slot_t *slot);

/* PSA security lifecycle, derived from option bytes / RDP level. */
bpa_status_t bpa_plat_lifecycle(bpa_lifecycle_t *out);

/* The monotonic anti-rollback counter value (reported into the claim set; NOT
 * enforced here — enforcement is integration/rot's brot_* path). */
bpa_status_t bpa_plat_security_counter(uint32_t *out);

/* PSA identity claims. */
bpa_status_t bpa_plat_implementation_id(uint8_t out[BPA_IMPL_ID_LEN]);
bpa_status_t bpa_plat_boot_seed(uint8_t out[BPA_BOOT_SEED_LEN]);
bpa_status_t bpa_plat_instance_id(uint8_t out[BPA_INSTANCE_ID_LEN]);

/*
 * Optional SHA-256. Return PSA_SUCCESS and fill out[32], or
 * BPA_ERROR_NO_HASH if this port has no hash available. On a part whose PSA
 * implementation has a hash accelerator this should route to
 * psa_hash_compute(); that is the whole point of sitting on the PSA API. The
 * weak default returns BPA_ERROR_NO_HASH: full-key anchor mode then works and
 * the measurement claim is honestly recorded as BPA_MEASUREMENT_NONE.
 */
bpa_status_t bpa_plat_sha256(const uint8_t *data, size_t len,
                             uint8_t out[BPA_DIGEST_LEN]);

/* ------------------------------------------------------------------------- */
/* Engine entry points                                                       */
/* ------------------------------------------------------------------------- */

/*
 * Initialise the PSA surface and the verifier ABI.
 *
 * Calls psa_crypto_init() and pqverify_init() with the ABI version this header
 * was compiled against. If run_selftest is non-zero, also runs the RFC 8554
 * TC1 known-answer self-test through pqverify_init()'s selftest flag (needs a
 * pqverify built with the `selftest` feature; otherwise that returns
 * PQV_NOT_COMPILED_IN, mapped to PSA_ERROR_NOT_SUPPORTED).
 *
 * Fills claims->abi, claims->pqverify_abi. claims may be NULL to skip that.
 */
bpa_status_t bpa_attest_init(int run_selftest, bpa_claims_t *claims);

/*
 * Anchor the trust root and import it as a PSA key.
 *
 * Fault-hardened compares root->anchor against root->key (full-key mode) or
 * against SHA-256(root->key) (digest mode), in two independent passes. On a
 * match, imports the key via psa_import_key() as an HSS verify key and writes
 * its id to *out_key. On a mismatch returns BPA_ERROR_ROOT_MISMATCH and
 * writes PSA_KEY_ID_NULL. Fills claims->sw_component.signer_* when a signer key
 * id is available.
 *
 * out_key and claims may not be NULL.
 */
bpa_status_t bpa_establish_trust_root(const bpa_trust_root_t *root,
                                      psa_key_id_t *out_key,
                                      bpa_claims_t *claims);

/*
 * Verify the image slot and produce a verdict.
 *
 * Calls psa_verify_message(root_key, PSA_ALG_HSS, image, signature). Fills
 * claims->sw_component (verified flag, image_size, and the measurement if a
 * SHA-256 hook is available) and claims->verdict_status. Writes
 * bpa_verdict_proceed() to *out_verdict ONLY on PSA_SUCCESS, else
 * bpa_verdict_refuse().
 *
 * The return value is the PSA status; the authorising decision is *out_verdict.
 * A caller jumps only on bpa_verdict_is_proceed(out_verdict).
 */
bpa_status_t bpa_verify_boot(psa_key_id_t root_key,
                             const bpa_image_slot_t *slot,
                             bpa_claims_t *claims,
                             bpa_verdict *out_verdict);

/*
 * The whole default flow, driven by the platform hooks. This is the one call a
 * reset handler makes: init, read OTP + flash key blob, anchor + import the
 * root, read the image slot, verify, and fill the lifecycle/identity claims.
 *
 * On any step failing, *out_verdict is a refuse verdict and the PSA status of
 * the failing step is returned; claims is filled as far as the flow got, so a
 * log carries why.
 *
 * out_verdict may not be NULL; claims may not be NULL.
 */
bpa_status_t bpa_run(int run_selftest, bpa_claims_t *claims, bpa_verdict *out_verdict);

/*
 * Serialise the claim set to a fixed BPA_CLAIMS_SERIALIZED_LEN-byte, big-endian
 * record. A stable pre-encoding for logging or for a platform step that wraps
 * it in a signed EAT. NOT CBOR and NOT a COSE_Sign1 token. Returns the number
 * of bytes written (== BPA_CLAIMS_SERIALIZED_LEN) or 0 if out_cap is too small.
 */
size_t bpa_claims_serialize(const bpa_claims_t *claims, uint8_t *out, size_t out_cap);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif /* BLOCKLE_PSA_ATTEST_STM32F4_H */
