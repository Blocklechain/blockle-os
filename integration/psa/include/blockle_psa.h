/*
 * blockle_psa.h — the PSA Certified Crypto API surface over pqverify.
 *
 * This header exists so that a device vendor who already calls
 * psa_verify_message() does not have to learn a new API to get LMS, HSS or
 * ML-DSA verification. It is the integration shape an FAE recognises, and on a
 * part whose PSA implementation dispatches to a secure element or a hash
 * accelerator, slotting in here is how that hardware gets used.
 *
 *
 * TWO WAYS TO USE IT
 * ------------------
 *
 * 1. DRIVER MODE (default). The platform already has a PSA implementation —
 *    Mbed TLS / TF-PSA-Crypto, TF-M, a vendor SDK. This header includes
 *    <psa/crypto.h> and adds:
 *
 *      * the PQC key type and algorithm identifiers, each #ifndef-guarded so
 *        that a PSA implementation which already defines them wins;
 *      * the four `blockle_pqc_*` entry points, whose signatures are the PSA
 *        Crypto Driver Interface transparent-driver shapes. Register them with
 *        blockle_pqc_driver.json and the core dispatches to them;
 *      * one vendor extension, blockle_pqc_verify_message_stream(), for a
 *        message too large to hold in RAM. PSA has no such function.
 *
 * 2. STANDALONE MODE (-DBLOCKLE_PSA_STANDALONE). The platform has no PSA
 *    implementation at all, which is the normal state of a small bootloader.
 *    This header then also declares the PSA types and the verify-only subset
 *    of the API — psa_crypto_init(), psa_import_key(), psa_verify_message(),
 *    and so on — implemented in src/blockle_psa_keystore.c over a fixed-size
 *    key slot table with no allocation.
 *
 *    Standalone mode is a SUBSET, not an implementation of the PSA Crypto API.
 *    It has no hashing, no symmetric cryptography, no key generation, no
 *    signing, no persistent storage and no RNG. It is not PSA Certified and
 *    this project makes no certification claim. What it is: the verification
 *    entry points, with PSA's spelling, so the same application code compiles
 *    against it and against a real PSA implementation.
 *
 *
 * IDENTIFIERS
 * -----------
 *
 * Every numeric identifier here is transcribed from the PSA Certified Crypto
 * API 1.3 PQC Extension, Appendix "Algorithm and key type encoding". None is
 * invented, and none uses the vendor-defined ranges
 * (PSA_KEY_TYPE_VENDOR_FLAG 0x8000, PSA_ALG_VENDOR_FLAG 0x80000000):
 *
 *   PSA_KEY_TYPE_LMS_PUBLIC_KEY      0x4007        spec
 *   PSA_KEY_TYPE_HSS_PUBLIC_KEY      0x4008        spec
 *   PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY   0x4002        spec
 *   PSA_ALG_LMS                      0x06004800    spec
 *   PSA_ALG_HSS                      0x06004900    spec
 *   PSA_ALG_ML_DSA                   0x06004400    spec
 *   PSA_ALG_DETERMINISTIC_ML_DSA     0x06004500    spec
 *
 * The one thing that IS vendor-defined is the streaming entry point, and it is
 * vendor-defined because PSA has no multi-part signature verification
 * operation — there is no psa_verify_setup()/update()/finish(), so there is no
 * standard identifier to reuse and nothing to extend. It is therefore a named
 * function in our own namespace rather than a number in a reserved range: a
 * vendor-defined *algorithm* identifier would imply the PSA core knows how to
 * dispatch it, and it does not. See blockle_pqc_verify_message_stream().
 *
 * The PQC Extension is a published extension to the 1.3 specification, not
 * part of the 1.3 core document, and it carries its own caveat on the
 * stateful-hash-based key types: "The key format may change in a final version
 * of this API." That is the standards risk a vendor is taking on by using
 * these identifiers, stated here rather than left to be discovered. The
 * formats used by this code are the ones the extension specifies today: the
 * RFC 8554 section 3 `lms_public_key` and `hss_public_key` encodings.
 *
 *
 * WHAT IS NOT HERE
 * ----------------
 *
 *   * Signing. pqverify has no signing code and no RNG. LMS is a stateful
 *     scheme whose signing state belongs in an HSM, not on a device.
 *   * ML-DSA-65 and ML-DSA-87. The pqverify Rust core supports all three FIPS
 *     204 parameter sets, but the C ABI in crates/pqverify-ffi exposes only the
 *     ML-DSA-44 entry points. A 1952- or 2592-byte ML-DSA public key is
 *     therefore rejected with PSA_ERROR_NOT_SUPPORTED. This is a limit of the
 *     C ABI, not of the verifier.
 *   * HashML-DSA (PSA_ALG_HASH_ML_DSA). The pre-hashed variant of FIPS 204
 *     section 5.4 is not implemented in the C ABI, so it returns
 *     PSA_ERROR_NOT_SUPPORTED.
 *   * XMSS, XMSS^MT, SLH-DSA, ML-KEM. The PQC Extension defines identifiers
 *     for these. pqverify does not implement them, so this header does not
 *     declare them; a caller that passes one gets PSA_ERROR_NOT_SUPPORTED from
 *     the unsupported-algorithm path like any other unknown algorithm.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#ifndef BLOCKLE_PSA_H
#define BLOCKLE_PSA_H

#include <stddef.h>
#include <stdint.h>

/* The verifier's own C ABI. include/pqverify.h is generated by cbindgen from
 * crates/pqverify-ffi/src/ and checked in; this file is a translation layer on
 * top of it and declares nothing about the cryptography itself. */
#include "pqverify.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* PSA core types — standalone mode only                                     */
/* ========================================================================= */

#ifdef BLOCKLE_PSA_STANDALONE

/*
 * The subset of the PSA Crypto API types and constants needed to verify a
 * signature. Values are from the PSA Certified Crypto API 1.3 specification.
 *
 * These are declared only in standalone mode. In driver mode they come from
 * the platform's <psa/crypto.h>, which is the authority, and this block is
 * compiled out so there is no possibility of a conflicting definition.
 */

typedef int32_t psa_status_t;
typedef uint16_t psa_key_type_t;
typedef uint32_t psa_algorithm_t;
typedef uint32_t psa_key_usage_t;
typedef uint32_t psa_key_lifetime_t;
typedef uint32_t psa_key_id_t;

/* Status codes. PSA Crypto API 1.3, "Status codes". */
#define PSA_SUCCESS                     ((psa_status_t)0)
#define PSA_ERROR_GENERIC_ERROR         ((psa_status_t)-132)
#define PSA_ERROR_NOT_PERMITTED         ((psa_status_t)-133)
#define PSA_ERROR_NOT_SUPPORTED         ((psa_status_t)-134)
#define PSA_ERROR_INVALID_ARGUMENT      ((psa_status_t)-135)
#define PSA_ERROR_INVALID_HANDLE        ((psa_status_t)-136)
#define PSA_ERROR_BAD_STATE             ((psa_status_t)-137)
#define PSA_ERROR_BUFFER_TOO_SMALL      ((psa_status_t)-138)
#define PSA_ERROR_ALREADY_EXISTS        ((psa_status_t)-139)
#define PSA_ERROR_DOES_NOT_EXIST        ((psa_status_t)-140)
#define PSA_ERROR_INSUFFICIENT_MEMORY   ((psa_status_t)-141)
#define PSA_ERROR_INSUFFICIENT_STORAGE  ((psa_status_t)-142)
#define PSA_ERROR_INSUFFICIENT_DATA     ((psa_status_t)-143)
#define PSA_ERROR_COMMUNICATION_FAILURE ((psa_status_t)-145)
#define PSA_ERROR_STORAGE_FAILURE       ((psa_status_t)-146)
#define PSA_ERROR_HARDWARE_FAILURE      ((psa_status_t)-147)
#define PSA_ERROR_INVALID_SIGNATURE     ((psa_status_t)-149)
#define PSA_ERROR_CORRUPTION_DETECTED   ((psa_status_t)-151)
#define PSA_ERROR_DATA_CORRUPT          ((psa_status_t)-152)
#define PSA_ERROR_DATA_INVALID          ((psa_status_t)-153)

/* Key usage policy flags. PSA Crypto API 1.3, "Key policies". */
#define PSA_KEY_USAGE_EXPORT             ((psa_key_usage_t)0x00000001)
#define PSA_KEY_USAGE_COPY               ((psa_key_usage_t)0x00000002)
#define PSA_KEY_USAGE_CACHE              ((psa_key_usage_t)0x00000004)
#define PSA_KEY_USAGE_SIGN_MESSAGE       ((psa_key_usage_t)0x00000400)
#define PSA_KEY_USAGE_VERIFY_MESSAGE     ((psa_key_usage_t)0x00000800)
#define PSA_KEY_USAGE_SIGN_HASH          ((psa_key_usage_t)0x00001000)
#define PSA_KEY_USAGE_VERIFY_HASH        ((psa_key_usage_t)0x00002000)

/* Key lifetimes. Only volatile is implemented here: there is no key storage
 * backend in a bootloader, and inventing one would be a different project. */
#define PSA_KEY_LIFETIME_VOLATILE        ((psa_key_lifetime_t)0x00000000)
#define PSA_KEY_LIFETIME_PERSISTENT      ((psa_key_lifetime_t)0x00000001)

/* Key identifier ranges. PSA Crypto API 1.3, "Key identifiers". */
#define PSA_KEY_ID_NULL                  ((psa_key_id_t)0x00000000)
#define PSA_KEY_ID_USER_MIN              ((psa_key_id_t)0x00000001)
#define PSA_KEY_ID_USER_MAX              ((psa_key_id_t)0x3fffffff)
#define PSA_KEY_ID_VENDOR_MIN            ((psa_key_id_t)0x40000000)
#define PSA_KEY_ID_VENDOR_MAX            ((psa_key_id_t)0x7fffffff)

#define PSA_KEY_TYPE_NONE                ((psa_key_type_t)0x0000)
#define PSA_ALG_NONE                     ((psa_algorithm_t)0x00000000)

/*
 * The attributes object. PSA specifies the type as opaque and requires
 * PSA_KEY_ATTRIBUTES_INIT or psa_key_attributes_init() before use; the fields
 * are named with a `private_` prefix, as TF-PSA-Crypto does, because reading
 * them directly is relying on an implementation detail that will not be there
 * when the same code is built in driver mode.
 */
typedef struct {
    psa_key_type_t private_type;
    uint16_t private_reserved;
    psa_algorithm_t private_alg;
    psa_key_usage_t private_usage;
    psa_key_lifetime_t private_lifetime;
    psa_key_id_t private_id;
    size_t private_bits;
} psa_key_attributes_t;

#define PSA_KEY_ATTRIBUTES_INIT {0, 0, 0, 0, 0, 0, 0}

static inline psa_key_attributes_t psa_key_attributes_init(void)
{
    psa_key_attributes_t v = PSA_KEY_ATTRIBUTES_INIT;
    return v;
}

static inline void psa_set_key_type(psa_key_attributes_t *a, psa_key_type_t t)
{
    a->private_type = t;
}
static inline void psa_set_key_bits(psa_key_attributes_t *a, size_t bits)
{
    a->private_bits = bits;
}
static inline void psa_set_key_usage_flags(psa_key_attributes_t *a, psa_key_usage_t u)
{
    a->private_usage = u;
}
static inline void psa_set_key_algorithm(psa_key_attributes_t *a, psa_algorithm_t alg)
{
    a->private_alg = alg;
}
static inline void psa_set_key_lifetime(psa_key_attributes_t *a, psa_key_lifetime_t l)
{
    a->private_lifetime = l;
}
static inline void psa_set_key_id(psa_key_attributes_t *a, psa_key_id_t id)
{
    a->private_id = id;
    /* PSA: setting a non-null identifier makes the key persistent. We record
     * that faithfully and then refuse the import, rather than silently
     * creating a volatile key the caller will not find again. */
    if (id != PSA_KEY_ID_NULL) {
        a->private_lifetime = PSA_KEY_LIFETIME_PERSISTENT;
    }
}

static inline psa_key_type_t psa_get_key_type(const psa_key_attributes_t *a)
{
    return a->private_type;
}
static inline size_t psa_get_key_bits(const psa_key_attributes_t *a)
{
    return a->private_bits;
}
static inline psa_key_usage_t psa_get_key_usage_flags(const psa_key_attributes_t *a)
{
    return a->private_usage;
}
static inline psa_algorithm_t psa_get_key_algorithm(const psa_key_attributes_t *a)
{
    return a->private_alg;
}
static inline psa_key_lifetime_t psa_get_key_lifetime(const psa_key_attributes_t *a)
{
    return a->private_lifetime;
}
static inline psa_key_id_t psa_get_key_id(const psa_key_attributes_t *a)
{
    return a->private_id;
}

void psa_reset_key_attributes(psa_key_attributes_t *attributes);

/*
 * Initialise the library.
 *
 * pqverify itself needs no initialisation — it holds no state. This calls
 * pqverify_init() with the ABI version this translation unit compiled against,
 * so a header/archive mismatch is PSA_ERROR_BAD_STATE at boot rather than a
 * garbled argument list at the first verification, and clears the key slots.
 *
 * Calling it twice destroys every key imported in between. That matches PSA,
 * where volatile keys do not survive re-initialisation.
 */
psa_status_t psa_crypto_init(void);

/*
 * Import a public key into a volatile slot.
 *
 * `attributes` must carry the key type and the permitted algorithm. The size
 * in bits may be left at 0, in which case it is deduced from the key data; if
 * it is set and disagrees with the data, the import fails with
 * PSA_ERROR_INVALID_ARGUMENT rather than being quietly corrected.
 *
 * The key data format is the one the PQC Extension specifies for the type:
 *
 *   PSA_KEY_TYPE_LMS_PUBLIC_KEY     RFC 8554 s3 lms_public_key, 56 bytes
 *   PSA_KEY_TYPE_HSS_PUBLIC_KEY     RFC 8554 s3 hss_public_key, 60 bytes
 *   PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY  the `pk` output of ML-DSA.KeyGen,
 *                                   1312 bytes for ML-DSA-44
 *
 * The parameter-set typecodes inside an LMS or HSS key are checked here, so a
 * key naming a parameter set this build cannot verify is rejected at import —
 * while someone is watching — instead of at the first firmware update.
 *
 * Returns PSA_ERROR_INSUFFICIENT_MEMORY when every slot is occupied, and
 * PSA_ERROR_NOT_SUPPORTED for a persistent lifetime or a scheme this build
 * does not contain.
 */
psa_status_t psa_import_key(const psa_key_attributes_t *attributes,
                            const uint8_t *data,
                            size_t data_length,
                            psa_key_id_t *key);

/* Free the slot and zero it. Public keys are not secret, so this is slot
 * hygiene rather than a security measure, and is described as such. */
psa_status_t psa_destroy_key(psa_key_id_t key);

/* Read back the attributes of an imported key, including the deduced size. */
psa_status_t psa_get_key_attributes(psa_key_id_t key,
                                    psa_key_attributes_t *attributes);

/* Copy the key data back out, byte for byte as imported. Requires
 * PSA_KEY_USAGE_EXPORT, as PSA does even for a public key. */
psa_status_t psa_export_public_key(psa_key_id_t key,
                                   uint8_t *data,
                                   size_t data_size,
                                   size_t *data_length);

/*
 * Verify a signature over a message held in memory.
 *
 * The message is hashed by the scheme itself, which is why this and not
 * psa_verify_hash() is the entry point for LMS, HSS and pure ML-DSA.
 *
 * Returns PSA_SUCCESS only if the signature is valid. Every other value means
 * do not proceed; PSA_ERROR_INVALID_SIGNATURE specifically means reject the
 * image, and PSA_ERROR_HARDWARE_FAILURE means nothing was learned about the
 * signature at all.
 */
psa_status_t psa_verify_message(psa_key_id_t key,
                                psa_algorithm_t alg,
                                const uint8_t *input,
                                size_t input_length,
                                const uint8_t *signature,
                                size_t signature_length);

/*
 * Verify a signature over a hash.
 *
 * Present for API completeness and because an application compiled against a
 * real PSA implementation may call it. For every algorithm this library
 * supports it returns PSA_ERROR_INVALID_ARGUMENT: the PQC Extension states
 * that PSA_ALG_LMS and PSA_ALG_HSS "can only be used with the
 * psa_verify_message() function", and the same holds for pure
 * PSA_ALG_ML_DSA. That is a property of the schemes, not a missing feature —
 * LMS binds the message under a per-signature randomiser and the key
 * identifier, so there is no intermediate digest for a caller to hand over.
 */
psa_status_t psa_verify_hash(psa_key_id_t key,
                             psa_algorithm_t alg,
                             const uint8_t *hash,
                             size_t hash_length,
                             const uint8_t *signature,
                             size_t signature_length);

/* ---- standalone-mode build-time sizing --------------------------------- */

/*
 * How many keys can be imported at once. Four is enough for a root key, a
 * rotation successor and a staging key, with one spare.
 */
#ifndef BLOCKLE_PSA_KEY_SLOTS
#define BLOCKLE_PSA_KEY_SLOTS 4
#endif

/*
 * The largest key, in bytes, that a slot can hold. The default admits an
 * ML-DSA-44 public key.
 *
 * A build that only ever verifies LMS or HSS should set this to 60 on the
 * command line: it is 4 slots x 1312 bytes of .bss by default, and 4 x 60 if
 * you do. That is 5 KB against 240 bytes, which on a part with 8 KB of SRAM is
 * the difference between fitting and not.
 */
#ifndef BLOCKLE_PSA_MAX_KEY_BYTES
#define BLOCKLE_PSA_MAX_KEY_BYTES 1312
#endif

#else /* !BLOCKLE_PSA_STANDALONE */

/*
 * Driver mode. The platform's PSA implementation supplies the types, the
 * status codes, the attributes object and the psa_* entry points. Everything
 * below is additive.
 */
#include <psa/crypto.h>

#endif /* BLOCKLE_PSA_STANDALONE */

/* ========================================================================= */
/* PQC identifiers — PSA Certified Crypto API 1.3 PQC Extension              */
/* ========================================================================= */

/*
 * Each definition is guarded. A PSA implementation that has already adopted
 * the PQC Extension defines these itself, and its definition must win: if the
 * extension's numbering changes before it is final, the platform header is
 * what the platform's own dispatch logic agrees with, and a second opinion
 * from this file would be a silent mismatch.
 *
 * The values below are what the extension specifies as of this writing. They
 * are transcribed, not derived, and the guard means they are a fallback for a
 * platform that has not caught up rather than an assertion about the registry.
 */

/* Stateful hash-based signatures. Verification only: NIST SP 800-208 keeps the
 * signing state in an HSM, and the PQC Extension defines no key-pair type for
 * these schemes at all. */
#ifndef PSA_KEY_TYPE_LMS_PUBLIC_KEY
#define PSA_KEY_TYPE_LMS_PUBLIC_KEY ((psa_key_type_t)0x4007)
#endif
#ifndef PSA_KEY_TYPE_HSS_PUBLIC_KEY
#define PSA_KEY_TYPE_HSS_PUBLIC_KEY ((psa_key_type_t)0x4008)
#endif
#ifndef PSA_ALG_LMS
#define PSA_ALG_LMS ((psa_algorithm_t)0x06004800)
#endif
#ifndef PSA_ALG_HSS
#define PSA_ALG_HSS ((psa_algorithm_t)0x06004900)
#endif

/* Module-lattice signatures, FIPS 204. */
#ifndef PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY
#define PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY ((psa_key_type_t)0x4002)
#endif
#ifndef PSA_KEY_TYPE_ML_DSA_KEY_PAIR
#define PSA_KEY_TYPE_ML_DSA_KEY_PAIR ((psa_key_type_t)0x7002)
#endif

/*
 * PSA_ALG_ML_DSA is the hedged (randomised) pure variant; the deterministic
 * variant is a separate identifier. The distinction is a signing-time choice:
 * the PQC Extension states that "signature verification does not distinguish
 * between a hedged and a deterministic signature", and that a key whose
 * policy permits PSA_ALG_ML_DSA may be used to verify with either. This
 * library implements that rule — both identifiers reach the same verifier, and
 * either one satisfies a policy naming the other.
 */
#ifndef PSA_ALG_ML_DSA
#define PSA_ALG_ML_DSA ((psa_algorithm_t)0x06004400)
#endif
#ifndef PSA_ALG_DETERMINISTIC_ML_DSA
#define PSA_ALG_DETERMINISTIC_ML_DSA ((psa_algorithm_t)0x06004500)
#endif

/*
 * HashML-DSA, the pre-hashed variant of FIPS 204 section 5.4, is declared so
 * that a caller can name it and get a clean PSA_ERROR_NOT_SUPPORTED. It is not
 * implemented: the pqverify C ABI has no pre-hash entry point.
 */
#ifndef PSA_ALG_HASH_ML_DSA_BASE
#define PSA_ALG_HASH_ML_DSA_BASE ((psa_algorithm_t)0x06004600)
#endif
#ifndef PSA_ALG_DETERMINISTIC_HASH_ML_DSA_BASE
#define PSA_ALG_DETERMINISTIC_HASH_ML_DSA_BASE ((psa_algorithm_t)0x06004700)
#endif
#ifndef PSA_ALG_HASH_ML_DSA
#define PSA_ALG_HASH_ML_DSA(hash_alg) \
    ((psa_algorithm_t)(PSA_ALG_HASH_ML_DSA_BASE | ((hash_alg) & 0x000000ff)))
#endif
#ifndef PSA_ALG_DETERMINISTIC_HASH_ML_DSA
#define PSA_ALG_DETERMINISTIC_HASH_ML_DSA(hash_alg) \
    ((psa_algorithm_t)(PSA_ALG_DETERMINISTIC_HASH_ML_DSA_BASE | ((hash_alg) & 0x000000ff)))
#endif

/* ---- sizes and key_bits, from the PQC Extension ------------------------ */

/*
 * Key data lengths. LMS and HSS public keys are a fixed size for every
 * parameter set in the RFC 8554 registry, which is why there is one constant
 * and not a macro over the parameter set.
 */
#define BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE  ((size_t)PQV_LMS_PUBLIC_KEY_LEN)  /* 56 */
#define BLOCKLE_PSA_HSS_PUBLIC_KEY_SIZE  ((size_t)PQV_HSS_PUBLIC_KEY_LEN)  /* 60 */
#define BLOCKLE_PSA_ML_DSA_44_PUBLIC_KEY_SIZE ((size_t)PQV_MLDSA44_PUBLIC_KEY_LEN)

/*
 * key_bits as the PQC Extension defines it, which is NOT the key's length in
 * bits in either case:
 *
 *   LMS / HSS   the hash output length. 256 for the SHA-256 parameter sets of
 *               RFC 8554, which are the only ones pqverify implements. The
 *               SHA-256/192 and SHAKE parameter sets added by SP 800-208 would
 *               be 192; this build rejects them at import.
 *   ML-DSA      the NIST security strength, so 128 / 192 / 256 for
 *               ML-DSA-44 / 65 / 87 — not 1312 * 8.
 */
#define BLOCKLE_PSA_LMS_KEY_BITS         ((size_t)256)
#define BLOCKLE_PSA_HSS_KEY_BITS         ((size_t)256)
#define BLOCKLE_PSA_ML_DSA_44_KEY_BITS   ((size_t)128)
#define BLOCKLE_PSA_ML_DSA_65_KEY_BITS   ((size_t)192)
#define BLOCKLE_PSA_ML_DSA_87_KEY_BITS   ((size_t)256)

/* ========================================================================= */
/* PSA Crypto Driver Interface entry points                                  */
/* ========================================================================= */

/*
 * These four functions are the transparent-driver entry points. Their
 * signatures are the shapes the PSA Crypto Driver Interface specifies, and
 * their names are the driver prefix `blockle_pqc` followed by the entry point
 * name, which is the convention the driver description file relies on. See
 * blockle_pqc_driver.json.
 *
 * They are also the whole engine. Standalone mode is a key slot table that
 * calls straight into them, and a bootloader with no PSA implementation and no
 * desire for one can call them directly: pass a stack-allocated
 * psa_key_attributes_t and the key bytes, and no key store is involved at all.
 *
 * Reentrancy: these functions write no global or static state, so they are
 * reentrant and callable from several cores at once. The standalone key slot
 * table is the only stateful part of this directory, and it is in a separate
 * translation unit for that reason.
 *
 * Policy: in driver mode the PSA core checks the key's usage flags and
 * permitted algorithm before dispatching, so a driver is told not to repeat
 * the check. These functions repeat it anyway — PSA_KEY_USAGE_VERIFY_MESSAGE
 * must be set in the attributes for a verify_message call — because the same
 * functions are reachable directly from a bootloader, where nothing else will
 * do it. A key the core would have dispatched always carries the flag, so the
 * extra check cannot reject a call the core considered valid.
 */

/* Validate a public key and report its size in bits.
 *
 * In driver mode the core calls this during psa_import_key(); `key_buffer`
 * receives the driver's internal representation, which here is the key bytes
 * unchanged, since RFC 8554 and FIPS 204 encodings are already what the
 * verifier reads. */
psa_status_t blockle_pqc_import_key(const psa_key_attributes_t *attributes,
                                    const uint8_t *data,
                                    size_t data_length,
                                    uint8_t *key_buffer,
                                    size_t key_buffer_size,
                                    size_t *key_buffer_length,
                                    size_t *bits);

/* Copy the key bytes out. The driver's representation is the PSA export
 * format, so this is a length-checked copy. */
psa_status_t blockle_pqc_export_public_key(const psa_key_attributes_t *attributes,
                                           const uint8_t *key_buffer,
                                           size_t key_buffer_size,
                                           uint8_t *data,
                                           size_t data_size,
                                           size_t *data_length);

/* Verify a signature over `message`. The real work. */
psa_status_t blockle_pqc_verify_message(const psa_key_attributes_t *attributes,
                                        const uint8_t *key_buffer,
                                        size_t key_buffer_size,
                                        psa_algorithm_t alg,
                                        const uint8_t *message,
                                        size_t message_length,
                                        const uint8_t *signature,
                                        size_t signature_length);

/* Always PSA_ERROR_INVALID_ARGUMENT for the algorithms here; see
 * psa_verify_hash() above for why that is the schemes and not a gap. */
psa_status_t blockle_pqc_verify_hash(const psa_key_attributes_t *attributes,
                                     const uint8_t *key_buffer,
                                     size_t key_buffer_size,
                                     psa_algorithm_t alg,
                                     const uint8_t *hash,
                                     size_t hash_length,
                                     const uint8_t *signature,
                                     size_t signature_length);

/* ========================================================================= */
/* Vendor extension: streaming verification                                  */
/* ========================================================================= */

/*
 * VENDOR-DEFINED. There is no PSA equivalent of what follows, and that is the
 * reason it is here.
 *
 * psa_verify_message() takes the whole message as one buffer. A firmware image
 * does not fit in the RAM of the part that has to check it — a 512 KB image on
 * a device with 32 KB of SRAM is the ordinary case, not the awkward one — and
 * on a part whose flash is not memory-mapped there is no pointer to pass
 * either. PSA 1.3 has no multi-part signature verification operation: there is
 * no psa_verify_setup()/psa_verify_update()/psa_verify_finish() to implement,
 * so there is nothing standard to conform to.
 *
 * It is therefore a named function in our own namespace, and deliberately NOT
 * a vendor-defined algorithm identifier from the PSA_ALG_VENDOR_FLAG range. A
 * vendor-defined algorithm number would say "the PSA core knows how to
 * dispatch this", and the core does not: there is no entry point for it to
 * dispatch to. A number in a reserved range that nothing can route is worse
 * than a function with an honest prefix.
 *
 * The algorithm identifier passed in is the standard one — PSA_ALG_LMS,
 * PSA_ALG_HSS — because the cryptography is identical. Only the delivery of
 * the message differs, and where the chunk boundaries fall does not change the
 * answer, so they are free to follow the storage geometry.
 *
 * `read` has the shape of a flash driver:
 *
 *     int read(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len);
 *
 * Write up to dst_cap bytes to dst, store the count in *out_len, return 0 to
 * continue. *out_len == 0 means end of message; a short but non-zero chunk is
 * a short chunk, not the end, which suits a driver whose reads stop at page
 * boundaries. Any non-zero return aborts; the value is not interpreted, so a
 * negative errno is fine.
 *
 * `scratch` must be at least PQV_STREAM_SCRATCH_MIN (32) bytes and has no
 * alignment requirement. Larger is faster and gives the same answer.
 *
 * A reader failure comes back as PSA_ERROR_HARDWARE_FAILURE, never as
 * PSA_ERROR_INVALID_SIGNATURE. That distinction is the point of having a
 * return code at all: a truncated read makes a good signature look invalid,
 * and reporting it as a bad signature sends somebody hunting a tampered image
 * instead of a failing flash part.
 */
typedef int (*blockle_psa_read_fn)(void *context,
                                   uint8_t *dst,
                                   size_t dst_cap,
                                   size_t *out_len);

/* Key-data form: no key store needed. Driver-shaped, like the entry points
 * above, so a bootloader can call it with attributes on the stack. */
psa_status_t blockle_pqc_verify_message_stream(const psa_key_attributes_t *attributes,
                                               const uint8_t *key_buffer,
                                               size_t key_buffer_size,
                                               psa_algorithm_t alg,
                                               blockle_psa_read_fn read,
                                               void *read_context,
                                               uint8_t *scratch,
                                               size_t scratch_size,
                                               const uint8_t *signature,
                                               size_t signature_length);

#ifdef BLOCKLE_PSA_STANDALONE
/*
 * Key-identifier form, for symmetry with psa_verify_message(). Standalone mode
 * only: in driver mode the key bytes live inside the platform's key store and
 * this layer has no way to reach them, which is itself a reason the extension
 * is shaped around key data rather than a key identifier.
 */
psa_status_t blockle_psa_verify_message_stream(psa_key_id_t key,
                                               psa_algorithm_t alg,
                                               blockle_psa_read_fn read,
                                               void *read_context,
                                               uint8_t *scratch,
                                               size_t scratch_size,
                                               const uint8_t *signature,
                                               size_t signature_length);
#endif

/* ========================================================================= */
/* Diagnostics                                                               */
/* ========================================================================= */

/*
 * A static, NUL-terminated ASCII name for a PSA status code, for logging from
 * a bootloader with a serial port. Returns "PSA_ERROR_?" for a code this
 * library does not know, never NULL, and never allocates.
 *
 * Only the codes this library can return are named. A platform PSA
 * implementation can return others; this is a debugging aid, not a registry.
 */
const char *blockle_psa_strstatus(psa_status_t status);

/*
 * Map a pqverify status code to the PSA status code this library would return
 * for it. Exposed so that the mapping is testable and auditable from outside,
 * rather than being a switch buried in a static function. The table and its
 * reasoning are in src/blockle_psa_core.c.
 */
psa_status_t blockle_psa_status_from_pqv(int pqv_code);

#ifdef __cplusplus
}
#endif

#endif /* BLOCKLE_PSA_H */
