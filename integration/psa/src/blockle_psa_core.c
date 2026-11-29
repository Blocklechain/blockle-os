/*
 * blockle_psa_core.c — the PSA Crypto Driver Interface entry points.
 *
 * This is the whole translation layer: PSA key types and algorithm identifiers
 * in, pqverify calls out, PSA status codes back. There is no cryptography in
 * this file. Every verification decision is made in crates/pqverify, reached
 * through the C ABI in crates/pqverify-ffi/include/pqverify.h.
 *
 * No static or global state is written here, so these functions are reentrant
 * and callable from several cores at once. The standalone key slot table is
 * the only stateful part of this directory and it is in
 * blockle_psa_keystore.c, which is a separate translation unit precisely so
 * that a driver-mode build does not link it.
 *
 * No allocation, no libc. The one buffer copy is a local loop rather than
 * memcpy(), because <string.h> is not one of the headers C11 section 4
 * guarantees a freestanding implementation, and a bare-metal ARM toolchain
 * without newlib does not have it. The compiler may still lower a struct
 * assignment to a memcpy call; nothing in this file does so deliberately.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include "blockle_psa.h"

/* ------------------------------------------------------------------------- */
/* Local helpers                                                             */
/* ------------------------------------------------------------------------- */

static void copy_bytes(uint8_t *dst, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

/*
 * The schemes this library can verify. Derived from the PSA key type and
 * algorithm identifier together, never from the key length: a key length is
 * attacker-influenced input, and guessing a scheme from it is how a verifier
 * ends up checking a signature under the wrong algorithm.
 */
typedef enum {
    SCHEME_LMS,
    SCHEME_HSS,
    SCHEME_ML_DSA
} blockle_scheme_t;

/* ------------------------------------------------------------------------- */
/* Status mapping                                                            */
/* ------------------------------------------------------------------------- */

/*
 * pqverify status -> PSA status, on the VERIFICATION path.
 *
 * Two of these mappings are decisions rather than transcriptions, and both
 * matter more than they look.
 *
 * PQV_BAD_ENCODING -> PSA_ERROR_INVALID_SIGNATURE. A malformed buffer is
 * normally an invalid argument, and on the import path that is exactly how it
 * is reported. On the verification path it is not, because the public key has
 * already been validated — at import in standalone mode, and again at the top
 * of every verify call here — so a malformed-input report arriving out of the
 * verifier is about the signature, and the signature is attacker-controlled
 * data. A caller that treats PSA_ERROR_INVALID_SIGNATURE as "reject the image"
 * and anything else as "retry" must see a truncated or corrupt signature as
 * the former. Reporting it as PSA_ERROR_INVALID_ARGUMENT would turn a
 * malformed download into a retry loop.
 *
 * PQV_READER_FAILED -> PSA_ERROR_HARDWARE_FAILURE. This is not a verdict:
 * nothing was learned about the signature, because the message was never
 * fully read. It must not be PSA_ERROR_INVALID_SIGNATURE, because a flash
 * part that stops responding half way through an image makes a perfectly good
 * signature look invalid, and an operator told "invalid signature" goes
 * looking for an attacker instead of a failing part.
 * PSA_ERROR_STORAGE_FAILURE would read better in English, but in PSA that
 * code is about the implementation's own persistent key store, and a core that
 * saw it from a driver could reasonably conclude its keystore was damaged. The
 * read callback is a device driver, so a driver failure is the honest
 * description, and PSA_ERROR_HARDWARE_FAILURE is the code for it.
 */
psa_status_t blockle_psa_status_from_pqv(int pqv_code)
{
    switch (pqv_code) {
    case PQV_OK:
        return PSA_SUCCESS;

    case PQV_INVALID_SIGNATURE:
        return PSA_ERROR_INVALID_SIGNATURE;

    /* The signature is malformed; see the note above. */
    case PQV_BAD_ENCODING:
        return PSA_ERROR_INVALID_SIGNATURE;

    /* The key and the signature disagree about the number of HSS tree levels.
     * That is a property of the pair, and the key was validated first, so the
     * signature is the thing that does not belong. */
    case PQV_LEVEL_MISMATCH:
        return PSA_ERROR_INVALID_SIGNATURE;

    /* A well-formed typecode naming a parameter set this build cannot verify.
     * Operationally distinct from a bad signature: it is what a device reports
     * when it meets firmware signed under a scheme newer than itself. In
     * driver mode PSA_ERROR_NOT_SUPPORTED is also what lets the core fall back
     * to another driver that may know the parameter set. */
    case PQV_UNSUPPORTED_PARAMETER_SET:
    case PQV_NOT_COMPILED_IN:
        return PSA_ERROR_NOT_SUPPORTED;

    case PQV_BUFFER_TOO_SMALL:
        return PSA_ERROR_BUFFER_TOO_SMALL;

    case PQV_NULL_POINTER:
        return PSA_ERROR_INVALID_ARGUMENT;

    /* The header this file compiled against is not the archive it linked.
     * Reported from psa_crypto_init() in standalone mode, where it is an
     * initialisation failure. */
    case PQV_ABI_MISMATCH:
        return PSA_ERROR_BAD_STATE;

    /* Not a verdict. See the note above. */
    case PQV_READER_FAILED:
        return PSA_ERROR_HARDWARE_FAILURE;

    /* An invariant inside the verifier broke. Documented as unobservable; if
     * it is observed it is a bug in pqverify, not a condition to handle. */
    case PQV_INTERNAL:
        return PSA_ERROR_CORRUPTION_DETECTED;

    default:
        /* A status code from a newer pqverify than this file knows about.
         * Anything unrecognised is a failure, never a success. */
        return PSA_ERROR_GENERIC_ERROR;
    }
}

/*
 * pqverify status -> PSA status, on the KEY IMPORT path.
 *
 * Two codes mean something different here, and in both cases for the same
 * reason: on this path there is no signature in play, so a complaint about a
 * buffer can only be a complaint about the key the caller just supplied, which
 * is an argument.
 *
 *   PQV_BAD_ENCODING     the key is truncated, over-long, or not the shape its
 *                        own typecodes require.
 *   PQV_LEVEL_MISMATCH   on the verification path this means the key and the
 *                        signature disagree about the HSS tree depth. Reached
 *                        from pqverify_hss_levels() it means something else
 *                        entirely: the key's own declared level count is zero
 *                        or above RFC 8554's maximum of 8. There is no
 *                        signature to blame, so calling it an invalid
 *                        signature would be a lie about what was wrong.
 */
static psa_status_t status_from_pqv_key(int pqv_code)
{
    if (pqv_code == PQV_BAD_ENCODING || pqv_code == PQV_LEVEL_MISMATCH) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return blockle_psa_status_from_pqv(pqv_code);
}

const char *blockle_psa_strstatus(psa_status_t status)
{
    switch (status) {
    case PSA_SUCCESS:                     return "PSA_SUCCESS";
    case PSA_ERROR_GENERIC_ERROR:         return "PSA_ERROR_GENERIC_ERROR";
    case PSA_ERROR_NOT_PERMITTED:         return "PSA_ERROR_NOT_PERMITTED";
    case PSA_ERROR_NOT_SUPPORTED:         return "PSA_ERROR_NOT_SUPPORTED";
    case PSA_ERROR_INVALID_ARGUMENT:      return "PSA_ERROR_INVALID_ARGUMENT";
    case PSA_ERROR_INVALID_HANDLE:        return "PSA_ERROR_INVALID_HANDLE";
    case PSA_ERROR_BAD_STATE:             return "PSA_ERROR_BAD_STATE";
    case PSA_ERROR_BUFFER_TOO_SMALL:      return "PSA_ERROR_BUFFER_TOO_SMALL";
    case PSA_ERROR_INSUFFICIENT_MEMORY:   return "PSA_ERROR_INSUFFICIENT_MEMORY";
    case PSA_ERROR_HARDWARE_FAILURE:      return "PSA_ERROR_HARDWARE_FAILURE";
    case PSA_ERROR_INVALID_SIGNATURE:     return "PSA_ERROR_INVALID_SIGNATURE";
    case PSA_ERROR_CORRUPTION_DETECTED:   return "PSA_ERROR_CORRUPTION_DETECTED";
    default:                              return "PSA_ERROR_?";
    }
}

/* ------------------------------------------------------------------------- */
/* The accept decision                                                       */
/* ------------------------------------------------------------------------- */

/*
 * Turn a pqverify return code into a PSA status, with one extra comparison.
 *
 * `witness` is a volatile lvalue, so the compiler must store the value and
 * load it back rather than reasoning about it, which means the two `!= PQV_OK`
 * tests are genuinely two comparisons against two locations instead of one
 * that has been duplicated and then folded.
 *
 * What this is: a guard against this shim becoming the single branch that
 * decides to boot. What it is NOT: a substitute for the redundant computation
 * inside the verifier itself, which is in crates/pqverify/src/fi.rs and is
 * where the real fault-injection work lives. The C ABI already routes through
 * that. Three instructions at the boundary is not a glitching countermeasure
 * and is not described as one.
 */
static psa_status_t finish_verdict(int pqv_code)
{
    volatile int witness = pqv_code;

    if (pqv_code != PQV_OK) {
        return blockle_psa_status_from_pqv(pqv_code);
    }
    if (witness != PQV_OK) {
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Classification                                                            */
/* ------------------------------------------------------------------------- */

/* True if `alg` is any HashML-DSA identifier, hedged or deterministic. The
 * low byte is the pre-hash algorithm, so the test is on the upper 24 bits. */
static int is_hash_ml_dsa(psa_algorithm_t alg)
{
    psa_algorithm_t base = (psa_algorithm_t)(alg & 0xffffff00u);
    return base == PSA_ALG_HASH_ML_DSA_BASE
        || base == PSA_ALG_DETERMINISTIC_HASH_ML_DSA_BASE;
}

static int is_pure_ml_dsa(psa_algorithm_t alg)
{
    return alg == PSA_ALG_ML_DSA || alg == PSA_ALG_DETERMINISTIC_ML_DSA;
}

/*
 * Decide which scheme a (key type, algorithm) pair names.
 *
 * The error codes distinguish three different problems, because a vendor
 * debugging an integration needs them distinguished:
 *
 *   PSA_ERROR_INVALID_ARGUMENT  both halves are understood but they do not go
 *                               together — an HSS algorithm with an LMS key.
 *                               A code bug, fixable without changing the build.
 *   PSA_ERROR_NOT_SUPPORTED     the combination is meaningful but this build
 *                               cannot do it — HashML-DSA, or ML-DSA when the
 *                               `mldsa` Cargo feature is off. In driver mode
 *                               this is also what lets the PSA core fall back
 *                               to another driver.
 */
static psa_status_t classify(psa_key_type_t type,
                             psa_algorithm_t alg,
                             blockle_scheme_t *out)
{
    switch (type) {
    case PSA_KEY_TYPE_LMS_PUBLIC_KEY:
        if (alg == PSA_ALG_LMS) {
            *out = SCHEME_LMS;
            return PSA_SUCCESS;
        }
        return PSA_ERROR_INVALID_ARGUMENT;

    case PSA_KEY_TYPE_HSS_PUBLIC_KEY:
        if (alg == PSA_ALG_HSS) {
            *out = SCHEME_HSS;
            return PSA_SUCCESS;
        }
        return PSA_ERROR_INVALID_ARGUMENT;

    case PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY:
        if (is_pure_ml_dsa(alg)) {
            *out = SCHEME_ML_DSA;
            return PSA_SUCCESS;
        }
        /* HashML-DSA is a real FIPS 204 variant that this build cannot do;
         * anything else with an ML-DSA key is a mismatch. */
        return is_hash_ml_dsa(alg) ? PSA_ERROR_NOT_SUPPORTED
                                   : PSA_ERROR_INVALID_ARGUMENT;

    case PSA_KEY_TYPE_ML_DSA_KEY_PAIR:
        /* There is no signing code in this project and none planned. A key
         * pair type is not an argument error — it is a capability this library
         * does not have. */
        return PSA_ERROR_NOT_SUPPORTED;

    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }
}

/*
 * Classify from the key type alone, for import, where the algorithm in the
 * policy is checked separately.
 */
static psa_status_t classify_type(psa_key_type_t type, blockle_scheme_t *out)
{
    switch (type) {
    case PSA_KEY_TYPE_LMS_PUBLIC_KEY:    *out = SCHEME_LMS;    return PSA_SUCCESS;
    case PSA_KEY_TYPE_HSS_PUBLIC_KEY:    *out = SCHEME_HSS;    return PSA_SUCCESS;
    case PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY: *out = SCHEME_ML_DSA; return PSA_SUCCESS;
    default:                                                   return PSA_ERROR_NOT_SUPPORTED;
    }
}

/*
 * Does a key policy permitting `policy` allow a verification with `alg`?
 *
 * Exact equality, with one exception taken from the PQC Extension: "Signature
 * verification does not distinguish between a hedged and a deterministic
 * signature. Either hedged or deterministic algorithms can be used when
 * verifying a signature." So a key whose policy names PSA_ALG_ML_DSA may be
 * used to verify a signature presented as PSA_ALG_DETERMINISTIC_ML_DSA and the
 * other way round. The hedging choice is made by whoever signed; the verifier
 * cannot tell and does not need to.
 */
static int algorithm_permitted(psa_algorithm_t policy, psa_algorithm_t alg)
{
    if (policy == alg) {
        return 1;
    }
    if (is_pure_ml_dsa(policy) && is_pure_ml_dsa(alg)) {
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Key validation                                                            */
/* ------------------------------------------------------------------------- */

/*
 * Check that `data` is a well-formed public key for `scheme` and report the
 * key_bits value the PQC Extension assigns it.
 *
 * For LMS and HSS this parses the RFC 8554 typecodes through pqverify rather
 * than checking a length, which is what makes a key naming an unsupported
 * parameter set fail at import — while a person is watching — instead of at
 * the first firmware update in the field.
 *
 * A side effect of going through the typecode check: every LMS parameter set
 * that gets past it is a SHA-256 one, because those are the only ones pqverify
 * implements. That is why key_bits can be the constant 256 here rather than
 * being read out of the key. The SHA-256/192 and SHAKE parameter sets that
 * NIST SP 800-208 adds would be 192, and they are rejected above.
 */
static psa_status_t validate_key(blockle_scheme_t scheme,
                                 const uint8_t *data,
                                 size_t data_length,
                                 size_t *bits)
{
    int rc;

    switch (scheme) {
    case SCHEME_LMS: {
        size_t declared = 0;
        if (data_length != BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        rc = pqverify_lms_public_key_len(data, data_length, &declared);
        if (rc != PQV_OK) {
            return status_from_pqv_key(rc);
        }
        if (declared != BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        *bits = BLOCKLE_PSA_LMS_KEY_BITS;
        return PSA_SUCCESS;
    }

    case SCHEME_HSS: {
        uint32_t levels = 0;
        size_t declared = 0;
        if (data_length != BLOCKLE_PSA_HSS_PUBLIC_KEY_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        rc = pqverify_hss_levels(data, data_length, &levels);
        if (rc != PQV_OK) {
            return status_from_pqv_key(rc);
        }
        /* pqverify_hss_levels() already rejects a count of zero or one above
         * RFC 8554's maximum of 8, reporting PQV_LEVEL_MISMATCH, so this
         * bound is a second and independent one. It is kept because `levels`
         * is read out of attacker-supplied bytes and nothing downstream of
         * here should have to re-derive what range it is in. */
        if (levels == 0 || levels > PQV_HSS_MAX_LEVELS) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        /* An HSS key is a level count followed by an LMS key, so the inner
         * key's typecodes are checked here too. Without this an HSS key
         * naming an unsupported parameter set would import cleanly and fail
         * later, which is the failure mode this whole function exists to
         * avoid. */
        rc = pqverify_lms_public_key_len(data + 4,
                                         data_length - 4,
                                         &declared);
        if (rc != PQV_OK) {
            return status_from_pqv_key(rc);
        }
        if (declared != BLOCKLE_PSA_LMS_PUBLIC_KEY_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        *bits = BLOCKLE_PSA_HSS_KEY_BITS;
        return PSA_SUCCESS;
    }

    case SCHEME_ML_DSA:
        /* Ask the library, not the build configuration. A caller who checks
         * pqverify_has_mldsa() at startup gets the same answer, which is the
         * point: a device that cannot check ML-DSA should say so while someone
         * is watching, not reject an image in the field. */
        if (!pqverify_has_mldsa()) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        if (data_length == BLOCKLE_PSA_ML_DSA_44_PUBLIC_KEY_SIZE) {
            *bits = BLOCKLE_PSA_ML_DSA_44_KEY_BITS;
            return PSA_SUCCESS;
        }
        /* ML-DSA-65 (1952) and ML-DSA-87 (2592) are implemented in the
         * pqverify Rust core but are not exposed by its C ABI, which has
         * mldsa44 entry points only. A well-formed key for a parameter set
         * this layer cannot reach is PSA_ERROR_NOT_SUPPORTED, not an argument
         * error — and in driver mode it lets the core try another driver. */
        if (data_length == 1952u || data_length == 2592u) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        return PSA_ERROR_INVALID_ARGUMENT;

    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }
}

/*
 * The checks every verification entry point runs before touching the
 * signature: argument shape, key type against algorithm, key policy, key
 * well-formedness, and the declared key size.
 */
static psa_status_t prepare_verify(const psa_key_attributes_t *attributes,
                                   const uint8_t *key_buffer,
                                   size_t key_buffer_size,
                                   psa_algorithm_t alg,
                                   psa_key_usage_t required_usage,
                                   blockle_scheme_t *scheme)
{
    psa_status_t status;
    size_t bits = 0;
    size_t declared_bits;

    if (attributes == NULL || key_buffer == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = classify(psa_get_key_type(attributes), alg, scheme);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /*
     * Policy. In driver mode the PSA core has already checked both of these
     * and the driver interface says not to repeat the check — but these entry
     * points are also callable directly from a bootloader that has no core to
     * do it, so they are checked here. A key the core would have dispatched
     * always satisfies both tests, so this cannot reject a call the core
     * considered valid.
     */
    if ((psa_get_key_usage_flags(attributes) & required_usage) != required_usage) {
        return PSA_ERROR_NOT_PERMITTED;
    }
    {
        psa_algorithm_t policy = psa_get_key_algorithm(attributes);
        if (policy != PSA_ALG_NONE && !algorithm_permitted(policy, alg)) {
            return PSA_ERROR_NOT_PERMITTED;
        }
    }

    status = validate_key(*scheme, key_buffer, key_buffer_size, &bits);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /* A size in the attributes that disagrees with the key data is a caller
     * error, reported rather than quietly corrected. Zero means "deduce it",
     * which is what PSA says a caller may leave it at. */
    declared_bits = psa_get_key_bits(attributes);
    if (declared_bits != 0 && declared_bits != bits) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    return PSA_SUCCESS;
}

/*
 * Reject a signature whose length cannot be right for this key before hashing
 * anything.
 *
 * An LMS signature length is a function of the key's parameter set alone:
 * there is no range of acceptable lengths. ML-DSA signatures are fixed length
 * per parameter set. Either way a length mismatch is a bad signature, not a
 * bad argument — see the PQV_BAD_ENCODING note at the top of this file — and
 * catching it here means a 4 GB "signature" is rejected in microseconds
 * instead of being streamed.
 *
 * HSS has no equivalent check: an HSS signature's length depends on the
 * parameter sets of the intermediate keys carried inside the signature itself,
 * which are not known from the public key. pqverify's own parser rejects a
 * wrong length, and that rejection arrives as PQV_BAD_ENCODING.
 */
static psa_status_t check_signature_length(blockle_scheme_t scheme,
                                           const uint8_t *key_buffer,
                                           size_t key_buffer_size,
                                           size_t signature_length)
{
    if (scheme == SCHEME_LMS) {
        size_t expected = 0;
        int rc = pqverify_lms_signature_len(key_buffer, key_buffer_size, &expected);
        if (rc != PQV_OK) {
            return status_from_pqv_key(rc);
        }
        if (signature_length != expected) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
    } else if (scheme == SCHEME_ML_DSA) {
        if (signature_length != (size_t)PQV_MLDSA44_SIGNATURE_LEN) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
    }
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Driver entry point: import_key                                            */
/* ------------------------------------------------------------------------- */

psa_status_t blockle_pqc_import_key(const psa_key_attributes_t *attributes,
                                    const uint8_t *data,
                                    size_t data_length,
                                    uint8_t *key_buffer,
                                    size_t key_buffer_size,
                                    size_t *key_buffer_length,
                                    size_t *bits)
{
    blockle_scheme_t scheme;
    psa_status_t status;
    size_t deduced = 0;
    size_t declared;

    if (attributes == NULL || data == NULL || key_buffer == NULL
        || key_buffer_length == NULL || bits == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = classify_type(psa_get_key_type(attributes), &scheme);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /* If the policy names an algorithm, it has to be one that goes with this
     * key type. Catching it at import means a key whose policy says
     * PSA_ALG_HSS but whose type says LMS never reaches a boot decision. */
    {
        psa_algorithm_t policy = psa_get_key_algorithm(attributes);
        if (policy != PSA_ALG_NONE) {
            blockle_scheme_t from_policy;
            status = classify(psa_get_key_type(attributes), policy, &from_policy);
            if (status != PSA_SUCCESS) {
                return status;
            }
        }
    }

    status = validate_key(scheme, data, data_length, &deduced);
    if (status != PSA_SUCCESS) {
        return status;
    }

    declared = psa_get_key_bits(attributes);
    if (declared != 0 && declared != deduced) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (data_length > key_buffer_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* The driver's internal representation is the PSA export format
     * unchanged. RFC 8554 and FIPS 204 encodings are already exactly what the
     * verifier reads, so re-encoding would only add a way to be wrong. */
    copy_bytes(key_buffer, data, data_length);
    *key_buffer_length = data_length;
    *bits = deduced;
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Driver entry point: export_public_key                                     */
/* ------------------------------------------------------------------------- */

psa_status_t blockle_pqc_export_public_key(const psa_key_attributes_t *attributes,
                                           const uint8_t *key_buffer,
                                           size_t key_buffer_size,
                                           uint8_t *data,
                                           size_t data_size,
                                           size_t *data_length)
{
    blockle_scheme_t scheme;
    psa_status_t status;

    if (attributes == NULL || key_buffer == NULL || data == NULL
        || data_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = classify_type(psa_get_key_type(attributes), &scheme);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (data_size < key_buffer_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    copy_bytes(data, key_buffer, key_buffer_size);
    *data_length = key_buffer_size;
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Driver entry point: verify_message                                        */
/* ------------------------------------------------------------------------- */

psa_status_t blockle_pqc_verify_message(const psa_key_attributes_t *attributes,
                                        const uint8_t *key_buffer,
                                        size_t key_buffer_size,
                                        psa_algorithm_t alg,
                                        const uint8_t *message,
                                        size_t message_length,
                                        const uint8_t *signature,
                                        size_t signature_length)
{
    blockle_scheme_t scheme;
    psa_status_t status;
    int rc;

    /* A NULL buffer with a non-zero length is an argument error here rather
     * than a crash, matching the pqverify C ABI's own contract. A NULL message
     * with a zero length is legal: the empty message is a message. */
    if ((message == NULL && message_length != 0)
        || (signature == NULL && signature_length != 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = prepare_verify(attributes, key_buffer, key_buffer_size, alg,
                            PSA_KEY_USAGE_VERIFY_MESSAGE, &scheme);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = check_signature_length(scheme, key_buffer, key_buffer_size,
                                    signature_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    switch (scheme) {
    case SCHEME_LMS:
        rc = pqverify_lms_verify(key_buffer, key_buffer_size,
                                 message, message_length,
                                 signature, signature_length);
        break;

    case SCHEME_HSS:
        rc = pqverify_hss_verify(key_buffer, key_buffer_size,
                                 message, message_length,
                                 signature, signature_length);
        break;

    case SCHEME_ML_DSA:
        /* PSA's signature functions have no context parameter, so PSA's
         * ML-DSA is the empty-context "pure" variant of FIPS 204 section 5.2.
         * pqverify_mldsa44_verify() is exactly that; the context-taking entry
         * point is deliberately not reachable from here, because a context
         * PSA cannot express is a context a PSA caller cannot have agreed to.
         */
        rc = pqverify_mldsa44_verify(key_buffer, key_buffer_size,
                                     message, message_length,
                                     signature, signature_length);
        break;

    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }

    return finish_verdict(rc);
}

/* ------------------------------------------------------------------------- */
/* Driver entry point: verify_hash                                           */
/* ------------------------------------------------------------------------- */

/*
 * Every algorithm this library supports is message-only, so this function's
 * job is to say so clearly.
 *
 * The PQC Extension states that PSA_ALG_LMS and PSA_ALG_HSS "can only be used
 * with the psa_verify_message() function", and PSA_ALG_ML_DSA likewise. It is
 * not an omission: LMS binds the message under the key identifier I, the leaf
 * index q and a per-signature randomiser C, all of which live in the
 * signature. There is no intermediate digest a caller could compute in advance
 * and hand over — the digest cannot be formed until the signature is in hand,
 * at which point verify_message is the operation you want.
 *
 * Note the ordering: the algorithm's applicability is checked before the key
 * policy. PSA's own order is the reverse, and in driver mode the core will
 * have returned PSA_ERROR_NOT_PERMITTED before this is ever reached. On a
 * direct call the ordering here is deliberate — the incompatibility is a
 * static property of the calling code, true for every key, so reporting it
 * first is what tells the developer what to fix. A key intended for LMS
 * verification would never carry PSA_KEY_USAGE_VERIFY_HASH, so a
 * policy-first ordering would answer "wrong key" to a question about the
 * algorithm.
 */
psa_status_t blockle_pqc_verify_hash(const psa_key_attributes_t *attributes,
                                     const uint8_t *key_buffer,
                                     size_t key_buffer_size,
                                     psa_algorithm_t alg,
                                     const uint8_t *hash,
                                     size_t hash_length,
                                     const uint8_t *signature,
                                     size_t signature_length)
{
    blockle_scheme_t scheme;
    psa_status_t status;

    (void)key_buffer;
    (void)key_buffer_size;
    (void)hash;
    (void)hash_length;
    (void)signature;
    (void)signature_length;

    if (attributes == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = classify(psa_get_key_type(attributes), alg, &scheme);
    if (status != PSA_SUCCESS) {
        /* An unknown or unimplementable algorithm reports itself as such;
         * HashML-DSA lands here as PSA_ERROR_NOT_SUPPORTED, which is the
         * honest answer, since HashML-DSA genuinely can be used with
         * psa_verify_hash() and this build cannot do it. */
        return status;
    }

    return PSA_ERROR_INVALID_ARGUMENT;
}

/* ------------------------------------------------------------------------- */
/* Vendor extension: streaming verification                                  */
/* ------------------------------------------------------------------------- */

psa_status_t blockle_pqc_verify_message_stream(const psa_key_attributes_t *attributes,
                                               const uint8_t *key_buffer,
                                               size_t key_buffer_size,
                                               psa_algorithm_t alg,
                                               blockle_psa_read_fn read,
                                               void *read_context,
                                               uint8_t *scratch,
                                               size_t scratch_size,
                                               const uint8_t *signature,
                                               size_t signature_length)
{
    blockle_scheme_t scheme;
    psa_status_t status;
    int rc;

    if (read == NULL || scratch == NULL
        || (signature == NULL && signature_length != 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Checked before the key is parsed so that a caller sizing a scratch
     * buffer gets the same answer whatever key they pass. */
    if (scratch_size < pqverify_stream_scratch_min()) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    status = prepare_verify(attributes, key_buffer, key_buffer_size, alg,
                            PSA_KEY_USAGE_VERIFY_MESSAGE, &scheme);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = check_signature_length(scheme, key_buffer, key_buffer_size,
                                    signature_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    switch (scheme) {
    case SCHEME_LMS:
        rc = pqverify_lms_verify_streaming(key_buffer, key_buffer_size,
                                           read, read_context,
                                           scratch, scratch_size,
                                           signature, signature_length);
        break;

    case SCHEME_HSS:
        rc = pqverify_hss_verify_streaming(key_buffer, key_buffer_size,
                                           read, read_context,
                                           scratch, scratch_size,
                                           signature, signature_length);
        break;

    case SCHEME_ML_DSA:
        /* ML-DSA has no streaming entry point in the pqverify C ABI. FIPS 204
         * section 5.2 hashes the message into the challenge as one input, and
         * exposing a chunked form of that is work in crates/pqverify-ffi, not
         * something this shim can fake. A caller that needs to verify an image
         * larger than RAM should use LMS or HSS, which is also the advice for a
         * part that cannot spare the kilobytes ML-DSA needs on the stack. */
        return PSA_ERROR_NOT_SUPPORTED;

    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }

    return finish_verdict(rc);
}
