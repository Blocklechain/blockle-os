/*
 * blockle_psa_keystore.c — the PSA verify-only subset, for a platform with no
 * PSA implementation.
 *
 * Standalone mode only: the whole file is compiled out unless
 * BLOCKLE_PSA_STANDALONE is defined, so a driver-mode build cannot accidentally
 * define a second psa_import_key() alongside the platform's.
 *
 * This is a key slot table and nothing else. Every decision is made in
 * blockle_psa_core.c, which is in turn a translation layer over pqverify.
 *
 * WHAT THIS IS NOT. It is not an implementation of the PSA Crypto API and it
 * is not PSA Certified. There is no hashing, no symmetric cryptography, no key
 * generation, no signing, no key derivation, no RNG and no persistent storage.
 * It implements the functions needed to verify a signature, with PSA's
 * spelling and PSA's status codes, so that the same application code builds
 * against this and against a real PSA implementation. A vendor who already has
 * PSA should use driver mode instead and get their own key store, their own
 * secure element and their own accelerators.
 *
 * STATE AND REENTRANCY. The slot table is static storage. That makes this
 * translation unit, alone in this directory, non-reentrant: psa_import_key()
 * and psa_destroy_key() must not be called concurrently with each other or
 * with a verification, and there is no lock here because a bootloader has no
 * scheduler to take one from. The driver entry points in blockle_psa_core.c
 * remain reentrant; if you need concurrency, call those and keep the key bytes
 * yourself.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include "blockle_psa.h"

#ifdef BLOCKLE_PSA_STANDALONE

/* ------------------------------------------------------------------------- */
/* Slot table                                                                */
/* ------------------------------------------------------------------------- */

/*
 * Sized at compile time from BLOCKLE_PSA_KEY_SLOTS and
 * BLOCKLE_PSA_MAX_KEY_BYTES, both overridable on the command line. The
 * defaults cost 4 x 1312 bytes of .bss; an LMS-only build that sets
 * -DBLOCKLE_PSA_MAX_KEY_BYTES=60 costs 4 x 60. See blockle_psa.h.
 */
typedef struct {
    psa_key_id_t id;                          /* PSA_KEY_ID_NULL when free   */
    psa_key_attributes_t attributes;
    uint8_t data[BLOCKLE_PSA_MAX_KEY_BYTES];
    size_t data_length;
} key_slot_t;

static key_slot_t g_slots[BLOCKLE_PSA_KEY_SLOTS];

/*
 * Volatile key identifiers are chosen by the implementation, so they come from
 * the vendor range PSA reserves for exactly that.
 *
 * The counter only ever goes up. Reusing an identifier after psa_destroy_key()
 * would mean a stale handle silently addressing a different key, which is the
 * kind of bug that ends with the wrong public key authorising a boot. When the
 * counter reaches the top of the range, import fails rather than wrapping —
 * that is a billion imports, and a bootloader does a handful.
 */
static psa_key_id_t g_next_id;

/* psa_crypto_init() has run. PSA requires it before any other call. */
static int g_initialised;

static void zero_slot(key_slot_t *slot)
{
    slot->id = PSA_KEY_ID_NULL;
    slot->data_length = 0;
    psa_reset_key_attributes(&slot->attributes);
    for (size_t i = 0; i < sizeof slot->data; i++) {
        slot->data[i] = 0;
    }
}

static key_slot_t *find_slot(psa_key_id_t key)
{
    if (key == PSA_KEY_ID_NULL) {
        return NULL;
    }
    for (size_t i = 0; i < BLOCKLE_PSA_KEY_SLOTS; i++) {
        if (g_slots[i].id == key) {
            return &g_slots[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Attributes                                                               */
/* ------------------------------------------------------------------------- */

void psa_reset_key_attributes(psa_key_attributes_t *attributes)
{
    if (attributes == NULL) {
        return;
    }
    attributes->private_type = PSA_KEY_TYPE_NONE;
    attributes->private_reserved = 0;
    attributes->private_alg = PSA_ALG_NONE;
    attributes->private_usage = 0;
    attributes->private_lifetime = PSA_KEY_LIFETIME_VOLATILE;
    attributes->private_id = PSA_KEY_ID_NULL;
    attributes->private_bits = 0;
}

/* ------------------------------------------------------------------------- */
/* Initialisation                                                            */
/* ------------------------------------------------------------------------- */

psa_status_t psa_crypto_init(void)
{
    pqv_init_params params;
    int rc;

    /*
     * pqverify needs no initialisation — it holds no state. The call is here
     * for the version handshake: it compares PQVERIFY_ABI_VERSION, the
     * constant this translation unit compiled against, with the version
     * compiled into the archive that was linked. A mismatch is then
     * PSA_ERROR_BAD_STATE at boot, in one place, instead of presenting later
     * as a garbled argument list at the first verification.
     */
    params.abi_version = PQVERIFY_ABI_VERSION;
    params.flags = 0;
    rc = pqverify_init(&params);
    if (rc != PQV_OK) {
        g_initialised = 0;
        return blockle_psa_status_from_pqv(rc);
    }

    /* Volatile keys do not survive re-initialisation, which is what PSA says
     * and what a caller calling this twice should expect. */
    for (size_t i = 0; i < BLOCKLE_PSA_KEY_SLOTS; i++) {
        zero_slot(&g_slots[i]);
    }
    g_next_id = PSA_KEY_ID_VENDOR_MIN;
    g_initialised = 1;
    return PSA_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Import / destroy / query                                                  */
/* ------------------------------------------------------------------------- */

psa_status_t psa_import_key(const psa_key_attributes_t *attributes,
                            const uint8_t *data,
                            size_t data_length,
                            psa_key_id_t *key)
{
    key_slot_t *slot = NULL;
    psa_status_t status;
    size_t stored = 0;
    size_t bits = 0;

    if (key == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *key = PSA_KEY_ID_NULL;

    if (!g_initialised) {
        return PSA_ERROR_BAD_STATE;
    }
    if (attributes == NULL || (data == NULL && data_length != 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /*
     * Only volatile keys. There is no storage backend in this file, and
     * pretending a key is persistent when it will be gone after a reset is
     * worse than refusing. PSA_ERROR_NOT_SUPPORTED is the right code: the
     * caller's request is meaningful, this implementation cannot honour it.
     */
    if (psa_get_key_lifetime(attributes) != PSA_KEY_LIFETIME_VOLATILE
        || psa_get_key_id(attributes) != PSA_KEY_ID_NULL) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /*
     * There is deliberately no `data_length > BLOCKLE_PSA_MAX_KEY_BYTES` check
     * here. It used to be the first thing this function did, and that was
     * wrong: a 2592-byte ML-DSA-87 key then came back as
     * PSA_ERROR_INSUFFICIENT_MEMORY — "make your slots bigger" — when the real
     * answer is PSA_ERROR_NOT_SUPPORTED, because the pqverify C ABI has no
     * ML-DSA-87 entry point and no slot size would change that. Worse, the
     * same key would have produced different statuses in standalone and driver
     * mode, which is exactly the divergence this directory is shaped to avoid.
     *
     * So the capability and well-formedness checks go first, inside the driver
     * entry point, and the slot size is reported only if the key is one this
     * build could otherwise have used. The driver calls it
     * PSA_ERROR_BUFFER_TOO_SMALL, which is right for a driver with an output
     * buffer; psa_import_key() has no output buffer, so to its caller the same
     * condition is "no room", and it is translated below.
     */

    for (size_t i = 0; i < BLOCKLE_PSA_KEY_SLOTS; i++) {
        if (g_slots[i].id == PSA_KEY_ID_NULL) {
            slot = &g_slots[i];
            break;
        }
    }
    if (slot == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    if (g_next_id > PSA_KEY_ID_VENDOR_MAX) {
        /* Identifiers are never reused; see g_next_id. */
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }

    /* All validation — key type, policy, parameter-set typecodes, declared
     * size — happens in the driver entry point, so standalone mode and driver
     * mode accept and reject exactly the same keys. */
    status = blockle_pqc_import_key(attributes, data, data_length,
                                    slot->data, sizeof slot->data,
                                    &stored, &bits);
    if (status != PSA_SUCCESS) {
        zero_slot(slot);
        /* See the note above: the slot is a compile-time size, so a key that
         * does not fit is a configuration limit of this build, not a bad
         * argument. BLOCKLE_PSA_MAX_KEY_BYTES is the knob. */
        if (status == PSA_ERROR_BUFFER_TOO_SMALL) {
            return PSA_ERROR_INSUFFICIENT_MEMORY;
        }
        return status;
    }

    slot->attributes = *attributes;
    slot->attributes.private_bits = bits;
    slot->data_length = stored;
    slot->id = g_next_id;
    g_next_id++;

    *key = slot->id;
    return PSA_SUCCESS;
}

psa_status_t psa_destroy_key(psa_key_id_t key)
{
    key_slot_t *slot;

    if (!g_initialised) {
        return PSA_ERROR_BAD_STATE;
    }
    /* PSA: destroying PSA_KEY_ID_NULL is a no-op that succeeds. */
    if (key == PSA_KEY_ID_NULL) {
        return PSA_SUCCESS;
    }

    slot = find_slot(key);
    if (slot == NULL) {
        return PSA_ERROR_INVALID_HANDLE;
    }

    /* The slot is zeroed, but this is hygiene, not a security measure: a
     * public key is not secret. Said plainly here so that nobody reads the
     * loop and concludes something is being protected. */
    zero_slot(slot);
    return PSA_SUCCESS;
}

psa_status_t psa_get_key_attributes(psa_key_id_t key,
                                    psa_key_attributes_t *attributes)
{
    key_slot_t *slot;

    if (attributes == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!g_initialised) {
        return PSA_ERROR_BAD_STATE;
    }

    slot = find_slot(key);
    if (slot == NULL) {
        return PSA_ERROR_INVALID_HANDLE;
    }

    *attributes = slot->attributes;
    attributes->private_id = slot->id;
    return PSA_SUCCESS;
}

psa_status_t psa_export_public_key(psa_key_id_t key,
                                   uint8_t *data,
                                   size_t data_size,
                                   size_t *data_length)
{
    key_slot_t *slot;

    if (data_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *data_length = 0;

    if (!g_initialised) {
        return PSA_ERROR_BAD_STATE;
    }
    if (data == NULL && data_size != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    slot = find_slot(key);
    if (slot == NULL) {
        return PSA_ERROR_INVALID_HANDLE;
    }

    /* PSA requires the export flag even for a public key. Enforced rather than
     * waived: a vendor whose key policy says "no export" has said something,
     * and a public key that cannot be read back out of the device is a
     * perfectly reasonable thing to ask for. */
    if ((psa_get_key_usage_flags(&slot->attributes) & PSA_KEY_USAGE_EXPORT) == 0) {
        return PSA_ERROR_NOT_PERMITTED;
    }

    return blockle_pqc_export_public_key(&slot->attributes,
                                         slot->data, slot->data_length,
                                         data, data_size, data_length);
}

/* ------------------------------------------------------------------------- */
/* Verification                                                              */
/* ------------------------------------------------------------------------- */

psa_status_t psa_verify_message(psa_key_id_t key,
                                psa_algorithm_t alg,
                                const uint8_t *input,
                                size_t input_length,
                                const uint8_t *signature,
                                size_t signature_length)
{
    key_slot_t *slot;

    if (!g_initialised) {
        return PSA_ERROR_BAD_STATE;
    }

    slot = find_slot(key);
    if (slot == NULL) {
        return PSA_ERROR_INVALID_HANDLE;
    }

    return blockle_pqc_verify_message(&slot->attributes,
                                      slot->data, slot->data_length,
                                      alg,
                                      input, input_length,
                                      signature, signature_length);
}

psa_status_t psa_verify_hash(psa_key_id_t key,
                             psa_algorithm_t alg,
                             const uint8_t *hash,
                             size_t hash_length,
                             const uint8_t *signature,
                             size_t signature_length)
{
    key_slot_t *slot;

    if (!g_initialised) {
        return PSA_ERROR_BAD_STATE;
    }

    slot = find_slot(key);
    if (slot == NULL) {
        return PSA_ERROR_INVALID_HANDLE;
    }

    /* Returns PSA_ERROR_INVALID_ARGUMENT for every algorithm this library
     * supports. The reasoning is in blockle_pqc_verify_hash(). */
    return blockle_pqc_verify_hash(&slot->attributes,
                                   slot->data, slot->data_length,
                                   alg,
                                   hash, hash_length,
                                   signature, signature_length);
}

psa_status_t blockle_psa_verify_message_stream(psa_key_id_t key,
                                               psa_algorithm_t alg,
                                               blockle_psa_read_fn read,
                                               void *read_context,
                                               uint8_t *scratch,
                                               size_t scratch_size,
                                               const uint8_t *signature,
                                               size_t signature_length)
{
    key_slot_t *slot;

    if (!g_initialised) {
        return PSA_ERROR_BAD_STATE;
    }

    slot = find_slot(key);
    if (slot == NULL) {
        return PSA_ERROR_INVALID_HANDLE;
    }

    return blockle_pqc_verify_message_stream(&slot->attributes,
                                             slot->data, slot->data_length,
                                             alg,
                                             read, read_context,
                                             scratch, scratch_size,
                                             signature, signature_length);
}

#endif /* BLOCKLE_PSA_STANDALONE */
