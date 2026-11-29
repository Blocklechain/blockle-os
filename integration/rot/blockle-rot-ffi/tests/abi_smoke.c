/*
 * abi_smoke.c — the C ABI, exercised from C.
 *
 * Two jobs:
 *
 * 1. Prove the checked-in header matches the library. A C compiler plus a
 *    linker catches a wrong name or a wrong arity; brot_abi_sizes_get() catches
 *    a wrong struct layout, which nothing else would until a field read as
 *    garbage.
 * 2. Be the shortest honest example of a board port. Everything above
 *    `main()` is what a vendor writes: a static array standing in for the OTP
 *    controller and four functions over it. On real silicon the array becomes
 *    the part's fuse-programming registers and nothing else changes.
 *
 * THE MOCK BELOW IS NOT A ROOT OF TRUST. It is a `static unsigned char` array.
 * It reports BROT_CLASS_SOFTWARE_MOCK, which propagates into
 * brot_boot_authorization.backend_class, and the test asserts that it does —
 * so this file is also the check that a mock-backed boot says so.
 *
 * Build:  see the Makefile in integration/rot, target `test-c`.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "blockle_rot.h"

/* ------------------------------------------------------------------------- */
/* The port. This is the part a vendor writes.                               */
/* ------------------------------------------------------------------------- */

#define FAKE_OTP_LEN 128

struct fake_otp {
    unsigned char bytes[FAKE_OTP_LEN];
    int locked_slot[4];
    int supports_lock;
    /* Set to force one read to return corrupted data, so the double-read
     * cross-check can be exercised from C. */
    long flip_on_read;
    uint32_t flip_offset;
    unsigned char flip_mask;
    long reads;
};

/* Forward-declared because fake_program consults it: the library tells a port
 * which region it is writing, and the port's own lock check is the natural
 * place to use that. */
static int fake_is_locked(void *ctx, uint32_t region, uint32_t index, int *out_locked);

static int fake_read(void *ctx, uint32_t offset, uint8_t *out, size_t len)
{
    struct fake_otp *otp = (struct fake_otp *)ctx;
    size_t i;

    if ((size_t)offset + len > FAKE_OTP_LEN) {
        return BROT_INDEX_OUT_OF_RANGE;
    }
    for (i = 0; i < len; i++) {
        out[i] = otp->bytes[offset + i];
    }
    /* Fault injection, applied to the copy that leaves the backend: a stuck
     * sense path does not change what is in the fuses. */
    if (otp->flip_on_read == otp->reads) {
        for (i = 0; i < len; i++) {
            if (offset + i == otp->flip_offset) {
                out[i] ^= otp->flip_mask;
            }
        }
    }
    otp->reads++;
    return BROT_OK;
}

static int fake_program(void *ctx, uint32_t region, uint32_t index, uint32_t offset,
                        const uint8_t *bits, size_t len)
{
    struct fake_otp *otp = (struct fake_otp *)ctx;
    size_t i;
    int locked = 0;

    /* The library says which region it is writing, so a port can enforce its
     * lock bits without having to map an offset back to a region. */
    if (fake_is_locked(ctx, region, index, &locked) == BROT_OK && locked) {
        return BROT_LOCKED;
    }
    if ((size_t)offset + len > FAKE_OTP_LEN) {
        return BROT_INDEX_OUT_OF_RANGE;
    }
    /* One-time-programmable semantics: bits only ever go from 0 to 1. A
     * pattern whose zeros would clear a programmed bit is impossible, and
     * saying so is what proves the library's write paths only add bits. */
    for (i = 0; i < len; i++) {
        if (otp->bytes[offset + i] & ~bits[i]) {
            return BROT_MALFORMED;
        }
    }
    for (i = 0; i < len; i++) {
        otp->bytes[offset + i] |= bits[i];
    }
    return BROT_OK;
}

static int fake_is_locked(void *ctx, uint32_t region, uint32_t index, int *out_locked)
{
    struct fake_otp *otp = (struct fake_otp *)ctx;

    if (!otp->supports_lock) {
        /* A true answer. Plenty of parts have a user OTP region and no way to
         * lock it, and "I cannot tell" must not be reported as "not locked". */
        return BROT_UNSUPPORTED;
    }
    if (region == BROT_REGION_KEY_SLOT) {
        if (index >= 4) {
            return BROT_INDEX_OUT_OF_RANGE;
        }
        *out_locked = otp->locked_slot[index];
        return BROT_OK;
    }
    *out_locked = 0;
    return BROT_OK;
}

static int fake_lock(void *ctx, uint32_t region, uint32_t index)
{
    struct fake_otp *otp = (struct fake_otp *)ctx;

    if (!otp->supports_lock) {
        return BROT_UNSUPPORTED;
    }
    if (region == BROT_REGION_KEY_SLOT) {
        if (index >= 4) {
            return BROT_INDEX_OUT_OF_RANGE;
        }
        otp->locked_slot[index] = 1;
        return BROT_OK;
    }
    return BROT_OK;
}

/* Read-only ops, for a bootloader. No program pointer, so this handle cannot
 * burn a fuse however it is used — which is the configuration a bootloader
 * should be built with. */
static const struct brot_otp_ops read_only_ops = {
    fake_read, NULL, fake_is_locked, fake_lock
};

/* Factory ops. */
static const struct brot_otp_ops factory_ops = {
    fake_read, fake_program, fake_is_locked, fake_lock
};

/* ------------------------------------------------------------------------- */
/* Test scaffolding                                                          */
/* ------------------------------------------------------------------------- */

static int failures;

/* Counted at run time, not in prose. Many CHECKs sit inside loops, so the
 * number of call sites in this file is not the number of assertions executed —
 * anyone quoting a figure for this harness has to get it from its output. */
static int checks;

#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        checks++;                                                              \
        if (!(cond)) {                                                         \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                        \
            printf(__VA_ARGS__);                                               \
            printf("\n");                                                      \
            failures++;                                                        \
        }                                                                      \
    } while (0)

#define CHECK_STATUS(expr, want)                                               \
    do {                                                                       \
        int got = (expr);                                                      \
        CHECK(got == (want), "%s = %d (%s), wanted %d (%s)", #expr, got,       \
              brot_strerror(got), (want), brot_strerror(want));                \
    } while (0)

static struct brot_device device_for(struct fake_otp *otp,
                                    const struct brot_otp_ops *ops,
                                    uint32_t backend_class)
{
    struct brot_device device;

    device.ops = ops;
    device.ctx = otp;
    device.capacity = FAKE_OTP_LEN;
    device.backend_class = backend_class;
    /* The default profile: 2 key slots, 4 images, one 32-bit counter word per
     * image. 104 bytes. */
    device.slots = 2;
    device.images = 4;
    device.counter_words = 1;
    return device;
}

static void fake_init(struct fake_otp *otp)
{
    memset(otp, 0, sizeof(*otp));
    otp->supports_lock = 1;
    otp->flip_on_read = -1;
}

/* A 56-byte stand-in for an LMS public key. Nothing parses it; the anchor
 * hashes it. */
static void fake_key(unsigned char out[56], unsigned char seed)
{
    int i;
    for (i = 0; i < 56; i++) {
        out[i] = (unsigned char)(seed ^ (unsigned char)(i * 31 + 7));
    }
}

/* The signature callback. Returns whatever verdict the test put in the
 * context, so the combination logic can be driven from C.
 *
 * A real one calls pqverify_hss_verify() and wraps the status with
 * brot_verdict_from_pqv_status(), or calls it twice and combines with
 * brot_verdict_both(). */
struct verify_ctx {
    struct brot_verdict verdict;
    const unsigned char *expect_key;
    int saw_key;
};

static struct brot_verdict fake_verify(void *ctx, const uint8_t *key, size_t key_len)
{
    struct verify_ctx *state = (struct verify_ctx *)ctx;

    /* The key handed to this callback is the one that passed the OTP anchor
     * check. A caller following this shape cannot verify a signature against a
     * key that was never anchored. */
    if (key_len == 56 && state->expect_key != NULL &&
        memcmp(key, state->expect_key, 56) == 0) {
        state->saw_key = 1;
    }
    return state->verdict;
}

static uint32_t fake_entropy(void *ctx)
{
    uint32_t *state = (uint32_t *)ctx;

    /* A counter is not entropy and this is not a TRNG. It varies between
     * calls, which is all the jitter needs; on a device this would be a
     * hardware RNG or a ring-oscillator peripheral, and passing NULL instead
     * means the timing mitigation is simply absent. */
    *state = *state * 1664525u + 1013904223u;
    return *state;
}

static uint32_t fake_entropy_state;

static uint32_t resolve_entry(void *ctx)
{
    (void)ctx;
    return 0x08004000u;
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_handshake(void)
{
    struct brot_abi_sizes sizes;

    CHECK(brot_abi_version() == 1, "unexpected ABI version %u", brot_abi_version());
    CHECK_STATUS(brot_check_abi_version(BROT_ABI_VERSION), BROT_OK);
    CHECK_STATUS(brot_check_abi_version(BROT_ABI_VERSION + 1), BROT_ABI_MISMATCH);

    /* The check a stale header would otherwise survive. */
    CHECK_STATUS(brot_abi_sizes_get(&sizes), BROT_OK);
    CHECK(sizes.otp_ops == sizeof(struct brot_otp_ops),
          "brot_otp_ops: library %zu, header %zu", sizes.otp_ops,
          sizeof(struct brot_otp_ops));
    CHECK(sizes.device == sizeof(struct brot_device),
          "brot_device: library %zu, header %zu", sizes.device,
          sizeof(struct brot_device));
    CHECK(sizes.verdict == sizeof(struct brot_verdict),
          "brot_verdict: library %zu, header %zu", sizes.verdict,
          sizeof(struct brot_verdict));
    CHECK(sizes.layout_info == sizeof(struct brot_layout_info),
          "brot_layout_info mismatch");
    CHECK(sizes.counter_reading == sizeof(struct brot_counter_reading),
          "brot_counter_reading mismatch");
    CHECK(sizes.rollback_info == sizeof(struct brot_rollback_info),
          "brot_rollback_info mismatch");
    CHECK(sizes.slot_info == sizeof(struct brot_slot_info),
          "brot_slot_info mismatch");
    CHECK(sizes.boot_authorization == sizeof(struct brot_boot_authorization),
          "brot_boot_authorization mismatch");

    CHECK_STATUS(brot_abi_sizes_get(NULL), BROT_NULL_POINTER);
}

static void test_layout(void)
{
    struct brot_layout_info info;

    CHECK_STATUS(brot_layout(2, 4, 1, &info), BROT_OK);
    CHECK(info.total_len == BROT_DEFAULT_REGION_LEN, "default layout is %u bytes",
          info.total_len);
    CHECK(info.magic_offset == 0x00, "magic at %u", info.magic_offset);
    CHECK(info.reserved_offset == 0x0C, "reserved at %u", info.reserved_offset);
    CHECK(info.counters_offset == 0x10, "counters at %u", info.counters_offset);
    CHECK(info.counter_len == 4, "counter is %u bytes", info.counter_len);
    CHECK(info.max_counter == 32, "max counter is %u", info.max_counter);
    CHECK(info.slots_offset == 0x20, "slots at %u", info.slots_offset);
    CHECK(info.slot_len == 36, "slot is %u bytes", info.slot_len);

    CHECK_STATUS(brot_layout(1, 1, 1, &info), BROT_OK);
    CHECK(info.total_len == BROT_MINIMAL_REGION_LEN, "minimal layout is %u bytes",
          info.total_len);

    CHECK_STATUS(brot_layout(0, 1, 1, &info), BROT_UNSUPPORTED);
    CHECK_STATUS(brot_layout(2, 4, 1, NULL), BROT_NULL_POINTER);
}

static void test_verdicts(void)
{
    struct brot_verdict accept = brot_verdict_accept();
    struct brot_verdict reject = brot_verdict_reject();
    struct brot_verdict fault = brot_verdict_fault();
    struct brot_verdict corrupted;
    int bit;

    CHECK(brot_verdict_classify(accept) == BROT_VERDICT_ACCEPT, "accept");
    CHECK(brot_verdict_classify(reject) == BROT_VERDICT_REJECT, "reject");
    CHECK(brot_verdict_classify(fault) == BROT_VERDICT_FAULT, "fault");

    CHECK(brot_verdict_classify(brot_verdict_from_pqv_status(0)) == BROT_VERDICT_ACCEPT,
          "a pqverify 0 accepts");
    CHECK(brot_verdict_classify(brot_verdict_from_pqv_status(-3)) == BROT_VERDICT_REJECT,
          "a pqverify failure rejects");

    CHECK(brot_verdict_classify(brot_verdict_both(accept, accept)) == BROT_VERDICT_ACCEPT,
          "both accept");
    CHECK(brot_verdict_classify(brot_verdict_both(accept, reject)) == BROT_VERDICT_REJECT,
          "one rejects");
    CHECK(brot_verdict_classify(brot_verdict_both(accept, fault)) == BROT_VERDICT_FAULT,
          "a fault denies as a fault");

    /* Every single-bit corruption of an accept must stop it accepting. This is
     * the property that makes the encoding worth carrying across an ABI. */
    for (bit = 0; bit < 32; bit++) {
        corrupted = accept;
        corrupted.a ^= (uint32_t)1 << bit;
        CHECK(brot_verdict_classify(corrupted) != BROT_VERDICT_ACCEPT,
              "flipping a[%d] must not accept", bit);
        corrupted = accept;
        corrupted.b ^= (uint32_t)1 << bit;
        CHECK(brot_verdict_classify(corrupted) != BROT_VERDICT_ACCEPT,
              "flipping b[%d] must not accept", bit);
    }
}

static void test_unprovisioned_part_fails_closed(void)
{
    struct fake_otp otp;
    struct brot_device device;
    uint32_t policy = 0xFFFFFFFFu;

    fake_init(&otp);
    device = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);

    /* An all-zero region is an unprovisioned part, and it must say so rather
     * than present as "counter 0, empty slot" and let a device proceed to a
     * signature check against a zero digest. */
    CHECK_STATUS(brot_validate_header(&device, NULL, NULL, &policy),
                 BROT_NOT_PROVISIONED);

    /* And a stuck-at-ones region — a wrong-polarity port, an unpowered OTP
     * controller — is malformed, not "every version is refused forever". */
    memset(otp.bytes, 0xFF, sizeof(otp.bytes));
    CHECK_STATUS(brot_validate_header(&device, NULL, NULL, &policy), BROT_MALFORMED);
}

static void test_provision_and_boot(void)
{
    struct fake_otp otp;
    struct brot_device factory;
    struct brot_device boot;
    struct brot_counter_reading reading;
    struct brot_rollback_info rollback;
    struct brot_slot_info slot;
    struct brot_boot_authorization authorization;
    struct verify_ctx verify_state;
    unsigned char key[56];
    unsigned char other[56];
    unsigned char digest[32];
    uint32_t policy = 0xFFFFFFFFu;
    int advanced = -1;

    fake_init(&otp);
    fake_key(key, 0x11);
    fake_key(other, 0x22);
    factory = device_for(&otp, &factory_ops, BROT_CLASS_OTP);
    boot = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);

    /* --- the factory steps, in order ---------------------------------- */

    CHECK_STATUS(brot_provision_header(&factory, BROT_POLICY_REQUIRE_SLOT_LOCK), BROT_OK);
    /* Twice is refused: OTP cannot be rewritten and pretending otherwise is
     * how a part ends up with two headers ORed together. */
    CHECK_STATUS(brot_provision_header(&factory, 0), BROT_ALREADY_PROVISIONED);

    CHECK_STATUS(brot_validate_header(&factory, NULL, NULL, &policy), BROT_OK);
    CHECK(policy == BROT_POLICY_REQUIRE_SLOT_LOCK, "policy reads back as %u", policy);

    CHECK_STATUS(brot_anchor_digest(0, BROT_KEY_LMS, key, 56, digest), BROT_OK);
    /* The digest is bound to the slot: the same key in slot 1 is a different
     * anchor, so a digest copied between slots does not verify. */
    {
        unsigned char slot1_digest[32];
        CHECK_STATUS(brot_anchor_digest(1, BROT_KEY_LMS, key, 56, slot1_digest), BROT_OK);
        CHECK(memcmp(digest, slot1_digest, 32) != 0,
              "the slot index must be part of the preimage");
    }
    /* And to the scheme, and to the key. */
    {
        unsigned char other_digest[32];
        CHECK_STATUS(brot_anchor_digest(0, BROT_KEY_LMS, other, 56, other_digest), BROT_OK);
        CHECK(memcmp(digest, other_digest, 32) != 0, "a different key is a different anchor");
    }
    /* A wrong-length key for the declared scheme is an error, not a digest. */
    CHECK_STATUS(brot_anchor_digest(0, BROT_KEY_LMS, key, 55, digest), BROT_BUFFER_SIZE);
    CHECK_STATUS(brot_anchor_digest(0, BROT_KEY_LMS, key, 56, digest), BROT_OK);

    CHECK_STATUS(brot_provision_slot(&factory, 0, BROT_KEY_LMS, digest), BROT_OK);
    CHECK_STATUS(brot_provision_slot(&factory, 0, BROT_KEY_LMS, digest),
                 BROT_ALREADY_PROVISIONED);

    /* A zeroed digest is a provisioning tool whose own key read failed. */
    {
        unsigned char zeros[32];
        memset(zeros, 0, sizeof(zeros));
        CHECK_STATUS(brot_provision_slot(&factory, 1, BROT_KEY_LMS, zeros), BROT_MALFORMED);
    }

    /* The policy says every slot must be locked. Until it is, the device
     * refuses to boot — this is the most common factory escape there is. */
    {
        struct brot_verdict anchor_verdict;
        CHECK_STATUS(brot_verify_root_key(&boot, 0, BROT_KEY_LMS, key, 56, policy,
                                          NULL, NULL, &anchor_verdict),
                     BROT_LOCKED);
    }
    CHECK_STATUS(brot_lock_slot(&factory, 0), BROT_OK);

    {
        struct brot_verdict anchor_verdict;
        CHECK_STATUS(brot_verify_root_key(&boot, 0, BROT_KEY_LMS, key, 56, policy,
                                          NULL, NULL, &anchor_verdict),
                     BROT_OK);
        CHECK(brot_verdict_classify(anchor_verdict) == BROT_VERDICT_ACCEPT,
              "the provisioned key must match its anchor");

        /* A substituted key produces a reject verdict, not an error: the
         * comparison happened and the answer was no. */
        CHECK_STATUS(brot_verify_root_key(&boot, 0, BROT_KEY_LMS, other, 56, policy,
                                          NULL, NULL, &anchor_verdict),
                     BROT_OK);
        CHECK(brot_verdict_classify(anchor_verdict) == BROT_VERDICT_REJECT,
              "a substituted key must not match");
    }

    CHECK_STATUS(brot_slot_get(&boot, 0, NULL, NULL, &slot), BROT_OK);
    CHECK(slot.state == BROT_SLOT_ACTIVE, "slot 0 state is %d", slot.state);
    CHECK(slot.kind == BROT_KEY_LMS, "slot 0 kind is %u", slot.kind);
    CHECK(slot.locked_known == 1 && slot.locked == 1, "slot 0 must read as locked");
    CHECK(memcmp(slot.digest, digest, 32) == 0, "slot 0 digest must read back");

    CHECK_STATUS(brot_slot_get(&boot, 1, NULL, NULL, &slot), BROT_OK);
    CHECK(slot.state == BROT_SLOT_EMPTY, "slot 1 must be empty");
    CHECK_STATUS(brot_slot_get(&boot, 2, NULL, NULL, &slot), BROT_INDEX_OUT_OF_RANGE);

    /* --- the counter ---------------------------------------------------- */

    CHECK_STATUS(brot_counter_get(&boot, 0, policy, NULL, NULL, &reading), BROT_OK);
    CHECK(reading.value == 0, "a fresh counter is %u", reading.value);
    CHECK(reading.remaining_known == 1 && reading.remaining == 32,
          "a fresh 32-bit field has %u advances left", reading.remaining);
    CHECK(reading.anomaly == 0, "a fresh field is not damaged");

    /* A bootloader built with read-only ops cannot burn a fuse. */
    CHECK_STATUS(brot_counter_update(&boot, 0, policy, 4), BROT_LOCKED);

    CHECK_STATUS(brot_counter_update(&factory, 0, policy, 4), BROT_OK);
    CHECK_STATUS(brot_counter_get(&boot, 0, policy, NULL, NULL, &reading), BROT_OK);
    CHECK(reading.value == 4, "the counter is %u", reading.value);

    /* Monotone: refused, not clamped. */
    CHECK_STATUS(brot_counter_update(&factory, 0, policy, 3), BROT_ROLLBACK);
    /* Idempotent at the current value. */
    CHECK_STATUS(brot_counter_update(&factory, 0, policy, 4), BROT_OK);
    /* Bounded by the encoding. */
    CHECK_STATUS(brot_counter_update(&factory, 0, policy, 33), BROT_COUNTER_EXHAUSTED);
    /* Per image: advancing image 1 must not move image 0. */
    CHECK_STATUS(brot_counter_update(&factory, 1, policy, 9), BROT_OK);
    CHECK_STATUS(brot_counter_get(&boot, 0, policy, NULL, NULL, &reading), BROT_OK);
    CHECK(reading.value == 4, "image 0's counter is %u after moving image 1", reading.value);
    CHECK_STATUS(brot_counter_get(&boot, 4, policy, NULL, NULL, &reading),
                 BROT_INDEX_OUT_OF_RANGE);

    /* --- the rollback comparison ---------------------------------------- */

    CHECK_STATUS(brot_check_rollback(&boot, 0, 4, policy, BROT_COUNTER_POLICY_BOOT,
                                     NULL, NULL, &rollback),
                 BROT_OK);
    CHECK(brot_verdict_classify(rollback.verdict) == BROT_VERDICT_ACCEPT,
          "a device must boot the image installed on it");
    CHECK(rollback.device_counter == 4 && rollback.image_counter == 4, "numbers");

    CHECK_STATUS(brot_check_rollback(&boot, 0, 3, policy, BROT_COUNTER_POLICY_BOOT,
                                     NULL, NULL, &rollback),
                 BROT_OK);
    CHECK(brot_verdict_classify(rollback.verdict) == BROT_VERDICT_REJECT,
          "an older image must be refused");

    CHECK_STATUS(brot_check_rollback(&boot, 0, 4, policy, BROT_COUNTER_POLICY_UPDATE,
                                     NULL, NULL, &rollback),
                 BROT_OK);
    CHECK(brot_verdict_classify(rollback.verdict) == BROT_VERDICT_REJECT,
          "the staging policy must not accept a re-install as an update");

    /* --- the combined boot decision ------------------------------------- */

    fake_entropy_state = 1;
    verify_state.verdict = brot_verdict_accept();
    verify_state.expect_key = key;
    verify_state.saw_key = 0;

    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 4, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_OK);
    CHECK(verify_state.saw_key == 1,
          "the signature callback must be handed the anchored key");
    CHECK(authorization.entry == 0x08004000u, "entry is 0x%08x", authorization.entry);
    CHECK(authorization.slot == 0, "slot");
    CHECK(authorization.device_counter == 4 && authorization.image_counter == 4,
          "counters");
    CHECK(authorization.backend_class == BROT_CLASS_OTP, "class");
    CHECK(authorization.is_trust_anchor == 1, "OTP is a trust anchor");
    CHECK(authorization.slot_locked_known == 1 && authorization.slot_locked == 1,
          "slot lock");
    CHECK(authorization.remaining_known == 1 && authorization.remaining_advances == 28,
          "remaining advances is %u", authorization.remaining_advances);

    /* A newer image boots. */
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 9, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_OK);

    /* An older image does not, even with a signature that verifies — which is
     * the whole point of this layer. */
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 3, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_ROLLBACK);

    /* A substituted key does not, even with a signature that verifies — which
     * is what a verifier handed an attacker's key would report. */
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 4, BROT_KEY_LMS, other, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_ANCHOR_MISMATCH);

    /* A rejected signature is reported as such. */
    verify_state.verdict = brot_verdict_reject();
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 4, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_SIGNATURE_REJECTED);

    /* A faulted verdict outranks every policy rejection: "something interfered
     * with this decision" must not be filed as "an old version was offered". */
    verify_state.verdict = brot_verdict_fault();
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 3, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_FAULT);

    /* No signature callback, no authorisation. */
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 4, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, NULL, NULL,
                                     resolve_entry, NULL, NULL, NULL,
                                     &authorization),
                 BROT_INCOMPLETE_OPS);

    /* --- confirm, then advance ------------------------------------------ */

    verify_state.verdict = brot_verdict_accept();
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 9, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_OK);
    CHECK_STATUS(brot_confirm_and_advance(&factory, 0, policy, &authorization,
                                          fake_entropy, &fake_entropy_state,
                                          &advanced),
                 BROT_OK);
    CHECK(advanced == 1, "a fuse should have been burned");
    /* Idempotent: the confirm path runs after a reboot and will be run twice. */
    CHECK_STATUS(brot_confirm_and_advance(&factory, 0, policy, &authorization,
                                          fake_entropy, &fake_entropy_state,
                                          &advanced),
                 BROT_OK);
    CHECK(advanced == 0, "the second confirm should be a no-op");

    /* And now version 4, which booted a moment ago, does not. */
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 4, BROT_KEY_LMS, key, 56, policy,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, resolve_entry, NULL,
                                     fake_entropy, &fake_entropy_state,
                                     &authorization),
                 BROT_ROLLBACK);

    /* Nothing was programmed past the layout's own length. */
    {
        size_t i;
        int clean = 1;
        for (i = BROT_DEFAULT_REGION_LEN; i < FAKE_OTP_LEN; i++) {
            if (otp.bytes[i] != 0) {
                clean = 0;
            }
        }
        CHECK(clean, "bytes past the layout must stay erased");
    }
}

static void test_revocation(void)
{
    struct fake_otp otp;
    struct brot_device factory;
    struct brot_device boot;
    struct brot_verdict anchor_verdict;
    struct brot_slot_info slot;
    unsigned char key[56];
    unsigned char digest[32];

    fake_init(&otp);
    fake_key(key, 0x33);
    factory = device_for(&otp, &factory_ops, BROT_CLASS_OTP);
    boot = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);

    CHECK_STATUS(brot_provision_header(&factory, 0), BROT_OK);
    CHECK_STATUS(brot_anchor_digest(0, BROT_KEY_LMS, key, 56, digest), BROT_OK);
    CHECK_STATUS(brot_provision_slot(&factory, 0, BROT_KEY_LMS, digest), BROT_OK);
    CHECK_STATUS(brot_verify_root_key(&boot, 0, BROT_KEY_LMS, key, 56, 0,
                                      NULL, NULL, &anchor_verdict),
                 BROT_OK);

    CHECK_STATUS(brot_revoke_slot(&factory, 0), BROT_OK);
    /* Idempotent: a revocation campaign across a fleet will be run twice. */
    CHECK_STATUS(brot_revoke_slot(&factory, 0), BROT_OK);

    /* The right key in a revoked slot is still refused. */
    CHECK_STATUS(brot_verify_root_key(&boot, 0, BROT_KEY_LMS, key, 56, 0,
                                      NULL, NULL, &anchor_verdict),
                 BROT_REVOKED);
    CHECK_STATUS(brot_slot_get(&boot, 0, NULL, NULL, &slot), BROT_OK);
    CHECK(slot.state == BROT_SLOT_REVOKED, "slot 0 state is %d", slot.state);

    /* An empty slot is not provisioned, which is a different thing from
     * revoked and wants a different response from a technician. */
    CHECK_STATUS(brot_verify_root_key(&boot, 1, BROT_KEY_LMS, key, 56, 0,
                                      NULL, NULL, &anchor_verdict),
                 BROT_NOT_PROVISIONED);
}

static void test_double_read_catches_a_one_shot_fault(void)
{
    struct fake_otp otp;
    struct brot_device factory;
    struct brot_device boot;
    struct brot_counter_reading reading;

    fake_init(&otp);
    factory = device_for(&otp, &factory_ops, BROT_CLASS_OTP);
    boot = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);

    CHECK_STATUS(brot_provision_header(&factory, 0), BROT_OK);
    CHECK_STATUS(brot_counter_update(&factory, 0, 0, 7), BROT_OK);

    /* Corrupt exactly one read of the counter's first byte. A single read
     * cannot tell; two can. */
    otp.flip_on_read = otp.reads;
    otp.flip_offset = 0x10;
    otp.flip_mask = 0x40;
    CHECK_STATUS(brot_counter_get(&boot, 0, 0, NULL, NULL, &reading), BROT_FAULT);

    otp.flip_on_read = -1;
    CHECK_STATUS(brot_counter_get(&boot, 0, 0, NULL, NULL, &reading), BROT_OK);
    CHECK(reading.value == 7, "the counter is %u once the fault is gone", reading.value);
}

static void test_a_part_without_lock_bits(void)
{
    struct fake_otp otp;
    struct brot_device factory;
    struct brot_device boot;
    struct brot_verdict anchor_verdict;
    struct brot_slot_info slot;
    unsigned char key[56];
    unsigned char digest[32];

    fake_init(&otp);
    otp.supports_lock = 0;
    fake_key(key, 0x44);
    factory = device_for(&otp, &factory_ops, BROT_CLASS_OTP);
    boot = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);

    CHECK_STATUS(brot_provision_header(&factory, BROT_POLICY_REQUIRE_SLOT_LOCK), BROT_OK);
    CHECK_STATUS(brot_anchor_digest(0, BROT_KEY_LMS, key, 56, digest), BROT_OK);
    CHECK_STATUS(brot_provision_slot(&factory, 0, BROT_KEY_LMS, digest), BROT_OK);

    /* The lock state is unknown, and that is a true answer rather than a
     * missing feature. */
    CHECK_STATUS(brot_slot_get(&boot, 0, NULL, NULL, &slot), BROT_OK);
    CHECK(slot.locked_known == 0, "a part with no lock bit must say so");

    /* A policy demanding a property the hardware cannot report is a
     * configuration error, and guessing either way would be worse. */
    CHECK_STATUS(brot_verify_root_key(&boot, 0, BROT_KEY_LMS, key, 56,
                                      BROT_POLICY_REQUIRE_SLOT_LOCK,
                                      NULL, NULL, &anchor_verdict),
                 BROT_UNSUPPORTED);

    /* Without that policy bit, the device boots and the posture is visible in
     * slot.locked_known rather than hidden. */
    CHECK_STATUS(brot_verify_root_key(&boot, 0, BROT_KEY_LMS, key, 56, 0,
                                      NULL, NULL, &anchor_verdict),
                 BROT_OK);
    CHECK(brot_verdict_classify(anchor_verdict) == BROT_VERDICT_ACCEPT, "anchor");
}

static void test_the_mock_says_it_is_a_mock(void)
{
    struct fake_otp otp;
    struct brot_device factory;
    struct brot_device boot;
    struct brot_boot_authorization authorization;
    struct verify_ctx verify_state;
    unsigned char key[56];
    unsigned char digest[32];

    fake_init(&otp);
    fake_key(key, 0x55);
    /* The honest class for a static array. */
    factory = device_for(&otp, &factory_ops, BROT_CLASS_SOFTWARE_MOCK);
    boot = device_for(&otp, &read_only_ops, BROT_CLASS_SOFTWARE_MOCK);

    CHECK_STATUS(brot_provision_header(&factory, 0), BROT_OK);
    CHECK_STATUS(brot_anchor_digest(0, BROT_KEY_LMS, key, 56, digest), BROT_OK);
    CHECK_STATUS(brot_provision_slot(&factory, 0, BROT_KEY_LMS, digest), BROT_OK);

    verify_state.verdict = brot_verdict_accept();
    verify_state.expect_key = key;
    verify_state.saw_key = 0;
    CHECK_STATUS(brot_authorize_boot(&boot, 0, 0, 0, BROT_KEY_LMS, key, 56, 0,
                                     BROT_COUNTER_POLICY_BOOT, fake_verify,
                                     &verify_state, NULL, NULL, NULL, NULL,
                                     &authorization),
                 BROT_OK);
    CHECK(authorization.backend_class == BROT_CLASS_SOFTWARE_MOCK, "class");
    CHECK(authorization.is_trust_anchor == 0,
          "a boot authorised against a software mock must not claim a trust anchor");
    CHECK(brot_class_is_trust_anchor(BROT_CLASS_SOFTWARE_MOCK) == 0, "mock");
    CHECK(brot_class_is_trust_anchor(BROT_CLASS_OTP) == 1, "OTP");
    CHECK(brot_class_is_trust_anchor(BROT_CLASS_SECURE_ELEMENT) == 1, "SE");
    /* An unrecognised class reports as the one that is never an anchor. */
    CHECK(brot_class_is_trust_anchor(99) == 0, "unknown");

    /* A zeroed brot_device must not claim a trust anchor either. */
    {
        struct brot_device zeroed;
        memset(&zeroed, 0, sizeof(zeroed));
        CHECK(zeroed.backend_class == BROT_CLASS_SOFTWARE_MOCK,
              "a zeroed device must be the conservative class");
    }
}

static void test_null_and_incomplete(void)
{
    struct fake_otp otp;
    struct brot_device device;
    struct brot_otp_ops empty = { NULL, NULL, NULL, NULL };
    struct brot_counter_reading reading;
    uint32_t policy = 0;

    fake_init(&otp);
    device = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);

    CHECK_STATUS(brot_validate_header(NULL, NULL, NULL, &policy), BROT_NULL_POINTER);
    CHECK_STATUS(brot_validate_header(&device, NULL, NULL, NULL), BROT_NULL_POINTER);

    device.ops = NULL;
    CHECK_STATUS(brot_validate_header(&device, NULL, NULL, &policy), BROT_NULL_POINTER);

    device.ops = &empty;
    CHECK_STATUS(brot_validate_header(&device, NULL, NULL, &policy), BROT_INCOMPLETE_OPS);

    /* A capacity smaller than the layout is caught before the first read. */
    device = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);
    device.capacity = 32;
    CHECK_STATUS(brot_counter_get(&device, 0, 0, NULL, NULL, &reading),
                 BROT_INDEX_OUT_OF_RANGE);

    /* An unknown policy bit is refused: forward compatibility in a trust
     * anchor is a downgrade path. */
    device = device_for(&otp, &read_only_ops, BROT_CLASS_OTP);
    CHECK_STATUS(brot_counter_get(&device, 0, 0x8000u, NULL, NULL, &reading),
                 BROT_MALFORMED);
}

int main(void)
{
    printf("blockle_rot C ABI smoke test (ABI version %u)\n", brot_abi_version());

    test_handshake();
    test_layout();
    test_verdicts();
    test_unprovisioned_part_fails_closed();
    test_provision_and_boot();
    test_revocation();
    test_double_read_catches_a_one_shot_fault();
    test_a_part_without_lock_bits();
    test_the_mock_says_it_is_a_mock();
    test_null_and_incomplete();

    if (failures == 0) {
        printf("ok: %d assertions, 0 failures\n", checks);
        return 0;
    }
    printf("%d of %d assertions failed\n", failures, checks);
    return 1;
}
