/*
 * blockle_rot.h — C ABI for BlockleOS anti-rollback and root-of-trust
 * provisioning.
 *
 * GENERATED FILE. Produced by cbindgen from integration/rot/blockle-rot-ffi/src/.
 * Do not edit: regenerate with tools/gen-header.sh. The Rust source is the
 * single declaration of this ABI; this file is a view of it.
 *
 * What this solves. A perfect signature verifier does not give you verified
 * boot, because a valid OLD signed image is still a valid signature. Two
 * things have to exist outside the verifier:
 *
 *   1. a monotonic security counter, in memory the running firmware cannot
 *      rewrite, checked before the signature result is acted on;
 *   2. a root public key whose integrity is anchored in that same memory —
 *      its SHA-256 digest in OTP, the key itself in flash, compared at boot.
 *
 * This header is both. It is also two-way: a board port IMPLEMENTS
 * brot_otp_ops (four functions over the part's OTP controller) and CALLS
 * everything else.
 *
 * Properties a caller may rely on:
 *   - No allocation. No malloc, no static scratch pool, no context to leak.
 *   - No global or thread-local state is written by any function.
 *   - No pointer passed in is retained past the call.
 *   - A NULL pointer where one is required is BROT_NULL_POINTER, not a crash.
 *   - No panic reaches C.
 *   - Status codes occupy -32 and below, so they cannot be confused with
 *     pqverify's, which occupy -1 to -31.
 *
 * Decisions cross this ABI as brot_verdict — two complementary 32-bit words —
 * and not as int. A verified-boot decision that crosses a boundary as a single
 * bit is a single bit, and a glitch that flips it flips the decision.
 *
 * Link against libblockle_rot.a (staticlib) or libblockle_rot.so / .dylib
 * (cdylib). See PORTING.md for what a vendor has to write, and MCUBOOT.md for
 * the mapping onto MCUboot's bootutil/security_cnt.h.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */


#ifndef BLOCKLE_ROT_H
#define BLOCKLE_ROT_H

#include <stddef.h>
#include <stdint.h>

/*
 ABI version. Bump on any change to a function signature, a struct layout,
 the OTP byte map, or the meaning of a status code.

 Pass the value you compiled against to brot_check_abi_version(). That is
 cheaper than discovering a header/library mismatch as a garbled argument
 list, and far cheaper than discovering an OTP layout mismatch as a device
 that will not boot.

   version 1  initial shape.
 */
#define BROT_ABI_VERSION 1

/*
 The OTP layout version this library reads and writes. A device provisioned
 under a different one is refused rather than guessed at.
 */
#define BROT_LAYOUT_VERSION 1

/*
 Length of a key-anchor digest, in bytes. SHA-256.
 */
#define BROT_DIGEST_LEN 32

/*
 Bytes the default layout occupies in OTP: 2 key slots, 4 images, one 32-bit
 counter word per image.
 */
#define BROT_DEFAULT_REGION_LEN 104

/*
 Bytes the minimal layout occupies: 1 key slot, 1 image, one counter word.
 A single slot cannot be rotated — see PORTING.md before choosing it.
 */
#define BROT_MINIMAL_REGION_LEN 56

/*
 Require a clean thermometer prefix when decoding a security counter instead
 of the conservative rounded-up reading.

 Makes a partially burned counter — the state a power failure during an
 advance can leave — a hard BROT_MALFORMED, and the device will not boot. The
 right choice where a refusal is cheaper than a rollback window; the wrong
 choice for a device that cannot be recovered on a bench.
 */
#define BROT_POLICY_STRICT_COUNTER (1 << 0)

/*
 Require an incoming update's counter to be strictly greater than the
 device's, not greater-or-equal.

 DO NOT SET THIS FOR A BOOT PATH. The installed image's counter equals the
 device counter, so a device provisioned with this bit and a boot rule of
 "strictly greater" boots once. It exists so a product can make the stricter
 staging rule unalterable; the bootloader still applies the boot rule, which
 is BROT_COUNTER_POLICY_BOOT.
 */
#define BROT_POLICY_UPDATE_STRICTLY_GREATER (1 << 1)

/*
 Require every key slot to be locked before a boot is authorised.

 Catches the most common factory escape: a device programmed correctly and
 shipped with the lock step skipped, so the digests are right and also still
 writable by anything that gets a foothold.
 */
#define BROT_POLICY_REQUIRE_SLOT_LOCK (1 << 2)

/*
 Compare image >= device. THE BOOT POLICY.

 Equality must be accepted or a device cannot boot the image installed on it:
 the counter is raised to the installed image's value, so from then on they
 are equal.
 */
#define BROT_COUNTER_POLICY_BOOT 0

/*
 Compare image > device. The staging policy, for authorising an incoming
 update rather than a boot. Never use it for a boot decision.
 */
#define BROT_COUNTER_POLICY_UPDATE 1

/*
 Status codes. 0 is success; every failure is negative.

 Codes start at -32 so that they cannot be confused with pqverify's, which
 occupy -1 to -31. Field devices report these numbers and the people reading
 the reports keep old notes, so a value once assigned keeps its meaning.

 Only BROT_OK means "proceed". A caller deciding whether to boot should treat
 every other value identically and should log the specific one.
 */
enum brot_status
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
    /*
     The operation succeeded. For brot_authorize_boot(), the boot is
     authorised.
     */
    BROT_OK = 0,
    /*
     A required pointer was NULL.
     */
    BROT_NULL_POINTER = -16,
    /*
     An ops table was missing a function pointer this operation needs.
     */
    BROT_INCOMPLETE_OPS = -17,
    /*
     The caller's ABI version does not match this library's.
     */
    BROT_ABI_MISMATCH = -18,
    /*
     The port's own read, program or lock call failed. Nothing about the
     contents of the OTP is known. An unreadable trust anchor is a reason to
     stop, not to continue.
     */
    BROT_BACKEND = -32,
    /*
     The OTP region has never been programmed: no header magic, or the
     addressed key slot is still erased. A factory step was skipped.
     */
    BROT_NOT_PROVISIONED = -33,
    /*
     The OTP content is not a legal encoding of this layout. Also what a
     stuck-at-ones read path produces.
     */
    BROT_MALFORMED = -34,
    /*
     The addressed key slot was provisioned and has since been revoked.
     */
    BROT_REVOKED = -35,
    /*
     A slot or image index outside what this layout defines.
     */
    BROT_INDEX_OUT_OF_RANGE = -36,
    /*
     The counter cannot advance further in the hardware encoding. Not a boot
     failure: the device still boots and still refuses rollbacks, it has run
     out of room to raise the floor again.
     */
    BROT_COUNTER_EXHAUSTED = -37,
    /*
     A counter value this library reserves and will never treat as a version.
     On a read it means a stuck bus; in an image header it means a signing
     tool emitted a value outside the usable range.
     */
    BROT_COUNTER_RESERVED = -38,
    /*
     The image's security counter is below the device's. An older, correctly
     signed image was offered and refused. This is the anti-rollback
     rejection.
     */
    BROT_ROLLBACK = -39,
    /*
     The root public key in flash does not hash to the digest programmed into
     the OTP slot. The key was substituted, the flash is corrupt, or the
     wrong slot was addressed.
     */
    BROT_ANCHOR_MISMATCH = -40,
    /*
     Redundant paths disagreed: a double read returned two values, a
     comparison's representations did not agree, or a verdict word was not a
     legal encoding. Never a firmware-version problem. Something interfered
     with the decision, or the hardware is failing.
     */
    BROT_FAULT = -41,
    /*
     The region is locked against further programming.
     */
    BROT_LOCKED = -42,
    /*
     The slot already holds a provisioned key. Overwriting is not possible in
     one-time-programmable memory; provision the next free slot.
     */
    BROT_ALREADY_PROVISIONED = -43,
    /*
     A caller-supplied buffer was the wrong size.
     */
    BROT_BUFFER_SIZE = -44,
    /*
     Not supported by this backend or not implemented by this build.
     */
    BROT_UNSUPPORTED = -45,
    /*
     The image signature did not verify.
     */
    BROT_SIGNATURE_REJECTED = -46,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum brot_status brot_status;
#else
typedef int32_t brot_status;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 What kind of storage is answering reads. Set brot_device.backend_class to
 one of these.

 The honesty of every claim this library makes rests on this field being
 right. BROT_CLASS_SOFTWARE_MOCK is 0 so that a zeroed brot_device reports
 the conservative value rather than claiming a trust anchor nobody asserted.
 */
enum brot_backend_class
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
    /*
     Not a root of trust. Anything whose bytes are writable by the code they
     are supposed to constrain: RAM, a file, an erasable flash page. Useful
     for bringing a port up; a device booting against it has no verified
     boot.
     */
    BROT_CLASS_SOFTWARE_MOCK = 0,
    /*
     One-time-programmable memory, fuses, or a region a hardware lock bit has
     made immutable, on the part that is booting.

     The claim this value makes: once programmed and locked, no code running
     on this device can change these bytes. If the region can be rewritten by
     firmware, by a debug probe, or by a bootROM command, it is not this.
     */
    BROT_CLASS_OTP = 1,
    /*
     A separate security chip reached over a bus. The bytes are better
     protected and the bus is now in scope.
     */
    BROT_CLASS_SECURE_ELEMENT = 2,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum brot_backend_class brot_backend_class;
#else
typedef uint32_t brot_backend_class;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 Which part of the OTP region an operation addresses, as passed to
 brot_otp_ops.is_locked and brot_otp_ops.lock.
 */
enum brot_region
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
    /*
     The header: magic, layout version, policy flags.
     */
    BROT_REGION_HEADER = 0,
    /*
     The security counters. Never locked on a device that still takes
     updates: locking this field ends anti-rollback for that device, because
     the floor can no longer be raised.
     */
    BROT_REGION_COUNTERS = 1,
    /*
     One key slot's digest and status. The index parameter names the slot.
     */
    BROT_REGION_KEY_SLOT = 2,
    /*
     Everything the layout covers.
     */
    BROT_REGION_ALL = 3,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum brot_region brot_region;
#else
typedef uint32_t brot_region;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 The three states a verdict can be in, as returned by
 brot_verdict_classify().
 */
enum brot_verdict_state
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
    /*
     Valid, and the encoding is intact.
     */
    BROT_VERDICT_ACCEPT = 1,
    /*
     Not valid. The encoding is intact; an honest, deterministic rejection.
     */
    BROT_VERDICT_REJECT = 0,
    /*
     The encoding is not one of the two legal values. A fault was injected,
     redundant paths disagreed, or memory holding the verdict was corrupted.
     Never proceed.
     */
    BROT_VERDICT_FAULT = -1,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum brot_verdict_state brot_verdict_state;
#else
typedef int32_t brot_verdict_state;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 What a key slot's status word says, as returned in brot_slot_info.state.
 */
enum brot_slot_state
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
    /*
     Erased. No key has been provisioned here. The expected state of a part
     that came off the reel.
     */
    BROT_SLOT_EMPTY = 0,
    /*
     Provisioned and trusted.
     */
    BROT_SLOT_ACTIVE = 1,
    /*
     Provisioned and revoked. The key may be genuine; it is not trusted.
     */
    BROT_SLOT_REVOKED = 2,
    /*
     Not a legal status word: a stuck-at-ones read, a partially programmed
     word, a wrong-polarity port, or a key kind this build does not define.
     */
    BROT_SLOT_MALFORMED = -1,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum brot_slot_state brot_slot_state;
#else
typedef int32_t brot_slot_state;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 What scheme a provisioned key is for. Burned into the slot's status word and
 bound into the anchor digest, so a device knows which verifier to hand the
 key to and an attacker cannot make it hand the bytes to a different one.

 These bytes end up in parts in the field. A value, once assigned, keeps its
 meaning.
 */
enum brot_key_kind
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
    /*
     A bare LMS public key, RFC 8554 section 5.3. 56 bytes.
     */
    BROT_KEY_LMS = 1,
    /*
     An HSS public key, RFC 8554 section 6.1. 60 bytes.
     */
    BROT_KEY_HSS = 2,
    /*
     ML-DSA-44, FIPS 204. 1312 bytes.
     */
    BROT_KEY_MLDSA44 = 3,
    /*
     ML-DSA-65, FIPS 204. 1952 bytes.
     */
    BROT_KEY_MLDSA65 = 4,
    /*
     ML-DSA-87, FIPS 204. 2592 bytes.
     */
    BROT_KEY_MLDSA87 = 5,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum brot_key_kind brot_key_kind;
#else
typedef uint32_t brot_key_kind;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 A decision, in a redundant encoding: two 32-bit words that must be exact
 bitwise complements and must match one of two fixed patterns.

 There are 2^64 representable values and exactly two are legal, so the
 overwhelmingly likely result of corrupting one is neither accept nor reject
 but a third state, BROT_VERDICT_FAULT.

 WHY THIS IS NOT AN INT. A verified-boot decision that crosses this ABI as a
 single bit is a single bit, and a clock glitch or a voltage spike that flips
 it flips the decision. Everything behind this header is built so that a
 single well-placed fault produces a hard failure instead of an accept;
 collapsing the result to an int here would undo that at the boundary.

 Do not construct one by hand. Use brot_verdict_accept(),
 brot_verdict_reject(), brot_verdict_from_pqv_status(), or
 brot_verdict_both().
 */
typedef struct brot_verdict {
    /*
     First word.
     */
    uint32_t a;
    /*
     Second word. Must be the exact complement of a.
     */
    uint32_t b;
} brot_verdict;

/*
 Where everything is in the OTP region, for a given layout.

 A factory provisioning tool and a bootloader must agree about these offsets.
 Asking the library rather than hard-coding them is how they stay agreed.
 */
typedef struct brot_layout_info {
    /*
     Total bytes the layout occupies. The port's capacity must be at least
     this.
     */
    uint32_t total_len;
    /*
     Offset of the 4-byte magic. Always 0.
     */
    uint32_t magic_offset;
    /*
     Offset of the 4-byte layout-version word.
     */
    uint32_t version_offset;
    /*
     Offset of the 4-byte policy-flags word.
     */
    uint32_t policy_offset;
    /*
     Offset of the 4-byte reserved word, which must read as zero. This is the
     stuck-at-ones detector.
     */
    uint32_t reserved_offset;
    /*
     Offset of image 0's security counter. Image n is at
     counters_offset + n * counter_len.
     */
    uint32_t counters_offset;
    /*
     Bytes per security counter.
     */
    uint32_t counter_len;
    /*
     The largest counter value the encoding can hold, which is also the
     number of advances a device gets over its whole life.
     */
    uint32_t max_counter;
    /*
     Offset of key slot 0's digest. Slot n is at
     slots_offset + n * slot_len.
     */
    uint32_t slots_offset;
    /*
     Bytes per key slot: a 32-byte digest followed by a 4-byte status word.
     */
    uint32_t slot_len;
} brot_layout_info;

/*
 The four functions a board port implements over its OTP controller.

 This is the whole of what a vendor has to write. read and program are
 required; is_locked and lock may be NULL on a part with no lock mechanism,
 in which case every lock query answers BROT_UNSUPPORTED.

 The field types are written out rather than spelled with the brot_*_fn
 typedefs above, because cbindgen renders a nullable function pointer
 correctly when it can see the signature and renders an opaque struct when it
 has to go through an alias. The typedefs are the documentation; these are
 the same signatures.
 */
typedef struct brot_otp_ops {
    /*
     Required. See brot_read_fn.
     */
    int (*read)(void*, uint32_t, uint8_t*, size_t);
    /*
     Required for the provisioning entry points; may be NULL in a bootloader
     that only reads, which is the recommended configuration — a bootloader
     with no program pointer cannot burn a fuse. See brot_program_fn.
     */
    int (*program)(void*, uint32_t, uint32_t, uint32_t, const uint8_t*, size_t);
    /*
     Optional. NULL means the part has no lock mechanism, and every lock
     query answers BROT_UNSUPPORTED. See brot_is_locked_fn.
     */
    int (*is_locked)(void*, uint32_t, uint32_t, int*);
    /*
     Optional. NULL means the part has no lock mechanism. See brot_lock_fn.
     */
    int (*lock)(void*, uint32_t, uint32_t);
} brot_otp_ops;

/*
 A device's OTP region: the port's ops, its context, its size, and what kind
 of storage it is.

 The three layout fields must be the same on every device in a product line
 and must match what the factory provisioned. A device provisioned with 2
 slots and read with 1 is a device reading a digest from where a counter
 lives, which is why the layout version in the OTP header is checked on
 every boot.
 */
typedef struct brot_device {
    /*
     The port's ops table. Must not be NULL.
     */
    const struct brot_otp_ops *ops;
    /*
     Passed back to every ops function. May be NULL if the port needs none.
     */
    void *ctx;
    /*
     How many bytes the port addresses, from offset 0. Checked against the
     layout before the first read.
     */
    uint32_t capacity;
    /*
     One of brot_backend_class. 0 (software mock) is the conservative
     default, so a zeroed struct does not claim a trust anchor.
     */
    uint32_t backend_class;
    /*
     Key slots. 2 for the default layout.
     */
    uint32_t slots;
    /*
     Independently counted images. 4 for the default layout.
     */
    uint32_t images;
    /*
     Counter width in 32-bit words. 1 for the default layout, giving 32
     advances per image.
     */
    uint32_t counter_words;
} brot_device;

/*
 What a security-counter read produced.
 */
typedef struct brot_counter_reading {
    /*
     The device's rollback floor.
     */
    uint32_t value;
    /*
     How many more advances the hardware can represent. Meaningful only if
     remaining_known is 1.
     */
    uint32_t remaining;
    /*
     1 if remaining is meaningful, 0 if the backend cannot tell.
     */
    int remaining_known;
    /*
     1 if the stored encoding is damaged — a partially burned thermometer
     field, the state a power failure during an advance can leave.

     The value is still safe to compare against: it is the conservative,
     rounded-up reading. The device wants flagging, and advancing it is
     refused until the field is repaired.
     */
    int anomaly;
} brot_counter_reading;

/*
 What a rollback check decided, and on what numbers.
 */
typedef struct brot_rollback_info {
    /*
     The verdict. Classify it with brot_verdict_classify(); do not compare
     its words by hand.
     */
    struct brot_verdict verdict;
    /*
     The device's floor.
     */
    uint32_t device_counter;
    /*
     The image's claimed counter.
     */
    uint32_t image_counter;
    /*
     1 if the stored counter encoding is damaged.
     */
    int anomaly;
} brot_rollback_info;

/*
 One key slot, as read from OTP.
 */
typedef struct brot_slot_info {
    /*
     One of brot_slot_state.
     */
    int state;
    /*
     One of brot_key_kind, or 0 if the slot names no scheme.
     */
    uint32_t kind;
    /*
     1 if locked, 0 if not. Meaningful only if locked_known is 1.
     */
    int locked;
    /*
     1 if the lock state is known. 0 means the part has no lock mechanism,
     which is a fact about the product's security posture and not a
     missing feature of this library.
     */
    int locked_known;
    /*
     The provisioned digest.
     */
    uint8_t digest[32];
} brot_slot_info;

/*
 What the device decided, and on what evidence.
 */
typedef struct brot_boot_authorization {
    /*
     What brot_resolve_entry_fn returned, or 0 if none was supplied.
     */
    uint32_t entry;
    /*
     One of brot_backend_class, as read from brot_device.backend_class.

     BROT_CLASS_SOFTWARE_MOCK here means THIS BOOT WAS AUTHORISED AGAINST
     SOMETHING THAT IS NOT A ROOT OF TRUST. Print it in the boot log; fail a
     release test on it.
     */
    uint32_t backend_class;
    /*
     1 if backend_class can be a trust anchor at all.
     */
    int is_trust_anchor;
    /*
     Which key slot verified the image.
     */
    uint32_t slot;
    /*
     The device's rollback floor at the time of the check.
     */
    uint32_t device_counter;
    /*
     The image's counter — what a later brot_counter_update() would raise the
     floor to.
     */
    uint32_t image_counter;
    /*
     1 if the stored counter encoding is damaged.
     */
    int counter_anomaly;
    /*
     Advances the counter hardware has left. Meaningful only if
     remaining_known is 1.
     */
    uint32_t remaining_advances;
    /*
     1 if remaining_advances is meaningful.
     */
    int remaining_known;
    /*
     1 if the key slot is locked. Meaningful only if slot_locked_known is 1.
     */
    int slot_locked;
    /*
     1 if the slot's lock state is known.
     */
    int slot_locked_known;
} brot_boot_authorization;

/*
 Sizes of every struct in this header, as the library sees them.

 A C caller compares these against its own sizeof. A struct-layout mismatch
 between a stale header and a newer library is otherwise invisible until a
 field reads as garbage, and the ABI version check cannot catch a header that
 was regenerated without the version being bumped.
 */
typedef struct brot_abi_sizes {
    /*
     sizeof(brot_otp_ops)
     */
    size_t otp_ops;
    /*
     sizeof(brot_device)
     */
    size_t device;
    /*
     sizeof(brot_verdict)
     */
    size_t verdict;
    /*
     sizeof(brot_layout_info)
     */
    size_t layout_info;
    /*
     sizeof(brot_counter_reading)
     */
    size_t counter_reading;
    /*
     sizeof(brot_rollback_info)
     */
    size_t rollback_info;
    /*
     sizeof(brot_slot_info)
     */
    size_t slot_info;
    /*
     sizeof(brot_boot_authorization)
     */
    size_t boot_authorization;
} brot_abi_sizes;

/*
 Fill `out` with `len` bytes from `offset`.

 Return 0 on success, BROT_INDEX_OUT_OF_RANGE if the read leaves the region,
 or BROT_BACKEND for a hardware failure.

 Must be side-effect free and repeatable. This library reads the same bytes
 twice and compares; a backend that answers differently is reported as a
 fault.

 ERASED READS AS ZERO. If the part reads erased as 0xFF and programs to 0,
 complement every byte here and in program. See PORTING.md, first test.
 */
typedef int (*brot_read_fn)(void *ctx, uint32_t offset, uint8_t *out, size_t len);

/*
 Program the 1 bits of `bits` at `offset`, within `region`, leaving 0 bits
 alone.

 The operation is `cell |= bits`. A 0 bit means "leave this bit alone", NOT
 "set it to zero": there is no way to express the latter in one-time-
 programmable memory and a port must not invent one.

 `region` is one of brot_region and `index` names the key slot when region is
 BROT_REGION_KEY_SLOT. They are passed so a port can refuse a write to a
 locked region without having to map an offset back to a region — which
 would mean replicating the layout arithmetic in every port.

 A port whose programming granularity is wider than a byte must
 read-modify-write within its granule and must not disturb bytes outside the
 named range — a neighbouring byte may already hold a programmed digest.

 Return 0 on success, BROT_LOCKED if the region is locked,
 BROT_INDEX_OUT_OF_RANGE if the write leaves the region, BROT_BACKEND for a
 programming failure, or BROT_MALFORMED if the pattern would require clearing
 a programmed bit.
 */
typedef int (*brot_program_fn)(void *ctx,
                               uint32_t region,
                               uint32_t index,
                               uint32_t offset,
                               const uint8_t *bits,
                               size_t len);

/*
 Report whether a region is locked against further programming.

 Write 1 or 0 to *out_locked and return 0. On a part with no lock mechanism,
 return BROT_UNSUPPORTED — that is a true answer the caller can act on. Do
 NOT write 0 and return success to mean "I cannot tell".
 */
typedef int (*brot_is_locked_fn)(void *ctx,
                                 uint32_t region,
                                 uint32_t index,
                                 int *out_locked);

/*
 Lock a region against further programming, irreversibly.

 Return 0 on success, BROT_UNSUPPORTED on a part with no lock mechanism, or
 BROT_BACKEND for a failure.
 */
typedef int (*brot_lock_fn)(void *ctx, uint32_t region, uint32_t index);

/*
 A caller-supplied entropy source for timing randomisation.

 Every prototype below spells this signature out inline rather than using
 this name: cbindgen 0.29 renders a nullable function pointer correctly when
 it can see the signature and renders an opaque struct when it has to go
 through an alias, and an opaque struct as a parameter type is a header that
 declares a function nobody can call. The typedef is the documentation; the
 prototypes are the same signature.

 Quality required is low — this is schedule noise, not key material — but it
 must not be constant, or there is no noise. NULL is accepted everywhere one
 of these is taken, and means the timing mitigation is absent; every other
 mitigation still applies.
 */
typedef uint32_t (*brot_entropy_fn)(void *ctx);

/*
 Verify the image signature and return a verdict.

 Called by brot_authorize_boot() with the root public key that has already
 been checked against the OTP anchor, so a callback following this shape
 cannot verify against a key that was never anchored.

 Return brot_verdict_from_pqv_status(pqverify_hss_verify(...)) in the simple
 case, or verify twice and combine with brot_verdict_both() to make a glitch
 land identically in two separate invocations.
 */
typedef struct brot_verdict (*brot_verify_fn)(void *ctx,
                                              const uint8_t *key,
                                              size_t key_len);

/*
 Resolve the thing being authorised — an entry point, a region descriptor —
 inside the commit gate.

 Called only on an accepting combined verdict, between two re-checks of that
 verdict. It must be something that can be thrown away: the gate can detect a
 fault after the fact but cannot undo anything. DO NOT JUMP FROM HERE. The
 jump belongs after brot_authorize_boot() returns BROT_OK, using the value in
 brot_boot_authorization.entry.
 */
typedef uint32_t (*brot_resolve_entry_fn)(void *ctx);

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/*
 A short, static description of a status code. Never NULL, never allocated,
 NUL-terminated. Safe to print from a bootloader.
 */
const char *brot_strerror(int code);

/*
 This library's ABI version.
 */
uint32_t brot_abi_version(void);

/*
 Check the caller's compiled-against ABI version against this library's.

 Returns BROT_OK if they match and BROT_ABI_MISMATCH otherwise. Call it once
 at startup, before anything else in this header.
 */
int brot_check_abi_version(uint32_t caller_version);

/*
 Whether a backend class can serve as a trust anchor. Returns 1 for OTP and
 secure element, 0 for the software mock and for anything unrecognised.
 */
int brot_class_is_trust_anchor(uint32_t backend_class);

/*
 A short label for a boot log. Never NULL, NUL-terminated.
 */
const char *brot_class_name(uint32_t backend_class);

/*
 The accept verdict.
 */
struct brot_verdict brot_verdict_accept(void);

/*
 The reject verdict.
 */
struct brot_verdict brot_verdict_reject(void);

/*
 An explicitly faulted verdict. Returned by a signature callback that could
 not make a trustworthy decision.
 */
struct brot_verdict brot_verdict_fault(void);

/*
 Convert a pqverify status code into a verdict: 0 accepts, anything else
 rejects.

 NOTE WHAT THIS CANNOT DO. The int it is handed is already a single value
 produced inside another function, and a fault that flipped it flipped the
 decision before this call. What this does is stop the rest of the pipeline
 from being another such point. To actually harden the signature step, verify
 twice and combine with brot_verdict_both().
 */
struct brot_verdict brot_verdict_from_pqv_status(int pqv_status);

/*
 Combine two verdicts: accept only if both accept, reject only if both
 reject, fault otherwise.

 For a caller that can afford to run the verifier twice. A glitch then has to
 land identically in two separate invocations.
 */
struct brot_verdict brot_verdict_both(struct brot_verdict first,
                                      struct brot_verdict second);

/*
 Classify a verdict. Returns one of brot_verdict_state.

 Anything that is not exactly an accept or exactly a reject is a fault. There
 is no "probably fine" answer.
 */
int brot_verdict_classify(struct brot_verdict verdict);

/*
 Compute the layout for a given profile.

 Pass 2, 4, 1 for the default profile (104 bytes) or 1, 1, 1 for the minimal
 one (56 bytes). Returns BROT_UNSUPPORTED for a zero or out-of-range
 parameter.
 */
int brot_layout(uint32_t slots,
                uint32_t images,
                uint32_t counter_words,
                struct brot_layout_info *out);

/*
 Read and validate the OTP header, writing the device's policy flags to
 *out_policy.

 Checks the magic, the layout version, the reserved-must-be-zero word, and
 that every policy bit is one this build understands. Call it before anything
 else: it is what distinguishes an unprovisioned part (BROT_NOT_PROVISIONED),
 a stuck read path (BROT_MALFORMED) and a device with a trust anchor.

 entropy may be NULL.
 */
int brot_validate_header(const struct brot_device *device,
                         uint32_t (*entropy)(void*),
                         void *entropy_ctx,
                         uint32_t *out_policy);

/*
 Program the OTP header. A factory operation.

 Returns BROT_ALREADY_PROVISIONED if the header is already programmed.
 */
int brot_provision_header(const struct brot_device *device, uint32_t policy_flags);

/*
 Read image `image_index`'s security counter.

 This is the read half of MCUboot's boot_nv_security_counter_get(); see
 MCUBOOT.md for the mapping. Reads twice and cross-checks, so two different
 values from one immutable field is BROT_FAULT rather than a version.

 entropy may be NULL.
 */
int brot_counter_get(const struct brot_device *device,
                     uint32_t image_index,
                     uint32_t policy_flags,
                     uint32_t (*entropy)(void*),
                     void *entropy_ctx,
                     struct brot_counter_reading *out);

/*
 Raise image `image_index`'s security counter to `value`.

 This is MCUboot's boot_nv_security_counter_update().

 DO NOT CALL THIS FROM A BOOTLOADER. Advancing a counter before an image has
 proven itself means a new image that boots once and then fails has
 permanently blocked every older image including the one that worked: a
 brick, in the field, with an impeccable security posture. Call it from the
 application, after whatever "this image works" means for the product.

 Refuses rather than clamps a backwards advance (BROT_ROLLBACK), refuses a
 value the encoding cannot hold (BROT_COUNTER_EXHAUSTED), refuses to add bits
 to a damaged field (BROT_MALFORMED), and is a no-op success at the current
 value — the confirm path runs after a reboot and will be run twice.
 */
int brot_counter_update(const struct brot_device *device,
                        uint32_t image_index,
                        uint32_t policy_flags,
                        uint32_t value);

/*
 Compare an image's security counter against the device's.

 THE IMAGE'S COUNTER MUST COME FROM THE REGION THE SIGNATURE COVERS. For
 MCUboot that is the protected TLV area, not the unprotected one. If the
 value is outside the signed bytes then an attacker who supplies an old image
 also supplies the number it is judged by, and this check protects nothing
 while appearing to work. Nothing in this library can detect that; MCUBOOT.md
 says which field to read.

 Returns BROT_OK with a verdict inside `out`. A rollback is a reject verdict,
 not an error return: the decision belongs in one place at the end, combined
 with the signature's. Use brot_authorize_boot() unless you are building that
 combination yourself.

 counter_policy is BROT_COUNTER_POLICY_BOOT or BROT_COUNTER_POLICY_UPDATE.
 entropy may be NULL.
 */
int brot_check_rollback(const struct brot_device *device,
                        uint32_t image_index,
                        uint32_t image_counter,
                        uint32_t policy_flags,
                        uint32_t counter_policy,
                        uint32_t (*entropy)(void*),
                        void *entropy_ctx,
                        struct brot_rollback_info *out);

/*
 Read key slot `slot`.

 entropy may be NULL.
 */
int brot_slot_get(const struct brot_device *device,
                  uint32_t slot,
                  uint32_t (*entropy)(void*),
                  void *entropy_ctx,
                  struct brot_slot_info *out);

/*
 Compute the anchor digest for a key in a slot.

 This is the function a factory provisioning tool and a booting device both
 run, and the only reason they agree is that it is one function in one place.

 The preimage is domain-separated and bound to the slot index, the scheme and
 the key length:

   "BlockleOS/rot/root-key/v1" || slot(u32 BE) || kind(u8) || 0x00
                               || key_len(u32 BE) || key

 Each field stops a specific substitution. The slot index means a digest
 copied into another slot does not match. The kind means the same bytes
 parsed as a different scheme are a different key. The length prefix makes
 the encoding injective. The domain tag means a digest computed elsewhere in
 this system cannot be used as a key anchor.

 out must point at 32 writable bytes.
 */
int brot_anchor_digest(uint32_t slot,
                       uint32_t kind,
                       const uint8_t *key,
                       size_t key_len,
                       uint8_t *out);

/*
 Hash the in-flash root key and compare it against the slot's OTP anchor.

 Returns BROT_OK with a verdict inside `out_verdict`. A mismatch is a reject
 verdict, not an error return. Conditions under which the comparison is
 meaningless — an empty slot, a revoked slot, a malformed status word, an
 unlocked slot when the policy requires a lock, a key for the wrong scheme —
 are error returns, because a verdict about a slot holding nothing is not
 something a caller can use.

 entropy may be NULL.
 */
int brot_verify_root_key(const struct brot_device *device,
                         uint32_t slot,
                         uint32_t kind,
                         const uint8_t *key,
                         size_t key_len,
                         uint32_t policy_flags,
                         uint32_t (*entropy)(void*),
                         void *entropy_ctx,
                         struct brot_verdict *out_verdict);

/*
 Program a key slot with a digest. A factory operation.

 Programs the digest first and the status word last, so an interrupted run
 leaves an untrusted slot rather than a trusted one over a partial digest.
 Reads back afterwards and reports BROT_BACKEND if a fuse did not take.

 Refuses an all-zero or all-ones digest (BROT_MALFORMED) — that is a
 provisioning tool whose own key read failed, and it would otherwise ship a
 device with no anchor and no error. Refuses a slot that is not empty
 (BROT_ALREADY_PROVISIONED): overwriting is impossible in OTP, so provision
 the next free slot.

 digest must point at 32 bytes.
 */
int brot_provision_slot(const struct brot_device *device,
                        uint32_t slot,
                        uint32_t kind,
                        const uint8_t *digest);

/*
 Revoke a key slot, irreversibly. Idempotent: revoking a revoked slot
 succeeds, because a revocation campaign across a fleet will be run twice by
 somebody.
 */
int brot_revoke_slot(const struct brot_device *device, uint32_t slot);

/*
 Lock a key slot against further programming.

 Do this in the factory, right after provisioning and verifying. A
 provisioned-but-unlocked slot is the most common factory escape there is: the
 digests are right, and they are also still writable.
 */
int brot_lock_slot(const struct brot_device *device, uint32_t slot);

/*
 Check the anchor, check the counter, verify the signature, and combine the
 three into one authorisation.

 THE WHOLE SEQUENCE, in order:

   read the key slot          double read, state and lock checks
   hash the flash key         compare against the OTP digest -> verdict A
   read the security counter  double read, cross-checked
   compare image vs device    fail-closed comparison          -> verdict B
   call verify               (your callback)                  -> verdict C
   combine A, B, C            accept only if all three accept  -> verdict D
   commit on D                re-check, resolve entry, re-check
   take with D                a third re-check

 Every step produces data. Nothing is authorised until the last two lines, so
 the rollback check is complete before the signature result is acted on, and
 there is no `if (signature_ok && counter_ok)` anywhere to glitch.

 Returns BROT_OK and fills `out` if and only if the boot is authorised.
 BROT_ROLLBACK, BROT_ANCHOR_MISMATCH and BROT_SIGNATURE_REJECTED say which
 check said no; BROT_FAULT outranks all of them, because "something
 interfered with this decision" must not be filed as "the customer tried to
 install an old version".

 image_counter MUST come from the region the signature covers. See
 brot_check_rollback() and MCUBOOT.md.

 resolve_entry and entropy may both be NULL.
 */
int brot_authorize_boot(const struct brot_device *device,
                        uint32_t slot,
                        uint32_t image_index,
                        uint32_t image_counter,
                        uint32_t kind,
                        const uint8_t *key,
                        size_t key_len,
                        uint32_t policy_flags,
                        uint32_t counter_policy,
                        struct brot_verdict (*verify)(void*, const uint8_t*, size_t),
                        void *verify_ctx,
                        uint32_t (*resolve_entry)(void*),
                        void *resolve_ctx,
                        uint32_t (*entropy)(void*),
                        void *entropy_ctx,
                        struct brot_boot_authorization *out);

/*
 Raise the device's rollback floor to the counter of the image that is
 running, after that image has confirmed itself.

 Takes the brot_boot_authorization produced at boot rather than a bare value,
 so an application bug cannot raise the floor to an arbitrary number and
 brick the device. That is the one irreversible operation here.

 CALL THIS FROM THE APPLICATION, NOT THE BOOTLOADER, and only once the image
 has satisfied whatever "this works" means for the product. The window between
 installing a fix and confirming it is a window in which the fix can be rolled
 back; that window is the price of not bricking devices, and shortening it is
 a product decision.

 Returns BROT_OK with AdvanceOutcome folded in: *out_advanced is 1 if a fuse
 was burned and 0 if the floor was already there. The second case is a
 success, because the confirm path runs after a reboot and will be run twice.

 out_advanced and entropy may both be NULL.
 */
int brot_confirm_and_advance(const struct brot_device *device,
                             uint32_t image_index,
                             uint32_t policy_flags,
                             const struct brot_boot_authorization *authorization,
                             uint32_t (*entropy)(void*),
                             void *entropy_ctx,
                             int *out_advanced);

/*
 Fill in the library's view of every struct size. See brot_abi_sizes.

 Named `_get` because C has one namespace for tags and functions and the
 struct already has the plain name.
 */
int brot_abi_sizes_get(struct brot_abi_sizes *out);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* BLOCKLE_ROT_H */
