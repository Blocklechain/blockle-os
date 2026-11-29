/*
 * pqverify.h — C ABI for the BlockleOS post-quantum signature verifier.
 *
 * GENERATED FILE. Produced by cbindgen from crates/pqverify-ffi/src/. Do not
 * edit: regenerate with crates/pqverify-ffi/tools/gen-header.sh. The Rust
 * source is the single declaration of this ABI; this file is a view of it.
 *
 * Schemes:
 *   LMS / HSS   RFC 8554, NIST SP 800-208   always present; SHA-256 only
 *   ML-DSA-44   FIPS 204                    only with the `mldsa` feature;
 *                                           ask pqverify_has_mldsa()
 *
 * Verification only. There is no key generation and no signing in this
 * library, and none is planned. LMS is a stateful scheme whose signing state
 * belongs in an HSM, not on a device.
 *
 * Properties a caller may rely on:
 *   - No allocation. No malloc, no static scratch pool. Where the library needs
 *     working memory for the message, the caller passes the buffer in.
 *   - No global or thread-local state is written by any function. Reentrant;
 *     callable from an interrupt, before RAM is fully set up, or from several
 *     cores at once.
 *   - No pointer passed in is retained past the call.
 *   - No panic or abort path in the LMS/HSS verifier: every failure comes back
 *     as a return code. See the README for the one caveat, which concerns the
 *     third-party ML-DSA dependency.
 *   - A NULL pointer with a non-zero length is PQV_NULL_POINTER, not a crash.
 *
 * Link against libpqverify.a (staticlib) or libpqverify.so / .dylib (cdylib).
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */


#ifndef BLOCKLE_PQVERIFY_H
#define BLOCKLE_PQVERIFY_H

#include <stddef.h>
#include <stdint.h>

/*
 ABI version. Bump on any change to a function signature, a struct layout,
 or the meaning of a return code.

 Pass the value you compiled against to pqverify_init(). That is cheaper
 than discovering a header/library mismatch as a garbled argument list.

   version 1  initial shape. Never released; the streaming entry point was a
              declaration with nothing behind it.
   version 2  streaming implemented. The chunk source changed from "return a
              pointer that stays valid until the next call" to "fill the
              buffer I gave you", because non-memory-mapped flash cannot
              honour the former. pqverify_init() and the scratch parameters
              were added.
 */
#define PQVERIFY_ABI_VERSION 2

/*
 Set in pqv_init_params.flags to run the known-answer self-test during
 initialisation. Equivalent to calling pqverify_selftest() yourself.
 */
#define PQV_INIT_FLAG_SELFTEST 1

/*
 Length of a bare LMS public key, the same for every parameter set in the
 RFC 8554 registry: uint32 lms_type, uint32 lmots_type, I[16], T[1][32].
 */
#define PQV_LMS_PUBLIC_KEY_LEN 56

/*
 Length of an HSS public key: uint32 levels followed by an LMS public key.
 */
#define PQV_HSS_PUBLIC_KEY_LEN 60

/*
 Length of the LMS key identifier I (RFC 8554 section 5.3).
 */
#define PQV_LMS_KEY_ID_LEN 16

/*
 Maximum number of HSS tree levels (RFC 8554 section 6).
 */
#define PQV_HSS_MAX_LEVELS 8

/*
 ML-DSA-44 public key length in bytes (FIPS 204).
 */
#define PQV_MLDSA44_PUBLIC_KEY_LEN 1312

/*
 ML-DSA-44 signature length in bytes (FIPS 204).
 */
#define PQV_MLDSA44_SIGNATURE_LEN 2420

/*
 Smallest streaming scratch buffer the library accepts, in bytes.

 Deliberately tiny. A 32-byte chunk buffer is slower than a 4 KB one, since
 the reader is called 128 times more often, but it is what lets this run on a
 part with kilobytes rather than tens of kilobytes of RAM. Where the RAM
 exists, 256 to 4096 bytes is the sensible range. Any size at or above the
 minimum gives the same answer.
 */
#define PQV_STREAM_SCRATCH_MIN 32

/*
 Status codes. 0 is success; every failure is negative.

 Codes are append-only: a value, once assigned, keeps its meaning across ABI
 versions, because field devices report these numbers and the people reading
 the reports keep old notes.

 Only PQV_OK means "proceed". A caller deciding whether to boot an image
 should treat every other value identically, and should log the specific one.
 */
enum pqv_status
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
    /*
     The signature is valid for this message under this public key.
     */
    PQV_OK = 0,
    /*
     Malformed input: a buffer truncated, over-long, or not the shape its own
     declared parameters require. Nothing cryptographic was attempted.
     */
    PQV_BAD_ENCODING = -1,
    /*
     A well-formed typecode naming a parameter set this build does not
     support. Distinct from PQV_BAD_ENCODING because it is what a field
     device reports when it meets firmware signed under a newer scheme: an
     operational problem, not a corrupt download.
     */
    PQV_UNSUPPORTED_PARAMETER_SET = -2,
    /*
     The signature is not valid. Reject the image.
     */
    PQV_INVALID_SIGNATURE = -3,
    /*
     An HSS public key and signature disagree about the number of tree
     levels.
     */
    PQV_LEVEL_MISMATCH = -4,
    /*
     A caller-supplied buffer was too small, including a streaming scratch
     buffer below PQV_STREAM_SCRATCH_MIN.
     */
    PQV_BUFFER_TOO_SMALL = -5,
    /*
     The scheme was not compiled into this build. Call pqverify_has_mldsa()
     at startup rather than inferring support from a failed verification.
     */
    PQV_NOT_COMPILED_IN = -6,
    /*
     A NULL pointer was passed with a non-zero length, or a required
     out-parameter was NULL.
     */
    PQV_NULL_POINTER = -7,
    /*
     The abi_version the caller passed to pqverify_init() is not the one this
     library was built with, or flags had an unknown bit set.
     */
    PQV_ABI_MISMATCH = -8,
    /*
     The caller's read callback reported failure, or broke its contract by
     claiming to have written more bytes than the buffer holds. This is an
     I/O failure, not a verdict: nothing is known about the signature.
     */
    PQV_READER_FAILED = -9,
    /*
     An internal invariant broke. Should never be observed; if it is, it is a
     bug in this library and not a condition for a caller to handle.
     */
    PQV_INTERNAL = -10,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum pqv_status pqv_status;
#else
typedef int32_t pqv_status;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 What a caller passes to pqverify_init().

 Extending this struct is an ABI break: bump PQVERIFY_ABI_VERSION, and the
 version check will catch callers compiled against the old layout. That is
 the whole reason the version is the first field.
 */
typedef struct pqv_init_params {
    /*
     The value of PQVERIFY_ABI_VERSION the caller compiled against.
     */
    uint32_t abi_version;
    /*
     Bitwise OR of the PQV_INIT_FLAG_* constants, or 0. An unknown bit
     returns PQV_ABI_MISMATCH rather than being ignored: silently dropping a
     flag means silently skipping whatever the caller asked for.
     */
    uint32_t flags;
} pqv_init_params;

/*
 Fills `dst` with the next chunk of the message.

 Called repeatedly until it reports zero bytes. The contract, which the
 library relies on and does not police beyond the capacity check:

 * Write up to `dst_cap` bytes to `dst` and store the count in `*out_len`.
 * Return `0` to continue. Any other value aborts the verification with
   [`PqvStatus::PqvReaderFailed`]; the value itself is not interpreted, so a
   negative errno is fine.
 * Report `*out_len == 0` to signal end of message. A short-but-nonzero chunk
   is *not* end of message — it is a short chunk, and reading continues. That
   suits a driver whose reads stop at page boundaries.
 * Writing more than `dst_cap` bytes is a contract violation this library
   cannot detect; claiming to have written more than `dst_cap` is detected and
   reported as [`PqvStatus::PqvReaderFailed`].

 The chunks are concatenated. Where the boundaries fall does not change the
 result, so they are free to follow the storage geometry.

 # Safety

 The implementation must not call back into any `pqverify_*` function with
 the same scratch buffer, and must treat `dst` as valid only for the duration
 of the call.
 */
typedef int (*pqv_read_fn)(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len);

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/*
 Check that caller and library agree, and optionally run the self-test.

 THIS LIBRARY NEEDS NO INITIALISATION. It holds no state, so there is nothing
 to set up and nothing to tear down, and every other entry point works
 whether or not this was called. pqverify_init() exists so that a mismatch
 between the header a vendor compiled against and the archive they linked is
 a clean status code at boot, instead of a garbled argument list at the first
 verification.

 Pass NULL for params to mean "defaults": the library's own ABI version and
 no flags, which always succeeds. That is the right call for a caller who
 only wants a liveness check.

 Returns PQV_ABI_MISMATCH on a version or flag disagreement, PQV_OK
 otherwise, or whatever the requested self-test returned.

 # Safety

 params must be NULL or point to a readable pqv_init_params.
 */
int pqverify_init(const struct pqv_init_params *params);

/*
 The ABI version this library was built with. Compare against
 PQVERIFY_ABI_VERSION from the header.
 */
uint32_t pqverify_abi_version(void);

/*
 A static, NUL-terminated, ASCII description of a status code. Never NULL.

 For logging from a bootloader that has a serial port. The strings live in
 .rodata, are never freed, and must not be modified.
 */
const char *pqverify_strerror(int code);

/*
 Whether this build can verify ML-DSA-44. Returns 1 or 0.

 Check this at startup. A device that cannot check ML-DSA should say so while
 someone is watching, not reject a firmware image in the field with an error
 that looks like tampering.
 */
int pqverify_has_mldsa(void);

/*
 The smallest streaming scratch buffer this build accepts, in bytes.

 The same value as PQV_STREAM_SCRATCH_MIN, available to code that has the
 archive but not the header.
 */
size_t pqverify_stream_scratch_min(void);

/*
 Run a known-answer self-test: verify a signature whose answer is known,
 through the same code path a real verification takes.

 Available only in a build with the `selftest` Cargo feature, which compiles
 in the RFC 8554 Appendix F Test Case 1 vector (2866 bytes of .rodata).
 Without it this returns PQV_NOT_COMPILED_IN, which is deliberately a
 different answer from a failing self-test.

 This is a power-on health check for the code path, in the FIPS 140 sense: it
 catches a corrupted flash image, a mis-linked archive, or a SHA-256 backend
 that is not the one that was tested. It is NOT evidence that the
 implementation is correct. That comes from the full RFC 8554 vector suite in
 the core crate's tests, which runs in CI rather than on the device.
 */
int pqverify_selftest(void);

/*
 Write the length of the LMS public key at the front of `bytes` into *out.

 For walking an HSS signature, where keys and signatures are concatenated
 with no length prefixes, so the only way to find the next field is to read
 this one's typecodes. Trailing bytes are permitted: this is a length probe,
 not a whole-buffer validation.

 # Safety

 `bytes` must be NULL with a zero length, or point to that many readable
 bytes for the call. `out` must point to a writable size_t.
 */
int pqverify_lms_public_key_len(const uint8_t *bytes, size_t bytes_len, size_t *out);

/*
 Write the one signature length valid under this LMS public key into *out.

 Lets a caller size a flash read, or reject an over-long download, before it
 has the signature in hand. An LMS signature length is a function of the
 key's parameter set alone: there is no range of acceptable lengths, and a
 signature of any other length is malformed.

 # Safety

 As pqverify_lms_public_key_len().
 */
int pqverify_lms_signature_len(const uint8_t *public_key,
                               size_t public_key_len,
                               size_t *out);

/*
 Write the number of tree levels an HSS public key declares into *out.

 A value of 1 means the key is a plain LMS key with a four-byte prefix, which
 is the normal issuance for a constrained device.

 # Safety

 `public_key` must be NULL with a zero length, or point to that many readable
 bytes for the call. `out` must point to a writable uint32_t.
 */
int pqverify_hss_levels(const uint8_t *public_key,
                        size_t public_key_len,
                        uint32_t *out);

/*
 Verify an LMS signature (RFC 8554 section 5) over a message already in
 memory.

 public_key is a bare PQV_LMS_PUBLIC_KEY_LEN-byte LMS public key, NOT an HSS
 key with a level prefix. Use pqverify_hss_verify() for that.

 Returns PQV_OK only if the signature is valid. Every other return value
 means do not proceed.

 # Safety

 Each pointer must be NULL with a zero length, or point to that many readable
 bytes for the duration of the call.
 */
int pqverify_lms_verify(const uint8_t *public_key,
                        size_t public_key_len,
                        const uint8_t *message,
                        size_t message_len,
                        const uint8_t *signature,
                        size_t signature_len);

/*
 Verify an HSS signature (RFC 8554 section 6) over a message already in
 memory.

 public_key is a big-endian uint32 level count followed by an LMS public key,
 so PQV_HSS_PUBLIC_KEY_LEN bytes.

 # Safety

 As pqverify_lms_verify().
 */
int pqverify_hss_verify(const uint8_t *public_key,
                        size_t public_key_len,
                        const uint8_t *message,
                        size_t message_len,
                        const uint8_t *signature,
                        size_t signature_len);

/*
 Verify an ML-DSA-44 signature (FIPS 204) with an empty context string.

 The empty context is the "pure" variant of FIPS 204 section 5.2, which is
 what the Blockle chain uses. pqverify_mldsa44_verify_ctx() takes an explicit
 context.

 Returns PQV_NOT_COMPILED_IN unless this library was built with the `mldsa`
 Cargo feature. ML-DSA needs a 1312-byte public key, a 2420-byte signature
 and several kilobytes of working stack, so it is off by default and is not
 the scheme for a part with 8 KB of SRAM. Use LMS there.

 # Safety

 As pqverify_lms_verify().
 */
int pqverify_mldsa44_verify(const uint8_t *public_key,
                            size_t public_key_len,
                            const uint8_t *message,
                            size_t message_len,
                            const uint8_t *signature,
                            size_t signature_len);

/*
 Verify an ML-DSA-44 signature with an explicit FIPS 204 context string.

 context may be NULL with a zero length, which is identical to
 pqverify_mldsa44_verify(). FIPS 204 encodes the context length in one byte,
 so a context longer than 255 bytes returns PQV_BAD_ENCODING.

 # Safety

 As pqverify_lms_verify(), and context likewise.
 */
int pqverify_mldsa44_verify_ctx(const uint8_t *public_key,
                                size_t public_key_len,
                                const uint8_t *message,
                                size_t message_len,
                                const uint8_t *signature,
                                size_t signature_len,
                                const uint8_t *context,
                                size_t context_len);

/*
 Verify an LMS signature over a message delivered through a read callback.

 This is the entry point for a firmware image larger than RAM, or one in
 flash the core cannot address. `read` is called repeatedly to fill
 `scratch`; each filled chunk is hashed and discarded. The image is read
 exactly once, in order. Where the chunk boundaries fall does not change the
 result, so they are free to follow the storage geometry.

 The read callback has the shape of a flash driver:

     int read(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len);

 Write up to dst_cap bytes to dst, store the count in *out_len, and return 0
 to continue. Report *out_len == 0 for end of message; a short but non-zero
 chunk is a short chunk, not the end, which suits a driver whose reads stop
 at page boundaries. Return any non-zero value to abort: the verification
 then fails with PQV_READER_FAILED and the value itself is not interpreted,
 so a negative errno is fine.

 `scratch` must be at least PQV_STREAM_SCRATCH_MIN bytes. It has no alignment
 requirement. Its contents on return are unspecified: it holds the tail of
 the image, which is not secret, but nothing should be read out of it.

 Errors specific to this path: PQV_BUFFER_TOO_SMALL for a scratch buffer
 under the minimum, PQV_NULL_POINTER for a NULL `read` or `scratch`, and
 PQV_READER_FAILED if the callback reported failure or claimed to have
 written more than it was given. A reader failure takes precedence over the
 cryptographic verdict, because a truncated read makes the signature look
 invalid and that would send someone hunting a tampered image instead of a
 failing flash part.

 # Safety

 `read` must be a valid function pointer honouring the contract above.
 `context` is passed back to it unchanged and is never dereferenced here.
 `scratch` must point to `scratch_len` writable bytes for the call. The key
 and signature pointers are as pqverify_lms_verify(). The callback must not
 re-enter any pqverify_* function with the same scratch buffer.
 */
int pqverify_lms_verify_streaming(const uint8_t *public_key,
                                  size_t public_key_len,
                                  int (*read)(void *context,
                                              uint8_t *dst,
                                              size_t dst_cap,
                                              size_t *out_len),
                                  void *context,
                                  uint8_t *scratch,
                                  size_t scratch_len,
                                  const uint8_t *signature,
                                  size_t signature_len);

/*
 Verify an HSS signature over a message delivered through a read callback.

 Only the bottom tree in an HSS chain signs the message, so the read callback
 is driven exactly once no matter how many levels the key has. The
 intermediate levels authenticate fixed 56-byte public keys that are already
 inside the signature.

 Callback contract, scratch requirements and error codes are identical to
 pqverify_lms_verify_streaming().

 # Safety

 As pqverify_lms_verify_streaming().
 */
int pqverify_hss_verify_streaming(const uint8_t *public_key,
                                  size_t public_key_len,
                                  int (*read)(void *context,
                                              uint8_t *dst,
                                              size_t dst_cap,
                                              size_t *out_len),
                                  void *context,
                                  uint8_t *scratch,
                                  size_t scratch_len,
                                  const uint8_t *signature,
                                  size_t signature_len);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* BLOCKLE_PQVERIFY_H */
