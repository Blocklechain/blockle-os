/*
 * pqverify/zephyr.h — the Zephyr glue around the pqverify C ABI.
 *
 * The library itself is in <pqverify.h>, which is generated from the Rust
 * source and is the real API. Everything here is the part that only makes
 * sense inside a Zephyr build:
 *
 *   * a parameter-set acceptance policy, configured in Kconfig and enforced
 *     before any cryptography runs;
 *   * compile-time worst-case signature lengths for exactly the parameter sets
 *     the policy admits, so an application can size a buffer with a constant
 *     instead of a guess;
 *   * a streaming read callback backed by the Zephyr flash API.
 *
 * You can ignore all of it and call <pqverify.h> directly. The policy exists
 * because a device that is only ever issued one parameter set should not accept
 * nineteen others, not because the library needs help.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#ifndef BLOCKLE_PQVERIFY_ZEPHYR_H
#define BLOCKLE_PQVERIFY_ZEPHYR_H

#include <stddef.h>
#include <stdint.h>

#include <pqverify.h>

#ifdef CONFIG_PQVERIFY_FLASH_READER
#include <zephyr/device.h>
#include <zephyr/types.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * ---------------------------------------------------------------------------
 * Status codes
 * ---------------------------------------------------------------------------
 *
 * These functions return a pqv_status from <pqverify.h> when the library
 * decided, and one of the codes below when this module's policy decided.
 *
 * The two spaces do not overlap: pqv_status is append-only from -1 downward and
 * documented as owned by the library, so the module's codes start at -1001 and
 * go down. They are deliberately NOT negative errno values either, because -1
 * is both PQV_BAD_ENCODING and -EPERM and a log line cannot be read both ways.
 *
 * Only 0 (PQV_OK) means proceed. Everything else means do not boot the image.
 * Log the specific value.
 */

/* A public key names an LMS or LM-OTS parameter set the Kconfig policy
 * excludes. The key is well formed and the parameter set is a registered one;
 * this build was told not to accept it. Nothing cryptographic ran. */
#define PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET (-1001)

/* An HSS public key declares more tree levels than
 * CONFIG_PQVERIFY_HSS_MAX_LEVELS. Distinct from PQV_LEVEL_MISMATCH, which is
 * the library reporting a key and a signature that disagree with each other:
 * this is a well-formed, self-consistent key that is deeper than this product
 * issues. With CONFIG_PQVERIFY_HSS off the accepted depth is 1, so this is what
 * a multi-level key gets. */
#define PQVERIFY_ZEPHYR_POLICY_HSS_LEVELS (-1002)

/*
 * ---------------------------------------------------------------------------
 * The policy, as compile-time constants
 * ---------------------------------------------------------------------------
 *
 * Bit `t` of a mask is set when typecode `t` is accepted. The typecodes are
 * RFC 8554 section 8: 1-4 for LM-OTS (Winternitz w = 1, 2, 4, 8) and 5-9 for
 * LMS (tree height h = 5, 10, 15, 20, 25).
 *
 * With CONFIG_PQVERIFY_POLICY off, every registered set is accepted and these
 * masks say so, so code that reads them does not need to know whether the
 * policy is on.
 */

#ifdef CONFIG_PQVERIFY_POLICY

#ifdef CONFIG_PQVERIFY_LMOTS_W1
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W1 (1u << 1)
#else
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W1 0u
#endif
#ifdef CONFIG_PQVERIFY_LMOTS_W2
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W2 (1u << 2)
#else
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W2 0u
#endif
#ifdef CONFIG_PQVERIFY_LMOTS_W4
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W4 (1u << 3)
#else
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W4 0u
#endif
#ifdef CONFIG_PQVERIFY_LMOTS_W8
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W8 (1u << 4)
#else
#define PQVERIFY_ZEPHYR_BIT_LMOTS_W8 0u
#endif

#ifdef CONFIG_PQVERIFY_LMS_H5
#define PQVERIFY_ZEPHYR_BIT_LMS_H5 (1u << 5)
#else
#define PQVERIFY_ZEPHYR_BIT_LMS_H5 0u
#endif
#ifdef CONFIG_PQVERIFY_LMS_H10
#define PQVERIFY_ZEPHYR_BIT_LMS_H10 (1u << 6)
#else
#define PQVERIFY_ZEPHYR_BIT_LMS_H10 0u
#endif
#ifdef CONFIG_PQVERIFY_LMS_H15
#define PQVERIFY_ZEPHYR_BIT_LMS_H15 (1u << 7)
#else
#define PQVERIFY_ZEPHYR_BIT_LMS_H15 0u
#endif
#ifdef CONFIG_PQVERIFY_LMS_H20
#define PQVERIFY_ZEPHYR_BIT_LMS_H20 (1u << 8)
#else
#define PQVERIFY_ZEPHYR_BIT_LMS_H20 0u
#endif
#ifdef CONFIG_PQVERIFY_LMS_H25
#define PQVERIFY_ZEPHYR_BIT_LMS_H25 (1u << 9)
#else
#define PQVERIFY_ZEPHYR_BIT_LMS_H25 0u
#endif

/* Accepted LM-OTS typecodes, as a bit per typecode. */
#define PQVERIFY_ZEPHYR_LMOTS_MASK                                             \
	(PQVERIFY_ZEPHYR_BIT_LMOTS_W1 | PQVERIFY_ZEPHYR_BIT_LMOTS_W2 |         \
	 PQVERIFY_ZEPHYR_BIT_LMOTS_W4 | PQVERIFY_ZEPHYR_BIT_LMOTS_W8)

/* Accepted LMS typecodes, as a bit per typecode. */
#define PQVERIFY_ZEPHYR_LMS_MASK                                               \
	(PQVERIFY_ZEPHYR_BIT_LMS_H5 | PQVERIFY_ZEPHYR_BIT_LMS_H10 |            \
	 PQVERIFY_ZEPHYR_BIT_LMS_H15 | PQVERIFY_ZEPHYR_BIT_LMS_H20 |           \
	 PQVERIFY_ZEPHYR_BIT_LMS_H25)

#else /* !CONFIG_PQVERIFY_POLICY */

#define PQVERIFY_ZEPHYR_LMOTS_MASK 0x0000001Eu /* typecodes 1-4 */
#define PQVERIFY_ZEPHYR_LMS_MASK   0x000003E0u /* typecodes 5-9 */

#endif /* CONFIG_PQVERIFY_POLICY */

/* Deepest HSS chain this build will accept. 1 means plain LMS with a four-byte
 * prefix. */
#if !defined(CONFIG_PQVERIFY_HSS)
#define PQVERIFY_ZEPHYR_HSS_MAX_LEVELS 1u
#elif defined(CONFIG_PQVERIFY_HSS_MAX_LEVELS)
#define PQVERIFY_ZEPHYR_HSS_MAX_LEVELS ((uint32_t)CONFIG_PQVERIFY_HSS_MAX_LEVELS)
#else
#define PQVERIFY_ZEPHYR_HSS_MAX_LEVELS ((uint32_t)PQV_HSS_MAX_LEVELS)
#endif

/*
 * ---------------------------------------------------------------------------
 * Worst-case signature lengths
 * ---------------------------------------------------------------------------
 *
 * This is the practical payoff of the parameter-set policy, and it is a RAM
 * and flash figure rather than a code-size one. A signature has to be in a
 * buffer before it can be checked, and its length is a function of the
 * parameter set alone — there is no range of acceptable lengths. So the
 * narrower the policy, the smaller the buffer the application must reserve.
 *
 * All of it is arithmetic from RFC 8554's own tables:
 *
 *   LM-OTS signature  = 4 + n * (p + 1)      Table 1, n = 32
 *       w=1  p=265 -> 8516      w=2  p=133 -> 4292
 *       w=4  p=67  -> 2180      w=8  p=34  -> 1124
 *
 *   LMS signature     = 8 + lmots_sig + m * h   Algorithm 6 step 2i, m = 32
 *       h=5 -> 160   h=10 -> 320   h=15 -> 480   h=20 -> 640   h=25 -> 800
 *
 *   HSS signature     = 4 + (L-1) * (lms_sig + 56) + lms_sig     section 6
 *       where 56 is PQV_LMS_PUBLIC_KEY_LEN, the same for every set.
 *
 * The #elif chains below are ordered longest-first, so the first enabled set is
 * the worst case and no max() is needed in the preprocessor.
 *
 * These constants are checked against the library rather than trusted: the host
 * test in tests/host builds every one of the twenty parameter-set combinations
 * and asserts the macro agrees with pqverify_lms_signature_len() for each.
 */

#if (PQVERIFY_ZEPHYR_LMOTS_MASK & (1u << 1)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMOTS_SIG_LEN 8516u
#elif (PQVERIFY_ZEPHYR_LMOTS_MASK & (1u << 2)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMOTS_SIG_LEN 4292u
#elif (PQVERIFY_ZEPHYR_LMOTS_MASK & (1u << 3)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMOTS_SIG_LEN 2180u
#elif (PQVERIFY_ZEPHYR_LMOTS_MASK & (1u << 4)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMOTS_SIG_LEN 1124u
#else
#error "pqverify: no LM-OTS parameter set is enabled; nothing can verify"
#endif

#if (PQVERIFY_ZEPHYR_LMS_MASK & (1u << 9)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMS_PATH_LEN 800u
#elif (PQVERIFY_ZEPHYR_LMS_MASK & (1u << 8)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMS_PATH_LEN 640u
#elif (PQVERIFY_ZEPHYR_LMS_MASK & (1u << 7)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMS_PATH_LEN 480u
#elif (PQVERIFY_ZEPHYR_LMS_MASK & (1u << 6)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMS_PATH_LEN 320u
#elif (PQVERIFY_ZEPHYR_LMS_MASK & (1u << 5)) != 0
#define PQVERIFY_ZEPHYR_MAX_LMS_PATH_LEN 160u
#else
#error "pqverify: no LMS parameter set is enabled; nothing can verify"
#endif

/* Longest LMS signature any accepted parameter set can produce. */
#define PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN                                        \
	(8u + PQVERIFY_ZEPHYR_MAX_LMOTS_SIG_LEN + PQVERIFY_ZEPHYR_MAX_LMS_PATH_LEN)

/* Longest HSS signature any accepted parameter set and depth can produce. */
#define PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN                                        \
	(4u + (PQVERIFY_ZEPHYR_HSS_MAX_LEVELS - 1u) *                          \
		      (PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN + PQV_LMS_PUBLIC_KEY_LEN) + \
	 PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN)

/* Streaming chunk buffer size this build was configured for. */
#ifdef CONFIG_PQVERIFY_STREAM_SCRATCH_SIZE
#define PQVERIFY_ZEPHYR_SCRATCH_SIZE ((size_t)CONFIG_PQVERIFY_STREAM_SCRATCH_SIZE)
#else
#define PQVERIFY_ZEPHYR_SCRATCH_SIZE ((size_t)PQV_STREAM_SCRATCH_MIN)
#endif

/*
 * ---------------------------------------------------------------------------
 * Policy checks
 * ---------------------------------------------------------------------------
 */

/*
 * Check a bare 56-byte LMS public key against the policy.
 *
 * Reads the two big-endian typecodes at the front of the key and nothing else.
 * Returns PQV_OK if both are accepted, PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET if
 * either is excluded, PQV_BAD_ENCODING if the buffer is too short to hold them,
 * and PQV_NULL_POINTER for a NULL key with a non-zero length.
 *
 * This says nothing about whether the key is genuine. It is a check on which
 * parameter sets this product issues, run before the expensive part.
 */
int pqverify_zephyr_check_lms_key(const uint8_t *public_key, size_t public_key_len);

/*
 * Check an HSS public key, and every intermediate public key inside its
 * signature, against the policy.
 *
 * An HSS public key only names the parameter set of the root tree. The trees
 * below it are described by public keys carried inside the signature, and those
 * can name different sets. So this walks the chain the way RFC 8554 Algorithm 8
 * does — using pqverify_lms_signature_len() and pqverify_lms_public_key_len()
 * to find each field, since the wire format has no length prefixes — and checks
 * every key it finds.
 *
 * Walking with key-derived lengths is exact for anything that could verify:
 * RFC 8554 requires a signature's typecodes to equal its key's, and the
 * verifier enforces that, so a signature whose own typecodes imply different
 * lengths cannot verify anyway. The authoritative parse is still the library's;
 * this walk is a pre-check that fails closed.
 *
 * Returns PQV_OK, PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET,
 * PQVERIFY_ZEPHYR_POLICY_HSS_LEVELS, or a pqv_status from the length probes for
 * a malformed signature.
 */
int pqverify_zephyr_check_hss(const uint8_t *public_key, size_t public_key_len,
			      const uint8_t *signature, size_t signature_len);

/*
 * ---------------------------------------------------------------------------
 * Verify, with the policy applied first
 * ---------------------------------------------------------------------------
 *
 * Each of these is the matching pqverify_* call with the policy check in front
 * of it. Same arguments, same success condition, same meaning of every
 * pqv_status it can return.
 */

int pqverify_zephyr_lms_verify(const uint8_t *public_key, size_t public_key_len,
			       const uint8_t *message, size_t message_len,
			       const uint8_t *signature, size_t signature_len);

int pqverify_zephyr_hss_verify(const uint8_t *public_key, size_t public_key_len,
			       const uint8_t *message, size_t message_len,
			       const uint8_t *signature, size_t signature_len);

#ifdef CONFIG_PQVERIFY_STREAMING
int pqverify_zephyr_lms_verify_streaming(const uint8_t *public_key,
					 size_t public_key_len, pqv_read_fn read,
					 void *context, uint8_t *scratch,
					 size_t scratch_len,
					 const uint8_t *signature,
					 size_t signature_len);

int pqverify_zephyr_hss_verify_streaming(const uint8_t *public_key,
					 size_t public_key_len, pqv_read_fn read,
					 void *context, uint8_t *scratch,
					 size_t scratch_len,
					 const uint8_t *signature,
					 size_t signature_len);
#endif /* CONFIG_PQVERIFY_STREAMING */

/*
 * A static, NUL-terminated description of a status code, covering both spaces:
 * this module's codes and, by delegating to pqverify_strerror(), the library's.
 * Never NULL.
 */
const char *pqverify_zephyr_strerror(int code);

/*
 * ---------------------------------------------------------------------------
 * Flash-backed streaming reader
 * ---------------------------------------------------------------------------
 */

#ifdef CONFIG_PQVERIFY_FLASH_READER

/*
 * A window into a flash device, and the cursor the reader keeps in it.
 *
 * The caller owns the struct. Nothing in this module holds a pointer to it past
 * a call, and there is no global state, so several of these can be in flight at
 * once on different cores.
 */
struct pqverify_zephyr_flash_window {
	/* Flash device the image lives on. */
	const struct device *dev;
	/* Offset of the first byte of the image, in the device's address space. */
	off_t offset;
	/* Length of the image in bytes. The reader reports end of message after
	 * exactly this many bytes, so a signature cannot be made to cover more
	 * or less of flash than was intended. */
	size_t length;
	/* Bytes already delivered. Set by the init function; do not touch. */
	size_t cursor;
	/* The driver's own negative errno from the failing flash_read(), or 0.
	 *
	 * Read this after a PQV_READER_FAILED. A failing flash part and a
	 * tampered image are different incidents and should not produce the same
	 * log line.
	 */
	int last_errno;
};

/*
 * Initialise a window. Does no I/O and cannot fail; separate from the struct
 * declaration only so the cursor and error fields are never left uninitialised.
 */
void pqverify_zephyr_flash_window_init(struct pqverify_zephyr_flash_window *window,
				       const struct device *dev, off_t offset,
				       size_t length);

/*
 * A pqv_read_fn over flash_read(). Pass this as `read` and a
 * struct pqverify_zephyr_flash_window * as `context` to either streaming entry
 * point.
 *
 * Reads at most dst_cap bytes per call and never past the end of the window.
 * Returns 0 and *out_len == 0 at the end of the window, which is how the
 * library is told the message is complete. A flash_read() failure returns
 * non-zero — the verification then fails with PQV_READER_FAILED — and leaves
 * the driver's errno in window->last_errno.
 */
int pqverify_zephyr_flash_reader(void *context, uint8_t *dst, size_t dst_cap,
				 size_t *out_len);

#endif /* CONFIG_PQVERIFY_FLASH_READER */

#ifdef __cplusplus
}
#endif

#endif /* BLOCKLE_PQVERIFY_ZEPHYR_H */
