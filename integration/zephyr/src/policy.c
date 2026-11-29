/*
 * Parameter-set acceptance policy for the pqverify Zephyr module.
 *
 * This file deliberately includes no Zephyr header. It needs stdint, stddef and
 * the library's own C ABI, and nothing else — which is what lets
 * tests/host/Makefile compile this exact file on a development machine, with
 * the CONFIG_* symbols passed as -D flags, and run the twenty-parameter-set
 * cross-check and the RFC 8554 vectors against it. A policy layer that could
 * only be tested by flashing a board would not have been tested.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <pqverify/zephyr.h>

/* RFC 8554 section 8 registry bounds. The typecodes, not the parameters: the
 * parameters live in the verifier core's tables and are not duplicated here. */
#define LMOTS_TYPECODE_MIN 1u
#define LMOTS_TYPECODE_MAX 4u
#define LMS_TYPECODE_MIN   5u
#define LMS_TYPECODE_MAX   9u

/* A bare LMS public key is uint32 lms_type || uint32 lmots_type || I[16] ||
 * T[1][32]. Only the first eight bytes are read here. */
#define LMS_TYPECODE_OFFSET   0u
#define LMOTS_TYPECODE_OFFSET 4u
#define TYPECODE_BYTES        8u

/* An HSS public key is uint32 levels || LMS public key. */
#define HSS_LEVELS_BYTES 4u

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Is typecode `t` set in `mask`? Typecodes above 31 cannot be, and shifting by
 * them would be undefined, so they are rejected before the shift. */
static int mask_allows(uint32_t mask, uint32_t t)
{
	if (t > 31u) {
		return 0;
	}
	return ((mask >> t) & 1u) != 0u;
}

int pqverify_zephyr_check_lms_key(const uint8_t *public_key, size_t public_key_len)
{
	uint32_t lms_type;
	uint32_t lmots_type;

	if (public_key == NULL) {
		/* NULL with a non-zero length is a caller bug; NULL with a zero
		 * length is an empty buffer, which is simply too short. The
		 * library draws the same distinction. */
		return (public_key_len == 0u) ? PQV_BAD_ENCODING : PQV_NULL_POINTER;
	}
	if (public_key_len < TYPECODE_BYTES) {
		return PQV_BAD_ENCODING;
	}

	lms_type = be32(&public_key[LMS_TYPECODE_OFFSET]);
	lmots_type = be32(&public_key[LMOTS_TYPECODE_OFFSET]);

	/* Outside the registry is the library's answer, not the policy's: a
	 * device meeting firmware signed under a scheme it has never heard of
	 * should report that, and not "your administrator disabled this". */
	if (lms_type < LMS_TYPECODE_MIN || lms_type > LMS_TYPECODE_MAX ||
	    lmots_type < LMOTS_TYPECODE_MIN || lmots_type > LMOTS_TYPECODE_MAX) {
		return PQV_UNSUPPORTED_PARAMETER_SET;
	}

	if (!mask_allows(PQVERIFY_ZEPHYR_LMS_MASK, lms_type) ||
	    !mask_allows(PQVERIFY_ZEPHYR_LMOTS_MASK, lmots_type)) {
		return PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET;
	}

	return PQV_OK;
}

int pqverify_zephyr_check_hss(const uint8_t *public_key, size_t public_key_len,
			      const uint8_t *signature, size_t signature_len)
{
	const uint8_t *current_key;
	size_t current_key_len;
	uint32_t levels;
	uint32_t signed_keys;
	size_t cursor;
	uint32_t i;
	int rc;

	if (public_key == NULL) {
		return (public_key_len == 0u) ? PQV_BAD_ENCODING : PQV_NULL_POINTER;
	}
	if (signature == NULL) {
		return (signature_len == 0u) ? PQV_BAD_ENCODING : PQV_NULL_POINTER;
	}
	if (public_key_len < HSS_LEVELS_BYTES + TYPECODE_BYTES) {
		return PQV_BAD_ENCODING;
	}
	if (signature_len < HSS_LEVELS_BYTES) {
		return PQV_BAD_ENCODING;
	}

	levels = be32(public_key);
	if (levels == 0u || levels > (uint32_t)PQV_HSS_MAX_LEVELS) {
		/* Not a depth the RFC defines. The library reports this as a
		 * level mismatch and so does this. */
		return PQV_LEVEL_MISMATCH;
	}
	if (levels > PQVERIFY_ZEPHYR_HSS_MAX_LEVELS) {
		return PQVERIFY_ZEPHYR_POLICY_HSS_LEVELS;
	}

	/* The signature must carry exactly levels-1 signed public keys. Checked
	 * here because the walk below depends on it; the library checks it too,
	 * and for the same reason a truncated chain must not be reinterpretable
	 * as a shorter key. */
	signed_keys = be32(signature);
	if (signed_keys != levels - 1u) {
		return PQV_LEVEL_MISMATCH;
	}

	current_key = &public_key[HSS_LEVELS_BYTES];
	current_key_len = public_key_len - HSS_LEVELS_BYTES;

	rc = pqverify_zephyr_check_lms_key(current_key, current_key_len);
	if (rc != PQV_OK) {
		return rc;
	}

	/* Walk the chain the way RFC 8554 Algorithm 8 does. There are no length
	 * prefixes on the wire, so each field's length comes from the typecodes
	 * of the key above it, read through the library's own probes rather
	 * than from a second copy of the RFC's tables in this file. */
	cursor = HSS_LEVELS_BYTES;
	for (i = 0u; i < signed_keys; i++) {
		size_t inner_sig_len;
		size_t next_key_offset;
		size_t next_key_len;

		rc = pqverify_lms_signature_len(current_key, current_key_len,
						&inner_sig_len);
		if (rc != PQV_OK) {
			return rc;
		}
		if (inner_sig_len > signature_len - cursor) {
			return PQV_BAD_ENCODING;
		}
		next_key_offset = cursor + inner_sig_len;

		/* The probe permits trailing bytes, so it can report a length
		 * longer than what is left. Bound it here. */
		rc = pqverify_lms_public_key_len(&signature[next_key_offset],
						 signature_len - next_key_offset,
						 &next_key_len);
		if (rc != PQV_OK) {
			return rc;
		}
		if (next_key_len > signature_len - next_key_offset) {
			return PQV_BAD_ENCODING;
		}

		rc = pqverify_zephyr_check_lms_key(&signature[next_key_offset],
						   next_key_len);
		if (rc != PQV_OK) {
			return rc;
		}

		current_key = &signature[next_key_offset];
		current_key_len = next_key_len;
		cursor = next_key_offset + next_key_len;
	}

	/* The bottom level's signature length, and the requirement that it
	 * consume the buffer exactly, are left to the library: it enforces
	 * exact consumption, and duplicating that check here would mean two
	 * places to keep in agreement with the wire format. */
	return PQV_OK;
}

int pqverify_zephyr_lms_verify(const uint8_t *public_key, size_t public_key_len,
			       const uint8_t *message, size_t message_len,
			       const uint8_t *signature, size_t signature_len)
{
	int rc = pqverify_zephyr_check_lms_key(public_key, public_key_len);

	if (rc != PQV_OK) {
		return rc;
	}
	return pqverify_lms_verify(public_key, public_key_len, message,
				   message_len, signature, signature_len);
}

int pqverify_zephyr_hss_verify(const uint8_t *public_key, size_t public_key_len,
			       const uint8_t *message, size_t message_len,
			       const uint8_t *signature, size_t signature_len)
{
	int rc = pqverify_zephyr_check_hss(public_key, public_key_len, signature,
					   signature_len);

	if (rc != PQV_OK) {
		return rc;
	}
	return pqverify_hss_verify(public_key, public_key_len, message,
				   message_len, signature, signature_len);
}

#ifdef CONFIG_PQVERIFY_STREAMING

int pqverify_zephyr_lms_verify_streaming(const uint8_t *public_key,
					 size_t public_key_len, pqv_read_fn read,
					 void *context, uint8_t *scratch,
					 size_t scratch_len,
					 const uint8_t *signature,
					 size_t signature_len)
{
	int rc = pqverify_zephyr_check_lms_key(public_key, public_key_len);

	if (rc != PQV_OK) {
		return rc;
	}
	return pqverify_lms_verify_streaming(public_key, public_key_len, read,
					     context, scratch, scratch_len,
					     signature, signature_len);
}

int pqverify_zephyr_hss_verify_streaming(const uint8_t *public_key,
					 size_t public_key_len, pqv_read_fn read,
					 void *context, uint8_t *scratch,
					 size_t scratch_len,
					 const uint8_t *signature,
					 size_t signature_len)
{
	int rc = pqverify_zephyr_check_hss(public_key, public_key_len, signature,
					   signature_len);

	if (rc != PQV_OK) {
		return rc;
	}
	return pqverify_hss_verify_streaming(public_key, public_key_len, read,
					     context, scratch, scratch_len,
					     signature, signature_len);
}

#endif /* CONFIG_PQVERIFY_STREAMING */

const char *pqverify_zephyr_strerror(int code)
{
	switch (code) {
	case PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET:
		return "parameter set excluded by this build's policy";
	case PQVERIFY_ZEPHYR_POLICY_HSS_LEVELS:
		return "HSS key deeper than this build accepts";
	default:
		/* Every other value belongs to the library's code space, which
		 * includes PQV_OK. */
		return pqverify_strerror(code);
	}
}
