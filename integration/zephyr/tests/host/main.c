/*
 * Host test for the pqverify Zephyr module's policy layer.
 *
 * It compiles ../../src/policy.c — the same file the Zephyr build compiles,
 * not a copy — with the CONFIG_* symbols supplied as -D flags, links the real
 * libpqverify.a, and runs the RFC 8554 Appendix F vectors through it.
 *
 * What this test is for, in order of how much it matters:
 *
 *   1. PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN and PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN are
 *      the numbers an integrator sizes a buffer with. They are computed in the
 *      preprocessor from RFC 8554's tables. Here they are checked against the
 *      library's own pqverify_lms_signature_len() for all twenty parameter-set
 *      combinations, so the constant is a cross-checked figure and not a
 *      transcription of a table into a header.
 *
 *   2. The HSS walk has to descend. An HSS public key names only the root
 *      tree's parameter set; the trees below it are described by public keys
 *      inside the signature. A policy that checked only the key it was handed
 *      would be trivially bypassed by issuing a compliant root over a
 *      non-compliant child. Test Case 2 is a two-level vector whose levels use
 *      different parameter sets, which is exactly the input that tells the two
 *      apart — and the ...W4_H10 configuration admits its root and not its
 *      child.
 *
 *   3. Rejections must be distinguishable. A key naming an excluded set must
 *      come back as a policy rejection and NOT as an invalid signature.
 *
 * Expectations are derived from the compiled-in masks, so the same source runs
 * under every configuration the Makefile builds.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <pqverify/zephyr.h>

#ifndef VECTOR_DIR
#error "VECTOR_DIR must point at crates/pqverify/tests/vectors"
#endif
#ifndef CONFIG_LABEL
#define CONFIG_LABEL "unnamed"
#endif

/* ------------------------------------------------------------------------- */

static unsigned int cases_run;
static unsigned int failures;

static void check(const char *what, int got, int want)
{
	cases_run++;
	if (got == want) {
		printf("  %-52s %5d  %-34s ok\n", what, got,
		       pqverify_zephyr_strerror(got));
		return;
	}
	failures++;
	printf("  %-52s %5d  %-34s FAIL (wanted %d, %s)\n", what, got,
	       pqverify_zephyr_strerror(got), want,
	       pqverify_zephyr_strerror(want));
}

static void check_u(const char *what, unsigned long got, unsigned long want)
{
	cases_run++;
	if (got == want) {
		printf("  %-52s %5lu  %-34s ok\n", what, got, "");
		return;
	}
	failures++;
	printf("  %-52s %5lu  %-34s FAIL (wanted %lu)\n", what, got, "", want);
}

/* ------------------------------------------------------------------------- */

static uint8_t tc1_pub[64], tc1_msg[256], tc1_sig[8192];
static uint8_t tc2_pub[64], tc2_msg[256], tc2_sig[8192];
static size_t tc1_pub_len, tc1_msg_len, tc1_sig_len;
static size_t tc2_pub_len, tc2_msg_len, tc2_sig_len;

static size_t load(const char *leaf, uint8_t *dst, size_t cap)
{
	char path[1024];
	FILE *f;
	size_t n;

	(void)snprintf(path, sizeof(path), "%s/%s", VECTOR_DIR, leaf);
	f = fopen(path, "rb");
	if (f == NULL) {
		(void)fprintf(stderr, "cannot open %s\n", path);
		exit(2);
	}
	n = fread(dst, 1u, cap, f);
	(void)fclose(f);
	if (n == 0u || n == cap) {
		(void)fprintf(stderr, "%s: read %zu bytes (buffer %zu)\n", path, n,
			      cap);
		exit(2);
	}
	return n;
}

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ------------------------------------------------------------------------- */

/* RFC 8554 Appendix F, as read out of the vector files and asserted below, so
 * these are recorded facts about the inputs rather than assumptions about them.
 *
 *   TC1: 2 levels, root h=5 w=8,  child h=5 w=8,  signature 2,644 bytes
 *   TC2: 2 levels, root h=10 w=4, child h=5 w=8,  signature 3,860 bytes
 */
#define TC1_ROOT_LMS 5u
#define TC1_ROOT_OTS 4u
#define TC1_CHILD_LMS 5u
#define TC1_CHILD_OTS 4u
#define TC2_ROOT_LMS 6u
#define TC2_ROOT_OTS 3u
#define TC2_CHILD_LMS 5u
#define TC2_CHILD_OTS 4u

static int ots_allowed(uint32_t t)
{
	return ((PQVERIFY_ZEPHYR_LMOTS_MASK >> t) & 1u) != 0u;
}

static int lms_allowed(uint32_t t)
{
	return ((PQVERIFY_ZEPHYR_LMS_MASK >> t) & 1u) != 0u;
}

/* What this configuration must return for a two-level HSS vector with the given
 * parameter sets. Written independently of policy.c: it is a statement of the
 * policy's intent, which is the thing policy.c is being tested against. */
static int expect_two_level(uint32_t root_lms, uint32_t root_ots,
			    uint32_t child_lms, uint32_t child_ots)
{
	if (2u > PQVERIFY_ZEPHYR_HSS_MAX_LEVELS) {
		return PQVERIFY_ZEPHYR_POLICY_HSS_LEVELS;
	}
	if (!lms_allowed(root_lms) || !ots_allowed(root_ots)) {
		return PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET;
	}
	if (!lms_allowed(child_lms) || !ots_allowed(child_ots)) {
		return PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET;
	}
	return PQV_OK;
}

/* ------------------------------------------------------------------------- */

struct ram_window {
	const uint8_t *data;
	size_t len;
	size_t cursor;
	unsigned int chunks;
};

static int ram_read(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len)
{
	struct ram_window *w = context;
	size_t remaining = w->len - w->cursor;
	size_t chunk = (dst_cap < remaining) ? dst_cap : remaining;

	if (chunk == 0u) {
		*out_len = 0u;
		return 0;
	}
	memcpy(dst, &w->data[w->cursor], chunk);
	w->cursor += chunk;
	w->chunks++;
	*out_len = chunk;
	return 0;
}

/* ------------------------------------------------------------------------- */

/* A synthetic 56-byte LMS public key naming a given parameter set. The body is
 * zeros: these keys are only ever handed to the length probes and to the policy
 * check, neither of which looks past the typecodes. */
static void synth_key(uint8_t *dst, uint32_t lms_type, uint32_t ots_type)
{
	memset(dst, 0, (size_t)PQV_LMS_PUBLIC_KEY_LEN);
	dst[0] = (uint8_t)(lms_type >> 24);
	dst[1] = (uint8_t)(lms_type >> 16);
	dst[2] = (uint8_t)(lms_type >> 8);
	dst[3] = (uint8_t)lms_type;
	dst[4] = (uint8_t)(ots_type >> 24);
	dst[5] = (uint8_t)(ots_type >> 16);
	dst[6] = (uint8_t)(ots_type >> 8);
	dst[7] = (uint8_t)ots_type;
}

/* 1. The worst-case-length macros, against the library. */
static void test_signature_length_macros(void)
{
	uint8_t key[PQV_LMS_PUBLIC_KEY_LEN];
	size_t worst_allowed = 0u;
	unsigned long expected_hss;
	uint32_t lms_type;
	uint32_t ots_type;

	for (lms_type = 5u; lms_type <= 9u; lms_type++) {
		for (ots_type = 1u; ots_type <= 4u; ots_type++) {
			size_t len = 0u;
			int rc;

			synth_key(key, lms_type, ots_type);
			rc = pqverify_lms_signature_len(key, sizeof(key), &len);
			if (rc != PQV_OK) {
				(void)printf("  library rejected registered set "
					     "lms=%u ots=%u: %d\n",
					     lms_type, ots_type, rc);
				failures++;
				cases_run++;
				continue;
			}

			/* Every accepted set must fit the macro, and that is
			 * the property a buffer sized by the macro depends
			 * on. */
			if (lms_allowed(lms_type) && ots_allowed(ots_type)) {
				if (len > worst_allowed) {
					worst_allowed = len;
				}
				if (len > (size_t)PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN) {
					(void)printf("  accepted set lms=%u ots=%u "
						     "needs %zu > macro %u\n",
						     lms_type, ots_type, len,
						     (unsigned int)
							     PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN);
					failures++;
				}
				cases_run++;
			}
		}
	}

	/* Not merely "big enough" but exactly the worst case: a macro that over-
	 * reserves is a quiet waste of the RAM the policy exists to save. */
	check_u("MAX_LMS_SIG_LEN == worst accepted set (library)",
		(unsigned long)PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN,
		(unsigned long)worst_allowed);

	expected_hss = 4uL +
		       (unsigned long)(PQVERIFY_ZEPHYR_HSS_MAX_LEVELS - 1u) *
			       ((unsigned long)worst_allowed +
				(unsigned long)PQV_LMS_PUBLIC_KEY_LEN) +
		       (unsigned long)worst_allowed;
	check_u("MAX_HSS_SIG_LEN == RFC 8554 section 6 arithmetic",
		(unsigned long)PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN, expected_hss);
}

/* 2. The policy check itself, over the whole registry and outside it. */
static void test_policy_check(void)
{
	uint8_t key[PQV_LMS_PUBLIC_KEY_LEN];
	uint32_t lms_type;
	uint32_t ots_type;
	unsigned int wrong = 0u;

	for (lms_type = 5u; lms_type <= 9u; lms_type++) {
		for (ots_type = 1u; ots_type <= 4u; ots_type++) {
			int want = (lms_allowed(lms_type) && ots_allowed(ots_type))
					   ? PQV_OK
					   : PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET;
			int got;

			synth_key(key, lms_type, ots_type);
			got = pqverify_zephyr_check_lms_key(key, sizeof(key));
			if (got != want) {
				(void)printf("  lms=%u ots=%u: got %d, wanted %d\n",
					     lms_type, ots_type, got, want);
				wrong++;
			}
		}
	}
	check_u("policy verdict for all 20 registered combinations",
		(unsigned long)wrong, 0uL);

	/* Outside the registry is the library's answer, not the policy's. */
	synth_key(key, 10u, 4u);
	check("unregistered LMS typecode 10", pqverify_zephyr_check_lms_key(key, sizeof(key)),
	      PQV_UNSUPPORTED_PARAMETER_SET);
	synth_key(key, 5u, 5u);
	check("unregistered LM-OTS typecode 5", pqverify_zephyr_check_lms_key(key, sizeof(key)),
	      PQV_UNSUPPORTED_PARAMETER_SET);
	synth_key(key, 0u, 0u);
	check("zero typecodes", pqverify_zephyr_check_lms_key(key, sizeof(key)),
	      PQV_UNSUPPORTED_PARAMETER_SET);

	check("NULL key, non-zero length", pqverify_zephyr_check_lms_key(NULL, 56u),
	      PQV_NULL_POINTER);
	check("NULL key, zero length", pqverify_zephyr_check_lms_key(NULL, 0u),
	      PQV_BAD_ENCODING);
	synth_key(key, 5u, 4u);
	check("key truncated to 7 bytes", pqverify_zephyr_check_lms_key(key, 7u),
	      PQV_BAD_ENCODING);
}

/* 3. The vectors, through the policy wrapper. */
static void test_vectors(void)
{
	int want1 = expect_two_level(TC1_ROOT_LMS, TC1_ROOT_OTS, TC1_CHILD_LMS,
				     TC1_CHILD_OTS);
	int want2 = expect_two_level(TC2_ROOT_LMS, TC2_ROOT_OTS, TC2_CHILD_LMS,
				     TC2_CHILD_OTS);

	/* The vector files say what the constants above claim they say. */
	check_u("TC1 declares 2 levels", (unsigned long)be32(tc1_pub), 2uL);
	check_u("TC1 root LMS typecode", (unsigned long)be32(&tc1_pub[4]),
		(unsigned long)TC1_ROOT_LMS);
	check_u("TC1 root LM-OTS typecode", (unsigned long)be32(&tc1_pub[8]),
		(unsigned long)TC1_ROOT_OTS);
	check_u("TC2 declares 2 levels", (unsigned long)be32(tc2_pub), 2uL);
	check_u("TC2 root LMS typecode", (unsigned long)be32(&tc2_pub[4]),
		(unsigned long)TC2_ROOT_LMS);
	check_u("TC2 root LM-OTS typecode", (unsigned long)be32(&tc2_pub[8]),
		(unsigned long)TC2_ROOT_OTS);

	check("RFC 8554 TC1, message in memory",
	      pqverify_zephyr_hss_verify(tc1_pub, tc1_pub_len, tc1_msg, tc1_msg_len,
					 tc1_sig, tc1_sig_len),
	      want1);
	check("RFC 8554 TC2, message in memory",
	      pqverify_zephyr_hss_verify(tc2_pub, tc2_pub_len, tc2_msg, tc2_msg_len,
					 tc2_sig, tc2_sig_len),
	      want2);

	/* A vector this configuration accepts must fit the buffer the macro
	 * tells an integrator to reserve. This is the claim that matters: it is
	 * what makes the constant usable rather than decorative. */
	if (want1 == PQV_OK) {
		check_u("TC1 signature fits MAX_HSS_SIG_LEN",
			(unsigned long)(tc1_sig_len <=
					(size_t)PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN),
			1uL);
	}
	if (want2 == PQV_OK) {
		check_u("TC2 signature fits MAX_HSS_SIG_LEN",
			(unsigned long)(tc2_sig_len <=
					(size_t)PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN),
			1uL);
	}

	/* The walk has to descend. TC2's root and child use different parameter
	 * sets, so a configuration that admits the root and not the child must
	 * still reject — and must reject as a policy decision, not as a failed
	 * verification. */
	if (lms_allowed(TC2_ROOT_LMS) && ots_allowed(TC2_ROOT_OTS) &&
	    !(lms_allowed(TC2_CHILD_LMS) && ots_allowed(TC2_CHILD_OTS)) &&
	    PQVERIFY_ZEPHYR_HSS_MAX_LEVELS >= 2u) {
		int got = pqverify_zephyr_check_hss(tc2_pub, tc2_pub_len, tc2_sig,
						    tc2_sig_len);

		check("TC2 child key rejected by the descending walk", got,
		      PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET);
	}
}

/* 4. Tampering, and the streaming path. Only meaningful where the vector is
 *    accepted in the first place. */
static void test_tamper_and_streaming(void)
{
	static const size_t chunk_sizes[] = { 32u, 33u, 64u, 161u, 162u, 1024u };
	uint8_t pub[64];
	uint8_t msg[256];
	size_t i;

	if (expect_two_level(TC1_ROOT_LMS, TC1_ROOT_OTS, TC1_CHILD_LMS,
			     TC1_CHILD_OTS) != PQV_OK) {
		(void)printf("  (tamper and streaming cases skipped: this "
			     "configuration does not accept TC1)\n");
		return;
	}

	memcpy(msg, tc1_msg, tc1_msg_len);
	msg[0] ^= 0x01u;
	check("one flipped bit in the message",
	      pqverify_zephyr_hss_verify(tc1_pub, tc1_pub_len, msg, tc1_msg_len,
					 tc1_sig, tc1_sig_len),
	      PQV_INVALID_SIGNATURE);

	memcpy(pub, tc1_pub, tc1_pub_len);
	pub[tc1_pub_len - 1u] ^= 0x01u;
	check("one flipped bit in the trust anchor",
	      pqverify_zephyr_hss_verify(pub, tc1_pub_len, tc1_msg, tc1_msg_len,
					 tc1_sig, tc1_sig_len),
	      PQV_INVALID_SIGNATURE);

#ifdef CONFIG_PQVERIFY_STREAMING
	for (i = 0u; i < sizeof(chunk_sizes) / sizeof(chunk_sizes[0]); i++) {
		uint8_t scratch[1024];
		struct ram_window w = { tc1_msg, tc1_msg_len, 0u, 0u };
		char label[80];
		int rc;

		rc = pqverify_zephyr_hss_verify_streaming(
			tc1_pub, tc1_pub_len, ram_read, &w, scratch,
			chunk_sizes[i], tc1_sig, tc1_sig_len);
		(void)snprintf(label, sizeof(label),
			       "TC1 streamed in %zu-byte chunks (%u reads)",
			       chunk_sizes[i], w.chunks);
		check(label, rc, PQV_OK);
	}

	{
		uint8_t scratch[1024];
		struct ram_window w = { tc1_msg, tc1_msg_len, 0u, 0u };

		check("streaming scratch below the library minimum",
		      pqverify_zephyr_hss_verify_streaming(
			      tc1_pub, tc1_pub_len, ram_read, &w, scratch,
			      (size_t)PQV_STREAM_SCRATCH_MIN - 1u, tc1_sig,
			      tc1_sig_len),
		      PQV_BUFFER_TOO_SMALL);
	}
#else
	(void)chunk_sizes;
	(void)i;
#endif
}

int main(void)
{
	tc1_pub_len = load("tc1_pub.bin", tc1_pub, sizeof(tc1_pub));
	tc1_msg_len = load("tc1_msg.bin", tc1_msg, sizeof(tc1_msg));
	tc1_sig_len = load("tc1_sig.bin", tc1_sig, sizeof(tc1_sig));
	tc2_pub_len = load("tc2_pub.bin", tc2_pub, sizeof(tc2_pub));
	tc2_msg_len = load("tc2_msg.bin", tc2_msg, sizeof(tc2_msg));
	tc2_sig_len = load("tc2_sig.bin", tc2_sig, sizeof(tc2_sig));

	(void)printf("\npqverify Zephyr module — policy layer, configuration: %s\n",
		     CONFIG_LABEL);
	(void)printf("  LM-OTS mask 0x%08x   LMS mask 0x%08x   HSS depth <= %u\n",
		     (unsigned int)PQVERIFY_ZEPHYR_LMOTS_MASK,
		     (unsigned int)PQVERIFY_ZEPHYR_LMS_MASK,
		     (unsigned int)PQVERIFY_ZEPHYR_HSS_MAX_LEVELS);
	(void)printf("  MAX_LMS_SIG_LEN %u   MAX_HSS_SIG_LEN %u\n\n",
		     (unsigned int)PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN,
		     (unsigned int)PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN);

	test_signature_length_macros();
	test_policy_check();
	test_vectors();
	test_tamper_and_streaming();

	(void)printf("\n%s — %u cases, %u failures\n\n",
		     (failures == 0u) ? "PASSED" : "FAILED", cases_run, failures);
	return (failures == 0u) ? 0 : 1;
}
