/*
 * pqverify Zephyr sample — verify a signature and print the result.
 *
 * The vector is RFC 8554 Appendix F Test Case 1: a two-level HSS public key, a
 * 162-byte message and a 2,644-byte signature, all three printed in the RFC
 * itself. It is the same vector the library's own test suite and on-device
 * self-test use, so a board that prints PASSED here has run the published
 * known-answer test, not a locally invented one.
 *
 * Eight cases run. Three of them must fail, and the sample fails if they do
 * not: a verifier that only ever gets shown a valid signature has not been
 * demonstrated at all.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <pqverify/zephyr.h>

/* RFC 8554 Appendix F Test Case 1, converted from the binaries in
 * crates/pqverify-ffi/testdata by generate_inc_file_for_target() at build
 * time. There is no copy of the vector in this sample's source tree. */
static const uint8_t tc1_pub[] = {
#include "tc1_pub.inc"
};
static const uint8_t tc1_msg[] = {
#include "tc1_msg.inc"
};
static const uint8_t tc1_sig[] = {
#include "tc1_sig.inc"
};

/* Mutable copies, for the cases that have to be rejected.
 *
 * The signature is NOT copied. It is 2,644 bytes, which is real RAM on a part
 * with 16 KB of it, and tampering with the message or the trust anchor
 * demonstrates rejection just as well. The library's own test suite flips every
 * single bit of the signature in CI, where RAM is free.
 */
static uint8_t scratch_pub[sizeof(tc1_pub)];
static uint8_t scratch_msg[sizeof(tc1_msg)];

/* Streaming chunk buffer, sized by CONFIG_PQVERIFY_STREAM_SCRATCH_SIZE. */
#ifdef CONFIG_PQVERIFY_STREAMING
static uint8_t stream_scratch[PQVERIFY_ZEPHYR_SCRATCH_SIZE];
#endif

static unsigned int cases_run;
static unsigned int failures;

/* Report one case: what was tried, what came back, and whether that is what
 * was supposed to come back. The expected value is part of the printed line
 * because "it returned -3" is only meaningful next to "it had to". */
static void report(const char *what, int got, int want)
{
	const char *verdict = (got == want) ? "ok" : "FAIL";

	cases_run++;
	if (got != want) {
		failures++;
	}

	printk("  %-44s %5d  %-34s %s\n", what, got,
	       pqverify_zephyr_strerror(got), verdict);
}

#ifdef CONFIG_PQVERIFY_STREAMING
/* A read callback over a buffer already in RAM.
 *
 * This is the shape a flash driver has, which is the point: the sample shows
 * the interface, and CONFIG_PQVERIFY_FLASH_READER provides the same thing over
 * flash_read() for an image that is not in RAM at all.
 */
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
		*out_len = 0u; /* end of message */
		return 0;
	}

	memcpy(dst, &w->data[w->cursor], chunk);
	w->cursor += chunk;
	w->chunks++;
	*out_len = chunk;
	return 0;
}
#endif /* CONFIG_PQVERIFY_STREAMING */

static void print_build(void)
{
	pqv_init_params params = {
		.abi_version = PQVERIFY_ABI_VERSION,
		.flags = 0u,
	};
	int rc = pqverify_init(&params);

	printk("pqverify on Zephyr — RFC 8554 Appendix F Test Case 1\n\n");
	printk("  ABI                        library %u, header %u, handshake %d\n",
	       pqverify_abi_version(), (unsigned int)PQVERIFY_ABI_VERSION, rc);
	printk("  ML-DSA-44 compiled in      %s\n",
	       pqverify_has_mldsa() ? "yes" : "no (LMS/HSS only)");
	printk("  minimum stream scratch     %u bytes\n",
	       (unsigned int)pqverify_stream_scratch_min());
	printk("  accepted LM-OTS typecodes  mask 0x%08x\n",
	       (unsigned int)PQVERIFY_ZEPHYR_LMOTS_MASK);
	printk("  accepted LMS typecodes     mask 0x%08x\n",
	       (unsigned int)PQVERIFY_ZEPHYR_LMS_MASK);
	printk("  accepted HSS depth         up to %u\n",
	       (unsigned int)PQVERIFY_ZEPHYR_HSS_MAX_LEVELS);
	printk("  worst-case LMS signature   %u bytes\n",
	       (unsigned int)PQVERIFY_ZEPHYR_MAX_LMS_SIG_LEN);
	printk("  worst-case HSS signature   %u bytes  (this policy, this depth)\n",
	       (unsigned int)PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN);
	printk("  this vector's signature    %u bytes\n\n",
	       (unsigned int)sizeof(tc1_sig));
}

int main(void)
{
	print_build();

	/* 1. Power-on health check. Not a proof of correctness — it proves the
	 *    linked code path still gives the known answer on this device. */
	report("known-answer self-test", pqverify_selftest(),
	       IS_ENABLED(CONFIG_PQVERIFY_SELFTEST) ? PQV_OK : PQV_NOT_COMPILED_IN);

	/* 2. The vector, message in memory. */
	report("RFC 8554 TC1, message in memory",
	       pqverify_zephyr_hss_verify(tc1_pub, sizeof(tc1_pub), tc1_msg,
					  sizeof(tc1_msg), tc1_sig,
					  sizeof(tc1_sig)),
	       PQV_OK);

#ifdef CONFIG_PQVERIFY_STREAMING
	/* 3. The same vector, message delivered in chunks. Same verdict, which
	 *    is the property that lets a firmware image larger than RAM be
	 *    verified in place. */
	{
		struct ram_window window = {
			.data = tc1_msg,
			.len = sizeof(tc1_msg),
			.cursor = 0u,
			.chunks = 0u,
		};
		int rc = pqverify_zephyr_hss_verify_streaming(
			tc1_pub, sizeof(tc1_pub), ram_read, &window,
			stream_scratch, sizeof(stream_scratch), tc1_sig,
			sizeof(tc1_sig));

		report("RFC 8554 TC1, streamed through a reader", rc, PQV_OK);
		printk("      %u bytes in %u chunks of at most %u\n",
		       (unsigned int)window.cursor, window.chunks,
		       (unsigned int)sizeof(stream_scratch));
	}
#endif

	/* 4. One flipped bit in the image. Must be rejected. */
	memcpy(scratch_msg, tc1_msg, sizeof(tc1_msg));
	scratch_msg[0] ^= 0x01u;
	report("one flipped bit in the message",
	       pqverify_zephyr_hss_verify(tc1_pub, sizeof(tc1_pub), scratch_msg,
					  sizeof(scratch_msg), tc1_sig,
					  sizeof(tc1_sig)),
	       PQV_INVALID_SIGNATURE);

	/* 5. The right signature under the wrong trust anchor: one flipped bit
	 *    in the root hash of the public key. Must be rejected. */
	memcpy(scratch_pub, tc1_pub, sizeof(tc1_pub));
	scratch_pub[sizeof(scratch_pub) - 1u] ^= 0x01u;
	report("one flipped bit in the trust anchor",
	       pqverify_zephyr_hss_verify(scratch_pub, sizeof(scratch_pub),
					  tc1_msg, sizeof(tc1_msg), tc1_sig,
					  sizeof(tc1_sig)),
	       PQV_INVALID_SIGNATURE);

	/* 6. A key naming a registered parameter set this build's policy
	 *    excludes: LMS typecode 6 is LMS_SHA256_M32_H10, and the default
	 *    policy admits only h=5. Rejected before any hashing, and with a
	 *    code that says "wrong issuance" rather than "possible tampering".
	 *
	 *    The byte at offset 4..7 is the top tree's LMS typecode: offset 0..3
	 *    is the HSS level count, and the LMS public key follows it. */
	memcpy(scratch_pub, tc1_pub, sizeof(tc1_pub));
	scratch_pub[7] = 6u;
	report("key names an excluded parameter set",
	       pqverify_zephyr_hss_verify(scratch_pub, sizeof(scratch_pub),
					  tc1_msg, sizeof(tc1_msg), tc1_sig,
					  sizeof(tc1_sig)),
	       IS_ENABLED(CONFIG_PQVERIFY_LMS_H10) ? PQV_INVALID_SIGNATURE
						   : PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET);

	/* 7. A key naming a typecode that is in no registry. The library's
	 *    answer, not the policy's: a device meeting firmware signed under a
	 *    scheme it has never heard of should report exactly that. */
	memcpy(scratch_pub, tc1_pub, sizeof(tc1_pub));
	scratch_pub[7] = 99u;
	report("key names an unregistered parameter set",
	       pqverify_zephyr_hss_verify(scratch_pub, sizeof(scratch_pub),
					  tc1_msg, sizeof(tc1_msg), tc1_sig,
					  sizeof(tc1_sig)),
	       PQV_UNSUPPORTED_PARAMETER_SET);

	/* 8. An HSS key deeper than this build accepts.
	 *
	 *    Which code that is depends on the configuration, and the sample
	 *    says which it expects rather than accepting either: a depth above
	 *    the policy is the policy's rejection, but a depth above RFC 8554's
	 *    own limit of 8 is the library's, and in a build configured to
	 *    accept all 8 levels there is no policy rejection left to provoke. */
	memcpy(scratch_pub, tc1_pub, sizeof(tc1_pub));
	scratch_pub[3] = (uint8_t)(PQVERIFY_ZEPHYR_HSS_MAX_LEVELS + 1u);
	report("HSS key deeper than the policy allows",
	       pqverify_zephyr_hss_verify(scratch_pub, sizeof(scratch_pub),
					  tc1_msg, sizeof(tc1_msg), tc1_sig,
					  sizeof(tc1_sig)),
	       (PQVERIFY_ZEPHYR_HSS_MAX_LEVELS < (uint32_t)PQV_HSS_MAX_LEVELS)
		       ? PQVERIFY_ZEPHYR_POLICY_HSS_LEVELS
		       : PQV_LEVEL_MISMATCH);

	printk("\n%s (%u cases, %u failures)\n",
	       (failures == 0u) ? "PASSED" : "FAILED", cases_run, failures);

	return 0;
}
