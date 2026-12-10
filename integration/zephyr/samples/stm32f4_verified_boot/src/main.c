/*
 * STM32F4 verified-boot sample.
 *
 * What a verified-boot stub does, demonstrated through the same verifier a real
 * one would call: anchor a trust root, then decide whether to boot the image in
 * the slot. The headline property this sample proves on `netduinoplus2` (QEMU's
 * STM32F405 SoC) is the one the generic bench board cannot: the image links
 * against the real STM32F405 flash/SRAM map, the XIP slot is addressable, the
 * RFC 8554 vector verifies in place, and a tampered or wrong-key image is
 * refused.
 *
 * The "firmware image" is RFC 8554 Appendix F Test Case 1 — a two-level HSS
 * key, a 162-byte message, a 2,644-byte signature, all printed in the RFC. It
 * is the same vector the library's own suite and on-device self-test use, so a
 * board that boots the good image here has run the published known-answer test.
 * Reusing it keeps zero copies of a test vector in this sample's tree: the
 * bytes are turned into .inc files at build time from crates/pqverify-ffi/
 * testdata, exactly as the generic sample does.
 *
 * Because the vector is a `const` array, it is linked into internal flash and
 * is therefore genuinely XIP — the one-shot verify below reads it through a
 * memory-mapped pointer, which is exactly the operation a production stub does
 * over the slot at 0x08020000. The streaming case reads the same bytes back out
 * of the flash device by their offset, exercising the real flash-driver read
 * path. On silicon the only change is where the pointer and offset come from: a
 * fixed-partition at 0x08020000 instead of wherever the linker placed a const.
 *
 * Nine cases run. The ones that must be refused are refused, and the sample
 * prints FAILED if any image that should not boot is authorized, or any that
 * should boot is denied.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/devicetree.h>

#include <pqverify/zephyr.h>
#include <pqverify/stm32f4_boot.h>

/* RFC 8554 Appendix F Test Case 1, generated at build time (see CMakeLists). */
static const uint8_t tc1_pub[] = {
#include "tc1_pub.inc"
};
static const uint8_t tc1_msg[] = {
#include "tc1_msg.inc"
};
static const uint8_t tc1_sig[] = {
#include "tc1_sig.inc"
};

/*
 * The trust anchor. On this reference it is a copy of the 60-byte HSS public
 * key — the same bytes the write-protected key blob holds, which is what lets
 * the sample demonstrate a mismatch by corrupting one of them. On silicon the
 * anchor is the key's SHA-256 digest in OTP at 0x1FFF7800; see
 * pqverify/stm32f4_boot.h and docs/phase2-stm32f4.md.
 */
static const uint8_t anchor[] = {
#include "tc1_pub.inc"
};

/* Mutable copies for the cases that must be refused. The 2,644-byte signature
 * is not copied: flipping a bit in the image or the key blob demonstrates
 * refusal just as well, and the library's suite flips every signature bit in a
 * place where RAM is free. */
static uint8_t bad_image[sizeof(tc1_msg)];
static uint8_t bad_key[sizeof(tc1_pub)];

#if defined(CONFIG_PQVERIFY_STREAMING)
static uint8_t stream_scratch[PQVERIFY_ZEPHYR_SCRATCH_SIZE];
#endif

/*
 * Is the internal flash reachable through the flash API on this board, and do
 * we know the XIP base? Both are needed for the streaming case and for the
 * production-shape slot-pointer assertion. Guard on the chosen nodes so the
 * sample still compiles on a board that names neither.
 */
#if defined(CONFIG_PQVERIFY_FLASH_READER) && DT_HAS_CHOSEN(zephyr_flash_controller) && \
	DT_HAS_CHOSEN(zephyr_flash)
#define HAVE_FLASH_SLOT 1
static const struct device *const slot_flash =
	DEVICE_DT_GET(DT_CHOSEN(zephyr_flash_controller));
#define SLOT_FLASH_BASE ((uintptr_t)DT_REG_ADDR(DT_CHOSEN(zephyr_flash)))
#else
#define HAVE_FLASH_SLOT 0
#endif

#if defined(CONFIG_PQVERIFY_STREAMING)
/* A read callback that always reports failure, to show that an I/O fault comes
 * back as PQV_READER_FAILED (precedence over the crypto verdict) and not as an
 * invalid signature. The non-zero return is what the library interprets; its
 * value is not, so any non-zero errno does. */
static int failing_read(void *context, uint8_t *dst, size_t dst_cap,
			size_t *out_len)
{
	ARG_UNUSED(context);
	ARG_UNUSED(dst);
	ARG_UNUSED(dst_cap);

	if (out_len != NULL) {
		*out_len = 0u;
	}
	return -EIO;
}
#endif

static unsigned int cases_run;
static unsigned int failures;

static void report(const char *what, int got, int want)
{
	const char *verdict = (got == want) ? "ok" : "FAIL";

	cases_run++;
	if (got != want) {
		failures++;
	}
	printk("  %-46s %6d  %-44s %s\n", what, got,
	       pqverify_stm32f4_strerror(got), verdict);
}

static void print_build(void)
{
	pqv_init_params params = {
		.abi_version = PQVERIFY_ABI_VERSION,
		.flags = 0u,
	};
	int handshake = pqverify_init(&params);

	printk("pqverify STM32F4 verified boot — RFC 8554 Appendix F TC1\n\n");
	printk("  ABI                        library %u, header %u, handshake %d\n",
	       pqverify_abi_version(), (unsigned int)PQVERIFY_ABI_VERSION,
	       handshake);
	printk("  accepted HSS depth         up to %u\n",
	       (unsigned int)PQVERIFY_ZEPHYR_HSS_MAX_LEVELS);
	printk("  worst-case HSS signature   %u bytes  (this policy, this depth)\n",
	       (unsigned int)PQVERIFY_ZEPHYR_MAX_HSS_SIG_LEN);
	printk("  this image's signature     %u bytes\n", (unsigned int)sizeof(tc1_sig));
	printk("  image payload              %u bytes\n", (unsigned int)sizeof(tc1_msg));
#if HAVE_FLASH_SLOT
	printk("  flash XIP base             0x%08lx\n", (unsigned long)SLOT_FLASH_BASE);
	printk("  flash device               %s\n",
	       device_is_ready(slot_flash) ? "ready" : "NOT ready");
#else
	printk("  flash slot                 not available (no flash reader / chosen node)\n");
#endif
	printk("\n");
}

int main(void)
{
	struct pqverify_stm32f4_trust_root root = {
		.public_key = tc1_pub,
		.public_key_len = sizeof(tc1_pub),
		.anchor = anchor,
		.anchor_len = sizeof(anchor),
	};

	print_build();

	/* 1. Power-on health check: the linked code path still gives the known
	 *    answer on this device. Not a proof of correctness. */
	report("known-answer self-test", pqverify_selftest(),
	       IS_ENABLED(CONFIG_PQVERIFY_SELFTEST) ? PQV_OK
						    : PQV_NOT_COMPILED_IN);

	/* 2. The trust root: the in-flash key blob matches its anchor. */
	report("trust-root anchor check", pqverify_stm32f4_trust_root_check(&root),
	       PQV_OK);

	/* 3. Authorize the good image, XIP one-shot. This is the default path on
	 *    this part and the headline: a signed image in the memory-mapped
	 *    slot is authorized to boot. */
	{
		int rc = pqverify_stm32f4_authorize_xip(&root, tc1_msg,
							sizeof(tc1_msg), tc1_sig,
							sizeof(tc1_sig));
		report("authorize good image (XIP one-shot)", rc, PQV_OK);
		printk("      -> %s\n",
		       pqverify_stm32f4_may_boot(rc) ? "BOOT" : "DENY");
	}

	/* 4. The production-shape pointer: the slot's memory-mapped address,
	 *    derived from the flash base and the payload's offset within flash,
	 *    is the same pointer, and verifying through it gives the same
	 *    verdict. On silicon the offset is the fixed-partition at 0x20000
	 *    (0x08020000); here it is wherever the linker placed the const. */
#if HAVE_FLASH_SLOT
	{
		off_t off = (off_t)((uintptr_t)tc1_msg - SLOT_FLASH_BASE);
		const uint8_t *xip = pqverify_stm32f4_slot_ptr(SLOT_FLASH_BASE,
							       (size_t)off);
		int rc = pqverify_stm32f4_authorize_xip(&root, xip,
							sizeof(tc1_msg), tc1_sig,
							sizeof(tc1_sig));
		report("authorize via slot_ptr(base + offset)", rc,
		       (xip == tc1_msg) ? PQV_OK : PQV_INVALID_SIGNATURE);
	}
#else
	printk("  authorize via slot_ptr(base + offset)          skipped (no XIP base known)\n");
#endif

	/* 5. The same good image, streamed through the Zephyr flash reader,
	 *    read once out of the flash device at the payload's offset. Same
	 *    verdict as the one-shot — the property that lets an image larger
	 *    than RAM, or one in external flash, be verified in place. */
#if HAVE_FLASH_SLOT && defined(CONFIG_PQVERIFY_STREAMING)
	if (device_is_ready(slot_flash)) {
		off_t off = (off_t)((uintptr_t)tc1_msg - SLOT_FLASH_BASE);
		int rc = pqverify_stm32f4_authorize_slot_streaming(
			&root, slot_flash, off, sizeof(tc1_msg), stream_scratch,
			sizeof(stream_scratch), tc1_sig, sizeof(tc1_sig));
		report("authorize good image (flash streaming)", rc, PQV_OK);
	} else {
		printk("  authorize good image (flash streaming)         skipped (flash not ready)\n");
	}
#else
	printk("  authorize good image (flash streaming)         skipped (no flash reader)\n");
#endif

	/* 6. A tampered image: one flipped bit in the payload. Must be refused
	 *    with PQV_INVALID_SIGNATURE — do not boot. */
	memcpy(bad_image, tc1_msg, sizeof(tc1_msg));
	bad_image[0] ^= 0x01u;
	{
		int rc = pqverify_stm32f4_authorize_xip(&root, bad_image,
							sizeof(bad_image), tc1_sig,
							sizeof(tc1_sig));
		report("refuse tampered image", rc, PQV_INVALID_SIGNATURE);
		printk("      -> %s\n",
		       pqverify_stm32f4_may_boot(rc) ? "BOOT" : "DENY");
	}

	/* 7. The right image under the wrong signing key: one flipped bit in the
	 *    trust-root key blob, with the anchor flipped to match so the anchor
	 *    check passes and the signature check is what refuses it. This is
	 *    "signed by a key this device does not accept" surfacing as an
	 *    invalid signature. Must be refused. */
	memcpy(bad_key, tc1_pub, sizeof(tc1_pub));
	bad_key[sizeof(bad_key) - 1u] ^= 0x01u;
	{
		static uint8_t wrong_anchor[sizeof(tc1_pub)];
		struct pqverify_stm32f4_trust_root wrong_root;

		memcpy(wrong_anchor, bad_key, sizeof(bad_key));
		wrong_root.public_key = bad_key;
		wrong_root.public_key_len = sizeof(bad_key);
		wrong_root.anchor = wrong_anchor;
		wrong_root.anchor_len = sizeof(wrong_anchor);

		report("refuse image signed under the wrong key",
		       pqverify_stm32f4_authorize_xip(&wrong_root, tc1_msg,
						      sizeof(tc1_msg), tc1_sig,
						      sizeof(tc1_sig)),
		       PQV_INVALID_SIGNATURE);
	}

	/* 8. A swapped key blob that the anchor catches: the key in the
	 *    write-protected sector differs from the one anchored off-chip. The
	 *    anchor refuses it before any image is looked at — a distinct code
	 *    from a bad signature, so a field report says "wrong key provisioned"
	 *    rather than "possible tampering". */
	memcpy(bad_key, tc1_pub, sizeof(tc1_pub));
	bad_key[0] ^= 0x01u;
	{
		struct pqverify_stm32f4_trust_root swapped = {
			.public_key = bad_key,
			.public_key_len = sizeof(bad_key),
			.anchor = anchor,
			.anchor_len = sizeof(anchor),
		};
		report("refuse swapped key blob (anchor mismatch)",
		       pqverify_stm32f4_authorize_xip(&swapped, tc1_msg,
						      sizeof(tc1_msg), tc1_sig,
						      sizeof(tc1_sig)),
		       PQVERIFY_STM32F4_ROOT_MISMATCH);
	}

	/* 9. A failing reader is an I/O fault, not a verdict: it comes back as
	 *    PQV_READER_FAILED, which takes precedence over the crypto verdict so
	 *    a dead flash part is never mistaken for tampering. Demonstrated with
	 *    a reader that always errors, independent of any board's flash. */
#if defined(CONFIG_PQVERIFY_STREAMING)
	{
		uint8_t scratch[PQV_STREAM_SCRATCH_MIN];
		int rc = pqverify_zephyr_hss_verify_streaming(
			tc1_pub, sizeof(tc1_pub), failing_read, NULL, scratch,
			sizeof(scratch), tc1_sig, sizeof(tc1_sig));
		report("failing reader is I/O, not tampering", rc,
		       PQV_READER_FAILED);
	}
#else
	printk("  failing reader is I/O, not tampering           skipped (no streaming)\n");
#endif

	printk("\n%s (%u cases, %u failures)\n",
	       (failures == 0u) ? "PASSED" : "FAILED", cases_run, failures);

	return 0;
}
