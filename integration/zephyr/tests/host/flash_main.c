/*
 * Host test for src/flash_reader.c — the streaming read callback backed by the
 * Zephyr flash API.
 *
 * The reader is forty lines of loop and bounds, and all four ways it can be
 * wrong are silent:
 *
 *   * deliver fewer bytes than the image  -> a valid signature looks invalid
 *   * deliver more                        -> an invalid one can look valid
 *   * report end of message early         -> the same, from the other side
 *   * report a driver failure as a verdict -> a failing flash part is reported
 *                                             as a tampered image
 *
 * None of those is visible by reading the code with confidence, so the reader
 * is exercised here against a flash_read() defined over a RAM array, including
 * a verification of RFC 8554 Test Case 1 driven entirely through it.
 *
 * What this does NOT prove: that it works against a real driver. flash_read()
 * here is a RAM array in this binary, not an SPI NOR driver, and the stub
 * headers in stub/ are not Zephyr's. The signature compatibility is checked by a
 * real Zephyr build; see ../../README.md for what has and has not been run.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <pqverify/zephyr.h>
#include <zephyr/drivers/flash.h>

#ifndef VECTOR_DIR
#error "VECTOR_DIR must point at crates/pqverify/tests/vectors"
#endif

/* ------------------------------------------------------------------------- */

static unsigned int cases_run;
static unsigned int failures;

static void check(const char *what, long got, long want)
{
	cases_run++;
	if (got == want) {
		(void)printf("  %-52s %6ld  ok\n", what, got);
		return;
	}
	failures++;
	(void)printf("  %-52s %6ld  FAIL (wanted %ld)\n", what, got, want);
}

/* ------------------------------------------------------------------------- */

/* The fake flash part: a RAM array, an optional induced failure, and a count of
 * how many times the driver was called. */
#define FAKE_FLASH_SIZE 4096u

static uint8_t fake_flash[FAKE_FLASH_SIZE];
static unsigned int flash_calls;
static unsigned int fail_on_call; /* 0 = never fail */
static int fail_errno = -EIO;

static const struct device fake_device = { .name = "fake-flash" };

int flash_read(const struct device *dev, off_t offset, void *data, size_t len)
{
	flash_calls++;

	if (dev != &fake_device) {
		return -ENODEV;
	}
	if (fail_on_call != 0u && flash_calls == fail_on_call) {
		return fail_errno;
	}
	if (offset < 0 || (size_t)offset + len > FAKE_FLASH_SIZE) {
		return -EINVAL;
	}

	memcpy(data, &fake_flash[offset], len);
	return 0;
}

static void reset_flash(void)
{
	flash_calls = 0u;
	fail_on_call = 0u;
}

/* ------------------------------------------------------------------------- */

static uint8_t tc1_pub[64], tc1_msg[256], tc1_sig[8192];
static size_t tc1_pub_len, tc1_msg_len, tc1_sig_len;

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

/* ------------------------------------------------------------------------- */

/* Drive the reader by hand and collect everything it delivers. Returns the
 * reader's last return value; *total is what it handed over. */
static int drain(struct pqverify_zephyr_flash_window *w, uint8_t *out,
		 size_t out_cap, size_t chunk_cap, size_t *total,
		 unsigned int *reads)
{
	uint8_t buf[512];
	*total = 0u;
	*reads = 0u;

	if (chunk_cap > sizeof(buf)) {
		return -EINVAL;
	}

	for (;;) {
		size_t got = 0u;
		int rc = pqverify_zephyr_flash_reader(w, buf, chunk_cap, &got);

		if (rc != 0) {
			return rc;
		}
		(*reads)++;
		if (got == 0u) {
			return 0;
		}
		if (*total + got > out_cap) {
			return -ENOMEM;
		}
		memcpy(&out[*total], buf, got);
		*total += got;
	}
}

static void test_window_mechanics(void)
{
	struct pqverify_zephyr_flash_window w;
	uint8_t out[1024];
	size_t total;
	unsigned int reads;
	int rc;

	/* 1. A window at a non-zero offset delivers exactly its own bytes. The
	 *    offset is the field most easily ignored, and ignoring it would
	 *    hash the wrong region of flash while still reporting success. */
	reset_flash();
	pqverify_zephyr_flash_window_init(&w, &fake_device, 1000, 300u);
	rc = drain(&w, out, sizeof(out), 64u, &total, &reads);
	check("300-byte window at offset 1000: reader status", rc, 0);
	check("300-byte window at offset 1000: bytes delivered", (long)total, 300L);
	check("300-byte window: driver calls (ceil(300/64))", (long)flash_calls, 5L);
	check("300-byte window: content matches flash",
	      (long)memcmp(out, &fake_flash[1000], 300u), 0L);

	/* 2. End of message is reported once, after exactly window->length
	 *    bytes, and the extra call is the one that reports it. */
	check("reads = 5 chunks + 1 end-of-message", (long)reads, 6L);

	/* 3. A chunk capacity larger than the window is not an error. */
	reset_flash();
	pqverify_zephyr_flash_window_init(&w, &fake_device, 0, 100u);
	rc = drain(&w, out, sizeof(out), 512u, &total, &reads);
	check("window smaller than the chunk buffer: status", rc, 0);
	check("window smaller than the chunk buffer: bytes", (long)total, 100L);
	check("window smaller than the chunk buffer: driver calls",
	      (long)flash_calls, 1L);

	/* 4. A zero-length window is immediately the end of the message. */
	reset_flash();
	pqverify_zephyr_flash_window_init(&w, &fake_device, 0, 0u);
	rc = drain(&w, out, sizeof(out), 64u, &total, &reads);
	check("zero-length window: status", rc, 0);
	check("zero-length window: bytes", (long)total, 0L);
	check("zero-length window: driver never called", (long)flash_calls, 0L);

	/* 5. A driver failure comes back as a failure, with the driver's own
	 *    errno kept, and not as a short read. */
	reset_flash();
	fail_on_call = 2u;
	fail_errno = -EIO;
	pqverify_zephyr_flash_window_init(&w, &fake_device, 0, 300u);
	rc = drain(&w, out, sizeof(out), 64u, &total, &reads);
	check("driver failure on the second read: status", rc, -EIO);
	check("driver failure: errno kept in the window", w.last_errno, -EIO);

	/* 6. Fail closed on a zero-capacity buffer. Reporting zero bytes would
	 *    be read as end of message, and a silently truncated image is the
	 *    worst outcome available here: it looks like an invalid signature. */
	reset_flash();
	pqverify_zephyr_flash_window_init(&w, &fake_device, 0, 300u);
	{
		size_t got = 123u;
		uint8_t dummy;

		rc = pqverify_zephyr_flash_reader(&w, &dummy, 0u, &got);
		check("zero-capacity buffer mid-image: refused", rc, -EINVAL);
		check("zero-capacity buffer: no bytes claimed", (long)got, 0L);
	}

	/* 7. Argument checks. */
	{
		size_t got = 0u;
		uint8_t dummy;

		check("NULL context", pqverify_zephyr_flash_reader(NULL, &dummy, 1u, &got),
		      -EINVAL);
		pqverify_zephyr_flash_window_init(&w, NULL, 0, 10u);
		check("NULL device", pqverify_zephyr_flash_reader(&w, &dummy, 1u, &got),
		      -ENODEV);
		check("NULL device: errno kept", w.last_errno, -ENODEV);
	}
}

/* The real thing: verify RFC 8554 Test Case 1 with the message read out of
 * (fake) flash, one chunk at a time, through the module's reader. */
static void test_end_to_end(void)
{
	const off_t image_offset = 512;
	struct pqverify_zephyr_flash_window w;
	uint8_t scratch[64];
	int rc;

	memcpy(&fake_flash[image_offset], tc1_msg, tc1_msg_len);

	reset_flash();
	pqverify_zephyr_flash_window_init(&w, &fake_device, image_offset, tc1_msg_len);
	rc = pqverify_zephyr_hss_verify_streaming(tc1_pub, tc1_pub_len,
						  pqverify_zephyr_flash_reader, &w,
						  scratch, sizeof(scratch), tc1_sig,
						  tc1_sig_len);
	check("TC1 verified with the message read from flash", rc, PQV_OK);
	check("TC1: image read exactly once", (long)w.cursor, (long)tc1_msg_len);

	/* A window one byte short of the image. The signature is genuine and
	 * the flash is healthy; the window is wrong. It must not verify. */
	reset_flash();
	pqverify_zephyr_flash_window_init(&w, &fake_device, image_offset,
					  tc1_msg_len - 1u);
	rc = pqverify_zephyr_hss_verify_streaming(tc1_pub, tc1_pub_len,
						  pqverify_zephyr_flash_reader, &w,
						  scratch, sizeof(scratch), tc1_sig,
						  tc1_sig_len);
	check("window one byte short of the image", rc, PQV_INVALID_SIGNATURE);

	/* A failing flash part, mid-image. This must be PQV_READER_FAILED and
	 * not PQV_INVALID_SIGNATURE: the difference is whether the field
	 * engineer replaces a part or starts a security incident. */
	reset_flash();
	fail_on_call = 2u;
	fail_errno = -EIO;
	pqverify_zephyr_flash_window_init(&w, &fake_device, image_offset, tc1_msg_len);
	rc = pqverify_zephyr_hss_verify_streaming(tc1_pub, tc1_pub_len,
						  pqverify_zephyr_flash_reader, &w,
						  scratch, sizeof(scratch), tc1_sig,
						  tc1_sig_len);
	check("flash failure mid-image is not a verdict", rc, PQV_READER_FAILED);
	check("flash failure: driver errno still recoverable", w.last_errno, -EIO);

	/* The image in flash, tampered with. The reader is working correctly;
	 * the image is not what was signed. */
	reset_flash();
	fake_flash[image_offset] ^= 0x01u;
	pqverify_zephyr_flash_window_init(&w, &fake_device, image_offset, tc1_msg_len);
	rc = pqverify_zephyr_hss_verify_streaming(tc1_pub, tc1_pub_len,
						  pqverify_zephyr_flash_reader, &w,
						  scratch, sizeof(scratch), tc1_sig,
						  tc1_sig_len);
	check("one flipped bit in the flash image", rc, PQV_INVALID_SIGNATURE);
	fake_flash[image_offset] ^= 0x01u;
}

int main(void)
{
	size_t i;

	/* Fill the fake part with something that is not zeros, so an off-by-one
	 * in the offset or the length shows up as wrong content rather than as
	 * more of the same byte. */
	for (i = 0u; i < FAKE_FLASH_SIZE; i++) {
		fake_flash[i] = (uint8_t)(i * 7u + 11u);
	}

	tc1_pub_len = load("tc1_pub.bin", tc1_pub, sizeof(tc1_pub));
	tc1_msg_len = load("tc1_msg.bin", tc1_msg, sizeof(tc1_msg));
	tc1_sig_len = load("tc1_sig.bin", tc1_sig, sizeof(tc1_sig));

	(void)printf("\npqverify Zephyr module — flash-backed streaming reader\n");
	(void)printf("  flash_read() is a RAM array in this binary, not a driver\n\n");

	test_window_mechanics();
	test_end_to_end();

	(void)printf("\n%s — %u cases, %u failures\n\n",
		     (failures == 0u) ? "PASSED" : "FAILED", cases_run, failures);
	return (failures == 0u) ? 0 : 1;
}
