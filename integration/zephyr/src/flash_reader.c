/*
 * A pqv_read_fn backed by the Zephyr flash API.
 *
 * This is the piece that makes the streaming verifier usable on a board nobody
 * here has: every Zephyr board with a flash driver exposes flash_read(), so a
 * firmware image too large to buffer can be hashed in place without the
 * integrator writing a reader first.
 *
 * It is forty lines because it should be. The whole of the loop, the bounds and
 * the error propagation are visible at once, which matters for code that
 * decides what gets hashed: a reader that silently delivers fewer bytes than
 * the image makes a valid signature look invalid, and a reader that delivers
 * more makes an invalid one look valid.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#include <errno.h>

#include <pqverify/zephyr.h>
#include <zephyr/drivers/flash.h>

void pqverify_zephyr_flash_window_init(struct pqverify_zephyr_flash_window *window,
				       const struct device *dev, off_t offset,
				       size_t length)
{
	if (window == NULL) {
		return;
	}

	window->dev = dev;
	window->offset = offset;
	window->length = length;
	window->cursor = 0u;
	window->last_errno = 0;
}

int pqverify_zephyr_flash_reader(void *context, uint8_t *dst, size_t dst_cap,
				 size_t *out_len)
{
	struct pqverify_zephyr_flash_window *window = context;
	size_t remaining;
	size_t chunk;
	int err;

	if (window == NULL || dst == NULL || out_len == NULL) {
		/* Any non-zero return aborts the verification with
		 * PQV_READER_FAILED. There is no window to record the reason
		 * in if the window itself is the problem. */
		return -EINVAL;
	}
	if (window->dev == NULL) {
		window->last_errno = -ENODEV;
		return -ENODEV;
	}

	*out_len = 0u;

	remaining = window->length - window->cursor;
	if (remaining == 0u) {
		/* *out_len == 0 is how the library is told the message is
		 * complete. It is reported only here, after exactly
		 * window->length bytes, so a signature cannot be made to cover
		 * a different extent of flash than the caller intended. */
		return 0;
	}

	if (dst_cap == 0u) {
		/* Reporting zero bytes with the image unfinished would be read
		 * as end of message, and the verification would then fail on a
		 * silently truncated image — an invalid-signature report for
		 * what is really a caller bug. Fail loudly instead.
		 *
		 * The library will not do this: it rejects a scratch buffer
		 * below PQV_STREAM_SCRATCH_MIN before calling the reader. This
		 * branch is for a caller who drives the reader itself. */
		window->last_errno = -EINVAL;
		return -EINVAL;
	}

	chunk = (dst_cap < remaining) ? dst_cap : remaining;

	err = flash_read(window->dev, window->offset + (off_t)window->cursor, dst,
			 chunk);
	if (err < 0) {
		/* Keep the driver's errno. A failing flash part and a tampered
		 * image both end a verification; they are not the same
		 * incident and must not produce the same log line. */
		window->last_errno = err;
		return err;
	}

	window->cursor += chunk;
	*out_len = chunk;
	return 0;
}
