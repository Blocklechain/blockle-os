/*
 * pqverify/stm32f4_boot.h — verified-boot glue for the STM32F4 / Cortex-M4F.
 *
 * This is a thin, header-only layer on top of <pqverify/zephyr.h> (the Zephyr
 * module's policy + verify glue) and <pqverify.h> (the real C ABI). It adds the
 * two things a verified-boot flow on an STM32F4 needs and nothing else:
 *
 *   1. A trust-root check. The HSS public key that a product trusts lives in a
 *      write-protected flash sector; its identity is anchored off-chip. This
 *      header compares the in-flash key blob against an expected anchor before
 *      any image is verified, so a swapped key blob is caught by the anchor,
 *      not just by a failed signature check.
 *
 *   2. Two ways to authorize the image slot, matching the two shapes the
 *      verifier offers and the two places an STM32F4 image can live:
 *        * XIP one-shot — internal flash is memory-mapped at 0x08000000, so the
 *          reflashable slot (the plan puts it at 0x08020000) is addressable as
 *          a plain `const uint8_t *`. This is the DEFAULT and the cheapest path:
 *          no scratch buffer, the message is already in the address space.
 *        * Streaming over the Zephyr flash API — for an image in external QSPI
 *          or SD that is not memory-mapped, read exactly once, page at a time.
 *
 * Everything here is `static inline`: including this header pulls in no new
 * translation unit and needs no change to the module's CMakeLists. The
 * streaming helper needs the module's flash reader, so it is compiled only when
 * CONFIG_PQVERIFY_FLASH_READER (and therefore CONFIG_PQVERIFY_STREAMING) is on.
 *
 * ---------------------------------------------------------------------------
 * What is modelled under QEMU and what needs silicon
 * ---------------------------------------------------------------------------
 * Under `netduinoplus2` (QEMU's STM32F405 SoC) the image LINKS against the real
 * flash/SRAM map, the XIP slot is readable as a slice, and the RFC 8554 vectors
 * verify or are refused — that is the headline property this part proves.
 *
 * The trust-root anchor here is a byte comparison of the full 60-byte HSS
 * public key against an expected copy. On a real part the anchor is the
 * 32-byte SHA-256 digest of the key, programmed into OTP at 0x1FFF7800, and the
 * compare is the fault-hardened one in `pqverify::fi` / integration/rot. QEMU
 * models neither OTP irreversibility nor glitch injection, so the hardened
 * compare and the fuse semantics are a silicon-only concern; the two-pass
 * compare below is a reference shape, not a glitch-resistant implementation.
 * See docs/phase2-stm32f4.md.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#ifndef BLOCKLE_PQVERIFY_STM32F4_BOOT_H
#define BLOCKLE_PQVERIFY_STM32F4_BOOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <pqverify.h>
#include <pqverify/zephyr.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Status codes owned by this header. The library owns pqv_status (0 downward),
 * the Zephyr module owns -1001/-1002, so this layer starts at -1101 and goes
 * down. As everywhere in this project, only PQV_OK (0) means boot the image;
 * every other value means do-not-boot-and-log the specific number.
 */

/* The in-flash trust-root key blob does not match the expected anchor. The key
 * someone put in the write-protected sector is not the one this product trusts.
 * Nothing cryptographic ran: the image was never looked at. */
#define PQVERIFY_STM32F4_ROOT_MISMATCH (-1101)

/* The flash device backing the slot is not present or not ready. This is an
 * I/O / provisioning fault, not a verdict on any image — distinct from a
 * verification failure for exactly the reason PQV_READER_FAILED is: a dead
 * flash part must not read as tampering. */
#define PQVERIFY_STM32F4_SLOT_UNAVAILABLE (-1102)

/*
 * A trust root: the HSS public key this product accepts, plus the anchor its
 * identity is pinned to.
 *
 * `public_key` points at the key blob in the write-protected flash sector.
 * `anchor` points at the expected bytes (in this reference, a byte-for-byte
 * copy of the key; on silicon, the SHA-256 digest in OTP — see the file header).
 * The caller owns both buffers; this header retains no pointers past a call.
 */
struct pqverify_stm32f4_trust_root {
	const uint8_t *public_key;
	size_t public_key_len;
	const uint8_t *anchor;
	size_t anchor_len;
};

/*
 * Check the in-flash key blob against the anchor.
 *
 * Returns PQV_OK if they match, PQVERIFY_STM32F4_ROOT_MISMATCH if they differ
 * or the lengths disagree, PQV_NULL_POINTER for a NULL field.
 *
 * Two independent passes over the buffer (forward and backward) must both
 * report no difference. This is a nod to the hardened compare the production
 * root-of-trust uses; it is NOT a glitch-resistant implementation, and this
 * project runs no glitch campaign — see the file header.
 */
static inline int
pqverify_stm32f4_trust_root_check(const struct pqverify_stm32f4_trust_root *root)
{
	uint32_t diff_fwd = 0u;
	uint32_t diff_rev = 0u;
	size_t i;

	if (root == NULL || root->public_key == NULL || root->anchor == NULL) {
		return PQV_NULL_POINTER;
	}
	if (root->public_key_len == 0u ||
	    root->public_key_len != root->anchor_len) {
		return PQVERIFY_STM32F4_ROOT_MISMATCH;
	}

	for (i = 0u; i < root->public_key_len; i++) {
		diff_fwd |= (uint32_t)(root->public_key[i] ^ root->anchor[i]);
	}
	for (i = root->public_key_len; i-- > 0u;) {
		diff_rev |= (uint32_t)(root->public_key[i] ^ root->anchor[i]);
	}

	if (diff_fwd != 0u || diff_rev != 0u) {
		return PQVERIFY_STM32F4_ROOT_MISMATCH;
	}
	return PQV_OK;
}

/*
 * The memory-mapped address of a slot, given the flash base and the slot's
 * offset within flash. On STM32F4 internal flash is XIP at 0x08000000, so the
 * slot at offset 0x20000 is at 0x08020000. This is the pointer the XIP path
 * hands to the verifier as the message.
 */
static inline const uint8_t *
pqverify_stm32f4_slot_ptr(uintptr_t flash_base, size_t slot_offset)
{
	return (const uint8_t *)(flash_base + (uintptr_t)slot_offset);
}

/*
 * true only for PQV_OK. The single place a boot flow turns a status into a
 * go/no-go. The Rust path has a stronger guarantee — blockle_boot::authorize()
 * returns a #[must_use] Authorization whose permissive variant is
 * unconstructible except by a verification that returned Ok, so a flow that
 * forgets to check it does not compile. C cannot express that; this helper is
 * the discipline a C caller applies by hand, and it exists so the comparison is
 * written once, here, and never as a stray `== 0` that reads as a bug.
 */
static inline bool pqverify_stm32f4_may_boot(int status)
{
	return status == PQV_OK;
}

/*
 * Authorize an image that is already addressable (the XIP slot, the default on
 * this part). Checks the trust root, then verifies the HSS signature over the
 * image in place. Returns PQV_OK to boot; any other value means do not.
 *
 * `image` is the slice over the slot — e.g.
 * pqverify_stm32f4_slot_ptr(0x08000000u, 0x20000u). `image_len` is the exact
 * payload length (not the slot size); the signature covers exactly those bytes.
 */
static inline int
pqverify_stm32f4_authorize_xip(const struct pqverify_stm32f4_trust_root *root,
			       const uint8_t *image, size_t image_len,
			       const uint8_t *signature, size_t signature_len)
{
	int rc = pqverify_stm32f4_trust_root_check(root);

	if (rc != PQV_OK) {
		return rc;
	}
	return pqverify_zephyr_hss_verify(root->public_key, root->public_key_len,
					  image, image_len, signature,
					  signature_len);
}

#if defined(CONFIG_PQVERIFY_FLASH_READER) && defined(CONFIG_PQVERIFY_STREAMING)

/*
 * Authorize an image read through the Zephyr flash API: for a slot in external
 * QSPI/SD, or any flash the core cannot address directly. Checks the trust
 * root, confirms the device is ready, then streams the image once through the
 * module's flash reader.
 *
 * `scratch` is the chunk buffer, at least PQV_STREAM_SCRATCH_MIN
 * (PQVERIFY_ZEPHYR_SCRATCH_SIZE is sized from Kconfig for this). After a
 * PQV_READER_FAILED, the driver's own errno is in the window, which this helper
 * does not expose because it owns the window; a caller that needs that detail
 * drives pqverify_zephyr_hss_verify_streaming() with its own window.
 *
 * Returns PQVERIFY_STM32F4_SLOT_UNAVAILABLE if the flash device is not ready,
 * before any read is attempted.
 */
static inline int pqverify_stm32f4_authorize_slot_streaming(
	const struct pqverify_stm32f4_trust_root *root,
	const struct device *flash_dev, off_t slot_offset, size_t image_len,
	uint8_t *scratch, size_t scratch_len, const uint8_t *signature,
	size_t signature_len)
{
	struct pqverify_zephyr_flash_window window;
	int rc = pqverify_stm32f4_trust_root_check(root);

	if (rc != PQV_OK) {
		return rc;
	}
	if (flash_dev == NULL || !device_is_ready(flash_dev)) {
		return PQVERIFY_STM32F4_SLOT_UNAVAILABLE;
	}

	pqverify_zephyr_flash_window_init(&window, flash_dev, slot_offset,
					  image_len);
	return pqverify_zephyr_hss_verify_streaming(
		root->public_key, root->public_key_len,
		pqverify_zephyr_flash_reader, &window, scratch, scratch_len,
		signature, signature_len);
}

#endif /* CONFIG_PQVERIFY_FLASH_READER && CONFIG_PQVERIFY_STREAMING */

/*
 * A static, NUL-terminated description of a status code that also covers this
 * header's two codes, delegating everything else to
 * pqverify_zephyr_strerror() (which in turn covers the module's and the
 * library's spaces). Never NULL.
 */
static inline const char *pqverify_stm32f4_strerror(int status)
{
	switch (status) {
	case PQVERIFY_STM32F4_ROOT_MISMATCH:
		return "trust-root key blob does not match the anchor";
	case PQVERIFY_STM32F4_SLOT_UNAVAILABLE:
		return "slot flash device not present or not ready";
	default:
		return pqverify_zephyr_strerror(status);
	}
}

#ifdef __cplusplus
}
#endif

#endif /* BLOCKLE_PQVERIFY_STM32F4_BOOT_H */
