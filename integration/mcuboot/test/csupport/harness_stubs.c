/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 *
 * The small number of MCUboot symbols that bootutil_img_validate() needs but
 * that belong to the swap machinery rather than to image validation.
 *
 * These are stubs, and that is a limit on what this harness proves: it
 * exercises image validation, not the loader. bootutil_misc.c and loader.c are
 * not compiled, so nothing here says anything about swap, revert, or the
 * multi-image paths. What it does say is that the LMS signature type's
 * verification path, compiled from MCUboot's own sources with MCUboot's own
 * headers, accepts valid images and rejects the invalid ones.
 */

#include <stdint.h>

#include <flash_map_backend/flash_map_backend.h>

#include "bootutil/bootutil.h"
#include "bootutil/image.h"
#include "bootutil_priv.h"

/*
 * The largest image the slot can hold. The real implementation subtracts the
 * swap status area and the trailer; here the whole area is available, which is
 * the permissive answer -- a stub that was too strict could reject a valid
 * image and make the harness look like it had found a bug.
 */
uint32_t bootutil_max_image_size(struct boot_loader_state *state,
                                 const struct flash_area *fap)
{
    (void)state;
    return flash_area_get_size(fap);
}
