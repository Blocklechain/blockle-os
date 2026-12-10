# STM32F405 board glue for the MCUboot LMS signature type

Board-specific glue that lets an **MCUboot** bootloader on an **STM32F405RGT6**
(Cortex-M4F) call the [`pqverify`](../../../crates/pqverify) verifier as its
image-verification hook, with the root of trust anchored in the part's OTP
through [`integration/rot`](../../rot).

This folder is **new files only**. It does not touch the board-independent
signature hook in [`../src/image_lms.c`](../src/image_lms.c), the patch, the
imgtool code, or the host harness — those stay generic. What is added here is
the *part*: the real STM32F405 flash/SRAM/OTP map, a flash-map backend over the
internal XIP flash, and the OTP port the trust root reads.

It is the MCUboot sibling of the plan in
[`docs/phase2-stm32f4.md`](../../../docs/phase2-stm32f4.md): that document scopes
the Phase-2 STM32F405 target and the Rust (`crates/boot`) path; this folder is
the C / MCUboot path for the same part.

> **Status: reference / prototype.** Every C file here compiles clean for
> `cortex-m4f` with `-Wall -Wextra -Werror` (`make check`), but **nothing has
> booted on hardware, and nothing has booted on QEMU's `netduinoplus2` for this
> part yet.** The address-map constants match the STM32F405 datasheet and
> QEMU's `stm32f405_soc`, and are marked *confirm-on-first-boot*. Cycles,
> wall-clock and energy on this part are *needs silicon* and stay that way until
> a board and a current-sense bench exist. See
> [§ measurable vs needs-silicon](#what-this-folder-makes-measurable-vs-what-needs-silicon).

---

## How it hooks into MCUboot and the verifier

```
bootutil_img_validate()                         image_validate.c (patched)
  |
  |  verifies the LMS/HSS signature ...
  +--> bootutil_verify_sig / _img_streamed       ../src/image_lms.c  (generic)
  |      +--> pqverify_hss_verify (XIP one-shot)  the DEFAULT on this part
  |      +--> pqverify_hss_verify_streaming       via flash_area_read, optional
  |              +--> flash_area_read() ----------> src/flash_map_backend.c  (THIS)
  |                     reads the slot at 0x08020000 out of internal XIP flash
  |
  |  ... and, around that check, MCUboot calls the platform for:
  +--> boot_retrieve_public_key_hash() ----------> src/mcuboot_hooks.c (THIS)
  |        (MCUBOOT_HW_KEY)                             +--> brot_slot_get   -> OTP
  +--> boot_nv_security_counter_get/update() ----> src/mcuboot_hooks.c (THIS)
           (anti-rollback)                             +--> brot_counter_* -> OTP
                                                             src/rot_otp_port.c (THIS)
```

The verifier and the generic hook are unchanged. This folder supplies the three
board-specific things MCUboot needs underneath them:

1. **Where the image is** — `src/flash_map_backend.c` places the primary slot at
   `0x0802_0000` and reads it out of internal flash. Because that flash is
   memory-mapped (XIP), the default path is the *mapped one-shot*: MCUboot hands
   `pqverify_hss_verify` a pointer straight into the slot, no reader, no
   image-sized buffer. The streamed path (`flash_area_read` a chunk at a time)
   is kept for the later external-QSPI variant.
2. **What key to trust** — `src/rot_otp_port.c` reads the root-key anchor digest
   from OTP at `0x1FFF_7800`; `integration/rot` hashes the in-flash key and
   fault-hardened-compares it before the key is ever handed to the verifier.
3. **Whether the image is too old** — the same OTP holds a monotonic security
   counter; `src/mcuboot_hooks.c` wires MCUboot's `boot_nv_security_counter_*`
   onto `brot_counter_*`.

So the decision an attacker must beat is not one signature check but all three:
anchored key, non-rolled-back counter, valid signature.

---

## Files

| Path | What it is |
|---|---|
| `include/stm32f405_map.h` | The STM32F405RGT6 address map and partition layout — one header both the flash backend and the OTP port include, so they never disagree. |
| `include/stm32f4_flash.h` | The few embedded-flash-controller registers (RM0090) the erase/program paths touch. No HAL dependency. |
| `include/stm32f4_rot.h` | The root-of-trust surface the hooks and the factory tool share. |
| `src/flash_map_backend.c` | MCUboot flash-map port over internal XIP flash: slots, sectors, read (XIP memcpy), and real erase/program sequences. |
| `src/rot_otp_port.c` | The read-only `brot_otp_ops` a bootloader uses (read + is_locked; program/lock NULL). Complements erased-0xFF to brot's erased-zero. |
| `src/rot_provision.c` | The OTP **write** side (program + lock) for a factory tool. Compiled only with `-DSTM32F4_ROT_PROVISIONING`; a bootloader must never link it. |
| `src/mcuboot_hooks.c` | The thin MCUboot platform hooks: `boot_nv_security_counter_*` and `boot_retrieve_public_key_hash` onto `brot_*`. |
| `kconfig/stm32f405_blockle.conf` | MCUboot option fragment (names, not numbers) selecting LMS + Pure + HW key + HW rollback protection. |
| `Makefile` | Compile-checks only (`make check` / `check-host` / `provision` / `hooks`). No cargo, no link — the integrator owns building. |

---

## Partition and OTP layout (from `include/stm32f405_map.h`)

```
flash 1 MiB @ 0x08000000, XIP, aliased to 0x00000000 for the reset fetch
  sectors 0-4   128 KiB  0x08000000  verified-boot stub (write-protect in field)
  sectors 5-7   384 KiB  0x08020000  primary slot    <- XIP address verify uses
  sectors 8-10  384 KiB  0x08080000  secondary slot  (staged update)
  sector  11    128 KiB  0x080E0000  swap scratch

SRAM 128 KiB @ 0x20000000   _estack = 0x20020000 (LMS/HSS needs ~1.5 KiB)
OTP  512 B   @ 0x1FFF7800   root-key anchor digest + security counter (blockle-rot)
     16 lock bytes @ 0x1FFF7A00  one per 32-byte OTP block
```

Slots begin on 128 KiB sector boundaries so a slot erase never touches a
neighbour. The primary-slot base `0x0802_0000` is the pointer the default
one-shot verify hands to `pqverify`.

---

## Build / check

The integrator builds this as part of the MCUboot image. These targets only
*check* it — they run no cargo and link nothing:

```sh
make -C integration/mcuboot/stm32f4 check         # cross-compile for cortex-m4f
make -C integration/mcuboot/stm32f4 check-host    # host syntax check (no arm gcc)
make -C integration/mcuboot/stm32f4 provision     # also the factory OTP write side
make -C integration/mcuboot apply                 # clone+patch MCUboot, then:
make -C integration/mcuboot/stm32f4 hooks         # compile the platform hooks
```

The standalone translation units depend only on this folder's headers, the
`blockle_rot.h` C ABI, and MCUboot's flash-map-port header subset (reused
read-only from `../test/csupport`). `src/mcuboot_hooks.c` additionally needs the
patched MCUboot checkout, which `make -C integration/mcuboot apply` produces.

**Confirm the MCUboot symbol names.** `boot_nv_security_counter_*` and
`boot_retrieve_public_key_hash` signatures, and the Kconfig option names, move
across MCUboot releases and vendor forks. The shapes here match the pinned
revision in `../Makefile`; check your tree, as [`../../rot/MCUBOOT.md`](../../rot/MCUBOOT.md)
insists.

---

## What this folder makes measurable vs what needs silicon

Following `docs/phase2-stm32f4.md § 5` and the repo's measured-or-says-so rule.

**Measurable under QEMU `netduinoplus2` (once wired up — items left for the
integrator, below):** that the image *links* against the real STM32F405 map and
boots from the `0x0` flash alias; that it verifies the RFC 8554 vectors and
*refuses* a tampered/wrong-key image; flash-section sizes of the linked image;
stack high-water via paint-and-scan (LMS/HSS ~1.5 KiB fits the 128 KiB window
directly); guest-instruction count between markers.

**Needs silicon (QEMU cannot answer):** cycles, wall-clock and energy per
verification (Cortex-M4 pipeline + flash wait states + ART accelerator at up to
168 MHz, none modeled); real OTP lock / write-protect irreversibility and the
anti-rollback counter's one-way behaviour (fuses are not modeled — so the erase/
program/lock sequences here are *correct per RM0090* but their irreversibility
is unverified); glitch resistance of the hardened compare.

`backend_class` is still reported as `BROT_CLASS_OTP` because that is what the
bytes are on the real part; a boot log printing `SOFTWARE_MOCK` on hardware
would be exactly the dishonesty that field exists to prevent.

---

## What this lane does NOT do (left for the integrator / later phases)

* It does not edit `../Makefile`, the root `Cargo.toml`, or any shared manifest.
  The wiring those need is listed in the lane's `manifest_changes_needed`.
* It does not add the `netduinoplus2` bench runner or the STM32F405 linker
  script — those are `crates/boot` / `bench` work items in
  `docs/phase2-stm32f4.md § 6`, and the Rust (`crates/boot`) bring-up, not the
  MCUboot path.
* It does not modify `crates/pqverify` or `crates/pqverify-ffi`.
