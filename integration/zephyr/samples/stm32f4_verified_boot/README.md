# STM32F4 verified boot with pqverify

A verified-boot flow for the STM32F405 (Cortex-M4F), built on the `pqverify`
Zephyr module. It anchors a trust root and then decides, through the same
LMS/HSS verifier a production boot stub would call, whether to boot the image in
the slot — the decision verified boot exists to make.

This is the Zephyr counterpart to the bare-metal Phase-2 plan in
[`docs/phase2-stm32f4.md`](../../../../docs/phase2-stm32f4.md). Where that plan
targets a hand-written linker script and `crates/boot`, this sample reaches the
same STM32F405 through Zephyr's board support, so the verifier runs on the real
flash/SRAM map without this repository owning a board port.

---

## What has and has not been run

Stated first because it is the part most easily overstated.

**Not run.** There is no Zephyr tree, no `west` and no Zephyr SDK on the machine
this was written on, and this repository has no CI. So:

* **No `west build` has been executed for this sample**, on `netduino2` or any
  other board. The CMake, Kconfig and source are written to the Zephyr module
  interface and have not been exercised by a Zephyr build.
* **Nothing has run on QEMU or on hardware.** The `netduinoplus2`/STM32F405
  flash and SRAM constants the plan relies on are the datasheet's and QEMU's;
  until an image boots on the machine, "confirm on first boot" stands, per the
  repository's measured-or-says-so rule.
* The C has been checked for syntax against the real `pqverify.h` API, and the
  verifier it calls and the vector it uses are the ones the library's own suite
  exercises. "A signed image boots on the STM32F405 map" is not yet a figure a
  run has produced; the first `west build -t run` on a machine with an SDK is
  what would produce it.

The honest summary: the verifier and the vector are tested elsewhere in this
repository; this integration is written and unexercised.

---

## Run it

```sh
BLOCKLE_OS=/path/to/blockle-os

# STM32F405 under QEMU — no hardware.
west build -b netduino2 \
    "$BLOCKLE_OS/integration/zephyr/samples/stm32f4_verified_boot" \
    -- -DZEPHYR_EXTRA_MODULES="$BLOCKLE_OS/integration/zephyr"
west build -t run

# A real STM32F4 board.
west build -p always -b nucleo_f429zi \
    "$BLOCKLE_OS/integration/zephyr/samples/stm32f4_verified_boot" \
    -- -DZEPHYR_EXTRA_MODULES="$BLOCKLE_OS/integration/zephyr"
west flash
```

`netduino2` is Zephyr's STM32F405RG board; its SoC is the STM32F405 the Phase-2
plan targets, and it is the integration platform in `sample.yaml`. Whether a
given Zephyr version runs `netduino2` under QEMU or only builds for it depends on
that version's board support — confirm against your tree. The bare-metal plan
drives QEMU's `netduinoplus2` machine directly (see the plan doc); this sample
goes through Zephyr instead.

Requirements: `cargo` on `PATH` and `rustup target add thumbv7em-none-eabihf`
(the module builds the verifier archive at configure time), or
`CONFIG_PQVERIFY_PREBUILT` to link an archive built elsewhere. See
[`../../README.md`](../../README.md).

---

## What it does

Nine cases, in `src/main.c`. The image, signature and trust key are RFC 8554
Appendix F Test Case 1, generated into `.inc` files at build time from
`crates/pqverify-ffi/testdata` — no copy of a test vector lives in this sample.

1. **Power-on self-test** — the known-answer test, as a stub runs at reset.
2. **Trust-root anchor check** — the in-flash key blob matches its anchor.
3. **Authorize good image, XIP one-shot** — the default path: internal flash is
   memory-mapped, so the slot is a `const uint8_t *` and the verifier reads it in
   place. Prints `BOOT`.
4. **Authorize via `slot_ptr(base + offset)`** — the production-shape pointer,
   derived from the flash base and the payload's offset in flash, is the same
   pointer and gives the same verdict. On silicon the offset is the
   fixed-partition at `0x08020000`; here it is wherever the linker placed the
   `const`.
5. **Authorize good image, flash streaming** — the same bytes read back once out
   of the flash device through the module's flash reader, to show the streaming
   path agrees with the one-shot. This is the entry point an external-QSPI/SD
   slot would use. Skipped with a printed note on a board exposing no flash
   device.
6. **Refuse tampered image** — one flipped bit in the payload →
   `PQV_INVALID_SIGNATURE`. Prints `DENY`.
7. **Refuse wrong signing key** — a key the device does not accept →
   `PQV_INVALID_SIGNATURE`.
8. **Refuse swapped key blob** — the key in the write-protected sector differs
   from the one anchored off-chip → `PQVERIFY_STM32F4_ROOT_MISMATCH`, a distinct
   code so a field report reads "wrong key provisioned", not "possible
   tampering". No cryptography runs.
9. **Failing reader is I/O, not a verdict** → `PQV_READER_FAILED`, which takes
   precedence over the crypto result so a dead flash part is never read as an
   attack.

The sample prints `PASSED` only if every case — the five refusals included —
behaved as documented.

---

## The trust root, honestly

The header the sample uses
([`include/pqverify/stm32f4_boot.h`](../../include/pqverify/stm32f4_boot.h))
compares the full 60-byte HSS public key against an expected copy. On a real
part the anchor is instead the key's **SHA-256 digest in OTP at `0x1FFF7800`**,
and the compare is the fault-hardened one in `pqverify::fi` / `integration/rot`,
with anti-rollback keyed to the thermometer-coded security counter in the same
OTP layout. QEMU models neither OTP irreversibility nor glitch injection, so the
hardened compare, the fuse semantics and any glitch resistance are silicon-only
concerns this sample does not and cannot demonstrate. The two-pass compare in
the header is a reference shape, not a glitch-resistant implementation.

The Rust boot path has a guarantee C cannot express: `blockle_boot::authorize()`
returns a `#[must_use]` `Authorization` whose permissive variant is
unconstructible except by a verification that returned `Ok`, so a flow that
forgets to check it does not compile. In C, `pqverify_stm32f4_may_boot()` is the
hand-applied discipline that stands in for it — one place, so the `== PQV_OK`
that gates the boot is written once and is never a stray comparison that reads
as a bug.

---

## Licence

`MIT OR Apache-2.0`, as the rest of the repository.
