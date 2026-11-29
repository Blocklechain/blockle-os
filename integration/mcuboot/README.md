# An LMS signature type for MCUboot

A patch adding hash-based signature verification — LMS and single-level HSS,
RFC 8554, with the parameter sets NIST SP 800-208 approves — to MCUboot's image
validation, backed by [`pqverify`](../../crates/pqverify) through its C ABI.

MCUboot is already shipped by Zephyr, Nordic, NXP and Espressif. A signature
type that lands there reaches silicon that a competing bootloader would not
reach in years, so this directory is integration work and not a product. The
measure of success is "firmware signed on one machine boots on somebody else's
board", and that has **not** happened yet. What has happened is written down
below, with the commands that produced it.

---

## What is here

| Path | What it is |
|---|---|
| [`patches/0001-lms-signature-type.patch`](patches/) | The whole change against MCUboot `e78d550` — the commit after the 2.5.1 release, whose `boot/zephyr/VERSION` reads 2.6.0-dev, dated 2026-11-27. Applies cleanly to a fresh checkout of that revision; `make apply` is the check. |
| [`src/image_lms.c`](src/image_lms.c) | The new MCUboot source file, kept here as the readable copy. Destination `boot/bootutil/src/image_lms.c`. |
| [`imgtool/IMGTOOL.md`](imgtool/IMGTOOL.md) | The wire specification: TLV type, what bytes are signed, key encoding, the exact signature length for every parameter set. |
| [`imgtool/lms.py`](imgtool/lms.py) | The imgtool key class. Destination `scripts/imgtool/keys/lms.py`. |
| [`tools/lms_ref.py`](tools/lms_ref.py) | Reference LMS keygen and signing, for producing test images. **Test use only** — see the file's own warning about stateful signing. |
| [`test/`](test/) | The host harness, the compile matrix, the footprint measurement, and the Kconfig check. |
| [`UPSTREAMING.md`](UPSTREAMING.md) | The rationale, evidence and footprint a maintainer will ask for, and the honest list of what is not yet established. |

## Running it

```sh
make -C integration/mcuboot all
```

That clones MCUboot at the pinned revision, applies the patch, parses the
patched Kconfig, compiles every configuration the Kconfig can select, builds
the host harness, and cross-compiles for Cortex-M to measure the footprint.
Individual targets: `apply`, `kconfig`, `matrix`, `test`, `footprint`,
`images`, `patch-status`.

Needs: a C compiler, Python 3 with `click`/`cryptography`/`intelhex` (imgtool's
own dependencies), a Rust toolchain for `libpqverify.a`. `kconfiglib` and
`arm-none-eabi-gcc` are optional — without them those two steps say so and
print no number.

## How it hooks into MCUboot

```
bootutil_img_validate()                      image_validate.c, patched
  |
  |  walks the TLVs; on IMAGE_TLV_LMS (0x26) reads the signature into
  |  sig_buf, which for this type is static rather than on the stack
  |
  +--> bootutil_verify_img_streamed()        image_lms.c, new
         |                                   (Pure, streamed: the default)
         |
         +--> pqverify_lms_verify_streaming()   or the HSS entry point
                |
                +--> lms_image_read()        a pqv_read_fn over flash_area_read
```

Three configurations, selected in Kconfig:

* **Pure, streamed** (`BOOT_SIGNATURE_TYPE_LMS` + `BOOT_SIGNATURE_TYPE_PURE` +
  `BOOT_SIGNATURE_PURE_STREAMED`, all default). The signature is over
  `header || image || protected TLVs`, and the verifier pulls that region
  through `flash_area_read()` in chunks of the temporary buffer
  `bootutil_img_validate()` already holds for hashing. No buffer is
  proportional to the image, and `flash_device_base()` is never called — so it
  works on external storage and on parts whose slot is not in the address
  space, which MCUboot's existing Pure path cannot serve.
* **Pure, mapped.** Same signature, but the verifier is handed a pointer into
  memory-mapped flash, which is MCUboot's existing arrangement.
* **Not Pure.** The signature is over the image digest, like every other
  MCUboot signature type, and `bootutil_verify_sig()` is the only entry point
  needed.

The reason the streamed path is the default is the one that matters on a small
part: a 1 MB image never has to be addressable or buffered, and the only
kilobyte-scale buffer in the whole arrangement is the one holding the
signature.

## Measured, by running it on this machine

Every figure below came out of a command in this directory. Nothing here is
estimated. Re-run the command rather than trusting the number.

### The signed image validates, and the invalid ones do not

`make test`, which builds MCUboot's own `image_validate.c`, `image_lms.c`,
`bootutil_find_key.c`, `tlv.c` and `fault_injection_hardening.c` with
`-Wall -Wextra -Werror`, links them to the real `libpqverify.a`, and runs
`bootutil_img_validate()` on images produced by the real `imgtool sign`:

```
  ok   harness SHA-256                 matches FIPS 180-4
  ok   valid image                        accepted
  ok   image signed with another key      rejected
  ok   one flipped bit in the payload     rejected (bit flipped at offset 64)
  ok   LMS signature TLV (0x26)          1296 bytes at offset 8309
  ok   flipped bit in the LM-OTS part     rejected (bit flipped at offset 8317)
  ok   flipped bit in the Merkle path     rejected (bit flipped at offset 9597)
  ok   flipped bit in the key hash TLV    rejected (bit flipped at offset 8301)
```

### The image is streamed, not buffered

Same run, counted by the harness's flash port. The signed region is 8,224
bytes (32-byte header + 8,192-byte payload + no protected TLVs):

| `tmp_buf` | reads of the signed region | bytes read from it | largest single read |
|---:|---:|---:|---:|
| 4096 | 3 | 8,224 | 4,096 |
| 32 | 257 | 8,224 | 32 |

Read exactly once in both cases, in chunks bounded by the buffer. The harness
fails the run if either stops being true.

### Every configuration compiles

`make matrix`, `arm-none-eabi-gcc` for Cortex-M33, freestanding, `-Werror`.
Compiling is not running, and only the first row is exercised by `make test`.

```
  ok   Pure, streamed (the Kconfig default)         compiles
  ok   Pure, streamed, swap-using-offset            compiles
  ok   Pure, mapped flash (streamed off)            compiles
  ok   not Pure: signature over the digest          compiles
  ok   not Pure, MCUBOOT_HW_KEY                     compiles
  ok   not Pure, hardware rollback protection       compiles
  ok   Pure, streamed, TLV allow-list               compiles
  ok   Pure, streamed, FIH profile medium           compiles
  ok   Pure, streamed, FIH profile high             compiles
  ok   MCUBOOT_BUILTIN_KEY (must be refused)        refused, as intended
  ok   MCUBOOT_ENC_IMAGES (must be refused)         refused, as intended
```

### MCUboot-side footprint

`make footprint`, `arm-none-eabi-gcc 16.2.0`, `-Os -ffunction-sections
-fdata-sections -ffreestanding`, per object (no link):

| | Cortex-M0+ `.text` | Cortex-M33 `.text` | `.bss` |
|---|---:|---:|---:|
| `image_validate.o`, ed25519 (baseline) | 388 | 372 | 0 |
| `image_validate.o`, LMS | 384 | 344 | 1,456 |
| `image_lms.o` (new) | 554 | 504 | 0 |
| **delta vs baseline** | **+550** | **+476** | **+1,456** |

The `.bss` is the signature buffer, exactly
`CONFIG_BOOT_SIGNATURE_LMS_SIG_MAX_LEN`. The `.text` delta is an upper bound:
it charges LMS for all of `image_lms.o` while crediting ed25519 with nothing
for `image_ed25519.o`, which the measurement cannot compile without a crypto
backend header.

### Verifier library cost

Measured separately, by `make measure` at the repository root, which links and
runs the firmware under QEMU. LMS verify, one level, h=5 w=8:

| target | flash added | stack high-water | guest instructions |
|---|---:|---:|---:|
| `thumbv6m-none-eabi` (Cortex-M0+) | +5,184 B | 1,424 B | 34,151,578 |
| `thumbv7em-none-eabihf` (Cortex-M4F) | +5,140 B | 1,364 B | 19,273,880 |

Those are for the RFC 8554 Test Case 1 message, which is 162 bytes. The
instruction count for a real firmware image is dominated by hashing the image
and is **not measured** — that figure would need a run over an image of the
size in question, and this project does not have one. Cycles and wall-clock
time are not measured either, and cannot be taken from an emulator.

### Kconfig

`make kconfig` parses the patched `boot/zephyr/Kconfig` with kconfiglib 14.1.0
and checks that `BOOT_SIGNATURE_TYPE_LMS` is a member of the
`BOOT_SIGNATURE_TYPE` choice, that `BOOT_SIGNATURE_TYPE_PURE` did not
accidentally become one, and that selecting LMS resolves Pure, the streamed
path, SHA-256 and `sig_max_len = 1456` while deselecting the other signature
types and image encryption.

## Not established

In full in [`UPSTREAMING.md`](UPSTREAMING.md). The short version:

* **No Zephyr build has been run, and no board has booted this.** There is no
  Zephyr tree or SDK on the machine that produced this. The CMake and Kconfig
  changes are reviewed and parsed, not compiled by `west build`.
* **No hardware.** Nothing here was executed on a microcontroller.
* The harness compiles five of MCUboot's sources, not all of them; the swap
  machinery is replaced by one stub, so nothing here says anything about swap,
  revert, or the multi-image paths. `MCUBOOT_SWAP_USING_OFFSET` and the FIH
  profiles compile but are not run.
* Multi-level HSS verifies in the C library but imgtool emits `L == 1` only.
* `MCUBOOT_BUILTIN_KEY` and `MCUBOOT_ENC_IMAGES` are compile-time errors with
  this signature type, for reasons the file explains.

## Licence

The MCUboot-destined files carry `Apache-2.0`, matching the project they are
going to. The rest of this repository is `MIT OR Apache-2.0`.
