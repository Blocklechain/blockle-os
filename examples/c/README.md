# A verified boot, in C, on a Cortex-M0+

This is the worked example: a C bootloader that verifies a signed firmware image
with `libpqverify.a` and decides whether to boot it. It builds and runs on a
development machine, and it cross-compiles and links into a real Cortex-M
firmware image with `arm-none-eabi-gcc`.

```
verify_boot.h / verify_boot.c    the integration — no printf, no malloc, no libc
main_host.c                      host entry point: runs it, prints, exits nonzero on failure
bare/main.c                      target entry point: verifies, reports, stops
bare/startup.c                   reset handler, .data copy, .bss zero, vector table
bare/cortex-m0plus.ld            linker script: 256 KB flash, 32 KB RAM, 4 KB stack
rfc8554_tc1.h                    the RFC 8554 Appendix F Test Case 1 vector, as C arrays
tools/embed-vector.sh            regenerates the above from the vector binaries
Makefile                         every command, one per recipe
```

## Run it

```sh
cd examples/c
make host            # build and run on this machine
make m0              # link a Cortex-M0+ firmware image
make m4              # link a Cortex-M4F firmware image
make qemu            # run the M0+ image under emulation, print the verdict
make qemu-negative   # same with one bit flipped; the run must fail
make qemu-stack      # measure the stack high-water mark on target
make size            # flash and RAM
make symbols         # prove no hosted dependency leaked into the image
make print-commands  # print the exact command lines, fully expanded
```

## The exact cross-compile command line

Two commands. The first produces the archive, the second links a firmware image
against it.

```sh
# 1. The staticlib, for Cortex-M0+ (ARMv6-M).
cargo build --release -p pqverify-ffi --features selftest \
    --target thumbv6m-none-eabi

# 2. Link it into a firmware image. This is the line that matters.
arm-none-eabi-gcc \
    -mcpu=cortex-m0plus -mthumb \
    -std=c11 -Wall -Wextra -Werror -pedantic -Os -g3 \
    -ffreestanding -ffunction-sections -fdata-sections \
    -I../../crates/pqverify-ffi/include -I. \
    -nostdlib -Wl,--gc-sections -Wl,-z,noexecstack \
    -Tbare/cortex-m0plus.ld \
    -Wl,-Map,build/verify_boot_m0.map \
    bare/startup.c bare/main.c verify_boot.c \
    ../../target/thumbv6m-none-eabi/release/libpqverify.a \
    -lgcc \
    -o build/verify_boot_m0.elf
```

For a Cortex-M4F, change the architecture flags and the triple:

```sh
cargo build --release -p pqverify-ffi --target thumbv7em-none-eabihf
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16 \
    ...same flags... \
    ../../target/thumbv7em-none-eabihf/release/libpqverify.a -lgcc \
    -o build/verify_boot_m4.elf
```

The `-mcpu`/`-mthumb`/`-mfloat-abi` flags must match the Rust target triple's
ISA. Linking a `thumbv7em` archive into an M0+ image produces instructions the
part cannot execute, and the linker will not always say so.

### Why each unobvious flag is there

| Flag | Why |
|---|---|
| `-ffreestanding` | there is no hosted environment |
| `-nostdlib` | no crt0, no libc, no default library list. gcc's default spec links `-lc -lg`, which do not exist on an `arm-none-eabi` toolchain with no newlib. More to the point: a verifier that needed a libc would not be usable in a bootloader, so linking without one is the check rather than the workaround. |
| `-lgcc` (last) | the ARM integer helpers (`__aeabi_uidiv` and friends). Must come after the objects that need it. |
| `-ffunction-sections -fdata-sections` + `--gc-sections` | the verifier is small; `libgcc` is not. This is what keeps the unreachable parts out. |
| `-Wl,-Map` | a map file is how you answer "why is this image so big" |
| `-Wl,-z,noexecstack` | silences a linker warning about objects with no `.note.GNU-stack`; meaningless on bare metal but it is noise in a build log |

**No `-lc`, no `-specs=nosys.specs`, no `-lnosys`.** The link is fully
freestanding. `libpqverify.a` carries weak definitions of `memcpy`, `memset` and
`memcmp` (from `compiler_builtins`), and nothing in the verifier calls anything
else. That is checked rather than assumed: `make symbols` fails the build if
`malloc`, `free`, `printf`, `fopen` or `_sbrk` appears in the image. It currently
reports none, and no undefined symbols.

## What `make host` prints

```
BlockleOS verified-boot example
  pqverify ABI                  library 2, header 2
  ML-DSA compiled in            no (LMS only)
  minimum scratch               32 bytes
  self-test                     ok

  vector: RFC 8554 Appendix F Test Case 1 (2-level HSS, 162-byte image)

  official RFC 8554 vector, 64-byte pages         0  ok                         ok
      image read in 3 chunks, 162 bytes total
  same verdict at 11 different page sizes         0  ok                         ok
  one flipped bit in the image                   -3  invalid signature          ok
  one flipped bit in the signature               -3  invalid signature          ok
  wrong trust anchor (root hash altered)         -3  invalid signature          ok
  truncated signature                            -1  malformed encoding         ok
  scratch buffer below the minimum               -5  buffer too small           ok
  scratch buffer at exactly the minimum           0  ok                         ok
  ML-DSA-44 entry point reports its state        -6  scheme not compiled in     ok

PASSED (0 failures)
```

Exit status is 0 only if every case behaved as documented, so this is usable as
a CI step and not only as something to read.

## What `make qemu` prints

```
pqverify on Cortex-M, RFC 8554 Appendix F Test Case 1: ok -- would boot
```

and exits 0. `make qemu-negative` flips one bit in the image and requires the
opposite:

```
pqverify on Cortex-M, RFC 8554 Appendix F Test Case 1: invalid signature -- would NOT boot

ok: the tampered image was rejected, as it must be
```

Both directions matter. A "verifier" whose implementation was `return 0;` would
pass `make qemu`.

### What the QEMU run does and does not prove

`qemu-system-arm -cpu cortex-m3 -machine lm3s6965evb` is the machine QEMU
actually models, and `-cpu cortex-m3` executes the ARMv6-M instruction stream an
M0+ build produces. Its memory map (flash at 0, SRAM at `0x20000000`) matches
the linker script.

It **proves**: the archive links into a complete freestanding ELF; the ARM code
runs; a full two-level HSS verification of the official RFC 8554 vector computes
the correct answer on an ARM target; a one-bit change is rejected.

It **does not prove anything about time or energy**. QEMU does not model the
pipeline, the flash wait states, or the bus. No cycle count, microsecond figure
or joule figure may be taken from it, and none is published anywhere in this
repository. Nothing here has been run on real silicon.

## Measured sizes

Reproduce with `make m0 && make m4 && make size`, then
`arm-none-eabi-size -A build/verify_boot_m0.elf`. `-Os`, `--gc-sections`,
release archive, default features (which include `selftest`). These are whole
*example images* — startup code, the reader, the embedded test vector and the
verifier — not the library's share:

| image | `.vector_table` | `.text` | `.bss` | `.stack` |
|---|---:|---:|---:|---:|
| M0+ (`thumbv6m`) | 64 B | 15,208 B | 92 B | 4,100 B |
| M4F (`thumbv7em`) | 64 B | 14,456 B | 92 B | 4,100 B |

RAM is almost entirely the stack reservation in the linker script; the 92 bytes
of `.bss` are the example's scratch buffer and result block.
**The library itself contributes 0 bytes of `.data` and 0 of `.bss`** — there is
no static state to initialise or zero.

For the **library's own** flash share, isolated as a delta against an otherwise
identical image with the verification removed, read `bench/RESULTS.md`
(`make -C bench measure`). It is measured there, per target and per feature set,
and is deliberately not restated here.

`make qemu-stack` measures the stack high-water mark by painting:
**1,792 bytes** for a complete two-level HSS verification in this build,
including `main`'s frame and the example's reader, excluding the scratch buffer.
That is a measurement of one build, not a bound — a guaranteed worst case needs
static analysis of the call graph, which has not been done. It is also a figure
for *this example*, which is why it is larger than the library-only HSS marks in
`bench/RESULTS.md`; the two are not interchangeable and neither should be quoted
as the other.

## Reading the example as a template

`blockle_verify_boot_image()` in `verify_boot.c` is the whole integration, and
it does three things in order:

1. `pqverify_init()` — agree with the library about the ABI. No initialisation
   is required; this catches a header/archive mismatch at boot instead of
   letting it present as arguments landing in the wrong registers.
2. `pqverify_lms_signature_len()` — check the signature length against the key
   *before* reading the image. LMS signatures have exactly one valid length per
   key, so a truncated or padded download is rejected on a length comparison,
   without hashing the image at all. (How long that saves is a timing question
   and no timing figure exists for any part &mdash; see the QEMU caveat above.)
3. `pqverify_hss_verify_streaming()` — verify, with the image arriving through
   the caller's reader and the caller's buffer.

Three things the example deliberately does **not** do, because a
plausible-looking generic version would be the wrong thing to copy:

* **It does not jump to the application.** Handover is part-specific — vector
  table relocation, stack pointer transfer, MPU and clock state — and getting it
  wrong is its own class of bug.
* **It does not put the trust anchor anywhere real.** `RFC8554_TC1_PUBLIC_KEY`
  is a `const` array in flash for demonstration. On hardware the public key
  belongs in OTP, a locked flash sector, or boot ROM. A verified boot whose
  public key sits in the same rewritable flash as the image verifies nothing: an
  attacker who can replace the firmware can replace the key next to it.
* **It does not implement anti-rollback.** LMS gives you authenticity, not
  freshness. A correctly signed *old* image with a known vulnerability still
  verifies. Version counters in OTP are a separate mechanism and a separate
  decision.

## The vector

`rfc8554_tc1.h` holds the RFC 8554 Appendix F Test Case 1 public key, message
and signature as C arrays, because a bare-metal example has no filesystem to
load them from. Using the official vector rather than a locally generated one
means the example demonstrates a verification whose expected answer comes from
the standard — and it is why this example needs no signing tool to run, which is
convenient given that this project has no signing code at all.

Regenerate with `make vector`. The source of truth is
`crates/pqverify-ffi/testdata/`, whose README records each file's SHA-256 and
how it was extracted from the RFC.

## Toolchain used

| | |
|---|---|
| `arm-none-eabi-gcc` | 16.2.0 (Homebrew, no newlib — hence `-nostdlib`) |
| `arm-none-eabi-binutils` | 2.47 |
| `qemu-system-arm` | 11.1.3 (Homebrew) |
| rustc / cargo | 1.98.1, pinned by `rust-toolchain.toml` |
| host compiler | Apple clang, via `cc` |
