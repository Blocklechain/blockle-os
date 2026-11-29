# pqverify-ffi — post-quantum signature verification, callable from C

The embedded industry is C and is going to stay C. If using this verifier
required a Rust toolchain, it would be unavailable to most of the firmware that
needs it. So the deliverable here is an archive and a header:

```
crates/pqverify-ffi/include/pqverify.h      the header, generated and checked in
target/<triple>/release/libpqverify.a       the archive
```

Nothing else. No Rust toolchain to consume it, no build script, no generated
sources, no `pkg-config`, no CMake package. `#include "pqverify.h"`, link
`libpqverify.a`, call a function, read an `int`.

| | |
|---|---|
| Schemes | LMS and HSS (RFC 8554, NIST SP 800-208); ML-DSA-44 (FIPS 204) behind a feature |
| ML-DSA source | the `fips204` crate. This project does not implement ML-DSA. |
| Direction | verification only. No key generation, no signing, not now and not later. |
| Allocation | none |
| Static state | none. `.data` and `.bss` contributions are both zero. |
| Targets built | `thumbv6m-none-eabi`, `thumbv7em-none-eabihf`, `x86_64-unknown-none`, host |
| ABI version | 2 |

---

## The API

Fifteen functions. Every one returns `0` (`PQV_OK`) on success and a negative
`pqv_status` on failure.

### Handshake

```c
uint32_t    pqverify_abi_version(void);
int         pqverify_init(const pqv_init_params *params);   /* NULL = defaults */
int         pqverify_has_mldsa(void);
int         pqverify_selftest(void);
size_t      pqverify_stream_scratch_min(void);
const char *pqverify_strerror(int code);
```

`pqverify_init` is a version handshake, not an initialisation. The library holds
no state, so there is nothing to set up and every other function works without
it. It exists so that a header/archive mismatch is a clean `PQV_ABI_MISMATCH` at
boot rather than a garbled argument list at the first verification — which is a
failure mode that can produce a verifier reading the signature pointer as a
length.

### Verify, message already in memory

```c
int pqverify_lms_verify (const uint8_t *pk, size_t pk_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len);
int pqverify_hss_verify (/* same shape */);
int pqverify_mldsa44_verify (/* same shape */);
int pqverify_mldsa44_verify_ctx (/* same, plus const uint8_t *ctx, size_t ctx_len */);
```

### Verify, message streamed through the caller's buffer

```c
int pqverify_hss_verify_streaming(const uint8_t *pk, size_t pk_len,
                                  int (*read)(void *ctx, uint8_t *dst,
                                              size_t dst_cap, size_t *out_len),
                                  void *ctx,
                                  uint8_t *scratch, size_t scratch_len,
                                  const uint8_t *sig, size_t sig_len);
int pqverify_lms_verify_streaming(/* same shape */);
```

### Sizes, before you have the data

```c
int pqverify_lms_public_key_len(const uint8_t *bytes, size_t len, size_t *out);
int pqverify_lms_signature_len (const uint8_t *pk, size_t pk_len, size_t *out);
int pqverify_hss_levels        (const uint8_t *pk, size_t pk_len, uint32_t *out);
```

`pqverify_lms_signature_len` is worth calling. An LMS signature has exactly one
valid length under a given key, so a truncated or padded download can be
rejected on a length comparison, without hashing the image at all. No timing
figure is attached to that, here or anywhere else in this repository, because
none has been measured on a part.

### Status codes

| Code | Name | Means |
|---:|---|---|
| 0 | `PQV_OK` | valid. The only value that means proceed. |
| -1 | `PQV_BAD_ENCODING` | malformed input; nothing cryptographic was attempted |
| -2 | `PQV_UNSUPPORTED_PARAMETER_SET` | a valid typecode this build does not implement |
| -3 | `PQV_INVALID_SIGNATURE` | not valid. Reject the image. |
| -4 | `PQV_LEVEL_MISMATCH` | HSS key and signature disagree on depth |
| -5 | `PQV_BUFFER_TOO_SMALL` | a caller buffer, including a scratch below the minimum |
| -6 | `PQV_NOT_COMPILED_IN` | the scheme is absent from this build |
| -7 | `PQV_NULL_POINTER` | NULL with a non-zero length, or a NULL out-parameter |
| -8 | `PQV_ABI_MISMATCH` | header and archive disagree, or an unknown init flag |
| -9 | `PQV_READER_FAILED` | the read callback failed. An I/O error, not a verdict. |
| -10 | `PQV_INTERNAL` | an invariant broke. Should never be seen. |

Codes are append-only: a number, once assigned, keeps its meaning across ABI
versions, because field devices report these and the people reading the reports
keep old notes. The magnitudes 1..6 match `pqverify::Error::code()`.

Branch only on `== PQV_OK`. Log the specific code — "invalid signature" and
"the flash read failed" send a field engineer to completely different places —
but a bootloader that proceeds on anything other than `PQV_OK` has no verified
boot.

---

## The scratch-buffer interface

The one-shot entry points need no scratch. They take a message that is already
addressable and the verifier holds a couple of SHA-256 states on the stack.

The streaming entry points are the ones real firmware wants, and they are where
the caller supplies the memory. The reader has the shape of a flash driver:

```c
int read(void *context, uint8_t *dst, size_t dst_cap, size_t *out_len);
```

Write up to `dst_cap` bytes into `dst`, store the count in `*out_len`, return 0
to continue. `*out_len == 0` is end of message. A short but non-zero chunk is a
short chunk and reading continues, which is what lets a driver stop at page
boundaries. Any non-zero return aborts with `PQV_READER_FAILED`; the value is
not interpreted, so a negative errno is fine.

Two decisions here are worth their reasons:

**The reader fills a buffer rather than returning a pointer.** The obvious
callback shape is "give me a pointer to the next chunk", and it is
unimplementable on the hardware this targets. A firmware image in SPI NOR flash
has no address in the CPU's space; the driver's only operation is
`read(address, destination, length)`. A pointer-returning reader would have to
allocate the destination (the allocation this project does not do) or point into
a static buffer (the global state this project does not have).

**The buffer is the caller's.** Minimum `PQV_STREAM_SCRATCH_MIN` (32 bytes), no
alignment requirement, any size at or above the minimum gives the same answer.
On a part with 8 KB of SRAM, 64 bytes may be the right number, and the library
is not in a position to know that. A 32-byte buffer is slower than a 4 KB one
because the reader is called 128 times more often; it is not less correct.

**Reader failure outranks the cryptographic verdict.** If the flash read breaks
part-way, the verifier hashed a truncated image and concluded "invalid
signature" — which would send someone hunting a tampered image instead of a
failing flash part. `PQV_READER_FAILED` is reported instead.

The ML-DSA entry points take no scratch, deliberately. `fips204`'s
`try_from_bytes` takes the public key by value as a `[u8; 1312]`, so the working
memory lives in a dependency's stack frame and is not this API's to hand out. An
ignored `void *scratch` parameter would be worse than the asymmetry.

---

## No panic reaches C

A Rust panic unwinding into a C frame is undefined behaviour. Four independent
mechanisms stop it:

1. **The core cannot panic.** `pqverify` denies `clippy::unwrap_used`,
   `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`,
   `unreachable`, `todo` and `unimplemented` *as errors*. A panicking construct
   in the LMS/HSS path is a build failure, not a review comment. Every fallible
   step returns `Result`, and this crate turns that into a status code.
2. **The profile aborts.** The workspace sets `panic = "abort"` for `release`
   and `dev`, and the three bare-metal targets are abort-by-default anyway. A
   `compile_error!` in `src/lib.rs` fails the build if a bare-metal target is
   ever compiled without it, so this is enforced and not merely configured.
3. **`extern "C"` aborts on unwind.** Since Rust 1.71 a panic reaching an
   `extern "C"` boundary aborts rather than continuing into the caller. Even
   with `panic = "unwind"` the result is a defined abort, not UB.
4. **Hosted builds also catch.** On a hosted target each entry point runs inside
   `catch_unwind` and reports `PQV_INTERNAL`. This is a diagnostic aid, not the
   mechanism: under `panic = "abort"` it catches nothing. It earns its place in
   `cargo test`, where cargo forces `unwind` and a dependency bug should surface
   as a failed assertion rather than a dead harness.

### The one honest gap

The ML-DSA path calls into `fips204`, a third-party crate that is **not** built
under the lints in (1). Lengths are checked in `pqverify::mldsa` before the
call, which is where a length-driven panic would come from, but this project
cannot assert the absence of panicking paths in code it did not write. Under
`panic = "abort"` the consequence would be a clean abort rather than undefined
behaviour — on a bootloader, a reset.

The LMS/HSS path, which is the one intended for microcontrollers, has no such
dependency: `sha2` with `default-features = false` is the only crate beneath it.
If you need a verifier whose no-panic property holds end to end today, use LMS
and build without the `mldsa` feature. That is the default.

---

## Measured numbers

Only figures that a command in this repository reproduces appear here. Where a
figure is not measured, it says so.

### Flash

**Read `bench/RESULTS.md`** (`make -C bench measure`). It reports the library's
own flash share — `.text` and `.rodata` as a delta against an otherwise
identical image with the verification removed — for each of
`thumbv6m-none-eabi`, `thumbv7em-none-eabihf` and `x86_64-unknown-none`, and for
each feature set. That is the measurement, it is regenerated from source, and it
is not restated here, because a second copy of a number is how one copy goes
stale.

An earlier version of this section carried a three-row table attributing the
library's flash share to "linking three minimal images and differencing them".
Those probe images are not checked into this repository and no make target
builds them, so a reader could not re-derive the figures and neither could we.
The table has been removed rather than left standing on an unavailable method.

`.data` and `.bss` contributions from the library are **0 bytes** in every
configuration measured — that one is a property of the code, since the crate has
no static mutable state to initialise or zero, and it is visible in the
`arm-none-eabi-size -A` output of the C example.

For whole-image sizes of the C example (startup, reader, embedded vector,
verifier), see [`examples/c/README.md`](../../examples/c/README.md), which quotes
the exact `size` invocation.

### Stack

**1,792 bytes**, measured by stack painting on an emulated Cortex-M
(`make qemu-stack` in `examples/c`): fill the unused stack with a pattern before
`main`, verify the two-level HSS vector, then find the deepest word that
changed. This is the figure for the *whole C example image*, not for the library
alone; the library-only HSS marks are in `bench/RESULTS.md` and are smaller.

What that figure includes: `main`'s frame, the example's reader state, the
entire HSS verification of a two-level key, and SHA-256. What it excludes: the
caller's scratch buffer, which is separate and was 64 bytes in that build.

What it is **not**: a bound. It is one measurement of one build (`-Os`,
`thumbv6m`, these chunk sizes), it would read low if the pattern happened to
appear in a stack slot, and a different optimisation level will move it. A
guaranteed worst case needs static analysis of the call graph, which has not
been done.

### Not measured

* **Cycles, time, energy.** Nothing in this project has been run on real
  silicon. QEMU's `lm3s6965evb` does not model the pipeline, flash wait states,
  or the bus, so no timing figure may be taken from it, and none is published.
* **ML-DSA footprint and stack, except for one figure.** `bench/RESULTS.md` has
  a measured stack high-water mark and flash delta for **ML-DSA-44 on
  `thumbv7em-none-eabihf`** only. There is no measured figure for ML-DSA-44 on
  the other two targets, and none at all for ML-DSA-65 or ML-DSA-87 anywhere.
  The key and signature sizes quoted in the module docs are from FIPS 204
  Table 1, not from a measurement.
* **Per-function attribution of the flash cost.** The M4F and M0+ images link
  and their whole-image sizes are in `examples/c/README.md`, but no breakdown of
  which function contributes which bytes has been measured.

---

## What was verified, and how

| Claim | Evidence |
|---|---|
| The RFC 8554 Appendix F vectors pass | `crates/pqverify/tests/rfc8554.rs` (the core crate's suite, both test cases) |
| ...through the C ABI | `src/tests.rs`, 29 tests; and `tests/abi_smoke.c`, compiled and run as C |
| ...on an ARM Cortex-M target | `examples/c`: `make qemu` runs the linked `thumbv6m` image under emulation and prints `ok -- would boot` |
| A tampered image is rejected on target | `make qemu-negative` flips one bit and requires the run to fail |
| The header matches the Rust source | generated by cbindgen; `tools/check-header.sh` fails if the checked-in copy drifts |
| The header compiles standalone | `tools/gen-header.sh` compiles it as C11 and C++17 with `-Wall -Wextra -Werror -pedantic` |
| The archive links freestanding | `examples/c`: `-nostdlib`, no libc; `make symbols` fails if `malloc`, `printf`, `fopen`, `free` or `_sbrk` appear in the image |
| No chunk is retained past the next read | `poisoning_the_buffer_between_chunks_changes_nothing` in `src/tests.rs` — see "Known rough edges" |
| No panicking construct in the verifier | `cargo clippy -p pqverify --all-features --all-targets -- -D warnings` |

---

## Building

```sh
# host, for development and the C smoke test
cargo build -p pqverify-ffi

# the three bare-metal targets
cargo build --release -p pqverify-ffi --target thumbv6m-none-eabi      # Cortex-M0+
cargo build --release -p pqverify-ffi --target thumbv7em-none-eabihf   # Cortex-M4F
cargo build --release -p pqverify-ffi --target x86_64-unknown-none     # kernel

# with ML-DSA (expected for the kernel target, not for small MCUs)
cargo build --release -p pqverify-ffi --features mldsa --target x86_64-unknown-none

# with the power-on known-answer self-test (+2,866 B .rodata)
cargo build --release -p pqverify-ffi --features selftest --target thumbv6m-none-eabi
```

`warning: dropping unsupported crate type cdylib` on the bare-metal targets is
expected and correct: a freestanding target has no dynamic linker, so cargo
emits only the `staticlib`, which is the artifact firmware links.

Build firmware from `--release`. That is where `panic = "abort"` and `lto` are
set.

### The header

```sh
crates/pqverify-ffi/tools/gen-header.sh     # regenerate (needs cbindgen)
crates/pqverify-ffi/tools/check-header.sh   # fail if the checked-in copy drifted
```

`check-header.sh` skips with a message rather than failing when cbindgen is
absent, so a C-only contributor is not blocked by a tool they do not need. The
job that gates merges should install it:
`cargo install cbindgen --locked`.

---

## Integration notes

Groundwork for Phase 2. Neither of the following is implemented here; both are
written down so the shape is settled before anyone starts.

### Zephyr

Zephyr consumes out-of-tree code as *modules*: a directory with a
`zephyr/module.yml` that the build system discovers via `ZEPHYR_EXTRA_MODULES`
or a west manifest. The natural shape for this crate:

```yaml
# <repo>/zephyr/module.yml
name: pqverify
build:
  cmake: zephyr
  kconfig: zephyr/Kconfig
  settings:
    board_root: .
```

```kconfig
# <repo>/zephyr/Kconfig
config PQVERIFY
	bool "Post-quantum signature verification (LMS/HSS, RFC 8554)"
	help
	  Verify-only LMS/HSS and optionally ML-DSA-44. No heap, no static
	  state. For the flash and stack cost on your core, read
	  bench/RESULTS.md: it is measured per target as a delta against an
	  otherwise identical image with the verification removed, and it is
	  not restated here so that there is only one copy of each number.

config PQVERIFY_MLDSA
	bool "Also compile in ML-DSA-44 (FIPS 204)"
	depends on PQVERIFY
	help
	  Needs a 1312-byte public key and a 2420-byte signature (FIPS 204),
	  and far more stack than the LMS path: read the measured ML-DSA-44
	  high-water mark in bench/RESULTS.md before enabling this. It is
	  larger than the total RAM of many Cortex-M parts. There is no
	  measured figure for Cortex-M0+ at all, and none is extrapolated.

config PQVERIFY_SELFTEST
	bool "Power-on known-answer self-test"
	depends on PQVERIFY
	help
	  Compiles in the RFC 8554 Appendix F Test Case 1 vector (2866 bytes of
	  .rodata) and exposes pqverify_selftest().
```

```cmake
# <repo>/zephyr/CMakeLists.txt
if(CONFIG_PQVERIFY)
  zephyr_include_directories(${CMAKE_CURRENT_LIST_DIR}/../crates/pqverify-ffi/include)
  # The archive is produced by cargo, not by CMake. Two workable approaches:
  #   1. Vendor prebuilt libpqverify.a per target triple and import it. Keeps
  #      Rust out of the application developer's toolchain entirely, which is
  #      the point of this crate.
  #   2. An ExternalProject/add_custom_command that invokes cargo with the
  #      triple derived from CONFIG_CPU_CORTEX_M0PLUS and friends.
  # (1) is the right default for a product; (2) for this repo's own CI.
  zephyr_link_libraries(${PQVERIFY_STATIC_LIB})
endif()
```

The one decision that matters and is not yet made: whether the shipped module
vendors prebuilt archives per triple or requires cargo. Vendoring is more in
keeping with the goal of this crate — a Zephyr application developer should not
need a Rust toolchain — and costs a release process that builds and signs the
archives.

### PSA Crypto API

The PSA Crypto API is how a lot of embedded code expects to reach a crypto
primitive, so a thin PSA-shaped wrapper over this ABI is worth having. The
mapping, for the subset that is implementable:

| PSA | This library |
|---|---|
| `psa_verify_message(key, alg, input, input_len, sig, sig_len)` | `pqverify_hss_verify` / `pqverify_lms_verify` / `pqverify_mldsa44_verify` |
| `psa_crypto_init()` | `pqverify_init()` — though no initialisation is required |
| `psa_key_attributes_t` key type | the parameter set, read from the key's own typecodes |
| `PSA_SUCCESS` | `PQV_OK` |
| `PSA_ERROR_INVALID_SIGNATURE` | `PQV_INVALID_SIGNATURE` |
| `PSA_ERROR_INVALID_ARGUMENT` | `PQV_BAD_ENCODING`, `PQV_NULL_POINTER` |
| `PSA_ERROR_NOT_SUPPORTED` | `PQV_UNSUPPORTED_PARAMETER_SET`, `PQV_NOT_COMPILED_IN` |
| `PSA_ERROR_BUFFER_TOO_SMALL` | `PQV_BUFFER_TOO_SMALL` |
| `PSA_ERROR_STORAGE_FAILURE` | `PQV_READER_FAILED` |
| `PSA_ERROR_CORRUPTION_DETECTED` | `PQV_INTERNAL` |

Four things a PSA wrapper has to confront, all of them structural:

1. **`psa_verify_hash` is wrong for LMS and must not be offered.** PSA's
   hash-then-verify split assumes the signature scheme consumes a plain message
   digest. LMS does not: the digest it verifies against is
   `H(I || u32(q) || u16(D_MESG) || C || message)`, keyed by the key identifier
   `I`, the leaf index `q` and the per-signature randomiser `C`, all of which
   come out of the signature being checked. There is no hash a caller could
   compute in advance. Only `psa_verify_message` is implementable, and a
   wrapper that exposed `psa_verify_hash` for LMS would be wrong rather than
   merely limited.

2. **PSA has no multi-part verify.** PSA offers multi-part operations for hash,
   MAC, cipher and AEAD, but sign/verify are single-part. The streaming entry
   point here therefore has no PSA equivalent, and it is the entry point that
   makes a megabyte image verifiable on a part with 8 KB of RAM. A PSA wrapper
   should be an addition for code that wants the familiar interface, never a
   replacement.

3. **Algorithm identifiers are not asserted here.** PSA's PQC algorithm
   identifiers (LMS, ML-DSA, SLH-DSA) are not in PSA Certified Crypto API 1.3;
   they live in draft extension material that is still moving. Take the numeric
   values from whatever version of the specification you are targeting. This
   document deliberately does not print numbers it cannot stand behind, which is
   also why the table above names PSA *status codes* rather than algorithm
   constants.

4. **Key handles versus key bytes.** PSA keys live in a key store behind
   `psa_key_id_t`; this ABI takes raw bytes. A wrapper holds the public key in
   the store and passes the bytes down, which is straightforward — but note
   that for verified boot the trust anchor should be in OTP or a locked flash
   sector, and a PSA key store in rewritable storage is not that.

The right form for this is a PSA Crypto *transparent driver*, whose
`..._verify_message` entry point calls straight into these functions. That keeps
PSA's key management and this library's verification separate, which is the
division that actually holds.

---

## Known rough edges

**The chunk-retention invariant is cross-crate.** `ChunkSource` in `src/stream.rs`
implements `Iterator<Item = &'a [u8]>` over the caller's scratch buffer, and
each `next()` overwrites that buffer before handing out a slice of it. That is
sound only because the consumer absorbs each chunk into a SHA-256 state and
drops the reference before asking for the next one — which `pqverify` does, in
exactly one place (`lms/lmots.rs`, RFC 8554 Algorithm 4b step 3), but which the
type system does not enforce across the crate boundary.

It is checked empirically: `poisoning_the_buffer_between_chunks_changes_nothing`
has the reader scribble `0xA5` over the previous chunk before producing the next
one, at chunk sizes from 1 to 64 bytes. A retained reference would hash the
poison and the official vector would stop verifying. It verifies.

The proper fix belongs in the core, not here: a lending-iterator parameter
(`&mut dyn FnMut(&mut dyn FnMut(&[u8]))`, or a `LendingIterator` once one is
settled) would make the single-live-chunk rule a type-level fact. That is a
change to a crate this one does not own, so it is recorded rather than worked
around.

**ML-DSA-65 and ML-DSA-87 are not exposed.** `fips204` supports both behind its
own features. Adding them is a few lines plus their constants; nothing needs
them yet, and unlike ML-DSA-44 they are not what the Blockle chain signs with.

**`w = 1` and `w = 2`, and tree heights 15/20/25, have no official vectors.**
RFC 8554 Appendix F does not provide them, so they are implemented and
parameter-checked but not vector-verified. That gap is real and is the core
crate's to close if it ever can be.

---

## Licence

MIT OR Apache-2.0. The RFC 8554 test vectors in `testdata/` are from the RFC
itself; see `testdata/README.md`.
