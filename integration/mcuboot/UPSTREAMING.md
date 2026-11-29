# Upstreaming note: an LMS signature type for MCUboot

Written for the people who will review it. MCUboot maintainers are right to be
conservative about the boot path — a mistake there bricks fleets — so this is
the case, the evidence, the cost, and the list of things that are not yet
established, in that order.

---

## 1. Why a hash-based signature type belongs in MCUboot

MCUboot today offers RSA, ECDSA P-256/P-384 and ed25519. All four rest on a
problem that Shor's algorithm solves. That is not an argument for panic: there
is no quantum computer that can run it at these sizes, and there may never be
one. It is an argument about *when the decision is made*.

A microcontroller's root of trust is set at manufacture and is frequently
immutable afterwards — OTP, a locked boot ROM, a protected sector. The device
is then in service for ten to twenty years in metering, automotive, medical and
industrial roles. A part being designed today is choosing, now, which signature
algorithm its verification path will support for its whole life. If that choice
has to be revisited, revisiting it means a hardware revision and a recall, not
a firmware update.

Hash-based signatures are the one post-quantum family that is ready for this
decision:

* **LMS is standardised and approved.** RFC 8554 (2019), and NIST SP 800-208
  (2020) approves LMS and HSS for use. It is not a candidate.
* **Verification needs only SHA-256.** No new primitive, no big-integer
  arithmetic, no constant-time field code, no curve. MCUboot already has
  SHA-256 on every port.
* **Its security assumption is the one already being trusted.** Breaking LMS
  means breaking SHA-256's preimage or collision resistance — the same function
  MCUboot already relies on for the image digest and the key hash. Nothing new
  is being assumed.
* **The cost is paid in signature size, which is the cheapest currency here.**
  A signature is kilobytes rather than tens of bytes, and it sits in flash
  next to a firmware image that is hundreds of kilobytes. It is not paid in
  RAM, not in code size beyond ~5 KB, and not in a new dependency.

ML-DSA (FIPS 204) is the other obvious candidate and is deliberately *not*
proposed here: a 1,312-byte public key, a 2,420-byte signature and several
kilobytes of working stack do not fit the parts MCUboot exists to serve. The
same verifier library can do ML-DSA, behind an off-by-default feature; this
patch does not expose it.

### The honest counter-argument, stated

LMS is **stateful**. A one-time key may sign exactly once, and reuse is
catastrophic. That is a real and serious operational burden — but it falls
entirely on the signing infrastructure, which is not MCUboot. Nothing in
MCUboot signs, and the verifier library this patch calls has no signing entry
point at all. The burden is documented at length in
[`imgtool/IMGTOOL.md` §5](imgtool/IMGTOOL.md), and `imgtool keygen -t lms-*`
prints a warning saying so.

A reviewer could reasonably hold that imgtool should not be able to sign with
LMS at all, and that the test signer belongs outside the tree. That position is
defensible and the patch is easy to split along that line — see §7.

## 2. What the patch does

Four pieces. The first is small on purpose.

### 2.1 `image_validate.c` — 38 lines added, 3 removed

* `MCUBOOT_SIGN_LMS` joins the "only one signature type" check.
* A new `EXPECTED_SIG_TLV` arm: `IMAGE_TLV_LMS`, `SIG_BUF_SIZE` from
  `MCUBOOT_SIGN_LMS_SIG_MAX_LEN`, and `EXPECTED_SIG_LEN(x)` as a bound rather
  than an equality — an LMS signature has exactly one valid length, but that
  length is a function of the parameter set named inside the public key, so it
  is not a compile-time constant. The exact comparison happens in
  `image_lms.c` against the key, before any hashing.
* A new `SIG_BUF_STATIC` macro, set only by the LMS arm, which makes `sig_buf`
  a function-scope `static`. A 1,456-byte stack frame in the boot path is not
  something to add quietly; in `.bss` it is visible in the map file and does
  not interact with the stack guard.
* `IMAGE_TLV_LMS` added to `allowed_unprot_tlvs[]`.
* In the Pure branch, a `#elif defined(MCUBOOT_SIGN_PURE_STREAMED)` arm calling
  `bootutil_verify_img_streamed(state, hdr, fap, tmp_buf, tmp_buf_sz, ...)`.
  The existing mapped-flash arm is untouched.
* One cleanup: `hash_buf`, `hash` and `image_hash_valid` move inside the
  `#if defined(EXPECTED_HASH_TLV) && !defined(MCUBOOT_SIGN_PURE)` guard.
  `hash_buf` was outside it and is unused in any Pure configuration, which is
  a `-Wunused-variable` error under `-Werror` today — reachable from upstream
  with ed25519 + `BOOT_SIGNATURE_TYPE_PURE`, not only from this patch.

### 2.2 `bootutil_verify_img_streamed()` — a new backend hook

```c
fih_ret bootutil_verify_img_streamed(struct boot_loader_state *state,
                                     const struct image_header *hdr,
                                     const struct flash_area *fap,
                                     uint8_t *scratch, uint32_t scratch_len,
                                     uint8_t *sig, size_t slen,
                                     uint8_t key_id);
```

Declared in `bootutil_priv.h` under
`MCUBOOT_SIGN_PURE && MCUBOOT_SIGN_PURE_STREAMED`. It verifies a Pure
signature without the image being addressable in memory, by reading the signed
region through `flash_area_read()` in `scratch_len`-sized pieces. `scratch` is
`bootutil_img_validate()`'s existing `tmp_buf`, so the streamed path adds no
RAM beyond the signature buffer.

This is not LMS-specific. Any backend whose verifier can consume a message
incrementally can provide it, and the option is worth having independently:
MCUboot's current Pure verification requires `flash_device_base()` to succeed,
which rules out external storage and any part whose image slot is not in the
address space. `MCUBOOT_SIGN_PURE_STREAMED` lifts that restriction for
backends that can.

### 2.3 `image_lms.c` — the backend, 411 lines including comments

Routes to the verifier's C ABI. Of note to a reviewer:

* **Key handling has no ASN.1.** The embedded key is the raw RFC 8554 HSS
  public key, 60 bytes (56 for a bare LMS key, also accepted). The LMS-vs-HSS
  decision is by length, and those two lengths are the only ones the RFC
  defines for a SHA-256 parameter set. The key is compiled into the bootloader
  in the normal configuration, and under `MCUBOOT_HW_KEY` the image-supplied
  key is accepted only after its SHA-256 matched the hardware-held hash, which
  binds the length along with the bytes — so this choice is not
  attacker-controlled on either path.
* **Length is checked before hashing.** `pqverify_lms_signature_len()` derives
  the one valid length from the key; a truncated or padded TLV is rejected
  without reading the image.
* **A reader failure is distinguished from a bad signature.** The verifier
  returns `PQV_READER_FAILED` when the flash read fails, not
  `PQV_INVALID_SIGNATURE`. A failing flash part must not be diagnosed as a
  tampered image, and the log line says which it was.
* **The verdict is cross-checked against the byte count.** After the verifier
  returns `PQV_OK`, `image_lms.c` also requires that the reader reported no
  error and delivered every byte of the signed region. A fault that skipped the
  status comparison still has to get past that.
* **`MCUBOOT_BUILTIN_KEY` and `MCUBOOT_ENC_IMAGES` are `#error`s.** The
  `MCUBOOT_BUILTIN_KEY` path delegates key handling to a PSA driver. The PSA
  Certified Crypto API 1.3 **PQC Extension** does define
  `PSA_KEY_TYPE_LMS_PUBLIC_KEY` (`0x4007`) and `PSA_ALG_LMS`
  (`0x06004800`) — but no PSA implementation MCUboot builds against
  (Mbed TLS / TF-PSA-Crypto, TF-M, the vendor SDKs) implements that key type
  yet, so there is nothing for the built-in-key path to delegate to. This
  repository's [`integration/psa`](../psa) is a transparent driver that would
  close that gap, and it has **not** been built against a real PSA core, so it
  is not offered here as the answer. `MCUBOOT_ENC_IMAGES` is refused because
  LMS has no key-agreement counterpart. Both are refused at compile time
  rather than at boot.
* **No allocation, no global state.** The verifier library is `no_std` with no
  allocator and writes no global or thread-local state; the only working memory
  is what the caller passes in.

### 2.4 Kconfig, CMake, `keys.c`, imgtool

`BOOT_SIGNATURE_TYPE_LMS` joins the `BOOT_SIGNATURE_TYPE` choice and follows
the ed25519 pattern: a nested `if`, a `BOOT_SIGNATURE_TYPE_PURE` sub-option
selected by `BOOT_SIGNATURE_TYPE_PURE_ALLOW`, and a hidden macro mapping in
`mcuboot_config.h`. New options:

| Option | Why |
|---|---|
| `BOOT_SIGNATURE_LMS_SIG_MAX_LEN` | Sizes the signature buffer. Default 1456 = H10/W8 in single-level HSS form; help text lists all 20 registered lengths. |
| `BOOT_SIGNATURE_LMS_LIB` | Path to `libpqverify.a`. Empty means "I link it myself", e.g. from a Zephyr module. |
| `BOOT_SIGNATURE_LMS_INCLUDE_DIR` | Where `pqverify.h` is. Empty means "already on the include path". |
| `BOOT_SIGNATURE_LMS_PUB_FILE` | The verification key. Separate from `BOOT_SIGNATURE_KEY_FILE` because that option runs every entry through imgtool's PEM keypair path, which an LMS public key is not. |
| `BOOT_SIGNATURE_PURE_STREAMED` | Read the image instead of mapping it. Not LMS-specific; see §2.2. |

The verifier is an external static library with a checked-in C header, so
**building MCUboot needs no Rust toolchain**: the archive and the header are
inputs like any other, and CMake fails with a clear message if either is
missing. That was a deliberate constraint — a signature type that makes every
MCUboot build depend on `cargo` would not be acceptable, and should not be.

imgtool gains `IMAGE_TLV_LMS = 0x26`, an `LMS`/`LMSPublic` key class, five
`keygen` types, and a reference signer. Full specification in
[`imgtool/IMGTOOL.md`](imgtool/IMGTOOL.md).

## 3. Test evidence

All of it reproducible with `make -C integration/mcuboot all`. The commands are
the claim; the numbers below are one run's output.

### 3.1 The cryptography

Not new work, and not part of this patch's surface: the verifier is
[`pqverify`](../../crates/pqverify), which passes **both RFC 8554 Appendix F
test vectors** (Test Case 1 and Test Case 2, from the RFC's own text) and
rejects **22,448 exhaustive single-bit mutations** of Test Case 1's message and
signature. 193 tests, `cargo test --workspace`. The verifier core contains no
`unwrap`, `expect`, `panic!`, panicking index or unchecked arithmetic — that is
a lint configuration (`make lint`) on all four targets, not an intention — and
it builds for `thumbv6m-none-eabi`, `thumbv7em-none-eabihf` and
`x86_64-unknown-none`.

### 3.2 End to end, through MCUboot's own code

`make test` compiles MCUboot's `image_validate.c`, `image_lms.c`,
`bootutil_find_key.c`, `tlv.c` and `fault_injection_hardening.c` with
`-Wall -Wextra -Werror`, links `libpqverify.a`, and calls
`bootutil_img_validate()` through `FIH_CALL` on images produced by
`imgtool sign`:

```
  ok   valid image                        accepted
  ok   image signed with another key      rejected
  ok   one flipped bit in the payload     rejected
  ok   flipped bit in the LM-OTS part     rejected
  ok   flipped bit in the Merkle path     rejected
  ok   flipped bit in the key hash TLV    rejected
```

The "signed with another key" case is the one a verifier that only checks
well-formedness would pass. The harness's flash port deliberately fails
`flash_device_base()`, so the mapped path is not available and the streamed
path is the one under test.

### 3.3 Streaming, measured rather than asserted

Signed region 8,224 bytes, counted by the harness's flash port:

| `tmp_buf` | reads of the signed region | bytes read | largest single read |
|---:|---:|---:|---:|
| 4096 | 3 | 8,224 | 4,096 |
| 32 | 257 | 8,224 | 32 |

Exactly once, in chunks bounded by the buffer, at both ends of the range. The
harness fails if either property stops holding.

### 3.4 The configuration matrix compiles

`make matrix` compiles `image_validate.c`, `image_lms.c` and
`bootutil_find_key.c` for Cortex-M33, freestanding, `-Wall -Wextra -Werror`,
under each configuration the Kconfig can produce:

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

The last two rows check that the `#error` guards are still there: a silent
success would be the failure.

The FIH rows relax two warnings, both in MCUboot's own
`fault_injection_hardening.h` and both independent of this patch:
`-Wignored-qualifiers` (every function returning the volatile-qualified
`fih_int`/`fih_ret`) and `-Wunused-but-set-variable` (`fih_delay()`'s
`int foo = 0;` at line 158, profile HIGH). They are relaxed only on those rows,
and named rather than hidden.

Compiling is not running. Only the first row is exercised by `make test`.

### 3.5 Kconfig

`make kconfig` runs kconfiglib 14.1.0 — Zephyr's own parser — over the patched
`boot/zephyr/Kconfig` and asserts the choice membership, the new symbols' types,
and that selecting LMS resolves to Pure + streamed + SHA-256 +
`sig_max_len = 1456` with the other signature types and image encryption off.
`Kconfig.zephyr` and the devicetree preprocessor functions are stubbed, so
board-dependent defaults are out of its scope.

## 4. Footprint

`make footprint`, `arm-none-eabi-gcc 16.2.0`, `-Os -ffunction-sections
-fdata-sections -ffreestanding`, per object:

| | M0+ `.text` | M33 `.text` | `.bss` |
|---|---:|---:|---:|
| `image_validate.o`, ed25519 (baseline) | 388 | 372 | 0 |
| `image_validate.o`, LMS | 384 | 344 | 1,456 |
| `image_lms.o` | 554 | 504 | 0 |
| **delta** | **+550** | **+476** | **+1,456** |

`image_validate.o` gets *smaller* under LMS because the Pure configuration
compiles out the hash-TLV comparison. The `.bss` is exactly
`CONFIG_BOOT_SIGNATURE_LMS_SIG_MAX_LEN`; a vendor using H5/W8 can set it to
1,296 and a vendor using W1/H25 must set it to 9,328.

The `.text` delta is an **upper bound**: the measurement cannot compile
`image_ed25519.c` (it needs a curve25519 or mbedTLS header the script does not
provide), so LMS is charged for all of `image_lms.o` while ed25519 is credited
with nothing for its own backend object.

The verifier library, measured separately by linking and running under QEMU
(`make measure` at the repository root), LMS one level h=5 w=8:

| target | flash added | stack high-water | guest instructions |
|---|---:|---:|---:|
| Cortex-M0+ (`thumbv6m-none-eabi`) | +5,184 B | 1,424 B | 34,151,578 |
| Cortex-M4F (`thumbv7em-none-eabihf`) | +5,140 B | 1,364 B | 19,273,880 |

So roughly: **~5.7 KB of flash, ~1.5 KB of stack, and `SIG_MAX_LEN` of `.bss`**
for the whole signature type on a Cortex-M0+.

Two caveats on those numbers, because they matter:

* The stack high-water is measured by painting the stack window with a pattern
  and scanning for the lowest changed word, over a real run under QEMU. It is
  not a static estimate. But it is for the Test Case 1 message (162 bytes), not
  for a firmware image.
* The instruction count likewise. For a real image the count is dominated by
  hashing the image, which this project has **not measured**. Cycles, wall-clock
  time and energy are not measured at all and cannot be taken from an emulator.

## 5. What this patch does NOT establish

The point of listing these is that a reviewer should not have to find them.

* **No Zephyr build has been run.** There is no Zephyr tree or SDK on the
  machine that produced this. `boot/zephyr/CMakeLists.txt` and
  `boot/zephyr/Kconfig` are written against the existing patterns in those
  files and the Kconfig is parsed by kconfiglib, but `west build -b <board>`
  has not been executed even once. **This is the single biggest gap**, and §6
  is mostly about closing it.
* **No board has booted a signed image.** Nothing here was executed on a
  microcontroller. "Signed firmware boots on somebody else's board" has not
  happened.
* **The host harness is not the whole bootloader.** Five of MCUboot's sources
  are compiled; `bootutil_misc.c` and `loader.c` are not, and
  `bootutil_max_image_size()` is a one-line stub. Nothing here speaks to swap,
  revert, `MCUBOOT_SWAP_USING_OFFSET`, multi-image, RAM-load, direct-XIP or
  serial recovery. The `MCUBOOT_SWAP_USING_OFFSET` handling in `image_lms.c` is
  written to mirror `bootutil_img_hash()`; it compiles (§3.4) but is **never
  executed**, which is the single most likely place for a bug to be hiding.
* **FIH compiles but is untested.** The harness runs with
  `MCUBOOT_FIH_PROFILE_OFF`; the MEDIUM and HIGH profiles are in the compile
  matrix but are not executed. The `FIH_CALL`/`FIH_DECLARE` usage follows the
  existing backends', and the byte-count cross-check in `image_lms.c` is a
  deliberate second gate, but no fault-injection profile has been exercised and
  no glitching has been attempted.
* **The reference signer is not independently validated.** `lms_ref.py` is
  checked only by the fact that `pqverify` accepts its output. Since pqverify
  passes the RFC vectors that is a reasonable argument, but it is not the same
  as a second independent implementation agreeing.
* **Multi-level HSS is verified but not emitted.** The C side handles up to 8
  levels; imgtool emits `L == 1` only.
* **No interoperability test against another LMS implementation's signatures**
  beyond the two RFC vectors.
* **Nothing has been reviewed by a cryptographer.**

## 6. Remaining steps to an upstream PR

In order. Items 1–3 are prerequisites; the rest is the PR itself.

1. **Build it under Zephyr.** `west init`/`west update` a Zephyr tree, point
   `ZEPHYR_BASE` at it, and build `boot/zephyr` for at least:
   `nrf52840dk/nrf52840` (Cortex-M4, plentiful flash),
   `nrf54l15dk/nrf54l15/cpuapp` (the board upstream defaults to ed25519 on),
   and one part whose slot is on external QSPI, which is the configuration the
   streamed path exists for. Fix what CMake gets wrong. Expect the key
   generation rule and `MCUBOOT_SIGN_KEY_COUNT` plumbing to need work.
2. **Flash it.** Sign an image, flash bootloader and image, confirm it boots;
   then corrupt one byte of the image and confirm it does not. That is the
   claim this whole directory exists to be able to make, and it cannot be made
   from a workstation.
3. **Measure on the part.** With real silicon, the two figures §4 leaves
   unmeasured become measurable: wall-clock verification time for a real image
   size, and therefore the boot-time cost a product owner will ask about. Also
   re-measure stack with the FIH profile the target actually uses.
4. **Add simulator coverage.** MCUboot's `sim/` is where a maintainer will look
   for regression coverage. `sim/mcuboot-sys/build.rs` needs an `sig-lms`
   feature that compiles `image_lms.c` and links the archive, and `sim/src/`
   needs LMS image generation — which means either calling imgtool from the sim
   or porting the signer to Rust. This is the largest remaining piece of work
   after item 1, and probably the one that decides whether the PR is accepted.
5. **Open an RFC issue before the PR.** MCUboot's process for a change of this
   size is a discussion first. Three questions to put explicitly, because the
   answers shape the patch:
   * Is a Rust-built static library an acceptable dependency for an optional
     signature type? It is pre-built and the header is checked in, so no build
     gains a `cargo` dependency — but it is a new kind of dependency for the
     project and the maintainers get to decide.
   * Should imgtool be able to sign with LMS at all, given the statefulness?
     If not, split: land the C side and `IMGTOOL.md`, and keep the signer
     out of tree. The patch divides cleanly along that line.
   * Is `MCUBOOT_SIGN_PURE_STREAMED` wanted as a general mechanism, or should
     the streaming be folded into the LMS backend and left invisible?
6. **Split into reviewable commits.** Proposed order, each independently
   buildable:
   1. `image_validate.c`: scope `hash_buf`/`hash` to the non-Pure guard (a
      standalone `-Werror` fix, sendable on its own today).
   2. `MCUBOOT_SIGN_PURE_STREAMED` plus the `bootutil_verify_img_streamed()`
      declaration, with no backend providing it.
   3. `IMAGE_TLV_LMS`, `image_lms.c`, `keys.c`, and the `image_validate.c`
      signature-type arm.
   4. Kconfig and CMake.
   5. imgtool: TLV value and the key class.
   6. imgtool: the reference signer and `keygen` types — the commit that gets
      dropped if the answer to the second question in item 5 is "no".
   7. `sim/` coverage.
   8. `docs/` — `docs/design.md` and `docs/signed_images.md` both enumerate the
      signature types and need the new one.
7. **Documentation upstream.** Beyond the two files above: a note in
   `docs/release-notes.md`, and the statefulness warning somewhere a vendor will
   read it before they build a signing pipeline around a file on a build server.
8. **CI.** `.github/workflows/` would need the archive available. Simplest
   honest answer is a workflow step that builds it from this repository at a
   pinned tag; the alternative is vendoring a release artefact, which
   maintainers may prefer and which has its own provenance questions.

## 7. If the answer is no

The parts worth keeping even if the signature type is rejected:

* The `hash_buf` scoping fix (§2.1, last bullet) is a real `-Werror` bug in any
  Pure configuration and is worth sending regardless.
* `MCUBOOT_SIGN_PURE_STREAMED` removes a genuine restriction — Pure
  verification currently requires memory-mapped flash — and is useful to any
  future backend that can stream, independent of which algorithm it implements.
