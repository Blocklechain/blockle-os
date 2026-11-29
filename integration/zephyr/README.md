# pqverify as a Zephyr module

Post-quantum signature verification — LMS and HSS per RFC 8554 and NIST
SP 800-208 — packaged so that a Zephyr application gets it with one Kconfig
symbol and one `-DZEPHYR_EXTRA_MODULES=` on the build line.

Zephyr's board support runs into the hundreds — upstream's own figure is over
750, which this repository has not counted and does not claim as its own
measurement. A verifier that is a Zephyr module reaches those boards without this
project owning a board port, a linker script or a flash driver for any of them.
That is the entire reason this directory exists: not to write a bootloader, but
to be the thing a bootloader can call.

**Verification only.** There is no key generation and no signing anywhere in
this repository. LMS is a stateful scheme whose signing state belongs in an HSM;
see `crates/pqverify/src/lib.rs` for the longer form of that argument.

---

## What has and has not been run

This section is first because it is the part most easily overstated.

**Run, on the machine this was written on** (macOS, aarch64, `cargo 1.98.1`,
`arm-none-eabi-gcc`):

| What | How | Result |
|---|---|---|
| The policy layer, under six configurations — including the one Kconfig's own defaults resolve to | `make -C tests/host test` | 179 cases, 0 failures |
| The flash-backed streaming reader, against a stub `flash_read()` | same | 24 cases, 0 failures |
| `Kconfig` parsed, and its defaults resolved | `make -C tests/host kconfig` (kconfiglib 14.1.0, the parser Zephyr itself uses) | parses with no warnings; 24 symbols; defaults come out `w=8`, `h=5`, HSS depth 1, policy on, streaming on, scratch 256, self-test on, ML-DSA off. Parsing this file is not sourcing `Kconfig.zephyr`: board-dependent defaults are out of its scope |
| RFC 8554 Appendix F Test Case 1 **and** Test Case 2, through the module's own entry points | `make -C tests/host test` | both verify; both rejected under a policy that excludes their parameter sets |
| The sample application's source, compiled and run on the host with stand-in Zephyr headers | `make -C tests/host run-sample` | `PASSED (8 cases, 0 failures)` |
| The glue cross-compiled for ARMv6-M, freestanding, no libc on the include path, partially linked against the real Cortex-M0+ archive | `make -C tests/host arm` | compiles; one undefined symbol remains — `flash_read`, which is Zephyr's |
| The glue's own flash cost on Cortex-M0+ | same | 769 bytes (`policy.c` 653, `flash_reader.c` 116; `-Os`, before `--gc-sections`) |

Every row above is one developer machine running `make`. **This repository has
no CI**, so nothing here is a figure a second machine has reproduced, and the
commands in the middle column are the only warranty on the right-hand one.

**Not run.** There is no Zephyr tree, no `west` and no Zephyr SDK on this
machine. So:

* **No `west build` has been executed.** The CMake and Kconfig in this directory
  are written to the Zephyr module interface and have not been exercised by a
  Zephyr build. The `west` command lines below are the ones to run; they are not
  commands whose output is recorded here.
* **Nothing has run on hardware, or on a QEMU board target.** `qemu_cortex_m0`
  needs the Zephyr build to produce an image first.
* **`src/flash_reader.c` has never seen a real flash driver.** The
  `flash_read()` it was tested against is a RAM array inside the test binary.
  The chunking, the window bounds and the error propagation are tested; the
  driver interaction is not.
* The stub headers in `tests/host/stub/` are not Zephyr's headers. They declare
  `flash_read()` with Zephyr's signature, so a disagreement would be a compile
  error in a real Zephyr build — but that build is the check, and it has not
  been run.

The honest summary: the cryptography and the policy are tested, the integration
is written and unexercised. "Signed firmware boots on somebody else's board" is
not yet true, and the first `west build` on a machine with an SDK is what would
make it so.

---

## Quick start

```sh
# From a Zephyr workspace (ZEPHYR_BASE set, SDK installed).
BLOCKLE_OS=/path/to/blockle-os

# Cortex-M0+ class target, no hardware needed.
west build -b qemu_cortex_m0 \
    "$BLOCKLE_OS/integration/zephyr/samples/verify_signature" \
    -- -DZEPHYR_EXTRA_MODULES="$BLOCKLE_OS/integration/zephyr"
west build -t run

# Cortex-M4F, a real board.
west build -p always -b nrf52840dk/nrf52840 \
    "$BLOCKLE_OS/integration/zephyr/samples/verify_signature" \
    -- -DZEPHYR_EXTRA_MODULES="$BLOCKLE_OS/integration/zephyr"
west flash
```

`nrf52840dk/nrf52840` is the hardware-model-v2 board name, used by Zephyr 3.7
and later. On an older tree the name is `nrf52840dk_nrf52840`.

Requirements: `cargo` on `PATH`, and the Rust target for the board installed —
`rustup target add thumbv6m-none-eabi` for the first command,
`rustup target add thumbv7em-none-eabihf` for the second. If either is missing,
the CMake configure step fails with the exact command to run. Or skip Rust
entirely with `CONFIG_PQVERIFY_PREBUILT` (below).

### What the sample prints

The exact text for a given board depends on its configuration. What the sample
does is fixed: an ABI handshake, a power-on self-test, then eight cases — RFC
8554 Test Case 1 verified with the message in memory and again streamed through
a read callback, one flipped bit in the message, one flipped bit in the trust
anchor, a key naming an excluded parameter set, a key naming an unregistered
one, and an HSS key deeper than the policy allows. The last five must fail, and
the sample reports `FAILED` if they do not.

This is its output from the host run described above, which is the same source
with `printk` as `printf`:

```
pqverify on Zephyr — RFC 8554 Appendix F Test Case 1

  ABI                        library 2, header 2, handshake 0
  ML-DSA-44 compiled in      no (LMS/HSS only)
  minimum stream scratch     32 bytes
  accepted LM-OTS typecodes  mask 0x00000010
  accepted LMS typecodes     mask 0x00000020
  accepted HSS depth         up to 2
  worst-case LMS signature   1292 bytes
  worst-case HSS signature   2644 bytes  (this policy, this depth)
  this vector's signature    2644 bytes

  known-answer self-test                           0  ok                                 ok
  RFC 8554 TC1, message in memory                  0  ok                                 ok
  RFC 8554 TC1, streamed through a reader          0  ok                                 ok
      162 bytes in 3 chunks of at most 64
  one flipped bit in the message                  -3  invalid signature                  ok
  one flipped bit in the trust anchor             -3  invalid signature                  ok
  key names an excluded parameter set          -1001  parameter set excluded by this build's policy ok
  key names an unregistered parameter set         -2  unsupported parameter set          ok
  HSS key deeper than the policy allows        -1002  HSS key deeper than this build accepts ok

PASSED (8 cases, 0 failures)
```

That is copied from the run, not reconstructed. On a board the figures would be
the same — they are properties of the configuration and the vector, not of the
machine — but the line that says so is the one that has not been produced yet.

---

## Getting the module into a build

A Zephyr module is a directory containing `zephyr/module.yml`. There are two
ways to point Zephyr at this one.

**1. `ZEPHYR_EXTRA_MODULES`.** Works today, with no file outside this
directory:

```sh
west build -b <board> <app> -- -DZEPHYR_EXTRA_MODULES=<abs>/integration/zephyr
```

Or from an application's own `CMakeLists.txt`, before `find_package(Zephyr)`:

```cmake
list(APPEND ZEPHYR_EXTRA_MODULES /abs/path/to/blockle-os/integration/zephyr)
```

**2. The west manifest.** `west` discovers modules by looking for
`zephyr/module.yml` at the root of each project in the manifest. This module's
manifest is at `integration/zephyr/zephyr/module.yml`, not at the repository
root, so manifest-based discovery needs one four-line file at the root of
`blockle-os`:

```yaml
# blockle-os/zephyr/module.yml
name: pqverify
build:
  cmake: integration/zephyr
  kconfig: integration/zephyr/Kconfig
```

That file is not in this directory because this directory does not own the
repository root. With it in place, a consumer's `west.yml` is enough:

```yaml
manifest:
  remotes:
    - name: blockle
      url-base: https://github.com/Blocklechain
  projects:
    - name: blockle-os
      remote: blockle
      revision: main
      path: modules/lib/blockle-os
```

and no `ZEPHYR_EXTRA_MODULES` is needed. This is also what `twister` needs; see
`samples/verify_signature/sample.yaml`.

---

## Kconfig: what moves flash and what does not

The options divide cleanly, and conflating them would be the easiest way to
promise a saving that is not there.

**These change the Cargo command line, so they change what is in the archive.**

| Symbol | Effect | Cost, measured |
|---|---|---|
| `CONFIG_PQVERIFY_MLDSA_44` | adds ML-DSA-44 (FIPS 204) via the `fips204` crate | `bench/RESULTS.md`, Cortex-M4F: ML-DSA-44 verification is +12,164 bytes of flash where LMS verification in the same build is +5,524. Stack is in the same table and is tens of kilobytes. Does not fit a part with 8 KB of SRAM. |
| `CONFIG_PQVERIFY_SELFTEST` | compiles in the RFC 8554 TC1 vector and enables `pqverify_selftest()` | the crate documents 2,866 bytes of `.rodata` |

**These change this module's glue, so they change which inputs the device
accepts.** They do not remove verifier code, and this module does not claim they
do: the core holds its parameter sets in two `const` lookup tables — RFC 8554
Table 1 and Table 2, nine rows between them — and one code path serves all
twenty combinations. There is no per-parameter-set code to leave out.

What they do buy is a smaller buffer, which on a small part is the scarcer
resource of the two. A signature's length is a function of its parameter set
alone, so the narrower the policy, the smaller the worst case an application has
to reserve for. Every figure in this table is printed by
`make -C tests/host test` and cross-checked there against the library's own
`pqverify_lms_signature_len()` for all twenty combinations:

| Policy | `MAX_LMS_SIG_LEN` | `MAX_HSS_SIG_LEN` |
|---|---:|---:|
| `w=8`, `h=5`, depth 1 — **the Kconfig defaults**, and a normal small-device issuance | 1,292 | 1,296 |
| `w=8`, `h=5`, depth 2 — the sample, whose vector is a two-level key | 1,292 | 2,644 |
| `w=4`, `h=10`, HSS depth 8 | 2,508 | 20,460 |
| every registered set, HSS depth 8 | 9,324 | 74,988 |

The bottom row is what a verifier that accepts everything costs an integrator in
buffer space: 74,988 bytes against 1,296. The 2,644 in the second row is exactly
the length of the RFC 8554 Test Case 1 signature, which is a useful coincidence —
the formula and the published vector agree to the byte.

Two further things the policy buys, smaller but real:

* **A smaller accepted input set.** The typecode check runs before any hashing.
* **A distinguishable rejection.** A key naming an excluded set returns
  `PQVERIFY_ZEPHYR_POLICY_PARAMETER_SET` (-1001), not "invalid signature", so a
  field report reads "wrong issuance" rather than "possible tampering".

The policy walks **every** level of an HSS chain, not just the key it was handed.
An HSS public key names only the root tree's parameter set; the trees below it
are described by public keys carried inside the signature. A policy that checked
only the top key could be bypassed by issuing a compliant root over a
non-compliant child, and `tests/host` has a configuration whose whole purpose is
to catch that: `w4_h10` admits Test Case 2's root and not its child, and the
rejection has to come back as a policy decision.

---

## Rust in Zephyr, honestly

**This module does not use Zephyr's Rust support, and a vendor integrating it
needs to know nothing about Rust beyond having `cargo` available — or not even
that, with `CONFIG_PQVERIFY_PREBUILT`.**

The practical integration is a prebuilt static archive plus the checked-in C
header:

```
cargo build --release -p pqverify-ffi --target <triple>   ->  libpqverify.a
crates/pqverify-ffi/include/pqverify.h                    ->  the API
zephyr_library_import(pqverify ${archive})                ->  the link
```

That is the whole mechanism. `zephyr_library_import()` is Zephyr's own primitive
for linking an archive something else produced, and a `no_std` Rust staticlib is
exactly that.

Why not cargo-in-west:

1. **Zephyr's Rust support is experimental.** At the time of writing it targets
   writing *applications* in Rust and is not something a module can require of a
   vendor's build image. Check its state against your own Zephyr version rather
   than this paragraph — but the decision below does not depend on the answer.
2. **Two build systems, each of which wants to own the graph.** Zephyr's build
   is CMake plus Kconfig, and Cargo wants to resolve, configure and schedule its
   own compilation. An archive is a boundary both already understand. A
   `cargo`-driven subtree inside a Zephyr build is a new failure surface in the
   part of the system a firmware team least wants surprises in.
3. **The profile is load-bearing and belongs to Cargo.** The workspace sets
   `panic = "abort"`, `lto = true`, `opt-level = "s"` and `overflow-checks` for
   release builds. A bootloader has no unwinder and nowhere to unwind to. Those
   are Cargo-profile facts, not Kconfig ones, and keeping them in `Cargo.toml`
   means the archive a board links was built with them whether or not the
   integrator knew to ask.
4. **A C-callable archive is reviewable by the people who maintain
   bootloaders.** The goal of this phase is a PQ signature type that reaches
   silicon through MCUboot, Nordic, NXP and Espressif. "Here is a `.a` and a
   header" is a proposal those projects can evaluate. "Here is a new
   build-system dependency" is a different and much longer conversation.
5. **No Rust toolchain is required at all** on the
   `CONFIG_PQVERIFY_PREBUILT` path. A job on the adopter's own build server
   builds the archive once; the firmware build links it. That is how a team
   with a frozen build image adopts this. (This repository has no CI of its
   own — see the measurement note below.)

What that choice costs, stated plainly:

* **The integrator — or `cmake/rust_target.cmake` — has to match the triple to
  the board.** A `thumbv7em-none-eabihf` archive links cleanly into a
  Cortex-M0+ image and then executes instructions the part does not have; a
  hard-float archive links into a soft-float-ABI image and then passes arguments
  in registers the caller never wrote. The derivation reads `CONFIG_FPU` and
  `CONFIG_FP_HARDABI` rather than guessing from the CPU, errors out for
  architectures it does not know, and says out loud which of the triples it
  emits this repository actually builds and measures (three of them:
  `thumbv6m-none-eabi`, `thumbv7em-none-eabihf`, `x86_64-unknown-none`).
* **Cargo runs during CMake configure**, because the archive must exist before
  CMake can import it. A build-time target re-runs Cargo so that editing the
  Rust sources is picked up, but a change to the Cargo *command line* needs a
  fresh configure. This is in the Kconfig help where someone will meet it.
* **No Cargo-level incremental integration with Zephyr's dependency graph.** The
  archive is a link dependency; nothing finer.
* **Symbol collisions are a thing to check, and were checked.**
  `libpqverify.a` carries definitions of `memcpy`, `memset`, `memcmp`, `bcmp`,
  `__aeabi_memcpy` and `__aeabi_memset` from `compiler_builtins`. All six are
  **weak** (`arm-none-eabi-nm` reports `W` for every one of them in the
  `thumbv6m-none-eabi` archive), so Zephyr's libc definitions win and there is no
  duplicate-symbol error. After partially linking the glue against the archive,
  the only undefined symbol left is `flash_read` — no libc, no soft-float
  helpers, nothing hosted.

One caveat that belongs here rather than in a footnote: the LMS/HSS path has no
third-party dependency except `sha2` with `default-features = false`, and the
core denies every panicking construct as a build error. The ML-DSA path calls
`fips204`, which is not built under those lints. This project cannot assert the
absence of panicking paths in code it did not write, and does not.

---

## Files

```
zephyr/module.yml          the module manifest: makes this directory a Zephyr module
Kconfig                    CONFIG_PQVERIFY and everything under it
CMakeLists.txt             triple -> archive -> include dirs -> glue -> link
cmake/rust_target.cmake    board configuration -> Rust target triple
include/pqverify/zephyr.h  the glue API, the policy masks, the length macros
src/policy.c               parameter-set policy; no Zephyr header, so host-testable
src/flash_reader.c         a pqv_read_fn over flash_read()
samples/verify_signature/  the sample: verify, print, fail if a bad input passes
tests/host/                the six-configuration policy test, the flash-reader
                           test, the sample run on the host, the Kconfig
                           default check, and the ARMv6-M cross-compile check
```

The verifier itself is not here. It is `crates/pqverify` (the `no_std`,
no-`alloc` core) and `crates/pqverify-ffi` (the C ABI and the checked-in
`pqverify.h`). Measured flash, stack and instruction counts per target are in
`bench/RESULTS.md`; no figure from that file is restated here except where the
row is named.

## Licence

`MIT OR Apache-2.0`, as the rest of the repository.
