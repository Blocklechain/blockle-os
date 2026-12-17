# BlockleOS

Post-quantum verified boot, from 8-bit microcontrollers up to an x86-64 kernel.

This workspace holds the verifier that every other part of BlockleOS depends on,
and the five phases that build on it. **All five phases are implemented. The
verifier core (Phase 1) is done and tested (its internal adversarial-audit
findings are all fixed; there is no third-party audit). Phases 2-5 — microcontroller
verified boot, a signed boot chain and UEFI loader, the PQ-verified kernel, and
a tamper-evident update-log verifier — are built and validated under QEMU and on
the host; none has run on real silicon, the OTP root of trust is still
software-modeled, and cycles and energy are not measured anywhere.** The tables
below say exactly which is which, and nothing in this repository claims to do
more than it does.

---

## What exists today

| Crate | What it is | Status |
|---|---|---|
| [`crates/pqverify`](crates/pqverify) | The verifier core. LMS/HSS (RFC 8554) and ML-DSA (FIPS 204). `no_std`, no `alloc`, no panicking paths. | **Working.** Passes both official RFC 8554 Appendix F vectors, plus 22,448 exhaustive single-bit mutation rejections. |
| [`crates/pqverify-ffi`](crates/pqverify-ffi) | C ABI (`staticlib` + `cdylib`) so C firmware can call the verifier. | **Working.** Exercised from real C by `make test-c`. LMS verification routes through the fault-injection-hardened path. |
| [`crates/boot`](crates/boot) | Boot stub: reset vector, UEFI entry, and the `authorize()` decision point. | **Implemented.** Compiles for all four targets; the x86-64 PVH stub boots under QEMU and measures itself. No real part's linker script; nothing on silicon. |
| [`crates/board-stm32f4`](crates/board-stm32f4) | Phase 2: STM32F405 verified-boot board support. | **Implemented, QEMU-validated** (`make phase2-board`). Flash/stack/instruction counts measured under QEMU. Not on silicon; the OTP root is software-modeled (a mock, not a root of trust); cycles/energy not measured. |
| [`crates/boot-stm32f4`](crates/boot-stm32f4), [`crates/uefi-loader`](crates/uefi-loader) | Phase 3: a two-stage STM32F405 signed-boot chain-of-trust and an x86-64 UEFI loader. | **Implemented, QEMU-validated** (`make phase3-mcu` / `make phase3-uefi`). Open item: the stage-0 stub is 18,460 B and overflows sector 0's 16 KiB — it must be shrunk or relocated before any real part. |
| [`crates/blockleos-kernel`](crates/blockleos-kernel) | Phase 4: an `x86_64-unknown-none` `no_std` kernel with PQ-verified (ML-DSA) module and driver loading; the load gate is bypass-proof by type — a `#[must_use]` `VerifiedModule` passed by value, so skipping verification will not compile. | **Implemented, QEMU-validated via the PVH path** (`make phase4-kernel`, 8/8: a good module accepted; unsigned, tampered-payload, tampered-manifest, wrong-key and below-floor-counter all refused; a glitch denied). Open items: the UEFI+OVMF→kernel handoff hangs at W^X re-protect (OVMF's page tables differ from the verified PVH identity map), and a dedicated adversarial review of the load gate (TOCTOU/bypass) is still owed before silicon. |
| [`crates/translog`](crates/translog) | Phase 5: device-side RFC 6962 inclusion- and consistency-proof verification plus Signed-Tree-Head signature verification over `pqverify` (LMS by default, ML-DSA-44 under `--features mldsa`). | **Implemented, host-tested**; builds `thumbv6m` / `thumbv7em` / `x86_64-unknown-none`. Honesty wall: a *running* public witnessed log is design-only and **not built** — split-view/equivocation defence, durable last-STH chaining and trusted-clock freshness are out of scope and labeled so. No measured numbers. |
| [`bench`](bench) | Measurement harness. | **Working for the ARM targets.** Flash sizes, stack high-water marks and guest-instruction counts are measured under QEMU; cycles, energy, and everything on `x86_64-unknown-none` print `not measured` with a reason. |
| [`integration/`](#integration--the-glue-and-exactly-how-far-it-has-been-taken) | The glue: a Zephyr module, an MCUboot signature type, a PSA Crypto API driver, and anti-rollback/root-of-trust provisioning. Not cargo workspace members. | **Builds and is host-tested; no hardware and no upstream build.** Each directory's README names its own commands and its own gaps; the section below is the index. |

### Honest status of the claims in this repo

The rule this section exists to enforce: **a number is either something a
command on this machine produced, or it says `not measured`.** Nothing here is
estimated, scaled from another target, or carried over from a different
instruction set. Where a figure is reproducible, the command is given, because
the command is the claim and the number is only a sample of its output.

**Verified, by running it:**

* The **RFC 8554 Appendix F vectors pass** — the real ones, from the RFC's own
  text, Test Case 1 and Test Case 2, with their provenance and cross-checks
  recorded in
  [`crates/pqverify/tests/vectors/README.md`](crates/pqverify/tests/vectors/README.md).
* `cargo test --workspace` is green: **193 passed, 3 ignored** at this revision.
  The three ignored tests are the exhaustive mutation sweeps; `cargo test
  -p pqverify --release -- --ignored` runs them and they pass. The count moves
  as tests are added — run the command rather than trusting the number.
* **22,448 exhaustive single-bit mutations are rejected**, and that figure is
  arithmetic on real file lengths rather than a claim: the Test Case 1 message
  is 162 bytes and its signature 2,644 bytes, and the tests loop over every bit
  of each (162 × 8 + 2,644 × 8).
* **`make lint` passes**, which is what makes the no-panic contract a fact
  rather than an intention: no `unwrap`, no `expect`, no `panic!`, no panicking
  indexing, no unchecked arithmetic in the verifier core, on all four targets.
* **No allocation anywhere in `pqverify`.** This is a property of the code, not
  a measurement — the crate is `no_std` with no `alloc` dependency, so there is
  no allocator to call.
* **`lms::SCRATCH_LEN` is 162 bytes**, the whole caller-supplied working buffer
  for a streaming LMS verification, constant across every supported parameter
  set.
* **It builds for `thumbv6m-none-eabi`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`**, with and without the ML-DSA features, via
  `make build-all`.
* **`make test-c` passes 32 cases through the C ABI**, compiled by a real C
  compiler with `-Wall -Wextra -Werror`.
* **The C ABI routes LMS verification through the hardened verifier** —
  `pqverify_lms_verify` calls `fi::verify_lms_redundant_checked`, so a C caller
  gets the redundant-verdict path by default rather than having to opt in.
* `make verify-codegen` passes: the two fault predicates in `pqverify::fi` both
  survive the optimiser on each target.

**Measured on target, and where to read it:**

* `bench/RESULTS.md`, regenerated by `make -C bench measure`, is the **single
  source of truth for the verifier's own cost figures**. It holds
  flash sizes (`.text`/`.rodata`, as deltas against an identical image with the
  verification removed), stack high-water marks taken by painting the stack and
  scanning for the lowest changed word, and exact guest-instruction counts from
  a QEMU TCG plugin. **None of those figures is reproduced in prose anywhere
  else in this repository**, because two copies of a number is how one of them
  goes stale and becomes a lie.
* A few other measurements exist and are deliberately *not* in
  `bench/RESULTS.md`, because they describe a whole image rather than the
  verifier's share and must not be read as if they were the verifier's cost:
  the C example's linked section sizes and its painted stack mark
  (`make -C examples/c size` / `qemu-stack`), the `selftest` feature's
  `.rodata` cost (a `cargo build` plus `size`), and the boot stub's
  self-measured image length, digest and stack floor
  (`make -C crates/boot digest` / `verify`). Each is quoted only alongside the
  command that produces it, and each says what it includes and excludes.
* Those figures are real for the two ARM targets. **Everything on
  `x86_64-unknown-none` is `not measured`** — the harness has no runner for a
  64-bit ELF with no Multiboot header.

**Not measured, stated as such:**

* **Cycles and wall-clock time on any microcontroller.** QEMU is a functional
  emulator with no pipeline, wait-state or bus model, so it cannot answer this,
  and the instruction count is published instead because that is the figure that
  transfers to silicon. Nothing in this repository converts instructions to
  cycles.
* **Energy per verification, on any part.** This is the figure that decides
  whether a coin cell survives the warranty, and it needs a current-sense
  amplifier on a real board. The table exists with `not measured` in every row
  rather than being quietly omitted.
* **ML-DSA-65 and ML-DSA-87 cost, in `bench/RESULTS.md`.** The bench harness
  compiles the `mldsa-44` feature only, so the two larger tiers have no stack,
  flash or instruction figure in the published table, and none is extrapolated
  from ML-DSA-44. A second, unintegrated rig — `bench/firmware-mldsa` — does
  link and run one image per tier on `thumbv7em-none-eabihf` and does report a
  stack high-water mark for each; its figures are in its own README, are not
  part of the published results, and are not reproduced by
  `make -C bench measure`. Folding it into `bench/firmware` is the open task.
* **ML-DSA on `thumbv6m-none-eabi`.** The run does not complete inside the
  harness's time budget on the 64 KiB-SRAM board it uses, so there is no
  high-water mark. The argument that ML-DSA does not fit a small part rests on
  structural facts instead — the expanded matrix `Â` is a 16 KiB stack temporary
  at the cheapest tier, and `fips204` takes the public key by value as a
  `[u8; 1312]` — and those are labelled structural, not measured, wherever they
  appear.
* **Any stack A/B comparison between this crate's internal designs.** An earlier
  version of `lms/hash.rs` published a table comparing three variants of that
  file; the variants are not in the tree, no harness produces that comparison,
  and the figures could not be reproduced, so they were deleted rather than
  restated.
* **Host throughput** is in `bench/RESULTS.md` and is fenced off there for a
  reason: it describes a development machine. It must not be quoted as a
  microcontroller figure and cannot be scaled into one — different instruction
  set, different cache behaviour, three orders of magnitude of clock.
* `w = 1` and `w = 2`, and tree heights 15/20/25, are implemented but **not
  covered by any official vector**, because RFC 8554 does not publish one for
  them. That gap is real.
* **Timing side channels.** Not analysed, not measured.
* The fault-injection hardening in `pqverify::fi` is **tested as logic and
  checked as codegen, not measured against silicon.** No glitch campaign has
  been run, so there is no success-rate figure to quote, and the module claims
  none. Two specific limits are worth knowing before relying on it: its
  post-action re-check is not a defence against a glitch landing on the verdict
  in RAM (safe Rust has no volatile access, and `black_box` and `Cell` are
  optimisation constructs, not guarantees); and its "two independent predicates"
  property holds only because `make verify-codegen` disassembles a release build
  per target and fails if the second one was optimised away — which it was, on
  all three targets, until the predicate was rewritten. The module documents
  both plainly.

**One known defect in this repository's own prose, recorded rather than
quietly fixed:** `crates/pqverify/src/mldsa/mod.rs` previously carried a table
headed "Cost, measured on target" asserting that "every figure below was
measured", with six ML-DSA stack figures across two instruction sets, per-tier
flash figures, and a comparison against an LMS stack figure. Six figures
labelled "measured on target" cannot stand on one harness run: `bench/RESULTS.md`
has an ML-DSA-44 mark for one target only, and the separate
`bench/firmware-mldsa` rig they were attributed to is not wired into the bench
driver, so `make -C bench measure` neither produces nor checks them — and that
rig's own ML-DSA-44 figure (74 428 B) is not the published one (74 492 B), which
is precisely the drift two copies of a number produce. The table has been
removed rather than re-sourced, and the figure the project stands behind is the
one the bench driver writes. Phase 1's cryptography was sound throughout; the
prose describing its
cost was not, and that is the more dangerous of the two defects for anyone
deciding whether to trust this verifier.

---

## Why LMS, when ML-DSA is the headline post-quantum signature

ML-DSA is the scheme most people reach for first, and other systems in this
project already sign with it. The obvious move would be to reuse it here. It
does not fit the small tiers, and not by a little:

| | ML-DSA-44 | LMS `SHA256_M32_H5` / `W8` |
|---|---|---|
| public key | 1312 B | 56 B |
| signature | 2420 B | 1292 B |
| caller-supplied working buffer | none possible — intermediates are locals in `fips204` | 162 B (`lms::SCRATCH_LEN`) |
| largest single stack object | `Â`, 16 KiB (structural) | one SHA-256 context, ~112 B |
| primitives needed | NTT, sampling, modular arithmetic | SHA-256 |

Measured stack high-water marks for both paths, per target, are in
`bench/RESULTS.md` — not repeated here. The row above is the structural
comparison, which is the part that can be read off the algorithms.

An ATmega328 has 2 KB of RAM in total. A Cortex-M0+ often has 8. `fips204`'s
`SerDes::try_from_bytes` takes the public key *by value* as a `[u8; 1312]`, so
ML-DSA verification puts 1312 bytes on the stack before computing anything. For
a large share of the microcontrollers in the field, ML-DSA verification is not
tight — there is no arrangement of it that fits.

LMS (RFC 8554, NIST SP 800-208) is hash-based. It needs SHA-256 and nothing
else, holds a few hundred bytes of state, and consumes the signature strictly in
order, so it can stream out of flash instead of being buffered. That is what
makes post-quantum verified boot reach 8-bit parts at all.

So: **LMS is the default path and ML-DSA is opt-in.** On the x86-64 kernel
target, where RAM is not the constraint, `--features mldsa` is the expected
configuration — that is what lets a kernel verify artifacts signed with the
lattice scheme as well as the hash-based one.

### Verify only. There is no signing here, and there will not be.

LMS is a *stateful* scheme: each one-time key may be used exactly once, and
reusing a leaf index leaks enough to forge. That makes signing a problem of
durable, monotonic state, which belongs in an HSM-backed service — not in a
bootloader and not in this crate. Verification is stateless and therefore safe
to put on the device.

There is no key generation, no signing, and no RNG in `pqverify`. The signer
lives in a separate, self-hosted repository and is not published. That is a
boundary this tree is also built to keep: `.gitignore` here refuses `*.pem`,
`*.key`, `*.p12`, `*.prv` and `lms-state*` as a backstop, but the policy is
that there is no signing code in this repository to need them.

---

## The no-panic contract

On a bootloader a panic is a bricked device, and a bricked device is an RMA. So
the verifier core has no panicking paths, and that is enforced mechanically
rather than by review. `crates/pqverify/src/lib.rs` denies:

```rust
#![deny(clippy::unwrap_used, clippy::expect_used,
        clippy::indexing_slicing, clippy::panic)]
#![deny(clippy::arithmetic_side_effects, clippy::integer_division,
        clippy::unreachable, clippy::todo, clippy::unimplemented,
        clippy::as_conversions)]
#![forbid(unsafe_code)]
```

`make lint` is therefore the contract, not a style check. If it passes, there is
no `unwrap`, no `expect`, no `panic!`, no slicing that can panic, and no
unchecked arithmetic in the verifier. Every byte range goes through
`conv::take`, which uses `checked_add` and `slice::get`; every width change goes
through an explicit helper. `overflow-checks` is left **on** in both the dev and
release profiles, so an arithmetic mistake is a caught bug rather than silent
wraparound in the field.

One file-wide `allow` is left, `arithmetic_side_effects` in `mldsa/params.rs`,
and it is behind the off-by-default `mldsa` feature. There the table is a
fieldless `enum` with closed-`match` accessors, so there is no constructible
off-table value and no input reaches the arithmetic — which is the argument
`lms/params.rs` used to make and could not keep.

Every other `allow` is per-item, with its reasoning written at the site:
four `as_conversions` for widening a `u8` inside a `const fn` (`From` is not
const), one for reading a `#[repr(u32)]` discriminant, one `integer_division`
for a `checked_div`, two `clippy::panic` for `assert!` inside a `const` block
(evaluated at compile time, so there is no runtime panic path), and
`doc_markdown` because product names are prose.

`lms/params.rs` and `lms/scratch.rs` used to carry **file-wide**
`arithmetic_side_effects` allows, justified by the claim that every operand came
from the closed typecode table. Public struct fields made that claim false: a
caller — including one going through the public `lms::lmots::public_key_candidate`
verify entry — could construct a parameter set with `n = usize::MAX` or `w = 0`
and reach six overflowing, dividing-by-zero or over-shifting expressions, each of
which is a panic under `overflow-checks`. The fields are now private with
`from_typecode` as the only constructor, both file-wide allows are gone, and the
derived lengths use `checked_*` with fail-closed fallbacks. The lint covers those
files again.

---

## Build

Requires nothing but `rustup`. The pinned toolchain in `rust-toolchain.toml`
installs the three bare-metal targets itself on the first cargo invocation, so a
clean checkout needs no setup step.

```bash
make build-all     # host + all three bare-metal targets
make test          # RFC 8554 vectors + negative tests + ML-DSA round-trips
make test-c        # compile the C header with a C compiler and call through it
make lint          # the no-panic contract, on all four targets
make verify-codegen # fi's two fault predicates both survive the optimiser
make ci            # everything above
```

### The commands, explicitly

These are the exact invocations, all of which pass from a clean checkout:

```bash
# Host: all four crates.
cargo build --workspace

# Cortex-M0+ (the small-microcontroller floor)
cargo build -p pqverify -p pqverify-ffi -p blockle-boot --target thumbv6m-none-eabi

# Cortex-M4F
cargo build -p pqverify -p pqverify-ffi -p blockle-boot --target thumbv7em-none-eabihf

# The BlockleOS kernel target
cargo build -p pqverify -p pqverify-ffi -p blockle-boot --target x86_64-unknown-none

# ML-DSA compiled in, on every target
cargo build -p pqverify --features mldsa --target thumbv6m-none-eabi
cargo build -p pqverify --features mldsa --target thumbv7em-none-eabihf
cargo build -p pqverify --features mldsa --target x86_64-unknown-none

# Tests
cargo test --workspace
cargo test -p pqverify --features mldsa
cargo test -p pqverify --release -- --ignored     # 22,448 bit-flip mutations
```

`.cargo/config.toml` provides one-word aliases for the cross builds —
`cargo m0`, `cargo m4`, `cargo kernel`, and `-mldsa` variants of each.

`bench` is excluded from the cross builds on purpose: it is a `std` host tool,
and making it build freestanding would mean giving up the thing it exists to do.
That is why the commands above name crates with `-p` instead of using
`--workspace`.

### Two expected build messages

Neither is a problem; both are documented so nobody spends time on them.

* **`dropping unsupported crate type cdylib for target thumbv6m-none-eabi`** —
  a freestanding target has no dynamic linker, so cargo emits only the
  `staticlib`. That is the artifact firmware links anyway.
* **`ml-dsa compiled in 1` from `make measure` but `0` from `make test-c`** —
  cargo unifies features across a workspace build, and `bench` depends on
  `pqverify` with `mldsa`. `pqverify_has_mldsa()` honestly reports what is
  linked; a real firmware build (one crate, no `bench`) does not pull it in.
  Build the FFI crate alone if you need the firmware answer.

### Repository layout note

This repository is the whole of BlockleOS, and the workspace root is the
repository root — so it pins its own toolchain and target settings and is not
nested inside any other workspace. `cargo locate-project --workspace` from
anywhere in the tree resolves to the `Cargo.toml` next to this README.

Three directories are deliberately outside the workspace:

* `tools/fi-codegen-probe` is its own single-crate workspace. It is `no_std`
  with its own `#[panic_handler]`, which cannot coexist with a host
  `cargo build --workspace`, and it has to be built with exactly the shipped
  release profile for the check to mean anything.
* `integration/` holds the glue that lets somebody else's bootloader call the
  verifier. It is not part of `cargo build --workspace` and not part of the root
  `make ci`: `integration/rot` is its own cargo workspace, and the other three
  directories are C with their own makefiles. See the section below.
* `web/` is the static site served at <https://os.blockle.org>. It is plain
  HTML and CSS with no build step and no JavaScript. It is in this repository
  so that a figure published on the site and the harness output it came from
  move in the same commit.

**What is not here, on purpose:** the signing service. LMS is stateful, so
signing is a problem of durable, monotonic, never-rolled-back key state, and
the thing that holds keys and leaf counters should not sit next to the thing a
customer is being asked to review. It is self-hosted and separate. This
repository is the verify half, and it contains no key generation, no signing
and no RNG.

---

## `integration/` — the glue, and exactly how far it has been taken

Four directories that let software this project does not own call the verifier.
They are the Phase 2 work, and the thing they all have in common is the thing a
buyer must read first: **each one builds and is tested here on a host and a
cross-compiler, and not one of them has been run on hardware or inside its
upstream's own build system.** Each directory's README repeats that with the
specifics; this table is the index.

| Directory | What it is | Built and tested here | Not done |
|---|---|---|---|
| [`integration/zephyr`](integration/zephyr) | `pqverify` as a Zephyr module: `zephyr/module.yml`, `Kconfig`, `CMakeLists.txt`, a parameter-set policy layer, a flash-backed reader, and a sample app. | `make -C integration/zephyr/tests/host test` — 179 policy cases over 6 configurations, 24 flash-reader cases, and the sample run on the host against stand-in Zephyr headers (8 cases). **`make -C integration/zephyr/tests/host arm`** is a separate target, not part of `test`: it cross-compiles the glue for ARMv6-M and partially links it against the real `thumbv6m` archive, leaving exactly one undefined symbol — Zephyr's `flash_read`. The glue is 769 bytes with `arm-none-eabi-gcc 16.2.0` and 767 with 14.2.1; `policy.o` is 653 either way and the difference is entirely `flash_reader.o` (116 vs 114). `make -C integration/zephyr/tests/host kconfig` resolves the Kconfig defaults with kconfiglib. | **No `west build` has ever been run.** No Zephyr tree or SDK on this machine, so the module interface is written-to-spec and unexercised. Nothing has run on a board or a QEMU board target. |
| [`integration/mcuboot`](integration/mcuboot) | A patch adding an LMS/HSS signature type (`IMAGE_TLV_LMS`, TLV `0x26`) to MCUboot, plus imgtool support and a wire spec. | `make -C integration/mcuboot all` — clones MCUboot at the pinned revision `e78d550`, applies the patch, parses the patched Kconfig with kconfiglib, compiles all 11 configurations for Cortex-M33 under `-Werror`, and runs `bootutil_img_validate()` on images from the real `imgtool sign`: valid accepted, wrong-key and four bit-flip classes rejected, streamed in buffer-sized chunks with the image read exactly once. | **No Zephyr build, no board, no `west`.** The harness compiles 5 of MCUboot's sources, not the bootloader; swap/revert/multi-image are untouched and `MCUBOOT_SWAP_USING_OFFSET` compiles but never executes. Not submitted upstream — `UPSTREAMING.md` is the proposal, not an accepted PR. |
| [`integration/psa`](integration/psa) | A PSA Crypto API surface over the verifier: the four transparent-driver entry points, plus a standalone verify-only subset for a platform with no PSA at all. Identifiers are transcribed from the PSA Certified Crypto API 1.3 **PQC Extension** (`PSA_KEY_TYPE_LMS_PUBLIC_KEY` `0x4007`, `PSA_ALG_LMS` `0x06004800`, and so on) — none is invented and none uses a vendor-defined range. | `make -C integration/psa check` — 127 checks with ML-DSA off, 133 with it on, 0 failures; the header compiles standalone as C11 and C++17; both sources cross-compile for Cortex-M0+ and Cortex-M4 freestanding with no undefined symbol outside `pqverify_*`. | **Driver mode has never been built against a real PSA implementation.** There is no `<psa/crypto.h>` in this workspace, so dispatch "inside TF-PSA-Crypto" is unproven. Standalone mode is a subset and is **not PSA Certified**; no certification is claimed. No on-device run. |
| [`integration/rot`](integration/rot) | Anti-rollback and root-of-trust provisioning: a portable OTP/secure-element interface, a thermometer-coded fuse counter, key-anchor slots, the fail-closed boot decision, a C ABI, and a software mock. | `make -C integration/rot ci` — 70 unit tests + 3 porting-contract tests, 212 assertions through the C ABI from C, clippy with the no-panic lints denied and builds on all four targets, cbindgen header checked for drift. The assertion count is printed by the harness (`ok: 212 assertions, 0 failures`) rather than counted by hand: many of its `CHECK`s sit inside loops, so the number of call sites in the file is not the number of assertions executed. | **No silicon port exists.** The only backend is a RAM mock, which is explicitly not a root of trust. No fault-injection campaign on any device. Code size, stack and boot-time cost for this layer are **not measured**. |

Two cross-cutting facts that belong here rather than in a footnote:

* **CI runs the verifier on Linux and macOS and the integration layer on Linux,
  on every push** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). Until
  it existed, every figure here was a local `make` on one macOS/aarch64 machine,
  which is what a product-security team is right to discount.

  The second machine disagreed twice on its first run, which is the entire point
  of having one:

  1. `make verify-codegen` **could never run on Linux.** It picked a
     disassembler by name and fell through to plain `objdump`, which is LLVM's
     on macOS and GNU binutils on Linux — and GNU `objdump` has no `--triple=`.
     It failed closed rather than passing silently, so nothing was ever falsely
     green, but the fault-injection codegen guarantee was unchecked on the
     platform a reviewer is most likely to use. Candidates are now probed with
     `--version`, and `llvm-tools` is pinned in `rust-toolchain.toml` so the
     disassembler always matches the codegen backend.
  2. The Zephyr glue measures **767 bytes with `arm-none-eabi-gcc 14.2.1`
     (Ubuntu) and 769 with 16.2.0 (Homebrew)**. `policy.o` is 653 on both; the
     whole delta is `flash_reader.o`, 114 against 116. Small, and a figure
     quoted without its compiler version is a figure that will be wrong on
     somebody else's bench.

  Everything else reproduced byte-for-byte across both platforms.
* **"Signed firmware boots on somebody else's board" has not happened.** That is
  the claim this whole directory exists in order to be able to make, and the
  first `west build` on a machine with a Zephyr SDK is what would start making
  it true.

---

## Phase plan

All five phases are implemented. Phase 1 — the verifier core — is done and
audited. Phases 2-5 are built and validated under QEMU and on the host, each
with the open items its row below names; none has run on real silicon, the OTP
root of trust is software-modeled, and no cycles or energy figure is measured
anywhere. The integration work for Phase 2 (Zephyr module, MCUboot signature
type, PSA driver, anti-rollback/root-of-trust) builds and is host-tested, with
no hardware or upstream-build evidence behind it yet.

| Phase | Goal | Crates | Status |
|---|---|---|---|
| **1. Verifier core** | One audited verifier that every later phase and the microcontroller firmware-security product both link against. LMS/HSS + ML-DSA, `no_std`, no `alloc`, no panics, C ABI. | `pqverify`, `pqverify-ffi`, `bench` | **Done.** RFC 8554 vectors pass; C ABI exercised from C. |
| **2. Microcontroller verified boot** | The product: a vendor's C bootloader links `libpqverify.a` and refuses unsigned firmware. Per-part linker scripts, the streaming-from-flash path, and cost figures on a real part rather than an emulator. | `board-stm32f4`, `boot`, `bench`, `integration/` | **Implemented, QEMU-validated** (`make phase2-board`). STM32F405 verified boot runs under QEMU; the integration layer — Zephyr module, MCUboot signature type, PSA driver, anti-rollback/root-of-trust — builds and is host-tested (see the section above for what each does and does not establish). Not on silicon: the OTP root is software-modeled, cycles and energy are not measured. The QEMU flash/stack/instruction measurement is done. |
| **3. Bootable image** | A signed image for one chosen part and one x86-64 UEFI loader. Memory maps, vector tables, chain-of-trust to a root in OTP or mask ROM. | `boot-stm32f4`, `uefi-loader` | **Implemented, QEMU-validated** (`make phase3-mcu` / `make phase3-uefi`): a two-stage STM32F405 signed-boot chain-of-trust and an x86-64 UEFI loader. Open item: the stage-0 stub is 18,460 B and overflows sector 0's 16 KiB — shrink or relocate before any real part. |
| **4. Kernel** | BlockleOS proper on `x86_64-unknown-none`: PQ-verified module and driver loading, with `pqverify` as the gate. This is where `--features mldsa` becomes the normal configuration. | `blockleos-kernel`, `pqverify` | **Implemented, QEMU-validated via the PVH path** (`make phase4-kernel`, 8/8). The load gate is bypass-proof by type (a `#[must_use]` `VerifiedModule` by value). Open items: the UEFI+OVMF→kernel handoff hangs at W^X re-protect (OVMF's page tables differ from the verified PVH identity map); an adversarial review of the gate (TOCTOU/bypass) is still owed before silicon. |
| **5. Tamper-evident public update log** | An append-only public log of every image a vendor signs, with a periodically published 32-byte root a device checks with the SHA-256 it already needs for LMS. Where that root is published is a configuration choice, not a design change — a co-signing witness set, a sector registry run by a regulator or industry body, or a log we operate ourselves are all candidate media. | `translog` | **Implemented, host-tested.** Device-side RFC 6962 inclusion/consistency-proof and Signed-Tree-Head verification over `pqverify` (LMS default, ML-DSA-44 under `--features mldsa`), building for `thumbv6m`/`thumbv7em`/`x86_64-unknown-none`. Honesty wall: a *running* public witnessed log is design-only and not built; split-view defence, durable last-STH chaining and trusted-clock freshness are out of scope and labeled so. |

The dependency arrow runs one way: later phases consume `pqverify` and never
modify it. If a phase needs the verifier changed, that is a change to Phase 1
with Phase 1's test bar, not a convenience patch.

---

## Public API of `pqverify`

Stable enough to code against. `Verified` is `Result<(), Error>`; `Ok(())` is
the only value that means "proceed".

```rust
// ── crate root ──────────────────────────────────────────────────────────────
pub type Verified = Result<(), Error>;

#[repr(u32)] #[non_exhaustive]
pub enum Error {
    BadEncoding = 1,            // malformed; nothing cryptographic attempted
    UnsupportedParameterSet = 2,// valid typecode, not supported in this build
    InvalidSignature = 3,       // the only variant meaning "reject the image"
    LevelMismatch = 4,          // HSS level count disagreement
    BufferTooSmall = 5,         // a caller-provided buffer was too small
    NotCompiledIn = 6,          // scheme absent from this build
}
impl Error {
    pub const fn code(self) -> u32;
    pub const fn as_str(self) -> &'static str;   // non-allocating
}

// ── pqverify::lms ───────────────────────────────────────────────────────────
pub const KEY_ID_LEN: usize = 16;
pub const D_PBLC: u16 = 0x8080;  pub const D_MESG: u16 = 0x8181;
pub const D_LEAF: u16 = 0x8282;  pub const D_INTR: u16 = 0x8383;

// Fields are private: `from_typecode` is the only constructor, which is what
// keeps n/w/p/ls/m/h inside RFC 8554's tables and off the panicking paths the
// derived lengths used to have.
pub struct LmotsParams;  // opaque
impl LmotsParams {
    pub const fn from_typecode(u32) -> Result<Self, Error>;
    pub const fn typecode(self) -> u32;
    pub const fn n(self) -> usize;              // 32
    pub const fn w(self) -> u8;                 // 1, 2, 4 or 8
    pub const fn p(self) -> usize;
    pub const fn ls(self) -> u32;
    pub const fn max_digit(self) -> u16;        // 2^w - 1
    pub const fn digits_per_hash(self) -> usize;
    pub const fn signature_len(self) -> usize;  // 4 + n*(p+1)
}

pub struct LmsParams;  // opaque, same reason
impl LmsParams {
    pub const fn from_typecode(u32) -> Result<Self, Error>;
    pub const fn typecode(self) -> u32;
    pub const fn m(self) -> usize;              // 32
    pub const fn h(self) -> u8;                 // 5, 10, 15, 20 or 25
    pub const fn leaf_count(self) -> u32;       // 2^h
    pub const fn public_key_len(self) -> usize; // 56
    pub const fn signature_len(self, LmotsParams) -> usize;
}

/// Borrowed, because the key lives in flash and copying it buys nothing.
pub struct PublicKey<'a>;
impl<'a> PublicKey<'a> {
    pub fn parse(&'a [u8]) -> Result<Self, Error>;   // validates types + length
    pub const fn lms_params(&self) -> LmsParams;
    pub const fn lmots_params(&self) -> LmotsParams;
    pub fn key_id(&self) -> Result<&'a [u8; 16], Error>;
    pub fn root(&self) -> Result<&'a [u8], Error>;
    pub const fn as_bytes(&self) -> &'a [u8];
    pub const fn signature_len(&self) -> usize;      // before hashing anything
}

pub fn verify(&PublicKey, message: &[u8], signature: &[u8]) -> Verified;
pub fn verify_chunked(&PublicKey, &mut dyn Iterator<Item = &[u8]>, &[u8]) -> Verified;
pub fn recompute_root(&PublicKey, &mut dyn Iterator<Item = &[u8]>, &[u8])
    -> Result<[u8; 32], Error>;                      // for a root held in OTP
pub fn public_key_len(&[u8]) -> Result<usize, Error>; // length probes, for HSS
pub fn signature_len(&[u8]) -> Result<usize, Error>;

// pqverify::lms::lmots — RFC 8554 Algorithm 4b, exposed for testing/reuse
pub fn public_key_candidate(LmotsParams, &[u8; 16], leaf: u32, &[u8],
                            &mut dyn Iterator<Item = &[u8]>)
    -> Result<[u8; 32], Error>;

// ── pqverify::hss ───────────────────────────────────────────────────────────
pub const MAX_LEVELS: u32 = 8;
pub fn levels(public_key: &[u8]) -> Result<u32, Error>;
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Verified;
pub fn verify_chunked(&[u8], &mut dyn Iterator<Item = &[u8]>, &[u8]) -> Verified;

// ── pqverify::fi — fault-injection hardening for the accept/reject branch ───
// (the full surface is larger; these are the entry points a bootloader uses)
pub fn verify_lms_redundant_checked(&lms::PublicKey, &[u8], &[u8],
                                    &mut impl FaultEntropy) -> Verified;
pub fn verify_lms_redundant(..) -> Result<VerifyVerdict, Error>; // Ok != valid
pub fn commit_on_accept_cell(&VerdictCell, &mut impl FaultEntropy, impl FnOnce)
    -> Result<Commitment<R>, Error>;
pub fn claimed_lms_leaf_index(signature: &[u8]) -> Result<u32, Error>;
pub fn claimed_hss_leaf_index(public_key: &[u8], sig: &[u8]) -> Result<u32, Error>;

// ── pqverify::mldsa (feature = "mldsa") ─────────────────────────────────────
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
pub const fn is_available() -> bool;             // check at startup, not on failure
pub fn verify_ml_dsa_44(pk: &[u8], msg: &[u8], sig: &[u8]) -> Verified;
pub fn verify_ml_dsa_44_with_context(pk: &[u8], msg: &[u8], sig: &[u8],
                                     ctx: &[u8]) -> Verified;
```

### Notes for callers

* **`verify_chunked` is the one that matters on hardware.** The message is
  hashed in order from an iterator of chunks, so a multi-megabyte firmware image
  can be read out of external flash a page at a time and never held in RAM. The
  chunking is free to follow the storage geometry; it does not change the
  result. `verify` is a one-chunk convenience wrapper.
* **An HSS public key is not an LMS public key.** HSS is `u32 levels ||
  lms_public_key` (60 bytes); LMS is the bare 56. Passing one to the other's
  entry point is rejected — `lms::PublicKey::parse` on an HSS key reports
  `UnsupportedParameterSet`, because it reads the level count where it expects a
  typecode.
* **A signature cannot choose its own parameter set.** The embedded LM-OTS and
  LMS typecodes must match the public key's, not merely be valid, so a signature
  cannot downgrade to a weaker set than the key was issued for.
* **Trailing bytes are rejected, not ignored**, in both keys and signatures. An
  encoding that accepts appended junk is malleable.
* **A one-level HSS key (`levels = 1`) is the normal issuance for a small
  device.** Each extra level costs one more LMS verification.
* Errors are deliberately coarse. A caller deciding whether to boot should treat
  every `Err` identically; the variants exist for diagnostics, and
  `NotCompiledIn` exists so "this device cannot check ML-DSA" is distinguishable
  from "this ML-DSA signature is bad".

The C ABI mirrors all of this in
[`crates/pqverify-ffi/include/pqverify.h`](crates/pqverify-ffi/include/pqverify.h):
`0` for success, negative `pqv_status` for failure, no allocation, no context
object, no init or cleanup call to forget.

---

## Dependencies

The verifier core has **one** cryptographic dependency, and it is not optional:

* `sha2` (`default-features = false`) — RFC 8554 is defined over SHA-256 and
  nothing else, so this one crate covers the entire hash-based path. On bare
  metal it is additionally built with `force-soft`. That is not a preference:
  `x86_64-unknown-none` disables SSE, and `sha2`'s x86 SHA-NI backend is written
  in SIMD vectors that LLVM then cannot legalise — the build fails with
  `Do not know how to split the result of this operator!`. Forcing the portable
  path also avoids runtime CPU detection in a bootloader, which would mean
  choosing between code paths only one of which was ever tested on the device.
* `fips204` — optional, off by default, for ML-DSA. **Not reimplemented here**;
  writing a second implementation of a signature scheme is how a vulnerability
  gets shipped.

Dev-only: `hex`, and `fips204` with `default-rng` for the ML-DSA round-trip
tests. Host-tool-only (`bench`): `anyhow`, `clap`, `serde`, `serde_json`.

Nothing else. No `alloc`, no `heapless`, no crypto framework.

---

## Testing

Counts from a run of each command at this revision. They go up as tests are
added, so treat the command as the claim:

```
cargo test --workspace                          193 passed, 3 ignored
cargo test -p pqverify --features mldsa         155 passed
cargo test -p pqverify                           95 passed
cargo test -p pqverify --release -- --ignored     3 passed (22,448 mutations)
make test-c                                      32 cases through the C ABI
```

(`--workspace` picks up the ML-DSA tests even without `--features mldsa`, for
the feature-unification reason noted under *Two expected build messages*, which
is why the first number is larger than the second.)

What is covered:

* **Both official RFC 8554 Appendix F test cases**, as HSS, and decomposed into
  the pure single-tree LMS vectors they contain. Between them they exercise
  `h = 5` and `h = 10`, `w = 4` and `w = 8`, both the `ls = 0` and `ls = 4`
  checksum shifts, and both parities of Merkle path step.
* **Every single-bit mutation** of the Test Case 1 message (162 × 8 = 1,296)
  and signature (2644 × 8 = 21,152) is rejected — 22,448 cases, exhaustive, not
* **HSS is exercised only at depth 2** (both official RFC 8554 vectors are
  two-level; there is no multi-level vector and no signer in-tree). The
  one-level path now has positive coverage, and levels >= 3 have build +
  no-panic rejection coverage only.
  sampled. The default `cargo test` run covers a named subset touching every
  structural field plus a stride; the full sweep is the two `--ignored` tests.
* Tampered and substituted public keys; cross-vector part swaps; truncation and
  extension; empty inputs; a leaf index past the end of the tree (including
  `u32::MAX`); signatures naming a different parameter set than their key;
  unregistered typecodes; HSS level-count disagreement.
* Chunked hashing agrees with contiguous hashing at eleven chunk sizes from 1
  byte up, including empty chunks.
* The hand-written C header, compiled by a C compiler with `-Wall -Wextra
  -Werror` and called through. Nothing else can catch a wrong prototype there.

What is **not** covered, stated plainly: `w ∈ {1, 2}` and `h ∈ {15, 20, 25}`
(no official vectors exist); execution on any real microcontroller; timing side
channels. Execution under QEMU *is* covered, by `bench` — but as a cost
measurement on the two ARM targets, not as a correctness test, and an emulator
is not silicon.

---

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
* MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option — the same `MIT OR Apache-2.0` as the rest of Alienbeing LLC's
Rust work. Unless you state otherwise, any contribution you intentionally
submit for inclusion is licensed the same way, with no additional terms.
