# Phase 2 bring-up target: STM32F4 / Cortex-M4F

**Status: reference / prototype target, chosen for Phase-2 bring-up. Everything
below that is a number is either (a) a part datasheet fact, (b) a QEMU model
fact to be confirmed on first boot, or (c) marked *needs silicon*. Nothing here
has been run on hardware. The cost figures that already exist for the
`thumbv7em-none-eabihf` instruction set live in [`bench/RESULTS.md`](../bench/RESULTS.md)
and are not restated here.**

This document scopes *one concrete part* so that Phase 2 ("Microcontroller
verified boot") stops being generic. It does not change the verifier. Per the
phase rule in the top-level [README](../README.md#phase-plan), later phases
consume `pqverify` and never modify it; this plan touches only board/boot
scaffolding (`crates/boot`, `bench/firmware`, `integration/`) and **must not
modify `crates/pqverify` or `crates/pqverify-ffi`.**

---

## 1. Why this part

The task is a *representative* Cortex-M4F part, not a survey. The choice is the
**STM32F405RGT6**, because:

* It is the exemplar named in the Cortex-M4F-class energy row of
  `bench/RESULTS.md` ("STM32F4, nRF52840"), so picking it keeps the Phase-2
  per-board work aligned with a figure the project already expects to fill in.
* QEMU models it directly as the `netduinoplus2` machine (see §2), so the
  *real* flash and SRAM address map can be exercised under emulation — not a
  generic FPGA map that happens to run Cortex-M4 code.
* It is mainstream (ART Flash accelerator, FPU, 1 MiB flash, 192 KiB RAM),
  which is comfortably above the floor for LMS/HSS and large enough that even
  ML-DSA-44's ~74 KiB stack (`bench/RESULTS.md`) *fits*, so the part can be used
  to measure both the default and the opt-in path.

The verifier's required ARM targets are unchanged: `thumbv6m-none-eabi` (the
Cortex-M0+ floor) and `thumbv7em-none-eabihf` (this part's instruction set).
The STM32F405 is a *specialisation* of the existing `thumbv7em-none-eabihf`
target with a real memory map, not a new Rust target triple.

---

## 2. QEMU machine

**Primary: `netduinoplus2`** (`qemu-system-arm -machine netduinoplus2`).

Confirmed present in the installed emulator:

```
$ qemu-system-arm --version
QEMU emulator version 11.1.3
$ qemu-system-arm -machine help | grep -i stm32f4
netduinoplus2        Netduino Plus 2 Machine (Cortex-M4)
```

`netduinoplus2` instantiates QEMU's `stm32f405_soc`, i.e. it *is* an STM32F405
model: Cortex-M4F, the STM32F4 flash/SRAM address map, and the STM32 USART,
RCC, SYSCFG and GPIO peripherals. That is the reason to prefer it over the
generic `mps2-an386` the existing bench uses: the board enforces the part's
actual addresses, so a linker script that is wrong for an STM32F405 fails to
boot here instead of booting on a map no real part has.

The machine pins its own CPU type (Cortex-M4F) and rejects `-cpu`, the same way
`mps2-an386` does. Semihosting (`-semihosting-config enable=on,target=native`,
the BKPT 0xAB path the bench firmware already uses to print `key=value`
output) works on any Cortex-M under QEMU and is the measurement transport;
the modeled USART is the transport a *real* board would use and is available
for a later UART-based bring-up.

Launch shape (mirrors `bench/src/firmware.rs`):

```
qemu-system-arm -machine netduinoplus2 -nographic \
  -semihosting-config enable=on,target=native \
  -kernel <image.elf>
```

**Secondary: `mps2-an386`** (ARM MPS2 AN386, Cortex-M4, 4 MiB SRAM) — the board
the existing `thumbv7em-none-eabihf` bench firmware already runs on. Keep it for
one job only: watermarking an operation whose stack requirement needs headroom
the real part does not have to spare (ML-DSA-44's ~74 KiB). The stack
high-water mark and the instruction count for any operation that fits on *both*
boards are byte-identical between them — that is asserted in
`bench/src/firmware.rs` for the HSS figure and is the property that lets the two
boards coexist. `netduinoplus2` is where the *real-map* bring-up and the
"does it fit the STM32F405 budget" question are answered; `mps2-an386` is only a
bigger ruler for the one operation that overflows the real board's paint window.

**Rejected:** `olimex-stm32-h405` (also an STM32F405 Cortex-M4 model) is
equally faithful but less commonly referenced; `netduinoplus2` is the better-
known handle for the same SoC. `lm3s6965evb` (the M0+ board, `-cpu cortex-m0`)
is wrong-ISA for this part. `mps2-an500`/`an505` are M7/M33.

### QEMU-model facts to confirm on first boot

These are the `stm32f405_soc` constants as QEMU models the part. They match the
datasheet, but the repo's rule is that a number is confirmed or it says so, and
none of these has been observed booting yet:

* Flash 1 MiB at `0x0800_0000`, **aliased at `0x0000_0000`** (so the Cortex-M
  reset fetch of the initial SP and reset vector from address 0 lands in the
  flash image — see §4).
* Main SRAM 128 KiB at `0x2000_0000`.
* CCM RAM 64 KiB at `0x1000_0000`.

If any differs in this exact QEMU build, the linker script in §3 is what has to
change, and the first boot is what reveals it.

---

## 3. Memory map (STM32F405RGT6)

Datasheet map for the representative part. This is the map the Phase-2 linker
script targets; it is *not* the generic `0x0000_0000`-based map in
`bench/firmware/link/thumb.ld.in`, which is why this part needs its own script.

| Region | Base | Size | Notes |
|---|---|---|---|
| Flash (main) | `0x0800_0000` | 1 MiB (1,024 KiB) | XIP; aliased to `0x0000_0000` when BOOT0 selects flash |
| Flash alias | `0x0000_0000` | 1 MiB | boot alias of main flash; the reset vector is fetched here |
| System memory (ST ROM bootloader) | `0x1FFF_0000` | 30 KiB | DFU/UART ST loader; not used by verified boot |
| OTP area | `0x1FFF_7800` | 512 B + 16 lock bytes | **root-of-trust anchor digest** lives here (see §5) |
| Option bytes | `0x1FFF_C000` | 16 B | read/write protection, BOR level |
| SRAM1 + SRAM2 | `0x2000_0000` | 128 KiB (112 + 16, contiguous) | general RAM; `.data`, `.bss`, stack |
| CCM data RAM | `0x1000_0000` | 64 KiB | CPU-only (no DMA); candidate for stack isolation, but see caveat |

### Flash sector geometry (non-uniform — this matters for image slots)

STM32F4 flash is **not** uniform. The sector layout drives where a
write-protected bootloader ends and a reflashable image slot can begin:

| Sectors | Each | Range |
|---|---|---|
| 0–3 | 16 KiB | `0x0800_0000`–`0x0800_FFFF` |
| 4 | 64 KiB | `0x0801_0000`–`0x0801_FFFF` |
| 5–11 | 128 KiB | `0x0802_0000`–`0x080F_FFFF` |

Proposed Phase-2 layout (one image, room to grow to MCUboot's slot model):

```
0x0800_0000  sector 0   16 KiB   verified-boot stub (this crate), write-protected
0x0800_4000  sectors1-3 48 KiB   reserved / stub growth + HSS trust key blob
0x0801_0000  sector 4   64 KiB   reserved
0x0802_0000  sector 5  128 KiB   image slot: firmware payload + signature TLV
...                               (further 128 KiB sectors extend the slot)
```

The write-protected first sector is the hardware anchor of the chain: the stub
that runs the verifier cannot itself be the thing an attacker replaces. The
HSS public key (60 B) or its SHA-256 digest is pinned per §5.

### RAM budget

| Operation (from `bench/RESULTS.md`, `thumbv7em-none-eabihf`) | Stack high-water | Fits 128 KiB SRAM? |
|---|---:|---|
| LMS verify, 1 level, h=5 w=8 | ~1.4 KiB | yes, trivially |
| HSS verify, 2 levels (TC1) | ~1.5 KiB | yes, trivially |
| ML-DSA-44 verify (FIPS 204) | ~74 KiB | yes, but ~54 KiB headroom — tight |

LMS/HSS, the default path, leaves essentially all of SRAM free. ML-DSA-44 fits
the real part but is tight; it is the opt-in path and should be watermarked on
`mps2-an386` where the paint window has headroom (see §2). The streaming
message path adds only `lms::SCRATCH_LEN` = 162 B (Rust) / `PQV_STREAM_SCRATCH_MIN`
= 32 B minimum chunk buffer (C) regardless of image size.

**CCM caveat:** CCM RAM at `0x1000_0000` is attractive for an isolated stack
(no DMA can reach it), but (1) QEMU's model of it should be confirmed before
relying on it, and (2) a stack split across CCM and main SRAM complicates the
paint-and-scan watermark because the scan assumes one contiguous window. For
first bring-up, put the stack in main SRAM so the existing measurement
technique transfers unchanged; CCM isolation is a later hardening step.

---

## 4. Boot → verifier API contract

Two callers, one verifier. Phase-2 bring-up on this part is the Rust path; the
C path is what the `integration/` layer already targets.

### Reset and entry

Cortex-M boots by loading two words from address `0x0000_0000` (the flash
alias): the initial stack pointer, then the reset handler address. That vector
table is the data at a fixed address emitted by `crates/boot/src/arch.rs`
(`__blockle_vector_table`, with `_estack` supplied by the linker script). The
Phase-2 linker script for this part defines `_estack = 0x2000_0000 + 128 KiB`
and places `.vector_table` at `0x0800_0000`. `crates/boot::reset()` is today a
stub (`hang()`); the Phase-2/3 body is: set up the vector table, locate the
image slot and its signature, call `authorize()`, then jump or spin.

### The decision point (Rust, `blockle-boot` links `pqverify` as a crate)

```rust
blockle_boot::authorize(root: &TrustRoot, image: &[u8], signature: &[u8])
    -> Authorization   // Verified(VerifiedImage) | Rejected(Error)
```

`Authorization` is `#[must_use]`, has no `Default`, no `From<bool>`, and its
permissive variant is unconstructible except by a verification that returned
`Ok`. A boot flow that forgets to check it does not compile. `authorize()`
routes through `pqverify::hss::verify`.

Underneath, `pqverify` offers three shapes; the choice is dictated by where the
image lives:

| Entry point | Message delivery | Scratch | Use on STM32F405 when |
|---|---|---|---|
| `hss::verify(pk, msg, sig)` | `&[u8]` already addressable | none | **internal flash (default)** — the slot is XIP at `0x0802_0000`, so a `&[u8]` over it is free |
| `hss::verify_chunked(pk, &mut iter, sig)` | message as an iterator of `&[u8]` | 162 B stack (`SCRATCH_LEN`) | image in external QSPI/SD, or read a page at a time |
| `hss::verify_streaming(pk, &mut iter, &mut reader, scratch)` | message *and* signature streamed | caller buffer ≥ `SCRATCH_LEN` | neither image nor signature is to be fully buffered |

**Recommendation for this part:** internal flash is memory-mapped, so the
one-shot `hss::verify` over a slice pointing into the XIP slot is the correct
default — no reader, no scratch, simplest path. Reserve the streaming path for a
future external-flash variant. `authorize()`'s own doc already notes its
signature will move to a reader form when the image-doesn't-fit-RAM case lands;
callers depend on the `Authorization` return type, not the argument list.

### The decision point (C, MCUboot / PSA — the `integration/` path)

ABI version 2, from `crates/pqverify-ffi/include/pqverify.h`:

* Optional liveness/self-test at startup: `pqverify_init(&{abi_version=2, flags})`;
  `PQV_INIT_FLAG_SELFTEST` runs the RFC 8554 TC1 known-answer test.
* One-shot: `pqverify_hss_verify(pk, pk_len, msg, msg_len, sig, sig_len)` — the
  natural call for an XIP slot, `msg` pointing at `0x0802_0000`.
* Streaming: `pqverify_hss_verify_streaming(pk, pk_len, read_fn, ctx, scratch,
  scratch_len≥32, sig, sig_len)` — `read_fn` has the shape of a flash driver
  (`int read(void *ctx, uint8_t *dst, size_t cap, size_t *out_len)`), image read
  exactly once, chunk boundaries free to follow page geometry.
* Sizing a flash read before fetching: `pqverify_hss_levels`,
  `pqverify_lms_signature_len`, `pqverify_lms_public_key_len`.
* Only `PQV_OK` (0) means proceed; every negative code means do not boot and log
  the specific value. A reader failure (`PQV_READER_FAILED`) takes precedence
  over the cryptographic verdict so a failing flash part is not mistaken for a
  tampered image.

### Trust root

The HSS public key (or, uniformly across schemes, its 32-byte SHA-256 digest)
is anchored via `integration/rot`: the digest lives in the OTP region at
`0x1FFF_7800`, the key blob in a write-protected flash sector, and at boot the
key is hashed and fault-hardened-compared against the OTP digest before it is
handed to `TrustRoot::new`. `TrustRoot` validates the key is well-formed HSS at
startup so a corrupted root is reported immediately, not on first update.
Anti-rollback uses the thermometer-coded security counter in the same OTP
layout (`integration/rot/src/layout.rs`).

---

## 5. What is honestly measurable under QEMU vs what needs silicon

The division follows the rule the whole repo is built on: an emulator is a
*functional* model with no pipeline, wait-state, bus or power model, so it
answers "what does the code do and how big is it", never "how long or how much
energy".

### Measurable under QEMU (`netduinoplus2`, and `mps2-an386` for the ML-DSA stack)

* **Flash size** — `.text` / `.rodata` / `.data` section sizes of the linked
  image, read from the ELF. Board-independent; transfers to silicon verbatim.
  New here vs. existing results: these sizes linked against the *real* STM32F405
  map (vector table at `0x0800_0000`, `--gc-sections`).
* **Stack high-water mark** — paint `0xC0DEFACE` from `_paint_floor` to the live
  SP, run one verify, scan upward for the first changed word. LMS/HSS (~1.5 KiB)
  fits the real board's paint window directly on `netduinoplus2`; ML-DSA-44
  (~74 KiB) should be watermarked on `mps2-an386` for headroom. Transfers to
  silicon — it is a property of the compiled code and the input.
* **Instructions per verification** — exact guest-instruction count between two
  marker symbols via the TCG plugin (`bench/qemu-plugin/insncount.c`). A
  property of the compiled code and input; transfers to silicon in the sense
  that the same image executes the same instructions in the same order.
* **Functional correctness on the real map** — that the image *links* against
  the STM32F405 flash/SRAM map, boots from the `0x0000_0000` alias, verifies the
  RFC 8554 Appendix F vectors, and *refuses* a tampered image / wrong-key
  signature. This is the headline thing `netduinoplus2` adds over the generic
  bench board: "it fits and boots on the STM32F405 address map."
* **"Fits the budget"** — that the linked image is within the 1 MiB flash and
  the stack high-water plus statics are within 128 KiB SRAM for the chosen path.

### Needs silicon (QEMU cannot answer; stays `not measured`)

* **Cycles per verification** — depends on the Cortex-M4 pipeline and, decisively
  on this part, the **flash wait states and the ART accelerator / prefetch** at
  up to 168 MHz. QEMU models none of these. No instructions→cycles conversion is
  offered.
* **Wall-clock time** — a function of cycles and the configured core clock
  (up to 168 MHz). Not derivable from an emulator.
* **Energy per verification** — needs a current-sense amplifier across the core
  supply rail on a powered part, with the idle baseline subtracted. This is the
  figure that decides whether a coin cell survives the warranty, and it is the
  one figure no amount of arithmetic on the instruction count can produce. The
  Cortex-M4F-class row in `bench/RESULTS.md` already names STM32F4 and reads
  `not measured`; this part is how that row gets filled, on a bench that does
  not yet exist.
* **ART accelerator / flash prefetch effects**, **real OTP lock & write-protect
  semantics** (QEMU does not model fuse irreversibility or the anti-rollback
  counter's one-way behaviour), and **fault-injection / glitch resistance** of
  the hardened compare in `pqverify::fi` (no glitch campaign has been run on any
  part; the module claims no success-rate figure).

---

## 6. Phase-2 work items this scoping implies

Not built here — this document is the plan. In dependency order:

1. **A per-part linker script** for the STM32F405 map (flash `0x0800_0000`
   1 MiB, SRAM `0x2000_0000` 128 KiB, `.vector_table` at flash base, `_estack`
   at top of SRAM, `_paint_floor` for the watermark). A new script, because
   `bench/firmware/link/thumb.ld.in` is `0x0000_0000`-based. Lives under
   `crates/boot/link/` (Phase 3 fills the stub body) or as a `netduinoplus2`
   variant in `bench/firmware`.
2. **A `netduinoplus2` runner** entry in `bench/src/firmware.rs` (`Target`/`Runner`)
   and the matching memory map in `bench/firmware/build.rs`, so the STM32F405
   real-map figures join `bench/RESULTS.md` alongside the existing `mps2-an386`
   ones — clearly labelled as a different board so the two are never conflated.
3. **The `reset()` body** in `crates/boot` (currently `hang()`): locate the image
   slot, call `authorize()`, jump or spin. This is Phase 3 ("bootable image")
   and depends on item 1.
4. **Wire the trust root** through `integration/rot` to the OTP region at
   `0x1FFF_7800` and a write-protected key sector.

None of the above modifies `crates/pqverify` or `crates/pqverify-ffi`.

---

*Reference target for Phase-2 bring-up. Measured under emulation pending
real-silicon validation. Cycles, wall-clock and energy on this part are
`not measured` and stay that way until a board and a current-sense bench exist.*
