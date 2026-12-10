# board-stm32f4 — STM32F405RGT6 Phase-2 verified-boot bring-up

A `no_std` bare-metal image that links the Phase-1 verifier (`pqverify`,
unmodified) and, on the STM32F405's **real** flash/SRAM map under QEMU's
`netduinoplus2` (STM32F405) model:

1. boots from the `0x00000000` flash alias,
2. verifies the RFC 8554 Appendix F Test Case 1 HSS signature (one-shot
   `hss::verify` over the in-flash image — the path the plan recommends for an
   XIP part),
3. refuses a **tampered** image and the image under the **wrong trust root**,
4. reports the stack high-water mark and flash section sizes over semihosting.

It is the concrete answer to the plan's headline `measurable_under_qemu` item:
*does the image link against the STM32F405 map, boot via the alias, verify the
RFC vectors, and refuse a bad image?* See
[`docs/phase2-stm32f4.md`](../../docs/phase2-stm32f4.md) for the full scoping.

This is a **measurement / reference image, not a product** and not the Phase-3
boot stub: it reports and halts, it does not jump to a next stage.

## Build

This crate is its own workspace (so a root `cargo build --workspace` on the host
never tries to link a bare-metal image for the host). Build it from its own
directory; the target is pinned in `.cargo/config.toml`:

```sh
cd crates/board-stm32f4
cargo build --release
# -> target/thumbv7em-none-eabihf/release/board-stm32f4
```

## Run under QEMU

```sh
qemu-system-arm -machine netduinoplus2 -nographic \
  -semihosting-config enable=on,target=native \
  -kernel target/thumbv7em-none-eabihf/release/board-stm32f4
```

Expected output (addresses/sizes illustrative — confirm on first boot):

```
BOARD-STM32F4 1
target=thumbv7em-none-eabihf
part=STM32F405RGT6
qemu_machine=netduinoplus2
...
status=0
stack_bytes=<~1.5 KiB for HSS TC1>
saturated=0
verdict_good=AUTHORIZED
reject_tampered_status=3      # InvalidSignature — refused, as required
reject_wrongkey_status=3      # refused, as required
verdict=PASS
text_bytes=... rodata_bytes=... data_bytes=... flash_image_bytes=...
END
```

`verdict=PASS` is the single line to assert on: it means the good image was
accepted (`status=0`, not saturated) **and** both bad images were refused.

## What is and is not measured here

| Figure | How | Transfers to silicon? |
|---|---|---|
| Flash `.text`/`.rodata`/`.data` | ELF sections (authoritative); echoed at runtime as a self-check | yes — board-independent |
| Stack high-water | paint-`0xC0DEFACE`-and-scan over the contiguous SRAM window | yes — property of code+input |
| Instructions / verification | external TCG plugin (`bench/qemu-plugin/insncount.c`) between the `bench_marker_start`/`bench_marker_stop` symbols this image exports | yes — property of code+input |
| Functional correctness on the real map | boots via the alias, verifies the RFC vector, refuses tampered/wrong-key | this is the thing `netduinoplus2` adds |
| Cycles / wall-clock / energy | **not reported** — QEMU models no pipeline, flash wait states, or ART accelerator | `needs_silicon` |

### Instruction count

The image exports `bench_marker_start` and `bench_marker_stop` with the exact
names the existing bench driver and `insncount.c` look up in the ELF, so the
plugin counts this image unchanged. Only the good verification is bracketed by
the markers (the tamper and wrong-key checks run after the stop marker), so the
plugin must report exactly one open/close window.

## Honesty flags (carried from the plan)

* The QEMU `stm32f405_soc` flash/SRAM/CCM constants match the datasheet but are
  **confirm-on-first-boot**: no image has been booted on `netduinoplus2` for
  this part yet. If a constant differs in the installed QEMU build, `memory.x`
  is what changes and the first boot is what reveals it.
* The stack is kept in main SRAM (not CCM at `0x10000000`) for first bring-up,
  so the paint-and-scan watermark stays on one contiguous window. CCM stack
  isolation is a later hardening step.

## Not yet wired (later work items, outside this crate)

* Routing the decision through `blockle_boot::authorize` (the
  `#[must_use] Authorization` whose permissive variant is unconstructible except
  on a verified `Ok`). This image demonstrates the same accept/refuse semantics
  locally (`verdict_good`), but linking `crates/boot` for this target first
  needs that crate's `arm`/`none` entry code (`arch.rs`'s `__blockle_vector_table`
  global_asm and its `#[no_mangle] reset`) refactored so it does not collide
  with a board crate's own vector table and reset symbol — a `crates/boot`
  change, i.e. the Phase-3 `reset()` body, not a board-crate change.
* Splitting the write-protected stub (sector 0, 16 KiB) from the reflashable
  image slot at the 128 KiB sector boundary `0x08020000`, and reading a real
  firmware payload out of that slot instead of a bundled RFC vector.
* Anchoring the trust root in OTP at `0x1FFF7800` via `integration/rot`, and
  the anti-rollback security counter.
* A `netduinoplus2` Target/Runner in `bench` (and its memory map in the bench
  `build.rs`) so these figures land in `RESULTS.md` as a **distinct board row**,
  never conflated with the `mps2-an386` rows.
