# phase2-stm32f4-harness

Per-board measurement harness for the BlockleOS Phase-2 STM32F405 / netduinoplus2
bring-up. It parses a linked board image and the QEMU semihosting output of its
runs into four honest numbers and refuses the three an emulator cannot honestly
produce.

This is the **per-board-harness lane** of Phase 2. It lives in its own
subdirectory and is a standalone crate (note the empty `[workspace]` table in
`Cargo.toml`, the same device `tools/fi-codegen-probe` uses) so that building it
never perturbs the root workspace while other Phase-2 lanes are in flight.

## What it measures, and what it refuses

| measured (transfers to silicon) | from |
|---|---|
| `.text`, `.rodata`, `.vector_table`, `.data`, **flash total** | section headers of the linked ELF |
| linked against the real STM32F405 map | the `.vector_table` load address = `0x0800_0000` |
| stack high-water | the firmware's `0xC0DEFACE` paint-and-scan, over semihosting |
| instructions / verify | the QEMU TCG plugin's `INSNCOUNT` line |
| fits 1 MiB flash / 128 KiB SRAM | arithmetic over the above (netduinoplus2 only) |

| **refused — always `not measured`** | why |
|---|---|
| cycles / verify | needs the Cortex-M4 pipeline + flash wait states + ART at ≤168 MHz; QEMU models none |
| wall-clock / verify | a function of cycles and core clock; nothing to derive it from |
| energy / verify | needs a current-sense amp on the core rail with idle baseline subtracted |

The refusals are **structural**: the three fields can only be constructed
`Absent` (see `report::refused`), so no code path can fill them from emulation.

## Honesty pattern

Reused from the Phase-1 harness (`bench/`):

- every quantity is a `Measured<T>` — a reading *with its method*, or an absence
  *with its reason*; there is no `Estimated` variant for a guess to live in;
- a run is read only if it reached `END`, reported `status=0`, `saturated=0`,
  a plausible `headroom_bytes` (anti-undercount), and the op/target the caller
  asked for; an instruction count is read only if the plugin saw exactly one
  marker window and it closed;
- a figure taken on the oversized `mps2-an386` ruler board is never turned into
  a "fits the STM32F405" verdict — that verdict is computed only for the real
  map (`netduinoplus2`), and the STM32F405 model constants carry the repo's
  "confirm on first boot" flag;
- the harness links `pqverify` and calls its **unmodified public API**
  (`hss::verify`, `hss::levels`) on the RFC 8554 Appendix F vectors plus a
  tamper case, and refuses to credit a firmware `status=0` unless that
  self-check passes.

It never builds or runs anything: the integrator and the qemu-ci lane own
building the firmware and spawning QEMU (concurrent builds would fight over the
target lock). This tool is the parser and honesty gate on captured artifacts.

## Use

```sh
# plain run → stack high-water, status, saturation
qemu-system-arm -machine netduinoplus2 -nographic \
  -semihosting-config enable=on,target=native -kernel image.elf > run.log 2>&1

# plugin run → instructions between the markers
qemu-system-arm -machine netduinoplus2 -nographic \
  -semihosting-config enable=on,target=native \
  -plugin ./insncount.so,start=0x<start>,stop=0x<stop> -d plugin \
  -kernel image.elf > insn.log 2>&1

phase2-stm32f4-harness report --board netduinoplus2 \
  --elf image.elf --run run.log --insn insn.log \
  --expect-triple thumbv7em-none-eabihf --expect-op hss_verify_rfc8554_tc1
#   add --format json for machine output; --out <file> to write to disk
```

`--run`/`--insn` accept `-` for stdin. Run it with no board available against the
clearly-synthetic logs in `samples/` to see the shape (those are NOT
measurements — see `samples/README.md`).

```sh
phase2-stm32f4-harness selfcheck   # just the pqverify RFC 8554 self-check
cargo test                         # parser, honesty checks, and the self-check
```

## Exit status

`report` exits non-zero if the `pqverify` self-check fails — a linked verifier
that mis-handles a known vector makes every board figure untrustworthy, so CI
should treat it as a hard failure even though a report was printed.
