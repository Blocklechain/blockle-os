# Synthetic sample inputs — NOT measurements

Every file in this directory is **hand-written to exercise the parser**, with
deliberately round, obviously-fake numbers. They are not readings from any
board, real or emulated, and nothing derived from them is a measurement.

They exist for two reasons:

1. so the parser and its honesty checks can be run end-to-end before the
   Phase-2 linker script and the netduinoplus2 runner exist (those are other
   lanes), and
2. so the qemu-ci lane has a concrete input shape to target.

The moment a real board image and real captured QEMU output exist, the harness
is run against *those*, and these samples go nowhere near a published figure.

## Files

| file | what it stands in for |
|---|---|
| `example-synthetic-run.log` | a plain `qemu-system-arm -machine netduinoplus2` run (stack high-water, status, saturation) |
| `example-synthetic-insn.log` | the same run under `bench/qemu-plugin/insncount.c` (the `INSNCOUNT` line) |

## Try it

```sh
cd tools/phase2-stm32f4/harness
cargo run -- report --board netduinoplus2 \
  --run samples/example-synthetic-run.log \
  --insn samples/example-synthetic-insn.log \
  --expect-triple thumbv7em-none-eabihf \
  --expect-op hss_verify_rfc8554_tc1
```

No `--elf` is given, so the flash and budget rows correctly read `not measured`
("no linked image supplied") rather than inventing a size. The cycles,
wall-clock and energy rows read `not measured` no matter what is supplied.
