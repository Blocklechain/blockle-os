# ci-phase2 — QEMU CI lane for the STM32F4 bring-up

This directory holds the qemu-ci lane of the Phase-2 bring-up scoped in
[`docs/phase2-stm32f4.md`](../docs/phase2-stm32f4.md). It does one thing: boot a
linked STM32F405 board image on QEMU's faithful `stm32f405_soc` model (machine
`netduinoplus2`) and turn the board's semihosting output into a pass/fail
verdict.

It does **not** build the board crate, define the linker script, or touch the
verifier (`crates/pqverify*`) — those are other lanes. This lane consumes the
Phase-1 verifier only through the board image that calls it.

## Files

- **`run-qemu.sh`** — launches `qemu-system-arm -machine netduinoplus2
  -nographic -semihosting-config enable=on,target=native -kernel <image.elf>`,
  captures the semihosting console, and decides PASS/FAIL from markers in it,
  never from a timeout or an assumption. Portable across CI's bash 5 and macOS's
  bash 3.2.
- **`../.github/workflows/phase2-stm32f4.yml`** — installs the
  `thumbv7em-none-eabihf` target and `qemu-system-arm`, confirms the machine is
  modelled, builds the board crate, and runs `run-qemu.sh` on the ELF.

## The semihosting contract `run-qemu.sh` reads

The board image is expected to speak the same `key=value` semihosting protocol
the measurement firmware uses (`bench/firmware/src/out.rs`): SYS_WRITEC for
output, SYS_EXIT to stop the machine. The verdict is:

| Condition | Verdict |
|---|---|
| sentinel line (`END`) absent | FAIL — partial output, discarded |
| `status=panic` / `status=hardfault` / `status=nmi` / `Lockup` present | FAIL — the image faulted |
| QEMU exited non-zero despite `END` | FAIL |
| a line `RESULT=FAIL` | FAIL |
| a line `RESULT=PASS` | **PASS** |
| no `RESULT=` line, every numeric `status=<n>` is `0` (≥1 present) | **PASS** |
| finished but no `RESULT=` and no numeric `status=` | FAIL — inconclusive |

A board image that runs both a valid-verify case and a tamper-reject case
should print `RESULT=PASS` just before `END` once both behaved. An image that
reuses the bench harness verbatim (`status=0` + `END`) is accepted as-is.

Exit codes: `0` PASS, `1` FAIL/inconclusive, `2` usage/environment error,
`124` timeout.

## Wiring the board crate (integrator)

`run-qemu.sh` takes any ELF; the workflow needs to know which crate builds it.
Those are env vars at the top of `phase2-stm32f4.yml` with placeholder defaults:

- `BOARD_MANIFEST` — manifest of the STM32F405 board crate (default
  `ci-phase2/stm32f405-board/Cargo.toml`).
- `BOARD_BIN` — the `[[bin]]` name to boot (default `stm32f405-verify`).
- `BOARD_TARGET` — `thumbv7em-none-eabihf` (the part's ISA; not a new triple).

Point the first two at whatever the board-crate / linker-script lanes actually
produced. Until then the workflow's "Resolve board crate" step fails with
instructions rather than passing green.

## Local use

```sh
# build the board image however the board-crate lane documents, then:
ci-phase2/run-qemu.sh path/to/board-image.elf
# overrides:
QEMU_MACHINE=mps2-an386 QEMU_TIMEOUT=120 ci-phase2/run-qemu.sh image.elf
```
