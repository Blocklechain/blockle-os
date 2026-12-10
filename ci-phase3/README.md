# ci-phase3 — QEMU CI lane for the Phase-3 chain of trust

This directory holds the **ci-gates** lane of the Phase-3 bring-up scoped in
[`docs/phase3-boot-image.md`](../docs/phase3-boot-image.md). It does exactly one
thing: build each Phase-3 image however the sibling lanes produce it, boot it
under emulation, and turn the image's own console output into a PASS/FAIL
verdict — never from a timeout or an exit code alone.

It does **not** implement the stage-0 stub, the UEFI loader, the linker
scripts, or the OTP wiring, and it never touches the verifier
(`crates/pqverify` / `crates/pqverify-ffi`), which it consumes only through the
images that call it. Those are other lanes.

## What it establishes (and what it cannot)

Under emulation this lane is **functional correctness + layout/size only**:

- **MCU**: the stage-0 stub links against the real STM32F405 map and boots on
  QEMU's `netduinoplus2` (`stm32f405_soc`); the software-modelled `BRoT` OTP
  anchor check runs and the boot log reports `backend_class=SoftwareMock`;
  `authorize_boot` AUTHORIZES the good RFC 8554 vector image and REFUSES
  tampered / wrong-key / rolled-back ones; and (with `REQUIRE_HANDOFF=1`) stage
  1 prints its banner only *after* stage 0 authorised it.
- **UEFI**: the `blockle-boot-uefi` loader boots through OVMF firmware on `q35`,
  verifies a signed payload through `pqverify`, refuses a bad one, and reaches
  `ExitBootServices` / handoff only on `Verified`.

It establishes **none** of: cycles, wall-clock, energy, flash wait states / the
ART accelerator, real OTP fuse irreversibility or the 16 lock bytes, option-byte
write protection of sector 0, the thermometer counter's physical monotonicity,
glitch resistance, OVMF's own integrity, UEFI Secure Boot enrolment, or TPM/PCR
measured boot. Those are `needs-silicon` (plan §needs_silicon). **No script here
emits any such number**, and the MCU runner actively fails any image whose boot
log claims a non-`SoftwareMock` OTP backend under QEMU — an emulated anchor may
not masquerade as hardware.

## Files

- **`run-mcu.sh`** — boots a stage-0 stub ELF on `qemu-system-arm -machine
  netduinoplus2` with semihosting and reads the `key=value` verdict (same
  protocol as Phase 2's `ci-phase2/run-qemu.sh` and `bench/firmware/src/out.rs`).
- **`run-uefi.sh`** — assembles an ESP (`EFI/BOOT/BOOTX64.EFI`), locates OVMF
  (`OVMF_CODE` read-only + a writable copy of `OVMF_VARS`), boots
  `qemu-system-x86_64 -machine q35 … -drive format=raw,file=fat:rw:<esp>`, and
  reads the serial verdict.
- **`../.github/workflows/phase3.yml`** — installs the targets + QEMU (+OVMF),
  confirms the machines are modelled, builds each image from the sibling lanes'
  crate/bin/feature, and runs the two scripts.

## The verdict contract

Both runners read a bracketed run ending in a sentinel line (`END`) and decide:

| Signal | Verdict |
|---|---|
| sentinel absent | FAIL — partial output, discarded |
| fault marker (`status=panic/hardfault/nmi`, `Lockup`, `PANIC`, `EFI_ERROR`, triple fault) | FAIL |
| (MCU) a `backend_class=` line that is not `SoftwareMock` | FAIL — emulated OTP posing as hardware |
| QEMU exited non-zero despite the sentinel | FAIL |
| a line `RESULT=FAIL` | FAIL |
| (MCU, `REQUIRE_HANDOFF=1`) stage-1 banner not after the stage-0 authorise marker | FAIL |
| (UEFI, `REQUIRE_EXITBS=1`) no `ExitBootServices` marker | FAIL |
| a line `RESULT=PASS` (+ the above all held) | **PASS** |
| (MCU) no `RESULT=` but every numeric `status=<n>` is `0` (≥1 present) | **PASS** |
| finished but no positive success signal | FAIL — inconclusive |

**Exit codes:** `0` PASS, `1` FAIL/inconclusive, `2` usage error, `3`
**could-not-run** (toolchain / QEMU machine / OVMF absent — tolerant, surfaced
as a neutral "not a PASS" state, never green-on-nothing), `124` timeout.

The `could-not-run` tolerance is deliberate and bounded: it covers a missing
toolchain, QEMU machine, or OVMF only. A *wired* image that boots and declares
nothing is a FAIL, because "it did not crash" is not the claim this lane makes.

## Local use

```sh
# MCU: build the stage-0 stub however the MCU lane documents, then:
ci-phase3/run-mcu.sh path/to/blockle-boot-stub.elf
REQUIRE_HANDOFF=1 ci-phase3/run-mcu.sh path/to/stub.elf     # enforce the handoff order

# UEFI: build the loader for x86_64-unknown-uefi, then:
ci-phase3/run-uefi.sh path/to/blockle-boot-uefi.efi
OVMF_CODE=/path/OVMF_CODE.fd OVMF_VARS=/path/OVMF_VARS.fd \
  ESP_EXTRA_DIR=path/to/payload-dir ci-phase3/run-uefi.sh loader.efi
```

## Wiring the images (integrator / sibling lanes)

The two scripts take any ELF/`.efi`; the workflow needs to know which crate
builds each. Those are env vars at the top of each job in `phase3.yml`:

- **MCU** — `BOOT_MANIFEST` (default `crates/boot/Cargo.toml`), `BOOT_BIN`
  (default `blockle-boot-stub`), `BOOT_FEATURES` (default `stage0-stub`),
  `STUB_LDSCRIPT` (default `crates/boot/link/stm32f405-stub.ld`),
  `BOARD_TARGET` (`thumbv7em-none-eabihf`). Flip `REQUIRE_HANDOFF` to `1` once
  the stub emits the `STAGE0=authorized` / `STAGE1=` markers.
- **UEFI** — `UEFI_MANIFEST` (default `crates/boot/Cargo.toml`), `UEFI_BIN`
  (default `blockle-boot-uefi`), `UEFI_FEATURES` (default `uefi-loader`),
  `UEFI_TARGET` (`x86_64-unknown-uefi`).

Until a sibling lane lands the corresponding `[[bin]]` (the Phase-3 `reset()`
body and `efi_main` loader are a *plan* today — `crates/boot::reset()` is
`hang()` and `efi_main()` returns `EFI_UNSUPPORTED`), the workflow's
"Resolve …" step reports **COULD NOT RUN** (neutral, green, explicitly not a
PASS) rather than failing the tree or passing green on nothing. This mirrors the
Makefile's `phase2-board` tolerance.

## Makefile targets (added by the integrator)

This lane adds no shared-Makefile edits itself. The integrator wires two thin
wrappers into the root `Makefile`, in the `phase2-board` style (tolerant on a
missing target/QEMU, loud on a real failure). The exact recipes are listed for
the integrator alongside this lane's handoff; they build the sibling image and
invoke `ci-phase3/run-mcu.sh` / `ci-phase3/run-uefi.sh`, exactly as the workflow
does, so `make phase3-mcu` and `make phase3-uefi` reproduce CI locally.
