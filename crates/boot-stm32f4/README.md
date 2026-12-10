# boot-stm32f4 — Phase-3 two-stage signed-boot chain (STM32F405RGT6)

**Status: emulated bring-up image. Everything here that is a number, an address,
or a behaviour is either (a) a part datasheet fact, (b) a QEMU-model fact to be
confirmed on first boot, or (c) marked *needs silicon*. No fuse in this image is
irreversible, no sector is write-protected in hardware, and cycles/wall-clock/
energy are `not measured` and stay that way until a board and a current-sense
bench exist.** This crate consumes `pqverify` through its public API only and
modifies neither `crates/pqverify` nor `crates/pqverify-ffi` (the one structural
phase rule). It is the lane that implements docs/phase3-boot-image.md §4 — the
`reset()` body Phase 2 left stubbed — for this part, self-contained so it does
not touch `crates/boot`'s own `reset`/vector-table symbols.

## What it is

The chain of trust the Phase-2 board image deferred: a **stage-0 verified-boot
stub** that reads a root-of-trust digest from a software-modeled OTP region,
verifies the signed image in the slot through the unmodified `pqverify` core
*and* the `blockle-rot` anti-rollback counter, and jumps to a verified **stage-1
image** only on success — then reports a `RESULT=PASS/FAIL` verdict over
semihosting that `ci-phase2/run-qemu.sh` reads.

```
Stage 0  (crates/boot's role, here as boot-stm32f4)   sector 0, 16 KiB @ 0x08000000
  reset  -> init .bss/.data
         -> open the software-modeled OTP, read the BRoT header -> Policy
         -> provision slot 0 with SHA-256(root-key record) + the device counter
         -> authorize_boot:  anchor  (key hashed, fault-hardened-compared to digest)
                           +  rollback (image counter >= device floor)
                           +  signature (pqverify::hss::verify over the slot)
                             combined as fi verdicts, unanimous, NO early `if`
         -> take() the #[must_use] BootCommitment
               Verified -> VTOR/MSP/branch to the slot (the ONLY jump)
               Rejected -> RESULT=FAIL, halt (watchdog resets into the refusal)

Stage 1  reflashable image, its OWN vector table         sector 5 @ 0x08020000
  reset  -> prints its banner + RESULT=PASS + END
            (runs ONLY after stage 0 authorised it — the banner is the proof)
```

## What boots, and what the run proves (measurable under QEMU)

Booted on `qemu-system-arm -machine netduinoplus2` (QEMU's faithful
`stm32f405_soc`), the semihosting console shows:

* the stage-0 stub links against the real STM32F405 map and boots via the
  `0x00000000` flash alias;
* `backend_class=SoftwareMock` — the OTP anchor check ran against the modeled
  region and **says so** (see honesty below);
* `verdict_good=AUTHORIZED`; `reject_tampered`, `reject_wrongkey`,
  `reject_rollback` each `REFUSED(...)` — the good RFC-vector image is accepted
  and a tampered, a wrong-key, and a rolled-back image are each refused, the
  three verdict axes (signature, anchor, rollback) combined with no early branch;
* the end-to-end chain: stage 0 sets `VTOR`/`MSP` and branches, and stage 1
  prints `STAGE1 ...` and `RESULT=PASS` **only after** stage 0 authorised it —
  the handoff is real, not described;
* `stage0_flash_bytes` and whether the stub fits sector 0's 16 KiB — a property
  of the compiled code that transfers to silicon, **reported, not gated**.

The signed image is the **RFC 8554 Appendix F Test Case 1** payload + signature
+ public key — the exact bytes the verifier is already required to accept, from
its own `tests/vectors/`. **No new cryptographic code is introduced** (plan §1a):
the "image in the slot" is a byte-for-byte copy of a known-answer vector. The
negatives are the same Test Case 2 key (wrong key) and a one-bit flip (tampered)
the Phase-2 image uses.

## Honesty flags

* **The OTP is SOFTWARE-MODELED.** QEMU models no fuse — no irreversibility, no
  lock bits, and `netduinoplus2` is not expected to back `0x1FFF7800` with a
  distinct OTP peripheral. The root is provided through
  `blockle_rot::mock::MockOtp` (RAM), whose `BackendClass::SoftwareMock`
  propagates into the boot log, so the emulated OTP cannot masquerade as a
  hardware anchor. The anti-rollback *logic* (thermometer decode, the `>=`
  fault-hardened verdict, unanimous combination) runs and is exercised; physical
  one-wayness is `needs silicon`.
* **No cycles/time/energy.** QEMU-TCG models none of the STM32F4 pipeline, flash
  wait states, or the ART accelerator. None is reported.
* **`needs silicon`**: OTP fuse irreversibility and the 16 lock bytes at
  `0x1FFF7800` (and whether that address is backed at all under this QEMU build);
  sector-0 option-byte write protection (WRP) actually preventing a stub
  rewrite; the counter's physical monotonicity (the mock resets on drop); glitch
  resistance of the `fi` hardened compares and the `VTOR`/`MSP`/branch handoff;
  provisioning failures on a bench.
* **Single ELF for the demo.** Stage 1 shares this image's ELF so one `qemu
  -kernel` load exercises the whole chain; on silicon it is a separately-linked
  reflashable image in sector 5, and the shared semihosting helpers would be its
  own copy. The addresses (sector-0 stub, `0x08020000` slot) model the split;
  the write protection that makes the split a security boundary is needs-silicon.

## Build and run

Its own cargo workspace (like `crates/board-stm32f4` and `integration/rot`), so
the root `cargo build --workspace` does not try to link it for the host:

```
cd crates/boot-stm32f4
cargo build --release          # target pinned to thumbv7em-none-eabihf

qemu-system-arm -machine netduinoplus2 -nographic \
  -semihosting-config enable=on,target=native \
  -kernel target/thumbv7em-none-eabihf/release/boot-stm32f4

# or, for the gate verdict:
BOARD_IMAGE=target/thumbv7em-none-eabihf/release/boot-stm32f4 \
  ../../ci-phase2/run-qemu.sh
```

## Integrator handoff

* This crate is NOT a member of the root workspace (explicit members, same as
  `board-stm32f4`); nothing to add there.
* A Phase-3 CI lane (`.github/workflows/phase3.yml`, owned by the ci-gates lane)
  should build and boot this image exactly as `phase2-stm32f4.yml` does the
  board image, reusing `ci-phase2/run-qemu.sh` unchanged. Point it at
  `BOARD_MANIFEST=crates/boot-stm32f4/Cargo.toml`, `BOARD_BIN=boot-stm32f4`,
  `BOARD_TARGET=thumbv7em-none-eabihf`, `QEMU_MACHINE=netduinoplus2`. The gate
  already understands `RESULT=PASS`/`RESULT=FAIL` + the `END` sentinel.
* The root `Makefile`'s `phase2-board` target can gain a sibling `phase3-chain`
  target with `BOARD_DIR=crates/boot-stm32f4`, `BOARD_BIN=boot-stm32f4`; this
  lane does not edit the Makefile.
