# ci-phase4 — QEMU CI lane for the BlockleOS kernel + PQ-verified module loader

This directory holds the **ci-docs** lane of the Phase-4 bring-up scoped in
[`docs/phase4-kernel.md`](../docs/phase4-kernel.md). It does exactly one thing:
build the kernel however the sibling `kernel_entry` lane produces it, boot it
under emulation, and turn the kernel's own serial console into a PASS/FAIL
verdict — never from a timeout or an exit code alone.

It does **not** implement the kernel (`crates/blockleos-kernel` — the plan's
`crates/kernel`, as it landed: the `blockle_boot_main` shim, `kmain`, the
physical-frame allocator, `authorize_module`, `map_and_run`, the demo driver,
the embedded module vectors), the `BLKIMG1` module container,
or the `tools/blockle-sign` module lane, and it **never** touches the verifier
(`crates/pqverify` / `crates/pqverify-ffi`), which it consumes only through the
kernel that calls it. Those are other lanes.

## What it establishes (and what it cannot)

Under emulation this lane is **functional correctness + layout/size only**.
ML-DSA is the *normal* verifier here (on `x86_64-unknown-none` RAM is ample; the
Cortex-M reason for LMS does not apply), so the kernel trust root and every
module are ML-DSA.

- **PVH** (`run-pvh.sh`): the kernel boots via `qemu-system-x86_64 -kernel`
  through the proven PVH trampoline (`_blockle_start32` → `blockle_boot_main` →
  `kmain`), brings up the 16550 console, and exercises the module loader —
  `authorize_module()` **accepts** a correctly ML-DSA-signed module (relocated,
  mapped, `init` runs) and **refuses** the negative controls.
- **UEFI** (`run-uefi.sh`): end-to-end under OVMF on `q35` — the Phase-3
  `blockle-boot-uefi` loader verifies the kernel through `pqverify`, calls
  `ExitBootServices`, consumes the returned memory map (the step Phase 3
  deferred), maps the verified kernel's `PT_LOAD` segments, jumps to the kernel
  entry, and the kernel runs the same module self-test.

It establishes **none** of: cycles, wall-clock, energy; a hardware root of trust
(OVMF/firmware is unmeasured — no TPM/PCR measured boot; the PVH compiled-in key
is a development root); anti-rollback irreversibility (burned fuses / OTP,
modelled in software by `blockle-rot`'s `SoftwareMock`); `W^X` / NX / SMEP /
SMAP / IOMMU **enforcement** guarantees; physical fault-injection /
side-channel margins; or real (non-QEMU-modelled) device access. Those are
`needs-silicon` (plan §needs_silicon). **No script here emits any such number**,
and both runners actively **fail** any boot log that prints a cycle/time/energy
figure or claims a non-`SoftwareMock` root-of-trust backend under emulation — an
emulator may not masquerade as silicon (same rule as `ci-phase3`'s SoftwareMock
guard).

## Files

- **`run-pvh.sh`** — boots a `blockle-kernel` ELF on `qemu-system-x86_64
  -machine q35 -kernel` and reads the serial verdict. Needs only the kernel
  ELF: PVH has no filesystem, so the module self-test runs from compiled-in
  vectors (the way `crates/boot` embeds its RFC 8554 vector + ML-DSA-44 key).
- **`run-uefi.sh`** — assembles an ESP (`EFI/BOOT/BOOTX64.EFI` = the loader;
  `/blockle-kernel` = the kernel), locates OVMF, boots
  `qemu-system-x86_64 -machine q35 … -drive format=raw,file=fat:rw:<esp>`, and
  reads the serial verdict for the full loader→kernel→module chain.
- **`makefile-targets.mk`** — the `phase4-kernel` (PVH) and `phase4-uefi`
  (OVMF end-to-end) targets, wired by the integrator with one `include` line.
- **`../.github/workflows/phase4.yml`** — installs the targets + QEMU (+OVMF),
  confirms `q35` is modelled, builds the kernel (and, for UEFI, the Phase-3
  loader) from the sibling lanes' crate/bin/feature, and runs the two scripts.

## The verdict contract

Both runners read a bracketed run ending in a sentinel line (`END`) and decide:

| Signal | Verdict |
|---|---|
| sentinel absent | FAIL — partial output, discarded |
| fault marker (`PANIC`, triple/double fault, X64 Exception, `EFI_ERROR`) | FAIL |
| honesty violation (a `cycles=`/`energy=`/`wall_clock=`… figure) | FAIL — forbidden under QEMU-TCG |
| a `backend_class=` line that is not `SoftwareMock` | FAIL — emulated root posing as hardware |
| a line `RESULT=FAIL` | FAIL |
| (default) no accept marker (`^MODULE=accepted`) | FAIL — no good-module evidence |
| (default) no refuse marker (`^MODULE=refused`) | FAIL — a verifier that only accepts proves nothing |
| (UEFI, `REQUIRE_EXITBS=1`) no `ExitBootServices` / handoff marker | FAIL — no verify authorised the handoff |
| a line `RESULT=PASS` (+ the above all held) | **PASS** |
| finished but no `RESULT=PASS` | FAIL — inconclusive |

**Exit codes:** `0` PASS, `1` FAIL/inconclusive, `2` usage error, `3`
**could-not-run** (toolchain / QEMU machine / OVMF absent — tolerant, surfaced
as a neutral "not a PASS" state, never green-on-nothing), `124` timeout.

The `could-not-run` tolerance is deliberate and bounded: it covers a missing
toolchain, QEMU machine, or OVMF, and the sibling kernel bin not having landed
yet. A *wired* kernel that boots and declares nothing is a FAIL, because "it did
not crash" is not the claim this lane makes.

## Local use

```sh
# PVH: build the kernel however the kernel_entry lane documents, then:
ci-phase4/run-pvh.sh path/to/blockle-kernel
# or through the Makefile wrapper (builds + boots, tolerant):
make phase4-kernel

# UEFI end-to-end: build the loader (x86_64-unknown-uefi) and the kernel, then:
ci-phase4/run-uefi.sh path/to/blockle-boot-uefi.efi path/to/blockle-kernel
OVMF_CODE=/path/OVMF_CODE.fd OVMF_VARS=/path/OVMF_VARS.fd \
  ci-phase4/run-uefi.sh loader.efi blockle-kernel
make phase4-uefi
```

The runners' thresholds are env knobs with safe defaults: `SENTINEL`,
`REQUIRE_MODULE_MARKERS` / `ACCEPT_MARK` / `REFUSE_MARK`, and (UEFI)
`REQUIRE_EXITBS` / `EXITBS_MARK` / `KERNEL_ESP_NAME`. See each script's header.

## The serial markers a sibling kernel must print

So the harness and the kernel cannot drift, the kernel (and, for UEFI, the
loader) is expected to print, one per line, on the 16550 console:

- an honesty preamble + build banner, then its SHA-256 self-measurement;
- `MODULE=accepted …` once for the good module whose `init` ran, and
  `MODULE=refused reason=…` once per negative control
  (unsigned / tampered-payload / tampered-metadata / wrong-key / glitched /
  rolled-back);
- (UEFI only) an `ExitBootServices complete` / handoff line, printed only on a
  `Verified` verdict;
- a final `RESULT=PASS` (or `RESULT=FAIL`) line, then the `END` sentinel.

It must **never** print a cycle/time/energy figure or a `backend_class=` other
than `SoftwareMock`; the runners fail such a log even if it also says
`RESULT=PASS`.

## Wiring the kernel (integrator / sibling lanes)

The two scripts take any ELF/`.efi`; the workflow and the Makefile targets need
to know which crate builds the kernel. Those are env knobs with documented
defaults (`phase4.yml` job env; `makefile-targets.mk` `?=` vars):

- `KERNEL_DIR` / `KERNEL_MANIFEST` (default `crates/blockleos-kernel/…`),
  `KERNEL_BIN` (`blockle-kernel`), `KERNEL_TARGET` (`x86_64-unknown-none`),
  `KERNEL_FEATURES` (`mldsa`), `KERNEL_LDSCRIPT`
  (`crates/blockleos-kernel/link/pvh-x86_64.ld`, applied via
  `RUSTFLAGS` only if present — a crate that pins its own link args in
  `build.rs`/`.cargo/config.toml` needs no script here).
- UEFI additionally: `UEFI_DIR` (`crates/uefi-loader`), `UEFI_BIN`
  (`blockle-boot-uefi`), `UEFI_FEATURES` (`qemu-exit`), `UEFI_TARGET`
  (`x86_64-unknown-uefi`).

Until the `kernel_entry` lane lands the `blockle-kernel` `[[bin]]`, the
workflow's "Resolve …" step and the Makefile targets report **COULD NOT RUN**
(neutral, green, explicitly not a PASS) rather than failing the tree or passing
green on nothing. This mirrors `phase3.yml` and the Makefile's `phase2-board`
tolerance.

## Makefile targets (added by the integrator)

This lane adds no shared-Makefile edits itself. It ships the recipes in
[`makefile-targets.mk`](makefile-targets.mk); the integrator wires them with one
line in the root `Makefile`:

```make
include ci-phase4/makefile-targets.mk
```

plus (optionally) the two `help:` lines and the `.PHONY` additions noted at the
top of that file, so `make phase4-kernel` and `make phase4-uefi` reproduce CI
locally, in the tolerant `phase2-board` / `phase3-*` style.
