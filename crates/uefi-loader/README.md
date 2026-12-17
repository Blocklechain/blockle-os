# blockle-boot-uefi — Phase-3 x86-64 UEFI loader

A real UEFI application (`no_std`, `no_main`, `x86_64-unknown-uefi`) that
**locates a detached-signed next-stage image, verifies it through the
`pqverify` core, and reaches `ExitBootServices` / handoff only on a verified
image** — refusing a tampered or wrong-key image. Bootable under QEMU + OVMF.

This is the Phase-3 UEFI lane of [`docs/phase3-boot-image.md`](../../docs/phase3-boot-image.md)
§3. It is what the `efi_main` stub in `crates/boot/src/lib.rs` (which returns
`EFI_UNSUPPORTED`) was a placeholder for — without pretending PVH already did
it. PVH (in `crates/boot`) stays the paging-off mode-switch exercise; under UEFI
the firmware has already built a stack and an identity map, so this loader's job
is purely **locate → verify → hand off**.

## Status: reference / emulated

- Under QEMU-TCG this measures **functional correctness and image size** only.
  **No cycle, wall-clock, or energy figure** is produced or implied.
- UEFI **Secure Boot** (PK/KEK/db) is **not** the mechanism. BlockleOS brings
  its own `pqverify` gate. Whether to also enrol in Secure Boot on a real board
  is a separate decision this loader does not make.
- **OVMF itself is unmeasured** here. Without a hardware root (TPM/PCR measured
  boot, or the platform measuring the loader) the loader closes the gap *for the
  next stage*, not for itself. That circularity is a silicon question and is
  flagged as *needs-silicon*.
- There is **no OTP / anti-rollback anchor** in this loader. That half of
  Phase 3 belongs to the STM32F405 stub (software-modelled,
  `BackendClass::SoftwareMock`). The loader prints
  `backend_class=NotApplicable` so it cannot be mistaken for a hardware anchor.

The loader prints this same preamble at every boot, next to the verdict, where
it cannot be separated from the thing it qualifies.

## Where the signed image comes from (no new crypto)

The default payload is the **RFC 8554 Appendix F Test Case 1** message +
signature + public key, included byte-for-byte from the verifier's own fixtures
(`crates/pqverify/tests/vectors/`) — the exact bytes Phase 2 already embeds. The
correct verdict is fixed by the RFC and already checked by `pqverify`'s tests,
so booting on it is a **known-answer** the verifier is required to accept. The
negatives are the same ones Phase 2 uses: RFC 8554 Test Case 2 (the wrong key)
and a one-bit-flipped payload (tampered).

**No signing code is added anywhere** — not in this crate, not in `pqverify`.
A *fresh* signed image would come from the existing host-only signer
`integration/mcuboot/tools/lms_ref.py` (labelled not-for-shipping because LMS is
stateful) or a separate host-only `tools/blockle-sign/` crate — never from a
device image. See `docs/phase3-boot-image.md` §1.

## What it verifies

- `src/decision.rs` re-expresses `crates/boot`'s `#[must_use] Authorization`
  discipline over the same verifier core: the permissive `Verified` variant is
  unconstructible except by a verification that returned `Ok`, and the single
  gate on `ExitBootServices` is `Authorization::authorizes_handoff()`, which is
  backed by a fault-hardened `pqverify::fi` three-state verdict (accept / reject
  / **fault**). A glitched or disagreeing verdict classifies as `Fault` and is
  on the deny side.
- The firmware-style path uses `pqverify::hss::verify` (hash-based LMS/HSS, the
  scheme `crates/boot::authorize` uses). The kernel path (`--features mldsa`)
  uses `pqverify::mldsa` — what the Blockle chain signs with, and the right
  choice on x86-64 where RAM is not the constraint. There is no ML-DSA *signed
  fixture* in this repo, so the ML-DSA demo is a **negative-only** control: it
  proves the verifier links and refuses, and claims nothing it did not check.

It does **not** link `crates/boot`: that crate exports a `#[no_mangle] efi_main`
symbol which would collide with the `uefi` entry macro's own `efi_main`. The
decision type is therefore local, over the same `pqverify`.

## Build and run

Install the target and (for running) QEMU + OVMF once:

```
rustup target add x86_64-unknown-uefi
# Debian:  apt install qemu-system-x86 ovmf
# Fedora:  dnf install qemu-system-x86 edk2-ovmf
# macOS:   brew install qemu     (ships edk2 firmware)
```

Then, from this directory (it is its own workspace, like
`crates/board-stm32f4`):

```
make -C crates/uefi-loader image     # build blockle-boot-uefi.efi
make -C crates/uefi-loader run        # boot under QEMU + OVMF, show the serial log
make -C crates/uefi-loader verify     # boot and check the serial verdict (gate)
make -C crates/uefi-loader size       # .efi image size
```

`verify` builds with `--features qemu-exit` so the process exits 33 on success;
`run` builds the plain image, which parks on `hlt` at the end the way it would
on hardware, so the runner uses a timeout and reads the serial markers. OVMF
paths are auto-detected or overridden: `make verify OVMF_CODE=… OVMF_VARS=…`.

### ESP file-backed path (optional)

`--features esp` tries to read `payload.bin` + `payload.sig` from the EFI System
Partition (Simple File System protocol) before falling back to the embedded
vector. Off by default so the gate build is self-contained and always
reproducible. Stage the files next to `EFI\BOOT\BOOTX64.EFI` on the ESP.

## The serial contract (how a gate reads it)

Mirrors the Phase-2 gate (`ci-phase2/run-qemu.sh`): the loader prints a
`----- BEGIN BLOCKLE-OS UEFI VERDICT -----` … `END` block with `key=value`
fields (`verdict=VERIFIED|REJECTED`, `handoff_authorized=…`, `payload.sha256=…`,
`backend_class=NotApplicable`), then `RESULT=PASS` or `RESULT=FAIL`, then an
`END` sentinel. A run is a PASS only if `END` and `RESULT=PASS` are present,
`RESULT=FAIL` and any fault/exception marker are absent — never from a timeout
or an exit code alone.

## `uefi` crate version

Pinned to `uefi = "=0.33.0"` in `Cargo.toml`, because this crate is written
against that version's API and cannot be compile-checked in the authoring
environment. The touch points, if the pin is ever moved: `uefi::helpers::init()`,
the `#[entry] fn main() -> Status` macro, `uefi::boot::exit_boot_services`,
`uefi::boot::image_handle` / `get_image_file_system` (ESP path only), and the
`log` facade the `uefi` logger drives.

## Scope / rules honoured

- Creates files only under `crates/uefi-loader/`.
- Never modifies `crates/pqverify` or `crates/pqverify-ffi`; uses the verifier
  through its public API only, and adds no signing.
- Emits no cycle/energy number; everything software-modelled is labelled so.
