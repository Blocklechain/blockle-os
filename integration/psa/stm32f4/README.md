# integration/psa/stm32f4 — a PSA verified-boot + attestation shim for the STM32F405

**Status: reference / prototype. Measured under host emulation; pending silicon.**
No image has been booted on an STM32F405 (or on QEMU's `netduinoplus2`) for this
part yet. The addresses here match the datasheet and QEMU's `stm32f405_soc`
model, and are marked *confirm on first boot* per the repo's measured-or-says-so
rule. This project makes no PSA certification claim.

---

## What this is

One directory up, `integration/psa/` already puts the BlockleOS verifier behind
the **PSA Crypto API** (`psa_verify_message()` and the four `blockle_pqc_*`
driver entry points). This subdirectory is the **STM32F4 board layer** on top of
that surface. It takes a reset handler from *"I have a PSA verify API"* to
*"I have a verified-boot decision and a PSA-Initial-Attestation-style claim set
that records how it was reached"*, wired to the STM32F405 memory map.

It adds **no cryptography**. Every signature decision is still made in
`crates/pqverify`, reached through the PSA API, reached in turn through the C ABI
in `crates/pqverify-ffi/include/pqverify.h`. Nothing in `crates/pqverify*` is
touched; nothing in `integration/psa/*` above this directory is modified. This is
new board plumbing and an attestation record around an existing verify call.

```
include/blockle_psa_attest_stm32f4.h   the board API: STM32F405 map, the
                                       two-word verdict, the trust root, the
                                       image slot, the claim set, platform hooks
src/blockle_psa_attest_stm32f4.c       the engine: PSA in, pqverify out, claims
                                       + verdict back
src/blockle_psa_stm32f4_platform.c     WEAK default platform hooks (fail loudly)
src/blockle_psa_stm32f4_xip.c          reference STRONG hooks that read the XIP
                                       addresses (opt-in, -DBPA_STM32F4_XIP_DEFAULTS)
tests/attest_stm32f4_test.c            the host test (RFC 8554 Appendix F TC1)
Makefile                               build + test + cross-compile
```

## The flow a reset handler runs

`bpa_run()` is the single call:

1. **`bpa_attest_init()`** — `psa_crypto_init()` + `pqverify_init()` ABI check,
   optionally the RFC 8554 TC1 power-on self-test.
2. **`bpa_establish_trust_root()`** — anchor the HSS root: a *fault-hardened*
   compare of the OTP anchor at `0x1FFF7800` against the key blob in the
   write-protected flash sector, then `psa_import_key()` as an HSS verify key.
3. **`bpa_verify_boot()`** — `psa_verify_message()` **one-shot over the XIP image
   slot at `0x08020000`** (internal flash is memory-mapped, so a slice over the
   slot is free — no streaming, no RAM copy), then fill the software-component
   claim and the verdict.

Only `bpa_verdict_is_proceed(&verdict)` authorises the jump. The decision crosses
every internal boundary as **two complementary 32-bit words**, not a bool, so a
single injected bit-flip cannot turn a refusal into a boot. This mirrors
`integration/rot`'s `brot_verdict` and the Rust `Authorization` type's
unconstructible-permissive-variant idea, expressed in C.

## The PSA verify API, used as the seam

The whole point of sitting on PSA is that on a part whose PSA implementation
dispatches to a secure element or a hash accelerator, that hardware gets used
without this code knowing it exists:

- The trust root is imported and used through `psa_import_key()` /
  `psa_verify_message()` with the standard `PSA_ALG_HSS` identifier and
  `PSA_KEY_TYPE_HSS_PUBLIC_KEY`. `key_bits` is `256` (the hash output length),
  **not** `60 * 8` — the detail most first integrations get wrong; see the parent
  `README.md`.
- The optional content measurement routes through a `bpa_plat_sha256()` hook that
  a real port implements with `psa_hash_compute(PSA_ALG_SHA_256, …)`.

## What this is NOT (the honest-claims rule)

- **It does not sign the attestation token.** The verifier is verify-only and
  holds no key it could sign with, by design. `bpa_claims_t` is the *claim set* a
  PSA Initial Attestation token would carry (lifecycle, boot seed, implementation
  id, instance id, the measured software component, the signer key id, the
  verdict). Turning it into a signed COSE_Sign1 EAT with the device's Initial
  Attestation Key is the platform's job (`psa_sign_message()` with the IAK, or
  TF-M's attestation partition) and is deliberately out of scope. A claim set
  this layer hands up is evidence of what the verifier decided, not a
  hardware-rooted attestation on its own. `bpa_claims_serialize()` emits a fixed,
  documented pre-encoding for logging — **not** CBOR and **not** a COSE token.
- **It does not enforce anti-rollback.** A valid *old* signed image carries a
  valid signature; stopping it needs a monotonic security counter in write-once
  memory, which is `integration/rot`'s job (`brot_*`). The claim set *records* the
  counter value the platform reports; it does not check it. Wire `brot_*` in for
  enforcement.
- **The STM32F405 constants are datasheet/QEMU values, confirm-on-first-boot.**

## STM32F405 memory map (the `BPA_STM32F405_*` constants)

| Region | Address | Notes |
|---|---|---|
| Flash (main), 1 MiB, XIP | `0x08000000` | aliased to `0x00000000` under BOOT0; reset vector fetched from the alias |
| Write-protected stub sector 0, 16 KiB | `0x08000000` | verified-boot stub + trust root live here |
| Reflashable image slot | `0x08020000` | first 128 KiB sector boundary |
| SRAM1+SRAM2, 128 KiB contiguous | `0x20000000` | `_estack = 0x20020000` |
| CCM data RAM, 64 KiB (CPU-only) | `0x10000000` | stack-isolation candidate; keep stack in main SRAM for first bring-up |
| OTP, 512 B + 16 lock bytes | `0x1FFF7800` | root-of-trust anchor |
| Option bytes | `0x1FFFC000` | RDP level → PSA lifecycle |

Flash is **non-uniform**: sectors 0–3 are 16 KiB, sector 4 is 64 KiB, sectors
5–11 are 128 KiB. The stub lives in sector 0; the image slot at the sector-5
boundary.

## Proposed on-flash layout (a proposal, not a committed format)

The `-DBPA_STM32F4_XIP_DEFAULTS` reference hooks in `blockle_psa_stm32f4_xip.c`
assume, and document, this layout — to be fixed by the Phase-2 linker script and
the provisioning step, not frozen here:

- 60-byte HSS trust-root key near the top of the write-protected stub sector;
- a 60-byte full-key anchor copy at the base of the OTP area (full-key anchor mode
  needs no hash in the trusted compute base; digest mode is also supported for
  OTP-scarce parts, via the SHA-256 hook);
- image slot at `0x08020000`: 4-byte big-endian image length, image, 4-byte
  big-endian signature length, detached HSS signature.

## Porting

A board port implements the platform hooks declared at the bottom of the header.
Each weak default returns `BPA_ERROR_PLATFORM_UNIMPLEMENTED` (or
`BPA_ERROR_NO_HASH`), so a forgotten hook fails loudly at boot rather than
trusting zero. On the real part the read bodies are trivial — flash and OTP are
memory-mapped, so a hook returns a pointer, not a copy; `blockle_psa_stm32f4_xip.c`
is a worked example. The anti-rollback counter and the OTP provisioning proper
belong to `integration/rot`; this layer reports the counter into the claim set
and leaves enforcement there.

## Build and test

```
make test          # host test against the RFC 8554 TC1 vector (36 checks)
make test-cross    # compile for Cortex-M4F (thumbv7em-none-eabihf) and M0+
make header-check  # the attestation header, standalone, as C11 and C++17
make check         # all of the above
```

`make test` builds the host binary against the **unmodified** standalone PSA
subset one directory up (`../src/blockle_psa_core.c`,
`../src/blockle_psa_keystore.c`) and `libpqverify.a`, and supplies strong
definitions of every platform hook from the test itself — so no weak-symbol
override is involved on the host path (that is exercised by `make test-cross`).

The host test embeds a small SHA-256 **in the test only** to exercise
digest-anchor mode and the measurement claim; the shipped library never hashes.

## Relationship to the rest of the tree

- Sits on `integration/psa/` (the generic PSA surface) — does not replace it.
- Complements `integration/rot/` (OTP anchor + anti-rollback counter) — the
  production anchor read and counter enforcement wire through `brot_*`.
- Targets the same CPU the `bench/` harness builds for (thumbv7em), but as a
  distinct STM32F405 board so results are never conflated with the generic
  `mps2-an386` rows. The per-part linker script, the `netduinoplus2` bench
  Target/Runner, and the `reset()` body are Phase-2/3 work items tracked in
  `docs/phase2-stm32f4.md`; this directory is the PSA/attestation lane of that
  plan.
