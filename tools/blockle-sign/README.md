# blockle-sign

Host-side signer and OTP provisioning tool for BlockleOS verified boot (Phase 3).
It produces the inputs the two device lanes consume: the STM32F405 two-stage
boot stub and the x86-64 UEFI loader.

## Where this sits in the trust boundary

**Outside the device trusted computing base, structurally and on purpose.**

- `std`, host target only. Never cross-built for `thumbv*` / `x86_64-unknown-none`,
  never linked into a device image. A device image that links this crate is a
  catchable build-graph bug.
- Not a member of the root workspace (it declares its own empty `[workspace]`,
  the same way `tools/fi-codegen-probe` and `integration/rot` do). `cargo build`
  at the repo root does not touch it, and the per-target cross builds in
  `.cargo/config.toml` cannot reach it.
- `publish = false`.
- Depends on `pqverify` **only to verify** the signatures it emits, through the
  public verify-only API (`pqverify::hss::verify`). **No signing is added to
  `pqverify`** — that crate stays verify-only, which is the one structural rule.
  The signing lives here because LMS is stateful and a production signer belongs
  in an HSM-backed service that owns the one-time-key counter durably; that
  service is deliberately not in this repository.
- Depends on `blockle-rot` to compute OTP slot digests and region bytes with the
  **same functions the device runs** (`anchor_digest`, `encode_status`,
  `thermometer::encode`, `Layout`), so a provisioning blob and the booting
  device can never disagree about the preimage or the offsets.

## Honesty

Everything this tool emits that models OTP, fuses, or an anti-rollback counter
is **software-modelled**. The OTP region is a file: nothing about it is
irreversible, locked, or silicon-backed. The anti-rollback *logic* (thermometer
decode, the `>=` verdict, unanimous verdict combination) is fully exercised
against these bytes; physical one-wayness — a burned fuse cannot be un-burned,
whether `0x1FFF7800` is even a distinct region under this QEMU model, flash
write-protection — is **needs-silicon** and is not claimed. The device carries
this forward as `BackendClass::SoftwareMock` in its boot log. This tool never
emits a cycle, timing, or energy figure.

## Two signing sources

### Primary: package the RFC 8554 vectors (zero new crypto)

```
blockle-sign vectors --vector-dir crates/pqverify/tests/vectors --out phase3-artifacts
# optional: pad the OTP region to the 512-byte STM32F405 OTP area
blockle-sign vectors --out phase3-artifacts --otp-pad 512
```

The signed "firmware" is RFC 8554 Appendix F **Test Case 1** verbatim — the
exact payload, signature, and public key the vectors directory carries and
Phase 2 already embeds. It is a known-answer `pqverify` is *required* to accept,
so the happy path introduces no cryptography this project has not already
committed to. Test Case 2 and a one-bit flip give the negatives.

Artifacts written to `--out`:

| File | Role |
|---|---|
| `otp-brot.bin` | Software-modelled BRoT OTP region (`blockle-rot` default layout, 104 B, or padded). Slot 0 anchors Test Case 1; slot 1 anchors Test Case 2 (rotation). Image-0 counter floor = 1. |
| `root-pubkey.bin` | The 60-byte HSS Test Case 1 public key, as it sits in the device's write-protected flash sector / the UEFI compiled-in root. |
| `keysector-wrongkey.bin` | Test Case 2 public key. Hashing its record against slot 0's digest fails the anchor compare — the anchor-mismatch negative. |
| `root-digest.hex` | Slot-0 anchor digest, hex, for documentation / hand-provisioning. |
| `image-good.bin` | Test Case 1. Expected: **AUTHORIZED**. |
| `image-tampered.bin` | Payload with one bit flipped. Expected: **REFUSED** (signature). |
| `image-wrongkey.bin` | A valid Test Case 2 signature, judged by the anchored Test Case 1 key. Expected: **REFUSED** (signature). |
| `image-rolledback.bin` | Valid signature, counter below the floor. Expected: **REFUSED** (rollback). |
| `manifest.json` | Machine-readable: which file is which, each image's required verdict, and the honesty block. |

Every artifact is self-verified through `pqverify::hss::verify` at pack time, so
the tool fails loudly if a "good" image would not verify or a "bad" one would.

### Optional: fresh, NOT-FOR-SHIPPING keys

A real RFC 8554 LMS/HSS signer (`src/signer.rs`, a port of the repository's
existing `integration/mcuboot/tools/lms_ref.py`) for signing fresh test images.
It is **stateful and not for shipping** — it keeps its one-time-key counter in a
file. See the module docs.

```
blockle-sign keygen --out-key test.key --out-pub test.pub
blockle-sign sign --key test.key --payload firmware.bin --out image.bin \
    --counter 1 --emit-rot phase3-artifacts
```

### Provisioning helper

```
blockle-sign otp-digest --pubkey root-pubkey.bin --kind hss --slot 0
```

Prints the anchor digest to burn into an OTP key slot.

## The signed-image container (`BLKIMG1`)

Big-endian (matching RFC 8554 and `blockle-rot`), length-prefixed, TLV. The
device lanes parse this with a few hundred bytes of stack and no allocator.

```
header (16 bytes)
  0  4  magic "BLKI" = 0x42 0x4C 0x4B 0x49
  4  2  format version u16 = 1
  6  1  key kind code (blockle_rot::KeyKind::code(): 2=HSS, 1=LMS, 3..5=ML-DSA)
  7  1  flags: bit0 = software-modelled root of trust
  8  4  security counter u32 (the image's claimed anti-rollback counter)
 12  4  TLV region length u32

then TLV records, each:
  0  2  type u16    (1=PAYLOAD, 2=SIGNATURE, 3=PUBLIC_KEY, 4=NOTE)
  2  2  reserved u16 = 0
  4  4  length u32
  8  .. value
```

The payload and its detached signature are separate records, handed to
`pqverify::hss::verify` as the two slices it expects. The container carries no
"is valid" bit: validity is the signature verifying under the anchored key, and
nothing weaker.

## Phase 4 — ML-DSA-signed kernel modules (EMULATED, not-for-shipping)

The `module*` subcommands extend the **same `BLKIMG1` container** to carry a
signed, loadable kernel module/driver for the Phase 4 kernel's PQ-verified
module loader. A module is a `BLKIMG1` file with `key_kind = 3` (ML-DSA-44; 4/5
for the larger tiers) and these records:

```
PAYLOAD     (0x0001)  the relocatable module image the signature covers
MODULE_META (0x0010)  fixed-layout, signed-over metadata (93 bytes):
                        magic "BMOD" | meta ver | target ABI | capability bits
                        | init offset | exit offset | payload len
                        | payload SHA-256 | name len | name[32]
SIGNATURE   (0x0002)  detached ML-DSA signature over PAYLOAD || MODULE_META,
                      under the context string "BlosMod1" (MODULE_CONTEXT),
                      length == the tier signature length (2420 for ML-DSA-44)
PUBLIC_KEY  (0x0003)  informational copy of the signer's key (the kernel trusts
                      its own compiled-in root, never a key carried in the image)
```

The signed message is `PAYLOAD || MODULE_META` (the two record *values*,
PAYLOAD first); the kernel rebuilds the same bytes and verifies through
`pqverify::mldsa::verify_with_context` under `MODULE_CONTEXT`. `MODULE_CONTEXT`
(`b"BlosMod1"`) must equal the kernel's constant, and is deliberately distinct
from `pqverify::mldsa::CHAIN_TX_CONTEXT` (`b"BlklTxV1"`), so a chain transaction
does not verify as a module and vice versa.

ML-DSA signing here comes from the `fips204` crate directly (host, `std`) — the
same crate `pqverify` wraps — and **no signing is added to `pqverify`**. Keys
are generated with FIPS 204 `keygen_from_seed` (deterministic, so the kernel can
compile in a stable trust root). The signer is **not-for-shipping**: production
ML-DSA signing is the chain's HSM-backed signer, not this tool, and the kernel
it feeds is **QEMU-emulated**. No cycle, wall-clock, or energy figure is emitted.

```
# the demo set: good module + the negatives the loader must refuse,
# plus the trust-root public key and its digest
cargo run --manifest-path tools/blockle-sign/Cargo.toml -- \
    module --out phase4-module-artifacts --tier 44

# sign one payload as a loadable module
cargo run --manifest-path tools/blockle-sign/Cargo.toml -- \
    module-keygen --out-key mod.key --tier 44
cargo run --manifest-path tools/blockle-sign/Cargo.toml -- \
    module-sign --key mod.key --payload driver.bin --out driver.blki \
    --name my-driver --cap console --cap timer --counter 1
```

The `module` demo emits `module-good.bin` (AUTHORIZED) and five refusals —
`module-unsigned.bin` (BadEncoding), `module-tampered-payload.bin`,
`module-tampered-meta.bin`, `module-wrongkey.bin` (all InvalidSignature) and
`module-rolledback.bin` (anti-rollback floor) — plus `module-root-pubkey.bin`,
`module-root-digest.hex`, `module-wrongkey-pubkey.bin` and `manifest.json`.
Every container is self-verified at pack time through `pqverify::mldsa`.

## Building and testing (the integrator runs these)

```
cargo test  --manifest-path tools/blockle-sign/Cargo.toml
cargo build --manifest-path tools/blockle-sign/Cargo.toml --release
```

The tests are known-answer tests against the committed vectors, run through the
real `pqverify` and `blockle-rot` code.
