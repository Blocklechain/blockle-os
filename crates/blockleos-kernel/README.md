# blockleos-kernel — BlockleOS Phase 4 (kernel + PQ-verified module loading)

**Reference / emulated.** This crate boots an `x86_64-unknown-none` kernel
under QEMU, brings up a serial console, measures itself, installs a minimal
GDT/IDT, re-protects its image `W^X`, and loads a **post-quantum-verified**
kernel module through one `#[must_use]` permission gate. Under QEMU-TCG it
establishes **functional correctness and size only** — no cycle, wall-clock, or
energy figure is produced or implied. See `docs/phase4-kernel.md` for the full
scoping and the *needs-silicon* list.

It builds on Phases 1–3 and **consumes `pqverify`, never modifies it**. The
module trust-root context string (`MODULE_CONTEXT = b"BlosMod1"`), the
`#[must_use]` load token, and the `BLKIMG1`-extended container all live here.

## Boot it (PVH `-kernel`, the dev/CI fast path)

```
make -C crates/blockleos-kernel run       # boot + show the serial log
make -C crates/blockleos-kernel verify     # boot + gate on RESULT=PASS / END
```

The run command is `qemu-system-x86_64 -kernel <image>` — no OVMF, no FAT ESP,
no loader↔kernel ABI to invent. It reuses `crates/boot`'s `arch.rs` trampoline
and `link/pvh-x86_64.ld` unchanged: PVH note → `_blockle_start32` →
`blockle_boot_main` (defined in `src/bin/kernel.rs`) → `kmain`.

The second milestone — UEFI + OVMF end to end — runs through
`crates/uefi-loader` (which consumes the `MemoryMapOwned` Phase 3 deferred and
jumps to `blockle_kernel_uefi_main` with a `KernelBootInfo`); its runner is
`crates/uefi-loader/scripts/run-ovmf.sh`.

## What boots, in order

1. 16550 UART console; honesty preamble + banner.
2. SHA-256 self-measurement of the loaded image.
3. Minimal IDT (a CPU fault → printed `RESULT=FAIL`, not a triple fault).
4. `W^X` re-protection of the image (NX on all data; image stays executable).
5. `kmain`: frame allocator from the boot memory map, then the module demo:
   * a correctly ML-DSA-44-signed module is **accepted, relocated, mapped
     read-execute, and its `init` runs** (prints over COM1);
   * the negative controls are each **refused and never mapped executable** —
     unsigned, tampered payload, tampered manifest, wrong key, below-floor
     anti-rollback counter, ungranted capability;
   * a **glitched (`Fault`) verdict** is denied by `authorizes_load()` and
     refused by `map_and_run`, mapping nothing.
6. `RESULT=PASS` / `RESULT=FAIL` and the `END` sentinel; QEMU exit status.

## The gate (why a skipped check does not compile)

`gate::authorize_module(root, container, policy) -> LoadPermission` is the one
decision function. Its permissive `LoadPermission::Verified(VerifiedModule)` is
constructible only on a verify `Ok`; `VerifiedModule` has private fields and no
public constructor. `gate::map_and_run` is the **only** function that maps
module code executable, and it takes `VerifiedModule` **by value** — so a load
path that skipped `authorize_module` has no token to hand over and does not
type-check. The `compile_fail` example on `VerifiedModule` is the build-time
proof, mirroring `crates/boot`'s `VerifiedImage`.

The ML-DSA result is folded through `pqverify::fi` into a fault-hardened
three-state verdict; only `Verdict3::Accept` authorises, and a glitch classifies
as `Fault` (deny side). `authorize_module_redundant` double-verifies for the
highest-assurance modules.

## The module format

`BLKIMG1` / `"BLKI"` (from `tools/blockle-sign`), extended, not replaced:
`key_kind = 3` (ML-DSA-44), a `u32` anti-rollback `security_counter` in the
header, and TLV records `PAYLOAD (0x0001)`, `MODULE_META (0x0010)`,
`SIGNATURE (0x0002)`. The detached signature is over the fixed `MODULE_META`
manifest, which commits to the payload by exact length and SHA-256 — equivalent
to signing `PAYLOAD || MODULE_META` and allocator-free (`pqverify` has no
chunked ML-DSA path, so the signed message must be one slice).

## Host tests

```
make -C crates/blockleos-kernel test
# = cargo test -p blockleos-kernel --features "encode harness"
```

`tests/gate.rs` signs real ML-DSA-44 modules with `fips204` (a dev-dependency)
and drives the gate through the positive control and every negative, including
the glitched-verdict control.

## Honesty

The demo's signing key is derived in-image from a constant seed (like
`crates/boot`'s `DEVELOPMENT_SEED`) — **not for shipping**; production module
signing is the chain's HSM signer. `W^X`/NX are *configured and exercised*, not
*enforced* (that is a hardware property). The anti-rollback floor is a software
value; an irreversible fuse/OTP region is needs-silicon. There is no hardware
root of trust here.
