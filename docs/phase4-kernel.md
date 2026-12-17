# Phase 4 scoping: BlockleOS kernel + PQ-verified module loading

**Status: reference / prototype plan, EMULATED. Everything below that is an
address, a format field, or a behaviour is either (a) a target/ABI fact, (b) a
QEMU model fact to be confirmed on first boot, or (c) marked *needs silicon*.
Nothing here has run on hardware; no measurement in this plan is a cycle,
wall-clock, or energy figure, and none is implied. This document plans Phase 4
("Kernel"); it does not change the verifier.**

Per the phase rule in the [README](../README.md#phase-plan), later phases
*consume* `pqverify` and never modify it. **This plan adds one new crate
(`crates/kernel`) and must not modify `crates/pqverify` or
`crates/pqverify-ffi`.** The kernel-module trust-root context string, the
`#[must_use]` load-permission type, and the module container all live in the
new crate and reach the verifier only through its public API.

It builds directly on Phases 1-3:

* **Phase 1** — `pqverify`, the verify-only core. Phase 4 is where
  `--features mldsa` becomes the *normal* build configuration: on
  `x86_64-unknown-none` RAM is not the constraint (the Cortex-M reason for LMS
  does not apply), and ML-DSA is what the Blockle chain signs with, so the
  kernel's trust root and every module it loads are ML-DSA. The LMS/HSS path
  stays available but is not the kernel default.
* **Phase 2/3** — `crates/boot` already boots an `x86_64-unknown-none` image
  end-to-end under QEMU: `arch.rs` brings the CPU from 32-bit protected mode to
  64-bit Rust (`_blockle_start32` → long mode → `blockle_boot_main`), the PVH
  linker script (`link/pvh-x86_64.ld`) pins a single reproducible `PT_LOAD`, and
  `src/bin/pvh_stub.rs` runs a 16550 UART, SHA-256 self-measurement, an ML-DSA-44
  sign+verify-through-`pqverify`, and an RFC 8554 vector — all with the no-panic
  lint contract. Phase 3's `crates/uefi-loader` does `locate → verify (pqverify)
  → ExitBootServices → report verdict + verified entry`, and states in as many
  words that "real kernel load is Phase 4" (it currently discards the
  `MemoryMapOwned` from `exit_boot_services`).
* The **`#[must_use] Authorization`** discipline from `crates/boot/src/lib.rs`
  and `crates/uefi-loader/src/decision.rs`: a permissive verdict that is not
  `Default`, not `From<bool>`, and unconstructible except by a verification that
  returned `Ok`, plus a fault-hardened three-state verdict
  (`pqverify::fi::VerifyVerdict::classify` → `Accept`/`Reject`/`Fault`, with
  `Fault` on the deny side). Phase 4 reuses this pattern verbatim for module
  loading.

---

## 0. What Phases 1-3 leave for Phase 4 (the starting line)

Unchanged and depended on here:

* `crates/boot/src/arch.rs` — the x86-64 PVH trampoline, assembled and proven to
  boot under `qemu-system-x86_64 -kernel`. Entry symbol
  `X86_64_PVH_ENTRY_SYMBOL = "_blockle_start32"`; the Rust handover symbol
  `X86_64_RUST_ENTRY_SYMBOL = "blockle_boot_main"`, an `extern "C" fn(u64) -> !`
  whose argument is the physical address of the loader's `hvm_start_info`. The
  1 MiB boot stack is sized for ML-DSA-44 already.
* `crates/boot/link/pvh-x86_64.ld` — the single-`PT_LOAD`, identity-at-0x200000,
  kernel-code-model, `relocation-model=static` script, with the GOT/ASSERT
  guards. A kernel that intends to *keep running* must re-protect (`W^X`) these
  ranges after taking its measurement — the script notes the stub is mapped RWX
  on purpose and that a kernel splits and re-protects.
* `crates/uefi-loader` — `decision.rs` already exposes the ML-DSA kernel path
  (`authorize_mldsa`, behind `--features mldsa`) and the `#[must_use]
  Authorization` with the fault-hardened `authorizes_handoff()` gate. The flow
  deferred only the final step: consuming the memory map and loading a kernel.
* `pqverify::mldsa` public API (consumed, never modified):
  `PublicKey::parse` / `parse_as`, `Tier`, `verify`, `verify_with_context`,
  `verify_redundant_with_context`, the length constants
  (`ML_DSA_44_PUBLIC_KEY_LEN` = 1312, `ML_DSA_44_SIGNATURE_LEN` = 2420, and the
  65/87 tiers), `MAX_CONTEXT_LEN` = 255, `is_available()`,
  `strongest_compiled_in()`. `pqverify::fi::{VerifyVerdict, Verdict3,
  verdict_from_bool}`.
* `tools/blockle-sign` — the host signer, outside the device TCB, and the
  **`BLKIMG1` / `BLKI` signed-image container** (`src/image.rs`): a boring,
  length-prefixed, big-endian TLV format whose header already carries a key-kind
  code (`2 = HSS, 1 = LMS, 3..=5 = ML-DSA`), a `FLAG_SOFTWARE_MODELLED_ROT`
  flag, and a `u32` anti-rollback security counter, with a detached signature
  TLV. Phase 4 extends this exact format rather than inventing a new one.

---

## 1. kernel_entry — the `x86_64-unknown-none` kernel entry + serial console

A new `crates/kernel` builds a `[[bin]]` for `x86_64-unknown-none`
(`blockle-kernel`), under the same no-panic lint contract as `crates/boot`
(`unwrap`/`expect`/`panic`/`indexing_slicing`/`arithmetic_side_effects` denied;
`unsafe` allowed only with a `SAFETY:` comment, as port I/O, control registers
and page tables need it). `--features mldsa` is on in the kernel's default build.

**Entry, first bring-up (PVH `-kernel`).** The kernel reuses the proven handover
convention from `crates/boot/arch.rs`: the image carries the PVH ELF note, the
loader jumps to `_blockle_start32`, the trampoline reaches 64-bit Rust and calls
`blockle_boot_main(hvm_start_info_phys: u64) -> !`. The kernel crate *defines*
that symbol (it is the arch.rs contract) as a thin shim that:

1. brings up the COM1 16550 UART (`crates/boot/src/x86/uart.rs` style) as the
   kernel console — `write_line`/`write_hex` over serial, no firmware console,
   no allocator required for the console;
2. prints the honesty preamble and the build banner;
3. SHA-256-measures its own loaded bytes (reusing the `image::bounds` +
   `measure::digest` approach) and reports the digest;
4. installs a minimal GDT/IDT so a fault is a printed panic, not a triple-fault,
   and re-protects the image ranges `W^X` (the stub was RWX by design);
5. calls `kmain()`, the kernel proper, which initialises a tiny physical-frame
   allocator from the `hvm_start_info` memory map and then exercises the
   module-loading path (§4).

So the resolvable entry is: **PVH note → `_blockle_start32` (arch.rs) →
`blockle_boot_main` (kernel shim) → `kmain` → serial console + module loader.**

**Entry, end state (UEFI handoff).** When loaded by `crates/uefi-loader` (§2),
the kernel is an ELF the loader has *verified* and then mapped; the loader jumps
to the kernel's entry address (the PVH `phys32` entry, or an agreed
`extern "C" fn(*const BootInfo) -> !` handoff that passes the loader's collected
memory map in place of `hvm_start_info`). The console and `kmain` are identical;
only the boot-info source differs, which is why the console/`kmain` code does not
depend on which path ran.

---

## 2. boot_path — how it boots under QEMU

**Decision: PVH `-kernel` for first bring-up; UEFI+OVMF end-to-end as the second
milestone.**

* **First: PVH `-kernel`.** `qemu-system-x86_64 -kernel blockle-kernel` is the
  entire run command — no OVMF image, no FAT ESP, no loader↔kernel ABI to invent
  yet. This path is *already proven* in `crates/boot` (`make -C crates/boot run`
  / `verify`), reuses arch.rs and the linker script unchanged, and gets a running
  kernel with a serial console and a working PQ-verified module loader in the
  fewest moving parts. It is the shortest path to the thing Phase 4 is actually
  about (verified module/driver loading), and the task explicitly allows it as
  the simpler fallback.
* **Second: UEFI + OVMF, end-to-end, via `crates/uefi-loader`.** This completes
  the step Phase 3 deferred: after the loader verifies the kernel through
  `pqverify` and calls `ExitBootServices`, it *consumes* the returned
  `MemoryMapOwned`, loads the verified kernel ELF's `PT_LOAD` segments at their
  physical addresses, and jumps to the kernel entry (§1 end state). This is the
  preferred *product* shape because Phase 3 already built the loader and the
  `#[must_use] Authorization` gate; PVH is kept as the developer/CI fast path.
  Runner: the crate's existing `scripts/run-ovmf.sh` plus a new `ci-phase4`
  runner modelled on `ci-phase3`, reading `RESULT=PASS` / `END` from the serial
  markers.

Both paths are measured under QEMU-TCG for **functional correctness and size
only** — the same honesty label Phases 2/3 carry. OVMF itself is unmeasured;
without a hardware root the loader closes the gap *for the kernel*, not for
itself (see §6).

Makefile: add `phase4-kernel` (PVH `-kernel`, modelled on `make -C crates/boot
verify`) and `phase4-uefi` (OVMF, modelled on `phase3-uefi`), both tolerant in
the bench style — a missing target/QEMU/OVMF says so and does **not** fail the
tree, because "could not run" must never read as "passed".

---

## 3. module_format — on-disk format of a signed, loadable module/driver

**Extend the existing `BLKIMG1` / `BLKI` container** (`tools/blockle-sign/src/
image.rs`), not a new format. It is already big-endian, length-prefixed, TLV,
allocator-free to parse, and its header already reserves `key_kind` codes
`3..=5` for ML-DSA and carries a `u32` anti-rollback counter. A loadable module
is a `BLKIMG1` file with `key_kind = 3` (ML-DSA-44; 4/5 for the larger tiers)
and these TLV records:

```text
header (16 bytes, unchanged)
  magic "BLKI" | version 1 | key_kind 3 (ML-DSA-44) | flags | security_counter u32 | tlv_len u32

TLV records (new record types; existing PAYLOAD/SIGNATURE reused):
  PAYLOAD     (0x0001) the module image the signature covers: a relocatable
                       object (position-independent, or carrying its own
                       relocation table) with the kernel-module code + data.
  MODULE_META (0x00xx) fixed-layout metadata, part of the signed bytes:
                         - module name (bounded, NUL-free)
                         - target ABI / kernel version it is built against
                         - entry offsets: init, exit (optional)
                         - declared capabilities (what kernel surface it may touch)
                         - payload length + payload SHA-256 (self-consistency)
  SIGNATURE   (0x00yy) the DETACHED ML-DSA signature over PAYLOAD || MODULE_META,
                       length == tier signature_len (2420 for ML-DSA-44).
```

The signature is **detached** (its own TLV, exactly as Phase 3's container keeps
payload and signature as separate slices), so the verifier is handed precisely
the signed slice and the signature slice with no in-place surgery, and the bytes
hashed are the bytes stored. The container carries no "is valid" bit: validity is
the signature verifying under the kernel trust root, and nothing weaker.

Signatures are produced by `tools/blockle-sign` (host-only, outside the TCB; its
fresh-key signer stays labelled not-for-shipping — production ML-DSA signing is
the chain's HSM-backed signer, not in this repo). The signer's `--features
mldsa` lane emits these module containers; it already self-verifies every
artifact through `pqverify` at pack time.

---

## 4. verifier_gate — every module is `pqverify`-checked before it can run

**One decision function, one `#[must_use]` permission token, and an
executable-mapping API that cannot be reached without the token.** This reuses
the `crates/boot` / `uefi-loader` `Authorization` discipline exactly.

```rust
// crates/kernel — consumes pqverify's public API only; pqverify is NOT modified.

/// Context string binding a signature to "a BlockleOS kernel module", distinct
/// from pqverify::mldsa::CHAIN_TX_CONTEXT. Supplied by the kernel at verify
/// time via verify_with_context — so no pqverify change is needed.
const MODULE_CONTEXT: &[u8] = b"BlosMod1";

/// Permission to map-executable and run a module. Not Default, not From<bool>,
/// not constructible outside this module except by a verify that returned Ok.
#[must_use = "an unused module authorization is a module that was not verified"]
pub enum LoadPermission {
    Verified(VerifiedModule),   // carries the fault-hardened verdict + length
    Rejected(Error),
}

pub struct VerifiedModule {
    len: usize,
    verdict: pqverify::fi::VerifyVerdict,  // from verdict_from_bool(result.is_ok())
}
impl VerifiedModule {
    /// Only Verdict3::Accept authorizes; a glitch/disagreement classifies as
    /// Fault and is on the deny side — same rule as uefi-loader.
    #[must_use]
    pub fn authorizes_load(&self) -> bool {
        matches!(self.verdict.classify(), pqverify::fi::Verdict3::Accept)
    }
}

/// The ONE gate. Every module/driver load routes through this.
pub fn authorize_module(root: &TrustRoot, container: &Parsed) -> LoadPermission {
    let key = match pqverify::mldsa::PublicKey::parse(root.as_bytes()) { .. };
    let result = pqverify::mldsa::verify_with_context(
        &key, container.signed_bytes(), container.signature(), MODULE_CONTEXT);
    let verdict = pqverify::fi::verdict_from_bool(result.is_ok());
    match result {
        Ok(())    => LoadPermission::Verified(VerifiedModule { len: .., verdict }),
        Err(e)    => LoadPermission::Rejected(e),
    }
}

/// The ONLY way to get executable module code. It DEMANDS the token by value,
/// so a caller that skipped authorize_module() has nothing to pass and the
/// program does not compile. Mirrors VerifiedImage gating the handoff.
pub fn map_and_run(proof: VerifiedModule, image: &ModuleImage) -> Result<Running, Error> {
    if !proof.authorizes_load() { return Err(..); }  // Fault/Reject never runs
    // relocate, map NX-off only for .text under W^X, then call init
}
```

Why this cannot be bypassed: `map_and_run` is the sole relocate/map-executable
entry, it takes `VerifiedModule` **by value**, and `VerifiedModule` is
constructible only inside `authorize_module` on a verify `Ok`. A load path that
forgets to verify has no `VerifiedModule` to hand over — so it does not type-check,
exactly as a boot flow that ignores `Authorization` does not. The outer
`#[must_use]` on `LoadPermission` additionally makes an *ignored* verdict a
compile warning (denied in CI).

Trust root: the kernel's ML-DSA public key(s), established by the verified boot
chain before `kmain` runs — compiled-in for the PVH bring-up (like
`crates/boot`'s `DEVELOPMENT_SEED`-derived identity and the UEFI loader's
`TRUST_ROOT_PUB`), and for the product rooted in the measured-boot chain. Policy
can use `pqverify::mldsa::strongest_compiled_in()` to report the strongest tier
actually built in.

What is refused and never executed (the negative controls, as Phases 2/3 run
them — a verifier that accepts everything passes every positive test, so the
only evidence it works is that it refuses):

* **unsigned** — missing/short SIGNATURE TLV → `BadEncoding` → `Rejected`;
* **tampered** — one bit flipped in PAYLOAD or MODULE_META → `InvalidSignature`
  → `Rejected`;
* **wrong key** — valid signature under a non-root key → `InvalidSignature` →
  `Rejected`;
* **glitched decision** — a single flip on the accept/reject fold classifies as
  `Fault`, which `authorizes_load()` denies.

Optional hardening available without new crypto: `verify_redundant_with_context`
(double-verify, disagreement is `Fault` not reject) for the highest-assurance
modules — RAM is ample on this target, so it is a policy choice, not a
constraint. Anti-rollback: the container's `security_counter` is checked against
a kernel-held floor before load, the same logic Phase 3 models in
`blockle-rot` (the floor's *irreversibility* is needs-silicon; see §6).

---

## 5. measurable_under_qemu

Under QEMU-TCG, functional correctness and size **only** — no timing model, so no
cycle/wall-clock/energy figure is produced or implied:

* the kernel boots to a serial console and reaches `kmain` under **both** PVH
  `-kernel` and UEFI+OVMF;
* a correctly ML-DSA-signed module is accepted, relocated, mapped, and its
  `init` runs (a demo driver prints to the kernel console);
* the four negative controls above are each **refused and never mapped
  executable** (unsigned / tampered payload / tampered metadata / wrong key),
  plus the `Fault`-classified glitched-verdict control is denied;
* the verifier-gate type discipline holds: a deliberately-written
  `map_and_run`-without-verify spike **fails to compile** (a build-time test
  that the gate cannot be skipped), mirroring `verify-codegen`'s "a skip does not
  build" intent;
* anti-rollback: a below-floor `security_counter` is refused;
* kernel + module image sizes (`.text`/`.rodata` deltas for `--features mldsa`),
  per the `bench` size harness;
* ML-DSA stack high-water mark for a module verification on `x86_64-unknown-none`
  (currently `not measured` in `bench/RESULTS.md`; this phase can add it via the
  paint-and-scan method `crates/boot` uses, as a measured lower bound);
* the UEFI end-to-end load: memory map consumed, verified ELF segments mapped,
  jump to kernel entry reached.

---

## 6. needs_silicon

Explicitly NOT established here, and not claimed:

* **Cycles, wall-clock, energy** on any target — QEMU-TCG has no pipeline, bus,
  or power model. These are the headline firmware-product numbers and they need
  real silicon.
* **A hardware root of trust.** OVMF/firmware is unmeasured in QEMU; without
  TPM/PCR measured boot (or the platform measuring the loader), "verified before
  it ran" still bottoms out in firmware integrity, which is a silicon question.
  The PVH bring-up's compiled-in key is a development root, not an anchored one.
* **Anti-rollback irreversibility.** The `security_counter` floor is a value in
  this plan; a burned fuse that cannot be un-burned, lock bits, and OTP regions
  are modelled in software (`blockle-rot`, `BackendClass::SoftwareMock`) and are
  needs-silicon.
* **Memory-protection *enforcement*.** `W^X`, NX, SMEP/SMAP, and any IOMMU
  confinement of a driver can be *configured* and functionally exercised under
  QEMU, but their real enforcement behaviour and the microarchitectural
  guarantees behind them are a hardware property.
* **Physical fault-injection / side-channel margins.** `pqverify::fi` hardens the
  accept/reject *logic* against a single glitch (and redundant verify against a
  computation glitch), but whether those survive real voltage/clock/EM glitching
  is measured on a bench with silicon, not in an emulator.
* **Real device/driver interaction.** A driver that touches actual hardware
  (versus a QEMU-modelled device) is only meaningfully exercised on the part.

---

## 7. ci lane — `ci-phase4` (how the claims are gated under QEMU)

The **ci-docs** lane (`ci-phase4/`) owns only the build+boot harness: it builds
the kernel however the `kernel_entry` lane produces it, boots it under
emulation, and turns the kernel's **own serial console** into a PASS/FAIL
verdict — never a timeout, never an exit code alone. It implements nothing in
the kernel crate (landed as `crates/blockleos-kernel`), the `BLKIMG1` module
container, or `tools/blockle-sign`, and it never touches the verifier; it
consumes the kernel that calls `pqverify`. The harness's build knobs
(`KERNEL_DIR` / `KERNEL_MANIFEST` / `KERNEL_BIN` / …) default to that crate and
the `blockle-kernel` bin, and resolve tolerantly: until the bin is defined, the
gate reports COULD NOT RUN rather than failing the tree.

**Files.**

* `ci-phase4/run-pvh.sh` — boots a `blockle-kernel` ELF on `qemu-system-x86_64
  -machine q35 -kernel` (flags identical to `crates/boot/Makefile`'s PVH run)
  and reads the serial verdict. Needs only the ELF: PVH has no filesystem, so
  the module self-test runs from compiled-in vectors, the way `crates/boot`
  embeds its RFC 8554 vector and ML-DSA-44 key.
* `ci-phase4/run-uefi.sh` — stages an ESP (`EFI/BOOT/BOOTX64.EFI` = the Phase-3
  loader; `/blockle-kernel` = the kernel), locates OVMF (`OVMF_CODE` read-only +
  a writable `OVMF_VARS` copy), boots `… -drive format=raw,file=fat:rw:<esp>`,
  and reads the verdict for the full loader → verify → `ExitBootServices` →
  memory-map → map segments → kernel → module chain.
* `ci-phase4/makefile-targets.mk` — the `phase4-kernel` (PVH) and `phase4-uefi`
  (OVMF end-to-end) targets, wired by the integrator with a single
  `include ci-phase4/makefile-targets.mk` line, in the tolerant `phase2-board` /
  `phase3-*` style (a missing cross target, QEMU, OVMF, or a kernel bin that has
  not landed says so and does **not** fail the tree).
* `.github/workflows/phase4.yml` — two jobs (`kernel-pvh-x86_64`,
  `kernel-uefi-x86_64`) that install the targets + QEMU (+OVMF), confirm `q35`
  is modelled, build the kernel (and, for UEFI, the Phase-3 loader) from the
  sibling lanes' crate/bin/feature env knobs, and run the two scripts.

**The serial marker contract** (so harness and kernel cannot drift). The kernel
prints, one per line, on the 16550 console:

* the honesty preamble + build banner, then its SHA-256 self-measurement;
* `MODULE=accepted …` once for the good module whose `init` ran, and
  `MODULE=refused reason=…` once per negative control (unsigned /
  tampered-payload / tampered-metadata / wrong-key / glitched / rolled-back);
* (UEFI only) an `ExitBootServices complete` / handoff line, printed **only** on
  a `Verified` verdict — its presence is the evidence a verify authorised the
  kernel handoff;
* a final `RESULT=PASS` (or `RESULT=FAIL`) line, then the `END` sentinel.

A run **passes** iff the `END` sentinel is present, `RESULT=PASS` is present, no
fault marker is present, and (by default) **both** an accept marker and a refuse
marker are present — a verifier that accepts everything passes every positive
test, so the only evidence it works is that it *also* refuses. The glitched and
rolled-back controls appear as `MODULE=refused`, satisfying the refuse
requirement and demonstrating the `Fault`/floor deny paths of §4.

**The honesty guard is mechanical, not just documentary.** Both runners
**fail** any boot log that prints a cycle / wall-clock / energy figure
(`cycles=`, `energy=`, `joules=`, `wall_clock=`, …) or a `backend_class=` line
that is not `SoftwareMock` — *even if the log also says `RESULT=PASS`*. An
emulator may not report silicon-only numbers or pose as a hardware root of
trust; this mirrors `ci-phase3`'s guard that fails any MCU boot claiming a
non-`SoftwareMock` OTP backend under QEMU (§6, §needs_silicon).

**Could-not-run is a first-class, bounded state.** Exit `3` (toolchain / QEMU
machine / OVMF absent, or the sibling kernel bin not yet landed) is surfaced as
a neutral, green, explicitly **not-a-PASS** result — never green-on-nothing and
never a broken tree. A *wired* kernel that boots and declares nothing is a
FAIL: "it did not crash" is not the claim this lane makes.

---

*This plan touches only the new `crates/kernel`, `tools/blockle-sign`'s module
lane, and `ci-phase4` scaffolding. It does not modify `crates/pqverify` or
`crates/pqverify-ffi`; the verifier is consumed through its public API, and the
module-context string, the `#[must_use]` load token, and the container all live
outside the verifier.*
