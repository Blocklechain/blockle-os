# Phase 3 scoping: bootable image + chain of trust

**Status: reference / prototype plan, emulated. Everything below that is a
number, an address, or a behaviour is either (a) a part datasheet fact, (b) a
QEMU model fact to be confirmed on first boot, or (c) marked *needs silicon*.
Nothing here has run on hardware, and no fuse in this plan is irreversible —
QEMU models none of the one-way behaviour the security story depends on. This
document plans Phase 3 ("Bootable image"); it does not change the verifier.**

Per the phase rule in the [README](../README.md#phase-plan), later phases
consume `pqverify` and never modify it. **This plan touches only boot/board/
integration scaffolding and must not modify `crates/pqverify` or
`crates/pqverify-ffi`.** It builds directly on the committed Phase 2
([`docs/phase2-stm32f4.md`](phase2-stm32f4.md), `crates/board-stm32f4`), which
already boots the verifier on the real STM32F405 map, verifies an RFC 8554
vector, and refuses a tampered / wrong-key image under QEMU's `netduinoplus2`.

Phase 2 answered *does the verifier boot and refuse on the real map?* Phase 3
answers the two questions Phase 2 explicitly deferred:

1. where does a **signed image** come from, given `pqverify` is verify-only;
2. what is the **chain of trust** — a write-protected first stage that reads a
   root from OTP and only then jumps to a verified second stage — on both the
   STM32F405 and one x86-64 UEFI loader.

---

## 0. What Phase 2 left for Phase 3 (the starting line)

From the Phase 2 crates, unchanged and depended on here:

* `crates/boot` — `authorize(root, image, sig) -> Authorization` (the
  `#[must_use]` type whose permissive `Verified` variant is unconstructible
  except on a verification `Ok`); `TrustRoot::new` (validates the HSS key at
  startup); `arch.rs` with the two entry conventions assembled but deliberately
  **not linked** (the Cortex-M `__blockle_vector_table` with an undefined
  `_estack`, and the x86-64 PVH trampoline → `blockle_boot_main`); `reset()`
  still `hang()`; `efi_main()` still returns `EFI_UNSUPPORTED`; the working
  PVH self-measurement demo (`src/bin/pvh_stub.rs`).
* `crates/board-stm32f4` — the Phase 2 measurement image: real STM32F405
  `memory.x`, the paint-and-scan watermark, the TCG instruction markers, and
  the RFC 8554 Appendix F TC1 vectors wired as `IMAGE_MSG`/`IMAGE_SIG`/
  `TRUST_ROOT_PUB`/`WRONG_ROOT_PUB` (`src/vectors.rs`). It reports and halts;
  it does **not** jump to a next stage, and it is not the Phase 3 stub.
* `integration/rot` (`blockle-rot`) — the anti-rollback + root-of-trust layer:
  the `OtpBackend` trait, the `BRoT` OTP layout (`layout.rs`), `authorize_boot`
  / `confirm_and_advance`, the thermometer counter, and `mock::MockOtp`
  (`BackendClass::SoftwareMock`). Host-tested; no silicon port.
* `integration/mcuboot/tools/lms_ref.py` — an existing **host-only** RFC 8554
  LMS/HSS key-gen + signer, already labelled "not for signing anything that
  ships." This is the signer Phase 3 reuses (see §1).

The Phase 2 board README names the four Phase 3 work items precisely, and this
plan is their design: (i) route the decision through `authorize`, which needs
the `arch.rs` reset/vector-table refactor so the boot crate's `reset` does not
collide with a payload's own; (ii) split the write-protected stub from the
reflashable slot at `0x08020000`; (iii) anchor the root in OTP at `0x1FFF7800`
via `integration/rot`; (iv) the handoff itself.

---

## 1. signer_approach — where a *signed image* comes from

`pqverify` is verify-only by design and stays that way. There is no in-tree HSS
signer in the device TCB, and none is added. Two sources of signed images, in
order of preference.

### 1a. Primary: reuse the official RFC 8554 Appendix F vector (no new crypto)

The chain-of-trust demo's "signed image" is the **RFC 8554 Appendix F Test
Case 1** payload + signature + public key — the exact bytes Phase 2 already
embeds (`crates/board-stm32f4/src/vectors.rs`, `include_bytes!` from
`crates/pqverify/tests/vectors/`). This is the honest default:

* the correct verdict for this input is fixed by the RFC and already checked
  end-to-end by `pqverify`'s own tests, so booting on it exercises a
  **known-answer** computation, not an unknown one;
* **no new cryptographic code is introduced anywhere** — not in the device, not
  on the host. The "image in the slot" is a byte-for-byte copy of a vector the
  verifier is already required to accept, and the "wrong key" / "tampered"
  negatives are the same TC2 key and one-bit flip Phase 2 uses.

For a chain-of-trust demo whose point is *the stub reads a root, verifies the
slot, and only then jumps*, a frozen known-good image is the right payload: it
removes signing from the demo's trust surface entirely.

### 1b. Optional: a minimal host-only signer, clearly outside the device TCB

When a demo needs a *fresh* signed image (a real second-stage firmware payload
rather than the frozen RFC vector), use the signer that already exists:
`integration/mcuboot/tools/lms_ref.py`. It does RFC 8554 Appendix A key
generation, `hss_sign`, and `hss_public_key`, writes the private key to a plain
file, and documents in its own header that it is *not for signing anything that
ships* because LMS is stateful and it keeps the one-time-key counter in a file.
Its signatures are validated by `pqverify` passing the Appendix F vectors — the
whole correctness argument, stated honestly.

If a Rust signer is wanted instead of the Python one, it is added as a
**separate host-only crate outside the workspace's bare-metal set** — e.g.
`tools/blockle-sign/` (std, `publish = false`), never listed in `BARE_CRATES`,
never built for `thumbv*`/`x86_64-unknown-none`, and never linked into any
device image. The TCB boundary is explicit and mechanically visible:

> The signer is a host tool. It never enters `crates/pqverify`,
> `crates/pqverify-ffi`, `crates/boot`, `crates/board-stm32f4`, or
> `integration/rot`. A device image that links the signer is a build-graph bug,
> catchable because the signer is not a `--target <bare>` crate.

Stateful-LMS custody (durable monotonic one-time-key state behind an HSM) is a
production signing-service concern, deliberately **not in this repository**
(the `integration/rot` README says so). Phase 3 does not build it; the demo
signer is for test images only, and that is labelled at every use.

**Do not add signing to `pqverify`.** Rejected explicitly: it would put private
key handling in the audited verify-only core and break the one-way phase arrow.

---

## 2. otp_model — the root-of-trust digest at `0x1FFF7800`

The datasheet puts the STM32F405 OTP area at **`0x1FFF7800`** (512 B + 16 lock
bytes). The chain's root lives there as the `blockle-rot` **`BRoT`** layout
(`integration/rot/blockle-rot/src/layout.rs`): the root key's SHA-256 **digest**
in a key slot, the key itself in a write-protected flash sector, hashed and
fault-hardened-compared against the OTP digest at boot. The default profile is
104 bytes and fits well inside the 512 B region:

```
OTP base 0x1FFF7800 + BRoT layout (Layout::DEFAULT, 104 B):
  0x1FFF7800  magic 0x42526F54 "BRoT"
  0x1FFF7804  layout version = 1
  0x1FFF7808  policy flags            (POLICY_REQUIRE_SLOT_LOCK set in the field)
  0x1FFF780C  reserved (must read 0)  (stuck-at-ones detector)
  0x1FFF7810  security counter, image 0   (thermometer-coded, anti-rollback)
  0x1FFF7814..0x1FFF781C  counters, images 1-3
  0x1FFF7820  key slot 0 digest (SHA-256 of the HSS root-key record)
  0x1FFF7840  key slot 0 status
  0x1FFF7844  key slot 1 digest       (the second slot = key rotation)
  0x1FFF7864  key slot 1 status
```

The digest (not the key) is stored because a 1312-byte ML-DSA key never fits
tens-to-hundreds of bytes of fuses and one 32-byte comparison covers every
scheme; the full argument is in `layout.rs`. For the STM32F405 HSS firmware
path the root key record is the 60-byte HSS key wrapped in the domain-tagged
preimage `anchor.rs` defines.

### It is a SOFTWARE-MODELED OTP + anti-rollback counter, and labelled so

**QEMU has no real fuse.** It models no irreversibility, no lock bits, and the
`netduinoplus2`/`stm32f405_soc` model is not expected to back `0x1FFF7800` with
a distinct OTP peripheral at all (confirm-on-first-boot; if the address does not
read under this QEMU build, the modelled region is placed in a reserved
write-protected flash sector and the address substitution is documented in the
image, exactly as Phase 2 treats every QEMU-model constant). So under emulation
the root is provided through a `blockle_rot::OtpBackend` whose bytes live in RAM
or flash — concretely `mock::MockOtp` seeded with the provisioned `BRoT` image,
or a thin flash-backed backend with the same semantics.

The honesty mechanism is already built into `blockle-rot` and Phase 3 relies on
it rather than re-asserting it: the backend's `CLASS` is
`BackendClass::SoftwareMock`, which propagates into
`BootAuthorization::backend_class` and is printed in the boot log. **The
emulated OTP cannot masquerade as a hardware anchor** — a release test fails on
seeing `SoftwareMock`, and the test suite asserts the label so relabelling the
mock to look better breaks the build. The anti-rollback *logic* (thermometer
decode of a partial burn, the `>=` check as a fault-hardened verdict, the
unanimous combination) runs and is tested against the mock; what the mock cannot
provide is that the bits are physically one-way.

Real lock / one-way behaviour — fuse irreversibility, the 16 lock bytes, option
-byte write protection of the key sector, and the thermometer counter's physical
monotonicity — is **needs-silicon** (§6).

---

## 3. uefi_approach — the x86-64 PVH demo becomes a real UEFI loader

Phase 2's x86-64 image is a **PVH** stub: it is handed control in 32-bit
protected mode with paging off, builds its own page tables in `arch.rs`, and
self-measures. That stays as the mode-switch exercise. Phase 3 adds the thing
`efi_main` is a stub for today — a **UEFI loader that verifies before handoff** —
without pretending PVH already does it.

### Shape

* A new bin, `blockle-boot-uefi`, behind a `uefi-loader` feature, built for the
  **`x86_64-unknown-uefi`** target (PE/COFF EFI application, `no_std`,
  `no_main`). It uses the `uefi` crate (`no_std`) for boot services —
  `uefi`'s `efi_main`/boot-services entry replaces the hand-written
  `efi_main` stub in `crates/boot/src/lib.rs`, which is why PVH was chosen
  first: under UEFI the firmware has already set up a stack and identity map, so
  the loader's job is purely locate → verify → hand off, not the mode switch.
* It locates the next-stage image + detached signature (from the EFI System
  Partition via the Simple File System protocol, or an embedded payload for the
  simplest demo), builds a `TrustRoot` from a root compiled in or read from a
  UEFI variable, and calls `pqverify` — `hss::verify` for the firmware-style
  demo, or `mldsa` for the kernel path, where RAM is not the constraint and
  ML-DSA is what the Blockle chain signs with.
* Only on `Authorization::Verified` does it `ExitBootServices` and hand off (for
  Phase 3 the "handoff" can be reporting the verdict + the verified entry; a
  real kernel load is Phase 4). A rejection stops with a logged reason and does
  not transfer control.

### Bootable under QEMU + OVMF

```
# ESP tree:  esp/EFI/BOOT/BOOTX64.EFI  <- the built blockle-boot-uefi.efi
qemu-system-x86_64 \
  -machine q35 -m 256 -display none -serial stdio -no-reboot \
  -drive if=pflash,format=raw,readonly=on,file=OVMF_CODE.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.fd \
  -drive format=raw,file=fat:rw:esp
```

`-kernel` is a PVH convenience; the UEFI path goes through firmware, which is
the point — it is how a kernel that wants to boot a PC comes up. The reason the
README gives for PVH (no OVMF, no FAT, no ESP layout) is exactly the cost Phase
3 now pays on purpose for the UEFI loader.

### Honesty flags for the UEFI path

* Under QEMU-TCG this measures **functional correctness and image sizes**, never
  cycles/time/energy — same rule as every other emulated figure here.
* UEFI **Secure Boot** (PK/KEK/db) is *not* the mechanism: BlockleOS brings its
  own `pqverify` gate. Whether to also enrol in Secure Boot on a real platform
  is a separate decision, not this loader's chain of trust.
* The "verified before it ran" claim still bottoms out in firmware integrity:
  OVMF itself is unmeasured here, so without a hardware root (TPM/PCR measured
  boot, or the platform measuring the loader) the same circularity the PVH
  README is blunt about applies. The loader closes the gap *for the next stage*,
  not for itself.

---

## 4. mcu_chain — the two-stage chain on STM32F405

Two stages, and the first one is the hardware anchor of the chain: the stub that
runs the verifier must not itself be the thing an attacker replaces.

```
Stage 0 — verified-boot stub (this is crates/boot, built as a thumb bin)
  flash sector 0, 16 KiB at 0x08000000, write-protected (option-byte WRP)
  booted via the 0x00000000 alias: SP + reset fetched from its vector table
    1. init .bss/.data
    2. open the OTP backend at 0x1FFF7800 (software-modelled; §2), read the
       BRoT header -> Policy, open OtpAnchors + OtpCounter
    3. build the root-key record from the key in its write-protected sector,
       hash it, fault-hardened-compare against the slot-0 digest  (anchor verdict)
    4. read image slot 0x08020000: the payload + its detached HSS signature TLV
    5. authorize_boot(anchors, counter, request, policy, entropy,
                      |anchored| verify the slot's signature through pqverify,
                      || entry_point_of(slot))
         -> combines anchor + rollback + signature as fi verdicts, no early `if`
    6. take the BootCommitment  (checks the verdict a third time)
         Verified -> jump to the slot (§4.1)
         Rejected -> hang()  (watchdog resets into the refusal; reflashable)

Stage 1 — the reflashable image in the slot
  sector 5+, 128 KiB boundary at 0x08020000, its OWN independent vector table
  runs only after stage 0 authorised it
```

Flash geometry is the Phase 2 `memory.x` layout: sector 0 (16 KiB) is the stub,
sectors 1-4 reserved / key-blob, sector 5 (`0x08020000`, the 128 KiB boundary)
is the reflashable slot.

### 4.½. The chain of trust, in words

The ASCII above is the control flow; this is the trust relation it is meant to
establish, stated as the sentence "X is trusted *because* Y vouched for it, and
Y is anchored *by* Z." Reading the chain from the bottom up:

1. **The root digest is trusted because it is in OTP, and OTP is write-once.**
   The 32-byte SHA-256 of the authorised root-key record sits in the `BRoT`
   slot-0 field at `0x1FFF7800`. On real silicon this is the only link that is
   not vouched for by software: it is vouched for by *physics* — a blown fuse
   cannot be un-blown. **Under QEMU that physics does not exist** (§2); the
   digest is seeded into a software model, and the chain below it is therefore a
   chain whose bottom anchor is simulated. Everything upward is honest logic
   resting on a simulated foundation, and the boot log says so
   (`backend_class=SoftwareMock`).

2. **The stub is trusted because it cannot be rewritten.** Stage 0 lives in
   flash sector 0, which option-byte write protection (WRP) is supposed to lock.
   A locked stub is what lets "the code that reads the root" itself be fixed: an
   attacker who can rewrite the stub does not need to defeat the root at all,
   they just delete the check. On real silicon WRP enforces this; **QEMU does
   not enforce WRP** (§6), so under emulation "the stub is immutable" is an
   assertion about the deployment, not a demonstrated fact.

3. **The root key is trusted because its hash matches the OTP digest.** The stub
   builds the 60-byte HSS root-key record from the key in its write-protected
   sector, hashes it, and fault-hardened-compares the hash against the slot-0
   digest from step 1. A mismatch is the *anchor verdict* = refuse. This is why
   the fuses need only hold 32 bytes rather than a 1312-byte key: the big key
   lives in (write-protected) flash, and the small immutable digest binds it.

4. **The second stage is trusted because the root key signed it, and its
   counter has not gone backwards.** `authorize_boot` takes the anchor verdict
   from step 3, a *rollback verdict* (the image's security counter is `>=` the
   OTP thermometer floor), and a *signature verdict* (the slot's detached HSS
   signature verifies through `pqverify` under the now-anchored root key), and
   combines all three as fault-injection-hardened verdicts with **no early
   `if`** — the decision is unanimous-or-refuse, so skipping any one check is
   not a reachable state.

5. **Control is handed over only inside the accepting branch.** The `VTOR` /
   `MSP` / branch sequence (§4.1) exists only in the arm reached by a
   `BootCommitment` that `take()` accepted. A `Rejected` verdict reaches
   `hang()` and transfers nothing; the watchdog then resets the part back into
   the (immutable) stub, which refuses again — a bricked-but-recoverable state,
   reflashable over SWD, never a silent downgrade to running the bad image.

6. **The floor is raised by the application, never the stub.** After stage 1 has
   itself proven good, *it* calls `confirm_and_advance` to burn the rollback
   counter forward. The stub is given only the read capability
   (`SecurityCounter`, not `SecurityCounterWrite`), so it is *type-level*
   impossible for the bootloader to advance the floor before an image has run —
   which is the mistake that would brick a device permanently rather than
   recoverably.

The one sentence that matters for honesty: **links 1 and 2 are the hardware
anchor, and under QEMU both are simulated.** Phase 3 demonstrates that links
3-6 — the logic that *consumes* the anchor — are correct and wired; it does not
and cannot demonstrate that the anchor is one-way. That is the §6 line.

### 4.0. Implementing the `reset()` body Phase 2 left stubbed

`crates/boot/src/lib.rs::reset()` is today `hang()`. The Phase 3 body is the
stage-0 flow above. In dependency order:

1. A **per-part linker script for the stub** under `crates/boot/link/` (the
   board crate's `memory.x` is the template), placing `.vector_table` at
   `0x08000000`, `_estack` at top of SRAM, confining `.text`/`.rodata` to
   sector 0's 16 KiB, and exporting the slot base `0x08020000` as a symbol. The
   stub's `[[bin]]` is behind `required-features` like the PVH one, so the
   rlib-only cross builds still only type-check.
2. The **`arch.rs` refactor the board README flagged**: the boot crate's
   `__blockle_vector_table` / `#[no_mangle] reset` must not collide with a
   payload's own vector table and reset symbol. Stage 0 keeps `reset` as its
   entry; stage 1 is a *separate* image with its own table at `0x08020000`, so
   the two never share a symbol in one link. (This is a `crates/boot` change —
   the Phase 3 reset body — not a board-crate change, exactly as Phase 2 said.)
3. The **`reset()` body itself**: init `.bss`/`.data` (as the board crate's
   `reset` already does), run the stage-0 steps, and branch on the
   `Authorization` — `Verified` → §4.1, `Rejected` → `hang()`. The decision
   routes through `blockle_boot::authorize` (and, with the rollback root,
   `blockle_rot::authorize_boot`), so a flow that forgets to inspect the
   `#[must_use] Authorization` / `BootCommitment` does not compile.

### 4.1. The handoff (Cortex-M specifics)

Jumping to a verified second stage at `0x08020000` is three architectural steps,
and each is the kind of thing that must be assembly or a volatile register
write:

1. point the vector table base at the slot: `SCB->VTOR = 0x08020000`;
2. load the new main stack pointer from the slot's first word:
   `MSP = *(u32*)0x08020000`;
3. branch to the slot's reset handler, the second word: `(*(fn)(*(u32*)
   0x08020004))()`, with interrupts disabled across the switch.

Only a `BootCommitment` that `take()` accepted reaches this code; the branch is
in the `Verified` arm and nowhere else. After stage 1 has proven itself, the
*application* raises the rollback floor via `confirm_and_advance` — never the
bootloader, because advancing before an image proves itself bricks the device
(the `SecurityCounter` vs `SecurityCounterWrite` type split enforces that the
stub, holding only the read capability, physically cannot burn the counter).

---

## 5. measurable_under_qemu

Emulation is a *functional* model with no pipeline, wait-state, bus, or power
model, so it answers "what does the code do and how big is it", never "how long
or how much energy". On `netduinoplus2` (STM32F405) and under QEMU + OVMF
(x86-64):

### What each layer of the chain is, at a glance

Three columns, because "emulated" alone hides the distinction that matters: some
of Phase 3 is *real code exercised faithfully* under QEMU, some is a *software
model standing in for hardware we do not model*, and some is simply *not
answerable here*. Nothing in the middle column is evidence about a device.

| Element | Status under QEMU | Why |
|---|---|---|
| Stub links/boots on the real STM32F405 map via the `0x00000000` alias | **Real** — exercised | `stm32f405_soc` models the address map faithfully (Phase 2 property) |
| `pqverify` HSS/ML-DSA verification of the slot | **Real** — exercised | Same verifier core that ships; RFC 8554 known-answer |
| `authorize_boot` combining anchor + rollback + signature, no early `if` | **Real** — exercised | Pure logic over the three verdicts; runs against the mock |
| Anti-rollback thermometer decode and `>=` floor check | **Real logic** on a **modelled** counter | The decode runs; the bits are not physically one-way (`MockOtp` resets on drop) |
| Cortex-M `VTOR`/`MSP`/branch handoff to stage 1 | **Real** — exercised | A real register write + branch; stage 1's banner proves it fired |
| UEFI locate → verify → `ExitBootServices` → handoff | **Real** — exercised under OVMF | Functional correctness of the loader path |
| Sizes (stub `.text`/`.rodata`/`.data`; `.efi` image) | **Real** — from the ELF | A property of the compiled artifact, not the emulator |
| Stack high-water; instructions per op (TCG plugin) | **Real** — property of code + input | Transfers to silicon; still not a *cycle* count |
| OTP root digest at `0x1FFF7800` | **Software-modelled** | `OtpBackend` bytes in RAM/flash; `BackendClass::SoftwareMock` in the log |
| Flash sector-0 write protection (WRP) of the stub | **Software-modelled / asserted** | QEMU does not enforce WRP |
| OTP fuse irreversibility / 16 lock bytes | **Not answerable** → §6 | QEMU models no one-way behaviour |
| Counter physical monotonicity (burned bits stay burned) | **Not answerable** → §6 | The mock resets on drop |
| Cycles / wall-clock / energy at 168 MHz w/ wait states + ART | **Not answerable** → §6 | No pipeline, bus, or power model; no instructions→cycles conversion |
| Glitch / fault-injection resistance of the `fi` compares + handoff | **Not answerable** → §6 | No glitch campaign on any part |
| UEFI: OVMF integrity, Secure Boot enrolment, TPM/PCR | **Not answerable** → §6 | A hardware-platform root question |

The per-gate detail follows; the `needs_silicon` block (§6) expands the
right-hand column.

* **Stage-0 stub links against the real STM32F405 map and boots via the
  `0x00000000` alias** — the Phase 2 property, now for the stub rather than the
  measurement image.
* **The OTP anchor check runs**: the stub reads the software-modelled `BRoT`
  region, hashes the flash key record, and fault-hardened-compares it against
  the slot-0 digest, producing an anchor verdict — and the boot log reports
  `backend_class=SoftwareMock`.
* **`authorize_boot` combines anchor + rollback + signature verdicts**, with no
  early `if`: the good RFC-vector image is AUTHORIZED; a tampered image, a
  wrong-key image, and a **rolled-back** image counter are each REFUSED.
* **The chain executes end to end**: stage 0 sets `VTOR`/`MSP` and branches, and
  a reader sees stage 1 print its own banner *only after* stage 0 authorised it
  — i.e. the handoff is real, not described.
* **Anti-rollback logic**: a lower image counter rejected; the thermometer
  decode of a partially-burned counter taking the conservative reading; the
  unanimous verdict faulting on a disagreement — all against the mock.
* **x86-64 UEFI loader boots under OVMF**, verifies a signed payload through
  `pqverify`, refuses a bad one, and reaches `ExitBootServices` / handoff only
  on `Verified`.
* **Sizes**: stub `.text`/`.rodata`/`.data` from the ELF (does the stub fit
  sector 0's 16 KiB?); UEFI `.efi` image size.
* **Stack high-water** of the combined anchor + `authorize_boot` + verify, and
  **instructions per operation** via the existing TCG plugin on the
  `bench_marker_*` symbols — properties of compiled code + input, so they
  transfer to silicon.

All of the above is the *logic and layout*. None of it is evidence about a
device.

## 6. needs_silicon (QEMU cannot answer; stays `not measured`)

* **OTP fuse irreversibility and one-way lock behaviour** at `0x1FFF7800` — the
  16 lock bytes, and whether `0x1FFF7800` is even a distinct region in this QEMU
  build. The mock's "write-once" is a few lines of Rust; a real fuse is physics.
* **Flash sector-0 write protection** (option-byte WRP) actually preventing a
  rewrite of the stub — QEMU does not enforce WRP, so "the stub is immutable" is
  asserted, not demonstrated.
* **Anti-rollback counter physical monotonicity** — that burned thermometer
  bits cannot be un-burned; the mock resets on drop.
* **Cycles / wall-clock / energy** of the stub + anchor + verify at up to
  168 MHz with flash wait states and the ART accelerator / prefetch — QEMU
  models none of it; no instructions→cycles conversion is offered.
* **Fault-injection / glitch resistance** of the `fi` hardened compares, the
  verdict combination, and the `VTOR`/`MSP`/branch handoff — no glitch campaign
  has been run on any part.
* **Provisioning failures on a bench** — brown-out mid-burn, marginal
  programming current, the read-back-after-program step — reachable from the
  mock but not evidence about silicon.
* **UEFI**: OVMF's own integrity / platform root of trust, Secure Boot key
  enrolment on a real board, and TPM/PCR measured boot — the loader verifies the
  *next* stage; what verifies the loader is a hardware question.

---

## 7. How to run the gates

Each gate in §5 is a command, in the project's established style: a thin wrapper
over `cargo` + `qemu`, where the command *is* the claim and any quoted output is
only a sample of it. The wrappers themselves — the `make phase3-*` targets, the
`ci-phase3/` QEMU lane, and `.github/workflows/phase3.yml` — are **owned by the
Makefile and ci-gates lanes, not this docs lane**, and do not exist yet; the
exact invocations each wrapper runs are given below so the gates are runnable by
hand today and the wrappers are a convenience, never the only thing that knows
how to build the project (the top-level [`Makefile`](../Makefile) header states
that rule, and Phase 3 keeps it). Phase 2's `ci-phase2/run-qemu.sh` +
`phase2-stm32f4.yml` are the templates to copy.

Everything below runs under emulation. Per §5 it reports functional correctness,
layout, and size; it never reports cycles, wall-clock, or energy, and no such
number appears in any gate's output by construction.

### 7.1. The gate ↔ command map

The stub is a new thumb `[[bin]]` in `crates/boot` behind
`required-features` (e.g. `stm32f405-stub`) with the per-part linker script of
§4.0 — exactly as the PVH image is a bin behind `pvh-stub`. Names below are the
plan's proposed names; the Makefile lane fixes the final spelling.

| Gate (§5) | Invocation (run by hand, or by the planned wrapper) |
|---|---|
| Stub links the real STM32F405 map, boots via the `0x00000000` alias | `cd crates/boot && cargo build --release --features stm32f405-stub --target thumbv7em-none-eabihf` then boot the ELF on `qemu-system-arm -machine netduinoplus2 -nographic -semihosting-config enable=on,target=native -kernel <stub.elf>` |
| OTP anchor check runs; log shows `backend_class=SoftwareMock` | read the semihosting log from the boot above for the `anchor=…` and `backend_class=SoftwareMock` lines (asserted by the planned `ci-phase3/run-qemu-mcu.sh`, mirroring `ci-phase2/run-qemu.sh`'s marker contract) |
| `authorize_boot` AUTHORIZES the good RFC-vector image; REFUSES tampered / wrong-key / rolled-back | the stub image runs all four cases and emits one `RESULT=PASS` only if the good image is AUTHORIZED **and** all three negatives are REFUSED; the lane reads that line, never a timeout |
| Chain executes end-to-end: stage 0 sets `VTOR`/`MSP`, stage 1 prints its banner *after* authorisation | the same boot: the lane requires stage 1's banner marker to appear strictly after stage 0's `AUTHORIZED` marker in the log |
| Anti-rollback: lower counter rejected; partial-burn conservative decode; unanimous-faults-on-disagreement | host tests already in `integration/rot` (`cargo test -p blockle-rot`) plus the on-target rolled-back case in the stub boot above |
| x86-64 UEFI loader boots under OVMF, verifies good, refuses bad, reaches `ExitBootServices`/handoff only on `Verified` | `cargo build --release -p blockle-boot --bin blockle-boot-uefi --features uefi-loader --target x86_64-unknown-uefi`, copy to `esp/EFI/BOOT/BOOTX64.EFI`, run the OVMF command in §3; the lane reads the loader's serial verdict |
| Sizes: does the stub fit sector 0's 16 KiB; `.efi` image size | `cargo size`/`llvm-size` (or `size`) on the stub ELF's `.text`+`.rodata`+`.data` vs 16 KiB, and `ls -l`/section sum on `BOOTX64.EFI`; the planned `make phase3-size` prints both and fails if the stub overflows sector 0 |

> **Known open item (measured, not yet resolved):** the current stage-0 stub is
> **18,460 bytes**, which **exceeds sector 0's 16 KiB** write-protected region
> (`stage0_fits_sector0_16k=no`). The QEMU demo boots regardless because QEMU
> does not enforce option-byte write protection, but on silicon the stub must be
> shrunk (strip the negative-path logging / split it) or anchored in a larger
> write-protected region before it is a real root of trust. Reported, not hidden.
| Stack high-water of anchor + `authorize_boot` + verify; instructions per op | `cargo run --release -p blockle-os-bench -- stack` for the high-water mark, and the existing TCG plugin (`bench/qemu-plugin/insncount.c`) on the `bench_marker_*` symbols for instruction counts — both already wired for Phase 2 and extended to the stub's symbols |

### 7.2. The `make` / CI shape (for the Makefile + ci-gates lanes)

Following Phase 2, the convenience wrappers these gates deserve — none created
by this docs lane — are:

* a top-level `make phase3-stub` (build + boot the STM32F405 stub chain, read
  the verdict, tolerant like `phase2-board`: "could not run" must never read as
  "passed" and never as "broke the tree"),
* `make phase3-uefi` (build the `.efi`, assemble the ESP, boot under OVMF if
  present, read the verdict),
* `make phase3-size` (the two size checks above),
* a `ci-phase3/` directory with `run-qemu-mcu.sh` and `run-qemu-uefi.sh`
  turning semihosting / serial markers into PASS/FAIL (copied from
  `ci-phase2/run-qemu.sh`, same "sentinel absent ⇒ FAIL" contract), and
* `.github/workflows/phase3.yml` gated on `paths:` for `ci-phase3/**`,
  `crates/boot/**`, `integration/rot/**`, and `docs/phase3-boot-image.md`,
  installing `thumbv7em-none-eabihf`, `x86_64-unknown-uefi`, `qemu-system-arm`,
  `qemu-system-x86`, and OVMF, exactly as `phase2-stm32f4.yml` installs its
  toolchain. The board-crate-style parallel-lane handoff (manifest path + bin
  name as env vars with loud placeholder defaults) carries over unchanged.

These edits land in shared files this docs lane does not touch; they are listed
for the integrator in the lane's handoff, not made here.

---

*Reference plan for Phase 3 bring-up, measured under emulation pending
real-silicon validation. No fuse here is irreversible, no sector here is
write-protected in hardware, and cycles, wall-clock, and energy on this part are
`not measured` and stay that way until a board and a current-sense bench exist.
This plan modifies neither `crates/pqverify` nor `crates/pqverify-ffi`, and adds
no signing to either.*
