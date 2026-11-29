# blockle-boot — the BlockleOS boot stub

Assembly to Rust, and the first thing that measures itself.

```
make -C crates/boot run        # boot it in QEMU, show the serial log
make -C crates/boot verify     # boot it and check the log against the host
make -C crates/boot digest     # what the measurement should be, from the ELF
make -C crates/boot lint       # clippy with the no-panic lints as errors
```

`run` and `verify` were last executed on this machine against QEMU 11.1.3 on
macOS 26.5 (Darwin 25.5.0, aarch64, TCG emulation) with Rust 1.98.1, and both
pass.

---

## Read this first: what the demo proves

**It produces a signed self-measurement. That is not a hardware-rooted
attestation, and the gap is not a detail — it is most of the security story.**

The same text is printed over the serial port at every boot, next to the
signature, so that nobody can carry the artifact away without it. It lives in
code as `blockle_boot::attest::TRUST_STATEMENT`.

Not trusted, and not claimed:

- **The digest is computed by the code it describes.** Software that was already
  modified when it started can report whatever digest it likes. This detects
  accidental corruption and substitution in transit; it cannot detect a
  compromise that was present at entry. Breaking that circularity is the entire
  purpose of a hardware root of trust, and there is no way to do it in software.
- **The private key is in the image, in cleartext.** The ML-DSA identity is
  derived from `attest::DEVELOPMENT_SEED`, the 32 ASCII bytes
  `"BLOCKLE-OS DEVELOPMENT SEED v1\0\0"`, which sit in `.rodata`. The boot log
  prints its address. Anyone who can read the image can rederive the private key
  and produce a signature indistinguishable from the real one. The signature
  proves the record was signed by someone holding the seed, and the seed is
  published in this README.
- **There is no TPM, no secure element, no OTP, no immutable boot ROM, no PCRs,
  and no measured-boot event log.** Nothing exists on this platform that could
  hold a key the measured software cannot read.
- **Nothing verified this image before it ran.** QEMU's PVH loader placed it in
  RAM and jumped to it.
- **No next stage is verified.** The stub measures itself and stops.
  `blockle_boot::authorize` — the verify-then-jump decision — is in the library
  and is not on this path; it needs a trust root in write-once storage and a
  next stage, and this build has neither.

Trusted, and demonstrated:

- The bytes in `[base, base+len)` hashed to the printed digest, at the point in
  execution the log says. `make verify` recomputes that digest from the ELF on
  the host and fails if it differs, so the number is checkable rather than
  self-reported.
- ML-DSA-44 signing (FIPS 204) and verification run with `no_std`, no allocator,
  no OS and no RNG, and the verifier rejects a one-bit change to the record, to
  the signature, and to the public key.
- An RFC 8554 Appendix F vector verifies through `pqverify` on the metal, not
  just on a developer's host.

What turns this into an attestation is one change: a key the device cannot read.
Everything else here is already the shape it needs to be.

---

## The boot path, in order

| Stage | Where | What runs |
|---|---|---|
| PVH handover | QEMU | Reads `XEN_ELFNOTE_PHYS32_ENTRY` from the ELF's PT_NOTE, loads the PT_LOAD at physical `0x200000`, enters 32-bit protected mode with paging off, `%ebx` = `hvm_start_info` |
| `_blockle_start32` | `src/arch.rs` (asm) | `cli`/`cld`; zero `.bss`; build PML4 → PDPT → 4 × PD identity-mapping the first 4 GiB with 2 MiB pages; `CR4.PAE`, `CR3`, `EFER.LME`, `CR0.PG`; `lgdt`; `ljmp $0x08` into 64-bit |
| `_blockle_start64` | `src/arch.rs` (asm) | Reload data segments from our GDT; `%rsp` = top of a 1 MiB `.bss` stack; clear `%rbp`; `call blockle_boot_main` |
| `blockle_boot_main` | `src/bin/pvh_stub.rs` | Everything below. Rust from here on. |
| console | `src/x86/uart.rs` | 16550 at `0x3F8`, 115200 8N1, polled, with a bounded transmit wait |
| measure | `src/x86/image.rs`, `src/measure.rs` | SHA-256 over `[__image_start, __image_end)`, streamed in 4 KiB chunks |
| identity | `src/attest.rs` | `ML-DSA.KeyGen` from the 32-byte seed, via `fips204` |
| sign | `src/attest.rs` | 100-byte record → ML-DSA-44, deterministic variant, context `blockle-os/boot-measurement/v1` |
| verify | `pqverify::mldsa` | The verifier core, from the serialised 1312-byte public key, plus four negative controls |
| LMS | `pqverify::hss` | RFC 8554 Appendix F test case 1, and a mutation that must be rejected |
| stack | `src/x86/stack.rs` | Lower bound on stack used, by scanning the zeroed `.bss` stack |
| exit | `src/x86/qemu.rs` | `isa-debug-exit`, so the demo is also a test |

### The exact QEMU command

`make run` prints it; it is:

```
qemu-system-x86_64 \
  -machine q35 -m 256 -display none -vga none -net none -no-reboot \
  -serial stdio \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -kernel target/x86_64-unknown-none/release/blockle-boot-pvh
```

No firmware image, no disk, no FAT filesystem, no bootloader. The ELF is the
whole thing.

### Build flags, and why they are not optional

```
RUSTFLAGS="-C relocation-model=static \
           -C link-arg=-Tcrates/boot/link/pvh-x86_64.ld \
           -C link-arg=--no-dynamic-linker \
           -C link-arg=-znoexecstack"
cargo build --release -p blockle-boot --bin blockle-boot-pvh \
            --features pvh-stub --target x86_64-unknown-none
```

`-C relocation-model=static` is load-bearing. `x86_64-unknown-none` defaults to
static-PIE, and a PIE expects to relocate itself before it runs; the first
instruction after a hypervisor hands over control is not the place for a
relocation loop. Without it the link fails on the absolute relocations in the
32-bit entry code.

It is specifically **not** `-C code-model=small`. The precompiled `core` for
this target is built with LLVM's kernel code model, and overriding the code
model makes LTO reject the mismatch (`linking module flags 'Code Model': IDs
have conflicting values`). The kernel model is fine at `0x200000`, which is
representable as a sign-extended 32-bit displacement — which is also why this
stub does not bother with a higher-half virtual base.

These flags are passed by `crates/boot/Makefile` on one command line rather than
placed in a `.cargo/config.toml`, so they cannot leak into another crate's
build.

---

## Why PVH and not UEFI

Both were on the table. PVH won for this stub for a reason that is about the
exercise, not about convenience:

Under UEFI the firmware has already set up a stack and identity-mapped page
tables before `efi_main` is entered. "Set up a stack and page tables, reach
`no_std` Rust" would then mean accepting someone else's and writing a comment
about it. PVH hands over in 32-bit protected mode with paging **off**, so the
transition is real: the sixty instructions in `src/arch.rs` are the whole
difference between what the loader gives you and what Rust needs.

It is also the shorter path to something that runs: `-kernel <elf>` and nothing
else, versus an OVMF build, a FAT image, and an EFI system partition layout.

`blockle_boot::efi_main` is still there, still returning `EFI_UNSUPPORTED`
rather than pretending. Phase 4 fills it in, because a kernel that wants to boot
a PC does have to come up under firmware.

---

## The measured region, and the bug this found

The stub hashes `[__image_start, __image_end)`. `link/pvh-x86_64.ld` forces
every loadable section into a **single PT_LOAD** so that range is contiguous and
file-backed, and `__image_end` is placed with no trailing `ALIGN` so it lands
exactly on the last file-backed byte.

Both matter. Left alone the linker emits one segment per permission class and
page-aligns each; the gaps between them are not in the file, so no loader writes
them, so their run-time contents are whatever the hypervisor left behind. A
measurement across such a gap is a measurement of someone else's leftovers.
`tools/image_digest.py` asserts the layout really is one segment and fails loudly
if a future edit splits it.

In: the PVH note, the entry code, the GDT, all `.text`, all `.rodata` (including
the signing seed and the RFC 8554 vectors), and `.data`.
Out: `.bss` — the page tables and the stack — because those are written during
boot, and a self-measurement covering its own stack would depend on how deep the
hashing code's frame was.

### The accessed bit

`make verify` earned its keep on the first run. The device reported one digest
and the host computed another, differing in exactly one bit:

```
0x208505:  file 0x92,  memory 0x93
```

`0x208505` is the access byte of the data-segment descriptor in the GDT. The
**processor** sets bit 0 — the accessed bit — in memory, the first time a
selector is loaded into a segment register. So the hardware edited one byte of
the measured region during `ljmp` and `mov %ax, %ss`, before any Rust ran.

The fix is to write the descriptors with A already set (`0x9B`, `0x93`), which is
also what lets a descriptor table live in genuinely read-only memory. The general
rule is worth keeping: **anything the hardware writes must be outside a measured
region, or already in the state the hardware will write it to.** A
self-measurement is reproducible only if the measured bytes are stationary, and
"the CPU does not modify my data structures" is an assumption that needs
checking.

---

## The attestation record

100 bytes, fixed layout, all integers big-endian. Defined in
`blockle_boot::attest::Record`; parsed independently by
`tools/check_boot.py`.

| offset | len | field |
|---|---|---|
| 0 | 16 | `"BLOCKLE-OS-MEAS\0"` |
| 16 | 2 | format version (1) |
| 18 | 1 | measurement algorithm (1 = SHA-256) |
| 19 | 1 | identity algorithm (1 = ML-DSA-44) |
| 20 | 8 | image base address |
| 28 | 8 | image length in bytes |
| 36 | 32 | SHA-256 over the image |
| 68 | 32 | SHA-256 over the 1312-byte public key |

Fixed-size and self-describing, so parsing needs no allocator and cannot be
confused by a length that disagrees with its data. The base and length are
inside the signature, so a signature over a fragment cannot be presented as one
over the whole image. The public key is bound in by digest, so a signature
cannot be re-presented alongside a different identity — and by digest rather
than by value, which keeps the signed body at 100 bytes instead of 1380.

### Deterministic signing

`rnd` is 32 zero bytes: FIPS 204's deterministic variant, reached through
`fips204`'s `try_sign_with_seed`.

There is no random number generator to use. A PVH handover gives a stack and a
register; there is no entropy source and `getrandom` has no bare-metal
implementation. Manufacturing entropy from the timestamp counter would be a
worse answer than not needing any. The deterministic variant is specified
precisely so a verifier does not have to care which was used — and it makes the
boot output reproducible, so two runs can be compared by eye.

The trade is the standard one: hedged signing exists because a fault during
signing is harder to exploit with an unpredictable nonce. For a stub whose
private key is printed in its own README, that is not the binding constraint.

---

## What `make verify` actually checks

`tools/check_boot.py` boots the image, captures the serial log, and checks:

1. the device's image digest equals the digest the host computes from the ELF —
   computed **before** QEMU runs, so it cannot be derived from the output;
2. the signed record contains that digest, and its base and length fields agree
   with the ELF;
3. the record's magic, version, and algorithm identifiers are the expected ones;
4. the record's key-digest field equals SHA-256 of the public key the device
   printed;
5. the public key and signature are the FIPS 204 ML-DSA-44 lengths (1312, 2420);
6. at least eight of the stub's own checks reported `[ ok ]` and none reported
   `[FAIL]` — both directions, since "no failures" is also true of an image that
   printed nothing;
7. the trust statement is present, and the log contains none of
   "quantum-proof", "unbreakable", "military-grade";
8. QEMU exited 33, the status the stub writes when it believes it succeeded.

It does **not** verify the ML-DSA signature. There is no ML-DSA in the Python
standard library, and a check harness with its own dependency tree is a check
harness that stops being run. The signature is verified on the device, by
`pqverify`, with negative controls that must be rejected — which is the more
useful place for it, because that is the code that ships.

---

## Measured numbers

Only what was measured, with the method, from the run described at the top.

| | |
|---|---|
| measured image | 42,216 bytes at `0x200000` |
| image SHA-256 | `57ebef68588ca1ad4bb35a8f9eb0c8235e3053d3a4dda662603b1a1929e7f41e` |
| boot stack used | **165,176 bytes**, lower bound, of 1 MiB reserved |
| cycles, wall time | **not measured** |

Reproduce the first two with `make digest` and the third with `make run`; the
length and digest above are from this build and go stale the moment anything in
the image changes, so treat the commands as the claim and the table as a sample
of their output.

The digest is a property of this exact build — compiler version, flags, and all
source — so it changes whenever anything in the image does. It is reproduced by
`make digest` on the host and compared against the device by `make verify`; it
is quoted here as an example of the artifact, not as a constant to check
against.

The stack figure comes from `src/x86/stack.rs`: `.bss` is zeroed by the entry
assembly, and after the work is done the code scans up from the bottom of the
stack for the first non-zero byte. It is a **lower bound** — a frame that stored
only zeros is indistinguishable from untouched stack — and it is one run of one
build with one input. It is reported because it is a real floor rather than a
guess, and because it is what justifies the 1 MiB reservation: ML-DSA-44 is the
largest thing on that stack by a wide margin, since `fips204` holds expanded key
material and signing temporaries by value as arrays of polynomial coefficients.

No cycle or timing number is published. This runs under QEMU TCG emulation on an
aarch64 host, which says nothing about cycles on x86 silicon. `bench/` is where
timing belongs.

---

## No panicking paths

`src/lib.rs` and `src/bin/pvh_stub.rs` both deny `clippy::unwrap_used`,
`expect_used`, `indexing_slicing`, `panic`, `arithmetic_side_effects`,
`unreachable`, `todo`, and `unimplemented`, plus
`unsafe_op_in_unsafe_fn`. `make lint` is the gate, and it was confirmed to fire:
inserting an `unwrap()` and a `bytes[0]` into `src/measure.rs` produced three
errors and a failed build.

Consequences visible in the code: `src/fmt.rs` exists because `core::fmt` is
reached through generic `Display` machinery that handles width and precision, and
`write!` also drags in its panic strings — which on a Cortex-M0+ competes with
the verifier for text budget. `attest::Cursor` exists so building a 100-byte
record needs no indexing and no addition that could wrap. `write_hex_u64` goes
through `to_be_bytes` rather than shift-and-mask so the module has no integer
casts at all. There is exactly one `#[allow]`, on `write_dec_u64`, for `/` and
`%` by the literal 10.

`unsafe` is *not* forbidden here as it is in `pqverify`: port I/O, control
registers, and linker symbols cannot be reached any other way. Every `unsafe`
block carries a `SAFETY:` comment naming what the caller is asserting, and every
`unsafe fn` documents what it requires.

---

## Targets

The library builds for all four targets with no linker script, because a library
does not link:

```
cargo build -p blockle-boot --target thumbv6m-none-eabi       # Cortex-M0+
cargo build -p blockle-boot --target thumbv7em-none-eabihf    # Cortex-M4F
cargo build -p blockle-boot --target x86_64-unknown-none      # kernel
cargo build -p blockle-boot                                   # host
```

All four pass, and so does `--features attest` on each of them. That last point
deserves care: ML-DSA *compiles* for a Cortex-M0+, which is not the same as
fitting on one. A 1312-byte public key and a multi-kilobyte working set do not
fit in 8 KB of RAM alongside an application, and `fips204` takes the public key
by value, so verification starts by putting 1312 bytes on the stack before it
computes anything. That is why `attest` is off by default and why LMS is the
firmware path.

The bootable image is a `[[bin]]` behind `required-features = ["pvh-stub"]`, so
none of those commands tries to link a bare-metal binary, and no cross build
needs a memory map for a part nobody has chosen yet. Phase 3 adds the Cortex-M
binaries and their linker scripts.

## Files

```
Cargo.toml                  features: mldsa, attest, qemu-exit, pvh-stub
Makefile                    run / verify / image / digest / lint / clean
link/pvh-x86_64.ld          single-PT_LOAD layout, PHDRS, and three ASSERTs
src/lib.rs                  authorize(), Authorization, TrustRoot, efi_main
src/arch.rs                 Cortex-M vector table; PVH entry -> long mode -> Rust
src/attest.rs               record format, identity, signing, TRUST_STATEMENT
src/measure.rs              SHA-256 over a range; the measure/attest/root vocabulary
src/fmt.rs                  byte output without core::fmt
src/x86/uart.rs             16550, polled, bounded wait
src/x86/port.rs             in/out, the only other assembly in the crate
src/x86/image.rs            __image_start/__image_end -> a slice
src/x86/stack.rs            measured lower bound on stack used
src/x86/qemu.rs             isa-debug-exit, behind the qemu-exit feature
src/bin/pvh_stub.rs         the boot image: the ten steps, and the checks
tools/image_digest.py       host-side digest from the ELF, stdlib only
tools/check_boot.py         boot it and check the log against the host
```
