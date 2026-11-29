# Anti-rollback and root-of-trust provisioning

A correct signature verifier does not give you verified boot. Two things defeat
it, and both of them live outside the verifier.

**Rollback.** A valid *old* signed image is still a valid signature. Last
year's firmware was signed by the holder of the root key; so was the version
with the bug this year's release fixed. Without a monotonic counter, an attacker
with physical access reflashes that version and every cryptographic check passes
honestly. No amount of verifier quality closes this — the verifier is being
asked the wrong question and answering it correctly.

**Provisioning.** The root public key's integrity *is* the chain of trust, and
the moment that integrity is established is a step on a production line,
performed by a tool nobody audited, on a part that a minute earlier had nothing
in it. A key written to flash with the fuse step skipped is a key an attacker
can replace.

This directory is those two problems: a portable interface a silicon vendor can
implement for their part, the fail-closed logic that uses it, a C ABI for the
bootloaders that are written in C, and a software mock so the logic is testable
without hardware.

The verifier itself is [`crates/pqverify`](../../crates/pqverify). Nothing here
reimplements any of it.

---

## Layout of this directory

```
integration/rot/
  README.md            this file — the interface and the design
  PORTING.md           what a vendor implements, step by step, with a checklist
  MCUBOOT.md           the mapping onto MCUboot's security_cnt.h and image TLVs
  Makefile             build/test/lint entry points; `make ci` is what must pass
  blockle-rot/         the Rust crate: interface, logic, mock
  blockle-rot-ffi/     the C ABI: libblockle_rot.a + include/blockle_rot.h
```

`integration/rot` is its own cargo workspace, because the root `Cargo.toml`
lists its members explicitly and is owned elsewhere. Run `make -C
integration/rot ci` from the repository root, or `make ci` from here.

---

## The interface

Two paths, depending on what the silicon gives you.

### Path A — byte-addressable OTP

Implement one trait, five methods:

```rust
pub trait OtpBackend {
    const CLASS: BackendClass;                       // OTP, secure element, or mock

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError>;
    fn program(&mut self, region: Region, offset: u32, bits: &[u8]) -> Result<(), RotError>;
    fn is_locked(&self, region: Region) -> Result<bool, RotError>;
    fn lock(&mut self, region: Region) -> Result<(), RotError>;
    fn capacity(&self) -> u32;
}
```

and the rest follows: `OtpCounter`, `OtpAnchors`, and the writable halves are
all generic over it. In C, the same thing is a struct of four function pointers
(`brot_otp_ops`) handed over in a `brot_device`.

Three parts of that signature are load-bearing and are the parts ports get
wrong:

* **Polarity.** The trait is defined in logical terms: erased reads as `0`,
  `program` turns `0` bits into `1` bits and nothing else. Many parts read
  erased as `0xFF` and program to `0`; those must invert on the way through, and
  `InvertedPolarity` does it so nobody writes that loop twice — and so nobody
  writes it in only one direction.
* **`program` is an OR, not an assignment.** A `0` bit in `bits` means "leave
  this bit alone", never "set it to zero". One-time-programmable memory cannot
  express the second thing and a port must not invent it.
* **`region` is a parameter.** A port has to refuse a write to a locked region
  and only has an offset to go on. Mapping offsets back to regions means
  replicating the layout arithmetic in every port; instead the library says
  which region it is writing, because it knows at every call site.

### Path B — a secure element, or any counter you cannot byte-address

Implement the two higher traits directly:

```rust
pub trait SecurityCounter {               // reading the rollback floor
    const CLASS: BackendClass;
    fn read(&self, entropy: &mut dyn FaultEntropy) -> Result<CounterReading, RotError>;
}

pub trait SecurityCounterWrite: SecurityCounter {   // raising it
    fn advance(&mut self, value: u32) -> Result<(), RotError>;
}

pub trait KeyAnchors {                    // reading provisioned key anchors
    const CLASS: BackendClass;
    fn slot_count(&self) -> u32;
    fn slot(&self, index: u32, entropy: &mut dyn FaultEntropy) -> Result<SlotRecord, RotError>;
}

pub trait KeyAnchorsWrite: KeyAnchors {   // provisioning them
    fn provision(&mut self, index: u32, digest: &Digest, kind: KeyKind) -> Result<(), RotError>;
    fn revoke(&mut self, index: u32) -> Result<(), RotError>;
    fn lock(&mut self, index: u32) -> Result<(), RotError>;
}
```

### Read capability and write capability are different types

`SecurityCounter` reads; `SecurityCounterWrite` advances. A bootloader handed
only the first **cannot burn a fuse**, whatever it does, because the type it
holds has no method that does. Advancing a counter before an image has proven
itself bricks the device, so that is a property worth having in the type system
rather than in a document. `KeyAnchors`/`KeyAnchorsWrite` split the same way,
and in C the same split is "a bootloader's `brot_otp_ops` leaves the `program`
pointer NULL".

### The boot path

```rust
let policy  = validate_header(&otp, Layout::DEFAULT, &mut rng)?;
let anchors = OtpAnchors::open(&otp, Layout::DEFAULT)?;
let counter = OtpCounter::open(&otp, Layout::DEFAULT, image_index, policy)?;

let request = BootRequest {
    slot,
    image_counter: SignedCounter::from_signed_region(header_counter),
    root_key: RootKeyRecord::new(KeyKind::Hss, key_in_flash)?,
    counter_policy: CounterPolicy::BootAtLeast,
};

let commitment = authorize_boot(
    &anchors, &counter, &request, policy, &mut rng,
    |anchored| fi::verify_lms_redundant(&parse(anchored.key())?, image, sig, &mut rng)?,
    || entry_point_of(image),
)?;

let (entry, authorization) = commitment.take()?;
jump(entry);
```

and later, from the **application**, once the image has proven itself:

```rust
let mut counter = OtpCounterMut::open(&mut otp, Layout::DEFAULT, image_index, policy)?;
confirm_and_advance(&mut counter, &authorization, &mut rng)?;
```

---

## What happens inside `authorize_boot`

```
read the OTP header         fixed patterns, double read        -> Policy
read the key slot           double read, state + lock checks   -> SlotRecord
hash the flash key, compare fi::checked_bytes_eq               -> verdict A
read the security counter   double read, cross-checked         -> CounterReading
compare image vs device     checked_counter_ge                 -> verdict B
verify the signature        the caller's closure               -> verdict C
combine A, B, C             verdict::unanimous                 -> verdict D
commit on D                 fi::commit_on_accept               -> Commitment
take with D                 fi::Commitment::take               -> entry point
```

Every arrow produces **data**. There is no `if` in that column that authorises
anything, and that is the design.

### Why the rollback check is a verdict and not a `bool`

`if image_counter >= device_counter { boot() }` is one comparison and one
branch, reached a fixed number of cycles after reset, on a device the attacker
is holding. It is a strictly *easier* target than the signature branch next to
it: it comes first, it does not depend on the image contents, and the equipment
is the same equipment. A verifier hardened to `pqverify::fi`'s standard whose
rollback check is a plain `>=` has a hardened front door and an unlocked side
door.

So every decision here is a `pqverify::fi::VerifyVerdict` — two complementary
32-bit words, of which exactly two of 2<sup>64</sup> values are legal — and
they are combined by `verdict::unanimous`, not by `&&`:

| construct | failure mode it removes |
|---|---|
| `checked_counter_ge` | three independent determinations of `image >= device`: a borrow-flag form (accept-by-default), a bit-position scan that counts the positions it visited (reject-by-default), and a reference `>=` behind an optimisation barrier. Unanimity required; disagreement is a fault |
| `verdict::unanimous` | accepts only if every input is bit-for-bit the accept pair **and** the positional count of accepts equals the input length. An empty slice is a fault, not a vacuous accept |
| `verdict::assemble` | the verdict is built from two masks, so there is no `match` arm that falls through to accept. Neither condition set gives `(0, 0)`, which is a fault |
| `otp::read_twice` | every OTP field is read twice and compared through `fi::checked_bytes_eq`. Two different values from one immutable field is a fault, not a version |
| `fi::commit_on_accept` | re-checks the combined verdict before and after resolving the entry point, and `BootCommitment::take` checks a third time against a separately stored copy |

**Where this stops.** It does not make a glitch impossible. It makes a *single*
well-placed glitch produce a hard failure instead of an accept.
`pqverify::fi`'s module documentation is blunt about the same bargain and about
the one gap it does not close (a RAM glitch on a verdict the compiler owns,
which safe Rust has no volatile access to defend against). **No glitch campaign
has been run against any device.** What is tested is the logic.

### Why the counter has to be checked before the signature *result* is acted on

It is, and the ordering is a consequence of there being no early `if` rather
than of a statement about sequence: the counter verdict is computed before the
signature closure runs, and neither can authorise anything until both are
combined at the end.

There is also a cheap pre-screen, `prescreen_rollback`, which returns early on a
rollback and saves the tens of millions of instructions an LMS verification
costs (`bench/RESULTS.md` has the measured counts per target, for the verifier).
It can only ever **reject**: the image's counter is attacker-controlled until
the signature has verified, so a value it accepts means nothing yet. That is the
same point `fi::claimed_hss_leaf_index` makes about leaf indices — "reject on
it, never accept on it".

### The obligation no API can enforce

**The image's security counter must be inside the bytes the signature covers.**
If it is not, the attacker who supplies an old image also supplies the number it
is judged by, and the check protects nothing while appearing to work.

Nothing in this code can see where a `u32` came from. What it does instead is
make the claim explicit and greppable: the value arrives as `SignedCounter`,
whose only constructor is `SignedCounter::from_signed_region`. A reviewer
auditing "is the version field signed" has a finite list of call sites rather
than every integer in the bootloader. `MCUBOOT.md` names the specific field for
MCUboot, and the protected-versus-unprotected TLV distinction that decides
whether the whole mechanism works.

### Why not the LMS leaf index

`fi::claimed_hss_leaf_index` reads `q`, the one-time-key index an HSS signature
used. It is a useful cheap filter and it is not a security counter:

* `q` restarts at zero when the signing key is rotated, so a device that treats
  it as a floor refuses every image signed by the new key — or, if the floor is
  reset on rotation, accepts every old image signed by the old one;
* `q` advances per *signature*, not per *release*. Re-signing a build moves it.
  Version policy would become a function of how many times the signing service
  was used.

---

## The OTP layout, and why

The root public key's **hash** goes in OTP. The key goes in flash. At boot the
key is hashed and compared against the OTP digest.

### Why the hash and not the key

An ML-DSA-44 public key is 1312 bytes. The user-OTP regions on the parts this
project targets are measured in tens to a few hundred bytes. There is no
arrangement in which 1312 bytes of key fits a part with 64 bytes of fuses. A
SHA-256 digest is 32 bytes and fits, identically for every scheme.

The honest footnote: a bare LMS public key is 56 bytes (RFC 8554 §5.3) and an
HSS key is 60, so on a part with a 128-byte region the key *could* be stored
directly. The digest is stored anyway, for three reasons each worth more than
the 24 bytes saved:

1. One layout covers every scheme, so a product line that starts on LMS and
   adds ML-DSA on a bigger part does not get a second OTP map and a second
   provisioning procedure.
2. Two 32-byte digests plus the counters fit in 104 bytes. Two 60-byte keys plus
   the counters do not fit in 128 — which would mean one key slot, which means
   **no key rotation**, which means one compromised signing key ends a product
   line.
3. The comparison is a fixed 32 bytes regardless of scheme: one length, one code
   path.

What it does not cost: confidentiality. It is a *public* key and the requirement
on it is integrity. An attacker who reads it out of flash learns what they could
have got from the update file; an attacker who changes it has to produce a
second preimage of SHA-256. The compute cost is one SHA-256 over the key record
per boot — for a 56-byte LMS key the record is 91 bytes, which is two SHA-256
compression blocks. **That figure is arithmetic from the record's length, not a
measurement; no boot-time or code-size number for this layer has been measured,
and none is quoted.**

### The map

Default profile: 2 key slots, 4 images, one 32-bit counter word per image. All
multi-byte integers are big-endian, matching RFC 8554 so there is one byte order
in the project.

```
offset  size  field
------  ----  ---------------------------------------------------------------
0x00       4  magic            0x42526F54, "BRoT"
0x04       4  layout version   1
0x08       4  policy flags
0x0C       4  reserved         must read as zero
0x10       4  security counter, image 0   (thermometer-coded, 32 bits)
0x14       4  security counter, image 1
0x18       4  security counter, image 2
0x1C       4  security counter, image 3
0x20      32  key slot 0 digest
0x40       4  key slot 0 status
0x44      32  key slot 1 digest
0x64       4  key slot 1 status
------  ----  ---------------------------------------------------------------
0x68 = 104 bytes total
```

A minimal profile — 1 slot, 1 image — is 56 bytes, for a part whose OTP will not
hold 104. Note what it gives up: **a single slot cannot be rotated**, so a
signing-key compromise on a fleet provisioned that way is unrecoverable in the
field. That is a product decision and should be made by someone who knows they
are making it.

The offsets are computed by `Layout`, available `const` in Rust and from
`brot_layout()` in C, so a factory tool and a bootloader cannot disagree about
them.

### Why each field is there

**Magic.** Distinguishes an unprovisioned part from a provisioned one. Without
it, an all-zero region is "counter 0, empty slot" and a device would proceed to a
signature check against a zero digest. Four printable ASCII bytes rather than a
random constant, so a technician dumping the region sees what it is.

**Layout version.** Read, checked, refused if it is not the one this build
implements. A device provisioned under a different layout must fail closed, not
guess; the alternative is reading a digest from where a counter now lives.

**Reserved, must be zero.** The stuck-at-ones detector. An all-ones region is a
stuck bus, an unpowered OTP controller, or a port with the polarity inverted;
without this word, all-ones is a fully-burned counter and a digest of `0xFF…FF`,
and the failure mode is "every update is refused forever" with no diagnostic.
Costs four bytes and one comparison.

**Policy flags, in OTP rather than in firmware.** A policy a firmware image
carries is a policy the next firmware image can change — and the next firmware
image is the thing being authorised. Every flag is defined so that *set* is the
stricter meaning, because OTP bits only go from 0 to 1: an unprogrammed policy
word is the permissive default a part arrives in, and strictness is something a
factory adds and nothing removes. An unknown flag is `Malformed`, not ignored;
forward compatibility in a trust anchor is a downgrade path.

**Counters before key slots.** Byte offsets in OTP are forever. Putting the
fixed-size, every-device fields at the bottom means a product that needs a third
key slot extends the region upward without moving anything an already-provisioned
part has burned in. A layout that grows from the middle cannot be extended.

**Four images.** One counter per independently signed image, which is how
MCUboot counts them (`boot_nv_security_counter_get()` takes an `image_index`). A
single-image product wastes 12 bytes; four is where the waste is cheaper than
maintaining two layouts.

### The counter encoding: thermometer, not binary

A binary counter in fuses can count to one:

```
value  binary   programmable from the previous value?
0      0000     —
1      0001     yes: set bit 0
2      0010     NO:  requires clearing bit 0
```

Every carry needs a bit cleared. So the value is the number of programmed bits,
filled from the low bit upward — every increment sets one more bit and clears
none. The cost is one bit of OTP per countable event: 32 bits counts to 32. That
is why fuse-based monotonic counters in real parts have small maximum counts.

Thirty-two advances is roughly one and a half per year over a twenty-year
product life, and a security counter advances per *security-relevant release*,
not per release. A product that needs more builds a `Layout` with
`counter_words: 4` for 12 more bytes per image and 128 advances. A device that
runs out still boots and still refuses rollbacks; it can no longer raise the
floor, `advance` reports `CounterExhausted`, and `remaining_advances()` exists so
that is seen coming rather than discovered.

**The damaged-field decision.** A power failure mid-burn can leave a pattern
that is not a clean prefix, such as `0010_1111`. That has no single correct
reading, and the choice is the security content of the encoding:

| reading | value of `0010_1111` | if wrong |
|---|---|---|
| population count | 5 | the device accepts version 5 again — **a rollback window** |
| highest set bit + 1 | 6 | the device may refuse a legitimate version 5 — **an availability problem** |

The default is the second. A rollback window is an attacker's goal; a refused
downgrade is a support call, and when a device with no operator present has to
choose, it should choose the support call. The anomaly is reported rather than
smoothed over (`CounterReading::anomaly`), `advance` refuses to add bits to a
damaged field, and `POLICY_STRICT_COUNTER` is available for a product that would
rather the device stop — noting that OTP cannot be repaired, so a strict device
with a damaged counter is scrap unless the advance can be completed.

### The key slot: digest plus a 4-byte status word

The digest's preimage is not the key bytes:

```
"BlockleOS/rot/root-key/v1" || slot(u32 BE) || kind(u8) || 0x00 || key_len(u32 BE) || key
```

| field | substitution it stops |
|---|---|
| domain tag | a SHA-256 digest computed elsewhere in this system (an image hash, a measurement, an attestation record) can never equal a key anchor |
| slot index | a digest copied into another slot does not match. Without it, a revoked key's digest re-presented as the other slot verifies |
| kind | the same bytes parsed as LMS and as the first 56 bytes of an ML-DSA key are two different public keys. The anchor commits to how the key will be interpreted |
| length prefix | makes the encoding injective. Concatenation alone is not |

The status word, in OTP-native terms where bits only go 0 → 1:

```
[31:24] = 0xC3   fixed tag        [23:16] = key kind
[15:8]  = 0x00 unrevoked / 0x5A revoked    [7:0] = 0xA5 fixed tag
```

All thirty-two bits zero is `Empty` — the state a part arrives in, and
distinguished from `Malformed` so a factory tool can tell "provision me" from
"scrap me". The two fixed four-of-eight-bit tags mean all-zeros and all-ones are
both invalid and so is any single bit flip. Revocation is a separate byte going
from `0x00` to `0x5A`, which only sets bits — so revocation is expressible, and
irreversible, which is what revocation should be.

A digest of all zeros or all ones is rejected as a sentinel regardless of status.
Finding a key that hashes to either would be a second-preimage break, so this is
not what stands between an attacker and the anchor; it stops an *unprovisioned
or broken* device from reaching the comparison at all, so that "the digest
matched" cannot be satisfied by a region holding no digest.

### Provisioning order, and the failures it is shaped around

The chain of trust is usually lost in the factory, not in the cryptography. The
states a device has to be able to distinguish:

| state | how it arises | what happens |
|---|---|---|
| key in flash, OTP step skipped | a tool bug, a missing line in a station script | `NotProvisioned` — the header magic is absent |
| digest programmed, lock bit not | the lock step skipped | `POLICY_REQUIRE_SLOT_LOCK` makes it `Locked` and refuses to boot |
| right key, wrong slot index | a tool configured for another product | the slot is in the preimage, so the digest does not match |
| part re-provisioned during rework | a second key silently coexisting with the first | `AlreadyProvisioned` — OTP cannot be overwritten and this does not pretend otherwise |
| programming interrupted | power loss on the bench | digest first, status last, so the part is left untrusted rather than trusted-over-a-partial-digest |
| a fuse that did not take | marginal programming current | read-back after program; `Backend` if it did not |
| tool handed a zeroed buffer | its own key read failed | sentinel digest refused |

---

## The software mock

`blockle_rot::mock::MockOtp` makes every path here testable on a host, and the
C smoke test's `fake_otp` is the same idea in forty lines of C.

### It is not a root of trust

* **Anything can write it.** The bytes are in normal memory, in the same address
  space as the code they are supposed to constrain. A buffer overflow, a stray
  DMA descriptor, a debugger, or one line of `unsafe` reaches them.
  One-time-programmable memory is not a convention about who writes; it is a
  physical property of a fuse, and this has none.
* **Nothing is irreversible.** `program` refuses to clear a bit because the
  *model* refuses, and a model is a few lines of Rust. Dropping the struct resets
  every counter and every anchor.
* **It does not survive a reset**, which is the only event that matters — a
  reboot is when an attacker reflashes an old image.
* **No glitch resistance of any kind.** No redundant storage, no parity, no
  sense-amplifier margin, no tamper detection. The mitigations above it still
  run, and testing that they behave correctly is the point of the mock, but a
  single fault landing on the mock's array changes the trust anchor.
* **A device booting against it has no verified boot**, however green the test
  suite is.

Its `CLASS` is `BackendClass::SoftwareMock`, which propagates into
`BootAuthorization::backend_class` and into
`brot_boot_authorization.backend_class` — so a product can print it in the boot
log and fail a release test on it. `SoftwareMock` is `0` in the C enum, so a
zeroed `brot_device` reports the conservative value rather than claiming a trust
anchor nobody asserted. The test suite asserts the label, so relabelling the
mock to make an integration test look better breaks the build.

### What it does prove

It models the OTP behaviour the logic above it has to be correct about, strictly
enough to catch real bugs:

* **write-once bits** — `program` is an OR, and a pattern that would clear a
  programmed bit is `Malformed` rather than a silent success. That is what
  proves this layer's write paths only ever add bits, a property easy to assert
  in a comment and easy to break with one `=` instead of `|=`;
* **lock bits**, per region, irreversible within the mock's lifetime, including
  the single-lock-bit part (`erased_single_lock`) and the part with no lock
  mechanism at all (`erased_without_lock`);
* **partial burns**, so the thermometer decoder's damaged-field paths run
  against patterns a power failure produces rather than hand-written constants;
* **inconsistent reads**, so the double-read cross-check is tested by something
  that really does return two different values;
* **stuck bits**, high and low, so the sentinel and reserved-word handling is
  reachable;
* **a fuse that did not take**, so the read-back-after-program step is tested.

That is a test of this layer's logic. It is **not** evidence about any device.

---

## What has and has not been measured

| | |
|---|---|
| tests passing | 70 unit tests + 3 public-API integration tests (`cargo test -p blockle-rot --features mock`), and 151 assertions in the C ABI smoke test (`make test-c`) |
| targets built | `thumbv6m-none-eabi`, `thumbv7em-none-eabihf`, `x86_64-unknown-none`, plus the host |
| lints | `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`, `unreachable`, `todo`, `unimplemented`, `as_conversions` denied; `forbid(unsafe_code)` in `blockle-rot` |
| header | generated by cbindgen, checked in, and `make header-check` fails if it has drifted |
| code size | **not measured.** The bench harness in the root workspace measures `pqverify`; it has not been extended to this layer, so there is no figure and none is quoted |
| stack use | **not measured**, same reason |
| boot-time cost | **not measured.** One SHA-256 over a 91-byte record is two compression blocks, which is arithmetic from the record length and is labelled as such wherever it appears |
| glitch resistance | **not measured on silicon.** No fault-injection campaign has been run against any device. The fault paths are reachable from the mock and asserted; that is a claim about this code |
| boots on somebody else's board | **not yet.** Nothing here has been run on hardware. The C ABI is exercised from C against a software port; a silicon port is the next step and `PORTING.md` is what it needs |

---

## Where the signing half is

Not here. This repository is the verify half. The signing service — which for a
stateful scheme like LMS owns durable, monotonic one-time-key state and belongs
behind an HSM — is self-hosted and separate.

---

## Licence

MIT OR Apache-2.0, same as the rest of the workspace.
