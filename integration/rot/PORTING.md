# Porting guide

What a silicon vendor or a board-support author has to implement to get
anti-rollback and an anchored root key on their part, and how to know it worked.

The short version: **four functions over your OTP controller.** Everything else
— the layout, the fail-closed comparisons, the thermometer codec, the
provisioning sequence, the boot decision — is already written and is the same on
every part.

---

## Before you start: decide three things

### 1. Where does the trust anchor live?

| | implement | `BackendClass` |
|---|---|---|
| fuses, user OTP, a flash region behind a hardware lock bit | `OtpBackend` (Path A) | `OneTimeProgrammable` |
| a secure element, TPM, or secure enclave over a bus | `SecurityCounter` + `KeyAnchors` (Path B) | `SecureElement` |
| anything the running firmware can rewrite | you have no trust anchor | `SoftwareMock` |

The third row is not a joke and it is the row most first attempts are actually
in. A "protected" flash page the application can erase, a counter in a
filesystem, an EEPROM with no lock — these are all `SoftwareMock`, and labelling
them anything else does not make a device more secure, it only makes the claim
false. `BackendClass` is carried through to `BootAuthorization::backend_class`
so a product can print it in the boot log and fail a release test on it.

### 2. Which layout profile?

| profile | slots | images | counter | bytes | note |
|---|---|---|---|---|---|
| `Layout::DEFAULT` | 2 | 4 | 32 advances | 104 | use this unless you cannot |
| `Layout::MINIMAL` | 1 | 1 | 32 advances | 56 | **one slot cannot be rotated** |
| `Layout::new(2, 2, 4)` | 2 | 2 | 128 advances | 160 | if 32 advances is not enough |

The slot count is the one that matters. A single key slot means a signing-key
compromise cannot be recovered in the field: every device provisioned that way
is stuck trusting the compromised key for the rest of its life. Two slots cost
36 bytes of OTP. If your part cannot spare 104 bytes, pick `MINIMAL` knowingly,
write down that key rotation is impossible on this product, and have somebody
senior sign that.

Pick the profile **once, before the first part is provisioned.** Byte offsets in
OTP are forever: a device provisioned with 2 slots and read with 1 is a device
reading a digest from where a counter now lives. The layout version in the OTP
header is checked on every boot so that mismatch fails closed instead of
producing nonsense, but it fails closed by refusing to boot.

### 3. Which policy flags get burned?

Burned at provisioning time, in OTP, and never removable — which is the point,
because a policy a firmware image carries is a policy the next firmware image
can change.

| flag | set it when |
|---|---|
| `POLICY_REQUIRE_SLOT_LOCK` | your part has per-slot or whole-region lock bits and the factory will use them. Catches the most common escape there is: provisioned correctly, shipped unlocked |
| `POLICY_STRICT_COUNTER` | a device refusing to boot is cheaper than a rollback window. Note that a partially burned counter then bricks the part permanently — OTP cannot be repaired |
| `POLICY_UPDATE_STRICTLY_GREATER` | only for a staging policy. **Never for a boot rule**: the installed image's counter equals the device counter, so a strictly-greater boot rule boots once |

Unset is the permissive default, which is also what an unprogrammed policy word
decodes to. Strictness is something a factory adds.

---

## Path A: a part with byte-addressable OTP

### Step 1 — write the four functions

In Rust:

```rust
use blockle_rot::{BackendClass, OtpBackend, Region, RotError};

struct MyPartOtp;   // or whatever your driver needs

impl OtpBackend for MyPartOtp {
    const CLASS: BackendClass = BackendClass::OneTimeProgrammable;

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError> { … }
    fn program(&mut self, region: Region, offset: u32, bits: &[u8]) -> Result<(), RotError> { … }
    fn is_locked(&self, region: Region) -> Result<bool, RotError> { … }
    fn lock(&mut self, region: Region) -> Result<(), RotError> { … }
    fn capacity(&self) -> u32 { 104 }   // or more
}
```

In C, the same four functions go in a `brot_otp_ops` and the device description
in a `brot_device`:

```c
static const struct brot_otp_ops boot_ops = {
    my_otp_read,
    NULL,            /* no program pointer in a bootloader: it cannot burn a fuse */
    my_otp_is_locked,
    my_otp_lock,
};

struct brot_device device = {
    .ops            = &boot_ops,
    .ctx            = &my_driver_state,
    .capacity       = 104,
    .backend_class  = BROT_CLASS_OTP,
    .slots          = 2,
    .images         = 4,
    .counter_words  = 1,
};
```

`blockle-rot-ffi/tests/abi_smoke.c` is a complete, compiling, running example of
exactly this. Everything above `main()` in that file is the part you are
writing.

### Step 2 — get the four contracts right

These are the four things ports get wrong, in the order they get them wrong.

**Polarity.** The trait is defined in *logical* terms: **erased reads as zero**,
and `program` turns `0` bits into `1` bits. If your fuses read erased as `0xFF`
and program to `0`, you must complement in both directions. Do not hand-roll
that: implement `InvertedOtp` (`read_raw`, `program_zeros`, …) and wrap it in
`InvertedPolarity`, which applies the one complement in both directions so it
cannot end up in only one.

In C there is no wrapper — complement inside your `read` and `program`, and the
first test in step 5 is what tells you whether you did it in both.

**`program` is an OR.** `cell |= bits`. A `0` bit in `bits` means "leave this
bit alone", never "set it to zero". There is no way to express the second thing
in one-time-programmable memory and a port must not invent one. If you can
detect a caller asking for a pattern that would need a programmed bit cleared,
return `Malformed`; that check is how the mock proves this library's write paths
only ever add bits, and your port's version of it will catch a layout mistake
the same way.

**Programming granularity.** If your hardware programs a word at a time and the
library hands you one byte at an odd offset, read-modify-write *within that
word* — and do not widen the write to bytes the caller did not name. The byte
next to the one you were asked about may already hold half a digest.

**Lock reporting.** On a part with no lock mechanism, return
`RotError::Unsupported` / `BROT_UNSUPPORTED`. Do **not** return "not locked" to
mean "I cannot tell": the first is a true fact a caller can act on, and
`SlotRecord::locked()` is `None` for it, which is visible all the way out at
`BootAuthorization::slot_locked()`. The second is a lie that makes
`POLICY_REQUIRE_SLOT_LOCK` silently meaningless.

Note the consequence if your part has **one lock bit for the whole user OTP**:
locking it locks the security counters too, and a device whose counter field
cannot be programmed cannot raise its rollback floor again. On such a part,
either lock at end-of-life or do not lock, and do not set
`POLICY_REQUIRE_SLOT_LOCK`. `MockOtp::erased_single_lock()` models that part so
the behaviour can be tested rather than discovered.

### Step 3 — provision, in the factory

The order matters and the library enforces most of it.

```rust
// 1. header: magic, layout version, policy flags
provision_header(&mut otp, Layout::DEFAULT, Policy::PERMISSIVE.with(POLICY_REQUIRE_SLOT_LOCK))?;

// 2. the anchor digest, computed from the key you are about to ship in flash
let record = RootKeyRecord::new(KeyKind::Hss, &root_public_key)?;
let digest = anchor_digest(0, record);

// 3. the key slot: digest first, status last (the library does this)
let mut anchors = OtpAnchorsMut::open(&mut otp, Layout::DEFAULT)?;
anchors.provision(0, &digest, KeyKind::Hss)?;

// 4. lock it. This is the step that gets skipped.
anchors.lock(0)?;

// 5. optionally set the starting counter, if the first shipped image is not 0
let mut counter = OtpCounterMut::open(&mut otp, Layout::DEFAULT, 0, policy)?;
counter.advance(first_shipped_image_counter)?;
```

In C: `brot_provision_header`, `brot_anchor_digest`, `brot_provision_slot`,
`brot_lock_slot`, `brot_counter_update`.

What the library refuses, so your station script does not have to:

* **a second provisioning of the same slot** → `AlreadyProvisioned`. OTP cannot
  be overwritten and this does not pretend otherwise. Rework a part by
  provisioning the *next* slot;
* **an all-zero or all-ones digest** → `Malformed`. That is a tool whose own key
  read failed, and it would otherwise ship a device with no anchor and no error;
* **a fuse that did not take** → `Backend`. Every provisioning operation reads
  back and compares;
* **writing the status word before the digest** → not possible; the order is
  inside `provision`, so an interrupted run leaves an untrusted slot rather than
  a trusted one over half a digest.

Verify before the part leaves the station: read the slot back with
`anchors.slot(0, &mut rng)` / `brot_slot_get` and assert
`state == Active(kind)`, `locked == Some(true)`, and the digest matches. The
smoke test does exactly this.

### Step 4 — wire the boot path

```rust
let policy  = validate_header(&otp, Layout::DEFAULT, &mut rng)?;
let anchors = OtpAnchors::open(&otp, Layout::DEFAULT)?;
let counter = OtpCounter::open(&otp, Layout::DEFAULT, image_index, policy)?;

let commitment = authorize_boot(
    &anchors, &counter, &request, policy, &mut rng,
    |anchored| /* verify the image under anchored.key() */,
    || entry_point_of(image),
)?;
let (entry, authorization) = commitment.take()?;
```

Three things to get right here, none of which the library can check for you:

1. **`request.image_counter` must come from the region the signature covers.**
   It arrives as `SignedCounter::from_signed_region(…)`, which is a claim you
   are making. If it is wrong, the attacker who supplies an old image also
   supplies the number it is judged by. `MCUBOOT.md` names the field for
   MCUboot.
2. **The signature closure must verify over the same bytes.** If it verifies a
   header and the counter came from a trailer, the two checks are about
   different objects.
3. **Do not jump inside the closure.** `on_accept` computes the authorisation;
   the jump goes after `take()` returns. The commit gate can detect a fault
   after the fact but cannot undo anything.

Build the bootloader with the **read-only** handles — `OtpCounter`, not
`OtpCounterMut`; a NULL `program` pointer in C. A bootloader that cannot burn a
fuse cannot brick a device by advancing a counter early.

### Step 5 — the confirm path, in the application

```rust
// after the image has proven itself, by whatever that means for this product
let mut counter = OtpCounterMut::open(&mut otp, Layout::DEFAULT, image_index, policy)?;
confirm_and_advance(&mut counter, &authorization, &mut rng)?;
```

This is the only irreversible operation in the whole layer, and both ways of
getting it wrong are expensive:

* **too early** — advance in the bootloader, right after the signature check,
  and a new image that boots once and then fails (a bad radio stack, a watchdog
  loop, a peripheral not populated on this board revision) has permanently
  blocked every older image including the one that worked. A brick, in the
  field, with an impeccable security posture.
* **too late, or never** — the window between installing a fix and burning the
  fuse is a window in which the fix can be rolled back.

There is no setting that is safe in both directions, so this library does not
choose: `advance` is never called from any path inside `authorize_boot`. What
"proven itself" means is yours — the radio associated, the sensor reported, the
operator pressed confirm, the first successful check-in happened. Shortening
that window is a product decision; the shortest safe one is the shortest
criterion the product can actually evaluate.

`confirm_and_advance` takes the `BootAuthorization` from boot rather than a bare
number, so an application bug cannot raise the floor to an arbitrary value. It
is idempotent at the current value, because it runs after a reboot and somebody
will run it twice.

---

## Path B: a secure element or an opaque counter

If the anchor is a chip you talk to over a bus, you do not have byte addressing
and `OtpBackend` is the wrong shape. Implement `SecurityCounter` (one method)
and `KeyAnchors` (two), plus the `…Write` halves for the factory tool. The
contracts:

* `SecurityCounter::read` must be **repeatable** — this library reads twice and
  compares, and a read with a side effect is reported as a fault. If your part
  has a read-and-increment counter, that is a different primitive and it does
  not go behind this trait.
* `advance` must be **monotone and durable**, and must refuse rather than clamp a
  backwards advance. A silently clamped advance reports success while doing
  nothing, which is the kind of thing discovered years later.
* `remaining_advances` → `None` means *unknown*, not unlimited.
* `KeyAnchors::slot` returns a `SlotRecord`: a 32-byte digest, a `SlotState`,
  and an optional lock flag. Compute the digest with `anchor_digest(slot,
  record)` — the same function the factory runs — and let the element store it
  however it likes.
* Think about the **bus**. `BackendClass::SecureElement` asserts the link is
  authenticated or accepts that an attacker with a logic probe can answer reads.
  Both are defensible positions; only one of them is usually true, and it should
  be a decision rather than an omission.

---

## Bring-up checklist

Run these in order. Each one catches a specific mistake, and the first three
catch the ones that are otherwise diagnosed as "it refuses to boot and I do not
know why".

### 1. Polarity, before anything else

On an **erased** part:

```c
uint8_t buf[16];
my_otp_read(ctx, 0, buf, sizeof buf);
/* every byte must be 0x00 */
```

If you see `0xFF`, your port is in hardware polarity and the library expects
logical polarity. Fix it now. Left unfixed, the symptom is a device that refuses
to boot with `BROT_MALFORMED` — the correct direction to fail, and an expensive
way to find a complement.

### 2. Write-once, in both directions

```c
my_otp_program(ctx, BROT_REGION_HEADER, 0, 0, (uint8_t[]){0x0F}, 1);
my_otp_read(ctx, 0, buf, 1);            /* must be 0x0F */
my_otp_program(ctx, BROT_REGION_HEADER, 0, 0, (uint8_t[]){0x10}, 1);
my_otp_read(ctx, 0, buf, 1);            /* must be 0x1F, not 0x10 */
```

A port whose `program` assigns instead of ORing passes every other test in this
list and then silently destroys a digest the first time a status word is
written next to it.

### 3. The header round-trips

`brot_provision_header` then `brot_validate_header`, on an erased part. Before
provisioning, `brot_validate_header` must return `BROT_NOT_PROVISIONED`; after,
`BROT_OK` with the policy word you burned. If you get `BROT_MALFORMED` either
way, go back to test 1.

### 4. The counter advances, is monotone, and is per image

* `brot_counter_get` on a fresh part: value 0, `remaining` = 32.
* `brot_counter_update(.., 4)`, read back: 4.
* `brot_counter_update(.., 3)`: `BROT_ROLLBACK`, and the stored value is still 4.
* `brot_counter_update(.., 33)`: `BROT_COUNTER_EXHAUSTED`.
* `brot_counter_update(image 1, .., 9)` then read image 0: still 4.

### 5. The anchor matches, and nothing else does

* provision slot 0 with `brot_anchor_digest(0, kind, key, len, …)`;
* `brot_verify_root_key` with that key: accept verdict;
* with any other key: **reject** verdict (not an error — the comparison
  happened);
* with the same digest copied into slot 1: reject, because the slot index is in
  the preimage.

### 6. The lock bit actually locks

Provision, lock, then try to program the same slot again. Your `program` must
return `BROT_LOCKED`. If it returns success, `POLICY_REQUIRE_SLOT_LOCK` is
decoration on your part.

### 7. It survives a reset

Power-cycle the board between step 4 and step 5. This is the test the software
mock cannot run and the only one that distinguishes a trust anchor from a RAM
array. If the counter reads 0 after a reset, the thing you implemented is not
OTP.

### 8. The whole decision, end to end

`brot_authorize_boot` with a signature callback that accepts:

* image counter == device counter → `BROT_OK`;
* image counter > device counter → `BROT_OK`;
* image counter < device counter → **`BROT_ROLLBACK`**;
* the right counter but a substituted key → `BROT_ANCHOR_MISMATCH`;
* the right key but a callback returning `brot_verdict_reject()` →
  `BROT_SIGNATURE_REJECTED`;
* a callback returning `brot_verdict_fault()` → `BROT_FAULT`, even when the
  counter is also wrong.

Then `brot_confirm_and_advance`, reboot, and check the version that booted a
moment ago is now `BROT_ROLLBACK`. That last line is the whole feature.

### 9. The ABI handshake, if you are calling from C

```c
if (brot_check_abi_version(BROT_ABI_VERSION) != BROT_OK) { /* stop */ }
struct brot_abi_sizes sizes;
brot_abi_sizes_get(&sizes);
/* assert sizes.device == sizeof(struct brot_device), and the rest */
```

A stale header against a newer library is otherwise invisible until a field
reads as garbage.

---

## Testing a port without hardware

`blockle_rot::mock::MockOtp` (feature `mock`, or automatically under
`cfg(test)`) is a software backend that models OTP behaviour strictly: write-once
bits, per-region lock bits, and a `FaultPlan` for stuck bits, partial burns,
inconsistent reads, and a fuse that did not take. `MockOtp::erased_without_lock`
models a part with no lock mechanism; `MockOtp::erased_single_lock` models one
with a single whole-region lock bit.

**It is not a root of trust.** It is a byte array in RAM: anything can write it,
nothing is irreversible, it does not survive a reset, and it has no glitch
resistance. Its `BackendClass` is `SoftwareMock` and that value is carried
through to `BootAuthorization::backend_class`, so a product should fail a release
test on seeing it. The full statement of what it does and does not prove is in
the "software mock" section of `README.md` and in `src/mock.rs`.

Use it to get your *logic* right — the provisioning order, the policy flags, the
confirm timing. Checklist steps 1, 2, 6 and 7 can only be run on the part.

---

## What to tell us when a port does not work

The status code (`brot_strerror()` prints it), which checklist step failed, the
part number, and whether the OTP reads erased as `0x00` or `0xFF`. Those four
things identify almost every failure in this document.
