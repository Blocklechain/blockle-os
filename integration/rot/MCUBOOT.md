# Integrating with MCUboot

Phase 2's goal is distribution, achieved by **not writing a bootloader**.
MCUboot is already shipped by Zephyr, Nordic, NXP and Espressif; Zephyr alone
supports hundreds of boards. A post-quantum signature type and a counter
interface that land there reach more silicon than a competing bootloader would
in five years. So the success metric is "signed firmware boots on somebody
else's board", and this file is the map from this library onto the bootloader
that board already runs.

---

## A note on how to read this file

MCUboot is a moving upstream. Function signatures, option names and especially
**numeric TLV values** differ between releases and between vendor forks.

Everything below is written at the level of **symbol names and semantics**,
which are stable enough to design against. Wherever a number matters, this file
says to take it from the tree you are integrating with rather than quoting one —
because a TLV number copied from a document into a signing tool and found to be
wrong six months later is exactly the class of mistake this project exists to
avoid. **Confirm every name and value against the headers in your MCUboot
checkout before you write code against it.** If a name below has moved, the
semantics it describes are what to look for.

---

## The good news: MCUboot already has both hooks

This library is not asking MCUboot to grow a new concept. Both halves already
have a defined shape there, and this is a port of the backend rather than a
patch to the bootloader's logic.

### 1. The security counter is already an interface

MCUboot's hardware rollback protection is enabled by an option whose name is
`MCUBOOT_HW_ROLLBACK_PROT` (`CONFIG_MCUBOOT_HW_DOWNGRADE_PREVENTION` or similar
in a Zephyr Kconfig — check your tree), and it is defined in terms of a
platform-provided interface declared in

```
boot/bootutil/include/bootutil/security_cnt.h
```

with three functions, roughly:

```c
fih_ret boot_nv_security_counter_init(void);
fih_ret boot_nv_security_counter_get(uint32_t image_index, fih_int *security_cnt);
int     boot_nv_security_counter_update(uint32_t image_index, uint32_t img_security_cnt);
```

The return and out-parameter types have changed across releases — older trees
use plain `int`/`uint32_t *` — so read the header. **A platform is expected to
implement these.** That is the entire integration surface for anti-rollback, and
it maps one-to-one:

| MCUboot | this library (C ABI) | this library (Rust) |
|---|---|---|
| `boot_nv_security_counter_init` | nothing needed; `brot_check_abi_version` + `brot_validate_header` | `validate_header` |
| `boot_nv_security_counter_get` | `brot_counter_get` | `SecurityCounter::read` via `read_checked` |
| `boot_nv_security_counter_update` | `brot_counter_update` | `SecurityCounterWrite::advance` |

A platform port is then a thin file: implement the three MCUboot functions by
calling the three `brot_` ones, and implement `brot_otp_ops` over the part's
fuse controller. `PORTING.md` is the guide for the second half;
`blockle-rot-ffi/tests/abi_smoke.c` is a working example of it.

### 2. `fih_int` and the verdict encoding want the same thing

MCUboot's fault-injection hardening (`fih_int`, `fih_ret`, `FIH_SUCCESS`,
`FIH_CALL`) exists for the same reason `pqverify::fi::VerifyVerdict` does: a
boot decision that is one bit is one glitch away from being the other decision.
That makes the integration easier than it looks — upstream already accepts the
premise, and `boot_nv_security_counter_get` already returns a hardened type on
recent trees.

Two things follow:

* `brot_counter_get` writes a `brot_counter_reading` and returns a status, so a
  platform shim converts to `fih_int` at the boundary. That conversion is a
  narrowing — a `brot_verdict` carries a third state (`fault`) that an
  `fih_int` success/failure pair does not — so the shim should map
  `BROT_FAULT` to failure and **log it distinctly**, because "the OTP read path
  disagreed with itself" and "the image is old" want different responses from an
  operator.
* If you are integrating `brot_authorize_boot` rather than only the counter,
  keep the decision in `brot_verdict` form for as long as possible and convert
  once, at the call site that actually branches.

### 3. The key hash in hardware is already a supported mode

MCUboot has an option — `MCUBOOT_HW_KEY` — under which the bootloader does
**not** carry public keys compiled in (`bootutil_keys[]` in `keys.c`). Instead
the image carries its public key in a TLV (`IMAGE_TLV_PUBKEY`) and the
bootloader checks that key's **hash** against one retrieved from the platform,
via a function whose name is `boot_retrieve_public_key_hash` (declared
around `boot/bootutil/include/bootutil/sign_key.h`), roughly:

```c
int boot_retrieve_public_key_hash(uint8_t image_index,
                                  uint8_t *public_key_hash,
                                  size_t *key_hash_size);
```

That is the same design as this library's: **hash in hardware, key outside it.**
So a platform port can implement `boot_retrieve_public_key_hash` from the OTP
key slot:

```c
struct brot_slot_info slot;
int rc = brot_slot_get(&device, slot_index, entropy, entropy_ctx, &slot);
if (rc != BROT_OK)                  return -1;
if (slot.state != BROT_SLOT_ACTIVE) return -1;   /* empty, revoked, malformed */
memcpy(public_key_hash, slot.digest, 32);
*key_hash_size = 32;
```

**One difference that matters.** MCUboot's `MCUBOOT_HW_KEY` compares a hash of
the raw key bytes (typically SHA-256 of the DER/raw public key). This library's
anchor digest is *domain-separated and bound to the slot index, the scheme and
the key length* — see the preimage in `README.md`. Those are different values,
and the choice is between:

* **use `brot_anchor_digest` on both sides** — the factory tool and
  `boot_retrieve_public_key_hash` both go through this library, and MCUboot
  compares whatever the platform hands it against its own hash of the key TLV.
  This only works if MCUboot's own hashing of the key matches, which it will not
  — so this path needs the comparison to happen on *our* side
  (`brot_verify_root_key`) and the platform hook to be used only for slot state,
  **or**
* **store a plain SHA-256 of the key bytes in the slot digest** — MCUboot's
  comparison then works unmodified, at the cost of the slot/scheme binding. A
  device with one key slot and one scheme loses little; a device with two slots
  loses the property that a digest copied between slots does not verify.

The first is the stronger design and the second is the smaller patch. **Decide
this before provisioning the first part**, because the digest in OTP cannot be
changed afterwards. This library does not pick for you: `brot_anchor_digest`
gives the bound digest, and a factory tool that wants the plain one can hash the
key itself and pass the result to `brot_provision_slot`, which does not care
where the 32 bytes came from beyond refusing the all-zero and all-ones
sentinels.

---

## The part that decides whether any of this works: which TLV area

MCUboot image TLVs live in two areas, and the distinction is the single most
important thing in this document.

| area | covered by the signature? |
|---|---|
| **protected** TLVs (sized by `ih_protect_tlv_size` in the image header) | **yes** — they are included in the image hash the signature is over |
| unprotected TLVs (the signature itself, and anything after) | no |

**The security counter TLV must be in the protected area.** Upstream puts it
there, for exactly this reason: a version number outside the signed bytes is a
version number the attacker who supplied the old image also supplied, and the
rollback check then protects nothing while appearing to work.

When you read the counter out of an image to pass to `brot_check_rollback` or
`brot_authorize_boot`, read it from the protected area. In Rust the value is
wrapped as `SignedCounter::from_signed_region(…)`, which is a greppable claim
rather than an enforced property — nothing in this library can see where a
`u32` came from, so this paragraph and that function name are the whole of the
enforcement. Audit it once, deliberately.

The TLV's symbolic name upstream is `IMAGE_TLV_SEC_CNT`, declared with the rest
in `boot/bootutil/include/bootutil/image.h`. **Take its numeric value from that
header in your tree**; this file deliberately does not quote one.

---

## What upstream does not have yet

A hash-based post-quantum signature type. MCUboot's `IMAGE_TLV_*` registry
covers RSA, ECDSA and Ed25519 signature types; as far as this project is aware
there is no allocated TLV type for LMS/HSS (RFC 8554, NIST SP 800-208) in
upstream today, and this project cannot allocate one — that is an upstream
conversation, and the right outcome is a merged type rather than a number
invented here.

Until then, a vendor integrating this carries a local TLV number in their fork,
and the signing tool and the bootloader agree on it out of band. That works and
it does not scale, which is why getting a type merged upstream is the actual
Phase 2 deliverable and this library is the part that can be built while that
conversation happens.

Note that **the anti-rollback half does not wait for it.** `security_cnt.h` is
scheme-agnostic: a platform can implement hardware rollback protection from this
library today, on a stock MCUboot, signing with RSA or ECDSA, and get the
counter, the OTP layout, the provisioning sequence and the fail-closed
comparison with no upstream change at all. The post-quantum signature is a
separate, later swap of one TLV type.

---

## A platform port, in outline

Four files, none of them large.

```
my_platform/
  otp_driver.c        the part's fuse controller: read, program, lock bits
  brot_port.c         brot_otp_ops over otp_driver, plus the brot_device
  security_cnt.c      MCUboot's three functions, calling brot_counter_*
  sign_key.c          boot_retrieve_public_key_hash, calling brot_slot_get
```

plus a line in the build to link `libblockle_rot.a` and `libpqverify.a`.

`security_cnt.c`, in full, modulo your tree's exact types:

```c
#include "bootutil/security_cnt.h"
#include "blockle_rot.h"
#include "brot_port.h"   /* exports brot_device *brot_platform_device(void) */

fih_ret boot_nv_security_counter_init(void)
{
    uint32_t policy;

    if (brot_check_abi_version(BROT_ABI_VERSION) != BROT_OK) {
        FIH_RET(FIH_FAILURE);
    }
    /* Checks the magic, the layout version, the reserved word and the policy
     * flags. An unprovisioned part is BROT_NOT_PROVISIONED; a stuck read path
     * is BROT_MALFORMED. Both must stop the boot. */
    if (brot_validate_header(brot_platform_device(), NULL, NULL, &policy) != BROT_OK) {
        FIH_RET(FIH_FAILURE);
    }
    brot_platform_set_policy(policy);
    FIH_RET(FIH_SUCCESS);
}

fih_ret boot_nv_security_counter_get(uint32_t image_index, fih_int *security_cnt)
{
    struct brot_counter_reading reading;
    int rc = brot_counter_get(brot_platform_device(), image_index,
                              brot_platform_policy(), NULL, NULL, &reading);
    if (rc != BROT_OK) {
        /* Log rc. BROT_FAULT in particular is a hardware or attack report and
         * not a firmware-version report, and it should not be filed as one. */
        FIH_RET(FIH_FAILURE);
    }
    if (reading.anomaly) {
        /* The stored thermometer field is damaged — a power failure during an
         * advance. The value is the conservative rounded-up reading and is safe
         * to compare against; flag the device. */
    }
    *security_cnt = fih_int_encode(reading.value);
    FIH_RET(FIH_SUCCESS);
}

int boot_nv_security_counter_update(uint32_t image_index, uint32_t img_security_cnt)
{
    /* MCUboot calls this from its confirm/permanent path, not from the
     * verification path — which is the right place. See PORTING.md on why
     * advancing early bricks devices. */
    return brot_counter_update(brot_platform_device(), image_index,
                               brot_platform_policy(), img_security_cnt)
           == BROT_OK ? 0 : -1;
}
```

`brot_port.c` is the four functions from `PORTING.md` step 1 plus a static
`brot_device`. Build the bootloader's copy with the `program` pointer **NULL**
if your tree calls `boot_nv_security_counter_update` from a separate image; keep
it non-NULL only in the build that actually confirms.

---

## Three integration shapes

### Shape 1 — counter only (smallest patch, works on stock MCUboot)

Implement `security_cnt.h`. MCUboot keeps doing its own signature verification
and its own key handling; this library supplies the counter, the OTP layout and
the fail-closed comparison. No upstream change, no TLV allocation, no new
crypto.

What you get: hardware rollback protection with a thermometer-coded fuse
counter, a documented layout, a provisioning sequence that refuses the common
factory escapes, double-read cross-checking, and a comparison built so a single
glitch on it is a hard failure rather than an accept.

What you do not get: the post-quantum signature, or the anchored root key.

### Shape 2 — counter plus anchored key

Also implement `boot_retrieve_public_key_hash` from `brot_slot_get`, having made
the digest decision in the `MCUBOOT_HW_KEY` section above. Now the root key is
in flash with its hash in fuses, slots can be revoked, and
`POLICY_REQUIRE_SLOT_LOCK` catches a part shipped unlocked.

### Shape 3 — the whole decision through `brot_authorize_boot`

Only if you are forking anyway. `brot_authorize_boot` combines the anchor
verdict, the rollback verdict and your signature verdict into one, with no
accept fall-through and a commit gate that re-checks three times. It is the
strongest form and the largest patch, because MCUboot's own `boot_validate_slot`
already owns that sequence.

Start at shape 1. It is the one that needs no permission from anybody.

---

## Status

Nothing in this file has been run against a real MCUboot tree or on hardware.
The C ABI it describes is exercised from C against a software port
(`make -C integration/rot test-c`), and the Rust side is covered by the test
suite, but **"boots on somebody else's board" has not happened yet** and no
claim is made that it has. The next step is shape 1 on one real part, and that
step is why `PORTING.md`'s checklist is written the way it is.
