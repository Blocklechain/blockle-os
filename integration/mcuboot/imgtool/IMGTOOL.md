# What imgtool must emit for an LMS-signed MCUboot image

This is the wire specification, written so that a tool which is not imgtool can
produce an image the patched bootloader accepts, and so that the Python change
can be reviewed against a statement of intent rather than against itself.

A working implementation of all of it is in
[`lms.py`](lms.py) (destination `scripts/imgtool/keys/lms.py`) and
[`../tools/lms_ref.py`](../tools/lms_ref.py) (destination
`scripts/imgtool/keys/lms_ref.py`), and it is what produced every image the
host harness validates. The patch in [`../patches`](../patches) contains both.

---

## 1. The TLV

| | |
|---|---|
| Name | `IMAGE_TLV_LMS` |
| Value | **`0x26`** |
| Section | unprotected TLV area |
| Length | fixed by the key's parameter set; see §3 |
| Contents | the RFC 8554 signature encoding, verbatim, no wrapper |

`0x26` is the next free value after `IMAGE_TLV_SIG_PURE` (`0x25`) in the
signature range. It is added to `TLV_VALUES` in `scripts/imgtool/image.py` and
to `allowed_unprot_tlvs[]` in `boot/bootutil/src/image_validate.c`.

imgtool packs a TLV type as `struct.pack('<BBH', value, 0, length)`, so `0x26`
is emitted as `26 00 <len_lo> <len_hi>`.

## 2. Which bytes are signed

Two arrangements, selected by `--pure`, matching how ed25519 already works:

**`--pure` (the default configuration for this signature type).** The signed
message is `header || image || protected TLVs` — byte 0 of the image up to and
including the protected TLV area, which is `ih_hdr_size + ih_img_size +
ih_protect_tlv_size` bytes. The image must also carry
`IMAGE_TLV_SIG_PURE` (`0x25`, one byte, value `1`); the bootloader requires its
presence and rejects the image without it.

**Without `--pure`.** The signed message is the image digest: the 32 bytes of
the `IMAGE_TLV_SHA256` TLV (or 48/64 for SHA-384/512 — LMS signs bytes and does
not care which digest). This is what the other MCUboot signature types do.

In both cases a hash TLV is still emitted. In the Pure configuration the
bootloader does not read it, because `image_validate.c` compiles out the
hash-TLV comparison when `MCUBOOT_SIGN_PURE` is set; it is left in place so the
image is still inspectable by `imgtool dumpinfo` and by update servers.

## 3. The key, and the length that follows from it

The public key is the **HSS public key of RFC 8554 §6.1** — 60 bytes:

```
  u32 levels (big-endian, == 1)
  u32 lms_type        \
  u32 lmots_type       |  the 56-byte LMS public key of RFC 8554 section 5.3
  byte I[16]           |
  byte T[1][32]       /
```

Everything derives from those 60 bytes:

* **what is embedded in the bootloader** — `imgtool getpub -k <key> -e lang-c`
  emits them as `lms_pub_key[]` / `lms_pub_key_len`, which is what
  `boot/zephyr/keys.c` puts in `bootutil_keys[]`. No ASN.1: the bootloader
  links no DER decoder for this signature type.
* **the `IMAGE_TLV_KEYHASH` TLV** — SHA-256 of those same 60 bytes.
  `bootutil_find_key()` already hashes `key->key` over `*key->len`, so it
  needs no change.
* **the signature length** — exactly
  `4 + 4 + (4 + n·(p+1)) + 4 + m·h`, that is a `u32 Nspk` of zero, then the
  single-tree LMS signature. There is no range of acceptable lengths; a
  signature of any other length is malformed and `image_lms.c` rejects it
  before hashing anything.

Lengths for the registered SHA-256 parameter sets, in the single-level HSS form
imgtool emits. Subtract 4 for a bare 56-byte LMS key.

| LM-OTS | `p` | H5 | H10 | H15 | H20 | H25 |
|---|---:|---:|---:|---:|---:|---:|
| `N32_W8` | 34 | 1296 | 1456 | 1616 | 1776 | 1936 |
| `N32_W4` | 67 | 2352 | 2512 | 2672 | 2832 | 2992 |
| `N32_W2` | 133 | 4464 | 4624 | 4784 | 4944 | 5104 |
| `N32_W1` | 265 | 8688 | 8848 | 9008 | 9168 | 9328 |

`CONFIG_BOOT_SIGNATURE_LMS_SIG_MAX_LEN` must be at least the cell for the key
in use. Its default is 1456 (`LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W8`).

### One encoding, not two

`get_public_bytes()` returns the 60-byte HSS form in every path, including when
the key was loaded from a bare 56-byte LMS key. That is deliberate. If the C
array held 56 bytes while the PEM held 60, the same key would produce two
different `KEYHASH` values depending on which file it was read from, and the
mismatch would surface in the field as "image rejected" rather than at build
time.

### Interchange form

For files, the PEM is the `SubjectPublicKeyInfo` of **RFC 8708**:
`id-alg-hss-lms-hashsig` (OID `1.2.840.113549.1.9.16.3.17`, DER
`06 0B 2A 86 48 86 F7 0D 01 09 10 03 11`), parameters absent, and the 60-byte
HSS public key as the `BIT STRING`. `imgtool getpub -k <key> -e pem` writes it;
`keys.load()` reads it back. The bootloader never sees this form.

`keys.load()` accepts three things, tried before the existing PEM loaders:

1. a `LMS TEST PRIVATE KEY` PEM (§5),
2. a `PUBLIC KEY` PEM whose algorithm is `id-alg-hss-lms-hashsig`,
3. a file that is exactly 56 or 60 raw bytes.

Anything else falls through untouched, so no existing key type changes
behaviour.

## 4. Commands

```sh
# Generate a test key. <height>-<Winternitz width>; see §3 for the sizes.
imgtool keygen -t lms-h10-w8 -k signing.pem

# What goes into the bootloader.
imgtool getpub -k signing.pem -e lang-c   > autogen-pubkey.c
imgtool getpub -k signing.pem -e pem      > signing-pub.pem
imgtool getpub -k signing.pem -e raw      > signing-pub.bin   # 60 bytes

# Sign.
imgtool sign --key signing.pem --pure \
    --header-size 32 --align 4 --version 1.0.0 --slot-size 0x20000 \
    --pad-header firmware.bin firmware-signed.bin
```

Registered `keygen` types: `lms-h5-w8`, `lms-h10-w8`, `lms-h15-w8`,
`lms-h20-w8`, `lms-h10-w4`.

`imgtool verify` is **not** supported for LMS and says so. Verifying with a
second Python implementation of the same algorithm would establish only that
imgtool agrees with itself; the verifier that matters is the C library the
bootloader links.

## 5. Signing is stateful, and that is the whole operational problem

LMS is a stateful scheme. Every one-time key in the tree may sign exactly once.
Sign twice with the same index and an observer can forge a third signature. A
tree of height `h` therefore holds exactly `2^h` signatures for its whole life:
1,024 at H10, which is a lot of firmware releases but not an unlimited number,
and the counter cannot be reset.

`imgtool keygen -t lms-*` prints a warning and writes the counter into the
private-key file, which `sign` rewrites after each use. That is enough for
producing test images and **not** enough for anything that ships:

* copy the file and the two copies share a counter;
* restore a backup and the counter goes backwards;
* two CI runners with the same file reuse indices immediately.

A production signer has to be the single holder of the counter and has to
refuse to issue an index twice, durably, across crashes. That is a service, not
a file. It is deliberately not in this repository.

Nothing in MCUboot signs, and `pqverify` has no signing entry point at all, so
none of this is a constraint on the bootloader — only on whoever builds the
images.

## 6. Things not implemented

* **Multi-level HSS (L > 1).** The C side verifies it —
  `pqverify_hss_verify_streaming()` handles up to 8 levels — but imgtool emits
  and parses `L == 1` only, and raises on anything else. Multi-level is what a
  large deployment wants (a short-lived bottom tree re-signed by a long-lived
  top tree), and it is the obvious next change.
* **`MCUBOOT_BUILTIN_KEY`.** No PSA key type is registered for LMS, so there is
  nothing for the builtin-key path to delegate to. `image_lms.c` `#error`s on
  it rather than failing at boot.
* **Encrypted images.** LMS has no key-agreement counterpart, so an
  `MCUBOOT_ENC_IMAGES` build needs a second key of another type. `image_lms.c`
  `#error`s on that combination too.
* **Multiple LMS keys in one bootloader.** `imgtool getpub --name-suffix` and
  the `lms_pub_key_N` symbols would work, but the CMake rule added here wires
  up a single key; the multi-key loop is reused only for
  `CONFIG_BOOT_SIGNATURE_KEY_FILE`, which LMS does not use because that option
  runs every entry through `imgtool keyinfo`'s PEM path.
