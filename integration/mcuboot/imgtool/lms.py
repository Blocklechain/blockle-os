"""
LMS / HSS key management for imgtool (RFC 8554, NIST SP 800-208).

SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Alienbeing LLC

Destination: scripts/imgtool/keys/lms.py

THE PUBLIC KEY ENCODING
-----------------------
One encoding, everywhere: the HSS public key of RFC 8554 section 6.1, which is
a big-endian uint32 level count followed by a 56-byte LMS public key, so 60
bytes. `get_public_bytes()` returns exactly those 60 bytes, which means

  * the KEYHASH TLV is the SHA-256 of them,
  * `getpub` embeds them in the bootloader verbatim, and
  * a PEM round trip changes nothing.

That last point is the reason there is only one encoding. If the C array held a
bare 56-byte LMS key while the PEM held the 60-byte HSS form, every key that
went through a PEM would get a different key hash from the same key read
directly, and the failure would show up as "image rejected" long after the
build.

For interchange, the PEM is the SubjectPublicKeyInfo of RFC 8708: the
id-alg-hss-lms-hashsig algorithm identifier, no parameters, and the HSS public
key as the BIT STRING. The bootloader never sees that form -- it links no
ASN.1 decoder for this signature type -- so the DER here is for other tools.

THE PRIVATE KEY
---------------
imgtool can generate and use an LMS private key, and the file format for it is
local to this module and documented as test-only. LMS is stateful: each
one-time key in the tree signs exactly once, and a second use of one leaks
enough to forge. A file on a build machine cannot enforce that -- copy the file
and you have two signers sharing a counter -- so this is for producing test
images, and production signing belongs to a service that owns the counter.

`keygen` therefore prints a warning, and the private-key PEM is labelled.
"""

from __future__ import annotations

import base64
import struct
import textwrap

import click

from . import lms_ref
from .general import KeyClass, override

# RFC 8708 section 2: id-alg-hss-lms-hashsig, OBJECT IDENTIFIER
# 1.2.840.113549.1.9.16.3.17, DER-encoded.
_HSS_LMS_OID_DER = bytes.fromhex("060b2a864886f70d0109100311")

_PRIVATE_PEM_LABEL = "LMS TEST PRIVATE KEY"


class LMSUsageError(Exception):
    pass


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _pem(label: str, der: bytes) -> bytes:
    b64 = base64.b64encode(der).decode("ascii")
    body = "\n".join(textwrap.wrap(b64, 64))
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode()


def _unpem(label: str, raw: bytes) -> bytes | None:
    begin = f"-----BEGIN {label}-----".encode()
    end = f"-----END {label}-----".encode()
    if begin not in raw or end not in raw:
        return None
    body = raw.split(begin, 1)[1].split(end, 1)[0]
    return base64.b64decode(b"".join(body.split()))


def _spki(hss_public: bytes) -> bytes:
    """RFC 8708 SubjectPublicKeyInfo around an HSS public key."""
    alg = _der(0x30, _HSS_LMS_OID_DER)
    bitstring = _der(0x03, b"\x00" + hss_public)
    return _der(0x30, alg + bitstring)


def _parse_spki(der: bytes) -> bytes:
    """Return the HSS public key inside an RFC 8708 SPKI, or raise."""
    def read_tlv(buf, off):
        tag = buf[off]
        off += 1
        first = buf[off]
        off += 1
        if first < 0x80:
            length = first
        else:
            n = first & 0x7F
            length = int.from_bytes(buf[off:off + n], "big")
            off += n
        return tag, buf[off:off + length], off + length

    tag, seq, end = read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise LMSUsageError("not a SubjectPublicKeyInfo")
    tag, alg, off = read_tlv(seq, 0)
    if tag != 0x30:
        raise LMSUsageError("missing AlgorithmIdentifier")
    if alg != _HSS_LMS_OID_DER:
        raise LMSUsageError(
            "algorithm is not id-alg-hss-lms-hashsig (RFC 8708); "
            "parameters must be absent"
        )
    tag, bits, off = read_tlv(seq, off)
    if tag != 0x03 or not bits or bits[0] != 0:
        raise LMSUsageError("subjectPublicKey is not a whole-octet BIT STRING")
    return bits[1:]


class LMSPublic(KeyClass):
    """An HSS public key: 60 bytes, RFC 8554 section 6.1."""

    def __init__(self, hss_public: bytes):
        if len(hss_public) == lms_ref.LMS_PUBLIC_KEY_LEN:
            # A bare LMS key is accepted on input and normalised to the
            # single-level HSS form, which is the one encoding this module
            # uses. See the note at the top of the file.
            hss_public = struct.pack(">I", 1) + hss_public
        if len(hss_public) != lms_ref.HSS_PUBLIC_KEY_LEN:
            raise LMSUsageError(
                f"public key is {len(hss_public)} bytes; expected "
                f"{lms_ref.LMS_PUBLIC_KEY_LEN} (LMS) or "
                f"{lms_ref.HSS_PUBLIC_KEY_LEN} (HSS)"
            )
        (levels,) = struct.unpack_from(">I", hss_public, 0)
        if levels != 1:
            raise LMSUsageError(
                f"HSS L={levels}: imgtool handles single-level keys only"
            )
        self.hss_public = hss_public

    # -- identity --------------------------------------------------------

    def shortname(self):
        return "lms"

    def sig_type(self):
        return "LMS"

    def sig_tlv(self):
        return "LMS"

    def describe(self):
        return lms_ref.describe_public_key(self.hss_public)

    def sig_len(self):
        """Exact signature length: u32 Nspk == 0, then the LMS signature."""
        lms_type, lmots_type = struct.unpack_from(">II", self.hss_public, 4)
        return 4 + lms_ref.signature_len(lms_type, lmots_type)

    # -- encodings -------------------------------------------------------

    def get_public_bytes(self):
        return self.hss_public

    def get_public_pem(self):
        return _pem("PUBLIC KEY", _spki(self.hss_public))

    def export_public(self, path):
        with open(path, "wb") as f:
            f.write(self.get_public_pem())

    def _unsupported(self, name):
        raise LMSUsageError(f"Operation {name} requires a private key")

    def get_private_bytes(self, minimal, format):
        self._unsupported("get_private_bytes")

    def export_private(self, path, passwd=None):
        self._unsupported("export_private")

    def verify_digest(self, signature, digest):
        # click.UsageError rather than LMSUsageError: this is a "you asked for
        # something that does not exist" answer to the user, and it should come
        # out as one line, not as a traceback.
        raise click.UsageError(
            "imgtool does not verify LMS signatures. The verifier is the C "
            "library the bootloader links (pqverify); a second Python "
            "implementation of the same algorithm would only establish that "
            "imgtool agrees with itself. To check a signed image, run it "
            "through the bootloader's own validation."
        )


class LMS(LMSPublic):
    """An LMS private key. Test use only -- see the module docstring."""

    #: Set by load_lms() to the file the key came from, so that consuming a
    #: one-time key is written back rather than lost when imgtool exits.
    _path: str = ""

    def __init__(self, private: lms_ref.LmsPrivateKey):
        self.private = private
        super().__init__(private.hss_public_key())

    @staticmethod
    def generate(lms_type: int = 5, lmots_type: int = 4) -> "LMS":
        return LMS(lms_ref.LmsPrivateKey.generate(lms_type, lmots_type))

    def export_private(self, path, passwd=None):
        """Write the private key, and the counter, to `path`.

        `passwd` is accepted and ignored: pretending to protect a file that
        must not be copied in the first place would be worse than saying so.
        """
        if passwd is not None:
            raise LMSUsageError(
                "password protection is not implemented for LMS test keys; "
                "an LMS private key must not be carried around at all"
            )
        with open(path, "wb") as f:
            f.write(_pem(_PRIVATE_PEM_LABEL, self.private.to_bytes()))

    def get_private_bytes(self, minimal, format):
        raise LMSUsageError("LMS private keys are not an encryption key type")

    @override
    def sign_digest(self, digest: bytes) -> bytes:
        """Sign `digest` -- or, with --pure, the whole image payload.

        imgtool calls this with the image digest by default and with the image
        itself when a Pure signature was asked for. Either way LMS signs the
        bytes it is given, so there is nothing to branch on here.

        Consumes one one-time key. Re-running `imgtool sign` with the same
        private-key file advances the counter in the file; running it with a
        stale copy of that file does not, which is the failure this scheme
        does not forgive.
        """
        sig = self.private.hss_sign(digest)
        if self._path:
            # Persist the advanced counter immediately. A signer that forgets
            # to do this hands out the same one-time key on the next run.
            with open(self._path, "wb") as f:
                f.write(_pem(_PRIVATE_PEM_LABEL, self.private.to_bytes()))
        return sig


def load_lms(path: str, raw: bytes):
    """Recognise the three LMS key forms, or return None.

    Called by keys.load() before it tries the PEM key loaders, because two of
    these are not PEM private/public keys that `cryptography` can parse.
    """
    priv = _unpem(_PRIVATE_PEM_LABEL, raw)
    if priv is not None:
        key = LMS(lms_ref.LmsPrivateKey.from_bytes(priv))
        key._path = path
        return key

    if raw.lstrip().startswith(b"-----BEGIN PUBLIC KEY-----"):
        der = _unpem("PUBLIC KEY", raw)
        if der is not None:
            try:
                return LMSPublic(_parse_spki(der))
            except LMSUsageError:
                # Some other kind of public key; let the normal loaders have it.
                return None

    if len(raw) in (lms_ref.LMS_PUBLIC_KEY_LEN, lms_ref.HSS_PUBLIC_KEY_LEN):
        try:
            return LMSPublic(raw)
        except LMSUsageError:
            return None

    return None


def keygen_warning() -> str:
    return (
        "WARNING: this writes an LMS private key, including its one-time-key "
        "counter, to a plain file. LMS is a stateful signature scheme: signing "
        "twice with the same one-time key lets an observer forge. A file can "
        "be copied, and two copies share a counter, so keys made this way are "
        "for test images only."
    )


__all__ = [
    "LMS",
    "LMSPublic",
    "LMSUsageError",
    "keygen_warning",
    "load_lms",
]
