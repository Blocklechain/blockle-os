"""Reference LMS / HSS key generation and signing, RFC 8554.

SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Alienbeing LLC

WHAT THIS IS FOR
----------------
Producing signed test images, and nothing else. It exists so that the MCUboot
LMS verification path can be exercised end to end on a workstation: generate a
key, sign an image, hand the image to the patched `bootutil_img_validate()`,
and check that it boots.

WHAT THIS IS NOT FOR
--------------------
Signing anything that ships.

LMS is a *stateful* scheme. Each one-time key inside the tree may be used for
exactly one signature; using one twice lets an observer forge. This module
keeps its state in a Python integer in memory and writes the private key to a
plain file, so it offers no protection at all against the one mistake that
breaks the scheme. Production signing belongs in a service that owns the
counter durably and refuses to hand out the same index twice. That service is
deliberately not in this repository.

The private key here is also derived from a seed by the method in RFC 8554
Appendix A, which the RFC itself presents as an example of a pseudorandom key
generation, not as a requirement.

CORRECTNESS
-----------
The signatures this produces are checked by `pqverify`, which passes the two
RFC 8554 Appendix F test vectors. That is the whole argument for this file
being right: it is not independently validated, and a signature it produces
that pqverify rejects means a bug here, not there. It implements no
verification of its own, on purpose -- a signer that verifies with its own code
proves only that it is self-consistent.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass

# RFC 8554 section 4.1 / 5.1: domain separators, big-endian 16-bit.
D_PBLC = 0x8080
D_MESG = 0x8181
D_LEAF = 0x8282
D_INTR = 0x8383

# RFC 8554 section 8, LM-OTS registry: typecode -> (n, w, p, ls)
LMOTS_PARAMS = {
    1: (32, 1, 265, 7),
    2: (32, 2, 133, 6),
    3: (32, 4, 67, 4),
    4: (32, 8, 34, 0),
}

# RFC 8554 section 8, LMS registry: typecode -> (m, h)
LMS_PARAMS = {
    5: (32, 5),
    6: (32, 10),
    7: (32, 15),
    8: (32, 20),
    9: (32, 25),
}

LMOTS_NAMES = {
    1: "LMOTS_SHA256_N32_W1",
    2: "LMOTS_SHA256_N32_W2",
    3: "LMOTS_SHA256_N32_W4",
    4: "LMOTS_SHA256_N32_W8",
}

LMS_NAMES = {
    5: "LMS_SHA256_M32_H5",
    6: "LMS_SHA256_M32_H10",
    7: "LMS_SHA256_M32_H15",
    8: "LMS_SHA256_M32_H20",
    9: "LMS_SHA256_M32_H25",
}

LMS_PUBLIC_KEY_LEN = 56
HSS_PUBLIC_KEY_LEN = 60


def u8(v: int) -> bytes:
    return struct.pack(">B", v)


def u16(v: int) -> bytes:
    return struct.pack(">H", v)


def u32(v: int) -> bytes:
    return struct.pack(">I", v)


def _h(*parts: bytes) -> bytes:
    d = hashlib.sha256()
    for part in parts:
        d.update(part)
    return d.digest()


def coef(s: bytes, i: int, w: int) -> int:
    """RFC 8554 section 3.1.3."""
    shift = 8 - (w * (i % (8 // w)) + w)
    return ((1 << w) - 1) & (s[(i * w) // 8] >> shift)


def cksm(s: bytes, n: int, w: int, ls: int) -> int:
    """RFC 8554 section 4.4. Returns the 16-bit checksum value."""
    total = 0
    upper = (n * 8) // w
    for i in range(upper):
        total += ((1 << w) - 1) - coef(s, i, w)
    return (total << ls) & 0xFFFF


def signature_len(lms_type: int, lmots_type: int) -> int:
    """Exact LMS signature length for a parameter-set pair."""
    n, _w, p, _ls = LMOTS_PARAMS[lmots_type]
    m, h = LMS_PARAMS[lms_type]
    #  u32 q | (u32 type | C | y[p]) | u32 lms_type | path[h]
    return 4 + (4 + n * (p + 1)) + 4 + m * h


@dataclass
class LmsPrivateKey:
    """An LMS tree with a pseudorandom private key and an in-memory counter."""

    lms_type: int
    lmots_type: int
    identifier: bytes  # I, 16 bytes
    seed: bytes  # SEED, n bytes
    q: int = 0  # next unused one-time key index

    def __post_init__(self) -> None:
        if self.lms_type not in LMS_PARAMS:
            raise ValueError(f"unknown LMS typecode {self.lms_type}")
        if self.lmots_type not in LMOTS_PARAMS:
            raise ValueError(f"unknown LM-OTS typecode {self.lmots_type}")
        if len(self.identifier) != 16:
            raise ValueError("I must be 16 bytes")
        n = LMOTS_PARAMS[self.lmots_type][0]
        if len(self.seed) != n:
            raise ValueError(f"SEED must be {n} bytes")
        self._tree: list[bytes] | None = None

    # -- parameters ------------------------------------------------------

    @property
    def n(self) -> int:
        return LMOTS_PARAMS[self.lmots_type][0]

    @property
    def w(self) -> int:
        return LMOTS_PARAMS[self.lmots_type][1]

    @property
    def p(self) -> int:
        return LMOTS_PARAMS[self.lmots_type][2]

    @property
    def ls(self) -> int:
        return LMOTS_PARAMS[self.lmots_type][3]

    @property
    def m(self) -> int:
        return LMS_PARAMS[self.lms_type][0]

    @property
    def h(self) -> int:
        return LMS_PARAMS[self.lms_type][1]

    @property
    def leaf_count(self) -> int:
        return 1 << self.h

    # -- construction ----------------------------------------------------

    @staticmethod
    def generate(lms_type: int = 6, lmots_type: int = 4) -> "LmsPrivateKey":
        n = LMOTS_PARAMS[lmots_type][0]
        return LmsPrivateKey(
            lms_type=lms_type,
            lmots_type=lmots_type,
            identifier=os.urandom(16),
            seed=os.urandom(n),
        )

    # -- LM-OTS ----------------------------------------------------------

    def _x(self, q: int, i: int) -> bytes:
        """RFC 8554 Appendix A pseudorandom private element."""
        return _h(self.identifier, u32(q), u16(i), u8(0xFF), self.seed)

    def _chain(self, q: int, i: int, start: bytes, times: int) -> bytes:
        tmp = start
        for j in range(times):
            tmp = _h(self.identifier, u32(q), u16(i), u8(j), tmp)
        return tmp

    def _lmots_public(self, q: int) -> bytes:
        """K, the LM-OTS public key for leaf q (RFC 8554 section 4.3)."""
        parts = [self.identifier, u32(q), u16(D_PBLC)]
        top = (1 << self.w) - 1
        for i in range(self.p):
            parts.append(self._chain(q, i, self._x(q, i), top))
        return _h(*parts)

    def _lmots_sign(self, q: int, message: bytes, randomizer: bytes) -> bytes:
        if len(randomizer) != self.n:
            raise ValueError("randomizer C must be n bytes")
        qdigest = _h(self.identifier, u32(q), u16(D_MESG), randomizer, message)
        full = qdigest + u16(cksm(qdigest, self.n, self.w, self.ls))
        out = [u32(self.lmots_type), randomizer]
        for i in range(self.p):
            a = coef(full, i, self.w)
            out.append(self._chain(q, i, self._x(q, i), a))
        return b"".join(out)

    # -- LMS tree --------------------------------------------------------

    def _build_tree(self) -> list[bytes]:
        """T[1 .. 2^(h+1)-1], one-based; index 0 is unused."""
        if self._tree is not None:
            return self._tree

        size = 1 << (self.h + 1)
        tree: list[bytes] = [b""] * size
        base = 1 << self.h

        for q in range(self.leaf_count):
            r = base + q
            tree[r] = _h(
                self.identifier, u32(r), u16(D_LEAF), self._lmots_public(q)
            )

        for r in range(base - 1, 0, -1):
            tree[r] = _h(
                self.identifier, u32(r), u16(D_INTR), tree[2 * r], tree[2 * r + 1]
            )

        self._tree = tree
        return tree

    def public_key(self) -> bytes:
        """The 56-byte RFC 8554 LMS public key."""
        tree = self._build_tree()
        out = u32(self.lms_type) + u32(self.lmots_type) + self.identifier + tree[1]
        assert len(out) == LMS_PUBLIC_KEY_LEN
        return out

    def hss_public_key(self, levels: int = 1) -> bytes:
        """The 60-byte HSS public key for a single-level hierarchy."""
        if levels != 1:
            raise NotImplementedError("only L=1 HSS is implemented here")
        out = u32(levels) + self.public_key()
        assert len(out) == HSS_PUBLIC_KEY_LEN
        return out

    # -- signing ---------------------------------------------------------

    def sign(self, message: bytes, q: int | None = None,
             randomizer: bytes | None = None) -> bytes:
        """Sign `message` with one-time key `q`, consuming it.

        Passing `q` explicitly is for reproducing a vector. It bypasses the
        counter, which is exactly the mistake this scheme punishes; it is
        allowed here only because this module signs nothing real.
        """
        if q is None:
            q = self.q
            self.q = q + 1
        if not 0 <= q < self.leaf_count:
            raise ValueError(f"q={q} outside the tree (0..{self.leaf_count - 1})")

        if randomizer is None:
            randomizer = os.urandom(self.n)

        ots = self._lmots_sign(q, message, randomizer)

        tree = self._build_tree()
        path = []
        node = (1 << self.h) + q
        while node > 1:
            path.append(tree[node ^ 1])
            node //= 2

        sig = u32(q) + ots + u32(self.lms_type) + b"".join(path)
        assert len(sig) == signature_len(self.lms_type, self.lmots_type), (
            f"produced {len(sig)} bytes, expected "
            f"{signature_len(self.lms_type, self.lmots_type)}"
        )
        return sig

    def hss_sign(self, message: bytes, q: int | None = None) -> bytes:
        """HSS signature for a single-level hierarchy: u32(0) || LMS signature."""
        return u32(0) + self.sign(message, q=q)

    # -- serialisation ---------------------------------------------------
    #
    # A private-key file format for tests. It is not an interchange format and
    # nothing should depend on it: it carries the counter, and a format that
    # carries a counter invites copying the file, which is how the counter gets
    # reused.

    MAGIC = b"BLKLLMS1"

    def to_bytes(self) -> bytes:
        return (
            self.MAGIC
            + u32(self.lms_type)
            + u32(self.lmots_type)
            + self.identifier
            + u32(len(self.seed))
            + self.seed
            + u32(self.q)
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "LmsPrivateKey":
        if not raw.startswith(cls.MAGIC):
            raise ValueError("not an LMS test private key")
        off = len(cls.MAGIC)
        lms_type, lmots_type = struct.unpack_from(">II", raw, off)
        off += 8
        identifier = raw[off:off + 16]
        off += 16
        (seed_len,) = struct.unpack_from(">I", raw, off)
        off += 4
        seed = raw[off:off + seed_len]
        off += seed_len
        (q,) = struct.unpack_from(">I", raw, off)
        return cls(lms_type, lmots_type, identifier, seed, q)


def describe_public_key(pub: bytes) -> str:
    """Human-readable summary of a raw LMS or HSS public key."""
    if len(pub) == HSS_PUBLIC_KEY_LEN:
        (levels,) = struct.unpack_from(">I", pub, 0)
        return f"HSS L={levels}, " + describe_public_key(pub[4:])
    if len(pub) != LMS_PUBLIC_KEY_LEN:
        raise ValueError(f"public key is {len(pub)} bytes; expected 56 or 60")
    lms_type, lmots_type = struct.unpack_from(">II", pub, 0)
    return (
        f"{LMS_NAMES.get(lms_type, lms_type)} / "
        f"{LMOTS_NAMES.get(lmots_type, lmots_type)}, "
        f"signature {signature_len(lms_type, lmots_type)} bytes, "
        f"{1 << LMS_PARAMS[lms_type][1]} one-time keys"
    )
