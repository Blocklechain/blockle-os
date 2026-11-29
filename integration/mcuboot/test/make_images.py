#!/usr/bin/env python3
"""Build the signed images the host harness runs on.

SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Alienbeing LLC

Everything here goes through the real `imgtool sign`. The point of the harness
is that the bytes it validates were produced by the tool a vendor would use,
not by a test fixture that happens to agree with the C code.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

SLOT_SIZE = "0x20000"
HEADER_SIZE = "32"
ALIGN = "4"
VERSION = "1.0.0"

# 8 KB of deterministic bytes. Not real firmware -- the verifier does not care
# what the bytes are, only that they are the bytes that were signed -- but
# large enough that a 32-byte chunk buffer forces 257 reads.
FIRMWARE_LEN = 8192


def firmware() -> bytes:
    return bytes((i * 73 + 11) & 0xFF for i in range(FIRMWARE_LEN))


def sign(imgtool: str, key: str, src: str, dst: str, pure: bool) -> None:
    cmd = [
        sys.executable, imgtool, "sign",
        "--key", key,
        "--header-size", HEADER_SIZE,
        "--align", ALIGN,
        "--version", VERSION,
        "--slot-size", SLOT_SIZE,
        "--pad-header",
    ]
    if pure:
        cmd.append("--pure")
    cmd += [src, dst]
    subprocess.run(cmd, check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--imgtool", required=True)
    ap.add_argument("--keydir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    raw = os.path.join(args.out, "firmware.bin")
    with open(raw, "wb") as f:
        f.write(firmware())

    good = os.path.join(args.keydir, "lms-test.pem")
    other = os.path.join(args.keydir, "lms-other.pem")

    # The image the bootloader should boot.
    sign(args.imgtool, good, raw, os.path.join(args.out, "pure-good.bin"),
         pure=True)

    # Correctly signed, by a key the bootloader does not hold. This is the case
    # that a verifier which only checks "is this a well-formed signature"
    # passes and must not.
    sign(args.imgtool, other, raw,
         os.path.join(args.out, "pure-otherkey.bin"), pure=True)

    # The non-Pure arrangement, for the record: the signature is over the
    # image digest. The harness is built for the Pure configuration, so this
    # image exists to be inspected rather than validated here.
    sign(args.imgtool, good, raw, os.path.join(args.out, "digest-good.bin"),
         pure=False)

    for name in ("pure-good.bin", "pure-otherkey.bin", "digest-good.bin"):
        path = os.path.join(args.out, name)
        print(f"  {name}: {os.path.getsize(path)} bytes")

    return 0


if __name__ == "__main__":
    sys.exit(main())
