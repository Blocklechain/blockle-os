#!/usr/bin/env python3
"""Boot the stub in QEMU and check what it said against what the host computes.

This is what makes `make -C crates/boot verify` a test rather than a
screenshot. It boots the image, captures the serial log, and checks:

  1. the image digest the device reported equals the digest this host computes
     from the ELF (``image_digest.py``) — so a stub that printed a
     plausible-looking number it never computed fails here;
  2. the signed record actually contains that digest, at the offset the record
     format says, and the base and length fields agree with the ELF — so the
     signature covers the measurement rather than sitting next to it;
  3. the record's magic, version, and algorithm identifiers are the expected
     ones;
  4. the record's public-key digest field equals SHA-256 of the public key the
     device printed — the binding that stops a signature being re-presented
     under a different identity;
  5. the public key and signature are the lengths FIPS 204 specifies for
     ML-DSA-44;
  6. every self-check the stub ran reported `[ ok ]`, and none reported
     `[FAIL]`;
  7. the trust statement is present, because an attestation artifact that
     travels without its caveats is the failure mode this whole exercise is
     trying to avoid;
  8. QEMU exited with the status that means the stub believed it succeeded.

What it does NOT do is verify the ML-DSA signature. There is no ML-DSA in the
Python standard library, and adding a dependency to the check harness would
make it the kind of tool that stops being run. The signature is verified on the
device, by `pqverify`, with negative controls that must be rejected — which is
the more useful place for it, since that is the code that ships.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from image_digest import ElfError, measured_bytes  # noqa: E402

# Must match `blockle_boot::attest::Record`.
RECORD_LEN = 100
RECORD_MAGIC = b"BLOCKLE-OS-MEAS\0"
RECORD_VERSION = 1
ALG_MEASURE_SHA256 = 1
ALG_IDENTITY_ML_DSA_44 = 1
OFF_VERSION = 16
OFF_ALG_MEASURE = 18
OFF_ALG_IDENTITY = 19
OFF_BASE = 20
OFF_LEN = 28
OFF_IMAGE_DIGEST = 36
OFF_KEY_DIGEST = 68

ML_DSA_44_PK_LEN = 1312
ML_DSA_44_SIG_LEN = 2420

BEGIN = "----- BEGIN BLOCKLE-OS ATTESTATION -----"
END = "----- END BLOCKLE-OS ATTESTATION -----"


class Failure(Exception):
    """A check did not pass."""


class Report:
    """Accumulates results so every check runs, not just the ones before the
    first failure. Which check fails is usually less informative than which
    combination does."""

    def __init__(self) -> None:
        self.failures = 0

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        mark = " ok " if ok else "FAIL"
        line = f"  [{mark}]  {name}"
        if detail:
            line += f"\n           {detail}"
        print(line)
        if not ok:
            self.failures += 1
        return ok


def run_qemu(qemu: str, qemu_flags: list[str], image: Path) -> tuple[str, int]:
    command = [qemu, *qemu_flags, "-kernel", str(image)]
    print("$ " + " ".join(command) + "\n")
    completed = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=300,
        check=False,
    )
    return completed.stdout.decode("utf-8", "replace"), completed.returncode


def extract_fields(log: str) -> dict[str, bytes]:
    """Pull the `name=<hex>` lines out of the machine-readable block."""
    if BEGIN not in log or END not in log:
        raise Failure(
            "the attestation block is not in the serial log; the stub did not "
            "reach step 6 (or did not boot at all)"
        )
    body = log.split(BEGIN, 1)[1].split(END, 1)[0]
    fields: dict[str, bytes] = {}
    for line in body.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        name, _, value = line.partition("=")
        try:
            fields[name.strip()] = bytes.fromhex(value.strip())
        except ValueError as exc:
            raise Failure(f"field {name!r} is not hex: {exc}") from exc
    for required in ("record", "pubkey", "signature"):
        if required not in fields:
            raise Failure(f"field {required!r} missing from the attestation block")
    return fields


def be(value: bytes) -> int:
    return int.from_bytes(value, "big")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Boot the BlockleOS stub and verify its serial output."
    )
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--expect-exit", type=int, default=33)
    parser.add_argument("qemu_flags", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    flags = [flag for flag in args.qemu_flags if flag != "--"]

    # The host's own answer, computed before QEMU runs so there is no
    # opportunity to derive it from the device's output.
    try:
        measured, host_base = measured_bytes(args.image.read_bytes())
    except (OSError, ElfError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    host_digest = hashlib.sha256(measured).digest()
    host_len = len(measured)

    print("host-side, from the ELF alone:")
    print(f"  image.base   = 0x{host_base:016x}")
    print(f"  image.len    = {host_len} bytes")
    print(f"  image.sha256 = {host_digest.hex()}\n")

    log, exit_status = run_qemu(args.qemu, flags, args.image)
    print(log)
    print("=" * 70)
    print("checks")
    print("=" * 70)

    report = Report()

    try:
        fields = extract_fields(log)
    except Failure as exc:
        print(f"  [FAIL]  {exc}")
        return 1

    record = fields["record"]
    pubkey = fields["pubkey"]
    signature = fields["signature"]

    report.check(
        "record is the expected length",
        len(record) == RECORD_LEN,
        f"got {len(record)}, expected {RECORD_LEN}",
    )
    if len(record) != RECORD_LEN:
        return 1

    report.check("record magic", record[:16] == RECORD_MAGIC, repr(record[:16]))
    report.check(
        "record version",
        be(record[OFF_VERSION:OFF_VERSION + 2]) == RECORD_VERSION,
        f"got {be(record[OFF_VERSION:OFF_VERSION + 2])}",
    )
    report.check(
        "measurement algorithm is SHA-256",
        record[OFF_ALG_MEASURE] == ALG_MEASURE_SHA256,
    )
    report.check(
        "identity algorithm is ML-DSA-44",
        record[OFF_ALG_IDENTITY] == ALG_IDENTITY_ML_DSA_44,
    )

    device_base = be(record[OFF_BASE:OFF_BASE + 8])
    device_len = be(record[OFF_LEN:OFF_LEN + 8])
    device_digest = record[OFF_IMAGE_DIGEST:OFF_IMAGE_DIGEST + 32]
    device_key_digest = record[OFF_KEY_DIGEST:OFF_KEY_DIGEST + 32]

    # The load-bearing check: the device and the host agree, independently.
    report.check(
        "signed image digest == host digest of the ELF",
        device_digest == host_digest,
        f"device {device_digest.hex()}\n           host   {host_digest.hex()}",
    )
    report.check(
        "signed base address == ELF load address",
        device_base == host_base,
        f"device 0x{device_base:016x}, host 0x{host_base:016x}",
    )
    report.check(
        "signed length == ELF loaded length",
        device_len == host_len,
        f"device {device_len}, host {host_len}",
    )

    # The digest also has to appear in the human-readable part of the log, so
    # the two halves of the output cannot disagree.
    report.check(
        "the printed digest matches the signed one",
        f"image.sha256 = {host_digest.hex()}" in log,
    )

    report.check(
        "public key is the FIPS 204 ML-DSA-44 length",
        len(pubkey) == ML_DSA_44_PK_LEN,
        f"got {len(pubkey)}, expected {ML_DSA_44_PK_LEN}",
    )
    report.check(
        "signature is the FIPS 204 ML-DSA-44 length",
        len(signature) == ML_DSA_44_SIG_LEN,
        f"got {len(signature)}, expected {ML_DSA_44_SIG_LEN}",
    )
    report.check(
        "record binds the public key that was printed",
        device_key_digest == hashlib.sha256(pubkey).digest(),
    )

    # The stub's own checks. Both directions: at least one passed, and none
    # failed. "No FAIL lines" alone would also be true of an image that printed
    # nothing.
    ok_count = log.count("[ ok ]")
    fail_count = log.count("[FAIL]")
    report.check(
        "the stub ran its own checks",
        ok_count >= 8,
        f"{ok_count} reported [ ok ]",
    )
    report.check(
        "the stub reported no failures",
        fail_count == 0,
        f"{fail_count} reported [FAIL]",
    )
    report.check(
        "negative controls ran",
        "-> rejected" in log,
    )
    report.check(
        "the RFC 8554 vector was verified on the device",
        "official HSS vector accepted" in log,
    )

    # An artifact that travels without its caveats is the thing this is for.
    report.check(
        "the trust statement was printed",
        "SELF-MEASUREMENT, not a hardware-rooted attestation" in log,
    )
    report.check(
        "the log does not overclaim",
        not any(
            phrase in log.lower()
            for phrase in ("quantum-proof", "unbreakable", "military-grade", "quantum proof")
        ),
    )

    report.check(
        "QEMU exit status",
        exit_status == args.expect_exit,
        f"got {exit_status}, expected {args.expect_exit}",
    )

    print()
    if report.failures:
        print(f"FAILED: {report.failures} check(s) did not pass.")
        return 1
    print("All checks passed. The device's signed measurement matches the host's.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
