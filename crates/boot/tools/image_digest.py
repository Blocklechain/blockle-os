#!/usr/bin/env python3
"""Recompute the boot stub's self-measurement from its ELF, on the host.

Why this exists
---------------

A device that computes a digest over itself and prints it is not evidence of
much on its own: the number is whatever the code decided to print. This script
computes the same digest independently — from the ELF file, with no cooperation
from the image — so the two can be compared. `make -C crates/boot verify` fails
the build when they differ.

It is deliberately dependency-free (standard library only) and deliberately
small enough to read. A checker that needs its own toolchain installed is a
checker that stops being run.

What it computes
----------------

The stub hashes ``[__image_start, __image_end)``, which the linker script
arranges to be exactly the file contents of a single PT_LOAD segment. So the
host-side digest is SHA-256 over those bytes taken straight out of the file,
after asserting that the layout really is what the measurement assumes:

  * exactly one PT_LOAD,
  * ``p_paddr == __image_start``,
  * ``p_offset + p_filesz`` in the file corresponds to ``__image_end``.

Those checks are the point. If a future linker-script edit split the image into
several segments, the runtime measurement would start covering gaps that no
loader writes, and this script fails loudly instead of quietly producing a
digest that happens to match today.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from dataclasses import dataclass

PT_LOAD = 1
SHT_SYMTAB = 2


class ElfError(Exception):
    """The file is not the ELF this script knows how to read."""


@dataclass(frozen=True)
class Segment:
    offset: int
    paddr: int
    filesz: int
    memsz: int


def _u(data: bytes, fmt: str, at: int):
    try:
        return struct.unpack_from(fmt, data, at)
    except struct.error as exc:
        raise ElfError(f"truncated at offset {at:#x}: {exc}") from exc


def parse(data: bytes) -> tuple[list[Segment], dict[str, int]]:
    """Return the PT_LOAD segments and the symbol table, as a name -> value map."""
    if data[:4] != b"\x7fELF":
        raise ElfError("not an ELF file")
    if data[4] != 2:
        raise ElfError("not ELF64; this image is x86-64")
    if data[5] != 1:
        raise ElfError("not little-endian")

    (e_phoff,) = _u(data, "<Q", 0x20)
    (e_shoff,) = _u(data, "<Q", 0x28)
    e_phentsize, e_phnum = _u(data, "<HH", 0x36)
    e_shentsize, e_shnum, _e_shstrndx = _u(data, "<HHH", 0x3A)

    loads: list[Segment] = []
    for i in range(e_phnum):
        at = e_phoff + i * e_phentsize
        (p_type,) = _u(data, "<I", at)
        p_offset, _p_vaddr, p_paddr, p_filesz, p_memsz, _p_align = _u(
            data, "<QQQQQQ", at + 8
        )
        if p_type == PT_LOAD:
            loads.append(Segment(p_offset, p_paddr, p_filesz, p_memsz))

    symbols: dict[str, int] = {}
    for i in range(e_shnum):
        at = e_shoff + i * e_shentsize
        _name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info = _u(
            data, "<IIQQQQII", at
        )
        if sh_type != SHT_SYMTAB:
            continue
        # sh_link of a SYMTAB names its string table; sh_offset sits at 0x18
        # in Elf64_Shdr.
        (strtab_at,) = _u(data, "<Q", e_shoff + sh_link * e_shentsize + 0x18)
        for j in range(sh_size // 24):
            sym_at = sh_offset + j * 24
            (st_name,) = _u(data, "<I", sym_at)
            (st_value,) = _u(data, "<Q", sym_at + 8)
            end = data.index(b"\0", strtab_at + st_name)
            symbols[data[strtab_at + st_name : end].decode("ascii", "replace")] = st_value

    return loads, symbols


def measured_bytes(data: bytes) -> tuple[bytes, int]:
    """The bytes the stub hashes, and the address it hashes them from."""
    loads, symbols = parse(data)

    for required in ("__image_start", "__image_end"):
        if required not in symbols:
            raise ElfError(
                f"{required} not in the symbol table; "
                "was the image linked with link/pvh-x86_64.ld, and not stripped?"
            )
    start = symbols["__image_start"]
    end = symbols["__image_end"]
    if end < start:
        raise ElfError(f"__image_end ({end:#x}) is below __image_start ({start:#x})")
    length = end - start

    if len(loads) != 1:
        raise ElfError(
            f"expected exactly 1 PT_LOAD, found {len(loads)}. The runtime "
            "measurement assumes the image is one contiguous, file-backed "
            "range; with several segments it would cover inter-segment gaps "
            "that no loader writes. Check the PHDRS block in "
            "link/pvh-x86_64.ld."
        )
    segment = loads[0]

    if segment.paddr != start:
        raise ElfError(
            f"PT_LOAD p_paddr {segment.paddr:#x} != __image_start {start:#x}"
        )
    if segment.filesz != length:
        raise ElfError(
            f"measured range is {length} bytes but the segment has "
            f"{segment.filesz} file-backed bytes. The difference would be "
            "unwritten memory inside the measurement; __image_end must land "
            "exactly on the last file-backed byte (no trailing ALIGN)."
        )

    return data[segment.offset : segment.offset + segment.filesz], start


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <image.elf>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as handle:
            data = handle.read()
        measured, base = measured_bytes(data)
    except (OSError, ElfError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"image.base   = 0x{base:016x}")
    print(f"image.len    = {len(measured)} bytes")
    print(f"image.sha256 = {hashlib.sha256(measured).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
