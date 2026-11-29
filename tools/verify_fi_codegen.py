#!/usr/bin/env python3
"""Fail if the optimiser deleted `fi::VerifyVerdict::accepts_alt`.

`crates/pqverify/src/fi.rs` claims the accept/reject decision is guarded by two
independently computed predicates, so that a fault defeating one still has to
defeat a different instruction sequence to defeat the other. That is a claim
about compiled code. The Rust test suite cannot check it, and the claim was
false for every shipped target until `accepts_alt` was rewritten: its old
`(a.wrapping_sub(ACCEPT_A) | b.wrapping_sub(ACCEPT_B)) == 0` term was bit-for-bit
equality with the accept pattern, which made the whole predicate logically
implied by `accepts()`. LLVM proved the implication and removed the body.

So this script reads the object code. For each bare-metal target it builds
`tools/fi-codegen-probe` at the shipped release profile and requires, for each of
the commit paths, that `accepts_alt` is still there — either as a call to an
out-of-line copy, or inlined with its own arithmetic (the mixing constant of
`alt_witness` plus a `count_ones` SWAR constant).

Exit codes: 0 pass, 1 a predicate is missing (a real failure), 2 the check could
not run (no usable objdump, build failure). 2 is distinguished from 1 on purpose:
"not checked" must never read as "checked and fine".
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
PROBE = TOOLS / "fi-codegen-probe"

# Must match BARE_TARGETS in the Makefile.
TARGETS = {
    "thumbv6m-none-eabi": "thumbv6m-none-eabi",
    "thumbv7em-none-eabihf": "thumbv7em-none-eabihf",
    "x86_64-unknown-none": "x86_64-unknown-none",
}

# The probe entry points that must each contain the alternate predicate.
# `fi_probe_both_predicates` is the baseline: if that one fails, the signature
# this script looks for is wrong, not the crate.
ENTRY_POINTS = [
    "fi_probe_both_predicates",
    "fi_probe_commit",
    "fi_probe_commit_cell",
    "fi_probe_take",
]

# `fi::ALT_MIX`, which only `alt_witness` uses, in both byte orders and as an
# immediate — thumb puts it in a literal pool, x86 writes it inline.
ALT_MIX_PATTERNS = ("9e3779b9", "b979379e")

# `u32::count_ones` lowered as a SWAR popcount. Present on every target that has
# no popcount instruction, which is all three of these.
SWAR_PATTERNS = ("55555555", "33333333", "0f0f0f0f", "01010101")


def find_objdump() -> list[str] | None:
    """An objdump that can disassemble ELF for the probe targets.

    Preference order: the toolchain's own llvm-objdump (always matches the
    codegen backend), then a system llvm-objdump, then plain objdump. Apple's
    /usr/bin/objdump is LLVM's and handles ELF and thumb, so a stock macOS box
    can run this with nothing installed.

    Every candidate is PROBED rather than trusted by name. `objdump` on Linux is
    GNU binutils, which has no `--triple=` and cannot disassemble a thumb ELF
    archive built for a target it was not configured for; picking it by name
    made this check fail on Linux while passing on macOS, where the same name is
    LLVM's. The name says nothing — only `--version` does.
    """
    def is_llvm(path: str) -> bool:
        out = subprocess.run(
            [path, "--version"], capture_output=True, text=True, check=False
        )
        return out.returncode == 0 and "LLVM" in (out.stdout + out.stderr)

    sysroot = subprocess.run(
        ["rustc", "--print", "sysroot"], capture_output=True, text=True, check=False
    )
    if sysroot.returncode == 0:
        root = Path(sysroot.stdout.strip())
        for candidate in root.glob("lib/rustlib/*/bin/llvm-objdump"):
            return [str(candidate)]
    for name in ("llvm-objdump", "objdump", "gobjdump"):
        found = shutil.which(name)
        if found and is_llvm(found):
            return [found]
    return None


def build(target: str) -> Path:
    """Build the probe for `target` and return the static archive."""
    subprocess.run(
        ["cargo", "build", "--release", "--target", target],
        cwd=PROBE,
        check=True,
        env={**os.environ, "RUSTFLAGS": ""},
    )
    archive = PROBE / "target" / target / "release" / "libfi_codegen_probe.a"
    if not archive.exists():
        raise FileNotFoundError(archive)
    return archive


def sections(objdump: list[str], archive: Path, target: str) -> dict[str, str]:
    """Disassembly text, with relocations, keyed by section name."""
    # No --demangle: the symbol this script looks for is `accepts_alt`, which
    # survives in the mangled name, and older llvm-objdumps reject the flag.
    argv = [*objdump, "-d", "-r"]
    if target.startswith("thumb"):
        argv.append(f"--triple={target}")
    text = subprocess.run(
        argv + [str(archive)], capture_output=True, text=True, check=True
    ).stdout

    out: dict[str, str] = {}
    name = None
    buf: list[str] = []
    for line in text.splitlines():
        match = re.match(r"Disassembly of section (\S+):", line)
        if match:
            if name is not None:
                out[name] = "\n".join(buf)
            name = match.group(1)
            buf = []
            continue
        if name is not None:
            buf.append(line)
    if name is not None:
        out[name] = "\n".join(buf)
    return out


def body_for(entry: str, by_section: dict[str, str]) -> str | None:
    """The disassembly of `entry`'s own section.

    `-ffunction-sections` is the Rust default, so each entry point has a section
    named after it. Matching on a suffix rather than equality because the leading
    `.text.` prefix varies between object formats.
    """
    for name, body in by_section.items():
        if name == entry or name.endswith("." + entry):
            return body
    return None


# A relocation line, e.g. `R_ARM_THM_CALL  _RNv..accepts_alt` or
# `R_X86_64_PLT32  .text._RNv..cell_check-0x4`. The trailing addend is stripped
# so the target can be matched against a section name.
RELOC = re.compile(r"R_[A-Z0-9_]+\s+(\S+?)(?:[+-]0x[0-9a-fA-F]+)?$", re.MULTILINE)


def inlined_here(body: str) -> bool:
    """Whether `alt_witness`'s arithmetic appears directly in this body."""
    lowered = body.lower()
    return any(p in lowered for p in ALT_MIX_PATTERNS) and any(
        p in lowered for p in SWAR_PATTERNS
    )


def has_predicate(entry: str, by_section: dict[str, str]) -> tuple[bool, str]:
    """Whether the alternate predicate is reachable from `entry`, and how.

    Reachability, not presence in one body: `commit_on_accept_cell` reaches the
    predicate through the out-of-line `cell_check`, and `Commitment::take` is
    itself out of line, so a check that only looked at the entry point's own
    instructions would report a false failure. The walk follows relocation
    targets, which is the call graph as the linker will see it.
    """
    seen: set[str] = set()
    queue = [entry]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        if "accepts_alt" in name:
            route = " -> ".join(["accepts_alt"])
            return True, f"reaches {route} ({len(seen) - 1} call(s) deep)"
        body = body_for(name, by_section)
        if body is None:
            continue
        if inlined_here(body):
            return True, f"inlined into {name.split('.')[-1]} (mix + SWAR present)"
        for match in RELOC.finditer(body):
            queue.append(match.group(1))

    return False, (
        "not reachable: no call to accepts_alt anywhere in the call graph, and "
        "neither the alt_witness mixing constant nor the count_ones SWAR "
        "constants appear inline"
    )


def main() -> int:
    objdump = find_objdump()
    if objdump is None:
        print(
            "verify-codegen: NOT RUN — no objdump that can read ELF was found.\n"
            "  Install llvm-tools (`rustup component add llvm-tools`) or any\n"
            "  LLVM objdump. This check is not optional for a release; a skipped\n"
            "  run is not a pass.",
            file=sys.stderr,
        )
        return 2

    failures: list[str] = []
    for label, target in TARGETS.items():
        print(f"==> {label}")
        try:
            archive = build(target)
            by_section = sections(objdump, archive, target)
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            print(f"verify-codegen: NOT RUN for {label}: {exc}", file=sys.stderr)
            return 2

        for entry in ENTRY_POINTS:
            body = body_for(entry, by_section)
            if body is None:
                failures.append(f"{label}: {entry} has no section in the archive")
                print(f"    {entry}: MISSING from the object file")
                continue
            ok, how = has_predicate(entry, by_section)
            print(f"    {entry}: {'ok' if ok else 'FAIL'} — {how}")
            if not ok:
                failures.append(f"{label}: {entry} lost accepts_alt ({how})")

    print()
    if failures:
        print("verify-codegen: FAILED")
        for failure in failures:
            print(f"  - {failure}")
        print(
            "\nThe two-predicate fault check in crates/pqverify/src/fi.rs is one\n"
            "instruction sequence in this build, not two. Either accepts_alt has\n"
            "become derivable from accepts() again, or an optimisation barrier was\n"
            "removed. Fix the predicate; do not weaken this check."
        )
        return 1

    print("verify-codegen: both predicates survive in every commit path, all targets.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
