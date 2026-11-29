#!/usr/bin/env python3
"""Measure what the LMS signature type costs inside MCUboot.

SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Alienbeing LLC

SCOPE, AND WHAT THIS DOES NOT MEASURE
-------------------------------------
This cross-compiles the translation units the patch adds or changes and reports
their section sizes. It is a per-object measurement, not a link, so:

  * It does NOT include the verifier library. libpqverify.a's own flash cost is
    measured by `make -C <repo> measure`, which links it; adding a number from
    here to a number from there would be arithmetic on two different things.
  * It does NOT include the key, which is 60 bytes of .rodata.
  * It says nothing about stack or about cycles. Neither can be read off an
    object file.

The baseline column is the same image_validate.c compiled for ed25519, which is
the closest thing MCUboot has to a like-for-like comparison: same file, same
crypto backend, same optimisation, one signature type swapped for another.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

CPUS = [
    ("cortex-m0plus", ["-mcpu=cortex-m0plus", "-mthumb"]),
    ("cortex-m33", ["-mcpu=cortex-m33", "-mthumb", "-mfloat-abi=soft"]),
]

COMMON_DEFS = [
    "-DMCUBOOT_USE_CUSTOM_CRYPTO",
    "-DMCUBOOT_IMAGE_NUMBER=1",
    "-DMCUBOOT_MAX_IMG_SECTORS=128",
    "-DMCUBOOT_VALIDATE_PRIMARY_SLOT",
    "-DMCUBOOT_FIH_PROFILE_OFF",
    "-DMCUBOOT_SIGN_KEY_COUNT=1",
]

LMS_DEFS = COMMON_DEFS + [
    "-DMCUBOOT_SIGN_LMS",
    "-DMCUBOOT_SIGN_LMS_SIG_MAX_LEN=1456",
    "-DMCUBOOT_SIGN_PURE",
    "-DMCUBOOT_SIGN_PURE_STREAMED",
]

ED25519_DEFS = COMMON_DEFS + ["-DMCUBOOT_SIGN_ED25519"]

CFLAGS = ["-std=c11", "-Os", "-ffunction-sections", "-fdata-sections",
          "-ffreestanding", "-Wall", "-Wextra", "-Wno-unused-parameter", "-c"]


def sections(size_tool: str, obj: str) -> dict[str, int]:
    out = subprocess.run([size_tool, "-A", obj], check=True,
                         capture_output=True, text=True).stdout
    result = {".text": 0, ".rodata": 0, ".data": 0, ".bss": 0}
    for line in out.splitlines():
        m = re.match(r"^(\.[\w.]+)\s+(\d+)", line)
        if not m:
            continue
        name, value = m.group(1), int(m.group(2))
        for key in result:
            # -ffunction-sections splits .text into .text.<symbol>.
            if name == key or name.startswith(key + "."):
                result[key] += value
                break
    return result


def compile_one(cc: str, cpu_flags: list[str], defs: list[str], src: str,
                includes: list[str], outdir: str, tag: str) -> str:
    obj = os.path.join(outdir, f"{tag}.o")
    cmd = [cc] + cpu_flags + CFLAGS + defs
    for inc in includes:
        cmd += ["-I", inc]
    cmd += [src, "-o", obj]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(" ".join(cmd) + "\n")
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"compile failed: {src} ({tag})")
    if proc.stderr.strip():
        sys.stderr.write(proc.stderr)
    return obj


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mcuboot", required=True)
    ap.add_argument("--include", required=True,
                    help="directory holding pqverify.h")
    ap.add_argument("--cc", default="arm-none-eabi-gcc")
    ap.add_argument("--size", default="arm-none-eabi-size")
    args = ap.parse_args()

    if shutil.which(args.cc) is None or shutil.which(args.size) is None:
        # "not measured" is a result. An estimate is not.
        print(f"footprint: not measured -- {args.cc} or {args.size} is not on "
              f"PATH. Install an arm-none-eabi toolchain and re-run; this "
              f"script prints no number it did not get from `size`.")
        return 0

    includes = [
        # Ahead of everything, so its mcuboot_config/ shadows the harness's
        # (which needs stdio). See freestanding/README.md.
        os.path.join(HERE, "freestanding"),
        os.path.join(args.mcuboot, "boot/bootutil/include"),
        os.path.join(args.mcuboot, "boot/bootutil/src"),
        os.path.join(HERE, "csupport"),
        args.include,
    ]
    validate = os.path.join(args.mcuboot, "boot/bootutil/src/image_validate.c")
    lms = os.path.join(args.mcuboot, "boot/bootutil/src/image_lms.c")

    cc_version = subprocess.run([args.cc, "--version"], check=True,
                                capture_output=True, text=True
                                ).stdout.splitlines()[0]
    print(f"measured with: {cc_version}")
    print(f"flags: {' '.join(CFLAGS)}")
    print()

    with tempfile.TemporaryDirectory() as outdir:
        for cpu_name, cpu_flags in CPUS:
            print(f"-- {cpu_name} " + "-" * (58 - len(cpu_name)))
            rows = []

            v_lms = sections(args.size, compile_one(
                args.cc, cpu_flags, LMS_DEFS, validate, includes, outdir,
                f"{cpu_name}-validate-lms"))
            v_ed = sections(args.size, compile_one(
                args.cc, cpu_flags, ED25519_DEFS, validate, includes, outdir,
                f"{cpu_name}-validate-ed"))
            o_lms = sections(args.size, compile_one(
                args.cc, cpu_flags, LMS_DEFS, lms, includes, outdir,
                f"{cpu_name}-image-lms"))
            # The ed25519 baseline's own backend object (image_ed25519.c) is
            # not measured: it needs a curve25519/mbedTLS header this script
            # does not provide. The delta below therefore charges LMS for the
            # whole of image_lms.c while crediting ed25519 with nothing for
            # image_ed25519.c, which makes it an upper bound rather than a
            # like-for-like figure. It is reported that way on purpose.

            rows.append(("image_validate.o, ed25519 (baseline)", v_ed))
            rows.append(("image_validate.o, LMS", v_lms))
            rows.append(("image_lms.o (new file)", o_lms))

            width = max(len(name) for name, _ in rows)
            print(f"  {'':{width}}  {'.text':>8} {'.rodata':>8} "
                  f"{'.data':>7} {'.bss':>7}")
            for name, s in rows:
                print(f"  {name:{width}}  {s['.text']:>8} {s['.rodata']:>8} "
                      f"{s['.data']:>7} {s['.bss']:>7}")

            d_text = (v_lms[".text"] + o_lms[".text"]) - v_ed[".text"]
            d_rodata = (v_lms[".rodata"] + o_lms[".rodata"]) - v_ed[".rodata"]
            d_bss = (v_lms[".bss"] + o_lms[".bss"]) - v_ed[".bss"]
            print()
            print("  MCUboot-side delta vs the ed25519 baseline"
                  " (an upper bound -- see below):")
            print(f"    .text   {d_text:+d} bytes")
            print(f"    .rodata {d_rodata:+d} bytes")
            print(f"    .bss    {d_bss:+d} bytes"
                  f"  (the signature buffer, MCUBOOT_SIGN_LMS_SIG_MAX_LEN)")
            print()
            print("  Not included above, and not estimated here:")
            print("    - libpqverify.a's own flash cost (link-time; measured")
            print("      by `make measure` at the repository root)")
            print("    - image_ed25519.c, the baseline's own backend object,")
            print("      which needs a crypto backend header this script does")
            print("      not provide -- so the .text delta above is charged")
            print("      entirely to LMS and is an upper bound")
            print("    - stack and cycles, which an object file cannot show")
            print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
