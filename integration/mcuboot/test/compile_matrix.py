#!/usr/bin/env python3
"""Compile the patched sources under every configuration the patch can select.

SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Alienbeing LLC

The host harness exercises one configuration: Pure, streamed, no swap offset.
The preprocessor matrix is larger than that, and a branch that is never
compiled is a branch that does not work. This target compiles -- with -Werror,
for a Cortex-M target, freestanding -- each combination the Kconfig can
produce, plus the two it is supposed to refuse.

Compiling is not testing. These configurations are *not* run, and the note in
UPSTREAMING.md saying so stands. What this rules out is the class of mistake
that only shows up when somebody turns an option on.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

BASE = [
    "-DMCUBOOT_USE_CUSTOM_CRYPTO",
    "-DMCUBOOT_IMAGE_NUMBER=1",
    "-DMCUBOOT_MAX_IMG_SECTORS=128",
    "-DMCUBOOT_VALIDATE_PRIMARY_SLOT",
    "-DMCUBOOT_SIGN_KEY_COUNT=1",
    "-DMCUBOOT_SIGN_LMS",
    "-DMCUBOOT_SIGN_LMS_SIG_MAX_LEN=1456",
]

CFLAGS = ["-std=c11", "-Os", "-ffreestanding", "-Wall", "-Wextra", "-Werror",
          "-Wno-unused-parameter", "-c"]

# Two warnings that MCUboot's own fault_injection_hardening.h trips as soon as
# a FIH profile is enabled, in code this patch does not touch:
#
#   -Wignored-qualifiers       fih_int / fih_ret are volatile-qualified, and
#                              every function returning one -- across image.h,
#                              security_cnt.h and more -- draws the warning.
#   -Wunused-but-set-variable  fih_delay()'s `int foo = 0;` at
#                              fault_injection_hardening.h:158 (profile HIGH).
#
# Relaxing exactly these two, only on the FIH rows, is the honest way to report
# that those configurations build: pretending they fail would be wrong, and
# dropping -Werror everywhere would stop the rows from checking anything.
FIH_RELAX = ["-Wno-ignored-qualifiers", "-Wno-unused-but-set-variable"]

# (label, extra defines, must-compile?)
CASES = [
    ("Pure, streamed (the Kconfig default)",
     ["-DMCUBOOT_SIGN_PURE", "-DMCUBOOT_SIGN_PURE_STREAMED",
      "-DMCUBOOT_FIH_PROFILE_OFF"], True),
    ("Pure, streamed, swap-using-offset",
     ["-DMCUBOOT_SIGN_PURE", "-DMCUBOOT_SIGN_PURE_STREAMED",
      "-DMCUBOOT_SWAP_USING_OFFSET", "-DMCUBOOT_FIH_PROFILE_OFF"], True),
    ("Pure, mapped flash (streamed off)",
     ["-DMCUBOOT_SIGN_PURE", "-DMCUBOOT_FIH_PROFILE_OFF"], True),
    ("not Pure: signature over the digest",
     ["-DMCUBOOT_FIH_PROFILE_OFF"], True),
    ("not Pure, MCUBOOT_HW_KEY",
     ["-DMCUBOOT_HW_KEY", "-DMCUBOOT_FIH_PROFILE_OFF"], True),
    ("not Pure, hardware rollback protection",
     ["-DMCUBOOT_HW_ROLLBACK_PROT", "-DMCUBOOT_FIH_PROFILE_OFF"], True),
    ("Pure, streamed, TLV allow-list",
     ["-DMCUBOOT_SIGN_PURE", "-DMCUBOOT_SIGN_PURE_STREAMED",
      "-DMCUBOOT_USE_TLV_ALLOW_LIST", "-DMCUBOOT_FIH_PROFILE_OFF"], True),
    ("Pure, streamed, FIH profile medium",
     ["-DMCUBOOT_SIGN_PURE", "-DMCUBOOT_SIGN_PURE_STREAMED",
      "-DMCUBOOT_FIH_PROFILE_MEDIUM"] + FIH_RELAX, True),
    ("Pure, streamed, FIH profile high",
     ["-DMCUBOOT_SIGN_PURE", "-DMCUBOOT_SIGN_PURE_STREAMED",
      "-DMCUBOOT_FIH_PROFILE_HIGH"] + FIH_RELAX, True),
    # The two the patch refuses on purpose. A silent success here would mean
    # the #error guards had been lost.
    ("MCUBOOT_BUILTIN_KEY (must be refused)",
     ["-DMCUBOOT_SIGN_PURE", "-DMCUBOOT_SIGN_PURE_STREAMED",
      "-DMCUBOOT_BUILTIN_KEY", "-DMCUBOOT_FIH_PROFILE_OFF"], False),
    ("MCUBOOT_ENC_IMAGES (must be refused)",
     ["-DMCUBOOT_ENC_IMAGES", "-DMCUBOOT_FIH_PROFILE_OFF"], False),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mcuboot", required=True)
    ap.add_argument("--include", required=True)
    ap.add_argument("--cc", default="arm-none-eabi-gcc")
    ap.add_argument("--cpu", default="cortex-m33")
    args = ap.parse_args()

    if shutil.which(args.cc) is None:
        print(f"compile matrix: not run -- {args.cc} is not on PATH.")
        return 0

    includes = []
    for path in (os.path.join(HERE, "freestanding"),
                 os.path.join(args.mcuboot, "boot/bootutil/include"),
                 os.path.join(args.mcuboot, "boot/bootutil/src"),
                 os.path.join(HERE, "csupport"),
                 args.include):
        includes += ["-I", path]

    sources = [
        os.path.join(args.mcuboot, "boot/bootutil/src/image_validate.c"),
        os.path.join(args.mcuboot, "boot/bootutil/src/image_lms.c"),
        os.path.join(args.mcuboot, "boot/bootutil/src/bootutil_find_key.c"),
    ]

    failures = 0
    print(f"{args.cc}, -mcpu={args.cpu}, {' '.join(CFLAGS)}")
    print()
    with tempfile.TemporaryDirectory() as outdir:
        for label, extra, must_compile in CASES:
            ok = True
            message = ""
            for index, src in enumerate(sources):
                cmd = ([args.cc, f"-mcpu={args.cpu}", "-mthumb",
                        "-mfloat-abi=soft"] + CFLAGS + BASE + extra + includes
                       + [src, "-o", os.path.join(outdir, f"m{index}.o")])
                proc = subprocess.run(cmd, capture_output=True, text=True)
                if proc.returncode != 0:
                    ok = False
                    message = proc.stderr.strip().splitlines()
                    message = message[0] if message else "(no diagnostic)"
                    break
            if ok == must_compile:
                verdict = "compiles" if ok else "refused, as intended"
                print(f"  ok   {label:44s} {verdict}")
            else:
                failures += 1
                if must_compile:
                    print(f"FAIL {label:44s} does not compile",
                          file=sys.stderr)
                    print(f"       {message}", file=sys.stderr)
                else:
                    print(f"FAIL {label:44s} compiled; the #error guard is "
                          f"gone", file=sys.stderr)

    print()
    print("all configurations behaved as required" if failures == 0
          else "FAILURES PRESENT")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
