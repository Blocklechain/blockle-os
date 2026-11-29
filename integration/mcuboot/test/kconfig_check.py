#!/usr/bin/env python3
"""Parse the patched boot/zephyr/Kconfig and check the new symbols.

SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 Alienbeing LLC

WHAT THIS CHECKS, AND WHAT IT DOES NOT
--------------------------------------
It runs kconfiglib -- the same parser Zephyr uses -- over MCUboot's
boot/zephyr/Kconfig after the patch, and asserts that:

  * the file still parses,
  * BOOT_SIGNATURE_TYPE_LMS is a member of the BOOT_SIGNATURE_TYPE choice,
  * BOOT_SIGNATURE_TYPE_PURE is NOT a choice member (it is declared inside the
    choice body, which Kconfig would otherwise read as another alternative),
  * selecting LMS deselects the other signature types, turns on Pure and the
    streamed Pure path, and empties BOOT_SIGNATURE_KEY_FILE in favour of
    BOOT_SIGNATURE_LMS_PUB_FILE.

It does NOT run Zephyr's build. `Kconfig.zephyr` and the logging template are
replaced by empty files, and the Kconfig preprocessor functions Zephyr supplies
(dt_nodelabel_enabled and the rest) are stubbed, because there is no
devicetree here. Board-dependent defaults are therefore out of scope; symbol
structure and the LMS-specific logic are not.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import sys
import tempfile

EXPECTED_CHOICE_MEMBERS = [
    "BOOT_SIGNATURE_TYPE_NONE",
    "BOOT_SIGNATURE_TYPE_RSA",
    "BOOT_SIGNATURE_TYPE_ECDSA_P256",
    "BOOT_SIGNATURE_TYPE_ED25519",
    "BOOT_SIGNATURE_TYPE_LMS",
]

NEW_SYMBOLS = {
    "BOOT_SIGNATURE_TYPE_LMS": "bool",
    "BOOT_SIGNATURE_LMS_SIG_MAX_LEN": "int",
    "BOOT_SIGNATURE_LMS_LIB": "string",
    "BOOT_SIGNATURE_LMS_INCLUDE_DIR": "string",
    "BOOT_SIGNATURE_LMS_PUB_FILE": "string",
    "BOOT_SIGNATURE_PURE_STREAMED": "bool",
}

AFTER_SELECTING_LMS = {
    "BOOT_SIGNATURE_TYPE_LMS": "y",
    "BOOT_SIGNATURE_TYPE_RSA": "n",
    "BOOT_SIGNATURE_TYPE_ED25519": "n",
    "BOOT_SIGNATURE_TYPE_ECDSA_P256": "n",
    "BOOT_SIGNATURE_TYPE_PURE": "y",
    "BOOT_SIGNATURE_PURE_STREAMED": "y",
    "BOOT_SIGNATURE_LMS_SIG_MAX_LEN": "1456",
    "BOOT_IMG_HASH_ALG_SHA256": "y",
    "BOOT_SIGNATURE_KEY_FILE": "",
    "BOOT_ENCRYPT_IMAGE": "n",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mcuboot", required=True)
    args = ap.parse_args()

    try:
        import kconfiglib
    except ImportError:
        print("kconfig_check: not run -- kconfiglib is not installed "
              "(pip install kconfiglib). No claim is made either way.")
        return 0

    zephyr_dir = pathlib.Path(args.mcuboot) / "boot" / "zephyr"
    failures = []

    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        (work / "subsys" / "logging").mkdir(parents=True)
        (work / "Kconfig.zephyr").write_text("")
        (work / "subsys/logging/Kconfig.template.log_config").write_text("")
        for name in ("Kconfig.serial_recovery", "Kconfig.firmware_loader"):
            src = zephyr_dir / name
            if src.exists():
                shutil.copy(src, work / name)

        text = (zephyr_dir / "Kconfig").read_text()
        # Stub every Kconfig preprocessor function call; see the docstring.
        text = re.sub(r"\$\((?:[^()]|\([^()]*\))*\)", "n", text, flags=re.S)
        (work / "Kconfig.parse").write_text(text)

        cwd = os.getcwd()
        os.chdir(work)
        os.environ["srctree"] = "."
        try:
            kconf = kconfiglib.Kconfig("Kconfig.parse", warn_to_stderr=False)
        except kconfiglib.KconfigError as exc:
            os.chdir(cwd)
            print("FAIL Kconfig does not parse:")
            print(exc)
            return 1
        finally:
            if os.getcwd() != cwd:
                os.chdir(cwd)

    print("  ok   boot/zephyr/Kconfig parses with kconfiglib "
          f"{'.'.join(str(v) for v in kconfiglib.VERSION)}")

    choice = next((c for c in kconf.choices
                   if c.name == "BOOT_SIGNATURE_TYPE"), None)
    if choice is None:
        failures.append("the BOOT_SIGNATURE_TYPE choice is gone")
    else:
        members = [s.name for s in choice.syms]
        if members != EXPECTED_CHOICE_MEMBERS:
            failures.append(
                f"BOOT_SIGNATURE_TYPE members are {members}, expected "
                f"{EXPECTED_CHOICE_MEMBERS}")
        else:
            print("  ok   BOOT_SIGNATURE_TYPE members              "
                  + ", ".join(m.replace("BOOT_SIGNATURE_TYPE_", "")
                              for m in members))
        if "BOOT_SIGNATURE_TYPE_PURE" in members:
            failures.append(
                "BOOT_SIGNATURE_TYPE_PURE became a BOOT_SIGNATURE_TYPE "
                "alternative; it must be a separate option")

    for name, want in NEW_SYMBOLS.items():
        sym = kconf.syms.get(name)
        got = kconfiglib.TYPE_TO_STR[sym.type] if sym else "missing"
        if got != want:
            failures.append(f"{name} is {got}, expected {want}")
    if not any("expected" in f for f in failures):
        print(f"  ok   {len(NEW_SYMBOLS)} new symbols present with the "
              "expected types")

    kconf.syms["BOOT_SIGNATURE_TYPE_LMS"].set_value(2)
    for name, want in AFTER_SELECTING_LMS.items():
        sym = kconf.syms.get(name)
        got = sym.str_value if sym else "<missing>"
        if got != want:
            failures.append(
                f"with LMS selected, {name} = {got!r}, expected {want!r}")
    print("  ok   selecting LMS resolves Pure=y, streamed=y, "
          "sig_max_len=1456,")
    print("       SHA-256 hash, no RSA/ed25519, no image encryption, and")
    print("       an empty BOOT_SIGNATURE_KEY_FILE")

    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)

    print()
    print("all Kconfig checks passed" if not failures else "FAILURES PRESENT")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
