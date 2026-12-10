#!/usr/bin/env bash
#
# run-ovmf-kernel.sh — the Phase-4 UEFI end-to-end runner.
#
# This is the second milestone run-ovmf.sh (Phase 3) deferred: boot the UEFI
# loader under QEMU + OVMF, have it VERIFY and then actually LOAD a kernel ELF
# and jump to it, and read the *kernel's* pass/fail verdict back off the serial
# line. Where run-ovmf.sh staged an empty ESP (the loader used its embedded
# RFC 8554 known-answer vector and only reported a verdict), this runner stages
# the next-stage kernel image and its detached signature on the ESP, so the
# `--features esp,kernel-handoff` loader locates them, verifies through
# `pqverify`, consumes the memory map from ExitBootServices, maps the verified
# kernel's PT_LOAD segments, and hands off.
#
# It does NOT replace run-ovmf.sh and does NOT change the Phase-3 gate; it is a
# separate, additive runner for the kernel-handoff build.
#
# The verdict contract is identical to run-ovmf.sh / ci-phase3, but the markers
# now come from the KERNEL (which prints RESULT=PASS / END after it has run its
# PQ-verified module-loading controls), not from the loader — on a successful
# handoff the loader diverges into the kernel and prints no RESULT= of its own:
#
#   PASS  iff  "END" was printed AND "RESULT=PASS" is present
#        AND   "RESULT=FAIL" is NOT present
#        AND   no panic/abort/exception marker is present
#   FAIL otherwise, including a run that completed but declared no verdict.
#        "QEMU exited" is never by itself a pass.
#
# Honesty: QEMU-TCG, functional correctness + size only. No cycle/wall-clock/
# energy figure. OVMF is unmeasured; UEFI Secure Boot is not the mechanism
# (pqverify is the gate). The kernel and loader print this every boot.
#
# Usage:
#   run-ovmf-kernel.sh --efi <loader.efi> --kernel <kernel.bin> --sig <kernel.sig> [--mode run|verify]
# Environment:
#   OVMF_CODE, OVMF_VARS   explicit firmware paths (else common locations are
#                          searched); QEMU_TIMEOUT (default 60s); QEMU override.

set -u

EFI=""
KERNEL=""
SIG=""
MODE="verify"

while [ $# -gt 0 ]; do
	case "$1" in
		--efi) EFI="$2"; shift 2 ;;
		--kernel) KERNEL="$2"; shift 2 ;;
		--sig) SIG="$2"; shift 2 ;;
		--mode) MODE="$2"; shift 2 ;;
		*) echo "run-ovmf-kernel.sh: unknown argument: $1" >&2; exit 2 ;;
	esac
done

if [ -z "$EFI" ] || [ ! -f "$EFI" ]; then
	echo "run-ovmf-kernel.sh: --efi must name a built loader .efi (got: '${EFI:-}')" >&2
	exit 2
fi
if [ -z "$KERNEL" ] || [ ! -f "$KERNEL" ]; then
	echo "run-ovmf-kernel.sh: --kernel must name a built kernel image (got: '${KERNEL:-}')" >&2
	exit 2
fi
if [ -z "$SIG" ] || [ ! -f "$SIG" ]; then
	echo "run-ovmf-kernel.sh: --sig must name the kernel's detached signature (got: '${SIG:-}')" >&2
	exit 2
fi

QEMU="${QEMU:-qemu-system-x86_64}"
QEMU_TIMEOUT="${QEMU_TIMEOUT:-60}"

# -- locate OVMF (same search as run-ovmf.sh) --------------------------------
find_first() { for p in "$@"; do [ -f "$p" ] && { echo "$p"; return 0; }; done; return 1; }

if [ -z "${OVMF_CODE:-}" ]; then
	OVMF_CODE="$(find_first \
		/usr/share/OVMF/OVMF_CODE.fd \
		/usr/share/OVMF/OVMF_CODE_4M.fd \
		/usr/share/edk2/x64/OVMF_CODE.4m.fd \
		/usr/share/edk2-ovmf/x64/OVMF_CODE.fd \
		/usr/share/qemu/edk2-x86_64-code.fd \
		/opt/homebrew/share/qemu/edk2-x86_64-code.fd \
		/usr/local/share/qemu/edk2-x86_64-code.fd || true)"
fi
if [ -z "${OVMF_VARS:-}" ]; then
	OVMF_VARS="$(find_first \
		/usr/share/OVMF/OVMF_VARS.fd \
		/usr/share/OVMF/OVMF_VARS_4M.fd \
		/usr/share/edk2/x64/OVMF_VARS.4m.fd \
		/usr/share/edk2-ovmf/x64/OVMF_VARS.fd \
		/usr/share/qemu/edk2-i386-vars.fd \
		/opt/homebrew/share/qemu/edk2-i386-vars.fd \
		/usr/local/share/qemu/edk2-i386-vars.fd || true)"
fi

if [ -z "${OVMF_CODE:-}" ] || [ -z "${OVMF_VARS:-}" ]; then
	echo "run-ovmf-kernel.sh: OVMF firmware not found."
	echo "  install it (Debian: apt install ovmf; Fedora: dnf install edk2-ovmf;"
	echo "  macOS: brew install qemu brings edk2-x86_64-code.fd), or pass"
	echo "  OVMF_CODE=... OVMF_VARS=... explicitly."
	if [ "$MODE" = "verify" ]; then
		echo "RESULT=FAIL (could not run: no OVMF)"
		exit 1
	fi
	echo "not measured — OVMF absent"
	exit 0
fi

# -- stage the ESP: loader + kernel + detached signature ---------------------
#
# The loader reads payload.bin / payload.sig from the root of the volume it was
# loaded from (crates/uefi-loader/src/esp.rs). Staging is simply dropping the
# kernel and its signature next to BOOTX64.EFI.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/esp/EFI/BOOT"
cp "$EFI" "$WORK/esp/EFI/BOOT/BOOTX64.EFI"
cp "$KERNEL" "$WORK/esp/payload.bin"
cp "$SIG" "$WORK/esp/payload.sig"
cp "$OVMF_VARS" "$WORK/OVMF_VARS.fd"
chmod u+w "$WORK/OVMF_VARS.fd"

# -- run (same QEMU shape as run-ovmf.sh) ------------------------------------
LOG="$WORK/serial.log"
QEMU_ARGS=(
	-machine q35 -m 256 -display none -vga none -net none -no-reboot
	-drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
	-drive "if=pflash,format=raw,file=$WORK/OVMF_VARS.fd"
	-drive "format=raw,file=fat:rw:$WORK/esp"
	-serial stdio
	-device isa-debug-exit,iobase=0xf4,iosize=0x04
)

echo "run-ovmf-kernel.sh: $QEMU -machine q35 ... (timeout ${QEMU_TIMEOUT}s)"
echo "  CODE  =$OVMF_CODE"
echo "  VARS  =$OVMF_VARS (writable copy)"
echo "  LOADER=$WORK/esp/EFI/BOOT/BOOTX64.EFI"
echo "  KERNEL=$WORK/esp/payload.bin ($(wc -c <"$KERNEL") bytes)"
echo "  SIG   =$WORK/esp/payload.sig ($(wc -c <"$SIG") bytes)"
echo "  NOTE  : loader must be built with --features esp,kernel-handoff"
echo "----- serial -----"

if command -v timeout >/dev/null 2>&1; then
	timeout "${QEMU_TIMEOUT}" "$QEMU" "${QEMU_ARGS[@]}" 2>&1 | tee "$LOG"
else
	"$QEMU" "${QEMU_ARGS[@]}" 2>&1 | tee "$LOG"
fi
echo "------------------"

# -- verdict (identical contract to run-ovmf.sh; markers are the kernel's) ---
if grep -qiE 'panic|abort|exception handler|!!!! X64 Exception' "$LOG"; then
	echo "RESULT=FAIL (fault/panic marker in the log)"
	exit 1
fi
if ! grep -q 'END' "$LOG"; then
	echo "RESULT=FAIL (no END sentinel — kernel did not complete; handoff may not have reached it)"
	exit 1
fi
if grep -q 'RESULT=FAIL' "$LOG"; then
	echo "RESULT=FAIL (kernel or loader reported a failing check)"
	exit 1
fi
if grep -q 'RESULT=PASS' "$LOG"; then
	echo "RESULT=PASS (loader verified + handed off; kernel booted and passed its controls)"
	exit 0
fi

echo "RESULT=FAIL (inconclusive: completed but printed no RESULT= verdict)"
exit 1
