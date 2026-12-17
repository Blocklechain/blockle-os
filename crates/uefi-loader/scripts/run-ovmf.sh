#!/usr/bin/env bash
#
# run-ovmf.sh — boot the Phase-3 x86-64 UEFI loader under QEMU + OVMF and read
# its serial output back as a pass/fail verdict.
#
# This is the qemu-ci lane of the Phase-3 UEFI loader (docs/phase3-boot-image.md
# §3). It does exactly one thing and refuses to pretend it did more: it stages
# an ESP with the built .efi at EFI\BOOT\BOOTX64.EFI, launches
# `qemu-system-x86_64 -machine q35` with OVMF on pflash and the ESP as a FAT
# drive, captures the 16550 serial console, and decides — from markers in that
# console, never from a timeout or an assumption — whether the run passed.
#
# It mirrors the Phase-2 gate contract (ci-phase2/run-qemu.sh) so the two cannot
# drift:
#
#   PASS  iff  the sentinel line "END" was printed
#        AND   "RESULT=PASS" is present
#        AND   "RESULT=FAIL" is NOT present
#        AND   no panic/abort marker is present
#
#   FAIL otherwise — including a clean run that printed no verdict at all. A run
#        that neither passed nor declared itself is inconclusive and treated as
#        a failure: "QEMU exited 0" is not the claim "it verified the image and
#        refused the tampered one". Nothing is filled in.
#
# Honesty: under QEMU-TCG this is functional correctness + image size only. OVMF
# is unmeasured; UEFI Secure Boot is not the mechanism; no cycle/time/energy
# figure is produced. See the loader's own preamble, printed every boot.
#
# Usage:
#   run-ovmf.sh --efi <path-to.efi> [--mode run|verify]
# Environment:
#   OVMF_CODE, OVMF_VARS   explicit firmware paths (else common locations are
#                          searched); QEMU_TIMEOUT (default 60s).

set -u

EFI=""
MODE="verify"

while [ $# -gt 0 ]; do
	case "$1" in
		--efi) EFI="$2"; shift 2 ;;
		--mode) MODE="$2"; shift 2 ;;
		*) echo "run-ovmf.sh: unknown argument: $1" >&2; exit 2 ;;
	esac
done

if [ -z "$EFI" ] || [ ! -f "$EFI" ]; then
	echo "run-ovmf.sh: --efi must name a built .efi (got: '${EFI:-}')" >&2
	exit 2
fi

QEMU="${QEMU:-qemu-system-x86_64}"
QEMU_TIMEOUT="${QEMU_TIMEOUT:-60}"

# -- locate OVMF -------------------------------------------------------------
#
# A read-only CODE image and a writable VARS image. If the caller did not name
# them, search the usual Homebrew / Debian / Fedora / Arch locations. "Could not
# find OVMF" is reported as not-measured and exits 0 under `run`, but fails
# under `verify`, because a gate that cannot run must not read as a pass.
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
	echo "run-ovmf.sh: OVMF firmware not found."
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

# -- stage a scratch ESP + a writable copy of VARS ---------------------------
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/esp/EFI/BOOT"
cp "$EFI" "$WORK/esp/EFI/BOOT/BOOTX64.EFI"
# payload.bin/payload.sig are only read by an --features esp build; the default
# build uses the embedded RFC 8554 vector, so an empty ESP is the normal case.
cp "$OVMF_VARS" "$WORK/OVMF_VARS.fd"
chmod u+w "$WORK/OVMF_VARS.fd"

# -- run ---------------------------------------------------------------------
#
#  q35          modern chipset; the 16550 at 0x3F8 is present and OVMF mirrors
#               its console to it
#  -serial stdio  the serial line arrives on stdout, where the markers are read
#  isa-debug-exit a qemu-exit build writes it to exit 33 on success; a plain
#               build ignores it and parks on hlt, which is why `run` relies on
#               the timeout and the serial markers rather than the exit code
LOG="$WORK/serial.log"
QEMU_ARGS=(
	-machine q35 -m 256 -display none -vga none -net none -no-reboot
	-drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
	-drive "if=pflash,format=raw,file=$WORK/OVMF_VARS.fd"
	-drive "format=raw,file=fat:rw:$WORK/esp"
	-serial stdio
	-device isa-debug-exit,iobase=0xf4,iosize=0x04
)

echo "run-ovmf.sh: $QEMU -machine q35 ... (timeout ${QEMU_TIMEOUT}s)"
echo "  CODE=$OVMF_CODE"
echo "  VARS=$OVMF_VARS (writable copy)"
echo "  ESP =$WORK/esp/EFI/BOOT/BOOTX64.EFI"
echo "----- serial -----"

# `timeout` kills the plain (hlt-parking) build; a qemu-exit build exits first.
# tee so the operator sees the log live and the parser reads the capture.
if command -v timeout >/dev/null 2>&1; then
	timeout "${QEMU_TIMEOUT}" "$QEMU" "${QEMU_ARGS[@]}" 2>&1 | tee "$LOG"
else
	"$QEMU" "${QEMU_ARGS[@]}" 2>&1 | tee "$LOG"
fi
echo "------------------"

# -- verdict -----------------------------------------------------------------
if grep -qiE 'panic|abort|exception handler|!!!! X64 Exception' "$LOG"; then
	echo "RESULT=FAIL (fault/panic marker in the log)"
	exit 1
fi
if ! grep -q 'END' "$LOG"; then
	echo "RESULT=FAIL (no END sentinel — run did not complete)"
	exit 1
fi
if grep -q 'RESULT=FAIL' "$LOG"; then
	echo "RESULT=FAIL (loader reported a failing check)"
	exit 1
fi
if grep -q 'RESULT=PASS' "$LOG"; then
	echo "RESULT=PASS (loader verified the image and refused the negatives)"
	exit 0
fi

echo "RESULT=FAIL (inconclusive: completed but printed no RESULT= verdict)"
exit 1
