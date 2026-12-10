#!/usr/bin/env bash
#
# run-uefi.sh — boot the Phase-3 x86-64 UEFI loader under QEMU + OVMF and turn
# its serial output into a pass/fail verdict.
#
# This is the UEFI half of the ci-gates lane for the Phase-3 bring-up scoped in
# docs/phase3-boot-image.md (§3 uefi_approach, §5 measurable_under_qemu). It
# does one thing: it assembles an EFI System Partition with the built
# `blockle-boot-uefi` image at EFI/BOOT/BOOTX64.EFI, boots it on firmware
# (OVMF) under `qemu-system-x86_64 -machine q35`, captures the serial console,
# and decides PASS/FAIL from markers in that console — never from a timeout or
# an assumption.
#
# Unlike the PVH stub (which is handed control with paging off and does its own
# mode switch), the UEFI loader comes up AFTER firmware has set up a stack and
# identity map. Its job is purely locate -> verify -> hand off: it locates the
# next-stage payload + detached signature, builds a TrustRoot from a compiled-in
# or UEFI-variable root, calls pqverify, and ONLY on Authorization::Verified
# calls ExitBootServices and hands off. A rejection stops with a logged reason
# and transfers nothing.
#
# The launch shape mirrors docs/phase3-boot-image.md §3:
#
#   qemu-system-x86_64 -machine q35 -m 256 -display none -serial stdio \
#     -no-reboot -net none \
#     -drive if=pflash,format=raw,readonly=on,file=OVMF_CODE.fd \
#     -drive if=pflash,format=raw,file=<writable copy of OVMF_VARS.fd> \
#     -drive format=raw,file=fat:rw:<esp>
#
# -----------------------------------------------------------------------------
# What this lane establishes, and what it does NOT
# -----------------------------------------------------------------------------
#
# Establishes (functional correctness + image size, under TCG emulation only):
#   * the loader boots through real UEFI firmware (OVMF) on q35;
#   * it verifies a signed payload through pqverify and refuses a bad one;
#   * it reaches ExitBootServices / handoff ONLY on a Verified verdict.
#
# Does NOT establish, and no amount of QEMU-TCG could (docs/phase3-boot-image.md
# §needs_silicon): cycles, wall-clock or energy (this script NEVER emits such a
# number); OVMF's own integrity / platform root of trust; UEFI Secure Boot
# (PK/KEK/db) key enrolment; or TPM/PCR measured boot. UEFI Secure Boot is NOT
# the mechanism here — BlockleOS brings its own pqverify gate; and OVMF itself
# is unmeasured, so the loader closes the trust gap for the NEXT stage, not for
# itself, absent a hardware root.
#
# -----------------------------------------------------------------------------
# The serial contract this script reads
# -----------------------------------------------------------------------------
#
# The loader is expected to print a bracketed run on the serial console (OVMF
# mirrors the UEFI console to the 16550 at 0x3F8, which `-serial stdio` puts on
# stdout) and to end with a sentinel line ($SENTINEL, default "END"). The
# verdict is:
#
#   PASS  iff  the sentinel line was printed
#        AND   no fault marker is present (PANIC | EFI_ERROR | triple fault)
#        AND   a line "RESULT=PASS" is present
#        AND   if REQUIRE_EXITBS=1 (default), an ExitBootServices marker
#              ($EXITBS_MARK) is present — the loader only exits boot services
#              on a Verified verdict, so its presence is the evidence that a
#              verify actually authorised the handoff.
#
#   FAIL  if a line "RESULT=FAIL" is present, or a fault marker is present, or
#         the run finished without a RESULT= line (inconclusive is a failure).
#
# A loader that runs the valid-payload case plus the bad-payload (tampered /
# wrong-key) rejection and confirms both behaved should print `RESULT=PASS`
# just before its sentinel. For a rejection-only smoke test, set
# REQUIRE_EXITBS=0 and expect `RESULT=PASS` from a loader that declares the
# refusal correct without exiting boot services.
#
# -----------------------------------------------------------------------------
# Usage
# -----------------------------------------------------------------------------
#
#   ci-phase3/run-uefi.sh <blockle-boot-uefi.efi>
#   UEFI_EFI=<...efi> ci-phase3/run-uefi.sh
#
# Environment overrides (all optional):
#
#   QEMU_BIN        qemu system binary             (default: qemu-system-x86_64)
#   QEMU_MACHINE    -machine value                 (default: q35)
#   QEMU_TIMEOUT    seconds before giving up       (default: 90)
#   SENTINEL        end-of-run line to require       (default: END)
#   REQUIRE_EXITBS  require the ExitBootServices marker (default: 1)
#   EXITBS_MARK     that marker's regex            (default: ^EXITBOOTSERVICES=ok)
#   OVMF_CODE       path to OVMF_CODE firmware      (default: autodetected)
#   OVMF_VARS       path to OVMF_VARS template      (default: autodetected)
#   ESP_EXTRA_DIR   a directory copied into the ESP root (payload + .sig, etc.)
#   LOG_FILE        where to write captured output (default: a temp file)
#
# Exit status: 0 PASS, 1 FAIL/inconclusive, 2 usage error, 3 could-not-run
# (QEMU / q35 / OVMF absent — tolerant, never read as PASS or a broken tree),
# 124 timeout.

set -euo pipefail

readonly QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
readonly QEMU_MACHINE="${QEMU_MACHINE:-q35}"
readonly QEMU_TIMEOUT="${QEMU_TIMEOUT:-90}"
readonly SENTINEL="${SENTINEL:-END}"
readonly REQUIRE_EXITBS="${REQUIRE_EXITBS:-1}"
readonly EXITBS_MARK="${EXITBS_MARK:-ExitBootServices complete}"

die() {
	echo "run-uefi.sh: error: $*" >&2
	exit 2
}

skip() {
	echo "run-uefi.sh: could not run — $*" >&2
	exit 3
}

# Everything we create goes in one temp dir we can clean up.
WORK=""
cleanup() { [ -n "$WORK" ] && rm -rf "$WORK" 2>/dev/null || true; }
trap cleanup EXIT

# --- resolve the .efi ---------------------------------------------------------

EFI="${1:-${UEFI_EFI:-}}"
[ -n "$EFI" ] || die "no image given. Pass the blockle-boot-uefi .efi as \$1 or set UEFI_EFI."
[ -f "$EFI" ] || die "image not found: $EFI"

# --- preflight: QEMU and the machine ------------------------------------------

command -v "$QEMU_BIN" >/dev/null 2>&1 || skip "$QEMU_BIN is not on PATH."

if ! "$QEMU_BIN" -machine help 2>/dev/null | grep -qiw "$QEMU_MACHINE"; then
	skip "$QEMU_BIN does not model '$QEMU_MACHINE' in this build."
fi

# --- locate OVMF --------------------------------------------------------------
#
# OVMF is split into CODE (firmware, read-only) and VARS (the NV variable store,
# which must be writable, so it is always copied). Package layouts differ across
# distros and Homebrew, so a found pair is reported; nothing is guessed silently.
find_ovmf() {
	# $1 = the override (may be empty); $2... = candidate paths.
	local override="$1"; shift
	if [ -n "$override" ]; then
		[ -f "$override" ] && { echo "$override"; return 0; }
		return 1
	fi
	local p
	for p in "$@"; do
		[ -f "$p" ] && { echo "$p"; return 0; }
	done
	return 1
}

CODE="$(find_ovmf "${OVMF_CODE:-}" \
	/usr/share/OVMF/OVMF_CODE_4M.fd \
	/usr/share/OVMF/OVMF_CODE.fd \
	/usr/share/OVMF/OVMF_CODE.secboot.fd \
	/usr/share/edk2/x64/OVMF_CODE.4m.fd \
	/usr/share/edk2/x64/OVMF_CODE.fd \
	/usr/share/edk2-ovmf/x64/OVMF_CODE.fd \
	/usr/share/qemu/OVMF_CODE.fd \
	/opt/homebrew/share/qemu/edk2-x86_64-code.fd \
	/usr/local/share/qemu/edk2-x86_64-code.fd \
	|| true)"

VARS_TMPL="$(find_ovmf "${OVMF_VARS:-}" \
	/usr/share/OVMF/OVMF_VARS_4M.fd \
	/usr/share/OVMF/OVMF_VARS.fd \
	/usr/share/edk2/x64/OVMF_VARS.4m.fd \
	/usr/share/edk2/x64/OVMF_VARS.fd \
	/usr/share/edk2-ovmf/x64/OVMF_VARS.fd \
	/usr/share/qemu/OVMF_VARS.fd \
	/opt/homebrew/share/qemu/edk2-i386-vars.fd \
	/usr/local/share/qemu/edk2-i386-vars.fd \
	|| true)"

[ -n "$CODE" ] || skip "OVMF_CODE firmware not found. Install OVMF (Debian/Ubuntu: 'apt install ovmf'; Fedora: 'edk2-ovmf'; Homebrew ships it with qemu) or set OVMF_CODE/OVMF_VARS."
[ -n "$VARS_TMPL" ] || skip "OVMF_VARS template not found next to OVMF_CODE ($CODE). Set OVMF_VARS to its path."

# --- assemble the ESP + a writable VARS copy ----------------------------------

WORK="$(mktemp -d "${TMPDIR:-/tmp}/phase3-uefi-XXXXXX")"
ESP="$WORK/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$EFI" "$ESP/EFI/BOOT/BOOTX64.EFI"

# Optional extra ESP payload (the next-stage image + its detached .sig, when the
# loader reads them from the ESP rather than from an embedded blob).
if [ -n "${ESP_EXTRA_DIR:-}" ]; then
	[ -d "$ESP_EXTRA_DIR" ] || die "ESP_EXTRA_DIR is not a directory: $ESP_EXTRA_DIR"
	cp -R "$ESP_EXTRA_DIR"/. "$ESP"/
fi

# VARS must be writable; the distro template is read-only, so copy it.
VARS="$WORK/OVMF_VARS.fd"
cp "$VARS_TMPL" "$VARS"
chmod u+w "$VARS"

if [ -n "${LOG_FILE:-}" ]; then
	LOG="$LOG_FILE"
	mkdir -p "$(dirname "$LOG")"
else
	LOG="$WORK/serial.log"
fi

# A non-fatal sanity note on the .efi format, when a reader is available.
if command -v file >/dev/null 2>&1; then
	case "$(file -b "$EFI" 2>/dev/null)" in
	*PE32+*|*EFI*|*MS-DOS*) : ;;
	*) echo "run-uefi.sh: note: '$EFI' does not look like a PE/COFF EFI application" >&2 ;;
	esac
fi

echo "run-uefi.sh: $QEMU_BIN -machine $QEMU_MACHINE  <-  $EFI"
echo "run-uefi.sh: OVMF_CODE=$CODE"
echo "run-uefi.sh: OVMF_VARS(template)=$VARS_TMPL (writable copy: $VARS)"
echo "run-uefi.sh: ESP=$ESP, timeout ${QEMU_TIMEOUT}s, sentinel '${SENTINEL}', require_exitbs=${REQUIRE_EXITBS}, log $LOG"

# --- launch -------------------------------------------------------------------
#
# Output to a file, never a pipe; stdin from /dev/null — same deadlock-avoidance
# as the MCU lane. `fat:rw:<dir>` is QEMU's virtual FAT: it serves the directory
# as a read/write FAT image, so no mkfs/mtools is needed to build the ESP.

set +e
"$QEMU_BIN" \
	-machine "$QEMU_MACHINE" \
	-m 256 \
	-display none \
	-no-reboot \
	-net none \
	-serial stdio \
	-drive if=pflash,format=raw,readonly=on,file="$CODE" \
	-drive if=pflash,format=raw,file="$VARS" \
	-drive format=raw,file="fat:rw:$ESP" \
	-device isa-debug-exit,iobase=0xf4,iosize=0x04 \
	</dev/null >"$LOG" 2>&1 &
QEMU_PID=$!
set -e

waited=0
timed_out=0
while kill -0 "$QEMU_PID" 2>/dev/null; do
	if [ "$waited" -ge "$QEMU_TIMEOUT" ]; then
		timed_out=1
		kill "$QEMU_PID" 2>/dev/null || true
		sleep 1
		kill -9 "$QEMU_PID" 2>/dev/null || true
		break
	fi
	sleep 1
	waited=$((waited + 1))
done
qemu_status=0
wait "$QEMU_PID" 2>/dev/null || qemu_status=$?

echo "----- serial output ------------------------------------------------------"
cat "$LOG"
echo "--------------------------------------------------------------------------"

if [ "$timed_out" -eq 1 ]; then
	# A build without the `qemu-exit` feature parks on `hlt` after printing its
	# verdict rather than exiting the process, so QEMU does not terminate on its
	# own and this timeout fires on a run that may well have PASSED. The verdict
	# is read from the console below, not from this timeout: if the loader
	# reached its sentinel the markers decide, and only a run with no sentinel is
	# failed as "never completed". (A `qemu-exit` build wired to the
	# isa-debug-exit device above exits cleanly and never reaches here.)
	echo "run-uefi.sh: note — QEMU did not self-terminate within ${QEMU_TIMEOUT}s;" >&2
	echo "run-uefi.sh: reading the verdict from the captured serial console instead." >&2
	echo "run-uefi.sh: (a plain, non-qemu-exit build parks on hlt after END; that is" >&2
	echo "run-uefi.sh: expected and not a failure if the sentinel was printed.)" >&2
fi

# --- decide the verdict from the console, not from the exit code --------------

verdict_fail() {
	echo "run-uefi.sh: FAIL — $*" >&2
	exit 1
}

if ! grep -q -- "^${SENTINEL}\$" "$LOG" && ! grep -q -- "^${SENTINEL}[[:space:]]*\$" "$LOG"; then
	verdict_fail "no '${SENTINEL}' sentinel: the output is partial and is discarded (qemu exit ${qemu_status})."
fi

if grep -Eq -- '(^| )PANIC\b' "$LOG" || grep -q -- 'EFI_ERROR' "$LOG" || grep -qi -- 'triple fault' "$LOG"; then
	verdict_fail "a fault/error marker is present ($(grep -Eo -- 'PANIC|EFI_ERROR|[Tt]riple fault' "$LOG" | head -1))."
fi

if grep -q -- '^RESULT=FAIL\b' "$LOG"; then
	verdict_fail "the loader declared RESULT=FAIL."
fi

if [ "$REQUIRE_EXITBS" = "1" ]; then
	grep -Eq -- "$EXITBS_MARK" "$LOG" \
		|| verdict_fail "REQUIRE_EXITBS=1 but no ExitBootServices marker (/$EXITBS_MARK/): a verify never authorised the handoff."
fi

if grep -q -- '^RESULT=PASS\b' "$LOG"; then
	echo "run-uefi.sh: PASS — loader declared RESULT=PASS and reached '${SENTINEL}'."
	exit 0
fi

verdict_fail "the run reached '${SENTINEL}' but printed no RESULT= line; nothing to pass on (inconclusive is a failure here)."
