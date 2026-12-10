#!/usr/bin/env bash
#
# run-qemu.sh — boot a Phase-2 STM32F405 board image under QEMU and read its
# semihosting output back as a pass/fail verdict.
#
# This is the qemu-ci lane of the Phase-2 bring-up documented in
# docs/phase2-stm32f4.md. It does exactly one thing and refuses to pretend it
# did more: it launches `qemu-system-arm -machine netduinoplus2` on a linked
# board ELF, captures the semihosting console, and decides — from markers in
# that console, never from a timeout or an assumption — whether the run passed.
#
# It deliberately mirrors `bench/src/firmware.rs`'s launch shape so the two
# cannot drift:
#
#   qemu-system-arm -machine netduinoplus2 -nographic \
#     -semihosting-config enable=on,target=native \
#     -kernel <image.elf>
#
# `netduinoplus2` instantiates QEMU's `stm32f405_soc` (Cortex-M4F + the real
# STM32F4 flash/SRAM map), which is the whole reason it is used here instead of
# the generic `mps2-an386` the size/stack bench runs on: the board enforces the
# part's actual addresses, so an image linked for the wrong map fails to boot
# *here* rather than booting on a map no real part has. The machine pins its own
# Cortex-M4F CPU and rejects `-cpu`, so none is passed.
#
# -----------------------------------------------------------------------------
# The semihosting contract this script reads
# -----------------------------------------------------------------------------
#
# The board image is expected to speak the same `key=value` semihosting protocol
# the existing measurement firmware uses (`bench/firmware/src/out.rs`): one
# character at a time via SYS_WRITEC (0x03), a run bracketed so its end is
# unambiguous, and SYS_EXIT (0x18) to stop the machine so QEMU terminates with a
# real exit status instead of hanging.
#
# Concretely, this script's verdict is:
#
#   PASS  iff  the sentinel line ($SENTINEL, default "END") was printed
#        AND   no fault/panic marker is present
#              (status=panic | status=hardfault | status=nmi | Lockup)
#        AND   a positive success signal is present, which is any ONE of:
#                * a line "RESULT=PASS"            (preferred explicit verdict)
#                * every numeric "status=<n>" line has n == 0
#
#   FAIL otherwise — including the case where the run finished cleanly but
#        printed no success signal at all. A run that neither passed nor
#        declared itself is reported as inconclusive and treated as a failure,
#        because "it exited 0" is not the same claim as "it verified the image
#        and refused the tampered one". This matches the repo rule: a result is
#        measured or it says so; nothing is filled in.
#
# A board image that wants a one-line verdict should print `RESULT=PASS` (or
# `RESULT=FAIL`) just before its sentinel. An image reusing the bench harness
# verbatim (which prints `status=0` and `END`) is accepted as-is.
#
# -----------------------------------------------------------------------------
# Usage
# -----------------------------------------------------------------------------
#
#   ci-phase2/run-qemu.sh <image.elf>
#   BOARD_IMAGE=<image.elf> ci-phase2/run-qemu.sh
#
# Environment overrides (all optional):
#
#   QEMU_BIN        qemu system binary            (default: qemu-system-arm)
#   QEMU_MACHINE    -machine value                (default: netduinoplus2)
#   QEMU_TIMEOUT    seconds before giving up      (default: 60)
#   SENTINEL        end-of-run line to require     (default: END)
#   LOG_FILE        where to write captured output (default: a temp file)
#
# Exit status: 0 on PASS, 1 on FAIL/inconclusive, 2 on usage/environment error,
# 124 on timeout (the image booted but never stopped itself).

set -euo pipefail

readonly QEMU_BIN="${QEMU_BIN:-qemu-system-arm}"
readonly QEMU_MACHINE="${QEMU_MACHINE:-netduinoplus2}"
readonly QEMU_TIMEOUT="${QEMU_TIMEOUT:-60}"
readonly SENTINEL="${SENTINEL:-END}"

die() {
	echo "run-qemu.sh: error: $*" >&2
	exit 2
}

# --- resolve the image --------------------------------------------------------

IMAGE="${1:-${BOARD_IMAGE:-}}"
[ -n "$IMAGE" ] || die "no image given. Pass the linked board ELF as \$1 or set BOARD_IMAGE."
[ -f "$IMAGE" ] || die "image not found: $IMAGE"

# --- resolve a log destination ------------------------------------------------

if [ -n "${LOG_FILE:-}" ]; then
	LOG="$LOG_FILE"
	mkdir -p "$(dirname "$LOG")"
else
	# Template ends in X's: BSD mktemp (macOS) rejects any suffix after them,
	# GNU mktemp accepts both. No ".log" suffix for that reason.
	LOG="$(mktemp "${TMPDIR:-/tmp}/phase2-qemu-XXXXXX")"
fi

# --- preflight: the tools and the machine must actually be present ------------

command -v "$QEMU_BIN" >/dev/null 2>&1 || die "$QEMU_BIN is not on PATH."

# Confirm the machine exists in THIS QEMU build before trusting a boot on it.
# docs/phase2-stm32f4.md flags the stm32f405 model's constants as
# "confirm on first boot"; the first half of that confirmation is that the
# machine is modelled at all.
if ! "$QEMU_BIN" -machine help 2>/dev/null | grep -qiw "$QEMU_MACHINE"; then
	die "$QEMU_BIN does not model '$QEMU_MACHINE'. Available Cortex-M4 STM32F4 machines:
$("$QEMU_BIN" -machine help 2>/dev/null | grep -i stm32f4 || echo '  (none found)')"
fi

# A non-fatal sanity note on the ELF's architecture, when a reader is available.
if command -v readelf >/dev/null 2>&1; then
	arch="$(readelf -h "$IMAGE" 2>/dev/null | awk -F: '/Machine:/ {gsub(/^[ \t]+/,"",$2); print $2}')"
	case "$arch" in
	*ARM*) : ;;
	"") : ;; # not an ELF readelf understands; let QEMU be the judge
	*) echo "run-qemu.sh: note: image Machine is '$arch', expected an ARM ELF" >&2 ;;
	esac
fi

echo "run-qemu.sh: $QEMU_BIN -machine $QEMU_MACHINE  <-  $IMAGE"
echo "run-qemu.sh: timeout ${QEMU_TIMEOUT}s, sentinel '${SENTINEL}', log $LOG"

# --- launch -------------------------------------------------------------------
#
# Output to a file, never a pipe: with -nographic QEMU owns the terminal and a
# piped child nobody drains until exit can deadlock. stdin from /dev/null for
# the same reason the bench does it — -nographic wires the guest serial to
# stdin, and a QEMU that inherits this script's stdin would eat it.

set +e
"$QEMU_BIN" \
	-machine "$QEMU_MACHINE" \
	-nographic \
	-semihosting-config enable=on,target=native \
	-kernel "$IMAGE" \
	</dev/null >"$LOG" 2>&1 &
QEMU_PID=$!
set -e

# Portable timeout: poll the PID rather than depend on coreutils `timeout`
# (absent as `timeout` on macOS), so this script runs the same locally and in
# CI. The guest is expected to stop itself with SYS_EXIT well inside the window.
waited=0
timed_out=0
while kill -0 "$QEMU_PID" 2>/dev/null; do
	if [ "$waited" -ge "$QEMU_TIMEOUT" ]; then
		timed_out=1
		kill "$QEMU_PID" 2>/dev/null || true
		# Give it a moment, then make sure it is gone.
		sleep 1
		kill -9 "$QEMU_PID" 2>/dev/null || true
		break
	fi
	sleep 1
	waited=$((waited + 1))
done
# `|| qemu_status=$?` so a non-zero guest/emulator exit is captured for the
# verdict instead of tripping `set -e` and aborting before the output is shown.
qemu_status=0
wait "$QEMU_PID" 2>/dev/null || qemu_status=$?

# --- surface the semihosting output so CI logs show what the board said -------

echo "----- semihosting output -------------------------------------------------"
cat "$LOG"
echo "--------------------------------------------------------------------------"

if [ "$timed_out" -eq 1 ]; then
	echo "run-qemu.sh: FAIL — timed out after ${QEMU_TIMEOUT}s." >&2
	echo "run-qemu.sh: the image booted but never reached SYS_EXIT, so there is no" >&2
	echo "run-qemu.sh: verdict. An operation whose stack need exceeds the board's" >&2
	echo "run-qemu.sh: 128 KiB SRAM looks exactly like this (see docs/phase2-stm32f4.md)." >&2
	exit 124
fi

# --- decide the verdict from the console, not from the exit code --------------

verdict_fail() {
	echo "run-qemu.sh: FAIL — $*" >&2
	exit 1
}

# 1. The run has to have finished on its own terms.
if ! grep -q -- "^${SENTINEL}\$" "$LOG" && ! grep -q -- "^${SENTINEL}[[:space:]]*\$" "$LOG"; then
	verdict_fail "no '${SENTINEL}' sentinel: the output is partial and is discarded (qemu exit ${qemu_status})."
fi

# 2. Explicit fault/panic markers are an immediate fail.
if grep -Eq -- '^status=(panic|hardfault|nmi)\b' "$LOG"; then
	verdict_fail "the image faulted ($(grep -Eo -- 'status=(panic|hardfault|nmi)' "$LOG" | head -1))."
fi
if grep -q -- 'Lockup' "$LOG"; then
	verdict_fail "the core locked up — a stack overflow for the chosen path on this board."
fi

# 3. A clean non-zero QEMU exit with an otherwise complete run is still a fail:
#    SYS_EXIT(ApplicationExit) returns 0, anything else means the guest or the
#    emulator reported an abnormal stop.
if [ "$qemu_status" -ne 0 ]; then
	verdict_fail "qemu exited with status ${qemu_status} despite a '${SENTINEL}' line."
fi

# 4. A positive success signal must be present. Preferred: an explicit verdict.
if grep -q -- '^RESULT=FAIL\b' "$LOG"; then
	verdict_fail "the image declared RESULT=FAIL."
fi
if grep -q -- '^RESULT=PASS\b' "$LOG"; then
	echo "run-qemu.sh: PASS — image declared RESULT=PASS and reached '${SENTINEL}'."
	exit 0
fi

# 5. No explicit RESULT line: fall back to the bench protocol. Every numeric
#    status= line must be zero, and there must be at least one, or the run told
#    us nothing to pass on. A while-read loop rather than `mapfile`, so this
#    runs under macOS's bash 3.2 as well as CI's bash 5.
status_count=0
while IFS= read -r s; do
	status_count=$((status_count + 1))
	if [ "$s" -ne 0 ]; then
		verdict_fail "a verify operation reported status=${s} (non-zero = the verifier rejected or errored)."
	fi
done < <(grep -Eo -- '^status=[0-9]+' "$LOG" | cut -d= -f2 || true)

if [ "$status_count" -eq 0 ]; then
	verdict_fail "the run reached '${SENTINEL}' but printed no RESULT= line and no numeric status=; nothing to pass on (inconclusive is a failure here)."
fi

echo "run-qemu.sh: PASS — all ${status_count} status line(s) are 0 and the run reached '${SENTINEL}'."
exit 0
