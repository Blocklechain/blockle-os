#!/usr/bin/env bash
#
# run-pvh.sh — boot the Phase-4 BlockleOS kernel under QEMU via PVH `-kernel`
# and turn its serial console into a pass/fail verdict.
#
# This is the PVH (developer / CI fast path) half of the ci-docs lane for the
# Phase-4 bring-up scoped in docs/phase4-kernel.md (§1 kernel_entry, §2
# boot_path, §4 verifier_gate, §5 measurable_under_qemu). It does exactly one
# thing: it hands the built `blockle-kernel` ELF to
# `qemu-system-x86_64 -machine q35 -kernel`, captures the 16550 serial console,
# and decides PASS/FAIL from markers in that console — never from a timeout, an
# exit code alone, or an assumption.
#
# The PVH path is the shortest route to a running kernel: QEMU reads
# XEN_ELFNOTE_PHYS32_ENTRY out of the ELF's PT_NOTE, loads the single PT_LOAD at
# its physical address, and enters 32-bit protected mode at `_blockle_start32`
# (crates/boot/src/arch.rs, reused unchanged). No OVMF image, no FAT ESP, no
# loader<->kernel ABI — it is already proven end-to-end in crates/boot
# (`make -C crates/boot run` / `verify`). The kernel's module-load self-test
# runs from compiled-in vectors (the same way crates/boot embeds its RFC 8554
# vector and ML-DSA-44 key), so this runner needs only the kernel ELF: no module
# files on disk, because PVH has no filesystem.
#
# -----------------------------------------------------------------------------
# What this lane establishes, and what it does NOT
# -----------------------------------------------------------------------------
#
# Establishes (FUNCTIONAL correctness + image size, under QEMU-TCG emulation
# only — the same honesty label Phases 2/3 carry):
#   * the kernel boots through the PVH trampoline to a serial console and
#     reaches kmain;
#   * a correctly ML-DSA-signed module is accepted by authorize_module(),
#     relocated, mapped, and its init runs (a demo driver prints to serial);
#   * the negative controls are each REFUSED and never mapped executable
#     (unsigned / tampered payload / tampered metadata / wrong key), the
#     glitched-verdict control is classified Fault and denied, and a below-floor
#     anti-rollback security_counter is refused.
#
# Does NOT establish, and no amount of QEMU-TCG could (docs/phase4-kernel.md
# §needs_silicon): cycles, wall-clock or energy (this script NEVER emits such a
# number); a hardware root of trust (the PVH compiled-in key is a development
# root, not an anchored one); anti-rollback irreversibility (the floor is a
# software value; burned fuses / OTP are modelled by blockle-rot's
# SoftwareMock); W^X / NX / SMEP / SMAP / IOMMU *enforcement* (configurable and
# functionally exercised here, but a hardware property); physical fault-
# injection / side-channel margins; or real (non-QEMU-modelled) device access.
#
# This runner actively ENFORCES that honesty: a boot log that prints a cycle /
# wall-clock / energy figure, or claims a non-SoftwareMock root-of-trust backend
# under emulation, FAILS — an emulator may not masquerade as silicon (same rule
# as ci-phase3/run-mcu.sh's SoftwareMock guard).
#
# -----------------------------------------------------------------------------
# The serial contract this script reads
# -----------------------------------------------------------------------------
#
# The kernel prints a bracketed run on the 16550 at 0x3F8 (`-serial stdio` puts
# it on stdout) and ends with a sentinel line ($SENTINEL, default "END"). The
# verdict is:
#
#   PASS  iff  the sentinel line was printed
#        AND   no fault marker is present (PANIC | triple fault | exception)
#        AND   no honesty-violation marker is present (a cycle/energy/time
#              number, or a non-SoftwareMock backend under emulation)
#        AND   a line "RESULT=PASS" is present
#        AND   (REQUIRE_MODULE_MARKERS=1, default) BOTH an accept marker
#              ($ACCEPT_MARK) AND a refuse marker ($REFUSE_MARK) are present —
#              so a kernel that only ever accepts, or only ever refuses, or
#              booted and declared nothing, cannot pass. A verifier that
#              accepts everything passes every positive test; the evidence it
#              works is that it ALSO refuses.
#
#   FAIL  if a line "RESULT=FAIL" is present, or a fault/honesty marker is
#         present, or the run finished without a RESULT=PASS line (inconclusive
#         is a failure: "it did not crash" is not the claim this lane makes).
#
# -----------------------------------------------------------------------------
# Usage
# -----------------------------------------------------------------------------
#
#   ci-phase4/run-pvh.sh <blockle-kernel ELF>
#   KERNEL_ELF=<...> ci-phase4/run-pvh.sh
#
# Environment overrides (all optional):
#
#   QEMU_BIN         qemu system binary             (default: qemu-system-x86_64)
#   QEMU_MACHINE     -machine value                 (default: q35)
#   QEMU_TIMEOUT     seconds before giving up       (default: 90)
#   SENTINEL         end-of-run line to require      (default: END)
#   REQUIRE_MODULE_MARKERS  require accept+refuse    (default: 1)
#   ACCEPT_MARK      regex for the accept marker     (default: ^MODULE=accepted)
#   REFUSE_MARK      regex for the refuse marker     (default: ^MODULE=refused)
#   LOG_FILE         where to write captured output  (default: a temp file)
#
# Exit status: 0 PASS, 1 FAIL/inconclusive, 2 usage error, 3 could-not-run
# (QEMU / the machine model absent — tolerant, never read as PASS or as a broken
# tree), 124 timeout.

set -euo pipefail

readonly QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
readonly QEMU_MACHINE="${QEMU_MACHINE:-q35}"
readonly QEMU_TIMEOUT="${QEMU_TIMEOUT:-90}"
readonly SENTINEL="${SENTINEL:-END}"
readonly REQUIRE_MODULE_MARKERS="${REQUIRE_MODULE_MARKERS:-1}"
readonly ACCEPT_MARK="${ACCEPT_MARK:-^MODULE=accepted}"
readonly REFUSE_MARK="${REFUSE_MARK:-^MODULE=refused}"

die() {
	echo "run-pvh.sh: error: $*" >&2
	exit 2
}

skip() {
	echo "run-pvh.sh: could not run — $*" >&2
	exit 3
}

WORK=""
cleanup() { [ -n "$WORK" ] && rm -rf "$WORK" 2>/dev/null || true; }
trap cleanup EXIT

# --- resolve the ELF ----------------------------------------------------------

ELF="${1:-${KERNEL_ELF:-}}"
[ -n "$ELF" ] || die "no kernel given. Pass the blockle-kernel ELF as \$1 or set KERNEL_ELF."
[ -f "$ELF" ] || die "kernel not found: $ELF"

# --- preflight: QEMU and the machine ------------------------------------------

command -v "$QEMU_BIN" >/dev/null 2>&1 || skip "$QEMU_BIN is not on PATH."

if ! "$QEMU_BIN" -machine help 2>/dev/null | grep -qiw "$QEMU_MACHINE"; then
	skip "$QEMU_BIN does not model '$QEMU_MACHINE' in this build."
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/phase4-pvh-XXXXXX")"
if [ -n "${LOG_FILE:-}" ]; then
	LOG="$LOG_FILE"
	mkdir -p "$(dirname "$LOG")"
else
	LOG="$WORK/serial.log"
fi

# A non-fatal sanity note: a PVH kernel is an ELF carrying a PT_NOTE. We do not
# hard-require readelf, but if it is present we note a missing PVH note.
if command -v readelf >/dev/null 2>&1; then
	if ! readelf -n "$ELF" 2>/dev/null | grep -qi 'XEN\|Xen\|PHYS32\|xen-3.0'; then
		echo "run-pvh.sh: note: '$ELF' shows no PVH/Xen ELF note; QEMU -kernel may reject it" >&2
	fi
fi

echo "run-pvh.sh: $QEMU_BIN -machine $QEMU_MACHINE -kernel  <-  $ELF"
echo "run-pvh.sh: timeout ${QEMU_TIMEOUT}s, sentinel '${SENTINEL}', require_module_markers=${REQUIRE_MODULE_MARKERS}, log $LOG"

# --- launch -------------------------------------------------------------------
#
# Flags mirror crates/boot/Makefile's PVH run exactly (q35, no display, no net,
# no reboot, 16550 on stdio, isa-debug-exit so a qemu-exit build ends the
# process). Output to a file, never a pipe; stdin from /dev/null.

set +e
"$QEMU_BIN" \
	-machine "$QEMU_MACHINE" \
	-m 256 \
	-display none \
	-vga none \
	-net none \
	-no-reboot \
	-serial stdio \
	-device isa-debug-exit,iobase=0xf4,iosize=0x04 \
	-kernel "$ELF" \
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
	# A build without a qemu-exit path parks on `hlt` after printing its verdict
	# rather than ending the process, so this timeout can fire on a run that
	# PASSED. The verdict is read from the console below, not from this timeout:
	# a run that reached its sentinel is judged by the markers; only a run with
	# no sentinel is failed as "never completed".
	echo "run-pvh.sh: note — QEMU did not self-terminate within ${QEMU_TIMEOUT}s;" >&2
	echo "run-pvh.sh: reading the verdict from the captured serial console instead." >&2
	echo "run-pvh.sh: (a plain, non-qemu-exit build parks on hlt after END; that is" >&2
	echo "run-pvh.sh: expected and not a failure if the sentinel was printed.)" >&2
fi

# --- decide the verdict from the console, not from the exit code --------------

verdict_fail() {
	echo "run-pvh.sh: FAIL — $*" >&2
	exit 1
}

if ! grep -q -- "^${SENTINEL}\$" "$LOG" && ! grep -q -- "^${SENTINEL}[[:space:]]*\$" "$LOG"; then
	verdict_fail "no '${SENTINEL}' sentinel: the output is partial and is discarded (qemu exit ${qemu_status})."
fi

if grep -Eq -- '(^| )PANIC\b' "$LOG" || grep -qi -- 'triple fault' "$LOG" \
	|| grep -Eqi -- 'exception handler|!!!! X64 Exception|general protection|double fault' "$LOG"; then
	verdict_fail "a fault/exception marker is present ($(grep -Eoi -- 'PANIC|triple fault|double fault|general protection|exception handler|X64 Exception' "$LOG" | head -1))."
fi

# Honesty guard: an emulator may not report silicon-only numbers or pose as a
# hardware root of trust. These markers are a HARD FAIL even if RESULT=PASS.
if grep -Eqi -- '(^|[[:space:]])(cycles?|wall[_-]?clock|energy|joules?|millijoules?|microjoules?|nanojoules?|watts?)[[:space:]]*=' "$LOG"; then
	verdict_fail "a cycle/time/energy figure is present — forbidden under QEMU-TCG ($(grep -Eoi -- '(cycles?|wall[_-]?clock|energy|joules?|millijoules?|microjoules?|nanojoules?|watts?)[[:space:]]*=[^[:space:]]*' "$LOG" | head -1)). See docs/phase4-kernel.md §needs_silicon."
fi
if grep -Eq -- '^backend_class=' "$LOG" && ! grep -Eq -- '^backend_class=SoftwareMock\b' "$LOG"; then
	verdict_fail "a backend_class= line is not SoftwareMock ($(grep -E -- '^backend_class=' "$LOG" | head -1)): an emulated root of trust may not masquerade as hardware."
fi

if grep -q -- '^RESULT=FAIL\b' "$LOG"; then
	verdict_fail "the kernel declared RESULT=FAIL."
fi

if [ "$REQUIRE_MODULE_MARKERS" = "1" ]; then
	grep -Eq -- "$ACCEPT_MARK" "$LOG" \
		|| verdict_fail "REQUIRE_MODULE_MARKERS=1 but no accept marker (/$ACCEPT_MARK/): no evidence a good module was verified, relocated and run."
	grep -Eq -- "$REFUSE_MARK" "$LOG" \
		|| verdict_fail "REQUIRE_MODULE_MARKERS=1 but no refuse marker (/$REFUSE_MARK/): no evidence a bad module was refused. A verifier that only accepts proves nothing."
fi

if grep -q -- '^RESULT=PASS\b' "$LOG"; then
	echo "run-pvh.sh: PASS — kernel declared RESULT=PASS, loaded a good module and refused a bad one, and reached '${SENTINEL}'."
	exit 0
fi

verdict_fail "the run reached '${SENTINEL}' but printed no RESULT=PASS line; nothing to pass on (inconclusive is a failure here)."
