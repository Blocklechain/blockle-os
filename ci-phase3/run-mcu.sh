#!/usr/bin/env bash
#
# run-mcu.sh — boot the Phase-3 STM32F405 two-stage chain-of-trust image under
# QEMU and turn its semihosting output into a pass/fail verdict.
#
# This is the MCU half of the ci-gates lane for the Phase-3 bring-up scoped in
# docs/phase3-boot-image.md (§4 mcu_chain, §5 measurable_under_qemu). It does
# one thing and refuses to pretend it did more: it launches
# `qemu-system-arm -machine netduinoplus2` on a linked stage-0 stub ELF (the
# verified-boot stub, crates/boot built as a thumb bin, with the reflashable
# stage-1 image in the 0x08020000 slot), captures the semihosting console, and
# decides PASS/FAIL from markers in that console — never from a timeout or an
# assumption.
#
# It is the Phase-3 sibling of ci-phase2/run-qemu.sh and deliberately speaks the
# same `key=value` semihosting protocol so the two cannot drift. The launch
# shape mirrors bench/src/firmware.rs:
#
#   qemu-system-arm -machine netduinoplus2 -nographic \
#     -semihosting-config enable=on,target=native \
#     -kernel <stage0.elf>
#
# `netduinoplus2` instantiates QEMU's `stm32f405_soc` (Cortex-M4F + the real
# STM32F4 flash/SRAM map). That map is the point: a stub linked for the wrong
# addresses fails to boot HERE rather than on a map no real part has. The
# machine pins its own Cortex-M4F and rejects `-cpu`, so none is passed.
#
# -----------------------------------------------------------------------------
# What this lane establishes, and what it does NOT
# -----------------------------------------------------------------------------
#
# Establishes (functional correctness + layout, under emulation only):
#   * the stage-0 stub links against the real STM32F405 map and boots via the
#     0x00000000 flash alias;
#   * the software-modelled BRoT OTP anchor check runs and the boot log reports
#     backend_class=SoftwareMock (the honesty label, enforced below);
#   * authorize_boot combines anchor + rollback + signature verdicts: the good
#     RFC 8554 vector image is AUTHORIZED; tampered, wrong-key and rolled-back
#     images are each REFUSED;
#   * the chain executes end to end — stage 0 jumps and stage 1 prints its
#     banner ONLY after stage 0 authorised it.
#
# Does NOT establish, and no amount of QEMU could (docs/phase3-boot-image.md
# §needs_silicon): cycles, wall-clock, energy, flash wait states / the ART
# accelerator, real OTP fuse irreversibility or the 16 lock bytes, option-byte
# write protection of sector 0, the thermometer counter's physical
# monotonicity, or glitch resistance. This script NEVER emits such a number and
# fails loudly if the image tries to pass one off as measured (see the
# backend_class guard). Those stay `not measured`.
#
# -----------------------------------------------------------------------------
# The semihosting contract this script reads
# -----------------------------------------------------------------------------
#
# The stage-0 image is expected to speak the `key=value` semihosting protocol
# the Phase-2 board image and the measurement firmware use
# (bench/firmware/src/out.rs): one character at a time via SYS_WRITEC, a run
# bracketed by a sentinel ($SENTINEL, default "END") so its end is unambiguous,
# and SYS_EXIT to stop the machine so QEMU terminates with a real status.
#
# The verdict is:
#
#   PASS  iff  the sentinel line was printed
#        AND   no fault/panic marker is present
#              (status=panic | status=hardfault | status=nmi | Lockup)
#        AND   QEMU exited 0
#        AND   the honesty guard held: every `backend_class=` line, if any, said
#              `SoftwareMock` (an emulated OTP claiming to be a hardware anchor
#              is a lie and fails here — docs/phase3-boot-image.md §2)
#        AND   a positive success signal is present, which is any ONE of:
#                * a line "RESULT=PASS"            (preferred explicit verdict)
#                * every numeric "status=<n>" line has n == 0 (>=1 present)
#        AND   if REQUIRE_HANDOFF=1, the end-to-end chain markers are present
#              and ordered: a stage-0 authorise marker ($STAGE0_MARK) appears,
#              and the stage-1 banner ($STAGE1_MARK) appears AFTER it — i.e. the
#              handoff is real, not described.
#
#   FAIL otherwise — including a clean exit with no success signal. A run that
#        neither passed nor declared itself is inconclusive and is treated as a
#        failure, matching the repo rule: a result is measured or it says so.
#
# A stage-0 image that runs the valid-verify case plus the tampered / wrong-key
# / rolled-back negatives and confirms all four behaved should print
# `RESULT=PASS` just before its sentinel.
#
# -----------------------------------------------------------------------------
# Usage
# -----------------------------------------------------------------------------
#
#   ci-phase3/run-mcu.sh <stage0.elf>
#   STAGE0_IMAGE=<stage0.elf> ci-phase3/run-mcu.sh
#
# Environment overrides (all optional):
#
#   QEMU_BIN        qemu system binary             (default: qemu-system-arm)
#   QEMU_MACHINE    -machine value                 (default: netduinoplus2)
#   QEMU_TIMEOUT    seconds before giving up       (default: 60)
#   SENTINEL        end-of-run line to require      (default: END)
#   REQUIRE_HANDOFF enforce the stage0->stage1 ordering (default: 0)
#   STAGE0_MARK     stage-0 authorise marker regex (default: ^STAGE0=authorized)
#   STAGE1_MARK     stage-1 banner marker regex    (default: ^STAGE1=)
#   LOG_FILE        where to write captured output (default: a temp file)
#
# Exit status: 0 PASS, 1 FAIL/inconclusive, 2 usage error, 3 could-not-run
# (toolchain / QEMU / machine absent — tolerant, never read as PASS or as a
# broken tree), 124 timeout (the image booted but never stopped itself).

set -euo pipefail

readonly QEMU_BIN="${QEMU_BIN:-qemu-system-arm}"
readonly QEMU_MACHINE="${QEMU_MACHINE:-netduinoplus2}"
readonly QEMU_TIMEOUT="${QEMU_TIMEOUT:-60}"
readonly SENTINEL="${SENTINEL:-END}"
readonly REQUIRE_HANDOFF="${REQUIRE_HANDOFF:-0}"
readonly STAGE0_MARK="${STAGE0_MARK:-^STAGE0=authorized}"
readonly STAGE1_MARK="${STAGE1_MARK:-^STAGE1=}"

# Usage / caller error: the invocation is wrong.
die() {
	echo "run-mcu.sh: error: $*" >&2
	exit 2
}

# Could-not-run: the environment is missing a tool this lane needs. Tolerant by
# contract — exit 3 so a wrapper can treat it as "skipped", never as PASS and
# never as a failure of the tree.
skip() {
	echo "run-mcu.sh: could not run — $*" >&2
	exit 3
}

# --- resolve the image --------------------------------------------------------

IMAGE="${1:-${STAGE0_IMAGE:-}}"
[ -n "$IMAGE" ] || die "no image given. Pass the stage-0 stub ELF as \$1 or set STAGE0_IMAGE."
[ -f "$IMAGE" ] || die "image not found: $IMAGE"

# --- resolve a log destination ------------------------------------------------

if [ -n "${LOG_FILE:-}" ]; then
	LOG="$LOG_FILE"
	mkdir -p "$(dirname "$LOG")"
else
	# Template ends in X's: BSD mktemp (macOS) rejects a suffix after them.
	LOG="$(mktemp "${TMPDIR:-/tmp}/phase3-mcu-XXXXXX")"
fi

# --- preflight: the tools and the machine must actually be present ------------

command -v "$QEMU_BIN" >/dev/null 2>&1 || skip "$QEMU_BIN is not on PATH."

# Confirm the machine exists in THIS QEMU build before trusting a boot on it.
# docs/phase3-boot-image.md §2 flags the stm32f405 model's OTP constants as
# "confirm on first boot"; the first half of that is that the machine is
# modelled at all.
if ! "$QEMU_BIN" -machine help 2>/dev/null | grep -qiw "$QEMU_MACHINE"; then
	skip "$QEMU_BIN does not model '$QEMU_MACHINE' in this build. STM32F4 machines:
$("$QEMU_BIN" -machine help 2>/dev/null | grep -i stm32f4 || echo '  (none found)')"
fi

# A non-fatal sanity note on the ELF's architecture, when a reader is available.
if command -v readelf >/dev/null 2>&1; then
	arch="$(readelf -h "$IMAGE" 2>/dev/null | awk -F: '/Machine:/ {gsub(/^[ \t]+/,"",$2); print $2}')"
	case "$arch" in
	*ARM*) : ;;
	"") : ;; # not an ELF readelf understands; let QEMU be the judge
	*) echo "run-mcu.sh: note: image Machine is '$arch', expected an ARM ELF" >&2 ;;
	esac
fi

echo "run-mcu.sh: $QEMU_BIN -machine $QEMU_MACHINE  <-  $IMAGE"
echo "run-mcu.sh: timeout ${QEMU_TIMEOUT}s, sentinel '${SENTINEL}', require_handoff=${REQUIRE_HANDOFF}, log $LOG"

# --- launch -------------------------------------------------------------------
#
# Output to a file, never a pipe: with -nographic QEMU owns the terminal and a
# piped child nobody drains until exit can deadlock. stdin from /dev/null for
# the same reason the bench does it — -nographic wires the guest serial to
# stdin.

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
# (absent as `timeout` on macOS), so this runs the same locally and in CI.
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

# --- surface the semihosting output so CI logs show what the board said -------

echo "----- semihosting output -------------------------------------------------"
cat "$LOG"
echo "--------------------------------------------------------------------------"

if [ "$timed_out" -eq 1 ]; then
	echo "run-mcu.sh: FAIL — timed out after ${QEMU_TIMEOUT}s." >&2
	echo "run-mcu.sh: the image booted but never reached SYS_EXIT, so there is no" >&2
	echo "run-mcu.sh: verdict. NOTE: crates/boot::reset() is hang() until the Phase-3" >&2
	echo "run-mcu.sh: stage-0 body is implemented (docs/phase3-boot-image.md §4.0); an" >&2
	echo "run-mcu.sh: unimplemented stub hangs exactly like this." >&2
	exit 124
fi

# --- decide the verdict from the console, not from the exit code --------------

verdict_fail() {
	echo "run-mcu.sh: FAIL — $*" >&2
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

# 3. Honesty guard (docs/phase3-boot-image.md §2): the OTP anchor under QEMU is
#    software-modelled, so every backend_class the image reports MUST be
#    SoftwareMock. An emulated OTP that labels itself a hardware anchor is a lie
#    about the trust story and fails the gate here, in CI, not on a bench.
if grep -q -- '^backend_class=' "$LOG"; then
	# blockle_rot::BackendClass::as_str() prints "SOFTWARE MOCK (not a root of
	# trust)" for the mock and "OTP" / "secure-element" for the two real trust
	# anchors (integration/rot/blockle-rot/src/otp.rs). Under QEMU the only
	# honest value is the software mock, so any backend_class line that is NOT
	# the software-mock label is a hardware-anchor claim and fails here.
	bad_class="$(grep -- '^backend_class=' "$LOG" | grep -iv -- 'software mock' || true)"
	if [ -n "$bad_class" ]; then
		verdict_fail "the boot log claims a non-mock OTP backend under QEMU: '$(echo "$bad_class" | head -1)'. Under emulation the only honest class is the software mock (there is no real fuse)."
	fi
fi

# 4. A clean non-zero QEMU exit with an otherwise complete run is still a fail.
if [ "$qemu_status" -ne 0 ]; then
	verdict_fail "qemu exited with status ${qemu_status} despite a '${SENTINEL}' line."
fi

# 5. If the end-to-end handoff is required, both chain markers must be present
#    and the stage-1 banner must come AFTER the stage-0 authorise marker. Line
#    numbers from grep -n make the ordering check explicit, not inferred.
if [ "$REQUIRE_HANDOFF" = "1" ]; then
	s0_line="$(grep -En -- "$STAGE0_MARK" "$LOG" | head -1 | cut -d: -f1 || true)"
	s1_line="$(grep -En -- "$STAGE1_MARK" "$LOG" | head -1 | cut -d: -f1 || true)"
	[ -n "$s0_line" ] || verdict_fail "REQUIRE_HANDOFF=1 but no stage-0 authorise marker (/$STAGE0_MARK/) in the log."
	[ -n "$s1_line" ] || verdict_fail "REQUIRE_HANDOFF=1 but no stage-1 banner (/$STAGE1_MARK/): stage 0 never handed off."
	if [ "$s1_line" -le "$s0_line" ]; then
		verdict_fail "stage-1 banner (line $s1_line) is not after the stage-0 authorise marker (line $s0_line): the handoff order is wrong."
	fi
	echo "run-mcu.sh: handoff confirmed — stage 0 authorised at line $s0_line, stage 1 banner at line $s1_line."
fi

# 6. A positive success signal must be present. Preferred: an explicit verdict.
if grep -q -- '^RESULT=FAIL\b' "$LOG"; then
	verdict_fail "the image declared RESULT=FAIL."
fi
if grep -q -- '^RESULT=PASS\b' "$LOG"; then
	echo "run-mcu.sh: PASS — image declared RESULT=PASS and reached '${SENTINEL}'."
	exit 0
fi

# 7. No explicit RESULT line: fall back to the bench protocol. Every numeric
#    status= line must be zero, and there must be at least one, or the run told
#    us nothing to pass on. while-read (not `mapfile`) for macOS bash 3.2.
status_count=0
while IFS= read -r s; do
	status_count=$((status_count + 1))
	if [ "$s" -ne 0 ]; then
		verdict_fail "a verify/anchor operation reported status=${s} (non-zero = rejected or errored)."
	fi
done < <(grep -Eo -- '^status=[0-9]+' "$LOG" | cut -d= -f2 || true)

if [ "$status_count" -eq 0 ]; then
	verdict_fail "the run reached '${SENTINEL}' but printed no RESULT= line and no numeric status=; nothing to pass on (inconclusive is a failure here)."
fi

echo "run-mcu.sh: PASS — all ${status_count} status line(s) are 0 and the run reached '${SENTINEL}'."
exit 0
