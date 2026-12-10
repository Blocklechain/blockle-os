#!/usr/bin/env bash
#
# run-uefi.sh — boot the Phase-4 chain END-TO-END under QEMU + OVMF: the
# Phase-3 blockle-boot-uefi loader verifies the Phase-4 kernel ELF through
# pqverify, calls ExitBootServices, consumes the returned memory map, maps the
# verified kernel's PT_LOAD segments, and jumps to the kernel entry. The kernel
# then runs its PQ-verified module self-test and declares a verdict on serial.
#
# This is the UEFI (preferred product shape) half of the ci-docs lane for the
# Phase-4 bring-up scoped in docs/phase4-kernel.md (§2 boot_path, §1 end-state
# handoff). It completes the step Phase 3 deferred: Phase 3's loader stopped
# after ExitBootServices and discarded the MemoryMapOwned; Phase 4's loader
# consumes it and actually loads a kernel.
#
# It assembles an ESP with:
#   EFI/BOOT/BOOTX64.EFI   the verified-boot loader (blockle-boot-uefi)
#   <KERNEL_ESP_NAME>      the kernel ELF the loader locates, verifies and loads
# then launches `qemu-system-x86_64 -machine q35` with OVMF on pflash and the
# ESP as a FAT drive, captures the 16550 serial console, and decides PASS/FAIL
# from markers in that console — never from a timeout or an exit code alone.
#
# The launch shape mirrors ci-phase3/run-uefi.sh and
# crates/uefi-loader/scripts/run-ovmf.sh so the gates cannot drift.
#
# -----------------------------------------------------------------------------
# What this lane establishes, and what it does NOT
# -----------------------------------------------------------------------------
#
# Establishes (FUNCTIONAL correctness + image size, under QEMU-TCG only):
#   * the loader boots through real UEFI firmware (OVMF) on q35;
#   * it verifies the kernel ELF through pqverify and would refuse a bad one;
#   * ONLY on a Verified verdict it reaches ExitBootServices, consumes the
#     memory map, maps the kernel segments, and jumps to the kernel entry;
#   * the kernel reaches kmain, accepts a good module and refuses a bad one.
#
# Does NOT establish, and no amount of QEMU-TCG could (docs/phase4-kernel.md
# §needs_silicon): cycles / wall-clock / energy (this script NEVER emits such a
# number); OVMF's own integrity or a hardware root of trust (OVMF is unmeasured,
# so the loader closes the trust gap for the KERNEL, not for itself — absent
# TPM/PCR measured boot, "verified before it ran" still bottoms out in firmware
# integrity); UEFI Secure Boot (PK/KEK/db) — NOT the mechanism here, BlockleOS
# brings its own pqverify gate; anti-rollback irreversibility; or memory-
# protection ENFORCEMENT guarantees.
#
# This runner enforces the same honesty guard as run-pvh.sh: a log that prints
# a cycle/time/energy figure, or claims a non-SoftwareMock root-of-trust backend
# under emulation, FAILS.
#
# -----------------------------------------------------------------------------
# The serial contract this script reads
# -----------------------------------------------------------------------------
#
#   PASS  iff  the sentinel line ($SENTINEL, default "END") was printed
#        AND   no fault marker is present (PANIC | EFI_ERROR | triple fault |
#              X64 Exception)
#        AND   no honesty-violation marker is present
#        AND   a line "RESULT=PASS" is present
#        AND   (REQUIRE_EXITBS=1, default) an ExitBootServices/handoff marker
#              ($EXITBS_MARK) is present — the loader exits boot services only
#              on a Verified verdict, so its presence is the evidence a verify
#              authorised the kernel handoff
#        AND   (REQUIRE_MODULE_MARKERS=1, default) BOTH an accept marker
#              ($ACCEPT_MARK) AND a refuse marker ($REFUSE_MARK) are present, so
#              the kernel's module gate was exercised in both directions.
#
#   FAIL  if a line "RESULT=FAIL" is present, or a fault/honesty marker is
#         present, or the run finished without a RESULT=PASS line.
#
# -----------------------------------------------------------------------------
# Usage
# -----------------------------------------------------------------------------
#
#   ci-phase4/run-uefi.sh <blockle-boot-uefi.efi> <blockle-kernel ELF>
#   UEFI_EFI=<...efi> KERNEL_ELF=<...> ci-phase4/run-uefi.sh
#
# Environment overrides (all optional):
#
#   QEMU_BIN         qemu system binary            (default: qemu-system-x86_64)
#   QEMU_MACHINE     -machine value                (default: q35)
#   QEMU_TIMEOUT     seconds before giving up      (default: 120)
#   SENTINEL         end-of-run line to require      (default: END)
#   REQUIRE_EXITBS   require the ExitBootServices marker (default: 1)
#   EXITBS_MARK      that marker's regex           (default: ExitBootServices complete)
#   REQUIRE_MODULE_MARKERS  require accept+refuse   (default: 1)
#   ACCEPT_MARK      accept marker regex            (default: ^MODULE=accepted)
#   REFUSE_MARK      refuse marker regex            (default: ^MODULE=refused)
#   KERNEL_ESP_NAME  the kernel's filename on the ESP (default: blockle-kernel)
#   OVMF_CODE        path to OVMF_CODE firmware     (default: autodetected)
#   OVMF_VARS        path to OVMF_VARS template     (default: autodetected)
#   ESP_EXTRA_DIR    a directory copied into the ESP root (extra modules, etc.)
#   LOG_FILE         where to write captured output (default: a temp file)
#
# Exit status: 0 PASS, 1 FAIL/inconclusive, 2 usage error, 3 could-not-run
# (QEMU / q35 / OVMF absent — tolerant), 124 timeout.

set -euo pipefail

readonly QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
readonly QEMU_MACHINE="${QEMU_MACHINE:-q35}"
readonly QEMU_TIMEOUT="${QEMU_TIMEOUT:-120}"
readonly SENTINEL="${SENTINEL:-END}"
readonly REQUIRE_EXITBS="${REQUIRE_EXITBS:-1}"
readonly EXITBS_MARK="${EXITBS_MARK:-ExitBootServices complete}"
readonly REQUIRE_MODULE_MARKERS="${REQUIRE_MODULE_MARKERS:-1}"
readonly ACCEPT_MARK="${ACCEPT_MARK:-^MODULE=accepted}"
readonly REFUSE_MARK="${REFUSE_MARK:-^MODULE=refused}"
readonly KERNEL_ESP_NAME="${KERNEL_ESP_NAME:-blockle-kernel}"

die() {
	echo "run-uefi.sh: error: $*" >&2
	exit 2
}

skip() {
	echo "run-uefi.sh: could not run — $*" >&2
	exit 3
}

WORK=""
cleanup() { [ -n "$WORK" ] && rm -rf "$WORK" 2>/dev/null || true; }
trap cleanup EXIT

# --- resolve the loader + kernel ----------------------------------------------

EFI="${1:-${UEFI_EFI:-}}"
KERNEL="${2:-${KERNEL_ELF:-}}"
[ -n "$EFI" ] || die "no loader given. Pass blockle-boot-uefi .efi as \$1 or set UEFI_EFI."
[ -f "$EFI" ] || die "loader not found: $EFI"
[ -n "$KERNEL" ] || die "no kernel given. Pass the blockle-kernel ELF as \$2 or set KERNEL_ELF."
[ -f "$KERNEL" ] || die "kernel not found: $KERNEL"

# --- preflight: QEMU and the machine ------------------------------------------

command -v "$QEMU_BIN" >/dev/null 2>&1 || skip "$QEMU_BIN is not on PATH."

if ! "$QEMU_BIN" -machine help 2>/dev/null | grep -qiw "$QEMU_MACHINE"; then
	skip "$QEMU_BIN does not model '$QEMU_MACHINE' in this build."
fi

# --- locate OVMF --------------------------------------------------------------

find_ovmf() {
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
	/usr/share/qemu/edk2-x86_64-code.fd \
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

WORK="$(mktemp -d "${TMPDIR:-/tmp}/phase4-uefi-XXXXXX")"
ESP="$WORK/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$EFI" "$ESP/EFI/BOOT/BOOTX64.EFI"
# The kernel the loader will locate, verify and load. Placed at the ESP root
# under the agreed name; override with KERNEL_ESP_NAME to match the loader.
cp "$KERNEL" "$ESP/$KERNEL_ESP_NAME"

# Optional extra ESP payload (e.g. on-disk module containers + their .sig, if a
# build reads modules from the ESP rather than from compiled-in vectors).
if [ -n "${ESP_EXTRA_DIR:-}" ]; then
	[ -d "$ESP_EXTRA_DIR" ] || die "ESP_EXTRA_DIR is not a directory: $ESP_EXTRA_DIR"
	cp -R "$ESP_EXTRA_DIR"/. "$ESP"/
fi

VARS="$WORK/OVMF_VARS.fd"
cp "$VARS_TMPL" "$VARS"
chmod u+w "$VARS"

if [ -n "${LOG_FILE:-}" ]; then
	LOG="$LOG_FILE"
	mkdir -p "$(dirname "$LOG")"
else
	LOG="$WORK/serial.log"
fi

if command -v file >/dev/null 2>&1; then
	case "$(file -b "$EFI" 2>/dev/null)" in
	*PE32+*|*EFI*|*MS-DOS*) : ;;
	*) echo "run-uefi.sh: note: '$EFI' does not look like a PE/COFF EFI application" >&2 ;;
	esac
fi

echo "run-uefi.sh: $QEMU_BIN -machine $QEMU_MACHINE  <-  loader=$EFI  kernel=$KERNEL (on ESP as /$KERNEL_ESP_NAME)"
echo "run-uefi.sh: OVMF_CODE=$CODE"
echo "run-uefi.sh: OVMF_VARS(template)=$VARS_TMPL (writable copy: $VARS)"
echo "run-uefi.sh: ESP=$ESP, timeout ${QEMU_TIMEOUT}s, sentinel '${SENTINEL}', require_exitbs=${REQUIRE_EXITBS}, require_module_markers=${REQUIRE_MODULE_MARKERS}, log $LOG"

# --- launch -------------------------------------------------------------------

set +e
"$QEMU_BIN" \
	-machine "$QEMU_MACHINE" \
	-m 256 \
	-display none \
	-vga none \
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

if grep -Eq -- '(^| )PANIC\b' "$LOG" || grep -q -- 'EFI_ERROR' "$LOG" || grep -qi -- 'triple fault' "$LOG" \
	|| grep -Eqi -- 'exception handler|!!!! X64 Exception|general protection|double fault' "$LOG"; then
	verdict_fail "a fault/error marker is present ($(grep -Eoi -- 'PANIC|EFI_ERROR|triple fault|double fault|general protection|X64 Exception' "$LOG" | head -1))."
fi

# Honesty guard (identical to run-pvh.sh).
if grep -Eqi -- '(^|[[:space:]])(cycles?|wall[_-]?clock|energy|joules?|millijoules?|microjoules?|nanojoules?|watts?)[[:space:]]*=' "$LOG"; then
	verdict_fail "a cycle/time/energy figure is present — forbidden under QEMU-TCG ($(grep -Eoi -- '(cycles?|wall[_-]?clock|energy|joules?|millijoules?|microjoules?|nanojoules?|watts?)[[:space:]]*=[^[:space:]]*' "$LOG" | head -1)). See docs/phase4-kernel.md §needs_silicon."
fi
if grep -Eq -- '^backend_class=' "$LOG" && ! grep -Eq -- '^backend_class=SoftwareMock\b' "$LOG"; then
	verdict_fail "a backend_class= line is not SoftwareMock ($(grep -E -- '^backend_class=' "$LOG" | head -1)): an emulated root of trust may not masquerade as hardware."
fi

if grep -q -- '^RESULT=FAIL\b' "$LOG"; then
	verdict_fail "the chain declared RESULT=FAIL."
fi

if [ "$REQUIRE_EXITBS" = "1" ]; then
	grep -Eq -- "$EXITBS_MARK" "$LOG" \
		|| verdict_fail "REQUIRE_EXITBS=1 but no ExitBootServices/handoff marker (/$EXITBS_MARK/): a verify never authorised the kernel handoff."
fi

if [ "$REQUIRE_MODULE_MARKERS" = "1" ]; then
	grep -Eq -- "$ACCEPT_MARK" "$LOG" \
		|| verdict_fail "REQUIRE_MODULE_MARKERS=1 but no accept marker (/$ACCEPT_MARK/): no evidence the kernel verified, relocated and ran a good module."
	grep -Eq -- "$REFUSE_MARK" "$LOG" \
		|| verdict_fail "REQUIRE_MODULE_MARKERS=1 but no refuse marker (/$REFUSE_MARK/): no evidence a bad module was refused."
fi

if grep -q -- '^RESULT=PASS\b' "$LOG"; then
	echo "run-uefi.sh: PASS — loader verified + loaded the kernel, kernel loaded a good module and refused a bad one, reached '${SENTINEL}'."
	exit 0
fi

verdict_fail "the run reached '${SENTINEL}' but printed no RESULT=PASS line; nothing to pass on (inconclusive is a failure here)."
