# ci-phase3/makefile-targets.mk — the `phase3-mcu` and `phase3-uefi` targets.
#
# The ci-gates lane does not edit the shared root Makefile. Instead it ships its
# two targets here; the integrator wires them with a single line in the root
# Makefile:
#
#     include ci-phase3/makefile-targets.mk
#
# and, optionally, two lines in the `help:` recipe:
#
#     @echo "  phase3-mcu       build+boot the STM32F405 stage0->stage1 chain, read its verdict"
#     @echo "  phase3-uefi      build+boot the x86-64 UEFI loader under OVMF, read its verdict"
#
# Both targets are thin wrappers over cargo + the ci-phase3 runners — nothing is
# built here that a cargo command you can read off the recipe does not build —
# in the same tolerant style as the root Makefile's `phase2-board`: a missing
# cross target, a missing QEMU/OVMF, or a sibling image that has not landed yet
# prints a reason and does NOT fail the invocation. "Could not run" must never
# read as "passed" and must never read as "broke the tree". Each target's body
# is a SINGLE shell invocation (one logical line via `\`) so that an early
# `exit 0` on a could-not-run actually ends the target instead of falling
# through to the build (a separate-recipe-line `exit 0` would not).
#
# `$(M4)` (thumbv7em-none-eabihf) is defined by the root Makefile; this file is
# included after it, so it is in scope.

.PHONY: phase3-mcu phase3-uefi

# Everything Phase-3 builds goes here, so each ELF/.efi is at a deterministic
# path regardless of whether the image crate is its own workspace.
PHASE3_TARGETDIR ?= $(CURDIR)/target/phase3

# --- MCU: the sibling MCU lane's stage-0 stub (crates/boot thumb bin) --------
# Override these to match whatever that lane produced (plan §4.0).
BOOT_MANIFEST  ?= crates/boot/Cargo.toml
BOOT_BIN       ?= blockle-boot-stub
BOOT_FEATURES  ?= stage0-stub
STUB_LDSCRIPT  ?= crates/boot/link/stm32f405-stub.ld
# Flip to 1 once the stub emits the STAGE0=authorized / STAGE1= markers, to also
# gate the end-to-end handoff order.
REQUIRE_HANDOFF ?= 0

phase3-mcu:
	@set -e; \
	if ! rustup target list --installed 2>/dev/null | grep -q '^$(M4)$$'; then \
	    echo "phase3-mcu: could not run — rust target $(M4) is not installed"; \
	    echo "  (install with: rustup target add $(M4))"; exit 0; fi; \
	if ! cargo metadata --no-deps --format-version 1 --manifest-path $(BOOT_MANIFEST) 2>/dev/null \
	     | grep -q '"name":"$(BOOT_BIN)"'; then \
	    echo "phase3-mcu: could not run — stage-0 stub bin '$(BOOT_BIN)' is not defined in"; \
	    echo "  $(BOOT_MANIFEST) yet. The sibling MCU lane lands the stub bin + linker"; \
	    echo "  script; see docs/phase3-boot-image.md §4.0. (crates/boot::reset() is hang())"; \
	    exit 0; fi; \
	flags=""; [ -f "$(STUB_LDSCRIPT)" ] && flags="-C link-arg=-T$(STUB_LDSCRIPT)"; \
	RUSTFLAGS="$$flags" CARGO_TARGET_DIR=$(PHASE3_TARGETDIR) cargo build --release \
	    --manifest-path $(BOOT_MANIFEST) --target $(M4) \
	    --no-default-features --features $(BOOT_FEATURES) --bin $(BOOT_BIN); \
	elf=$(PHASE3_TARGETDIR)/$(M4)/release/$(BOOT_BIN); \
	if ! command -v qemu-system-arm >/dev/null 2>&1; then \
	    echo "phase3-mcu: built $$elf, but qemu-system-arm is absent — boot not measured"; \
	    echo "  (install qemu-system-arm to run the netduinoplus2 chain boot)"; exit 0; fi; \
	rc=0; REQUIRE_HANDOFF=$(REQUIRE_HANDOFF) bash ci-phase3/run-mcu.sh "$$elf" || rc=$$?; \
	if [ $$rc -eq 3 ]; then echo "phase3-mcu: could not run (not a PASS)"; exit 0; fi; \
	exit $$rc

# --- UEFI: the sibling UEFI lane's loader (blockle-boot-uefi) ----------------
# Override these to match whatever that lane produced (plan §3).
UEFI_MANIFEST  ?= crates/boot/Cargo.toml
UEFI_BIN       ?= blockle-boot-uefi
UEFI_FEATURES  ?= uefi-loader
UEFI_TARGET    ?= x86_64-unknown-uefi

phase3-uefi:
	@set -e; \
	if ! rustup target list --installed 2>/dev/null | grep -q '^$(UEFI_TARGET)$$'; then \
	    echo "phase3-uefi: could not run — rust target $(UEFI_TARGET) is not installed"; \
	    echo "  (install with: rustup target add $(UEFI_TARGET))"; exit 0; fi; \
	if ! cargo metadata --no-deps --format-version 1 --manifest-path $(UEFI_MANIFEST) 2>/dev/null \
	     | grep -q '"name":"$(UEFI_BIN)"'; then \
	    echo "phase3-uefi: could not run — UEFI loader bin '$(UEFI_BIN)' is not defined in"; \
	    echo "  $(UEFI_MANIFEST) yet. The sibling UEFI lane lands the bin behind the"; \
	    echo "  '$(UEFI_FEATURES)' feature; see docs/phase3-boot-image.md §3."; \
	    echo "  (crates/boot::efi_main() returns EFI_UNSUPPORTED today)"; exit 0; fi; \
	CARGO_TARGET_DIR=$(PHASE3_TARGETDIR) cargo build --release \
	    --manifest-path $(UEFI_MANIFEST) --target $(UEFI_TARGET) \
	    --no-default-features --features $(UEFI_FEATURES) --bin $(UEFI_BIN); \
	efi=$(PHASE3_TARGETDIR)/$(UEFI_TARGET)/release/$(UEFI_BIN).efi; \
	[ -f "$$efi" ] || efi=$(PHASE3_TARGETDIR)/$(UEFI_TARGET)/release/$(UEFI_BIN); \
	if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then \
	    echo "phase3-uefi: built $$efi, but qemu-system-x86_64 is absent — boot not measured"; \
	    echo "  (install qemu-system-x86 and OVMF to run the OVMF boot)"; exit 0; fi; \
	rc=0; bash ci-phase3/run-uefi.sh "$$efi" || rc=$$?; \
	if [ $$rc -eq 3 ]; then echo "phase3-uefi: could not run (not a PASS)"; exit 0; fi; \
	exit $$rc
