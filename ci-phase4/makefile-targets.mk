# ci-phase4/makefile-targets.mk — the `phase4-kernel` and `phase4-uefi` targets.
#
# The ci-docs lane does not edit the shared root Makefile. Instead it ships its
# targets here; the integrator wires them with a single line in the root
# Makefile:
#
#     include ci-phase4/makefile-targets.mk
#
# and, optionally, two lines in the `help:` recipe and the `.PHONY` list:
#
#     @echo "  phase4-kernel    build+boot the x86-64 kernel via PVH -kernel, read its verdict"
#     @echo "  phase4-uefi      build+boot the kernel end-to-end under OVMF (loader verifies+loads), read its verdict"
#
# Both targets are thin wrappers over cargo + the ci-phase4 runners — nothing is
# built here that a cargo command you can read off the recipe does not build —
# in the same tolerant style as the root Makefile's `phase2-board`, `phase3-mcu`
# and `phase3-uefi`: a missing cross target, a missing QEMU/OVMF, or a kernel
# bin that a sibling lane has not landed yet prints a reason and does NOT fail
# the invocation. "Could not run" must never read as "passed". Each target's
# body is a SINGLE shell invocation (one logical line via `\`) so that an early
# `exit 0` on a could-not-run actually ends the target instead of falling
# through to the build.
#
# pqverify / pqverify-ffi are consumed through their public API only and are
# never built or modified by this lane.

.PHONY: phase4-kernel phase4-uefi

# Everything Phase-4 builds goes here, so each ELF/.efi is at a deterministic
# path regardless of whether the kernel crate is its own workspace.
PHASE4_TARGETDIR ?= $(CURDIR)/target/phase4

# --- the Phase-4 kernel crate (sibling kernel_entry lane) --------------------
# Override these to match whatever that lane produced (plan §1).
KERNEL_DIR       ?= crates/blockleos-kernel
KERNEL_MANIFEST  ?= crates/blockleos-kernel/Cargo.toml
KERNEL_BIN       ?= blockle-kernel
# x86_64-unknown-none is the kernel target (plan §1). --features mldsa is the
# NORMAL kernel config (plan §notes); leave empty to build whatever the crate's
# own default selects.
KERNEL_TARGET    ?= x86_64-unknown-none
KERNEL_FEATURES  ?= mldsa
# If the kernel crate does not pin its PVH linker script in build.rs/.cargo, set
# this and it is applied via RUSTFLAGS (mirrors phase3-mcu's STUB_LDSCRIPT). An
# empty/absent script means the crate pins its own link args (like crates/boot).
KERNEL_LDSCRIPT  ?= crates/blockleos-kernel/link/pvh-x86_64.ld

# The Phase-3 UEFI loader that verifies and loads the kernel end-to-end (§2).
UEFI_DIR         ?= crates/uefi-loader
UEFI_TARGET      ?= x86_64-unknown-uefi
UEFI_BIN         ?= blockle-boot-uefi

# --- PVH -kernel: the developer / CI fast path (plan §2 first milestone) -----

phase4-kernel:
	@set -e; \
	if ! rustup target list --installed 2>/dev/null | grep -q '^$(KERNEL_TARGET)$$'; then \
	    echo "phase4-kernel: could not run — rust target $(KERNEL_TARGET) is not installed"; \
	    echo "  (install with: rustup target add $(KERNEL_TARGET))"; exit 0; fi; \
	if ! cargo metadata --no-deps --format-version 1 --manifest-path $(KERNEL_MANIFEST) 2>/dev/null \
	     | grep -q '"name":"$(KERNEL_BIN)"'; then \
	    echo "phase4-kernel: could not run — kernel bin '$(KERNEL_BIN)' is not defined in"; \
	    echo "  $(KERNEL_MANIFEST) yet. The sibling kernel_entry lane lands crates/blockleos-kernel"; \
	    echo "  (blockle_boot_main shim -> kmain -> module loader); see docs/phase4-kernel.md §1."; \
	    exit 0; fi; \
	feats=""; [ -n "$(KERNEL_FEATURES)" ] && feats="--features $(KERNEL_FEATURES)"; \
	flags=""; [ -f "$(KERNEL_LDSCRIPT)" ] && flags="-C relocation-model=static -C link-arg=-T$(KERNEL_LDSCRIPT)"; \
	RUSTFLAGS="$$flags" CARGO_TARGET_DIR=$(PHASE4_TARGETDIR) cargo build --release \
	    --manifest-path $(KERNEL_MANIFEST) --target $(KERNEL_TARGET) \
	    $$feats --bin $(KERNEL_BIN); \
	elf=$(PHASE4_TARGETDIR)/$(KERNEL_TARGET)/release/$(KERNEL_BIN); \
	if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then \
	    echo "phase4-kernel: built $$elf, but qemu-system-x86_64 is absent — boot not measured"; \
	    echo "  (install qemu-system-x86 to run the PVH -kernel boot)"; exit 0; fi; \
	rc=0; bash ci-phase4/run-pvh.sh "$$elf" || rc=$$?; \
	if [ $$rc -eq 3 ]; then echo "phase4-kernel: could not run (not a PASS)"; exit 0; fi; \
	exit $$rc

# --- UEFI + OVMF, end-to-end: the preferred product shape (plan §2 second) ---

phase4-uefi:
	@set -e; \
	if ! rustup target list --installed 2>/dev/null | grep -q '^$(KERNEL_TARGET)$$'; then \
	    echo "phase4-uefi: could not run — rust target $(KERNEL_TARGET) is not installed"; \
	    echo "  (install with: rustup target add $(KERNEL_TARGET))"; exit 0; fi; \
	if ! rustup target list --installed 2>/dev/null | grep -q '^$(UEFI_TARGET)$$'; then \
	    echo "phase4-uefi: could not run — rust target $(UEFI_TARGET) is not installed"; \
	    echo "  (install with: rustup target add $(UEFI_TARGET))"; exit 0; fi; \
	if ! cargo metadata --no-deps --format-version 1 --manifest-path $(KERNEL_MANIFEST) 2>/dev/null \
	     | grep -q '"name":"$(KERNEL_BIN)"'; then \
	    echo "phase4-uefi: could not run — kernel bin '$(KERNEL_BIN)' is not defined yet"; \
	    echo "  ($(KERNEL_MANIFEST); sibling kernel_entry lane; see docs/phase4-kernel.md §1)."; \
	    exit 0; fi; \
	if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then \
	    echo "phase4-uefi: could not run — qemu-system-x86_64 is absent"; \
	    echo "  (install qemu-system-x86 + OVMF to run the loader+kernel under OVMF)"; exit 0; fi; \
	feats=""; [ -n "$(KERNEL_FEATURES)" ] && feats="--features $(KERNEL_FEATURES)"; \
	flags=""; [ -f "$(KERNEL_LDSCRIPT)" ] && flags="-C relocation-model=static -C link-arg=-T$(KERNEL_LDSCRIPT) -C link-arg=--entry=blockle_kernel_uefi_main"; \
	RUSTFLAGS="$$flags" CARGO_TARGET_DIR=$(PHASE4_TARGETDIR) cargo build --release \
	    --manifest-path $(KERNEL_MANIFEST) --target $(KERNEL_TARGET) \
	    $$feats --bin $(KERNEL_BIN); \
	kernel=$(PHASE4_TARGETDIR)/$(KERNEL_TARGET)/release/$(KERNEL_BIN); \
	( cd $(UEFI_DIR) && CARGO_TARGET_DIR=$(PHASE4_TARGETDIR)-uefi cargo build --release --features esp,kernel-handoff,qemu-exit ); \
	efi=$(PHASE4_TARGETDIR)-uefi/$(UEFI_TARGET)/release/$(UEFI_BIN).efi; \
	[ -f "$$efi" ] || efi=$(PHASE4_TARGETDIR)-uefi/$(UEFI_TARGET)/release/$(UEFI_BIN); \
	echo "phase4-uefi: built kernel ($$kernel) and handoff-capable loader ($$efi)."; \
	if [ -n "$(PHASE4_KERNEL_SIG)" ] && [ -f "$(PHASE4_KERNEL_SIG)" ]; then \
	    rc=0; KERNEL_ESP_NAME=payload.bin ESP_EXTRA_DIR="$(PHASE4_ESP_EXTRA)" \
	        bash ci-phase4/run-uefi.sh "$$efi" "$$kernel" || rc=$$?; \
	    if [ $$rc -eq 3 ]; then echo "phase4-uefi: could not run (not a PASS)"; exit 0; fi; \
	    exit $$rc; \
	fi; \
	echo "phase4-uefi: could not run the end-to-end boot (not a PASS) — DEFERRED milestone."; \
	echo "  The loader verifies and loads a REAL signed kernel ELF and jumps to its 64-bit"; \
	echo "  entry (demonstrated in bring-up); a reproducible gate additionally needs:"; \
	echo "    (1) a kernel ELF signed under the loader's trust root staged on the ESP, and"; \
	echo "    (2) the kernel's UEFI-path paging (it still assumes the PVH identity map, so"; \
	echo "        the OVMF boot reaches the kernel and stops at W^X re-protection)."; \
	echo "  See docs/phase4-kernel.md. Use phase4-kernel (PVH) for the gated module-loader PASS."; \
	exit 0
