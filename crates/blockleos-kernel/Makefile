# BlockleOS kernel (Phase 4) — build and run the bootable x86-64 image.
#
#   make -C crates/blockleos-kernel run      boot it in QEMU and show the log
#   make -C crates/blockleos-kernel verify   boot it and gate on RESULT=PASS/END
#   make -C crates/blockleos-kernel image    build only
#   make -C crates/blockleos-kernel lint     clippy, no-panic lints as errors
#   make -C crates/blockleos-kernel test     host unit/integration tests
#   make -C crates/blockleos-kernel clean    remove this crate's build output
#
# A crate-local makefile, like crates/boot/Makefile, because the image needs
# build flags that must not leak into any other crate (RUSTFLAGS below). It
# reuses crates/boot's linker script and the proven PVH convention unchanged.

KDIR      := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
WORKSPACE := $(abspath $(KDIR)/../..)

TARGET    := x86_64-unknown-none
PROFILE   := release
IMAGE     := $(WORKSPACE)/target/$(TARGET)/$(PROFILE)/blockle-kernel
# The single-PT_LOAD layout the self-measurement depends on — crates/boot's
# script, reused unchanged (Phase 4 adds no linker script of its own).
LDSCRIPT  := $(WORKSPACE)/crates/boot/link/pvh-x86_64.ld

# Same flags, and the same reasons, as crates/boot/Makefile:
#  -C relocation-model=static   the target defaults to static-PIE; the 32-bit
#                               entry code needs absolute relocations.
#  -T <script>                  the single-PT_LOAD layout.
#  --no-dynamic-linker, -znoexecstack   silence meaningless headers.
#  --entry=blockle_kernel_uefi_main   set the ELF e_entry to the 64-bit UEFI
#                               entry. PVH is unaffected — QEMU -kernel enters at
#                               the PT_NOTE XEN_ELFNOTE_PHYS32_ENTRY (which still
#                               points at _blockle_start32), not e_entry — while
#                               the UEFI loader (crates/uefi-loader handoff) jumps
#                               to e_entry in long mode with RDI = *BootInfo. One
#                               image, two correct entries; see src/bin/kernel.rs.
RUSTFLAGS_IMAGE := -C relocation-model=static \
                   -C link-arg=-T$(LDSCRIPT) \
                   -C link-arg=--no-dynamic-linker \
                   -C link-arg=-znoexecstack \
                   -C link-arg=--entry=blockle_kernel_uefi_main

QEMU := qemu-system-x86_64

# -kernel with a PVH image: QEMU reads XEN_ELFNOTE_PHYS32_ENTRY out of the ELF's
# PT_NOTE, loads the PT_LOAD at its physical address, and enters 32-bit
# protected mode there. No firmware, no disk, no FAT filesystem — the PVH dev/CI
# fast path. (The UEFI+OVMF end-to-end milestone runs through crates/uefi-loader
# and its scripts/run-ovmf.sh, not here.)
QEMU_FLAGS := -machine q35 -m 256 -display none -vga none -net none -no-reboot \
              -serial stdio \
              -device isa-debug-exit,iobase=0xf4,iosize=0x04

# QEMU exits with (value << 1) | 1, and the kernel writes 0x10 on success.
EXPECT_EXIT := 33

.PHONY: all image run verify lint test clean check-qemu

all: image

image:
	@cd $(WORKSPACE) && RUSTFLAGS="$(RUSTFLAGS_IMAGE)" cargo build \
		--$(PROFILE) \
		-p blockleos-kernel --bin blockle-kernel \
		--features kernel-bin \
		--target $(TARGET)
	@echo "image: $(IMAGE)"

check-qemu:
	@command -v $(QEMU) >/dev/null 2>&1 || { \
		echo "$(QEMU) not found."; \
		echo "  macOS:  brew install qemu"; \
		echo "  Debian: apt install qemu-system-x86"; \
		exit 1; }

# Boot it and show the log. Succeeds only on exit status $(EXPECT_EXIT), which
# is what the kernel writes when every check (positive + all negatives) passed.
run: image check-qemu
	@$(QEMU) $(QEMU_FLAGS) -kernel $(IMAGE); \
	status=$$?; \
	if [ $$status -eq $(EXPECT_EXIT) ]; then \
		echo; echo "QEMU exit $$status: the kernel reported all checks passed."; \
	else \
		echo; echo "QEMU exit $$status (expected $(EXPECT_EXIT)): see the log above."; \
		exit 1; \
	fi

# The gate-readable check, speaking the ci-phase3/uefi RESULT= contract: PASS
# iff END printed, RESULT=PASS present, no RESULT=FAIL and no fault/panic
# marker. A missing QEMU reports "could not run" and does NOT read as a pass.
verify: image
	@command -v $(QEMU) >/dev/null 2>&1 || { \
		echo "PHASE4-KERNEL: COULD NOT RUN (no $(QEMU); this is not a PASS)."; exit 0; }
	@log=$$(mktemp); \
	( $(QEMU) $(QEMU_FLAGS) -kernel $(IMAGE) 2>&1 | tee "$$log" ) || true; \
	echo "----- verdict -----"; \
	if grep -qiE 'panic|abort|exception' "$$log"; then \
		echo "RESULT=FAIL (fault/panic marker in the log)"; rm -f "$$log"; exit 1; fi; \
	if ! grep -q 'END' "$$log"; then \
		echo "RESULT=FAIL (no END sentinel — run did not complete)"; rm -f "$$log"; exit 1; fi; \
	if grep -q 'RESULT=FAIL' "$$log"; then \
		echo "RESULT=FAIL (kernel reported a failing check)"; rm -f "$$log"; exit 1; fi; \
	if grep -q 'RESULT=PASS' "$$log"; then \
		echo "RESULT=PASS (kernel loaded a verified module and refused the negatives)"; \
		rm -f "$$log"; exit 0; fi; \
	echo "RESULT=FAIL (inconclusive: completed but printed no RESULT= verdict)"; \
	rm -f "$$log"; exit 1

# The no-panic contract, mechanically checked on the crate that runs on the
# metal — library and kernel bin, for the kernel target, with every feature the
# image uses turned on.
lint:
	@cd $(WORKSPACE) && RUSTFLAGS="$(RUSTFLAGS_IMAGE)" cargo clippy \
		-p blockleos-kernel --bin blockle-kernel --lib \
		--features kernel-bin \
		--target $(TARGET) -- -D warnings

# Host tests: the module format and the verifier gate, end to end, including the
# harness-gated glitched-verdict control.
test:
	@cd $(WORKSPACE) && cargo test -p blockleos-kernel --features "encode harness"

clean:
	@cd $(WORKSPACE) && cargo clean -p blockleos-kernel
