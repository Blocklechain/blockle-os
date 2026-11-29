# BlockleOS boot stub — build and run the bootable x86-64 image.
#
#   make -C crates/boot run        boot it in QEMU and show the serial log
#   make -C crates/boot verify     boot it and check the output against the host
#   make -C crates/boot image      build only
#   make -C crates/boot digest     host-side digest of the image, for comparison
#   make -C crates/boot lint       clippy, with the no-panic lints as errors
#   make -C crates/boot clean      remove this crate's build output
#
# This is a crate-local makefile rather than targets in the workspace makefile,
# because the image needs build flags that must not leak into any other crate's
# build — see RUSTFLAGS below. Wiring it into the top level is one line:
#
#     run-stub: ; $(MAKE) -C crates/boot run

BOOT_DIR  := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
WORKSPACE := $(abspath $(BOOT_DIR)/../..)

TARGET    := x86_64-unknown-none
PROFILE   := release
IMAGE     := $(WORKSPACE)/target/$(TARGET)/$(PROFILE)/blockle-boot-pvh
LDSCRIPT  := $(BOOT_DIR)/link/pvh-x86_64.ld
CHECKER   := $(BOOT_DIR)/tools/check_boot.py
DIGESTER  := $(BOOT_DIR)/tools/image_digest.py

# Why each of these is here:
#
#  -C relocation-model=static
#       `x86_64-unknown-none` defaults to static-PIE. A PIE expects to relocate
#       itself before it runs, and the first instruction after a hypervisor
#       hands over control is not the place for a relocation loop. Without this
#       the link fails on the absolute relocations in the 32-bit entry code.
#       Note it is NOT `-C code-model=small`: the precompiled `core` for this
#       target is built with the kernel code model, and overriding the code
#       model here makes LTO reject the mismatch. The kernel model is fine at
#       0x200000, which is representable in a sign-extended 32-bit
#       displacement.
#
#  -T <script>
#       The single-PT_LOAD layout the self-measurement depends on. See the
#       commentary in link/pvh-x86_64.ld.
#
#  --no-dynamic-linker, -z noexecstack
#       There is no dynamic linker and no stack to mark; both silence a
#       meaningless header rather than changing behaviour.
#
# Passed as RUSTFLAGS on the command line, not in a `.cargo/config.toml`, so
# that they apply to this one invocation. A config file in this directory would
# also apply to every other crate built from here.
RUSTFLAGS_IMAGE := -C relocation-model=static \
                   -C link-arg=-T$(LDSCRIPT) \
                   -C link-arg=--no-dynamic-linker \
                   -C link-arg=-znoexecstack

QEMU := qemu-system-x86_64

# -kernel with a PVH image: QEMU reads XEN_ELFNOTE_PHYS32_ENTRY out of the
# ELF's PT_NOTE, loads the PT_LOAD segment at its physical address, and enters
# 32-bit protected mode at that address. No firmware image, no disk, no FAT
# filesystem.
#
#  -machine q35      a modern chipset; the UART at 0x3F8 is there either way
#  -m 256            the identity map covers 4 GiB, the image needs ~1.3 MiB
#  -display none     no graphics; the console is the serial port
#  -net none         skips iPXE's several-second boot banner
#  -no-reboot        a triple fault should stop, not loop silently
#  -serial stdio     the 16550 at 0x3F8 arrives on stdout
#  isa-debug-exit    lets the stub end the process with a status; see
#                    src/x86/qemu.rs
QEMU_FLAGS := -machine q35 -m 256 -display none -vga none -net none -no-reboot \
              -serial stdio \
              -device isa-debug-exit,iobase=0xf4,iosize=0x04

# QEMU exits with (value << 1) | 1, and the stub writes 0x10 on success.
EXPECT_EXIT := 33

.PHONY: all image run verify digest lint clean check-qemu

all: image

image:
	@cd $(WORKSPACE) && RUSTFLAGS="$(RUSTFLAGS_IMAGE)" cargo build \
		--$(PROFILE) \
		-p blockle-boot --bin blockle-boot-pvh \
		--features pvh-stub \
		--target $(TARGET)
	@echo "image: $(IMAGE)"

check-qemu:
	@command -v $(QEMU) >/dev/null 2>&1 || { \
		echo "$(QEMU) not found."; \
		echo "  macOS:  brew install qemu"; \
		echo "  Debian: apt install qemu-system-x86"; \
		exit 1; }

# Boot it and show the log. Succeeds only if the stub reported every check
# passing, because that is what exit status $(EXPECT_EXIT) means.
run: image check-qemu
	@$(QEMU) $(QEMU_FLAGS) -kernel $(IMAGE); \
	status=$$?; \
	if [ $$status -eq $(EXPECT_EXIT) ]; then \
		echo; echo "QEMU exit $$status: the stub reported all checks passed."; \
	else \
		echo; echo "QEMU exit $$status (expected $(EXPECT_EXIT)): see the log above."; \
		exit 1; \
	fi

# The real test. Boots the image, captures the serial log, and checks it
# against a digest computed independently from the ELF on this machine — so a
# stub that printed a plausible-looking digest it did not compute would fail
# here.
# `-B`: check_boot.py imports image_digest, and a __pycache__ directory inside
# the source tree is build output in a place nothing cleans.
verify: image check-qemu
	@python3 -B $(CHECKER) \
		--image $(IMAGE) \
		--qemu $(QEMU) \
		--expect-exit $(EXPECT_EXIT) \
		-- $(QEMU_FLAGS)

# What the device's measurement should be, computed from the ELF alone.
digest: image
	@python3 -B $(DIGESTER) $(IMAGE)

# The no-panic contract, mechanically checked on the crate that actually runs on
# the metal — library and boot image, for the kernel target, with every feature
# the image uses turned on.
lint:
	@cd $(WORKSPACE) && RUSTFLAGS="$(RUSTFLAGS_IMAGE)" cargo clippy \
		-p blockle-boot --bin blockle-boot-pvh --lib \
		--features pvh-stub \
		--target $(TARGET) -- -D warnings

clean:
	@cd $(WORKSPACE) && cargo clean -p blockle-boot
