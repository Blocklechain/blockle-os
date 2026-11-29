# examples/c — build the verified-boot example, for the host and for a
# Cortex-M0+.
#
#   make host    build and run it on this machine
#   make m0      cross-compile and link a Cortex-M0+ firmware image
#   make m4      the same for a Cortex-M4F
#   make qemu    run the M0+ image under QEMU and print the verdict
#   make size    report flash and RAM for the firmware image
#   make all     host + m0 + m4
#
# Every recipe is one visible command. The exact arm-none-eabi-gcc line is in
# $(ARM_LINK_CMD) below, and `make print-commands` prints it with every variable
# expanded, so it can be copied into a vendor's own build system.

SHELL := /bin/bash
.DEFAULT_GOAL := help

# Workspace root, found from this file rather than from the working directory.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
FFI_INCLUDE := $(ROOT)/crates/pqverify-ffi/include

# --- the three library builds -----------------------------------------------
#
# `--release` is not an optimisation preference here. The workspace sets
# panic = "abort", lto and opt-level = "s" in [profile.release], and the
# bare-metal targets are the ones where a panic has nowhere to unwind to. Build
# firmware from the release profile.
CARGO ?= cargo
HOST_FEATURES ?= selftest
M0_FEATURES   ?= selftest
M4_FEATURES   ?= selftest

M0_TRIPLE := thumbv6m-none-eabi
M4_TRIPLE := thumbv7em-none-eabihf

HOST_LIB := $(ROOT)/target/release/libpqverify.a
M0_LIB   := $(ROOT)/target/$(M0_TRIPLE)/release/libpqverify.a
M4_LIB   := $(ROOT)/target/$(M4_TRIPLE)/release/libpqverify.a

# --- host --------------------------------------------------------------------
CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -pedantic -O2
HOST_BIN := build/verify_boot_host

# --- cross -------------------------------------------------------------------
ARM_CC    ?= arm-none-eabi-gcc
ARM_SIZE  ?= arm-none-eabi-size
ARM_OBJDUMP ?= arm-none-eabi-objdump

# -mcpu=cortex-m0plus -mthumb must match the Rust target triple's ISA. Mixing a
# thumbv7em staticlib into an M0+ link produces instructions the part cannot
# execute, and the linker will not always tell you.
M0_ARCH := -mcpu=cortex-m0plus -mthumb
M4_ARCH := -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16

# -ffreestanding          there is no hosted environment
# -nostdlib               no crt0, no libc, no default library list. gcc's
#                         default spec links -lc and -lg, which do not exist on
#                         a bare arm-none-eabi toolchain with no newlib. More to
#                         the point: a verifier that needed a libc would not be
#                         usable in a bootloader, so linking without one is the
#                         check, not the workaround. -lgcc is added back at the
#                         end for the ARM integer-division helpers.
# -ffunction-sections
#   + --gc-sections       drop what is not reachable; the verifier is small,
#                         but libgcc is not, and this is what keeps it out
# -Wl,-Map                a map file is how you answer "why is this so big"
#
# No -lc and no -specs=: the link is fully freestanding. It needs no libc,
# because the Rust staticlib carries weak definitions of memcpy, memset and
# memcmp (from compiler_builtins) and nothing in the verifier calls anything
# else. That is checked, not assumed -- `make symbols` fails the build if
# malloc, printf or a syscall stub turns up in the image.
ARM_CFLAGS := -std=c11 -Wall -Wextra -Werror -pedantic -Os -g3 \
              -ffreestanding -ffunction-sections -fdata-sections \
              -I$(FFI_INCLUDE) -I.
ARM_LDFLAGS := -nostdlib -Wl,--gc-sections -Wl,-z,noexecstack
# Compiler support library, last on the line so it resolves what came before it.
ARM_LIBS := -lgcc

LINKER_SCRIPT := bare/cortex-m0plus.ld
M0_ELF := build/verify_boot_m0.elf
M4_ELF := build/verify_boot_m4.elf

SOURCES_BARE := bare/startup.c bare/main.c verify_boot.c

# THE COMMAND. This is the line a C developer needs; everything above is just
# names for its parts.
define ARM_LINK_CMD
$(ARM_CC) $(M0_ARCH) $(ARM_CFLAGS) $(ARM_LDFLAGS) \
    -T$(LINKER_SCRIPT) \
    -Wl,-Map,$(M0_ELF:.elf=.map) \
    $(SOURCES_BARE) \
    $(M0_LIB) $(ARM_LIBS) \
    -o $(M0_ELF)
endef

.PHONY: help all host m0 m4 qemu qemu-negative qemu-stack size symbols print-commands clean vector

help:
	@echo "examples/c — pqverify from C"
	@echo
	@echo "  make host            build + run the example on this machine"
	@echo "  make m0              link a Cortex-M0+ image (thumbv6m-none-eabi)"
	@echo "  make m4              link a Cortex-M4F image (thumbv7em-none-eabihf)"
	@echo "  make qemu            run the M0+ image under QEMU, print the verdict"
	@echo "  make qemu-negative   same, with one bit flipped; must be rejected"
	@echo "  make qemu-stack      measure the stack high-water mark on target"
	@echo "  make size            flash/RAM of the M0+ image"
	@echo "  make symbols         check nothing hosted leaked into the image"
	@echo "  make print-commands  print the exact compile/link command lines"
	@echo "  make vector          regenerate rfc8554_tc1.h from the RFC vectors"
	@echo "  make clean"

all: host m0 m4

build:
	@mkdir -p build

# --- host build and run ------------------------------------------------------

$(HOST_LIB):
	$(CARGO) build --release --manifest-path $(ROOT)/Cargo.toml \
	    -p pqverify-ffi --features $(HOST_FEATURES)

host: build $(HOST_LIB)
	$(CC) $(CFLAGS) -I$(FFI_INCLUDE) -I. \
	    main_host.c verify_boot.c \
	    $(HOST_LIB) \
	    -o $(HOST_BIN)
	@echo
	./$(HOST_BIN)

# --- Cortex-M0+ --------------------------------------------------------------

$(M0_LIB):
	$(CARGO) build --release --manifest-path $(ROOT)/Cargo.toml \
	    -p pqverify-ffi --features $(M0_FEATURES) --target $(M0_TRIPLE)

m0: build $(M0_LIB)
	$(ARM_LINK_CMD)
	@echo
	@$(ARM_SIZE) $(M0_ELF)

# --- Cortex-M4F --------------------------------------------------------------

$(M4_LIB):
	$(CARGO) build --release --manifest-path $(ROOT)/Cargo.toml \
	    -p pqverify-ffi --features $(M4_FEATURES) --target $(M4_TRIPLE)

m4: build $(M4_LIB)
	$(ARM_CC) $(M4_ARCH) $(ARM_CFLAGS) $(ARM_LDFLAGS) \
	    -T$(LINKER_SCRIPT) \
	    -Wl,-Map,$(M4_ELF:.elf=.map) \
	    $(SOURCES_BARE) \
	    $(M4_LIB) $(ARM_LIBS) \
	    -o $(M4_ELF)
	@echo
	@$(ARM_SIZE) $(M4_ELF)

# --- run on an emulated Cortex-M ---------------------------------------------
#
# lm3s6965evb is the machine qemu-system-arm actually models, and `-cpu
# cortex-m3` executes the ARMv6-M instruction stream an M0+ build produces. Its
# memory map (flash at 0, SRAM at 0x20000000) matches the linker script.
#
# This is a CORRECTNESS harness and not a timing model. Nothing about cycles,
# microseconds or energy may be inferred from it: QEMU does not model the
# pipeline, the flash wait states, or the bus. It answers one question, which is
# whether the code computes the right answer on an ARM target.
qemu: build
	$(CARGO) build --release --manifest-path $(ROOT)/Cargo.toml \
	    -p pqverify-ffi --features $(M0_FEATURES) --target $(M0_TRIPLE)
	$(ARM_CC) $(M0_ARCH) $(ARM_CFLAGS) -DEXAMPLE_SEMIHOSTING $(ARM_LDFLAGS) \
	    -T$(LINKER_SCRIPT) \
	    $(SOURCES_BARE) \
	    $(M0_LIB) $(ARM_LIBS) \
	    -o build/verify_boot_m0_semihost.elf
	@echo
	qemu-system-arm -cpu cortex-m3 -machine lm3s6965evb -nographic \
	    -semihosting-config enable=on,target=native \
	    -kernel build/verify_boot_m0_semihost.elf

# Measure the stack high-water mark on the emulated target, by painting the
# stack before main() and finding the deepest word that changed. This is how the
# stack figure in the README stops being an estimate.
qemu-stack: build
	$(CARGO) build --release --manifest-path $(ROOT)/Cargo.toml \
	    -p pqverify-ffi --features $(M0_FEATURES) --target $(M0_TRIPLE)
	$(ARM_CC) $(M0_ARCH) $(ARM_CFLAGS) \
	    -DEXAMPLE_SEMIHOSTING -DEXAMPLE_STACK_PAINT \
	    $(ARM_LDFLAGS) -T$(LINKER_SCRIPT) \
	    $(SOURCES_BARE) \
	    $(M0_LIB) $(ARM_LIBS) \
	    -o build/verify_boot_m0_stack.elf
	@echo
	qemu-system-arm -cpu cortex-m3 -machine lm3s6965evb -nographic \
	    -semihosting-config enable=on,target=native \
	    -kernel build/verify_boot_m0_stack.elf

# The negative case, on the emulated target. A verifier whose implementation was
# `return 0;` would pass `make qemu`; it would fail this. The expectation is
# inverted on purpose: the run MUST report failure.
qemu-negative: build
	$(CARGO) build --release --manifest-path $(ROOT)/Cargo.toml \
	    -p pqverify-ffi --features $(M0_FEATURES) --target $(M0_TRIPLE)
	$(ARM_CC) $(M0_ARCH) $(ARM_CFLAGS) -DEXAMPLE_SEMIHOSTING -DEXAMPLE_TAMPER \
	    $(ARM_LDFLAGS) -T$(LINKER_SCRIPT) \
	    $(SOURCES_BARE) \
	    $(M0_LIB) $(ARM_LIBS) \
	    -o build/verify_boot_m0_tampered.elf
	@echo
	@if qemu-system-arm -cpu cortex-m3 -machine lm3s6965evb -nographic \
	    -semihosting-config enable=on,target=native \
	    -kernel build/verify_boot_m0_tampered.elf ; then \
	    echo; echo "FAIL: a tampered image was accepted on the target"; exit 1; \
	else \
	    echo; echo "ok: the tampered image was rejected, as it must be"; \
	fi

# --- inspection --------------------------------------------------------------

size: m0
	@echo
	@echo "Sections (flash is .vector_table + .text; RAM is .data + .bss + stack):"
	@$(ARM_SIZE) -A $(M0_ELF)

# A firmware image that references malloc, printf or a syscall has picked up a
# hosted dependency, which on a part with no OS is a bug waiting for a specific
# input. Check, rather than assume.
symbols: m0
	@echo "Undefined symbols in the image (should be none):"
	@$(ARM_OBJDUMP) -t $(M0_ELF) | grep -E '\*UND\*' || echo "  none"
	@echo
	@echo "Hosted symbols that must not be reachable:"
	@if $(ARM_OBJDUMP) -t $(M0_ELF) | grep -Ew 'malloc|free|printf|fopen|_sbrk' ; then \
	    echo "  FOUND — investigate the map file"; exit 1; \
	else \
	    echo "  none"; \
	fi

print-commands:
	@echo "# Rust staticlib for the M0+:"
	@echo "cargo build --release -p pqverify-ffi --features $(M0_FEATURES) --target $(M0_TRIPLE)"
	@echo
	@echo "# Link it into a firmware image:"
	@echo "$(ARM_LINK_CMD)"

vector:
	./tools/embed-vector.sh

clean:
	rm -rf build
