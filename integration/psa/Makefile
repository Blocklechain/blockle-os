# integration/psa — build and test the PSA Crypto API surface.
#
# `make test` is what has to pass. Everything else is a thin wrapper over cc
# and cargo you can read off the recipe.

SHELL := /bin/bash
.DEFAULT_GOAL := help

ROOT        := $(abspath $(CURDIR)/../..)
PQV_INCLUDE := $(ROOT)/crates/pqverify-ffi/include
PQV_LIB     := $(ROOT)/target/debug/libpqverify.a
PQV_LIB_ML  := $(ROOT)/target/mldsa/libpqverify.a
VECTORS     := $(ROOT)/crates/pqverify-ffi/testdata
BUILD       := $(CURDIR)/build

CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -Wconversion -Wshadow \
           -Wstrict-prototypes -Wmissing-prototypes -pedantic -O2
INCLUDE := -I$(CURDIR)/include -I$(PQV_INCLUDE)

SRCS := src/blockle_psa_core.c src/blockle_psa_keystore.c

# Cross compilers, for the two Cortex-M targets the verifier is required to
# build for. Present on a machine with the ARM toolchain installed; skipped,
# loudly, on one without. "Skipped" must never read as "passed".
ARM_CC ?= arm-none-eabi-gcc

.PHONY: help check header-check test test-mldsa test-cross size clean

help:
	@echo "integration/psa — make targets"
	@echo
	@echo "  check        header-check + test + test-mldsa + test-cross"
	@echo "  header-check the header standalone, as C11 and as C++17"
	@echo "  test         build the standalone PSA subset and run the C test"
	@echo "  test-mldsa   the same against a pqverify built with --features mldsa"
	@echo "  test-cross   compile the two sources for Cortex-M0+ and M4"
	@echo "  size         .text/.data/.bss of the two objects, host build"
	@echo "  clean        remove build/"

check: header-check test test-mldsa test-cross
	@echo
	@echo "integration/psa green."

# ---------------------------------------------------------------------------
# header-check
# ---------------------------------------------------------------------------

# A header that does not compile on its own is not a header. Checked as a C
# compiler sees it with nothing else included, in both modes, and in C++ as
# well — the extern "C" block is only useful if it is correct.
CXX ?= c++

header-check:
	@mkdir -p $(BUILD)
	@printf '#include "blockle_psa.h"\nint main(void){return 0;}\n' > $(BUILD)/probe.c
	@printf '#include "blockle_psa.h"\nint main(){return 0;}\n' > $(BUILD)/probe.cpp
	$(CC) $(CFLAGS) -DBLOCKLE_PSA_STANDALONE $(INCLUDE) -fsyntax-only $(BUILD)/probe.c
	@echo "standalone header compiles clean as C11"
	@if command -v $(CXX) >/dev/null 2>&1; then \
	    $(CXX) -std=c++17 -Wall -Wextra -Werror -DBLOCKLE_PSA_STANDALONE \
	        $(INCLUDE) -fsyntax-only $(BUILD)/probe.cpp; \
	    echo "standalone header compiles clean as C++17"; \
	else \
	    echo "note: no C++ compiler found; skipped the C++ check"; \
	fi
	@echo "note: driver mode (<psa/crypto.h>) is not checked here — there is no"
	@echo "      PSA implementation in this workspace to include. See the README."

# ---------------------------------------------------------------------------
# test
# ---------------------------------------------------------------------------

# The archive comes from the workspace, built by cargo. This directory adds no
# Rust code and no cargo members: it is a C translation layer over an ABI that
# is already checked in.
$(PQV_LIB):
	cd $(ROOT) && cargo build -p pqverify-ffi

test: $(PQV_LIB)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DBLOCKLE_PSA_STANDALONE $(INCLUDE) \
	    $(SRCS) tests/psa_verify_test.c $(PQV_LIB) \
	    -o $(BUILD)/psa_verify_test
	$(BUILD)/psa_verify_test $(VECTORS)

# A separate target directory so the two archives coexist and `make test` does
# not have to rebuild the workspace to get back to the default feature set.
$(PQV_LIB_ML):
	cd $(ROOT) && CARGO_TARGET_DIR=$(ROOT)/target/mldsa-build \
	    cargo build -p pqverify-ffi --features mldsa
	@mkdir -p $(dir $(PQV_LIB_ML))
	cp $(ROOT)/target/mldsa-build/debug/libpqverify.a $(PQV_LIB_ML)

test-mldsa: $(PQV_LIB_ML)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DBLOCKLE_PSA_STANDALONE $(INCLUDE) \
	    $(SRCS) tests/psa_verify_test.c $(PQV_LIB_ML) \
	    -o $(BUILD)/psa_verify_test_mldsa
	$(BUILD)/psa_verify_test_mldsa $(VECTORS)

# ---------------------------------------------------------------------------
# cross
# ---------------------------------------------------------------------------

# Compiles only — there is no link step and no device here. What it proves is
# that both translation units are freestanding: no hosted headers, no libc
# calls the compiler has to invent, and no 64-bit assumptions. The verifier
# itself is cross-built by the workspace Makefile's `build-bare` target.
test-cross:
	@if ! command -v $(ARM_CC) >/dev/null 2>&1; then \
	    echo "SKIPPED: $(ARM_CC) not installed, cannot cross-compile."; \
	    echo "         This is not a pass. Install the ARM toolchain to run it."; \
	    exit 0; \
	fi
	@mkdir -p $(BUILD)
	@set -e; for target in \
	    "m0plus:-mcpu=cortex-m0plus -mthumb" \
	    "m4:-mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16"; do \
	    name="$${target%%:*}"; flags="$${target#*:}"; \
	    echo "==> $$name ($$flags)"; \
	    for f in $(SRCS); do \
	        $(ARM_CC) $(CFLAGS) -ffreestanding -DBLOCKLE_PSA_STANDALONE \
	            -DBLOCKLE_PSA_MAX_KEY_BYTES=60 \
	            $$flags $(INCLUDE) \
	            -c $$f -o $(BUILD)/$$(basename $$f .c).$$name.o; \
	    done; \
	    $(ARM_CC:gcc=size) $(BUILD)/*.$$name.o 2>/dev/null || true; \
	done
	@echo
	@echo "Both sources compile for Cortex-M0+ and Cortex-M4 with"
	@echo "-ffreestanding and BLOCKLE_PSA_MAX_KEY_BYTES=60 (LMS/HSS only)."
	@echo "The .bss figure above is the key slot table at that setting."

# ---------------------------------------------------------------------------
# size
# ---------------------------------------------------------------------------

# Host figures. They are reported, not asserted, and they are NOT the numbers
# for a device: a host build has different calling conventions, different
# instruction density and no cross-module inlining into a bootloader. For
# per-target figures use the workspace bench harness, which measures them.
size:
	@mkdir -p $(BUILD)
	@for f in $(SRCS); do \
	    $(CC) $(CFLAGS) -DBLOCKLE_PSA_STANDALONE $(INCLUDE) \
	        -c $$f -o $(BUILD)/$$(basename $$f .c).o; \
	done
	@echo "Host object sizes (not a device measurement):"
	@size $(BUILD)/*.o 2>/dev/null || echo "  'size' not available on this host"

clean:
	rm -rf $(BUILD)
