# integration/psa/stm32f4 — build and test the STM32F4 PSA verified-boot /
# attestation shim.
#
# `make test` is what has to pass: it builds the host test against the
# standalone PSA subset one directory up (../src/blockle_psa_core.c and
# ../src/blockle_psa_keystore.c, UNMODIFIED) and the verifier archive, and runs
# it against the RFC 8554 Appendix F Test Case 1 vector.
#
# This directory adds no Rust and no cargo member. It is C board plumbing over
# an ABI that is already checked in.

SHELL := /bin/bash
.DEFAULT_GOAL := help

ROOT        := $(abspath $(CURDIR)/../../..)
PSA_DIR     := $(abspath $(CURDIR)/..)
PQV_INCLUDE := $(ROOT)/crates/pqverify-ffi/include
PQV_LIB     := $(ROOT)/target/debug/libpqverify.a
VECTORS     := $(ROOT)/crates/pqverify-ffi/testdata
BUILD       := $(CURDIR)/build

CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -Wconversion -Wshadow \
           -Wstrict-prototypes -Wmissing-prototypes -pedantic -O2
INCLUDE := -I$(CURDIR)/include -I$(PSA_DIR)/include -I$(PQV_INCLUDE)

# The standalone PSA subset this shim sits on. Referenced, never modified.
PSA_SRCS := $(PSA_DIR)/src/blockle_psa_core.c $(PSA_DIR)/src/blockle_psa_keystore.c

# This directory's own sources (the engine + the weak platform defaults).
BPA_SRCS := src/blockle_psa_attest_stm32f4.c src/blockle_psa_stm32f4_platform.c

ARM_CC ?= arm-none-eabi-gcc
CXX    ?= c++

.PHONY: help check header-check test test-cross size clean

help:
	@echo "integration/psa/stm32f4 — make targets"
	@echo
	@echo "  check        header-check + test + test-cross"
	@echo "  header-check the attestation header standalone, as C11 and C++17"
	@echo "  test         build the host test and run it on the RFC 8554 vector"
	@echo "  test-cross   compile the shim for Cortex-M4F and Cortex-M0+"
	@echo "  size         .text/.data/.bss of the shim objects, host build"
	@echo "  clean        remove build/"

check: header-check test test-cross
	@echo
	@echo "integration/psa/stm32f4 green."

# ---------------------------------------------------------------------------
# header-check — a header that does not compile on its own is not a header.
# ---------------------------------------------------------------------------
header-check:
	@mkdir -p $(BUILD)
	@printf '#include "blockle_psa_attest_stm32f4.h"\nint main(void){return 0;}\n' > $(BUILD)/probe.c
	@printf '#include "blockle_psa_attest_stm32f4.h"\nint main(){return 0;}\n' > $(BUILD)/probe.cpp
	$(CC) $(CFLAGS) -DBLOCKLE_PSA_STANDALONE $(INCLUDE) -fsyntax-only $(BUILD)/probe.c
	@echo "attestation header compiles clean as C11 (standalone)"
	@if command -v $(CXX) >/dev/null 2>&1; then \
	    $(CXX) -std=c++17 -Wall -Wextra -Werror -DBLOCKLE_PSA_STANDALONE \
	        $(INCLUDE) -fsyntax-only $(BUILD)/probe.cpp; \
	    echo "attestation header compiles clean as C++17 (standalone)"; \
	else \
	    echo "note: no C++ compiler found; skipped the C++ check"; \
	fi

# ---------------------------------------------------------------------------
# test
# ---------------------------------------------------------------------------
# The archive comes from the workspace, built by cargo. The host test supplies
# strong definitions of every platform hook, so it links the engine WITHOUT
# blockle_psa_stm32f4_platform.c — no weak-symbol override is involved on the
# host path. (test-cross is where the weak defaults get compiled.)
$(PQV_LIB):
	cd $(ROOT) && cargo build -p pqverify-ffi

test: $(PQV_LIB)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DBLOCKLE_PSA_STANDALONE $(INCLUDE) \
	    $(PSA_SRCS) src/blockle_psa_attest_stm32f4.c \
	    tests/attest_stm32f4_test.c $(PQV_LIB) \
	    -o $(BUILD)/attest_stm32f4_test
	$(BUILD)/attest_stm32f4_test $(VECTORS)

# ---------------------------------------------------------------------------
# cross — compile only. Proves the shim is freestanding for the real targets:
# Cortex-M4F (thumbv7em-none-eabihf, the netduinoplus2 CPU) and Cortex-M0+.
# No link step and no device here. Includes the weak platform defaults and the
# -DBPA_STM32F4_XIP_DEFAULTS reference reads, so both board-layer paths build.
# ---------------------------------------------------------------------------
test-cross:
	@if ! command -v $(ARM_CC) >/dev/null 2>&1; then \
	    echo "SKIPPED: $(ARM_CC) not installed, cannot cross-compile."; \
	    echo "         This is not a pass. Install the ARM toolchain to run it."; \
	    exit 0; \
	fi
	@mkdir -p $(BUILD)
	@set -e; for target in \
	    "m4f:-mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16" \
	    "m0plus:-mcpu=cortex-m0plus -mthumb"; do \
	    name="$${target%%:*}"; flags="$${target#*:}"; \
	    echo "==> $$name ($$flags)"; \
	    for f in $(BPA_SRCS); do \
	        $(ARM_CC) $(CFLAGS) -ffreestanding -DBLOCKLE_PSA_STANDALONE \
	            -DBLOCKLE_PSA_MAX_KEY_BYTES=60 \
	            $$flags $(INCLUDE) \
	            -c $$f -o $(BUILD)/$$(basename $$f .c).$$name.o; \
	    done; \
	    echo "    + BPA_STM32F4_XIP_DEFAULTS reference reads"; \
	    $(ARM_CC) $(CFLAGS) -ffreestanding -DBLOCKLE_PSA_STANDALONE \
	        -DBLOCKLE_PSA_MAX_KEY_BYTES=60 -DBPA_STM32F4_XIP_DEFAULTS \
	        $$flags $(INCLUDE) \
	        -c src/blockle_psa_stm32f4_xip.c \
	        -o $(BUILD)/xip.$$name.o; \
	    $(ARM_CC:gcc=size) $(BUILD)/*.$$name.o 2>/dev/null || true; \
	done
	@echo
	@echo "Shim compiles for Cortex-M4F and Cortex-M0+ with -ffreestanding."

# ---------------------------------------------------------------------------
# size — host figures, reported not asserted, and NOT device numbers. For
# per-target .text/stack use the workspace bench harness.
# ---------------------------------------------------------------------------
size:
	@mkdir -p $(BUILD)
	@for f in $(BPA_SRCS); do \
	    $(CC) $(CFLAGS) -DBLOCKLE_PSA_STANDALONE $(INCLUDE) \
	        -c $$f -o $(BUILD)/$$(basename $$f .c).o; \
	done
	@echo "Host object sizes (not a device measurement):"
	@size $(BUILD)/*.o 2>/dev/null || echo "  'size' not available on this host"

clean:
	rm -rf $(BUILD)
