# Host test for the pqverify Zephyr module.
#
#   make            everything below that returns a verdict; non-zero on failure
#   make test       the six policy configurations, the flash reader, the sample
#   make arm        cross-compile the glue for ARMv6-M and report its size
#   make clean
#
# There is no Zephyr here and that is the point. src/policy.c includes no Zephyr
# header, so the CONFIG_* symbols a Zephyr build would supply through autoconf.h
# can be supplied as -D flags instead, and the file the board compiles is the
# file this test compiles.
#
# src/flash_reader.c does need Zephyr headers, and is built here against the
# minimal stand-ins in stub/. That tests its logic and not its interaction with
# a driver; ../../README.md says so in those words.
#
# Six configurations, because the policy's behaviour IS the configuration:
#
#   kconfig    exactly what the Kconfig defaults resolve to: w=8, h=5, depth 1
#   depth2     the sample's: the same with HSS depth 2, which its vector needs
#   all        every registered parameter set, HSS depth 8
#   w4_h10     only the set TC2's ROOT uses, so TC2's CHILD must be rejected —
#              the configuration that tells a descending walk from a shallow one
#   nopolicy   CONFIG_PQVERIFY_POLICY off: everything registered is accepted
#   hss_off    CONFIG_PQVERIFY_HSS off, so the accepted depth is 1 — the
#              configuration a device issued one-level keys should ship, and
#              the only one that exercises the depth rejection

SHELL := /bin/bash
.DEFAULT_GOAL := test

HERE   := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
MODULE := $(abspath $(HERE)/../..)
ROOT   := $(abspath $(MODULE)/../..)

VECTORS     := $(ROOT)/crates/pqverify/tests/vectors
FFI_INCLUDE := $(ROOT)/crates/pqverify-ffi/include
HOST_LIB    := $(ROOT)/target/release/libpqverify.a

CARGO ?= cargo
CC    ?= cc

# -Wconversion is on because the glue is written to pass it, and an implicit
# narrowing conversion in code that computes buffer bounds is the kind of defect
# a warning is for.
CFLAGS_BASE := -std=c11 -Wall -Wextra -Werror -Wconversion -O2 \
               -I$(FFI_INCLUDE) -I$(MODULE)/include \
               -DVECTOR_DIR='"$(VECTORS)"'

# -pedantic for the module's own sources, which are written to pass it. It is
# NOT used for the sample: the sample calls Zephyr's IS_ENABLED(), whose
# definition passes zero arguments to a variadic macro, which -pedantic rejects.
# That is a property of Zephyr's macro, not a defect in the sample, and a real
# Zephyr build does not compile with -pedantic.
CFLAGS := $(CFLAGS_BASE) -pedantic

SOURCES := $(HERE)/main.c $(MODULE)/src/policy.c

BUILD := $(HERE)/build

# One -D set per configuration. These are exactly the symbols Kconfig would
# define, with the same names, so a disagreement between this test and a real
# Zephyr build would have to come from Kconfig's defaults and not from the glue.
COMMON   := -DCONFIG_PQVERIFY -DCONFIG_PQVERIFY_LMS -DCONFIG_PQVERIFY_STREAMING \
            -DCONFIG_PQVERIFY_STREAM_SCRATCH_SIZE=256
# Exactly what Kconfig's own defaults resolve to with CONFIG_PQVERIFY=y, read
# out of the Kconfig file itself: w=8, h=5, HSS present but depth 1, policy on,
# streaming on, 256-byte scratch. This is the configuration most integrators
# will get without choosing anything, so it is the one that must be right.
CFG_kconfig  := $(COMMON) -DCONFIG_PQVERIFY_POLICY \
                -DCONFIG_PQVERIFY_LMOTS_W8 -DCONFIG_PQVERIFY_LMS_H5 \
                -DCONFIG_PQVERIFY_HSS -DCONFIG_PQVERIFY_HSS_MAX_LEVELS=1
# The sample's configuration: the same, with the depth raised to 2 because its
# vector is a two-level key.
CFG_depth2   := $(COMMON) -DCONFIG_PQVERIFY_POLICY \
                -DCONFIG_PQVERIFY_LMOTS_W8 -DCONFIG_PQVERIFY_LMS_H5 \
                -DCONFIG_PQVERIFY_HSS -DCONFIG_PQVERIFY_HSS_MAX_LEVELS=2
CFG_all      := $(COMMON) -DCONFIG_PQVERIFY_POLICY \
                -DCONFIG_PQVERIFY_LMOTS_W1 -DCONFIG_PQVERIFY_LMOTS_W2 \
                -DCONFIG_PQVERIFY_LMOTS_W4 -DCONFIG_PQVERIFY_LMOTS_W8 \
                -DCONFIG_PQVERIFY_LMS_H5 -DCONFIG_PQVERIFY_LMS_H10 \
                -DCONFIG_PQVERIFY_LMS_H15 -DCONFIG_PQVERIFY_LMS_H20 \
                -DCONFIG_PQVERIFY_LMS_H25 \
                -DCONFIG_PQVERIFY_HSS -DCONFIG_PQVERIFY_HSS_MAX_LEVELS=8
CFG_w4_h10   := $(COMMON) -DCONFIG_PQVERIFY_POLICY \
                -DCONFIG_PQVERIFY_LMOTS_W4 -DCONFIG_PQVERIFY_LMS_H10 \
                -DCONFIG_PQVERIFY_HSS -DCONFIG_PQVERIFY_HSS_MAX_LEVELS=8
CFG_nopolicy := $(COMMON) \
                -DCONFIG_PQVERIFY_HSS -DCONFIG_PQVERIFY_HSS_MAX_LEVELS=8
CFG_hss_off  := $(COMMON) -DCONFIG_PQVERIFY_POLICY \
                -DCONFIG_PQVERIFY_LMOTS_W8 -DCONFIG_PQVERIFY_LMS_H5

CONFIGS := kconfig depth2 all w4_h10 nopolicy hss_off

.PHONY: test build lib clean
.NOTPARALLEL:

# One build/run target pair per configuration, generated rather than repeated.
define PQVERIFY_CONFIG_RULE
.PHONY: build-$(1) run-$(1)

build-$(1): lib | $$(BUILD)
	@echo "==> cc $(1)"
	$$(CC) $$(CFLAGS) $$(CFG_$(1)) -DCONFIG_LABEL='"$(1)"' \
	    $$(SOURCES) $$(HOST_LIB) -o $$(BUILD)/policy_$(1)

run-$(1): build-$(1)
	$$(BUILD)/policy_$(1)
endef

$(foreach cfg,$(CONFIGS),$(eval $(call PQVERIFY_CONFIG_RULE,$(cfg))))

# --release is not an optimisation preference: the workspace sets
# panic = "abort", lto and opt-level = "s" there, and the archive a device links
# is a release archive.
lib:
	$(CARGO) build --release -p pqverify-ffi --features selftest \
	    --manifest-path $(ROOT)/Cargo.toml

$(BUILD):
	@mkdir -p $(BUILD)

build: $(addprefix build-,$(CONFIGS)) build-flash

# The flash reader is the one glue file that needs Zephyr headers, so it is
# built against the minimal stand-ins in stub/ — an opaque `struct device` and
# one flash_read() declaration with Zephyr's signature. That is enough to
# exercise the chunking, the window bounds and the error propagation, and it is
# not a claim that the reader has been run against a driver.
.PHONY: build-flash run-flash

build-flash: lib | $(BUILD)
	@echo "==> cc flash"
	$(CC) $(CFLAGS) -I$(HERE)/stub $(COMMON) \
	    -DCONFIG_PQVERIFY_POLICY -DCONFIG_PQVERIFY_LMOTS_W8 \
	    -DCONFIG_PQVERIFY_LMS_H5 -DCONFIG_PQVERIFY_HSS \
	    -DCONFIG_PQVERIFY_HSS_MAX_LEVELS=2 \
	    -DCONFIG_PQVERIFY_FLASH_READER \
	    $(HERE)/flash_main.c $(MODULE)/src/flash_reader.c $(MODULE)/src/policy.c \
	    $(HOST_LIB) -o $(BUILD)/flash_reader

run-flash: build-flash
	$(BUILD)/flash_reader

# The sample application's source, compiled and run on the host against the
# same stand-in headers plus a printk that is printf.
#
# This is not a Zephyr build and does not pretend to be one. What it catches is
# everything that does not need Zephyr to be wrong: a mistyped expectation, a
# case whose expected status is wrong for the configuration, a buffer index into
# the wrong byte of the key. Those are the defects most likely to be in a sample
# whose author could not run it, which is the honest situation here — there is
# no Zephyr tree or SDK on the machine this was written on.
#
# The .inc files are generated the way Zephyr's generate_inc_file_for_target()
# generates them: the vector binaries as comma-separated byte literals.
.PHONY: build-sample run-sample

SAMPLE := $(MODULE)/samples/verify_signature
GEN    := $(BUILD)/include/generated

# The same symbols the sample's prj.conf sets, including its 64-byte scratch
# buffer, so the chunk count the host run prints is the chunk count a board
# would print.
SAMPLE_CFG := -DCONFIG_PQVERIFY -DCONFIG_PQVERIFY_LMS \
              -DCONFIG_PQVERIFY_STREAMING \
              -DCONFIG_PQVERIFY_STREAM_SCRATCH_SIZE=64 \
              -DCONFIG_PQVERIFY_POLICY \
              -DCONFIG_PQVERIFY_LMOTS_W8 -DCONFIG_PQVERIFY_LMS_H5 \
              -DCONFIG_PQVERIFY_HSS -DCONFIG_PQVERIFY_HSS_MAX_LEVELS=2 \
              -DCONFIG_PQVERIFY_SELFTEST

build-sample: lib | $(BUILD)
	@mkdir -p $(GEN)
	@for part in pub msg sig; do \
	    python3 -c "import sys; d=open(sys.argv[1],'rb').read(); \
	        print(', '.join('0x%02x' % b for b in d))" \
	        $(ROOT)/crates/pqverify-ffi/testdata/tc1_$$part.bin \
	        > $(GEN)/tc1_$$part.inc || exit 1; \
	done
	@echo "==> cc sample"
	$(CC) $(CFLAGS_BASE) -I$(HERE)/stub -I$(GEN) $(SAMPLE_CFG) \
	    $(SAMPLE)/src/main.c $(MODULE)/src/policy.c \
	    $(HOST_LIB) -o $(BUILD)/sample

run-sample: build-sample
	$(BUILD)/sample

# Stops at the first configuration that fails. A policy layer that is wrong
# under one configuration is wrong, and the remaining output would be noise.
test: $(addprefix run-,$(CONFIGS)) run-flash run-sample
	@echo
	@echo "all $(words $(CONFIGS)) policy configurations, the flash reader and the sample passed"

# --- cross-compile check -----------------------------------------------------
#
# Compile the glue for ARMv6-M with arm-none-eabi-gcc, partially link it against
# the real Cortex-M0+ archive, and list what is still undefined.
#
# This is not a Zephyr build and produces no runnable image. What it establishes
# is narrow and worth having: the glue compiles for the target ISA rather than
# only for the host, it needs no hosted environment — this toolchain has no
# newlib, so there is no libc on the include path at all — the pqverify_*
# symbols it calls are really in the archive Cargo produces for thumbv6m, and
# the only symbols left over are ones Zephyr is responsible for. A missing
# symbol found here is one not found at a vendor's link step.
#
# The sample is deliberately not part of this: it calls printk() and memcpy(),
# which Zephyr provides and a bare toolchain does not. That is correct for an
# application and wrong for the glue, which is why only the glue is checked this
# way.
ARM_CC      ?= arm-none-eabi-gcc
ARM_LD      ?= arm-none-eabi-ld
ARM_NM      ?= arm-none-eabi-nm
M0_TRIPLE   := thumbv6m-none-eabi
M0_LIB      := $(ROOT)/target/$(M0_TRIPLE)/release/libpqverify.a
ARM_CFLAGS  := -mcpu=cortex-m0plus -mthumb -std=c11 -Wall -Wextra -Werror \
               -Wconversion -Os -ffreestanding -ffunction-sections -fdata-sections \
               -I$(FFI_INCLUDE) -I$(MODULE)/include \
               -I$(HERE)/stub -I$(HERE)/stub/bare

.PHONY: arm

arm: | $(BUILD)
	@command -v $(ARM_CC) >/dev/null || { echo "$(ARM_CC) not found; skipping"; exit 0; }
	$(CARGO) build --release -p pqverify-ffi --features selftest \
	    --target $(M0_TRIPLE) --manifest-path $(ROOT)/Cargo.toml
	$(ARM_CC) $(ARM_CFLAGS) $(CFG_depth2) -DCONFIG_PQVERIFY_FLASH_READER \
	    -c $(MODULE)/src/policy.c -o $(BUILD)/policy_m0.o
	$(ARM_CC) $(ARM_CFLAGS) $(CFG_depth2) -DCONFIG_PQVERIFY_FLASH_READER \
	    -c $(MODULE)/src/flash_reader.c -o $(BUILD)/flash_reader_m0.o
	$(ARM_LD) -r -z noexecstack -o $(BUILD)/merged_m0.o \
	    $(BUILD)/policy_m0.o $(BUILD)/flash_reader_m0.o $(M0_LIB)
	@echo
	@echo "Undefined symbols remaining (Zephyr's to provide):"
	@$(ARM_NM) --undefined-only $(BUILD)/merged_m0.o | sort -u | sed 's/^/    /'
	@echo
	@echo "Glue size for Cortex-M0+, -Os, before --gc-sections:"
	@for o in policy_m0.o flash_reader_m0.o; do \
	    printf '    %-20s %s bytes\n' "$$o" \
	        "$$(arm-none-eabi-size -A $(BUILD)/$$o | \
	            awk '/^\.(text|rodata|data)/{t+=$$2} END{print t}')"; \
	done
	@printf '    %-20s %s bytes\n' "total" \
	    "$$(arm-none-eabi-size -A $(BUILD)/policy_m0.o $(BUILD)/flash_reader_m0.o | \
	        awk '/^\.(text|rodata|data)/{t+=$$2} END{print t}')"
	@echo
	@echo "    This is the module's own cost. The verifier's is measured per"
	@echo "    target and per feature set in ../../../../bench/RESULTS.md."

# --- Kconfig check -----------------------------------------------------------
#
# The README states what the module's Kconfig defaults resolve to. This is the
# command that produces that statement, so the claim is reproducible rather
# than asserted. It uses kconfiglib -- the same parser Zephyr uses -- but it is
# NOT a Zephyr build: nothing here sources Kconfig.zephyr, so board-dependent
# defaults and any symbol defined outside this file are out of its scope.
# Skipped loudly if kconfiglib is absent; a skip is not a pass.
.PHONY: kconfig

kconfig:
	@python3 -c 'import kconfiglib' 2>/dev/null || { \
	    echo "SKIPPED: kconfiglib not installed (pip install kconfiglib)."; \
	    echo "         This is not a pass."; exit 0; }
	@cd $(MODULE) && python3 -c 'import kconfiglib, sys; \
k = kconfiglib.Kconfig("Kconfig", warn_to_stderr=True); \
n = len(list(k.unique_defined_syms)); \
print("Kconfig parses with kconfiglib", kconfiglib.VERSION[0], end=""); \
print(".%d.%d" % kconfiglib.VERSION[1:]); \
print("  symbols defined:", n); \
print("  warnings:", len(k.warnings)); \
k.syms["PQVERIFY"].set_value(2); \
[print("  %-30s %s" % (s, k.syms[s].str_value)) for s in [ \
  "PQVERIFY_LMS","PQVERIFY_LMOTS_W8","PQVERIFY_LMS_H5","PQVERIFY_HSS", \
  "PQVERIFY_HSS_MAX_LEVELS","PQVERIFY_POLICY","PQVERIFY_STREAMING", \
  "PQVERIFY_STREAM_SCRATCH_SIZE","PQVERIFY_SELFTEST","PQVERIFY_MLDSA_44", \
  "PQVERIFY_FLASH_READER","PQVERIFY_CARGO"]]; \
sys.exit(1 if k.warnings else 0)'
	@echo
	@echo "Defaults above are with CONFIG_PQVERIFY=y and nothing else set."
	@echo "The 'kconfig' policy configuration in this directory is compiled"
	@echo "with exactly those values, so the test suite exercises the defaults."

clean:
	rm -rf $(BUILD)
