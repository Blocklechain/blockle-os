# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Alienbeing LLC
#
# Compile-check the STM32F405 board glue. This is a SYNTAX/TYPE check only: it
# compiles the translation units, it does not link a bootloader and it does not
# build any Rust (the integrator owns the workspace build and the cargo target
# lock). It never clones or patches MCUboot; the parent ../Makefile does that.
#
#   make check        cross-compile the board glue for Cortex-M4F (needs XCC)
#   make check-host   syntax-check with the host compiler (no cross toolchain)
#   make provision    also compile the factory OTP write side
#   make hooks        compile the MCUboot platform hooks (needs a patched tree
#                     at ../build/mcuboot, i.e. `make -C .. apply` first)
#   make clean
#
# None of these targets runs cargo or links libpqverify.a / libblockle_rot.a;
# that is the integrator's build step. See manifest_changes_needed in the
# lane report for how this folder plugs into ../Makefile.

SHELL := /bin/bash
.DEFAULT_GOAL := help

HERE    := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
MCUBOOT_INT := $(abspath $(HERE)/..)
REPO    := $(abspath $(HERE)/../../..)
OUT     ?= $(HERE)/build

XCC   ?= arm-none-eabi-gcc
CC    ?= cc
MCUBOOT ?= $(MCUBOOT_INT)/build/mcuboot

ROT_INCLUDE := $(REPO)/integration/rot/blockle-rot-ffi/include
PQV_INCLUDE := $(REPO)/crates/pqverify-ffi/include
CSUPPORT    := $(MCUBOOT_INT)/test/csupport

# Standalone TUs depend only on this folder's headers, the rot C ABI header,
# and MCUboot's flash-map port subset (reused read-only from ../test/csupport).
INCS_STANDALONE := \
  -I$(HERE)/include \
  -I$(CSUPPORT) \
  -I$(ROT_INCLUDE) \
  -I$(PQV_INCLUDE)

INCS_MCUBOOT := \
  -I$(HERE)/include \
  -I$(ROT_INCLUDE) \
  -I$(MCUBOOT)/boot/bootutil/include \
  -I$(MCUBOOT)/boot/bootutil/src \
  -I$(CSUPPORT)

# The host harness builds FIH off (see ../Makefile DEFS); a real board picks a
# profile in Kconfig (kconfig/stm32f405_blockle.conf uses MEDIUM). The check
# below uses OFF so it needs no generated config, and MCUBOOT_HW_KEY so the
# boot_retrieve_public_key_hash hook is compiled too.
MCUBOOT_DEFS := -DMCUBOOT_FIH_PROFILE_OFF -DMCUBOOT_HW_KEY

CFLAGS := -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter -ffreestanding -c

XARCH := -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16

STANDALONE_SRCS := \
  $(HERE)/src/flash_map_backend.c \
  $(HERE)/src/rot_otp_port.c

.PHONY: help check check-host provision hooks clean

help:
	@sed -n '/^#   make check/,/^#   make clean/p' $(firstword $(MAKEFILE_LIST)) | sed 's/^#//'

$(OUT):
	mkdir -p $(OUT)

# Cross-compile the board glue for the real target ISA.
check: | $(OUT)
	@for f in $(STANDALONE_SRCS); do \
	  echo "  CC(arm) $$f"; \
	  $(XCC) $(XARCH) $(CFLAGS) $(INCS_STANDALONE) $$f -o $(OUT)/$$(basename $$f .c).o || exit 1; \
	done
	@echo "ok: STM32F405 board glue compiles for cortex-m4f"

# Host syntax check for environments without arm-none-eabi-gcc.
check-host: | $(OUT)
	@for f in $(STANDALONE_SRCS); do \
	  echo "  CC(host,syntax) $$f"; \
	  $(CC) $(CFLAGS) -fsyntax-only $(INCS_STANDALONE) $$f || exit 1; \
	done
	@echo "ok: STM32F405 board glue is syntactically clean"

# The factory OTP write side (guarded off in the bootloader).
provision: | $(OUT)
	$(XCC) $(XARCH) $(CFLAGS) -DSTM32F4_ROT_PROVISIONING $(INCS_STANDALONE) \
	  $(HERE)/src/rot_provision.c -o $(OUT)/rot_provision.o
	@echo "ok: OTP provisioning port compiles"

# The MCUboot platform hooks, against a patched checkout (make -C .. apply).
hooks: | $(OUT)
	@test -d $(MCUBOOT)/boot/bootutil/include || { \
	  echo "no MCUboot checkout at $(MCUBOOT); run 'make -C $(MCUBOOT_INT) apply' first"; exit 1; }
	$(XCC) $(XARCH) $(CFLAGS) $(MCUBOOT_DEFS) $(INCS_MCUBOOT) \
	  $(HERE)/src/mcuboot_hooks.c -o $(OUT)/mcuboot_hooks.o
	@echo "ok: MCUboot platform hooks compile against $(MCUBOOT)"

clean:
	rm -rf $(OUT)
