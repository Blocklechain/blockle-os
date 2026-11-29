# MCUboot LMS integration: apply, build, test, measure.
#
# Nothing here is a substitute for a Zephyr build -- see UPSTREAMING.md for
# what this does and does not establish. What it does do is compile MCUboot's
# own image-validation sources, patched, against MCUboot's own headers, link
# them to the real libpqverify.a, and run them on an image produced by the real
# imgtool.
#
#   make apply        clone MCUboot at the pinned revision and apply the patch
#   make kconfig      parse the patched Kconfig with kconfiglib
#   make test         build the host harness and run it on signed images
#   make matrix       compile every configuration the Kconfig can select
#   make footprint    cross-compile the signature backend for Cortex-M and
#                     report .text/.data/.bss
#   make all          apply + kconfig + matrix + test + footprint
#   make clean

SHELL := /bin/bash
.DEFAULT_GOAL := help

HERE      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
REPO      := $(abspath $(HERE)/../..)
WORK      ?= $(HERE)/build
MCUBOOT   ?= $(WORK)/mcuboot

# The revision this patch was written against. MCUboot moves; a patch against
# "whatever main is today" is a patch nobody can reproduce.
MCUBOOT_URL ?= https://github.com/mcu-tools/mcuboot.git
MCUBOOT_REV ?= e78d55046bc3a62dcc74ede71ac389019f9d5a3d

PQV_LIB     := $(REPO)/target/release/libpqverify.a
PQV_INCLUDE := $(REPO)/crates/pqverify-ffi/include

CC   ?= cc
XCC  ?= arm-none-eabi-gcc
XSIZE ?= arm-none-eabi-size

# Feature macros, in exactly the shape boot/zephyr/include/mcuboot_config
# produces them from Kconfig. The harness sets them on the command line for
# the same reason MCUboot's simulator does: one build, no Kconfig.
DEFS := \
  -DMCUBOOT_SIGN_LMS \
  -DMCUBOOT_SIGN_LMS_SIG_MAX_LEN=1456 \
  -DMCUBOOT_SIGN_PURE \
  -DMCUBOOT_SIGN_PURE_STREAMED \
  -DMCUBOOT_USE_CUSTOM_CRYPTO \
  -DMCUBOOT_HAVE_LOGGING \
  -DMCUBOOT_IMAGE_NUMBER=1 \
  -DMCUBOOT_MAX_IMG_SECTORS=128 \
  -DMCUBOOT_VALIDATE_PRIMARY_SLOT \
  -DMCUBOOT_FIH_PROFILE_OFF \
  -DMCUBOOT_SIGN_KEY_COUNT=1

INCS := \
  -I$(MCUBOOT)/boot/bootutil/include \
  -I$(MCUBOOT)/boot/bootutil/src \
  -I$(HERE)/test \
  -I$(HERE)/test/csupport \
  -I$(PQV_INCLUDE)

# Sources taken unmodified-except-by-the-patch from MCUboot.
MCUBOOT_SRCS := \
  $(MCUBOOT)/boot/bootutil/src/image_validate.c \
  $(MCUBOOT)/boot/bootutil/src/image_lms.c \
  $(MCUBOOT)/boot/bootutil/src/bootutil_find_key.c \
  $(MCUBOOT)/boot/bootutil/src/tlv.c \
  $(MCUBOOT)/boot/bootutil/src/fault_injection_hardening.c

HARNESS_SRCS := \
  $(HERE)/test/harness.c \
  $(HERE)/test/csupport/harness_flash.c \
  $(HERE)/test/csupport/harness_sha256.c \
  $(HERE)/test/csupport/harness_stubs.c \
  $(HERE)/test/csupport/harness_keys.c

CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter -O2 -g

IMGTOOL := $(MCUBOOT)/scripts/imgtool.py
PYTHON  ?= python3

.PHONY: help all apply patch-status kconfig matrix test footprint images clean distclean

help:
	@sed -n '/^#   make apply/,/^#   make clean/p' $(firstword $(MAKEFILE_LIST)) \
	    | sed 's/^#//'

all: apply kconfig matrix test footprint

# ---------------------------------------------------------------- apply -----

$(MCUBOOT)/.git:
	mkdir -p $(WORK)
	git clone $(MCUBOOT_URL) $(MCUBOOT)
	cd $(MCUBOOT) && git checkout --detach $(MCUBOOT_REV)

apply: $(MCUBOOT)/.git
	@cd $(MCUBOOT) && \
	  if git apply --check $(HERE)/patches/0001-lms-signature-type.patch 2>/dev/null; then \
	    git apply $(HERE)/patches/0001-lms-signature-type.patch && \
	    echo "patch applied at $(MCUBOOT_REV)"; \
	  elif git apply --reverse --check $(HERE)/patches/0001-lms-signature-type.patch 2>/dev/null; then \
	    echo "patch already applied"; \
	  else \
	    echo "patch does not apply cleanly at $$(git rev-parse --short HEAD)"; exit 1; \
	  fi

patch-status: $(MCUBOOT)/.git
	@cd $(MCUBOOT) && git --no-pager diff --stat

# ---------------------------------------------------------------- build -----

$(PQV_LIB):
	cd $(REPO) && cargo build -p pqverify-ffi --release

$(WORK)/keys/lms-test.pem: apply
	mkdir -p $(WORK)/keys
	cd $(WORK)/keys && $(PYTHON) $(IMGTOOL) keygen -t lms-h5-w8 -k lms-test.pem
	cd $(WORK)/keys && $(PYTHON) $(IMGTOOL) keygen -t lms-h5-w8 -k lms-other.pem

$(WORK)/keys/autogen-pubkey.c: $(WORK)/keys/lms-test.pem
	cd $(WORK)/keys && $(PYTHON) $(IMGTOOL) getpub -k lms-test.pem -e lang-c > autogen-pubkey.c

images: $(WORK)/keys/autogen-pubkey.c
	mkdir -p $(WORK)/images
	$(PYTHON) $(HERE)/test/make_images.py \
	    --imgtool $(IMGTOOL) --keydir $(WORK)/keys --out $(WORK)/images

$(WORK)/harness: $(PQV_LIB) $(WORK)/keys/autogen-pubkey.c
	mkdir -p $(WORK)
	$(CC) $(CFLAGS_COMMON) $(DEFS) $(INCS) \
	    $(MCUBOOT_SRCS) $(HARNESS_SRCS) $(WORK)/keys/autogen-pubkey.c \
	    $(PQV_LIB) -o $@

test: $(WORK)/harness images
	@echo
	@echo "== streamed Pure LMS, 4096-byte chunks =="
	$(WORK)/harness $(WORK)/images/pure-good.bin $(WORK)/images/pure-otherkey.bin 4096
	@echo
	@echo "== same images, 32-byte chunks (PQV_STREAM_SCRATCH_MIN) =="
	$(WORK)/harness $(WORK)/images/pure-good.bin $(WORK)/images/pure-otherkey.bin 32

kconfig: apply
	$(PYTHON) $(HERE)/test/kconfig_check.py --mcuboot $(MCUBOOT)

# The harness runs one configuration. This one compiles all of them, which is
# what catches a branch that only a Kconfig option nobody enabled can reach.
matrix: apply
	$(PYTHON) $(HERE)/test/compile_matrix.py \
	    --mcuboot $(MCUBOOT) --include $(PQV_INCLUDE) --cc $(XCC)

# ------------------------------------------------------------- footprint ----

# Cross-compiles only the two translation units the signature type adds or
# changes, with and without the LMS path, and reports the delta. It does not
# link, so it says nothing about the verifier library's own size -- that is
# measured separately by `make -C $(REPO) measure`.
footprint: apply
	$(PYTHON) $(HERE)/test/footprint.py \
	    --mcuboot $(MCUBOOT) --include $(PQV_INCLUDE) \
	    --cc $(XCC) --size $(XSIZE)

clean:
	rm -rf $(WORK)/harness $(WORK)/images $(WORK)/keys $(WORK)/footprint

distclean:
	rm -rf $(WORK)
