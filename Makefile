# BlockleOS build entry points.
#
# `make help` lists everything. `make ci` is what has to pass.
#
# Every target here is a thin wrapper over cargo — nothing is built by this
# Makefile that cannot be built by a cargo command you can read off the recipe.
# That is deliberate: a build system that is the only thing that knows how to
# build the project is a build system you cannot debug.

SHELL := /bin/bash
.DEFAULT_GOAL := help

# The three targets the verifier is required to build for.
M0     := thumbv6m-none-eabi
M4     := thumbv7em-none-eabihf
KERNEL := x86_64-unknown-none
BARE_TARGETS := $(M0) $(M4) $(KERNEL)

# Crates that must build for bare metal. `bench` is excluded: it is a std host
# tool, and making it build for a freestanding target would mean giving up the
# thing it exists to do.
BARE_CRATES := -p pqverify -p pqverify-ffi -p blockle-boot

VECTORS := crates/pqverify/tests/vectors
FFI_INCLUDE := crates/pqverify-ffi/include
CC ?= cc

.PHONY: help build-all build-host build-bare test test-c test-exhaustive \
        verify-codegen lint fmt fmt-check measure run-qemu phase2-board \
        phase3-mcu phase3-uefi phase4-kernel phase4-uefi phase5-translog \
        phase5-log doc clean ci

help:
	@echo "BlockleOS — make targets"
	@echo
	@echo "  build-all        host + all three bare-metal targets"
	@echo "  build-host       cargo build --workspace (host)"
	@echo "  build-bare       the verifier, FFI and boot stub for M0+/M4/kernel"
	@echo "  test             the RFC 8554 vectors and the negative tests"
	@echo "  test-c           compile the C ABI smoke test against libpqverify.a"
	@echo "  test-exhaustive  every single-bit mutation (slow; needs --release)"
	@echo "  verify-codegen   prove fi's two fault predicates both survive the optimiser"
	@echo "  lint             clippy with the no-panic lints denied, every target"
	@echo "  fmt / fmt-check  rustfmt"
	@echo "  measure          host throughput and cross-target size"
	@echo "  phase2-board     build+boot the STM32F405 (netduinoplus2) image, read its verdict"
	@echo "  phase3-mcu       build+boot the STM32F405 stage0->stage1 signed-boot chain, read its verdict"
	@echo "  phase3-uefi      build+boot the x86-64 UEFI loader under OVMF, read its verdict"
	@echo "  phase4-kernel    build+boot the x86-64 kernel via PVH -kernel, read its verdict"
	@echo "  phase4-uefi      build+boot the kernel end-to-end under OVMF (loader verifies+loads), read its verdict"
	@echo "  phase5-translog  test the RFC 6962 log verifier (crates/translog) + build it for every bare target"
	@echo "  phase5-log       test the host-side log tool (tools/blockle-log) + verify its fixtures through translog"
	@echo "  run-qemu         not wired up yet; prints why"
	@echo "  doc              rustdoc for the workspace"
	@echo "  ci               fmt-check + lint + build-all + test + test-c"
	@echo
	@echo "Targets: $(BARE_TARGETS)"

# -- build -------------------------------------------------------------------

build-all: build-host build-bare

build-host:
	cargo build --workspace

build-bare:
	@for target in $(BARE_TARGETS); do \
	    echo "==> $$target"; \
	    cargo build $(BARE_CRATES) --target $$target || exit 1; \
	done
	@echo
	@echo "Note: 'dropping unsupported crate type cdylib' is expected on these"
	@echo "targets. A freestanding target has no dynamic linker, so cargo emits"
	@echo "only the staticlib — which is the artifact firmware actually links."

# -- test --------------------------------------------------------------------

test:
	cargo test --workspace
	cargo test -p pqverify --features mldsa

# Compiles the hand-written header against a real C compiler. Nothing else
# proves the header matches the Rust declarations.
test-c:
	cargo build -p pqverify-ffi
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 \
	    -I$(FFI_INCLUDE) \
	    crates/pqverify-ffi/tests/abi_smoke.c \
	    target/debug/libpqverify.a \
	    -o target/debug/abi_smoke
	./target/debug/abi_smoke $(VECTORS)

# ~22,000 verifications: every single-bit mutation of the Test Case 1 message
# and signature. Release only; in a debug build this takes minutes.
test-exhaustive:
	cargo test -p pqverify --release -- --ignored --nocapture

# The one property the Rust test suite cannot check: that the *compiled* form
# of the accept/reject decision still contains both of fi's fault predicates.
# `accepts_alt` was deleted by LLVM on all three targets until it was rewritten,
# while the docs and the source still read as two independent checks. This
# disassembles a release build of tools/fi-codegen-probe per target and fails if
# the predicate is gone. It exits 2, distinctly from a failure, if it cannot run
# at all — "not checked" must not read as "fine".
verify-codegen:
	python3 tools/verify_fi_codegen.py

# -- lint --------------------------------------------------------------------

# The no-panic contract is a lint configuration, so this target is the contract.
# If it passes, there is no `unwrap`, `expect`, `panic!`, panicking index, or
# unchecked arithmetic in the verifier core.
lint:
	cargo clippy -p pqverify --all-targets -- -D warnings
	cargo clippy -p pqverify --all-features --all-targets -- -D warnings
	@for target in $(BARE_TARGETS); do \
	    echo "==> clippy $$target"; \
	    cargo clippy $(BARE_CRATES) --target $$target -- -D warnings || exit 1; \
	done

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

# -- measure -----------------------------------------------------------------

# Prints what it measured and on what. Fields it has not measured print as
# "not measured", never as an estimate. See bench/src/main.rs.
measure:
	cargo run --release -p blockle-os-bench -- throughput
	cargo run --release -p blockle-os-bench -- size

# There is no `qemu` subcommand on the bench tool — the emulated runs are a
# step inside `stack` and `measure`, not a command of their own. This target
# used to invoke `blockle-os-bench qemu`, which fails with "unrecognized
# subcommand". It now does what `make help` has always said it does: explain
# where the QEMU runners actually are, and point at them.
run-qemu:
	@echo "Not a target. The QEMU runners live in two places:"
	@echo
	@echo "  make -C crates/boot run      boot the x86-64 PVH image, show the serial log"
	@echo "  make -C crates/boot verify   boot it and check the measurement against the host"
	@echo "  cargo run --release -p blockle-os-bench -- stack"
	@echo "                               the Cortex-M runs, for stack high-water marks"
	@echo
	@echo "The per-target runners themselves are in .cargo/config.toml, so"
	@echo "'cargo run --target $(M0)' works on the firmware images directly."

# -- phase 2: STM32F405 board bring-up ---------------------------------------

# Build the Phase-2 board image for the real STM32F405 map and boot it under
# QEMU's faithful stm32f405_soc model (machine netduinoplus2), then read the
# PASS/FAIL verdict from its semihosting output via ci-phase2/run-qemu.sh.
#
# Tolerant in the bench style: if the cross target or QEMU is absent it says so
# and does NOT fail the invocation, because "could not run" must never read as
# "passed" and must never read as "broke the tree". The board crate is its own
# workspace (like bench/firmware), so it is built from its own directory with a
# dedicated CARGO_TARGET_DIR to avoid contending with a host build's lock.
BOARD_DIR      := crates/board-stm32f4
BOARD_BIN      := board-stm32f4
BOARD_TARGETDIR?= $(CURDIR)/target/phase2
phase2-board:
	@if ! rustup target list --installed 2>/dev/null | grep -q '^$(M4)$$'; then \
	    echo "phase2-board: not measured — rust target $(M4) is not installed"; \
	    echo "  (install with: rustup target add $(M4))"; \
	    exit 0; \
	fi
	cd $(BOARD_DIR) && CARGO_TARGET_DIR=$(BOARD_TARGETDIR) cargo build --release
	@elf=$(BOARD_TARGETDIR)/$(M4)/release/$(BOARD_BIN); \
	if ! command -v qemu-system-arm >/dev/null 2>&1; then \
	    echo "phase2-board: built $$elf, but QEMU is absent — boot not measured"; \
	    echo "  (install qemu-system-arm to run the netduinoplus2 boot+verify)"; \
	    exit 0; \
	fi; \
	bash ci-phase2/run-qemu.sh "$$elf"

# -- phase 3: signed-boot chain (STM32F405) + x86-64 UEFI loader -------------

# Build the Phase-3 two-stage signed-boot chain for the STM32F405 and boot it
# under QEMU's netduinoplus2 model, then read the verdict from its semihosting
# output via ci-phase3/run-mcu.sh. That runner enforces the honesty label
# (every backend_class line must be the software mock) on top of the Phase-2
# RESULT=PASS / END contract.
#
# The MCU lane shipped this as crates/boot-stm32f4 — its own workspace, with the
# thumbv7em target and the stub linker script pinned in its .cargo/config.toml +
# build.rs — so it is built from its own directory with a dedicated
# CARGO_TARGET_DIR, exactly like phase2-board. Tolerant in the bench style:
# a missing cross target or QEMU says so and does NOT fail the invocation.
MCU_DIR       := crates/boot-stm32f4
MCU_BIN       := boot-stm32f4
MCU_TARGETDIR ?= $(CURDIR)/target/phase3-mcu
phase3-mcu:
	@if ! rustup target list --installed 2>/dev/null | grep -q '^$(M4)$$'; then \
	    echo "phase3-mcu: could not run — rust target $(M4) is not installed"; \
	    echo "  (install with: rustup target add $(M4))"; \
	    exit 0; \
	fi
	cd $(MCU_DIR) && CARGO_TARGET_DIR=$(MCU_TARGETDIR) cargo build --release
	@elf=$(MCU_TARGETDIR)/$(M4)/release/$(MCU_BIN); \
	if ! command -v qemu-system-arm >/dev/null 2>&1; then \
	    echo "phase3-mcu: built $$elf, but qemu-system-arm is absent — boot not measured"; \
	    echo "  (install qemu-system-arm to run the netduinoplus2 chain boot)"; \
	    exit 0; \
	fi; \
	rc=0; REQUIRE_HANDOFF=1 STAGE0_MARK='^verdict_good=AUTHORIZED' STAGE1_MARK='^reached_via=stage-0 verified handoff' bash ci-phase3/run-mcu.sh "$$elf" || rc=$$?; \
	if [ $$rc -eq 3 ]; then echo "phase3-mcu: could not run (not a PASS)"; exit 0; fi; \
	exit $$rc

# Build the x86-64 UEFI loader and boot it under QEMU + OVMF, reading the
# verdict from the 16550 serial markers via the crate's own run-ovmf.sh. The
# UEFI lane shipped this as crates/uefi-loader — its own workspace with the
# x86_64-unknown-uefi target pinned — so it is built from its own directory.
# Tolerant: a missing target, QEMU, or OVMF says so and does NOT fail the tree.
UEFI_DIR       := crates/uefi-loader
UEFI_TARGET    := x86_64-unknown-uefi
UEFI_TARGETDIR ?= $(CURDIR)/target/phase3-uefi
phase3-uefi:
	@if ! rustup target list --installed 2>/dev/null | grep -q '^$(UEFI_TARGET)$$'; then \
	    echo "phase3-uefi: could not run — rust target $(UEFI_TARGET) is not installed"; \
	    echo "  (install with: rustup target add $(UEFI_TARGET))"; \
	    exit 0; \
	fi; \
	if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then \
	    echo "phase3-uefi: could not run — qemu-system-x86_64 is absent"; \
	    echo "  (install qemu-system-x86 + OVMF to run the loader under OVMF)"; \
	    exit 0; \
	fi
	cd $(UEFI_DIR) && CARGO_TARGET_DIR=$(UEFI_TARGETDIR) cargo build --release --features qemu-exit
	@efi=$(UEFI_TARGETDIR)/$(UEFI_TARGET)/release/blockle-boot-uefi.efi; \
	rc=0; bash $(UEFI_DIR)/scripts/run-ovmf.sh --efi "$$efi" --mode verify || rc=$$?; \
	if [ $$rc -eq 3 ]; then echo "phase3-uefi: could not run (not a PASS)"; exit 0; fi; \
	exit $$rc

# -- phase 4: the x86-64 kernel + PQ-verified module loader ------------------
#
# The kernel landed as crates/blockleos-kernel (a root workspace member, kept
# out of default-members because its bin only links for x86_64-unknown-none).
# Its bootable bin is gated behind the `kernel-bin` feature and linked with the
# PVH script reused from crates/boot, so the ci-phase4 targets are pointed at
# those here (the shipped defaults assume a bare `mldsa` build and a crate-local
# link/ script this crate does not have). phase4-uefi is the deferred milestone:
# the loader verifies and loads a real kernel ELF and jumps to its 64-bit entry,
# but the kernel's W^X/paging still assumes the PVH identity map, so the UEFI
# boot reaches the kernel and stops short of the module self-test — see
# docs/phase4-kernel.md. Both targets stay bench-tolerant: could-not-run never
# reads as a pass.
KERNEL_FEATURES := kernel-bin
KERNEL_LDSCRIPT := crates/boot/link/pvh-x86_64.ld
include ci-phase4/makefile-targets.mk

# -- phase 5: the device-side transparency-log verifier (crates/translog) ----
#
# Phase 5 adds a pure verifier crate, not a bootable image, so this target is a
# plain cargo wrapper rather than a QEMU runner — but it keeps the same honesty
# discipline as the earlier phases: the host tests and the RFC 6962 cross-check
# (tests/rfc6962.rs builds an independent reference tree and feeds its proofs to
# the crate) are REQUIRED and fail the invocation if they fail; the cross-target
# builds are tolerant, so a toolchain without a given bare target says so and
# does NOT read as a pass. translog consumes pqverify through its public API
# only and never builds or modifies it here. No QEMU, and NO measured numbers:
# flash/stack/cycle/energy for translog are "not measured" until a bench rig
# links it, exactly as the README states for everything unmeasured.
.PHONY: phase5-translog
phase5-translog:
	cargo test -p translog
	cargo test -p translog --features mldsa
	@for target in $(BARE_TARGETS); do \
	    if rustup target list --installed 2>/dev/null | grep -q "^$$target$$"; then \
	        echo "==> build translog $$target"; \
	        cargo build -p translog --target $$target || exit 1; \
	    else \
	        echo "phase5-translog: $$target not installed — cross build not run"; \
	        echo "  (install with: rustup target add $$target)"; \
	    fi; \
	done
	@echo
	@echo "phase5-translog: RFC 6962 inclusion/consistency + STH tests pass on the host"
	@echo "and translog builds for every installed bare-metal target."

# The HOST side of Phase 5: tools/blockle-log builds a local RFC 6962 tree, signs
# an STH (reusing the blockle-sign LMS/ML-DSA signer), and emits inclusion and
# consistency proofs in exactly the wire format translog consumes. It is a
# standalone std crate (its own workspace), NOT a member of the cross-compiled
# root workspace, so it can never perturb translog's no_std feature resolution.
# The tests run the real binary and verify every emitted proof + STH through the
# device verifier translog. This operates a LOCAL log only; a real public
# witnessed log is design only / not built.
.PHONY: phase5-log
phase5-log:
	cd tools/blockle-log && cargo test
	@echo
	@echo "phase5-log: the host log tool's proofs and STHs (LMS + ML-DSA-44) all"
	@echo "verify through the device verifier translog. LOCAL log only; a public"
	@echo "witnessed log is design only / not built."

# -- misc --------------------------------------------------------------------

doc:
	cargo doc --workspace --all-features --no-deps

clean:
	cargo clean

ci: fmt-check lint build-all test test-c verify-codegen
	@echo
	@echo "CI green: formatted, lint-clean on 4 targets, builds on 4 targets,"
	@echo "RFC 8554 Appendix F vectors pass, C ABI exercised from C, and both"
	@echo "fault predicates survive codegen on every bare-metal target."
