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
        doc clean ci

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
