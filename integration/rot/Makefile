# integration/rot — build entry points.
#
# `make help` lists everything. `make ci` is what has to pass.
#
# Every target is a thin wrapper over cargo or cc: nothing is built here that
# cannot be built by a command you can read off the recipe. Same rule as the
# root Makefile, for the same reason — a build system that is the only thing
# that knows how to build the project is a build system you cannot debug.
#
# This directory is its own cargo workspace (see Cargo.toml for why), so these
# targets do not run from the root `make ci`. Run them from here, or add
# `$(MAKE) -C integration/rot ci` to the root recipe when integration/rot stops
# being a separate workspace.

SHELL := /bin/bash
.DEFAULT_GOAL := help

# The three targets this layer is required to build for, same as the verifier.
M0     := thumbv6m-none-eabi
M4     := thumbv7em-none-eabihf
KERNEL := x86_64-unknown-none
BARE_TARGETS := $(M0) $(M4) $(KERNEL)

CRATES := -p blockle-rot -p blockle-rot-ffi
FFI_INCLUDE := blockle-rot-ffi/include
CC ?= cc

.PHONY: help build build-bare test test-c lint fmt fmt-check header header-check \
        doc clean ci

help:
	@echo "integration/rot — make targets"
	@echo
	@echo "  build         host build of both crates"
	@echo "  build-bare    both crates for M0+/M4/kernel"
	@echo "  test          the Rust test suite, with and without the mock feature"
	@echo "  test-c        compile and run the C ABI smoke test against libblockle_rot.a"
	@echo "  lint          clippy with the no-panic lints denied, every target"
	@echo "  fmt / fmt-check   rustfmt"
	@echo "  header        regenerate include/blockle_rot.h with cbindgen"
	@echo "  header-check  fail if the checked-in header has drifted"
	@echo "  doc           rustdoc"
	@echo "  ci            fmt-check + lint + build + build-bare + test + test-c + header-check"
	@echo
	@echo "Targets: $(BARE_TARGETS)"

# -- build -------------------------------------------------------------------

build:
	cargo build --workspace

build-bare:
	@for target in $(BARE_TARGETS); do \
	    echo "==> $$target"; \
	    cargo build $(CRATES) --target $$target || exit 1; \
	done
	@echo
	@echo "Note: 'dropping unsupported crate type cdylib' is expected on these"
	@echo "targets. A freestanding target has no dynamic linker, so cargo emits"
	@echo "only the staticlib — which is the artifact firmware actually links."

# -- test --------------------------------------------------------------------

# Twice on purpose. The mock is compiled automatically under cfg(test), so the
# first run covers the logic; the second proves the `mock` feature itself
# builds and that the integration test can reach the public API through it.
test:
	cargo test -p blockle-rot
	cargo test -p blockle-rot --features mock

# The only thing that proves the generated header matches the library: a C
# compiler, a linker, and a run. The link step catches a wrong name or arity;
# brot_abi_sizes_get() inside the test catches a wrong struct layout, which
# nothing else would until a field read as garbage.
test-c:
	cargo build -p blockle-rot-ffi
	$(CC) -std=c11 -Wall -Wextra -Werror -pedantic -O2 \
	    -I$(FFI_INCLUDE) \
	    blockle-rot-ffi/tests/abi_smoke.c \
	    target/debug/libblockle_rot.a \
	    -o target/debug/rot_abi_smoke
	./target/debug/rot_abi_smoke

# -- lint --------------------------------------------------------------------

# The no-panic contract is a lint configuration, so this target is the
# contract. If it passes, there is no `unwrap`, `expect`, `panic!`, panicking
# index, or unchecked arithmetic in the anti-rollback or provisioning logic.
lint:
	cargo clippy -p blockle-rot --all-targets --all-features -- -D warnings
	cargo clippy -p blockle-rot-ffi --all-targets -- -D warnings
	@for target in $(BARE_TARGETS); do \
	    echo "==> clippy $$target"; \
	    cargo clippy $(CRATES) --target $$target -- -D warnings || exit 1; \
	done

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

# -- header ------------------------------------------------------------------

header:
	blockle-rot-ffi/tools/gen-header.sh

header-check:
	blockle-rot-ffi/tools/check-header.sh

# -- misc --------------------------------------------------------------------

doc:
	cargo doc --workspace --all-features --no-deps

clean:
	cargo clean

ci: fmt-check lint build build-bare test test-c header-check
	@echo
	@echo "CI green: formatted, lint-clean on 4 targets, builds on 4 targets,"
	@echo "the Rust suite passes with and without the mock feature, the C ABI is"
	@echo "exercised from C, and the checked-in header matches the library."
