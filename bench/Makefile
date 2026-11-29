# The measurement rig.
#
#   make -C bench measure
#
# is the single command. It cross-builds the measurement firmware for every
# target, links it, reads the section sizes out of the ELF, runs each image
# under QEMU to watermark its stack, counts the executed instructions with a
# TCG plugin, times the verifier on this host, and writes RESULTS.md.
#
# It is deliberately tolerant of a missing toolchain and deliberately intolerant
# of a missing measurement: if QEMU or a C compiler is absent, the affected
# columns print "not measured" with the reason, and the command still succeeds.
# What it will never do is fill a gap with a plausible number.

SHELL := /bin/bash
.DEFAULT_GOAL := help

BENCH := cargo run --release -p blockle-os-bench --
ROOT  := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))..

.PHONY: help measure size stack throughput vectors fw-clean check

help:
	@echo "bench — the BlockleOS measurement rig"
	@echo
	@echo "  measure     the whole sweep; writes bench/RESULTS.md and prints it"
	@echo "  size        flash sizes only (builds and reads the ELFs, runs nothing)"
	@echo "  stack       stack high-water and per-verification cost only"
	@echo "  throughput  host timing only; needs no cross-toolchain at all"
	@echo "  vectors     regenerate the local ML-DSA-44 measurement vector"
	@echo "  check       build and test the rig itself"
	@echo "  fw-clean    drop the firmware build directories"

# The one command.
measure:
	cd $(ROOT) && $(BENCH) measure

size:
	cd $(ROOT) && $(BENCH) size

stack:
	cd $(ROOT) && $(BENCH) stack

throughput:
	cd $(ROOT) && $(BENCH) throughput

vectors:
	cd $(ROOT) && $(BENCH) gen-mldsa-vector --force

# The rig is also code, and a measurement rig with a bug reports wrong numbers
# confidently. `energy.rs` carries the test that refuses an energy figure
# without a stated measurement basis.
check:
	cd $(ROOT) && cargo clippy -p blockle-os-bench --all-targets -- -D warnings
	cd $(ROOT) && cargo test -p blockle-os-bench
	cd $(ROOT)/bench/firmware && cargo clippy --release --target thumbv6m-none-eabi --bins -- -D warnings

fw-clean:
	rm -rf $(ROOT)/target/bench
