# integration/ — one command for the whole glue layer.
#
# The four directories below let software this project does not own call the
# verifier. Each has its own Makefile because each targets a different build
# system, and none of them is a cargo workspace member. That is deliberate, but
# it left a gap: there was no single command that ran all of them, so "the
# integration layer passes" meant running four commands in four directories and
# remembering which. A claim nobody can reproduce in one step is a claim that
# drifts, and this repository's whole pitch is that its numbers are checkable.
#
# So: `make -C integration ci`.
#
# What this does NOT do is make any of it true on hardware. Every target here
# is a host build or a cross-compile. Nothing below has run on a board, inside
# Zephyr's build system, or against a real PSA implementation. The per-directory
# READMEs say exactly what each one does and does not establish, and the root
# README's integration table is the index.

DIRS := psa rot zephyr mcuboot

.PHONY: ci check psa rot zephyr mcuboot clean help

help:
	@echo "integration/ — the glue between the verifier and other people's build systems"
	@echo
	@echo "  make -C integration ci        every directory's own full check (below)"
	@echo "  make -C integration psa       PSA Crypto API surface"
	@echo "  make -C integration rot       anti-rollback / root-of-trust"
	@echo "  make -C integration zephyr    Zephyr module: host tests, Kconfig, ARMv6-M link"
	@echo "  make -C integration mcuboot   MCUboot LMS signature type (clones MCUboot)"
	@echo "  make -C integration clean     each directory's own clean"
	@echo
	@echo "Needs: cargo (see ../rust-toolchain.toml), a host cc, arm-none-eabi-gcc,"
	@echo "python3 with kconfiglib and imgtool, and git for the MCUboot clone."

# Order is cheapest-and-most-self-contained first, so a toolchain problem
# surfaces in seconds rather than after a multi-minute MCUboot clone.
ci: psa rot zephyr mcuboot
	@echo
	@echo "================================================================"
	@echo "integration: psa, rot, zephyr and mcuboot all green."
	@echo
	@echo "Host builds and cross-compiles only. No board, no west build, no"
	@echo "real PSA implementation, no silicon root of trust. See each"
	@echo "directory's README for what that leaves unproven."
	@echo "================================================================"

check: ci

psa:
	$(MAKE) -C psa check

rot:
	$(MAKE) -C rot ci

# `test` is the host suite; `arm` cross-compiles the glue and partially links it
# against the real thumbv6m archive; `kconfig` resolves the Kconfig defaults.
# They are three separate targets upstream of this one and all three are claims
# the README makes, so all three run here.
zephyr:
	$(MAKE) -C zephyr/tests/host test
	$(MAKE) -C zephyr/tests/host arm
	$(MAKE) -C zephyr/tests/host kconfig

# Clones MCUboot at the pinned revision on first run; needs network once.
mcuboot:
	$(MAKE) -C mcuboot all

clean:
	@for d in $(DIRS); do \
	    if [ "$$d" = zephyr ]; then $(MAKE) -C zephyr/tests/host clean; \
	    else $(MAKE) -C $$d clean; fi; \
	done
