# BlockleOS Phase-3 UEFI loader — build and run the bootable x86-64 .efi.
#
#   make -C crates/uefi-loader image     build only (the .efi)
#   make -C crates/uefi-loader esp       stage esp/EFI/BOOT/BOOTX64.EFI
#   make -C crates/uefi-loader run       boot under QEMU + OVMF, show the serial log
#   make -C crates/uefi-loader verify    boot and check the serial verdict (gate)
#   make -C crates/uefi-loader size      report the .efi image size
#   make -C crates/uefi-loader clean     remove this crate's build output
#
# Crate-local, like crates/boot/Makefile, so nothing here leaks into another
# crate's build. Wiring it into the top level is one line in the root Makefile:
#
#     phase3-uefi: ; $(MAKE) -C crates/uefi-loader verify
#
# This crate is its OWN workspace (see Cargo.toml), so it is built from its own
# directory with a dedicated CARGO_TARGET_DIR to avoid contending with a host
# build's lock — the same treatment crates/board-stm32f4 gets in the root
# Makefile.

CRATE_DIR  := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
TARGET     := x86_64-unknown-uefi
PROFILE    := release
TARGETDIR  ?= $(CRATE_DIR)/target
EFI        := $(TARGETDIR)/$(TARGET)/$(PROFILE)/blockle-boot-uefi.efi
ESP_DIR    := $(CRATE_DIR)/esp
RUNNER     := $(CRATE_DIR)/scripts/run-ovmf.sh

# The `verify` build adds the qemu-exit feature so QEMU ends the process with a
# status instead of the loader parking on `hlt` forever; the `run` build omits
# it so a human watching the log sees the loader halt the way it would on
# hardware. Both print the RESULT=/END markers either way.
FEATURES_VERIFY := --features qemu-exit

QEMU := qemu-system-x86_64

# OVMF firmware. Paths differ by distro/Homebrew; override on the command line:
#   make verify OVMF_CODE=/path/OVMF_CODE.fd OVMF_VARS=/path/OVMF_VARS.fd
# The runner script also searches the common locations when these are unset.
OVMF_CODE ?=
OVMF_VARS ?=

.PHONY: all image esp run verify size clean check-qemu check-target

all: image

check-target:
	@rustup target list --installed 2>/dev/null | grep -q '^$(TARGET)$$' || { \
		echo "rust target $(TARGET) is not installed"; \
		echo "  install with: rustup target add $(TARGET)"; \
		exit 1; }

check-qemu:
	@command -v $(QEMU) >/dev/null 2>&1 || { \
		echo "$(QEMU) not found."; \
		echo "  macOS:  brew install qemu"; \
		echo "  Debian: apt install qemu-system-x86 ovmf"; \
		exit 1; }

image: check-target
	@cd $(CRATE_DIR) && CARGO_TARGET_DIR=$(TARGETDIR) cargo build --$(PROFILE)
	@echo "image: $(EFI)"

esp: image
	@mkdir -p $(ESP_DIR)/EFI/BOOT
	@cp $(EFI) $(ESP_DIR)/EFI/BOOT/BOOTX64.EFI
	@echo "esp: $(ESP_DIR)/EFI/BOOT/BOOTX64.EFI"

# Boot it and show the log. Builds the plain image (parks on hlt at the end),
# so the runner uses a timeout; what matters is the serial verdict, not the
# exit code.
run: image check-qemu
	@OVMF_CODE="$(OVMF_CODE)" OVMF_VARS="$(OVMF_VARS)" \
		bash $(RUNNER) --efi "$(EFI)" --mode run

# The gate. Builds with qemu-exit so the process exits 33 on success, boots the
# image under OVMF, captures the serial log, and decides PASS/FAIL from the
# RESULT=/END markers in that log — never from a timeout alone.
verify: check-target check-qemu
	@cd $(CRATE_DIR) && CARGO_TARGET_DIR=$(TARGETDIR) cargo build --$(PROFILE) $(FEATURES_VERIFY)
	@OVMF_CODE="$(OVMF_CODE)" OVMF_VARS="$(OVMF_VARS)" \
		bash $(RUNNER) --efi "$(EFI)" --mode verify

size: image
	@echo "blockle-boot-uefi.efi size:"
	@ls -l $(EFI) | awk '{print "  " $$5 " bytes  " $$NF}'

clean:
	@rm -rf $(TARGETDIR) $(ESP_DIR)
	@echo "cleaned $(TARGETDIR) and $(ESP_DIR)"
