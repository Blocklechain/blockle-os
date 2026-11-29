# pqverify as a Zephyr module.
#
# Zephyr add_subdirectory()s this file for every build in which the module is
# visible, whether or not anything wants the verifier, so the first thing it
# does is leave if CONFIG_PQVERIFY is not set.
#
# What this file does, in order:
#   1. work out the Rust target triple from the board         (cmake/rust_target.cmake)
#   2. get a libpqverify.a for it — Cargo, or a path you gave
#   3. publish the two include directories
#   4. compile this module's C glue as a Zephyr library
#   5. import the archive so the application links against it
#
# It does not compile any Rust itself and does not use Zephyr's Rust support.
# See README.md, "Rust in Zephyr, honestly".

if(NOT CONFIG_PQVERIFY)
  return()
endif()

include(${CMAKE_CURRENT_LIST_DIR}/cmake/rust_target.cmake)

# The module root is this directory; the Cargo workspace is two levels up
# (integration/zephyr -> integration -> repository root).
get_filename_component(PQVERIFY_MODULE_DIR "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)
get_filename_component(PQVERIFY_REPO_DIR "${PQVERIFY_MODULE_DIR}/../.." ABSOLUTE)

if(CONFIG_PQVERIFY_CARGO_MANIFEST_DIR AND NOT CONFIG_PQVERIFY_CARGO_MANIFEST_DIR STREQUAL "")
  get_filename_component(PQVERIFY_REPO_DIR "${CONFIG_PQVERIFY_CARGO_MANIFEST_DIR}" ABSOLUTE)
endif()

set(PQVERIFY_FFI_INCLUDE_DIR "${PQVERIFY_REPO_DIR}/crates/pqverify-ffi/include")
set(PQVERIFY_TESTDATA_DIR    "${PQVERIFY_REPO_DIR}/crates/pqverify-ffi/testdata")

if(NOT EXISTS "${PQVERIFY_FFI_INCLUDE_DIR}/pqverify.h")
  message(FATAL_ERROR
    "pqverify: cannot find the C header at\n"
    "    ${PQVERIFY_FFI_INCLUDE_DIR}/pqverify.h\n"
    "  The module expects to live inside a blockle-os checkout at\n"
    "  integration/zephyr. If the Cargo workspace is somewhere else, set\n"
    "  CONFIG_PQVERIFY_CARGO_MANIFEST_DIR to the repository root.")
endif()

# Exported for samples and applications: the sample turns the RFC 8554 test
# vector binaries into .inc files with Zephyr's generate_inc_file_for_target(),
# rather than keeping a C copy of them in its own source tree.
set(PQVERIFY_TESTDATA_DIR "${PQVERIFY_TESTDATA_DIR}" CACHE INTERNAL "pqverify RFC 8554 vectors")

# ---------------------------------------------------------------------------
# 2. The archive
# ---------------------------------------------------------------------------

if(CONFIG_PQVERIFY_PREBUILT)
  set(pqverify_archive "${CONFIG_PQVERIFY_PREBUILT_PATH}")
  if(NOT IS_ABSOLUTE "${pqverify_archive}")
    get_filename_component(pqverify_archive
      "${APPLICATION_SOURCE_DIR}/${pqverify_archive}" ABSOLUTE)
  endif()
  if(NOT EXISTS "${pqverify_archive}")
    message(FATAL_ERROR
      "pqverify: CONFIG_PQVERIFY_PREBUILT_PATH does not exist:\n"
      "    ${pqverify_archive}")
  endif()
  message(STATUS "pqverify: linking prebuilt archive ${pqverify_archive}")
  message(STATUS
    "pqverify: nothing checks that this archive matches the board's ISA or "
    "float ABI — that is on you")
else()
  pqverify_rust_target()

  find_program(PQVERIFY_CARGO cargo)
  if(NOT PQVERIFY_CARGO)
    message(FATAL_ERROR
      "pqverify: `cargo` is not on PATH.\n"
      "  Either install a Rust toolchain (https://rustup.rs) or build the\n"
      "  archive elsewhere and select CONFIG_PQVERIFY_PREBUILT with\n"
      "  CONFIG_PQVERIFY_PREBUILT_PATH.")
  endif()

  # Cargo features. `selftest` belongs to pqverify-ffi; `pqverify/mldsa-44`
  # reaches through to the core crate's per-tier feature, because only ML-DSA-44
  # is reachable through the C ABI and enabling the 65/87 tiers would add code
  # nothing can call.
  set(pqverify_features "")
  if(CONFIG_PQVERIFY_SELFTEST)
    list(APPEND pqverify_features "selftest")
  endif()
  if(CONFIG_PQVERIFY_MLDSA_44)
    list(APPEND pqverify_features "pqverify/mldsa-44")
  endif()

  set(pqverify_cargo_args
    build
    --release
    --package pqverify-ffi
    --target "${PQVERIFY_RUST_TARGET}"
    --target-dir "${CMAKE_CURRENT_BINARY_DIR}/cargo"
    --manifest-path "${PQVERIFY_REPO_DIR}/Cargo.toml")

  if(pqverify_features)
    list(JOIN pqverify_features "," pqverify_features_arg)
    list(APPEND pqverify_cargo_args --features "${pqverify_features_arg}")
  endif()

  set(pqverify_archive
    "${CMAKE_CURRENT_BINARY_DIR}/cargo/${PQVERIFY_RUST_TARGET}/release/libpqverify.a")

  # --release is not a preference. The workspace sets panic = "abort", lto and
  # opt-level = "s" in [profile.release]; a bootloader has no unwinder and
  # nowhere to unwind to.
  #
  # This runs at configure time so that the archive exists before
  # zephyr_library_import() needs a file to import. The cost is stated in the
  # Kconfig help for CONFIG_PQVERIFY_CARGO: a change to the Cargo command line
  # itself needs a fresh configure.
  string(REPLACE ";" " " pqverify_cargo_cmdline "cargo ${pqverify_cargo_args}")
  message(STATUS "pqverify: ${pqverify_cargo_cmdline}")

  execute_process(
    COMMAND ${PQVERIFY_CARGO} ${pqverify_cargo_args}
    WORKING_DIRECTORY "${PQVERIFY_REPO_DIR}"
    RESULT_VARIABLE pqverify_cargo_result
    OUTPUT_VARIABLE pqverify_cargo_stdout
    ERROR_VARIABLE pqverify_cargo_stderr)

  if(NOT pqverify_cargo_result EQUAL 0)
    message(FATAL_ERROR
      "pqverify: the Cargo build failed.\n"
      "  command: ${pqverify_cargo_cmdline}\n"
      "  cwd:     ${PQVERIFY_REPO_DIR}\n"
      "  exit:    ${pqverify_cargo_result}\n"
      "${pqverify_cargo_stderr}\n"
      "  If the message above says the target is not installed, run:\n"
      "      rustup target add ${PQVERIFY_RUST_TARGET}")
  endif()

  if(NOT EXISTS "${pqverify_archive}")
    message(FATAL_ERROR
      "pqverify: Cargo reported success but produced no archive at\n"
      "    ${pqverify_archive}")
  endif()

  # Re-run Cargo on every build as well, so editing the Rust sources does not
  # silently ship a stale archive. The archive is a link dependency of the
  # application, so a newer archive forces a relink.
  add_custom_target(pqverify_cargo_build ALL
    COMMAND ${PQVERIFY_CARGO} ${pqverify_cargo_args}
    WORKING_DIRECTORY "${PQVERIFY_REPO_DIR}"
    BYPRODUCTS "${pqverify_archive}"
    COMMENT "pqverify: cargo build --release -p pqverify-ffi --target ${PQVERIFY_RUST_TARGET}"
    VERBATIM)
endif()

# ---------------------------------------------------------------------------
# 3. Headers
# ---------------------------------------------------------------------------

# pqverify.h is the generated C ABI, checked in so a C developer needs no Rust
# toolchain to read it. pqverify/zephyr.h is this module's glue.
zephyr_include_directories(
  "${PQVERIFY_FFI_INCLUDE_DIR}"
  "${PQVERIFY_MODULE_DIR}/include")

# ---------------------------------------------------------------------------
# 4. The glue
# ---------------------------------------------------------------------------

zephyr_library_named(pqverify_zephyr)
zephyr_library_sources(src/policy.c)
zephyr_library_sources_ifdef(CONFIG_PQVERIFY_FLASH_READER src/flash_reader.c)

# -Wconversion is not on by default in a Zephyr build; the glue is written to
# pass it, and saying so here keeps it that way.
zephyr_library_compile_options(-Wall -Wextra -Wconversion)

# ---------------------------------------------------------------------------
# 5. Link the archive
# ---------------------------------------------------------------------------

# zephyr_library_import() adds an IMPORTED static library to the Zephyr link
# line. That is the whole mechanism: Zephyr links a .a that something else
# produced, which is exactly what a prebuilt Rust staticlib is.
zephyr_library_import(pqverify ${pqverify_archive})

if(TARGET pqverify_cargo_build)
  add_dependencies(pqverify_zephyr pqverify_cargo_build)
endif()
