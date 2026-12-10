# pqverify STM32F4 verified-boot sample.
#
# Build for the STM32F405 model under QEMU (no hardware needed):
#
#   west build -b netduino2 \
#       <blockle-os>/integration/zephyr/samples/stm32f4_verified_boot \
#       -- -DZEPHYR_EXTRA_MODULES=<blockle-os>/integration/zephyr
#   west build -t run
#
# `netduino2` is Zephyr's STM32F405RG board; its QEMU emulation is the
# STM32F405 SoC the Phase-2 plan targets. For a real board, use e.g.
# `nucleo_f429zi` or `stm32f4_disco` and `west flash`. See README.md.

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pqverify_stm32f4_verified_boot)

target_sources(app PRIVATE src/main.c)

# The RFC 8554 Appendix F Test Case 1 vector is not checked into this sample.
# It is turned into comma-separated bytes at build time from the binaries in the
# repository, by Zephyr's own generate_inc_file_for_target(). One copy of a test
# vector in a repository is one copy that can drift; zero is better.
if(NOT DEFINED PQVERIFY_TESTDATA_DIR)
  # The pqverify module sets this when it is visible. Fall back to the path
  # relative to this sample so a misconfigured build fails with "file missing"
  # rather than "variable empty".
  get_filename_component(PQVERIFY_TESTDATA_DIR
    "${CMAKE_CURRENT_LIST_DIR}/../../../../crates/pqverify-ffi/testdata" ABSOLUTE)
endif()

set(pqverify_gen_dir "${ZEPHYR_BINARY_DIR}/include/generated")

foreach(part pub msg sig)
  if(NOT EXISTS "${PQVERIFY_TESTDATA_DIR}/tc1_${part}.bin")
    message(FATAL_ERROR
      "pqverify STM32F4 sample: missing test vector\n"
      "    ${PQVERIFY_TESTDATA_DIR}/tc1_${part}.bin\n"
      "  Expected inside a blockle-os checkout at crates/pqverify-ffi/testdata.")
  endif()
  generate_inc_file_for_target(app
    "${PQVERIFY_TESTDATA_DIR}/tc1_${part}.bin"
    "${pqverify_gen_dir}/tc1_${part}.inc")
endforeach()
