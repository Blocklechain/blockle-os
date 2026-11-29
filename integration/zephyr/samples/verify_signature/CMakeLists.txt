# pqverify Zephyr sample: verify a signature, print the result.
#
#   west build -b qemu_cortex_m0 \
#       <blockle-os>/integration/zephyr/samples/verify_signature \
#       -- -DZEPHYR_EXTRA_MODULES=<blockle-os>/integration/zephyr
#   west build -t run
#
# See ../../README.md for the nrf52840dk command and for what the output means.

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pqverify_verify_signature)

target_sources(app PRIVATE src/main.c)

# The RFC 8554 Appendix F Test Case 1 vector is not checked into this sample.
# It is turned into comma-separated bytes at build time from the binaries in the
# repository, by Zephyr's own generate_inc_file_for_target(). One copy of a test
# vector in a repository is one copy that can drift; zero is better.
if(NOT DEFINED PQVERIFY_TESTDATA_DIR)
  # The module sets this. Fall back to the path relative to this sample so the
  # failure is "the file is missing" and not "the variable is empty".
  get_filename_component(PQVERIFY_TESTDATA_DIR
    "${CMAKE_CURRENT_LIST_DIR}/../../../../crates/pqverify-ffi/testdata" ABSOLUTE)
endif()

set(pqverify_gen_dir "${ZEPHYR_BINARY_DIR}/include/generated")

foreach(part pub msg sig)
  if(NOT EXISTS "${PQVERIFY_TESTDATA_DIR}/tc1_${part}.bin")
    message(FATAL_ERROR
      "pqverify sample: missing test vector\n"
      "    ${PQVERIFY_TESTDATA_DIR}/tc1_${part}.bin\n"
      "  Expected inside a blockle-os checkout at crates/pqverify-ffi/testdata.")
  endif()
  generate_inc_file_for_target(app
    "${PQVERIFY_TESTDATA_DIR}/tc1_${part}.bin"
    "${pqverify_gen_dir}/tc1_${part}.inc")
endforeach()
