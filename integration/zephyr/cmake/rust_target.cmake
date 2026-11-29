# Map a Zephyr board configuration to a Rust target triple.
#
# This is the one piece of the module that can be wrong in a way the linker
# will not catch. A static archive built for thumbv7em-none-eabihf links
# cleanly into a Cortex-M0+ image and then executes instructions the part does
# not have; a hard-float archive links into a soft-float-ABI image and then
# passes arguments in registers the caller never wrote. So the derivation below
# reads the FPU and float-ABI symbols rather than guessing from the CPU alone,
# and it refuses to guess at all for an architecture it does not know.
#
# Sets, in the caller's scope:
#   PQVERIFY_RUST_TARGET        the triple
#   PQVERIFY_RUST_TARGET_TESTED TRUE if this repository builds and tests it
#
# The three triples this repository builds (`make build-bare`) and measures
# (bench/RESULTS.md) are thumbv6m-none-eabi, thumbv7em-none-eabihf and
# x86_64-unknown-none. There is no CI: that evidence is a local make run on one
# machine, recorded in bench/RESULTS.md. Every other triple below is a correct
# mapping of the board to a Rust target and carries no build evidence from this
# project at all. The distinction is reported, not buried, because "it
# configured" is not "it was tested".

function(pqverify_rust_target)
  set(tested FALSE)
  set(triple "")

  if(CONFIG_PQVERIFY_CARGO_TARGET AND NOT CONFIG_PQVERIFY_CARGO_TARGET STREQUAL "")
    set(triple "${CONFIG_PQVERIFY_CARGO_TARGET}")
    message(STATUS
      "pqverify: Rust target ${triple} (set by CONFIG_PQVERIFY_CARGO_TARGET; "
      "this repository publishes no build evidence for an overridden triple)")
    set(PQVERIFY_RUST_TARGET "${triple}" PARENT_SCOPE)
    set(PQVERIFY_RUST_TARGET_TESTED FALSE PARENT_SCOPE)
    return()
  endif()

  # Does this build pass floating-point arguments in FPU registers? Rust spells
  # that as the `hf` suffix. Zephyr spells it CONFIG_FP_HARDABI, and a build
  # with an FPU but CONFIG_FP_SOFTABI uses the soft-float calling convention
  # with hardware instructions behind it — a different ABI, same silicon.
  set(hardfp FALSE)
  if(CONFIG_FPU AND CONFIG_FP_HARDABI)
    set(hardfp TRUE)
  endif()

  if(CONFIG_CPU_CORTEX_M0 OR CONFIG_CPU_CORTEX_M0PLUS OR CONFIG_CPU_CORTEX_M1)
    set(triple "thumbv6m-none-eabi")
    set(tested TRUE)
  elseif(CONFIG_CPU_CORTEX_M23)
    set(triple "thumbv8m.base-none-eabi")
  elseif(CONFIG_CPU_CORTEX_M3)
    set(triple "thumbv7m-none-eabi")
  elseif(CONFIG_CPU_CORTEX_M4 OR CONFIG_CPU_CORTEX_M7)
    if(hardfp)
      set(triple "thumbv7em-none-eabihf")
      set(tested TRUE)
    else()
      set(triple "thumbv7em-none-eabi")
    endif()
  elseif(CONFIG_CPU_CORTEX_M33 OR CONFIG_CPU_CORTEX_M35P)
    if(hardfp)
      set(triple "thumbv8m.main-none-eabihf")
    else()
      set(triple "thumbv8m.main-none-eabi")
    endif()
  elseif(CONFIG_CPU_CORTEX_M55 OR CONFIG_CPU_CORTEX_M85)
    if(hardfp)
      set(triple "thumbv8.1m.main-none-eabihf")
    else()
      set(triple "thumbv8.1m.main-none-eabi")
    endif()
  elseif(CONFIG_X86_64)
    set(triple "x86_64-unknown-none")
    set(tested TRUE)
  endif()

  if(triple STREQUAL "")
    message(FATAL_ERROR
      "pqverify: no Rust target triple is known for this board's architecture.\n"
      "  The module maps Cortex-M0/M0+/M1/M23/M3/M4/M7/M33/M55/M85 and x86-64.\n"
      "  For anything else — RISC-V, ARM64, Xtensa, ARC — choose the triple\n"
      "  yourself and set it explicitly:\n"
      "      CONFIG_PQVERIFY_CARGO_TARGET=\"riscv32imac-unknown-none-elf\"\n"
      "  and install it with `rustup target add <triple>`. The float ABI and\n"
      "  the ISA in the triple must match the flags Zephyr compiles the rest of\n"
      "  the image with, or the archive will link and then misbehave.")
  endif()

  if(tested)
    message(STATUS
      "pqverify: Rust target ${triple} (built and measured in this repository)")
  else()
    message(STATUS
      "pqverify: Rust target ${triple} (correct mapping for this board; this "
      "repository has no build or measurement evidence for this triple)")
  endif()

  set(PQVERIFY_RUST_TARGET "${triple}" PARENT_SCOPE)
  set(PQVERIFY_RUST_TARGET_TESTED "${tested}" PARENT_SCOPE)
endfunction()
