# firmware-mldsa — on-target stack measurement for the ML-DSA tiers

A measurement instrument, not a product image; nothing in it is linked into
anything that ships. **Its figures are not in `bench/RESULTS.md`** — this rig is
not wired into the bench driver — so nothing here is a figure that
`make -C bench measure` will reproduce, and the two sources should not be
quoted as one. What this rig measures and the published verifier cost figures
in `bench/RESULTS.md` are different harnesses with different linker scripts:
for ML-DSA-44 on `thumbv7em-none-eabihf` this rig reads 74 428 B where
`bench/firmware` reads 74 492 B, and `bench/RESULTS.md` is the number the
project publishes.

## Why it is separate from `bench/firmware`

`bench/firmware` already has the right method and an `fw-mldsa44` image. For
the ARMv6-M build it targets QEMU's `lm3s6965evb`, which models **64 KiB** of
SRAM, and the run does not complete: `bench/RESULTS.md` records it as timing
out after 120 s having got only as far as announcing the operation, and reports
`not measured` for that row rather than a partial figure. That non-completion
is consistent with a part this size being too small, but it is not itself a
diagnosis — the output does not establish *why* it did not finish, and no
high-water mark comes out of it.

This crate is the same method on a board with room to measure:
`mps2-an386` (Cortex-M4) and `mps2-an385` (Cortex-M3 model, used to run the
ARMv6-M build), which model 4 MiB of SRAM at `0x20000000`.

**This should be folded into `bench/firmware` by that crate's owner** — as a
second linker script and three more `[[bin]]` entries, not as a separate
workspace. It is standalone only because `bench/firmware` belongs to another
agent in this checkout.

## One binary per tier, and why that matters

`fwbase`, `fw44`, `fw65`, `fw87`. The split is not cosmetic. An earlier version
of this rig measured all three tiers in one image and reported three marks
within about 2 KiB of each other, which cannot be right when the tiers' working
sets differ by 2–3×: with LTO and `opt-level = "s"` across one image the three
call trees share frames, so each measurement was really reporting the deepest of
the three. (Those figures are not restated here — that version is not in the
tree and nothing reproduces them.) One image per tier gives 74 428 / 118 980 /
190 588 B on `thumbv7em-none-eabihf`, reproducible by the commands below, which
scales with `k · ell` as it should. If you merge this into `bench/firmware`,
keep the one-image-per-operation rule.

## Running it

```sh
cargo build --release --target thumbv7em-none-eabihf
for b in fwbase fw44 fw65 fw87; do
  qemu-system-arm -machine mps2-an386 -nographic \
    -semihosting-config enable=on,target=native \
    -kernel target/thumbv7em-none-eabihf/release/$b
done

# ARMv6-M code, run on the Cortex-M3 machine QEMU models. Stack usage is a
# property of the compiled code, so an ARMv6-M image's high-water mark transfers
# even though the core executing it is an M3.
cargo build --release --target thumbv6m-none-eabi
for b in fwbase fw44 fw65 fw87; do
  qemu-system-arm -machine mps2-an385 -nographic \
    -semihosting-config enable=on,target=native \
    -kernel target/thumbv6m-none-eabi/release/$b
done
```

Each image prints `stack_bytes` and `saturated`. **`saturated=1` means the
operation used at least the whole paint window and the number is a floor, not a
maximum** — report it as "not measured", never as a high-water mark.

## What is measured and what is not

Measured: stack high-water mark, and (from `arm-none-eabi-size -A` on the linked
ELF, minus `fwbase`) `.text` and `.rodata`.

Not measured: cycles, and anything timing-shaped. QEMU is an emulator, not a
cycle model. No timing figure may be taken from this harness.

## The vectors

`vectors/*.bin` are ML-DSA key/message/signature triples generated locally with
`fips204`'s own keygen and signer, from the fixed keygen seed `[0x5a; 32]`.
They are **not** official FIPS 204 test vectors and are not a correctness claim
about ML-DSA: correctness is `fips204`'s own ACVP suite's job, and the wrapper's
correctness is `crates/pqverify/tests/mldsa.rs`'s job. These exist so the cost
measurement has a valid signature to spend its cycles on — the images assert
`result=0`, so a vector that did not verify would be visible rather than
silently making the measurement cheaper.
