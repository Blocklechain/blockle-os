# pqverify: verify a signature, print the result

Verifies the RFC 8554 Appendix F Test Case 1 signature — a two-level HSS key, a
162-byte message, a 2,644-byte signature, all three printed in the RFC itself —
and prints what happened. Then does it four more ways that must fail.

## Build and run

```sh
BLOCKLE_OS=/path/to/blockle-os

west build -b qemu_cortex_m0 "$BLOCKLE_OS/integration/zephyr/samples/verify_signature" \
    -- -DZEPHYR_EXTRA_MODULES="$BLOCKLE_OS/integration/zephyr"
west build -t run
```

For a board instead of an emulator:

```sh
west build -p always -b nrf52840dk/nrf52840 \
    "$BLOCKLE_OS/integration/zephyr/samples/verify_signature" \
    -- -DZEPHYR_EXTRA_MODULES="$BLOCKLE_OS/integration/zephyr"
west flash
```

`cargo` must be on `PATH` and the board's Rust target installed
(`rustup target add thumbv6m-none-eabi` for `qemu_cortex_m0`,
`thumbv7em-none-eabihf` for `nrf52840dk`). The configure step says which, and
what to run, if one is missing.

**No `west build` of this sample has been run.** There is no Zephyr SDK on the
machine it was written on. See `../../README.md` for exactly what was and was
not executed, including a run of this sample's source on a host with stand-in
Zephyr headers.

## What it does

| | Must return |
|---|---|
| Known-answer self-test (`pqverify_selftest()`) | ok |
| TC1 with the message in memory | ok |
| TC1 with the message streamed through a read callback | ok |
| TC1 with one bit flipped in the message | invalid signature |
| TC1 with one bit flipped in the trust anchor | invalid signature |
| A key naming a parameter set the Kconfig policy excludes | policy rejection |
| A key naming a typecode in no registry | unsupported parameter set |
| An HSS key deeper than the policy allows | policy rejection |

It prints `FAILED` if any case returns something else, so it is usable as a CI
step and not only as something to read. Five of the eight cases are failures
that have to happen: a verifier that has only ever been shown a valid signature
has not been demonstrated.

## Things worth copying out of it

* **The vector is not in this directory.** `CMakeLists.txt` turns the binaries in
  `crates/pqverify-ffi/testdata` into `.inc` files with Zephyr's own
  `generate_inc_file_for_target()`. One copy of a test vector in a repository is
  one copy that can drift from the RFC; zero is better.
* **`prj.conf` raises `CONFIG_PQVERIFY_HSS_MAX_LEVELS` to 2** and says why. The
  module default is 1, because a product issued one-level keys should reject a
  two-level one, and because the depth is the largest term in the worst-case
  signature length an application has to reserve for.
* **The read callback has the shape of a flash driver.** The sample's version
  reads out of RAM so the sample needs no storage partition, but the signature
  is the one `CONFIG_PQVERIFY_FLASH_READER` implements over `flash_read()`, which
  is the path for a firmware image larger than RAM.
* **The signature is never copied into RAM.** It stays in `.rodata`; the tamper
  cases alter a 162-byte message and a 60-byte key instead. A mutable 2,644-byte
  copy is real memory on a part with 16 KB of it.
