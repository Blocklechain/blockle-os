# Freestanding header shim — for the footprint measurement only

`arm-none-eabi-gcc` as distributed by Homebrew ships the compiler but no C
library, so `#include <string.h>` has nowhere to resolve to. A full Zephyr SDK
or an `arm-none-eabi-newlib` package solves that properly, and if one is on the
machine these headers are not used — `footprint.py` prefers a real sysroot when
`--sysroot` is given.

What is here is the smallest set of declarations that lets MCUboot's image
validation *compile* for a Cortex-M target, so that `size` can report how large
the code is. Nothing is linked and no library code is measured, so these
declarations cannot change the numbers: they declare `memcpy` and friends, and
a call to `memcpy` is the same instruction sequence whichever header declared
it.

They are not a C library, not usable for anything but `-c`, and not part of the
patch sent upstream.
