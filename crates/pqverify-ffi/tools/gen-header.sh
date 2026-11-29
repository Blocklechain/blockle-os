#!/usr/bin/env bash
#
# Regenerate include/pqverify.h from the Rust source.
#
# Run this after any change to src/. The header is checked in so that a C
# developer needs no Rust toolchain; that only works if the checked-in copy is
# kept current, which is what tools/check-header.sh enforces in CI.
#
# Requires cbindgen:  cargo install cbindgen --locked
#
# All features are enabled for generation on purpose. The header must declare
# every entry point the ABI has, including the ML-DSA ones, because a build with
# the feature off still *has* those symbols — they return PQV_NOT_COMPILED_IN.
# One header for all build configurations is the point: a caller tests
# pqverify_has_mldsa() at runtime rather than compiling against a different
# header.

set -euo pipefail

crate_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
output="${crate_dir}/include/pqverify.h"

if ! command -v cbindgen >/dev/null 2>&1; then
    echo "error: cbindgen not found." >&2
    echo "       cargo install cbindgen --locked" >&2
    exit 127
fi

echo "cbindgen $(cbindgen --version)"
mkdir -p "${crate_dir}/include"

cbindgen \
    --config "${crate_dir}/cbindgen.toml" \
    --crate pqverify-ffi \
    --output "${output}" \
    "${crate_dir}"

echo "wrote ${output}"

# A header that does not compile is not a header. Check it standalone, as a C
# compiler sees it with nothing else included, in both C and C++ mode, since
# cpp_compat is on and the extern "C" block is only useful if it is correct.
cc="${CC:-cc}"
cxx="${CXX:-c++}"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

printf '#include "pqverify.h"\nint main(void){return 0;}\n' > "${tmp}/c_probe.c"
printf '#include "pqverify.h"\nint main(){return 0;}\n' > "${tmp}/cxx_probe.cpp"

"${cc}" -std=c11 -Wall -Wextra -Werror -pedantic \
    -I"${crate_dir}/include" -fsyntax-only "${tmp}/c_probe.c"
echo "header compiles clean as C11"

if command -v "${cxx}" >/dev/null 2>&1; then
    "${cxx}" -std=c++17 -Wall -Wextra -Werror \
        -I"${crate_dir}/include" -fsyntax-only "${tmp}/cxx_probe.cpp"
    echo "header compiles clean as C++17"
else
    echo "note: no C++ compiler found; skipped the C++ check"
fi
