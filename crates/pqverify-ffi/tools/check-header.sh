#!/usr/bin/env bash
#
# Fail if include/pqverify.h is not what cbindgen would generate from src/.
#
# This is the check that keeps a generated-and-checked-in header honest. Without
# it, "generated" degrades into "was generated once, then edited", and the
# header stops being a view of the ABI and becomes a second, unverified
# declaration of it.
#
# Skips rather than fails when cbindgen is absent, so that a C-only contributor
# or a minimal CI job is not blocked by a tool they do not need. The job that
# gates merges should install cbindgen; this script says loudly when it did not.

set -euo pipefail

crate_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
checked_in="${crate_dir}/include/pqverify.h"

if ! command -v cbindgen >/dev/null 2>&1; then
    echo "SKIPPED: cbindgen not installed, cannot check the header is current."
    echo "         cargo install cbindgen --locked"
    exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

cbindgen \
    --config "${crate_dir}/cbindgen.toml" \
    --crate pqverify-ffi \
    --output "${tmp}/pqverify.h" \
    "${crate_dir}" \
    >/dev/null

if diff -u "${checked_in}" "${tmp}/pqverify.h"; then
    echo "include/pqverify.h is current."
else
    cat >&2 <<'MSG'

include/pqverify.h does not match what cbindgen generates from src/.

The header is generated and checked in, so it has to be regenerated whenever
the ABI changes:

    crates/pqverify-ffi/tools/gen-header.sh

If the diff above is a change you meant to make to the ABI, also bump
PQVERIFY_ABI_VERSION in src/lib.rs. C callers compare that constant against
pqverify_abi_version() so a mismatched header is caught at boot instead of
presenting as garbled arguments.
MSG
    exit 1
fi
