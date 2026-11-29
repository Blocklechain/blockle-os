#!/usr/bin/env bash
#
# Fail if include/blockle_rot.h is not what cbindgen would generate from src/.
#
# Without this, "generated" degrades into "was generated once, then edited", and
# the header stops being a view of the ABI and becomes a second, unverified
# declaration of it. That matters more here than for a one-way ABI: the C side
# also implements brot_otp_ops, so a drifted function-pointer signature is a
# port that corrupts an OTP region.
#
# Skips rather than fails when cbindgen is absent, so a C-only contributor is
# not blocked by a tool they do not need. It says loudly when it skipped.

set -euo pipefail

crate_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
checked_in="${crate_dir}/include/blockle_rot.h"

if ! command -v cbindgen >/dev/null 2>&1; then
    echo "SKIPPED: cbindgen not installed, cannot check the header is current."
    echo "         cargo install cbindgen --locked"
    exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

cbindgen \
    --config "${crate_dir}/cbindgen.toml" \
    --crate blockle-rot-ffi \
    --output "${tmp}/blockle_rot.h" \
    "${crate_dir}" \
    >/dev/null

if diff -u "${checked_in}" "${tmp}/blockle_rot.h"; then
    echo "include/blockle_rot.h is current."
else
    cat >&2 <<'MSG'

include/blockle_rot.h does not match what cbindgen generates from src/.

The header is generated and checked in, so it has to be regenerated whenever
the ABI changes:

    integration/rot/blockle-rot-ffi/tools/gen-header.sh

If the diff above is a change you meant to make to the ABI, also bump
BROT_ABI_VERSION in src/lib.rs. C callers pass their compiled-against value to
brot_check_abi_version(), so a mismatched header is caught at boot instead of
presenting as garbled arguments — or, since the C side implements half this
ABI, as a corrupted OTP region.
MSG
    exit 1
fi
