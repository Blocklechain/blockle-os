#!/usr/bin/env bash
#
# Regenerate rfc8554_tc1.h: the RFC 8554 Appendix F Test Case 1 vector as C
# arrays.
#
# The bare-metal example has no filesystem, so the "signed firmware image" it
# verifies has to be in the binary. Using the official RFC vector rather than a
# locally generated one means the example demonstrates a verification whose
# expected answer comes from the standard, and it is also why this example needs
# no signing tool to run.
#
# Source of truth: crates/pqverify-ffi/testdata/, whose README records each
# file's SHA-256 and how it was extracted from the RFC text.

set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
vectors="$(cd -- "${here}/../../../crates/pqverify-ffi/testdata" && pwd)"
output="${here}/../rfc8554_tc1.h"

emit_array() {
    local name="$1" file="$2"
    local size
    size="$(wc -c < "${file}" | tr -d ' ')"
    echo "/* ${size} bytes. SHA-256 $(shasum -a 256 "${file}" | cut -d' ' -f1) */"
    echo "#define ${name}_LEN ${size}u"
    echo "static const uint8_t ${name}[${size}] = {"
    # 12 bytes per line keeps the file readable in a diff.
    xxd -i -c 12 "${file}" \
        | sed -e 's/^  //' -e 's/unsigned char.*= {//' -e 's/};//' \
        | grep -v '^$' \
        | grep -v 'unsigned int' \
        | sed -e 's/^/    /'
    echo "};"
    echo
}

{
    cat <<'HEADER'
/*
 * rfc8554_tc1.h — RFC 8554 Appendix F Test Case 1, as C arrays.
 *
 * GENERATED FILE. Regenerate with tools/embed-vector.sh.
 *
 * The two official LMS/HSS test vectors from Appendix F of RFC 8554
 * (Leighton-Micali Hash-Based Signatures, April 2019). This is Test Case 1: a
 * two-level HSS key, a 162-byte message (the Tenth Amendment to the US
 * Constitution), and the signature over it.
 *
 * These bytes are from the RFC, not from this implementation, and not derived
 * from it. If a verification of them fails, the implementation is wrong.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

#ifndef BLOCKLE_RFC8554_TC1_H
#define BLOCKLE_RFC8554_TC1_H

#include <stdint.h>

HEADER
    emit_array "RFC8554_TC1_PUBLIC_KEY" "${vectors}/tc1_pub.bin"
    emit_array "RFC8554_TC1_MESSAGE" "${vectors}/tc1_msg.bin"
    emit_array "RFC8554_TC1_SIGNATURE" "${vectors}/tc1_sig.bin"
    echo "#endif /* BLOCKLE_RFC8554_TC1_H */"
} > "${output}"

echo "wrote ${output} ($(wc -l < "${output}" | tr -d ' ') lines)"
