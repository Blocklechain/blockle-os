# RFC 8554 Test Case 1, for this crate's tests and self-test

Three files: the RFC 8554 Appendix F Test Case 1 public key, message and
signature.

| File | Bytes | SHA-256 |
|---|---|---|
| `tc1_pub.bin` | 60 | `c8391a4f3e6984eb8d95ed94270cc8c48eeebc9e444901c39227d054720b2c73` |
| `tc1_msg.bin` | 162 | `ec9b2bcc72ff6596393b0e323fff4c97756dbcec52a768c19959ef89295ae658` |
| `tc1_sig.bin` | 2644 | `6453d60821e0b87d6b006f6e099c2b38ef8e68e8add18898224af88c21732fe5` |

Check them with:

```sh
shasum -a 256 crates/pqverify-ffi/testdata/*.bin
```

## Why there is a copy

These are a byte-for-byte copy of three of the six files in
`crates/pqverify/tests/vectors/`, whose README documents how they were extracted
from the RFC's own text and the cross-checks that were run on the extraction.
That directory is the provenance record; this one is a copy, for two reasons.

* `src/selftest.rs` compiles the vector into the library with `include_bytes!`
  when the `selftest` feature is on. Reaching across into another crate's test
  directory from a `include_bytes!` path would make this crate's *build* depend
  on where someone else's *tests* live.
* `examples/c/rfc8554_tc1.h` is generated from these files, and the example has
  to be buildable from a checkout without running the Rust test suite first.

## A copy is a drift risk, so it is checked

The digests above are the ones recorded in
`crates/pqverify/tests/vectors/README.md`. If they ever differ, one of the two
directories is wrong and the fix is to re-extract from the RFC, not to pick a
side.

The stronger check runs on every `cargo test`: `the_vector_copy_has_not_drifted`
in `src/tests.rs` asserts the lengths and the RFC-stated structure, and then
verifies the signature. A corrupted copy fails that, because a corrupted LMS
signature does not verify. What that test cannot do is compute a SHA-256 of the
files — this crate has no hash function of its own and does not link one for
test purposes — so the digest check above is a manual or CI step, which is
stated here rather than implied.

Test Case 2 is not copied. One vector is what a power-on self-test should cost;
the full suite belongs in CI, where `crates/pqverify/tests/rfc8554.rs` runs both
cases plus the negative and single-bit-mutation tests.

Test Case 2's private key, which the RFC also prints, is deliberately absent
from both directories. There is no signing code in this project for it to be an
input to.
