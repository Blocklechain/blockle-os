# translog RFC 6962 cross-check oracle

This directory is a **test oracle**, not shipped code. Nothing here is compiled
into `translog`, into any device image, or into any binary that ships. It exists
only to keep the crate's test vectors honest.

## Files

- **`rfc6962_oracle.py`** — an INDEPENDENT second implementation of RFC 6962
  (Certificate Transparency) Merkle hashing and proof construction, written from
  the normative definitions and using ONLY the Python standard library's
  `hashlib` SHA-256. No third-party packages, no network, no file writes,
  deterministic. Runs under `python3 -I` (isolated mode).
- **`vectors.txt`** — the oracle's output, committed so the Rust test needs no
  Python at build time. Produced on this machine by running the oracle.

## What the cross-check proves

The crate's main conformance test, `crates/translog/tests/rfc6962.rs`, already
carries an independent RFC 6962 reference — but that reference is written in Rust
in the same test binary and links the same `sha2` crate as the verifier, so a
shared bug could in principle hide from it.

This oracle removes that risk. It computes the same values — the empty-tree
hash, leaf hashes, interior-node hashes, Merkle Tree Heads, audit (inclusion)
paths, consistency paths, and the frozen 88-byte Signed Tree Head serialization
— in a **different language** over a **different SHA-256 implementation**. The
Rust test `crates/translog/tests/crosscheck.rs` loads `vectors.txt` and asserts
that the crate reproduces those exact bytes, and that framed-then-parsed proofs
built from the oracle's paths verify against the oracle's roots.

Agreement between two independent RFC 6962 implementations over two independent
SHA-256 implementations is the claim. Self-consistency is not.

## Anchoring to a citable value

The first vector, `EMPTY`, is RFC 6962's `MTH({}) = SHA-256("")`, whose value is
the well-known constant
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. Both the
oracle and the crate must land on it; the Rust test asserts it directly.

## Vector format

Plain text, one record per line, `#` comments ignored, big-endian throughout.

```
EMPTY <32-byte hash hex>
LEAF  <i>        <32-byte leaf hash of entry(i)>
NODE  <left hex> <right hex> <node_hash(left,right) hex>
ROOT  <n>        <Merkle Tree Head of the first n leaves>
INCL  <i> <n>    <audit path: concatenated 32-byte nodes, or '-' if empty>
CONS  <m> <n>    <consistency path: concatenated 32-byte nodes, or '-' if empty>
STH   <tree_size> <timestamp> <root hex> <log_id hex> <88-byte serialization hex>
```

`entry(i)` is `ascii("blockleos-log-entry-" + i)`, matching the Rust test.

## Regenerate / verify the fixture

From this directory:

```sh
python3 -I rfc6962_oracle.py > vectors.txt     # regenerate
python3 -I rfc6962_oracle.py | diff - vectors.txt   # confirm unchanged
```

Then `cargo test -p translog` must still pass.

## Honesty boundary

This oracle verifies hashing and proof *shape* only. It does not — and cannot —
make `translog` a log, a signer, or a witnessed public log. Those remain
host-side / organizational and are design-only / not built, exactly as the crate
documentation states. There is no signing anywhere in this directory.
