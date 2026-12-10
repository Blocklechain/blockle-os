# blockle-log — host-side RFC 6962 transparency-log tool

The **operator** side of BlockleOS Phase 5. The device side is
`crates/translog`, which only *verifies*. This tool does the host-only work a
device never does: it builds a local append-only RFC 6962 Merkle tree over a
list of entries, signs a **Signed Tree Head** (STH) over it, and emits
**inclusion** and **consistency** proofs in exactly the framed wire format
`translog` consumes.

It is **outside the device trusted computing base**, `std`-only, and
deliberately **not a member of the cross-compiled root workspace** (it carries
its own empty `[workspace]` table, like `tools/blockle-sign`). Making a `std`
binary a member of that workspace would risk resolver-v2 feature unification
pulling `std`-enabled features into `translog`, whose whole point is `no_std`.
So it stays standalone; `cargo build` at the repo root never touches it, and it
cannot perturb the embedded targets.

## What it is NOT

It does **not** operate a public, witnessed transparency log. There is no
server, no gossip, no witness/co-signer set, and no published root — the tree
lives in this process and in the files it writes. Operating a real public log is
organizational, not code, and is **design only / not built**. Nothing this tool
emits is a claim that a public log exists.

There is **no on-device signing** and **no private key in the repo**. STH
signing reuses the `blockle-sign` signer (RFC 8554 LMS, or FIPS 204 ML-DSA-44),
which is labelled *not-for-shipping* there; keys are generated from a seed at run
time. Production STH signing is an HSM-backed host service, outside this repo.

No flash/stack/cycle/energy figure is emitted; those are needs-a-bench-rig.

## Agreement with the device, by construction

The tool reuses `translog` itself for all RFC 6962 hashing (`leaf_hash`,
`node_hash`, `empty_tree_hash`), for the one canonical 88-byte STH encoder
(`SignedTreeHead::serialize`), and for the wire constants — so the bytes it
produces are the bytes the device recomputes, not a second copy of the spec that
could drift. Every proof and STH is **self-verified through `translog`** before
it is written out (the same discipline `blockle-sign` uses with `pqverify`).

## Subcommands

```
blockle-log sth         --entries FILE [--size N] [--scheme lms|ml-dsa-44] \
                        [--seed HEX] [--timestamp N] --out-dir DIR
blockle-log inclusion   --entries FILE --index I [--size N] --out FILE [--json FILE]
blockle-log consistency --entries FILE --first M [--second N] --out FILE [--json FILE]
blockle-log fixtures    --out-dir DIR [--scheme lms|ml-dsa-44] [--seed HEX] \
                        [--count N] [--first M]
```

`--entries FILE` is one entry per line (UTF-8; the trailing newline is
stripped). `sth` writes `sth.json`, `sth.msg` (the 88 canonical bytes) and
`sth.sig`. `inclusion` / `consistency` write the framed wire bytes (and
optionally a JSON record). `fixtures` writes a `fixtures.json` manifest plus the
raw `.bin` wire files — two STHs (an older and a newer head), an inclusion proof
for every leaf, and a consistency proof between the two sizes.

## Wire format (frozen, identical to `translog`)

```
offset 0        u8      version    = 1
offset 1        u8      proof_type = 0x01 inclusion | 0x02 consistency
offset 2..10    u64 BE  leaf_index / first_size
offset 10..18   u64 BE  tree_size  / second_size
offset 18..20   u16 BE  node_count k  (0..=64)
offset 20..20+32k        path, k nodes of 32 bytes, RFC 6962 order
TOTAL = 20 + 32*k
```

STH canonical signed bytes (88): `"BLKLSTH1" || u64be(tree_size) || root_hash ||
u64be(timestamp) || log_id`. `log_id` convention: `SHA-256(signing_public_key)`.

## Build and test

```
cargo build            # in tools/blockle-log
cargo test             # unit + cross-check (all small trees) + end-to-end fixtures
make phase5-log        # from the repo root
```

The tests feed every emitted proof and STH, in its framed wire form, to the
device verifier `translog` and require it to accept — and require the matching
negatives (rewritten history, wrong leaf, forged root) to be rejected. That is
the host-tool side of the same conformance argument
`crates/translog/tests/rfc6962.rs` makes from the device side.
