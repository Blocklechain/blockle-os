# Phase 5: tamper-evident update log — `translog`

**Status: device verifier BUILT and TESTED on the host; a running public,
witnessed log is DESIGN ONLY / NOT BUILT.** Everything below is either (a) a
property of code in this repository that a command here produces, or (b)
explicitly marked *not built*. No flash/stack/instruction/cycle/energy figure is
published for `translog` — those are *not measured* until a bench rig links it,
exactly as the [README](../README.md) states for everything unmeasured. This
document plans and describes Phase 5; **it does not change the verifier.**

Per the phase rule in the [README](../README.md#phase-plan), later phases
*consume* `pqverify` and never modify it. Phase 5 adds one new device-side crate
(`crates/translog`) and one host-side tool (`tools/blockle-log`), and modifies
**nothing** under `crates/pqverify` or `crates/pqverify-ffi`
(`git status --porcelain crates/pqverify crates/pqverify-ffi` is empty at this
revision).

## The idea in one paragraph

A vendor's signing key can be stolen; when it is, the attacker can sign a
backdoored image that passes Phase 1–4 verification perfectly. A transparency
log narrows that blast radius: every image the vendor signs is also appended to
a public, append-only log, and the vendor periodically publishes a small signed
record — a **Signed Tree Head (STH)** — binding the log's size to a 32-byte
Merkle root. A device checks, with the SHA-256 it already needs for LMS, that
(1) the image it is about to run is *included* in a log whose STH it trusts, and
(2) each newer STH is a strict *append* to the one it accepted last. A key used
to sign an image that was never logged, or to fork history, produces no valid
proof — so the abuse is detectable after the fact by anyone watching the log,
instead of silent.

## What is built here

| Piece | What it is | Status |
|---|---|---|
| `crates/translog` | Device-side verifier. RFC 6962 inclusion + consistency proofs, and LMS/ML-DSA-44 STH signatures through `pqverify`. `no_std`, no `alloc`, no panicking paths; builds for `thumbv6m`, `thumbv7em`, `x86_64-unknown-none`. | **Built, host-tested.** `cargo test -p translog --features mldsa` → 22 passed. |
| `tools/blockle-log` | Host-side (std) tool. Builds the append-only tree, emits STHs (signed with the repo's existing LMS/ML-DSA signer, *not* a new one), and produces inclusion/consistency proofs in exactly the wire format `translog` consumes. | **Built, host-tested.** Its fixtures round-trip through `translog`. |
| A running public log | A log server, durable Merkle storage, a published root, witnesses. | **Not built. Design only.** |

### Hashing and wire formats (frozen)

- Empty tree: `SHA256()` over zero bytes. Leaf: `SHA256(0x00 ‖ entry)`. Interior:
  `SHA256(0x01 ‖ left ‖ right)`. (RFC 6962 §2.1.)
- STH signed message: a canonical **88 bytes**,
  `"BLKLSTH1" ‖ u64be(tree_size) ‖ root[32] ‖ u64be(timestamp) ‖ log_id[32]`.
  The 8-byte domain tag is deliberate: LMS has no FIPS-204-style context string,
  so the domain separation that stops an STH signature from validating as a
  chain transaction or a module signature must live *in the signed bytes*. The
  device verifies the signature over exactly those 88 bytes.
- Inclusion / consistency proofs: framed as
  `version ‖ type ‖ u64be sizes ‖ u16be node_count ‖ 32·node_count path bytes`,
  parsed with zero copies into a borrowed slice. Node count is recomputed from
  the sizes and a mismatch is rejected; `node_count > 64` is rejected.

### The append-only guarantee, and its limits

`verify_consistency` gives a device its append-only guarantee **only** when the
integrator persists the last STH it accepted and refuses a newer STH whose
consistency proof against the stored one does not return `Ok`. RFC 6962 §2.1.2
guarantees such a proof exists iff the newer tree contains the older as a
byte-exact prefix. What `translog` does **not** do, stated plainly (and in full
in the crate docs):

- **Split-view / equivocation is not caught.** A log can serve two devices two
  internally-consistent but mutually-forked chains; detecting that needs gossip,
  auditors, or a witness/co-signer set — **none is built**.
- **No enforcement without chaining.** The crate supplies the *check*; storing
  the last STH and requiring the chain is the integrator's job (anti-rollback
  territory), exactly as `pqverify` cannot observe LMS signer-side leaf reuse.
- **No trusted clock / freshness.** The timestamp is signed but unvalidated; a
  replayed old (validly signed) STH is not caught here.
- **Sizes come off the wire.** `proof.first_size` / `proof.second_size` are
  attacker-controlled, so the integrator must bind them (and the roots) to
  trusted state. The crate closes the one `m == 0` path that could otherwise
  smuggle a forked head past a device holding a non-empty root (it requires
  `first_root == empty_tree_hash()` there); the size/root binding is still the
  caller's.

## Honesty of the tests

The expected hashes, roots, and proofs the Rust tests assert against are
**cross-checked against an independent oracle** — a `hashlib`-only Python
re-implementation of the same RFC 6962 tree (`crates/translog/tests/crosscheck/`,
run with `python3 -I`). Corrupting one nibble of a generated vector makes the
cross-check test fail, so it is not vacuous. The empty-tree vector is
`e3b0c442…b855`, the RFC-citable `SHA256("")`.

## Commands

```
cargo test -p translog                 # host, LMS STH path
cargo test -p translog --features mldsa # adds the ML-DSA-44 STH control
make phase5-translog                    # tests + builds every installed bare target
make phase5-log                         # host log tool's proofs verify through translog
```
