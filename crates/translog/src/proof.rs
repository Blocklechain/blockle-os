//! RFC 6962 §2.1.1 inclusion and §2.1.2 consistency proof verification, plus
//! the framed on-wire encodings the host tool emits and this crate parses
//! borrow-only.
//!
//! The two verification algorithms are the explicit pseudocode of RFC 9162
//! §2.1.3.2 (inclusion) and §2.1.4.2 (consistency), which are the CT 2.0
//! restatement of the RFC 6962 algorithms. Every required node count is
//! recomputed from the tree sizes and checked against the supplied path before
//! any hashing, so a short or padded path is a [`ProofError::PathLengthMismatch`]
//! rather than something that might accidentally hash to the right root. Each
//! final root comparison folds through [`pqverify::fi::checked_bytes_eq`] and
//! [`pqverify::fi::VerifyVerdict::to_result`], so both a mismatch and a
//! fault-injection glitch on the compare deny (mapped to
//! [`ProofError::RootMismatch`]).
//!
//! No arithmetic operator, no panicking index, and no `unwrap`/`expect` appears
//! below: integer steps go through `checked_*`/`wrapping_shr`, byte ranges
//! through `get`/`chunks_exact`/`try_into`, matching the pqverify core.

use pqverify::fi;

use crate::{
    empty_tree_hash, node_hash, Checked, ProofError, MAX_PROOF_NODES, PROOF_TYPE_CONSISTENCY,
    PROOF_TYPE_INCLUSION, WIRE_VERSION,
};

/// An RFC 6962 inclusion (audit) proof, as consumed by [`verify_inclusion`].
///
/// The leaf hash and the expected root are passed to [`verify_inclusion`]
/// separately; this struct holds only the three values that describe the path's
/// shape and the path bytes themselves (borrowed, zero-copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InclusionProof<'a> {
    /// 0-based index of the leaf in the size-`tree_size` tree.
    pub leaf_index: u64,
    /// The tree size the committing STH used (its `tree_size` field).
    pub tree_size: u64,
    /// The audit path: a multiple of 32 bytes, RFC 6962 bottom-up order —
    /// `path[0..32]` is the sibling at the leaf level, each next block the
    /// sibling one level up, the last block the node just below the root.
    pub path: &'a [u8],
}

/// An RFC 6962 consistency proof, as consumed by [`verify_consistency`].
///
/// The two roots are passed to [`verify_consistency`] separately; this struct
/// holds the two sizes and the path bytes (borrowed, zero-copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsistencyProof<'a> {
    /// `m`: the smaller (older) tree size.
    pub first_size: u64,
    /// `n`: the larger (newer) tree size; `m <= n`.
    pub second_size: u64,
    /// The consistency path: a multiple of 32 bytes, RFC 6962 §2.1.2 order.
    pub path: &'a [u8],
}

/// A `u64` read big-endian from `buf` at `offset`, or [`ProofError::MalformedProof`].
fn read_u64_be(buf: &[u8], offset: usize) -> Result<u64, ProofError> {
    let end = offset.checked_add(8).ok_or(ProofError::MalformedProof)?;
    let slice = buf.get(offset..end).ok_or(ProofError::MalformedProof)?;
    let array: [u8; 8] = slice.try_into().map_err(|_| ProofError::MalformedProof)?;
    Ok(u64::from_be_bytes(array))
}

/// A `u16` read big-endian from `buf` at `offset`, or [`ProofError::MalformedProof`].
fn read_u16_be(buf: &[u8], offset: usize) -> Result<u16, ProofError> {
    let end = offset.checked_add(2).ok_or(ProofError::MalformedProof)?;
    let slice = buf.get(offset..end).ok_or(ProofError::MalformedProof)?;
    let array: [u8; 2] = slice.try_into().map_err(|_| ProofError::MalformedProof)?;
    Ok(u16::from_be_bytes(array))
}

/// Validate a framed proof header shared by both proof types and return the
/// borrowed path slice plus the two 64-bit header fields.
///
/// Layout: `version(1) || proof_type(1) || a:u64be || b:u64be || k:u16be ||
/// path(32*k)`, total `20 + 32*k`. Rejects a wrong version or type, `k` over
/// [`MAX_PROOF_NODES`], or a total length that does not match `k`.
fn parse_framed(buf: &[u8], expected_type: u8) -> Result<(u64, u64, &[u8]), ProofError> {
    let version = buf.first().copied().ok_or(ProofError::MalformedProof)?;
    if version != WIRE_VERSION {
        return Err(ProofError::MalformedProof);
    }
    let proof_type = buf.get(1).copied().ok_or(ProofError::MalformedProof)?;
    if proof_type != expected_type {
        return Err(ProofError::MalformedProof);
    }
    let field_a = read_u64_be(buf, 2)?;
    let field_b = read_u64_be(buf, 10)?;
    let node_count = usize::from(read_u16_be(buf, 18)?);
    if node_count > MAX_PROOF_NODES {
        return Err(ProofError::MalformedProof);
    }
    let path_len = node_count
        .checked_mul(32)
        .ok_or(ProofError::MalformedProof)?;
    let total = path_len.checked_add(20).ok_or(ProofError::MalformedProof)?;
    if buf.len() != total {
        return Err(ProofError::MalformedProof);
    }
    let path = buf.get(20..total).ok_or(ProofError::MalformedProof)?;
    Ok((field_a, field_b, path))
}

/// Parse a framed inclusion proof, borrowing its path out of `buf` zero-copy.
///
/// # Errors
///
/// [`ProofError::MalformedProof`] for a wrong version/proof-type byte, a node
/// count above [`MAX_PROOF_NODES`], or a buffer length other than `20 + 32*k`.
pub fn parse_inclusion(buf: &[u8]) -> Result<InclusionProof<'_>, ProofError> {
    let (leaf_index, tree_size, path) = parse_framed(buf, PROOF_TYPE_INCLUSION)?;
    Ok(InclusionProof {
        leaf_index,
        tree_size,
        path,
    })
}

/// Parse a framed consistency proof, borrowing its path out of `buf` zero-copy.
///
/// # Errors
///
/// As [`parse_inclusion`], for the consistency proof type.
pub fn parse_consistency(buf: &[u8]) -> Result<ConsistencyProof<'_>, ProofError> {
    let (first_size, second_size, path) = parse_framed(buf, PROOF_TYPE_CONSISTENCY)?;
    Ok(ConsistencyProof {
        first_size,
        second_size,
        path,
    })
}

/// Fold a reconstructed-vs-expected root comparison through [`pqverify::fi`].
///
/// A clean match returns `Ok`; a mismatch (reject) and a fault-injection glitch
/// (fault) both map to [`ProofError::RootMismatch`] — reject and fault are both
/// on the deny side, the same discipline as the LMS root compare and the
/// Phase-4 module gate.
fn roots_equal(reconstructed: &[u8; 32], expected: &[u8; 32]) -> Checked {
    fi::checked_bytes_eq(reconstructed, expected)
        .to_result()
        .map_err(|_| ProofError::RootMismatch)
}

/// The largest power of two strictly less than `n` (for `n >= 2`).
///
/// This is the RFC 6962 split point: for a tree of `n > 1` leaves the left
/// subtree is the first `k` leaves. Computed with [`u64::checked_mul`] so no
/// shift or multiply can overflow.
fn largest_pow2_below(n: u64) -> u64 {
    let mut k: u64 = 1;
    loop {
        match k.checked_mul(2) {
            Some(next) if next < n => k = next,
            _ => return k,
        }
    }
}

/// The number of audit-path nodes RFC 6962 requires for `(leaf_index, tree_size)`.
///
/// Mirrors the shifting of the RFC 9162 §2.1.3.2 verification loop, counting one
/// node per iteration until the "subtree node index" `sn` reaches 0. The caller
/// guarantees `leaf_index < tree_size`.
fn inclusion_node_count(leaf_index: u64, tree_size: u64) -> Option<usize> {
    let mut fnx = leaf_index;
    let mut snx = tree_size.checked_sub(1)?;
    let mut count: usize = 0;
    while snx != 0 {
        if (fnx & 1 == 1) || (fnx == snx) {
            // Left sibling: if fn is even here (fn == sn case), shift up until
            // the LSB is set or fn is 0 (RFC step 4.b.ii).
            while (fnx & 1 == 0) && fnx != 0 {
                fnx = fnx.wrapping_shr(1);
                snx = snx.wrapping_shr(1);
            }
        }
        fnx = fnx.wrapping_shr(1);
        snx = snx.wrapping_shr(1);
        count = count.checked_add(1)?;
    }
    Some(count)
}

/// The number of consistency-path nodes RFC 6962 transmits for `(m, n)`.
///
/// This is the recursive `SUBPROOF` size of RFC 6962 §2.1.2, which already omits
/// the known root when the first subtree is complete — exactly the node the
/// RFC 9162 §2.1.4.2 verifier reconstructs by prepending `first_hash` when `m`
/// is a power of two. So the returned count is the *transmitted* (on-wire) node
/// count. The caller guarantees `0 < m < n`.
fn consistency_node_count(m: u64, n: u64) -> Option<usize> {
    let mut m = m;
    let mut n = n;
    let mut complete = true;
    let mut count: usize = 0;
    loop {
        if m == n {
            if !complete {
                count = count.checked_add(1)?;
            }
            return Some(count);
        }
        let k = largest_pow2_below(n);
        count = count.checked_add(1)?;
        if m <= k {
            n = k;
        } else {
            m = m.checked_sub(k)?;
            n = n.checked_sub(k)?;
            complete = false;
        }
    }
}

/// Verify an RFC 6962 §2.1.1 inclusion (audit) proof.
///
/// Reconstructs the Merkle root from `leaf_hash` and `proof.path` and compares
/// it to `expected_root` (the STH root). `leaf_hash` is `SHA256(0x00 || entry)`
/// and is **not** part of the path.
///
/// # Errors
///
/// * [`ProofError::MalformedProof`] — path length not a multiple of 32, or a
///   node count above [`MAX_PROOF_NODES`].
/// * [`ProofError::IndexOutOfRange`] — `leaf_index >= tree_size`.
/// * [`ProofError::PathLengthMismatch`] — the node count differs from the one
///   RFC 6962 requires for `(leaf_index, tree_size)`.
/// * [`ProofError::RootMismatch`] — the reconstructed root is not
///   `expected_root`, or the fault-hardened compare classified as a fault.
pub fn verify_inclusion(
    proof: &InclusionProof<'_>,
    leaf_hash: &[u8; 32],
    expected_root: &[u8; 32],
) -> Checked {
    if proof.path.len() & 31 != 0 {
        return Err(ProofError::MalformedProof);
    }
    // `path.len()` is a multiple of 32 (checked above), so the remainder is
    // empty and `nodes.len()` is the node count.
    let (nodes, _rem) = proof.path.as_chunks::<32>();
    let node_count = nodes.len();
    if node_count > MAX_PROOF_NODES {
        return Err(ProofError::MalformedProof);
    }
    if proof.leaf_index >= proof.tree_size {
        return Err(ProofError::IndexOutOfRange);
    }
    let expected = inclusion_node_count(proof.leaf_index, proof.tree_size)
        .ok_or(ProofError::MalformedProof)?;
    if expected != node_count {
        return Err(ProofError::PathLengthMismatch);
    }

    let mut fnx = proof.leaf_index;
    let mut snx = proof
        .tree_size
        .checked_sub(1)
        .ok_or(ProofError::MalformedProof)?;
    let mut acc: [u8; 32] = *leaf_hash;
    for sibling in nodes {
        if (fnx & 1 == 1) || (fnx == snx) {
            acc = node_hash(sibling, &acc);
            while (fnx & 1 == 0) && fnx != 0 {
                fnx = fnx.wrapping_shr(1);
                snx = snx.wrapping_shr(1);
            }
        } else {
            acc = node_hash(&acc, sibling);
        }
        fnx = fnx.wrapping_shr(1);
        snx = snx.wrapping_shr(1);
    }
    roots_equal(&acc, expected_root)
}

/// Verify an RFC 6962 §2.1.2 consistency proof.
///
/// Recomputes **both** the old root and the new root from `proof.path` and
/// requires each to equal its expected value (`first_root` is the root of the
/// older STH the device already accepted; `second_root` is the newer STH's
/// root). Success means the size-`first_size` tree is a byte-exact prefix of the
/// size-`second_size` tree — the append-only property.
///
/// # Caller obligation (security-critical)
///
/// `proof.first_size` and `proof.second_size` come off the wire and are
/// therefore attacker-controlled. This function proves only a *relative* fact:
/// "the size-`first_size` tree whose root is `first_root` is a prefix of the
/// size-`second_size` tree whose root is `second_root`." The integrator MUST
/// bind those sizes and roots to trusted state before trusting the result:
/// assert `proof.first_size` equals the tree size of the last STH the device
/// accepted and `first_root` is that STH's root, and `proof.second_size` equals
/// the `tree_size` of the freshly [`verify_sth`](crate::verify_sth)-checked new
/// STH and `second_root` is its root. The `m == 0` case additionally requires
/// `first_root` to be [`empty_tree_hash`], so a `first_size = 0` cannot be
/// smuggled past a device that holds a non-empty root — but the size/root
/// binding above is still the integrator's job, not this crate's.
///
/// Edge cases per RFC 6962: `m == 0` (the empty tree is a prefix of everything)
/// and `m == n` require an empty path; for `m == n` the two roots must still be
/// equal, which rejects a same-size head that rewrote history.
///
/// # Errors
///
/// * [`ProofError::MalformedProof`] — path length not a multiple of 32, or a
///   node count above [`MAX_PROOF_NODES`].
/// * [`ProofError::IndexOutOfRange`] — `first_size > second_size`.
/// * [`ProofError::PathLengthMismatch`] — the node count differs from the one
///   RFC 6962 requires, or the proof runs out of structure before both roots
///   are rebuilt.
/// * [`ProofError::RootMismatch`] — a recomputed root is not its expected value,
///   or the fault-hardened compare classified as a fault.
pub fn verify_consistency(
    proof: &ConsistencyProof<'_>,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
) -> Checked {
    let m = proof.first_size;
    let n = proof.second_size;

    if proof.path.len() & 31 != 0 {
        return Err(ProofError::MalformedProof);
    }
    let (nodes, _rem) = proof.path.as_chunks::<32>();
    let node_count = nodes.len();
    if node_count > MAX_PROOF_NODES {
        return Err(ProofError::MalformedProof);
    }
    if m > n {
        return Err(ProofError::IndexOutOfRange);
    }

    // Edge cases: the required path is empty and the old side is trivially a
    // prefix. For equal sizes the heads must nonetheless carry the same root.
    if m == 0 || m == n {
        if node_count != 0 {
            return Err(ProofError::PathLengthMismatch);
        }
        if m == n {
            return roots_equal(first_root, second_root);
        }
        // m == 0: the empty tree is a prefix of everything, but `first_root`
        // MUST actually be the empty-tree root. Without this bind, a log can
        // smuggle `first_size = 0` (an attacker-controlled field — see the
        // caller obligation in this function's docs) past a device that holds a
        // non-empty trusted root and have an arbitrary, forked `second_root`
        // accepted as a valid append. That is the exact equivocation attack
        // consistency proofs exist to stop, so the empty-root check is not
        // optional.
        return roots_equal(first_root, &empty_tree_hash());
    }

    // 0 < m < n.
    let expected = consistency_node_count(m, n).ok_or(ProofError::MalformedProof)?;
    if expected != node_count {
        return Err(ProofError::PathLengthMismatch);
    }

    // RFC 9162 §2.1.4.2. When `m` is a power of two the first node is the known
    // `first_root`, which the host omits from the wire; otherwise the first node
    // is the first transmitted path node.
    let prepend_first_root = m.is_power_of_two();

    let mut fnx = m.checked_sub(1).ok_or(ProofError::MalformedProof)?;
    let mut snx = n.checked_sub(1).ok_or(ProofError::MalformedProof)?;
    while fnx & 1 == 1 {
        fnx = fnx.wrapping_shr(1);
        snx = snx.wrapping_shr(1);
    }

    // The first node is the known `first_root` (prepended by the verifier when
    // `m` is a power of two and omitted from the wire), else the first
    // transmitted node; the loop then consumes the remaining nodes.
    let (first_node, rest): ([u8; 32], &[[u8; 32]]) = if prepend_first_root {
        (*first_root, nodes)
    } else {
        let (first, rest) = nodes.split_first().ok_or(ProofError::MalformedProof)?;
        (*first, rest)
    };
    let mut first_acc = first_node;
    let mut second_acc = first_node;

    for sibling in rest {
        if snx == 0 {
            return Err(ProofError::PathLengthMismatch);
        }
        if (fnx & 1 == 1) || (fnx == snx) {
            first_acc = node_hash(sibling, &first_acc);
            second_acc = node_hash(sibling, &second_acc);
            while (fnx & 1 == 0) && fnx != 0 {
                fnx = fnx.wrapping_shr(1);
                snx = snx.wrapping_shr(1);
            }
        } else {
            second_acc = node_hash(&second_acc, sibling);
        }
        fnx = fnx.wrapping_shr(1);
        snx = snx.wrapping_shr(1);
    }

    if fnx != 0 {
        return Err(ProofError::PathLengthMismatch);
    }
    roots_equal(&first_acc, first_root)?;
    roots_equal(&second_acc, second_root)
}
