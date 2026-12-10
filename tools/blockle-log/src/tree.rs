//! A host-side, `std`/`Vec` RFC 6962 Merkle tree: the Merkle Tree Head, audit
//! (inclusion) paths, and consistency proofs, built straight from the recursive
//! definitions in RFC 6962 §2.1 / §2.1.1 / §2.1.2.
//!
//! The hashing primitives are [`translog`]'s own
//! ([`translog::leaf_hash`] / [`translog::node_hash`] /
//! [`translog::empty_tree_hash`]), so the roots and nodes this host code
//! produces are byte-for-byte the ones the device recomputes. Only the
//! tree-*shape* recursion (which the device does not need, because it is handed
//! a path) lives here.
//!
//! This is host tooling, so it uses indexing and `Vec` freely — it is not the
//! no-panic device crate. Entry byte-slices are kept borrowed; nothing is
//! hashed until a root or a proof is asked for.

use translog::{empty_tree_hash, leaf_hash, node_hash};

/// The largest power of two strictly less than `n`, the RFC 6962 split point
/// (`n >= 2`). For a tree of `n > 1` leaves the left subtree is the first `k`.
#[must_use]
pub fn split_point(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// An append-only RFC 6962 Merkle tree over a list of entries.
///
/// Entries are stored as their RFC 6962 leaf hashes (`SHA256(0x00 || entry)`).
/// "Append-only" is a property of how the tree is *used*: [`append`](Self::append)
/// only ever adds a leaf at the end, and a consistency proof between two sizes
/// (produced by [`consistency_path`](Self::consistency_path)) exists iff the
/// smaller tree is a byte-exact prefix of the larger — which is the guarantee
/// the device enforces with [`translog::verify_consistency`].
#[derive(Debug, Clone, Default)]
pub struct MerkleTree {
    leaves: Vec<[u8; 32]>,
}

impl MerkleTree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    /// Build a tree from a list of raw entries, in order. Entry `i` becomes
    /// leaf `i`.
    #[must_use]
    pub fn from_entries<E: AsRef<[u8]>>(entries: &[E]) -> Self {
        let mut tree = Self::new();
        for e in entries {
            tree.append(e.as_ref());
        }
        tree
    }

    /// Append one entry, returning its 0-based leaf index.
    pub fn append(&mut self, entry: &[u8]) -> usize {
        let idx = self.leaves.len();
        self.leaves.push(leaf_hash(entry));
        idx
    }

    /// The number of leaves (logged entries).
    #[must_use]
    pub fn size(&self) -> usize {
        self.leaves.len()
    }

    /// The leaf hash at `index`, if in range.
    #[must_use]
    pub fn leaf(&self, index: usize) -> Option<[u8; 32]> {
        self.leaves.get(index).copied()
    }

    /// The RFC 6962 Merkle Tree Head over the first `size` leaves.
    ///
    /// # Panics
    ///
    /// If `size > self.size()`.
    #[must_use]
    pub fn root_at(&self, size: usize) -> [u8; 32] {
        assert!(size <= self.leaves.len(), "size past the end of the tree");
        mth(&self.leaves[..size])
    }

    /// The RFC 6962 Merkle Tree Head over the whole tree.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        mth(&self.leaves)
    }

    /// The RFC 6962 §2.1.1 audit path for leaf `index` in the size-`size` tree,
    /// bottom-up, as a flat `32 * k` byte buffer ready for the wire.
    ///
    /// # Panics
    ///
    /// If `index >= size` or `size > self.size()`.
    #[must_use]
    pub fn inclusion_path(&self, index: usize, size: usize) -> Vec<[u8; 32]> {
        assert!(size <= self.leaves.len(), "size past the end of the tree");
        assert!(index < size, "leaf index out of range for the tree size");
        inclusion_path(index, &self.leaves[..size])
    }

    /// The RFC 6962 §2.1.2 consistency proof between sizes `first` and `second`
    /// (`first <= second`), as the transmitted node list.
    ///
    /// For `first == 0` or `first == second` the RFC transmits an empty path.
    ///
    /// # Panics
    ///
    /// If `first > second` or `second > self.size()`.
    #[must_use]
    pub fn consistency_path(&self, first: usize, second: usize) -> Vec<[u8; 32]> {
        assert!(first <= second, "first size exceeds second size");
        assert!(
            second <= self.leaves.len(),
            "second size past the end of the tree"
        );
        if first == 0 || first == second {
            return Vec::new();
        }
        subproof(first, &self.leaves[..second], true)
    }
}

/// RFC 6962 §2.1 Merkle Tree Hash over a slice of leaf hashes.
fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => empty_tree_hash(),
        1 => leaves[0],
        n => {
            let k = split_point(n);
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// RFC 6962 §2.1.1 audit path for leaf `m` of the tree over `leaves`, bottom-up.
fn inclusion_path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split_point(n);
    if m < k {
        let mut p = inclusion_path(m, &leaves[..k]);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_path(m - k, &leaves[k..]);
        p.push(mth(&leaves[..k]));
        p
    }
}

/// RFC 6962 §2.1.2 `SUBPROOF(m, D[0:n], b)`. The transmitted node list already
/// omits the known subtree root when the first subtree is complete, exactly as
/// the RFC 9162 §2.1.4.2 verifier reconstructs it by prepending `first_hash`
/// when `m` is a power of two — so what this returns is the on-wire node count.
fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        if complete {
            Vec::new()
        } else {
            vec![mth(leaves)]
        }
    } else {
        let k = split_point(n);
        if m <= k {
            let mut p = subproof(m, &leaves[..k], complete);
            p.push(mth(&leaves[k..]));
            p
        } else {
            let mut p = subproof(m - k, &leaves[k..], false);
            p.push(mth(&leaves[..k]));
            p
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_single() {
        let t = MerkleTree::new();
        assert_eq!(t.root(), empty_tree_hash());
        let t = MerkleTree::from_entries(&[b"only".as_slice()]);
        assert_eq!(t.root(), leaf_hash(b"only"));
    }

    #[test]
    fn split_points() {
        assert_eq!(split_point(2), 1);
        assert_eq!(split_point(3), 2);
        assert_eq!(split_point(5), 4);
        assert_eq!(split_point(8), 4);
        assert_eq!(split_point(9), 8);
    }
}
