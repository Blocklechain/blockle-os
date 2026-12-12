//! The framed on-wire proof encodings `crates/translog` parses.
//!
//! Both layouts are FROZEN and identical to what [`translog::parse_inclusion`]
//! and [`translog::parse_consistency`] expect:
//!
//! ```text
//!   offset 0        u8      version    = WIRE_VERSION (1)
//!   offset 1        u8      proof_type = 0x01 inclusion | 0x02 consistency
//!   offset 2..10    u64 BE  leaf_index / first_size
//!   offset 10..18   u64 BE  tree_size  / second_size
//!   offset 18..20   u16 BE  node_count k  (0..=MAX_PROOF_NODES)
//!   offset 20..20+32k        path, k nodes of 32 bytes, RFC 6962 order
//!   TOTAL = 20 + 32*k
//! ```
//!
//! The constants come from [`translog`] so this encoder and the device decoder
//! can never disagree on a tag value.

use anyhow::{bail, Result};
use translog::{MAX_PROOF_NODES, PROOF_TYPE_CONSISTENCY, PROOF_TYPE_INCLUSION, WIRE_VERSION};

/// Number of header bytes before the path (`version|type|u64|u64|u16`).
pub const HEADER_LEN: usize = 20;

fn frame(proof_type: u8, field_a: u64, field_b: u64, nodes: &[[u8; 32]]) -> Result<Vec<u8>> {
    if nodes.len() > MAX_PROOF_NODES {
        bail!(
            "proof has {} nodes, more than translog's MAX_PROOF_NODES ({})",
            nodes.len(),
            MAX_PROOF_NODES
        );
    }
    // node_count is a u16 on the wire; MAX_PROOF_NODES (64) is far inside it, and
    // the check above already bounds it, so this cast cannot truncate.
    let node_count = nodes.len() as u16;
    let mut out = Vec::with_capacity(HEADER_LEN + nodes.len() * 32);
    out.push(WIRE_VERSION);
    out.push(proof_type);
    out.extend_from_slice(&field_a.to_be_bytes());
    out.extend_from_slice(&field_b.to_be_bytes());
    out.extend_from_slice(&node_count.to_be_bytes());
    for node in nodes {
        out.extend_from_slice(node);
    }
    Ok(out)
}

/// Frame an inclusion (audit) proof exactly as [`translog::parse_inclusion`]
/// decodes it.
///
/// # Errors
///
/// If the path has more than [`translog::MAX_PROOF_NODES`] nodes.
pub fn frame_inclusion(leaf_index: u64, tree_size: u64, nodes: &[[u8; 32]]) -> Result<Vec<u8>> {
    frame(PROOF_TYPE_INCLUSION, leaf_index, tree_size, nodes)
}

/// Frame a consistency proof exactly as [`translog::parse_consistency`] decodes
/// it.
///
/// # Errors
///
/// If the path has more than [`translog::MAX_PROOF_NODES`] nodes.
pub fn frame_consistency(first_size: u64, second_size: u64, nodes: &[[u8; 32]]) -> Result<Vec<u8>> {
    frame(PROOF_TYPE_CONSISTENCY, first_size, second_size, nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use translog::{parse_consistency, parse_inclusion};

    #[test]
    fn inclusion_frames_parse_back() {
        let nodes = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let buf = frame_inclusion(5, 13, &nodes).unwrap();
        assert_eq!(buf.len(), HEADER_LEN + 3 * 32);
        let p = parse_inclusion(&buf).unwrap();
        assert_eq!(p.leaf_index, 5);
        assert_eq!(p.tree_size, 13);
        assert_eq!(p.path.len(), 3 * 32);
    }

    #[test]
    fn consistency_frames_parse_back() {
        let nodes = [[9u8; 32]];
        let buf = frame_consistency(3, 8, &nodes).unwrap();
        let p = parse_consistency(&buf).unwrap();
        assert_eq!(p.first_size, 3);
        assert_eq!(p.second_size, 8);
        assert_eq!(p.path.len(), 32);
    }

    #[test]
    fn empty_path_is_header_only() {
        let buf = frame_consistency(8, 8, &[]).unwrap();
        assert_eq!(buf.len(), HEADER_LEN);
        assert!(parse_consistency(&buf).is_ok());
    }
}
