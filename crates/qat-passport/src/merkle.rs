//! Domain-separated SHA-256 Merkle tree.
//!
//! * Leaf: `SHA256("qat-passport/v2/leaf" || 0x00 || u32be(len(path)) || path
//!   || 0x00 || u32be(len(kind)) || kind || 0x00 || u32be(len(value)) || value)`
//! * Node: `SHA256("qat-passport/v2/node" || 0x00 || left[32] || right[32])`
//!
//! Leaves are ordered lexicographically by path. An unpaired node at any level
//! is paired with itself. Paths are unique inside a tree.

use std::collections::BTreeMap;

use crate::model::{MerkleProof, Sibling, Side};
use crate::util::{sha256_parts, DOMAIN_LEAF, DOMAIN_NODE};
use crate::{PassportError, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleLeaf {
    pub path: String,
    pub kind: String,
    pub value: Vec<u8>,
}

pub fn leaf_hash(path: &str, kind: &str, value: &[u8]) -> [u8; 32] {
    let path_len = (path.len() as u32).to_be_bytes();
    let kind_len = (kind.len() as u32).to_be_bytes();
    let value_len = (value.len() as u32).to_be_bytes();
    sha256_parts(&[
        DOMAIN_LEAF,
        &[0u8],
        &path_len,
        path.as_bytes(),
        &[0u8],
        &kind_len,
        kind.as_bytes(),
        &[0u8],
        &value_len,
        value,
    ])
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256_parts(&[DOMAIN_NODE, &[0u8], left, right])
}

#[derive(Clone, Debug)]
pub struct MerkleTree {
    leaves: Vec<MerkleLeaf>,
    levels: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
    index_by_path: BTreeMap<String, usize>,
}

impl MerkleTree {
    pub fn new(mut leaves: Vec<MerkleLeaf>) -> Result<Self> {
        if leaves.is_empty() {
            return Err(PassportError::new("Merkle tree requires at least one leaf"));
        }
        leaves.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));

        let mut index_by_path = BTreeMap::new();
        let mut bottom = Vec::with_capacity(leaves.len());
        for (index, leaf) in leaves.iter().enumerate() {
            if index_by_path.insert(leaf.path.clone(), index).is_some() {
                return Err(PassportError::new(format!(
                    "duplicate leaf path `{}`",
                    leaf.path
                )));
            }
            bottom.push(leaf_hash(&leaf.path, &leaf.kind, &leaf.value));
        }

        let mut levels = vec![bottom];
        while levels.last().map(|level| level.len()).unwrap_or(0) > 1 {
            let current = levels.last().expect("non-empty levels");
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            for pair in current.chunks(2) {
                let left = pair[0];
                let right = pair.get(1).copied().unwrap_or(left);
                next.push(node_hash(&left, &right));
            }
            levels.push(next);
        }
        let root = levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .ok_or_else(|| PassportError::new("empty Merkle tree"))?;
        Ok(Self {
            leaves,
            levels,
            root,
            index_by_path,
        })
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root)
    }

    pub fn leaves(&self) -> &[MerkleLeaf] {
        &self.leaves
    }

    pub fn proof(&self, path: &str) -> Option<MerkleProof> {
        let mut index = *self.index_by_path.get(path)?;
        let mut siblings = Vec::new();
        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            let is_right_child = index % 2 == 1;
            let sibling_index = if is_right_child { index - 1 } else { index + 1 };
            let sibling = level.get(sibling_index).copied().unwrap_or(level[index]);
            let side = if is_right_child {
                Side::Left
            } else {
                Side::Right
            };
            siblings.push(Sibling {
                side,
                hash: hex::encode(sibling),
            });
            index /= 2;
        }
        Some(MerkleProof { siblings })
    }
}

/// Reconstruct the root from a leaf hash and an ordered sibling path. Returns
/// `None` when the path is malformed (more than 64 levels, bad hex, bad side).
pub fn reconstruct_root(leaf: [u8; 32], proof: &MerkleProof) -> Option<[u8; 32]> {
    if proof.siblings.len() > 64 {
        return None;
    }
    let mut current = leaf;
    for sibling in &proof.siblings {
        let sibling_bytes = hex::decode(&sibling.hash).ok()?;
        let sibling_bytes: [u8; 32] = sibling_bytes.try_into().ok()?;
        current = match sibling.side {
            Side::Left => node_hash(&sibling_bytes, &current),
            Side::Right => node_hash(&current, &sibling_bytes),
        };
    }
    Some(current)
}

pub fn verify_inclusion(root: &[u8; 32], leaf: [u8; 32], proof: &MerkleProof) -> bool {
    reconstruct_root(leaf, proof)
        .map(|value| value == *root)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(path: &str, kind: &str, value: &[u8]) -> MerkleLeaf {
        MerkleLeaf {
            path: path.to_string(),
            kind: kind.to_string(),
            value: value.to_vec(),
        }
    }

    #[test]
    fn leaf_framing_separates_fields() {
        assert_ne!(
            leaf_hash("ab", "c", b"d"),
            leaf_hash("a", "bc", b"d"),
            "length framing must prevent path/kind boundary confusion"
        );
        assert_ne!(
            leaf_hash("a", "public", b"x"),
            leaf_hash("a", "public", b"y")
        );
        assert_ne!(
            leaf_hash("a", "public", b"x"),
            leaf_hash("a", "numeric_private", b"x")
        );
    }

    #[test]
    fn proofs_verify_for_every_tree_size() {
        for count in 1..=9 {
            let leaves: Vec<_> = (0..count)
                .map(|index| {
                    leaf(
                        &format!("attr{index}"),
                        "public",
                        format!("v{index}").as_bytes(),
                    )
                })
                .collect();
            let tree = MerkleTree::new(leaves).unwrap();
            for index in 0..count {
                let path = format!("attr{index}");
                let proof = tree.proof(&path).unwrap();
                let item = &tree.leaves()[index];
                let hash = leaf_hash(&item.path, &item.kind, &item.value);
                assert!(
                    verify_inclusion(&tree.root(), hash, &proof),
                    "count={count} index={index}"
                );
            }
        }
    }

    #[test]
    fn tampered_sibling_side_fails() {
        let tree = MerkleTree::new(vec![
            leaf("a", "public", b"1"),
            leaf("b", "public", b"2"),
            leaf("c", "public", b"3"),
        ])
        .unwrap();
        let hash = leaf_hash("a", "public", b"1");
        let mut proof = tree.proof("a").unwrap();
        proof.siblings[0].side = Side::Left;
        assert!(!verify_inclusion(&tree.root(), hash, &proof));
        let mut proof = tree.proof("b").unwrap();
        proof.siblings[0].hash = "00".repeat(32);
        assert!(!verify_inclusion(&tree.root(), hash, &proof));
    }

    #[test]
    fn duplicate_paths_are_rejected() {
        let result = MerkleTree::new(vec![leaf("a", "public", b"1"), leaf("a", "public", b"2")]);
        assert!(result.is_err());
    }
}
