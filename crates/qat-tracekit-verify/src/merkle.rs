//! RFC 6962 / RFC 9162 Merkle tree used by Tracekit record and registry logs.

use crate::sha256::digest;

pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(1 + data.len());
    input.push(0x00);
    input.extend_from_slice(data);
    digest(&input)
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 65];
    input[0] = 0x01;
    input[1..33].copy_from_slice(left);
    input[33..].copy_from_slice(right);
    digest(&input)
}

/// Root reconstructed from an inclusion proof, RFC 9162 section 2.1.3.2.
pub fn root_from_inclusion(
    leaf_index: u64,
    tree_size: u64,
    leaf: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err("inclusion index is outside the tree".to_string());
    }
    let mut fn_index = leaf_index;
    let mut sn = tree_size - 1;
    let mut hash = *leaf;
    for sibling in proof {
        if sn == 0 {
            return Err("inclusion proof is longer than the tree".to_string());
        }
        if fn_index % 2 == 1 || fn_index == sn {
            hash = node_hash(sibling, &hash);
            if fn_index % 2 == 0 {
                while fn_index % 2 == 0 && fn_index != 0 {
                    fn_index /= 2;
                    sn /= 2;
                }
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        fn_index /= 2;
        sn /= 2;
    }
    if sn != 0 {
        return Err("inclusion proof is shorter than the tree".to_string());
    }
    Ok(hash)
}

/// Verify a consistency proof from `first` to `second`, RFC 9162 section 2.1.4.2.
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), String> {
    if first == 0 || first > second {
        return Err("consistency range is invalid".to_string());
    }
    if first == second {
        if proof.is_empty() && first_root == second_root {
            return Ok(());
        }
        return Err("consistency proof for equal sizes must be empty and roots equal".to_string());
    }
    // Algorithm from RFC 9162 section 2.1.4.2.
    let mut proof = proof.to_vec();
    if first.is_power_of_two() {
        proof.insert(0, *first_root);
    }
    if proof.is_empty() {
        return Err("consistency proof is empty".to_string());
    }
    let mut fn_index = first - 1;
    let mut sn = second - 1;
    while fn_index % 2 == 1 {
        fn_index /= 2;
        sn /= 2;
    }
    let mut fr = proof[0];
    let mut sr = proof[0];
    for step in proof.iter().skip(1) {
        if sn == 0 {
            return Err("consistency proof is too long".to_string());
        }
        if fn_index % 2 == 1 || fn_index == sn {
            fr = node_hash(step, &fr);
            sr = node_hash(step, &sr);
            while fn_index % 2 == 0 && fn_index != 0 {
                fn_index /= 2;
                sn /= 2;
            }
        } else {
            sr = node_hash(&sr, step);
        }
        fn_index /= 2;
        sn /= 2;
    }
    if sn != 0 {
        return Err("consistency proof is too short".to_string());
    }
    if &fr != first_root || &sr != second_root {
        return Err("consistency proof does not connect the two roots".to_string());
    }
    Ok(())
}
