//! RFC 6962 Merkle consistency proofs.

use sha2::{Digest, Sha256};

pub fn empty_root() -> [u8; 32] {
    Sha256::digest([]).into()
}

pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    hasher.finalize().into()
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

pub fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let split = largest_power_of_two_below(n);
            node_hash(&root(&leaves[..split]), &root(&leaves[split..]))
        }
    }
}

/// Consistency proof from the first `old` leaves to the whole tree.
pub fn consistency_proof(leaves: &[[u8; 32]], old: usize) -> Vec<[u8; 32]> {
    subproof(old, leaves, true)
}

fn subproof(old: usize, leaves: &[[u8; 32]], known: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if old == n {
        if known {
            Vec::new()
        } else {
            vec![root(leaves)]
        }
    } else {
        let split = largest_power_of_two_below(n);
        if old <= split {
            let mut proof = subproof(old, &leaves[..split], known);
            proof.push(root(&leaves[split..]));
            proof
        } else {
            let mut proof = subproof(old - split, &leaves[split..], false);
            proof.push(root(&leaves[..split]));
            proof
        }
    }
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

fn largest_power_of_two_below(n: usize) -> usize {
    let mut power = 1;
    while power * 2 < n {
        power *= 2;
    }
    power
}
