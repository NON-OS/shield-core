// NONOS Operating System (AGPL-3.0-or-later)

//! One proof for many leaves of a binary tree: every sibling a path needs and
//! no other opened leaf or recomputed node already gives, each sent once.
//!
//! Both sides walk the same canonical order: level by level from the leaves,
//! the known indices ascending, and at each index whose sibling is not itself
//! known, the next digest of the proof is that sibling. The verifier
//! recomputes the root and refuses a proof with digests left over, too few
//! digests, an index beyond the tree, or one index claimed with two leaves.

use crate::merkle::{Digest, Tree};
use alloc::vec::Vec;

/// The distinct indices of `idx`, ascending.
pub fn distinct(idx: &[usize]) -> Vec<usize> {
    let mut v = idx.to_vec();
    v.sort_unstable();
    v.dedup();
    v
}

/// The siblings opening `idx` (any order, repeats allowed) in `t`, a binary
/// tree, in canonical order.
pub fn open(t: &Tree, idx: &[usize]) -> Vec<Digest> {
    assert_eq!(t.log_arity(), 1, "a multiproof is over a binary tree");
    let mut known = distinct(idx);
    let mut proof = Vec::new();
    for level in 0..t.log_n() as usize {
        let digests = t.level(level);
        let mut up = Vec::with_capacity(known.len());
        let mut k = 0;
        while k < known.len() {
            let i = known[k];
            if k + 1 < known.len() && known[k + 1] == i ^ 1 {
                k += 2;
            } else {
                proof.push(digests[i ^ 1]);
                k += 1;
            }
            up.push(i >> 1);
        }
        known = up;
    }
    proof
}

/// The number of digests `open` sends for `idx` in a tree over 2^log_n leaves.
pub fn len(idx: &[usize], log_n: u32) -> usize {
    let mut known = distinct(idx);
    let mut n = 0;
    for _ in 0..log_n {
        let before = known.len();
        known = distinct(&known.iter().map(|i| i >> 1).collect::<Vec<_>>());
        n += 2 * known.len() - before;
    }
    n
}

/// Whether the leaves `(index, digest)` (any order, repeats allowed when they
/// agree) sit under `root` of a binary tree over 2^log_n leaves, by `proof`.
pub fn verify(
    root: &Digest,
    leaves: &[(usize, Digest)],
    proof: &[Digest],
    log_n: u32,
    node: fn(&[Digest]) -> Digest,
) -> bool {
    if log_n >= usize::BITS || leaves.is_empty() {
        return false;
    }
    let mut known: Vec<(usize, Digest)> = leaves.to_vec();
    known.sort_unstable_by_key(|&(i, _)| i);
    for w in known.windows(2) {
        if w[0].0 == w[1].0 && w[0].1 != w[1].1 {
            return false;
        }
    }
    known.dedup_by_key(|&mut (i, _)| i);
    if known.iter().any(|&(i, _)| i >> log_n != 0) {
        return false;
    }
    let mut rest = proof;
    for _ in 0..log_n {
        let mut up = Vec::with_capacity(known.len());
        let mut k = 0;
        while k < known.len() {
            let (i, h) = known[k];
            let sib = if k + 1 < known.len() && known[k + 1].0 == i ^ 1 {
                k += 2;
                known[k - 1].1
            } else {
                let Some((s, tail)) = rest.split_first() else {
                    return false;
                };
                rest = tail;
                k += 1;
                *s
            };
            let pair = if i & 1 == 0 { [h, sib] } else { [sib, h] };
            up.push((i >> 1, node(&pair)));
        }
        known = up;
    }
    rest.is_empty() && known.len() == 1 && known[0].1 == *root
}

mod paths;
pub use paths::{compress, expand};
