// NONOS Operating System (AGPL-3.0-or-later)

//! Walking and building the note tree natively: a path's root, and a sparse
//! tree's paths, for the prover's witness and for tests.

use super::hash::{node, Digest};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// A walk from `leaf` at `index` up `siblings`.
pub fn walk(leaf: Digest, index: u64, siblings: &[Digest]) -> Digest {
    siblings.iter().enumerate().fold(leaf, |h, (l, s)| {
        if index >> l & 1 == 1 {
            node(s, &h)
        } else {
            node(&h, s)
        }
    })
}

/// A sparse tree of height `h` over nodes at level `base` of the full tree
/// (0 for leaves), holding `leaves`, the rest empty: the path (siblings,
/// lowest first) of each leaf, and the root.
pub fn sparse(leaves: &[(u64, Digest)], h: usize, base: usize) -> (Vec<Vec<Digest>>, Digest) {
    let z = stark8::poseidon2::zeros(h + base)[base..].to_vec();
    let mut level: BTreeMap<u64, Digest> = leaves.iter().copied().collect();
    let mut paths = alloc::vec![Vec::new(); leaves.len()];
    for (l, zl) in z.iter().enumerate().take(h) {
        for (k, &(pos, _)) in leaves.iter().enumerate() {
            let i = pos >> l;
            paths[k].push(*level.get(&(i ^ 1)).unwrap_or(zl));
        }
        let mut up = BTreeMap::new();
        for &i in level.keys() {
            let (a, b) = (i & !1, i | 1);
            let get = |j| *level.get(&j).unwrap_or(zl);
            up.insert(i >> 1, node(&get(a), &get(b)));
        }
        level = up;
    }
    (paths, *level.get(&0).unwrap_or(&z[h]))
}
