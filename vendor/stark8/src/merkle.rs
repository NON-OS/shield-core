// NONOS Operating System (AGPL-3.0-or-later)

//! A Keccak-256 Merkle tree over 2^d leaf digests.
//!
//! A leaf is the Keccak-256 of its row's bytes, each value a big-endian u64:
//! every committed column's value at one point, so one opening proves a whole
//! row. A node is the Keccak-256 of its children's digests, two or four of
//! them as the parameter set says. The depth is fixed by the parameter set and
//! known to the verifier before it reads a path, so a node and a leaf are never
//! read at the same height.
//!
//! The prover pushes leaf digests one at a time, so a caller streaming rows
//! holds only the digests: 32 bytes a point, never the columns.

use crate::fp::Fp;
use crate::keccak::Keccak;
use alloc::vec::Vec;

pub type Digest = [u8; 32];

/// Hash a row of base-field values as the leaf of its point.
pub fn leaf(row: &[Fp]) -> Digest {
    let mut k = Keccak::default();
    for v in row {
        k.update(&v.value().to_be_bytes());
    }
    k.finalize()
}

/// Hash a group of children into their parent: Keccak-256 of their digests
/// in order. Two children give the binary node.
pub fn node(children: &[Digest]) -> Digest {
    let mut k = Keccak::default();
    for c in children {
        k.update(c);
    }
    k.finalize()
}

/// The bits each level of a tree over 2^log_n leaves consumes at arity
/// 2^log_arity: log_arity at every level but the top, which takes the rest.
fn level_bits(log_n: u32, log_arity: u32) -> impl Iterator<Item = u32> {
    let a = log_arity.max(1);
    (0..log_n.div_ceil(a)).map(move |l| a.min(log_n - l * a))
}

/// The digests a path holds: each level's other siblings.
pub fn path_len(log_n: u32, log_arity: u32) -> usize {
    level_bits(log_n, log_arity)
        .map(|b| (1usize << b) - 1)
        .sum()
}

/// Every level from the leaves (level 0) to the root.
pub struct Tree {
    levels: Vec<Vec<Digest>>,
    log_n: u32,
    log_arity: u32,
}

impl Tree {
    /// Build from the leaf digests, 2^d of them, grouping 2^log_arity
    /// children a node (the top level takes what is left).
    pub fn new(leaves: Vec<Digest>, log_arity: u32) -> Tree {
        Tree::new_with(leaves, log_arity, node)
    }

    /// `new` with another hash's node.
    pub fn new_with(leaves: Vec<Digest>, log_arity: u32, node: fn(&[Digest]) -> Digest) -> Tree {
        assert!(leaves.len().is_power_of_two(), "a tree has 2^d leaves");
        let log_n = leaves.len().trailing_zeros();
        let mut levels = alloc::vec![leaves];
        for b in level_bits(log_n, log_arity) {
            // A level's parents in blocks of 4096, the blocks in parallel
            // (`crate::par`); the digests are the same in any order.
            let prev = &levels[levels.len() - 1];
            let (w, m) = (1usize << b, prev.len() >> b);
            let up: Vec<Digest> = crate::par::map(m.div_ceil(4096), |i| {
                (i * 4096..((i + 1) * 4096).min(m))
                    .map(|p| node(&prev[p * w..(p + 1) * w]))
                    .collect::<Vec<_>>()
            })
            .into_iter()
            .flatten()
            .collect();
            levels.push(up);
        }
        Tree {
            levels,
            log_n,
            log_arity: log_arity.max(1),
        }
    }

    pub fn root(&self) -> Digest {
        self.levels[self.levels.len() - 1][0]
    }

    /// The digests of level `l`, the leaves at 0.
    pub fn level(&self, l: usize) -> &[Digest] {
        &self.levels[l]
    }

    pub fn log_n(&self) -> u32 {
        self.log_n
    }

    pub fn log_arity(&self) -> u32 {
        self.log_arity
    }

    /// Each level's other siblings from leaf `i` up, in group order.
    pub fn path(&self, mut i: usize) -> Vec<Digest> {
        let mut p = Vec::with_capacity(path_len(self.log_n, self.log_arity));
        for (level, b) in self
            .levels
            .iter()
            .zip(level_bits(self.log_n, self.log_arity))
        {
            let start = (i >> b) << b;
            p.extend(
                (start..start + (1 << b))
                    .filter(|&j| j != i)
                    .map(|j| level[j]),
            );
            i >>= b;
        }
        p
    }
}

/// Whether `leaf` sits at index `i` of a tree over 2^log_n leaves under
/// `root`, by `path`. A path of the wrong length, or an index beyond the
/// tree, is refused.
pub fn verify(
    root: &Digest,
    i: usize,
    leaf: Digest,
    path: &[Digest],
    log_n: u32,
    log_arity: u32,
) -> bool {
    verify_with(root, i, leaf, path, log_n, log_arity, node)
}

/// `verify` with another hash's node.
pub fn verify_with(
    root: &Digest,
    mut i: usize,
    leaf: Digest,
    path: &[Digest],
    log_n: u32,
    log_arity: u32,
    node: fn(&[Digest]) -> Digest,
) -> bool {
    if log_n >= usize::BITS || i >> log_n != 0 || path.len() != path_len(log_n, log_arity) {
        return false;
    }
    let (mut h, mut rest) = (leaf, path);
    for b in level_bits(log_n, log_arity) {
        let g = 1usize << b;
        let (sib, tail) = rest.split_at(g - 1);
        let own = i & (g - 1);
        let mut group = Vec::with_capacity(g);
        group.extend_from_slice(&sib[..own]);
        group.push(h);
        group.extend_from_slice(&sib[own..]);
        h = node(&group);
        (rest, i) = (tail, i >> b);
    }
    h == *root
}
