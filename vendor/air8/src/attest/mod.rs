// NONOS Operating System (AGPL-3.0-or-later)

//! The attestation statement in format 8: under root R, the leaf of context
//! digest D with kind K is one of the 256 slots. The same nine public words,
//! leaf and compression as format 7 (`stark_proofs::attest`):
//!
//! | words | content |
//! |---|---|
//! | 0 to 3 | R, the tree's root |
//! | 4 to 7 | D, the digest's four little-endian words, each reduced |
//! | 8 | K: 0 kernel, 1 capsule, 3 bootloader |
//!
//! The leaf is `compress([NONOSLV3, d0, d1, d2], [d3, K, 0, 0])` and each level
//! `compress(node, sibling)`, or `compress(sibling, node)` when the node is the
//! right child.

mod air;
mod trace;

pub use air::AttestAir;
pub use trace::trace;

use crate::poseidon::{Params, RATE};
use alloc::vec::Vec;
use stark8::Fp;

/// "NONOSLV3", lane 0 of every leaf's first compression.
pub const LEAF_DOMAIN: u64 = 0x4E4F_4E4F_534C_5633;
/// Levels above the leaf: 256 slots.
pub const DEPTH: usize = 8;
/// Rows: sixteen compressions of 32 rounds; the first nine carry the slot.
pub const LOG_ROWS: u32 = 9;
/// The row whose lanes 0 to 3 hold the walked root: after the leaf's
/// compression and DEPTH more.
pub const ROOT_ROW: usize = (1 + DEPTH) * crate::poseidon::ROUNDS;
pub const KINDS: [u64; 3] = [0, 1, 3];

/// The nine public words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    pub root: [Fp; RATE],
    pub digest: [Fp; RATE],
    pub kind: u64,
}

/// Where the slot is: private.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub siblings: Vec<[Fp; RATE]>,
    pub right: Vec<bool>,
}

impl Statement {
    pub fn words(&self) -> [u64; 9] {
        let mut w = [0u64; 9];
        for i in 0..RATE {
            w[i] = self.root[i].value();
            w[4 + i] = self.digest[i].value();
        }
        w[8] = self.kind;
        w
    }

    /// The statement a gate reads, or None for a word out of range or a kind
    /// that is never proven.
    pub fn from_words(w: &[u64]) -> Option<Statement> {
        let ok = w.len() == 9 && w.iter().all(|&x| x < stark8::fp::P) && KINDS.contains(&w[8]);
        ok.then(|| Statement {
            root: core::array::from_fn(|i| Fp::new(w[i])),
            digest: core::array::from_fn(|i| Fp::new(w[4 + i])),
            kind: w[8],
        })
    }

    pub fn leaf(&self, p: &Params) -> [Fp; RATE] {
        let d = self.digest;
        p.compress(
            &[Fp::new(LEAF_DOMAIN), d[0], d[1], d[2]],
            &[d[3], Fp::new(self.kind), Fp::ZERO, Fp::ZERO],
        )
    }

    /// Whether `w` walks this statement's leaf to its root.
    pub fn holds(&self, w: &Witness, p: &Params) -> bool {
        if w.siblings.len() != DEPTH || w.right.len() != DEPTH {
            return false;
        }
        let top = w
            .siblings
            .iter()
            .zip(&w.right)
            .fold(self.leaf(p), |node, (s, &r)| {
                if r {
                    p.compress(s, &node)
                } else {
                    p.compress(&node, s)
                }
            });
        top == self.root
    }
}
