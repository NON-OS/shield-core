// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The v3 pool's note tree, as a wallet rebuilds it from records: Poseidon2, height 32,
//! node(l, r) the first four lanes of perm(l || r), the zero leaf [0, 0, 0, 0]. Transfer n
//! inserts the subtree [cm0, cm1, cm2, 0] at leaves 4n to 4n + 3. The wallet keeps every
//! leaf and computes a path or a root from them when it proves.

use air8::shield::tree::sparse;
use air8::shield_v3::hash::{node, Digest};
use stark8::poseidon2::zeros;
use stark8::Fp;

use super::{from_word, to_word};

#[derive(Default, Clone)]
pub struct Tree {
    /// One entry per transfer: its subtree's three commitments.
    subtrees: Vec<[Digest; 3]>,
}

fn digest(word: &[u8; 32]) -> Digest {
    from_word(word).map(Fp::new)
}

impl Tree {
    /// Transfers inserted so far: the pool's count.
    pub fn count(&self) -> u64 {
        u64::try_from(self.subtrees.len()).unwrap_or(u64::MAX)
    }

    /// Inserts the next transfer's three commitments and returns the new root.
    pub fn insert(&mut self, cm: &[[u8; 32]; 3]) -> [u8; 32] {
        self.subtrees.push(cm.each_ref().map(digest));
        self.root()
    }

    fn leaves(&self) -> Vec<(u64, Digest)> {
        let mut out = Vec::new();
        for (g, s) in (0u64..).zip(&self.subtrees) {
            for (j, cm) in (0u64..).zip(s) {
                if let Some(pos) = g.checked_mul(4).and_then(|b| b.checked_add(j)) {
                    out.push((pos, *cm));
                }
            }
        }
        out
    }

    fn sub_roots(&self) -> Vec<(u64, Digest)> {
        let z = [Fp::ZERO; 4];
        (0u64..)
            .zip(&self.subtrees)
            .map(|(g, [a, b, c])| (g, node(&node(a, b), &node(c, &z))))
            .collect()
    }

    /// The current root.
    pub fn root(&self) -> [u8; 32] {
        to_word(&sparse(&self.sub_roots(), 30, 2).1.map(Fp::value))
    }

    /// The 32 siblings of the leaf at `pos`, lowest first, or None for a leaf not yet in the tree.
    pub fn path(&self, pos: u64) -> Option<Vec<Digest>> {
        let leaves = self.leaves();
        let k = leaves.iter().position(|&(p, _)| p == pos)?;
        sparse(&leaves, 32, 0).0.into_iter().nth(k)
    }

    /// The 30 siblings above the next transfer's subtree, where it will be inserted.
    pub fn insert_siblings(&self) -> Vec<Digest> {
        let mut subs = self.sub_roots();
        let next = self.count();
        let empty = zeros(2).get(2).copied().unwrap_or([Fp::ZERO; 4]);
        subs.push((next, empty));
        sparse(&subs, 30, 2).0.pop().unwrap_or_default()
    }
}
