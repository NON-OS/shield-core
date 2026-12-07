// NONOS Operating System (AGPL-3.0-or-later)

//! An example v4 transfer, for pinned proofs, measurements and tests: two
//! notes of a sparse tree at positions 5 and 9 (in the token, and in ETH),
//! three outputs, two queued leaves, the insert at subtree 2 (leaves 16 to
//! 23), a fee of 10 and a tip of 5.

use super::hash::{node, Digest};
use super::layout::{DEPTH, INSERT_DEPTH, SUB_HEIGHT};
use super::witness::{sparse, Input, Output, Witness};
use alloc::vec::Vec;
use stark8::Fp;

pub fn d(a: [u64; 4]) -> Digest {
    a.map(Fp::new)
}

/// The example witness, its paths and insert siblings filled by `place`.
pub fn example() -> Witness {
    let out = |s: u64, v| Output {
        t: d([s, s + 1, s + 2, s + 3]),
        v,
    };
    let mut w = Witness {
        sk: d([1, 2, 3, 4]),
        asset: [7u64, 8, 9].map(Fp::new),
        inputs: [(5u64, 500u64), (9, 300)].map(|(pos, v)| Input {
            dummy: false,
            v,
            r: d([pos, 1, 2, 3]),
            pos,
            siblings: Vec::new(),
            seed: d([0; 4]),
        }),
        outputs: [out(20, 200), out(40, 300), out(60, 285)],
        n: 2,
        insert_siblings: Vec::new(),
        queue: [
            d([101, 102, 103, 104]),
            d([201, 202, 203, 204]),
            d([0; 4]),
            d([0; 4]),
        ],
        bound: alloc::vec![(0, 11_155_111)],
        fee: 10,
        tip: 5,
        amount_in: 0,
        amount_out: 0,
    };
    let leaves = [(w.inputs[0].pos, w.cm_in(0)), (w.inputs[1].pos, w.cm_in(1))];
    place(&mut w, &leaves, &[]);
    w
}

/// Fill `w`'s input paths and insert siblings: `before` are the tree's
/// leaves before the insert, `after` the leaves the insert adds that an
/// input spends from (its paths are then in the tree after the insert).
pub fn place(w: &mut Witness, before: &[(u64, Digest)], after: &[(u64, Digest)]) {
    let all: Vec<(u64, Digest)> = before.iter().chain(after).copied().collect();
    for x in w.inputs.iter_mut() {
        let k = all.iter().position(|l| l.0 == x.pos);
        let (paths, _) = sparse(&all, DEPTH, 0);
        x.siblings = k.map_or(alloc::vec![[Fp::ZERO; 4]; DEPTH], |k| paths[k].clone());
    }
    let span = 1u64 << SUB_HEIGHT;
    let leaf = |i: u64| {
        before
            .iter()
            .find(|l| l.0 == i)
            .map_or([Fp::ZERO; 4], |l| l.1)
    };
    let sub = |g: u64| {
        let mut level: Vec<Digest> = (0..span).map(|i| leaf(g * span + i)).collect();
        while level.len() > 1 {
            level = level.chunks(2).map(|p| node(&p[0], &p[1])).collect();
        }
        level[0]
    };
    let empty = stark8::poseidon2::zeros(SUB_HEIGHT)[SUB_HEIGHT];
    let mut subs: Vec<(u64, Digest)> = before
        .iter()
        .map(|l| l.0 / span)
        .filter(|&g| g != w.n)
        .map(|g| (g, sub(g)))
        .collect();
    subs.sort_by_key(|s| s.0);
    subs.dedup_by_key(|s| s.0);
    subs.push((w.n, empty));
    let (ins, _) = sparse(&subs, INSERT_DEPTH, SUB_HEIGHT);
    w.insert_siblings = ins[subs.len() - 1].clone();
}
