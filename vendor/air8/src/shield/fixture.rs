// NONOS Operating System (AGPL-3.0-or-later)

//! An example transfer, for pinned proofs, measurements and tests: two
//! notes of a sparse tree at positions 5 and 9 (in the token, and in ETH),
//! three outputs, the insert at subtree 3, a fee of 10 and a tip of 5.

use super::hash::{node, Digest};
use super::witness::{sparse, Input, Output, Witness};
use stark8::Fp;

fn d(a: [u64; 4]) -> Digest {
    a.map(Fp::new)
}

/// The example witness.
pub fn example() -> Witness {
    let out = |s: u64, v| Output {
        pk: d([s, s + 1, s + 2, s + 3]),
        v,
        rho: d([s + 9, 1, 2, 3]),
    };
    let mut w = Witness {
        sk: d([1, 2, 3, 4]),
        asset: [7u64, 8, 9, 10, 11].map(Fp::new),
        inputs: [(5u64, 500u64), (9, 300)].map(|(pos, v)| Input {
            dummy: false,
            v,
            rho: d([pos, 1, 2, 3]),
            pos,
            siblings: alloc::vec![],
            seed: d([0; 4]),
        }),
        outputs: [out(20, 200), out(40, 300), out(60, 285)],
        n: 3,
        insert_siblings: alloc::vec![],
        bound: alloc::vec![(0, 11_155_111)],
        fee: 10,
        tip: 5,
        amount_in: 0,
        amount_out: 0,
    };
    let leaves = [(5u64, w.cm_in(0)), (9, w.cm_in(1))];
    let (paths, _) = sparse(&leaves, 32, 0);
    w.inputs[0].siblings = paths[0].clone();
    w.inputs[1].siblings = paths[1].clone();
    let z = [Fp::ZERO; 4];
    let leaf = |i: u64| leaves.iter().find(|l| l.0 == i).map_or(z, |l| l.1);
    let sub = |g: u64| {
        node(
            &node(&leaf(4 * g), &leaf(4 * g + 1)),
            &node(&leaf(4 * g + 2), &leaf(4 * g + 3)),
        )
    };
    let empty = stark8::poseidon2::zeros(2)[2];
    let (ins, _) = sparse(&[(1, sub(1)), (2, sub(2)), (3, empty)], 30, 2);
    w.insert_siblings = ins[2].clone();
    w
}
