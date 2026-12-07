// NONOS Operating System (AGPL-3.0-or-later)
//! The v3 transfer tests' witness: two notes of a sparse tree at positions 5
//! and 9, three outputs, the insert at subtree 3.

use air8::shield_v3::hash::{node, Digest};
use air8::shield_v3::witness::{sparse, Input, Output, Witness};
use stark8::Fp;

pub fn d(a: [u64; 4]) -> Digest {
    a.map(Fp::new)
}

/// Two notes at positions 5 and 9, the insert at subtree 3.
pub fn witness() -> Witness {
    let nox = [7u64, 8, 9, 10, 11].map(Fp::new);
    let mut w = Witness {
        sk: d([1, 2, 3, 4]),
        asset: nox,
        inputs: [5u64, 9].map(|pos| Input {
            dummy: false,
            v: 0,
            rho: d([pos, 1, 2, 3]),
            pos,
            siblings: vec![],
            seed: d([0; 4]),
        }),
        outputs: [
            Output {
                pk: d([21, 22, 23, 24]),
                v: 200,
                rho: d([31, 32, 33, 34]),
            },
            Output {
                pk: d([41, 42, 43, 44]),
                v: 300,
                rho: d([51, 52, 53, 54]),
            },
            Output {
                pk: d([61, 62, 63, 64]),
                v: 285,
                rho: d([71, 72, 73, 74]),
            },
        ],
        n: 3,
        insert_siblings: vec![],
        bound: vec![(0, 11155111), (58, 0xdead_beef)],
        fee: 10,
        tip: 5,
        amount_in: 0,
        amount_out: 0,
    };
    w.inputs[0].v = 500;
    w.inputs[1].v = 300;
    let leaves = [(5u64, w.cm_in(0)), (9, w.cm_in(1))];
    let (paths, root) = sparse(&leaves, 32, 0);
    w.inputs[0].siblings = paths[0].clone();
    w.inputs[1].siblings = paths[1].clone();
    let z = [Fp::ZERO; 4];
    let sub = |g: u64| {
        let leaf = |i: u64| leaves.iter().find(|l| l.0 == i).map_or(z, |l| l.1);
        node(
            &node(&leaf(4 * g), &leaf(4 * g + 1)),
            &node(&leaf(4 * g + 2), &leaf(4 * g + 3)),
        )
    };
    let (ins, top) = sparse(
        &[
            (1, sub(1)),
            (2, sub(2)),
            (3, stark8::poseidon2::zeros(2)[2]),
        ],
        30,
        2,
    );
    assert_eq!(top, root, "the level-2 tree is the tree");
    w.insert_siblings = ins[2].clone();
    w
}
