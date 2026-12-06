// NONOS Operating System (AGPL-3.0-or-later)

//! The FRI prover: commit, grind, draw β, fold; then the last layer's
//! coefficients, the query grind and the openings.

use super::{fold_leaf, leaf_row, Opening, Params, Proof, RADIX};
use crate::fp::Fp;
use crate::fp3::Fp3;
use crate::hash::{Challenger, Hash, Keccak};
use crate::merkle::Tree;
use crate::ntt::intt;
use crate::stark::salt::{salted, Salts, FRI};
use crate::transcript::Transcript;
use alloc::vec::Vec;

/// The eight values of leaf i of a layer of size 8m.
pub(super) fn gather(layer: &[Fp3], i: usize) -> [Fp3; RADIX] {
    let m = layer.len() / RADIX;
    core::array::from_fn(|k| layer[i + k * m])
}

/// Coefficients of the polynomial taking `evals` on `s · <ω>`.
fn interpolate(evals: &[Fp3], s: Fp) -> Vec<Fp3> {
    let mut cols: [Vec<Fp>; 3] = core::array::from_fn(|c| evals.iter().map(|v| v.c[c]).collect());
    for col in cols.iter_mut() {
        intt(col);
    }
    let (s_inv, mut p) = (s.inv(), Fp::ONE);
    (0..evals.len())
        .map(|i| {
            let v = Fp3::new(cols[0][i], cols[1][i], cols[2][i]).scale(p);
            p = p * s_inv;
            v
        })
        .collect()
}

/// Prove that `evals`, on `shift · <ω>` of size 2^log_n, is close to a
/// polynomial of degree below N / 2^rate_bits. Returns the proof and the
/// query positions in layer 0, which the caller opens its own trees at.
pub fn prove(evals: Vec<Fp3>, shift: Fp, p: &Params, t: &mut Transcript) -> (Proof, Vec<usize>) {
    prove_with::<Keccak>(evals, shift, p, t, &Salts::new(b"fri test"))
}

/// `prove` under another commitment and transcript hash.
pub fn prove_with<H: Hash>(
    evals: Vec<Fp3>,
    shift: Fp,
    p: &Params,
    t: &mut H::Challenger,
    salts: &Salts,
) -> (Proof, Vec<usize>) {
    assert_eq!(evals.len(), 1 << p.log_n, "layer 0 has 2^log_n values");
    let (mut layers, mut trees) = (Vec::new(), Vec::new());
    let (mut roots, mut commit_nonces) = (Vec::new(), Vec::new());
    let (mut layer, mut s) = (evals, shift);
    for l in 0..p.folds() {
        let m = layer.len() / RADIX;
        let id = FRI + l as u8;
        let tree = Tree::new_with(
            (0..m)
                .map(|i| H::leaf(&salted(&salts.salt(id, i), &leaf_row(&gather(&layer, i)))))
                .collect(),
            p.log_arity,
            H::node,
        );
        t.absorb_digest(&tree.root());
        roots.push(tree.root());
        commit_nonces.push(t.grind(p.commit_grind));
        let beta = t.draw_fp3();
        let w_inv = Fp::root_of_unity(layer.len().trailing_zeros()).inv();
        let mut x_inv = s.inv();
        let next = (0..m)
            .map(|i| {
                let v = fold_leaf(&gather(&layer, i), x_inv, beta);
                x_inv = x_inv * w_inv;
                v
            })
            .collect();
        layers.push(core::mem::replace(&mut layer, next));
        trees.push(tree);
        s = s.pow(RADIX as u64);
    }
    let mut last = interpolate(&layer, s);
    last.truncate(1 << p.last_log_degree());
    t.absorb_fp3(&last);
    let query_nonce = t.grind(p.query_grind);
    let positions: Vec<usize> = (0..p.queries).map(|_| t.draw_index(p.log_n)).collect();
    let openings = positions
        .iter()
        .map(|&pos| {
            let mut idx = pos;
            layers
                .iter()
                .zip(&trees)
                .enumerate()
                .map(|(k, (l, tree))| {
                    let i = idx % (l.len() / RADIX);
                    idx = i;
                    Opening {
                        salt: salts.salt(FRI + k as u8, i),
                        values: gather(l, i),
                        path: tree.path(i),
                    }
                })
                .collect()
        })
        .collect();
    (
        Proof {
            roots,
            commit_nonces,
            last,
            query_nonce,
            openings,
        },
        positions,
    )
}
