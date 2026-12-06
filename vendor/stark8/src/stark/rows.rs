// NONOS Operating System (AGPL-3.0-or-later)

//! Columns held as coefficients, committed and opened row by row.
//!
//! A committed matrix is a set of base-field polynomials of degree below n.
//! Committing extends them one coset of L at a time, n points per pass, and
//! hashes each row into its leaf: the full extension is never resident. An
//! opening re-evaluates the row at its point by Horner's rule.

use super::domain::{Domains, SHIFT};
use super::salt::{salted, Salts};
use crate::fp::Fp;
use crate::merkle::Tree;
use crate::ntt::coset_evals;
use alloc::vec;
use alloc::vec::Vec;

/// Evaluate every column at x.
pub fn row_at(cols: &[Vec<Fp>], x: Fp) -> Vec<Fp> {
    cols.iter()
        .map(|c| c.iter().rev().fold(Fp::ZERO, |acc, &a| acc * x + a))
        .collect()
}

/// The tree over L whose leaf i hashes every column's value at L's i-th point.
/// Coset j of L is `s ω_L^j <ω_n>`, the points `j + 2^b k`.
pub fn commit<H: crate::hash::Hash>(
    cols: &[Vec<Fp>],
    d: &Domains,
    log_arity: u32,
    salts: &Salts,
    tree: u8,
) -> Tree {
    let (n, b) = (d.n(), 1usize << d.log_blowup);
    let w_l = Fp::root_of_unity(d.log_l());
    // Each coset's leaves on its own, in parallel (`crate::par`).
    let cosets = crate::par::map(b, |j| {
        let shift = SHIFT * w_l.pow(j as u64);
        let evals: Vec<Vec<Fp>> = cols.iter().map(|c| coset_evals(c, shift, n)).collect();
        let mut row = vec![Fp::ZERO; cols.len()];
        (0..n)
            .map(|k| {
                for (r, e) in row.iter_mut().zip(&evals) {
                    *r = e[k];
                }
                H::leaf(&salted(&salts.salt(tree, j + b * k), &row))
            })
            .collect::<Vec<_>>()
    });
    let mut leaves = vec![[0u8; 32]; n * b];
    for (j, c) in cosets.into_iter().enumerate() {
        for (k, leaf) in c.into_iter().enumerate() {
            leaves[j + b * k] = leaf;
        }
    }
    Tree::new_with(leaves, log_arity, H::node)
}

/// One opened row: the values and the path, at a query's position in L.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowOpening {
    /// The leaf's salt, opened with it.
    pub salt: [Fp; 2],
    pub values: Vec<Fp>,
    pub path: Vec<crate::merkle::Digest>,
}

pub fn open(
    cols: &[Vec<Fp>],
    tree: &Tree,
    d: &Domains,
    i: usize,
    salts: &Salts,
    id: u8,
) -> RowOpening {
    RowOpening {
        salt: salts.salt(id, i),
        values: row_at(cols, d.l_point(i)),
        path: tree.path(i),
    }
}
