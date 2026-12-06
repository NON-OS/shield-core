// NONOS Operating System (AGPL-3.0-or-later)

//! The compact encoding, version 2, for binary trees: the same head, then per
//! tree (trace, composition, each FRI layer) every distinct opened leaf once,
//! ascending by index (its salt, then its values), and the tree's multiproof.
//!
//! The positions come from replaying the head's transcript (`stark::replay`),
//! so a reader knows every count before it reads. Decoding rebuilds the full
//! per-query proof, which `stark::verify` then checks unchanged: the compact
//! form changes the bytes and nothing the verifier decides on.

use super::decode::{head as read_head, R};
use super::encode::head;
use super::Shape;
use crate::air::Air;
use crate::fp::Fp;
use crate::fri::{leaf_row, Opening, RADIX};
use crate::hash::Hash;
use crate::multiproof::{compress, distinct, expand, len};
use crate::stark::replay::positions;
use crate::stark::{rows::RowOpening, salt::salted, Params, Proof};
use alloc::vec::Vec;

pub const COMPACT: u8 = 2;

/// Each tree's opened indices per query, with its depth: trace, composition,
/// then FRI layer by layer.
fn trees(pos: &[usize], s: &Shape) -> Vec<(Vec<usize>, u32)> {
    let mut v = alloc::vec![(pos.to_vec(), s.log_l), (pos.to_vec(), s.log_l)];
    let mut depth = s.log_l;
    for _ in 0..s.folds {
        depth -= 3;
        v.push((pos.iter().map(|&p| p & ((1 << depth) - 1)).collect(), depth));
    }
    v
}

/// Per tree, query k's salt, its leaf's values as base elements, its path.
fn parts(p: &Proof, t: usize, k: usize) -> ([Fp; 2], Vec<Fp>, &Vec<[u8; 32]>) {
    match t {
        0 | 1 => {
            let r = if t == 0 {
                &p.trace_rows[k]
            } else {
                &p.comp_rows[k]
            };
            (r.salt, r.values.clone(), &r.path)
        }
        _ => {
            let o = &p.fri.openings[k][t - 2];
            (o.salt, leaf_row(&o.values).to_vec(), &o.path)
        }
    }
}

/// `proof` for `air` under `p` in the compact encoding; None off binary trees
/// or with the wrong counts.
pub fn encode_compact<H: Hash, A: Air>(air: &A, p: &Params, proof: &Proof) -> Option<Vec<u8>> {
    let s = Shape::of(air, p).filter(|s| s.log_arity == 1)?;
    let pos = positions::<H, A>(air, proof, p)?;
    let mut w = head(proof, COMPACT, H::DIGEST_BYTES);
    for (t, (idx, depth)) in trees(&pos, &s).into_iter().enumerate() {
        let d = distinct(&idx);
        let first = |i: usize| idx.iter().position(|&j| j == i).unwrap_or(0);
        let mut paths = Vec::with_capacity(d.len());
        for &i in &d {
            let (salt, values, path) = parts(proof, t, first(i));
            salt.iter().chain(&values).for_each(|&v| w.fp(v));
            paths.push(path.clone());
        }
        w.digests(&compress(&d, &paths, depth));
    }
    Some(w.0)
}

/// The full proof the compact `bytes` encode for `air` under `p`, if they are
/// exactly such an encoding.
pub fn decode_compact<H: Hash, A: Air>(bytes: &[u8], air: &A, p: &Params) -> Option<Proof> {
    let s = Shape::of(air, p).filter(|s| s.log_arity == 1 && s.log_l >= 3 * s.folds as u32 + 3)?;
    let mut r = R(bytes, H::DIGEST_BYTES);
    let mut proof = read_head(&mut r, &s, COMPACT)?;
    let pos = positions::<H, A>(air, &proof, p)?;
    let widths = [s.width, 3 * s.chunks + 3];
    let mut per_tree = Vec::new();
    for (t, (idx, depth)) in trees(&pos, &s).into_iter().enumerate() {
        let d = distinct(&idx);
        let width = if t < 2 { widths[t] } else { 3 * RADIX };
        let mut opened = Vec::with_capacity(d.len());
        for &i in &d {
            let (salt, values) = (r.salt()?, r.fps(width)?);
            opened.push((i, H::leaf(&salted(&salt, &values)), salt, values));
        }
        let leaves: Vec<_> = opened.iter().map(|o| (o.0, o.1)).collect();
        let m = r.digests(len(&d, depth))?;
        let paths = expand(&leaves, &m, depth, H::node)?;
        per_tree.push((idx, d, opened, paths));
    }
    if !r.0.is_empty() {
        return None;
    }
    let row = |t: usize, k: usize| {
        let (idx, d, opened, paths) = &per_tree[t];
        let at = d.binary_search(&idx[k]).unwrap_or(0);
        (opened[at].2, opened[at].3.clone(), paths[at].clone())
    };
    for k in 0..s.queries {
        for t in 0..2 {
            let (salt, values, path) = row(t, k);
            let rows = if t == 0 {
                &mut proof.trace_rows
            } else {
                &mut proof.comp_rows
            };
            rows.push(RowOpening { salt, values, path });
        }
        let layers = (2..2 + s.folds)
            .map(|t| {
                let (salt, v, path) = row(t, k);
                let values = core::array::from_fn(|j| {
                    crate::fp3::Fp3::new(v[3 * j], v[3 * j + 1], v[3 * j + 2])
                });
                Opening { salt, values, path }
            })
            .collect();
        proof.fri.openings.push(layers);
    }
    Some(proof)
}
