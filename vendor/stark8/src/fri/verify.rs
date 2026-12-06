// NONOS Operating System (AGPL-3.0-or-later)

//! The FRI verifier: replay the transcript, check every grind, path and fold,
//! and the last layer's evaluation.

use super::{fold_leaf, leaf_row, Params, Proof, RADIX};
use crate::fp::Fp;
use crate::fp3::Fp3;
use crate::hash::{Challenger, Hash, Keccak};
use crate::merkle::verify_with as path_ok;
use crate::transcript::Transcript;
use alloc::vec::Vec;

/// Why a FRI proof was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A count or a length differs from the parameter set's.
    Shape,
    /// A grind nonce does not meet its bits.
    Grind,
    /// A leaf is not under its layer's root.
    Path,
    /// A leaf disagrees with the fold of the layer before.
    Fold,
    /// The last fold disagrees with the polynomial sent in the clear.
    Last,
}

/// Verify `proof` for a layer 0 on `shift · <ω>` of size 2^log_n. On success,
/// every query's layer-0 position and leaf, which the caller checks against its
/// own openings.
pub fn verify(
    proof: &Proof,
    shift: Fp,
    p: &Params,
    t: &mut Transcript,
) -> Result<Vec<(usize, [Fp3; RADIX])>, Refusal> {
    verify_with::<Keccak>(proof, shift, p, t)
}

/// `verify` under another commitment and transcript hash.
pub fn verify_with<H: Hash>(
    proof: &Proof,
    shift: Fp,
    p: &Params,
    t: &mut H::Challenger,
) -> Result<Vec<(usize, [Fp3; RADIX])>, Refusal> {
    let folds = p.folds() as usize;
    let shape = proof.roots.len() == folds
        && proof.commit_nonces.len() == folds
        && proof.last.len() == 1 << p.last_log_degree()
        && proof.openings.len() == p.queries
        && proof.openings.iter().all(|o| o.len() == folds);
    if !shape || folds == 0 {
        return Err(Refusal::Shape);
    }
    let mut betas = Vec::with_capacity(folds);
    for (root, &nonce) in proof.roots.iter().zip(&proof.commit_nonces) {
        t.absorb_digest(root);
        if !t.check_grind(nonce, p.commit_grind) {
            return Err(Refusal::Grind);
        }
        betas.push(t.draw_fp3());
    }
    t.absorb_fp3(&proof.last);
    if !t.check_grind(proof.query_nonce, p.query_grind) {
        return Err(Refusal::Grind);
    }
    let mut out = Vec::with_capacity(p.queries);
    for opens in &proof.openings {
        let pos = t.draw_index(p.log_n);
        let (mut idx, mut s, mut log) = (pos, shift, p.log_n);
        let mut expected: Option<Fp3> = None;
        for (l, o) in opens.iter().enumerate() {
            let m = 1usize << (log - super::FOLD_LOG);
            let (i, k) = (idx % m, idx / m);
            let depth = log - super::FOLD_LOG;
            if o.path.len() != crate::merkle::path_len(depth, p.log_arity) {
                return Err(Refusal::Shape);
            }
            if !path_ok(
                &proof.roots[l],
                i,
                H::leaf(&crate::stark::salt::salted(&o.salt, &leaf_row(&o.values))),
                &o.path,
                depth,
                p.log_arity,
                H::node,
            ) {
                return Err(Refusal::Path);
            }
            if expected.is_some_and(|e| e != o.values[k]) {
                return Err(Refusal::Fold);
            }
            let x = s * Fp::root_of_unity(log).pow(i as u64);
            expected = Some(fold_leaf(&o.values, x.inv(), betas[l]));
            (idx, s, log) = (i, s.pow(RADIX as u64), log - super::FOLD_LOG);
        }
        let y = Fp3::from_base(s * Fp::root_of_unity(log).pow(idx as u64));
        let at_y = proof
            .last
            .iter()
            .rev()
            .fold(Fp3::ZERO, |acc, &c| acc * y + c);
        if expected != Some(at_y) {
            return Err(Refusal::Last);
        }
        out.push((pos, opens[0].values));
    }
    Ok(out)
}
