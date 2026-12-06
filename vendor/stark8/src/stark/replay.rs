// NONOS Operating System (AGPL-3.0-or-later)

//! The query positions a proof's transcript draws, from the parts sent before
//! the openings. A compact encoding needs them to know which leaves it holds;
//! the verifier draws the same positions again and checks everything, so a
//! replay that disagreed with it could only make an honest proof fail.
//!
//! The same walk records every challenge drawn (`checkpoints`): the known
//! answers a second verifier is held to, draw by draw.

use super::{draw_z, start, Params, Proof};
use crate::air::Air;
use crate::fp3::Fp3;
use crate::hash::{Challenger, Hash};
use alloc::string::String;
use alloc::vec::Vec;

/// Layer 0's query positions of `proof` for `air` under `p`; None when the
/// claims at z, the FRI roots or the last layer have the wrong counts.
pub fn positions<H: Hash, A: Air>(air: &A, proof: &Proof, p: &Params) -> Option<Vec<usize>> {
    walk::<H, A>(air, proof, p, &mut |_, _| {})
}

/// Every challenge the transcript draws, in order, as `name c0 c1 c2` lines
/// (an index as one number): the known answers a second verifier replays.
pub fn checkpoints<H: Hash, A: Air>(air: &A, proof: &Proof, p: &Params) -> Option<String> {
    use core::fmt::Write;
    let mut s = String::new();
    let mut rec = |name: &str, v: &[u64]| {
        let _ = write!(s, "{name}");
        v.iter().for_each(|x| {
            let _ = write!(s, " {x}");
        });
        s.push('\n');
    };
    walk::<H, A>(air, proof, p, &mut rec)?;
    Some(s)
}

fn words(x: Fp3) -> [u64; 3] {
    x.c.map(|c| c.value())
}

fn walk<H: Hash, A: Air>(
    air: &A,
    proof: &Proof,
    p: &Params,
    rec: &mut dyn FnMut(&str, &[u64]),
) -> Option<Vec<usize>> {
    let d = super::domains_of(air, p)?;
    let f = p.fri(&d);
    let folds = f.folds() as usize;
    let shape = proof.trace_z.len() == air.width()
        && proof.trace_gz.len() == air.width()
        && proof.comp_z.len() == d.chunks
        && proof.fri.roots.len() == folds
        && proof.fri.commit_nonces.len() == folds
        && proof.fri.last.len() == 1 << f.last_log_degree();
    if !shape {
        return None;
    }
    let mut t: H::Challenger = start(air, p);
    t.absorb_digest(&proof.trace_root);
    rec("alpha", &words(t.draw_fp3()));
    t.absorb_digest(&proof.comp_root);
    rec("z", &words(draw_z(&mut t, &d)));
    t.absorb_fp3(&proof.trace_z);
    t.absorb_fp3(&proof.trace_gz);
    t.absorb_fp3(&proof.comp_z);
    t.check_grind(proof.deep_nonce, p.deep_grind);
    for _ in 1..super::deep::count(air.width(), d.chunks) {
        rec("gamma", &words(t.draw_fp3()));
    }
    rec("delta", &words(t.draw_fp3()));
    for (root, &nonce) in proof.fri.roots.iter().zip(&proof.fri.commit_nonces) {
        t.absorb_digest(root);
        t.check_grind(nonce, p.commit_grind);
        rec("beta", &words(t.draw_fp3()));
    }
    t.absorb_fp3(&proof.fri.last);
    t.check_grind(proof.fri.query_nonce, p.query_grind);
    let pos: Vec<usize> = (0..p.queries).map(|_| t.draw_index(f.log_n)).collect();
    pos.iter().for_each(|&i| rec("position", &[i as u64]));
    Some(pos)
}
