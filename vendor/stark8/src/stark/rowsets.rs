// NONOS Operating System (AGPL-3.0-or-later)

//! Row constraints: a constraint that holds on a chosen set S of rows is
//! divided by `Z_S(x) = Π_{i ∈ S} (x - g^i)`, so its quotient is a polynomial
//! exactly when it vanishes on S. The verifier computes `Z_S(z)` in |S|
//! multiplications. An AIR with none proves and verifies as before, and its
//! transcript is unchanged.

use super::domain::Domains;
use crate::air::Air;
use crate::field::Field;
use crate::fp::Fp;
use crate::merkle::Digest;

/// `Z_S(x)` for the rows `set` of a trace with generator g.
pub fn vanishing<F: Field>(set: &[usize], g: Fp, x: F) -> F {
    set.iter()
        .fold(F::ONE, |acc, &i| acc * (x - F::from(g.pow(i as u64))))
}

/// Whether `air`'s row constraints are well formed on `d`: every set
/// non-empty, its rows distinct and each with a real successor, and every
/// constraint naming a set.
pub fn admitted<A: Air>(air: &A, d: &Domains) -> bool {
    let sets = air.row_sets();
    let last = d.exempt().start;
    let sets_ok = sets.iter().all(|s| {
        let mut v = s.clone();
        v.sort_unstable();
        v.dedup();
        !s.is_empty() && v.len() == s.len() && v.iter().all(|&r| r < last)
    });
    sets_ok && air.row_constraints().iter().all(|&k| k < sets.len())
}

/// One digest of the row sets and of which set each constraint uses, absorbed
/// into the transcript when there is any row constraint.
pub fn digest<A: Air>(air: &A) -> Option<Digest> {
    let cons = air.row_constraints();
    if cons.is_empty() {
        return None;
    }
    let mut k = crate::keccak::Keccak::default();
    let sets = air.row_sets();
    k.update(&(sets.len() as u64).to_be_bytes());
    for s in &sets {
        k.update(&(s.len() as u64).to_be_bytes());
        s.iter().for_each(|&r| k.update(&(r as u64).to_be_bytes()));
    }
    k.update(&(cons.len() as u64).to_be_bytes());
    cons.iter()
        .for_each(|&c| k.update(&(c as u64).to_be_bytes()));
    Some(k.finalize())
}
