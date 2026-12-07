// NONOS Operating System (AGPL-3.0-or-later)

//! The trace after the spends: the outputs' commitments, the subtree, the
//! insert, every unused block (a permutation of zero, so each lane's step
//! holds everywhere), the registers, the accumulators and the range check.

use super::hash::{id_of, Digest, CM};
use super::layout::*;
use super::witness::Witness;
use crate::shield::trace::{head, hi, level, lo, st, State, T};
use alloc::vec::Vec;
use stark8::Fp;

/// Output j's commitment on `lane` from block c.
fn commit(t: &mut T, w: &Witness, lane: usize, c: usize, j: usize) -> State {
    let o = &w.outputs[j];
    let id = Fp::new(if j < 2 { id_of(&w.asset) } else { 0 });
    t.wit(lane, c, &o.pk, None);
    let mut s = t.block(lane, c, st(o.pk, head(CM, 10)));
    t.wit(lane, c + 1, &o.rho[..2], None);
    s = t.block(
        lane,
        c + 1,
        st([Fp::new(o.v), id, o.rho[0], o.rho[1]], hi(&s)),
    );
    t.wit(lane, c + 2, &o.rho[2..], None);
    t.block(
        lane,
        c + 2,
        st([o.rho[2], o.rho[3], Fp::ZERO, Fp::ZERO], hi(&s)),
    )
}

pub(super) fn rest(t: &mut T, w: &Witness, acc: &mut [Vec<(usize, Fp, Fp)>; 2]) {
    let mut used = [[false; 1 << (LOG_ROWS - 5)]; 2];
    for u in used.iter_mut() {
        u[..SPEND].fill(true);
    }
    commit(t, w, 0, OUT_BLOCKS[0], 0);
    commit(t, w, 0, OUT_BLOCKS[1], 1);
    commit(t, w, 1, OUT_BLOCKS[2], 2);
    (SPEND..SPEND + 6).for_each(|c| used[0][c] = true);
    (SPEND..SPEND + 3).for_each(|c| used[1][c] = true);
    let z: Digest = [Fp::ZERO; 4];
    let a = t.block(0, SUB_BLOCK, st(w.cm_out(0), w.cm_out(1)));
    let b = t.block(1, SUB_BLOCK, st(w.cm_out(2), z));
    let mut nb = t.block(1, TOP_BLOCK, st(lo(&a), lo(&b)));
    used[0][SUB_BLOCK] = true;
    used[1][SUB_BLOCK] = true;
    used[1][TOP_BLOCK] = true;
    let mut na = stark8::poseidon2::zeros(2)[2];
    let (mut ac, mut wt) = (Fp::ZERO, Fp::ONE);
    for l in 0..INSERT_DEPTH {
        let (c, bit) = (INSERT_BLOCK + l, w.n >> l & 1 == 1);
        let sib = w.insert_siblings[l];
        t.wit(0, c, &sib, Some(bit));
        (ac, wt) = (ac + if bit { wt } else { Fp::ZERO }, wt + wt);
        acc[0].push((input_row(c), ac, wt));
        na = lo(&t.block(0, c, level(na, sib, bit)));
        nb = t.block(1, c, level(lo(&nb), sib, bit));
        used[0][c] = true;
        used[1][c] = true;
    }
    for (lane, u) in used.iter().enumerate() {
        for (c, &done) in u.iter().enumerate() {
            if !done {
                t.block(lane, c, [Fp::ZERO; 8]);
            }
        }
    }
    registers(t, w, acc);
}

/// Registers on every row, accumulators held between load rows, and each
/// value's 61 bits, highest first, in its segment.
fn registers(t: &mut T, w: &Witness, acc: &[Vec<(usize, Fp, Fp)>; 2]) {
    let n = 1usize << LOG_ROWS;
    let nk = w.nk();
    let vals = [
        w.inputs[0].v,
        w.inputs[1].v,
        w.outputs[0].v,
        w.outputs[1].v,
        w.outputs[2].v,
    ];
    let digests = [(NK, nk), (CMI[0], w.cm_in(0)), (CMI[1], w.cm_in(1))];
    for row in 0..n {
        for (col, d) in digests {
            d.iter()
                .enumerate()
                .for_each(|(i, &x)| t.set(col + i, row, x));
        }
        for (j, &v) in vals.iter().enumerate() {
            t.set(V + j, row, Fp::new(v));
        }
        for (&col, x) in DUMMY.iter().zip(&w.inputs) {
            t.set(col, row, Fp::new(x.dummy as u64));
        }
    }
    for (lane, recs) in acc.iter().enumerate() {
        for (k, &(from, a, wt)) in recs.iter().enumerate() {
            let to = recs.get(k + 1).map_or(n, |r| r.0);
            for row in from..to {
                t.set(ACC[lane], row, a);
                t.set(WT[lane], row, wt);
            }
        }
    }
    for (j, &v) in vals.iter().enumerate() {
        let mut racc = Fp::ZERO;
        for k in 3..64 {
            let bit = Fp::new(v >> (63 - k) & 1);
            racc = racc + racc + bit;
            t.set(RBIT, 64 * j + k, bit);
            t.set(RACC, 64 * j + k, racc);
        }
    }
}
