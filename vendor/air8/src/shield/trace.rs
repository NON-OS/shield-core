// NONOS Operating System (AGPL-3.0-or-later)

//! The transfer's trace: both lanes run block by block, each block's input
//! formed as its rule says, its witness lanes and bit set on the load row
//! before it, the registers on every row, the range check's segments.

use super::hash::{id_of, Digest, CM, NF, NF_DUMMY, NK as TAG_NK, PK as TAG_PK};
use super::layout::*;
use super::witness::Witness;
use crate::p2;
use alloc::vec;
use alloc::vec::Vec;
use stark8::Fp;

pub(super) type State = [Fp; 8];

pub(super) struct T(pub(super) Vec<Vec<Fp>>);

impl T {
    pub(super) fn set(&mut self, col: usize, row: usize, v: Fp) {
        self.0[col][row] = v;
    }
    /// Run block c on `lane` from `input`; its output.
    pub(super) fn block(&mut self, lane: usize, c: usize, input: State) -> State {
        let mut s = input;
        for r in 0..BLOCK {
            for (i, &x) in s.iter().enumerate() {
                self.set(LANE[lane] + i, input_row(c) + r, x);
            }
            if r < p2::OUT {
                s = p2::step(&s, r);
            }
        }
        s
    }
    /// The witness lanes (and bit) a block's rule reads, on its load row.
    pub(super) fn wit(&mut self, lane: usize, c: usize, w: &[Fp], bit: Option<bool>) {
        let row = if c == 0 { 0 } else { input_row(c) - 1 };
        w.iter()
            .enumerate()
            .for_each(|(i, &x)| self.set(W[lane] + i, row, x));
        if let Some(b) = bit {
            self.set(BIT[lane], row, Fp::new(b as u64));
        }
    }
}

pub(super) fn st(lo: [Fp; 4], hi: [Fp; 4]) -> State {
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]]
}

pub(super) fn head(tag: u64, len: u64) -> [Fp; 4] {
    [Fp::ZERO, Fp::ZERO, Fp::new(tag), Fp::new(len)]
}

pub(super) fn lo(s: &State) -> Digest {
    [s[0], s[1], s[2], s[3]]
}

pub(super) fn hi(s: &State) -> [Fp; 4] {
    [s[4], s[5], s[6], s[7]]
}

/// A level's input: (node ‖ sibling), swapped when the bit is set.
pub(super) fn level(node: Digest, sib: Digest, bit: bool) -> State {
    if bit {
        st(sib, node)
    } else {
        st(node, sib)
    }
}

/// The trace for `w`; the registers, accumulators and range columns too.
pub fn trace(w: &Witness) -> Vec<Vec<Fp>> {
    let n = 1usize << LOG_ROWS;
    let mut t = T(vec![vec![Fp::ZERO; n]; COLUMNS]);
    let mut acc_rows: [Vec<(usize, Fp, Fp)>; 2] = [Vec::new(), Vec::new()];
    for (lane, rows) in acc_rows.iter_mut().enumerate() {
        let x = &w.inputs[lane];
        t.wit(lane, NK_BLOCK, &w.sk, None);
        let mut s = t.block(lane, NK_BLOCK, st(w.sk, head(TAG_NK, 4)));
        s = t.block(lane, PK_BLOCK, st(lo(&s), head(TAG_PK, 4)));
        s = t.block(lane, CM_BLOCK, st(lo(&s), head(CM, 10)));
        let id = Fp::new(if lane == 0 { id_of(&w.asset) } else { 0 });
        t.wit(lane, CM_BLOCK + 1, &x.rho[..2], None);
        s = t.block(
            lane,
            CM_BLOCK + 1,
            st([Fp::new(x.v), id, x.rho[0], x.rho[1]], hi(&s)),
        );
        t.wit(lane, CM_BLOCK + 2, &x.rho[2..], None);
        let tail = [x.rho[2], x.rho[3], Fp::ZERO, Fp::ZERO];
        s = t.block(lane, CM_BLOCK + 2, st(tail, hi(&s)));
        let (mut acc, mut wt) = (Fp::ZERO, Fp::ONE);
        for l in 0..DEPTH {
            let (c, b) = (PATH_BLOCK + l, x.pos >> l & 1 == 1);
            t.wit(lane, c, &x.siblings[l], Some(b));
            (acc, wt) = (acc + if b { wt } else { Fp::ZERO }, wt + wt);
            rows.push((input_row(c), acc, wt));
            s = t.block(lane, c, level(lo(&s), x.siblings[l], b));
        }
        let d = x.dummy;
        let first = if d { x.seed } else { w.nk() };
        t.wit(lane, NF_BLOCK, &x.seed, None);
        let tag = if d { NF_DUMMY } else { NF };
        s = t.block(lane, NF_BLOCK, st(first, head(tag, 9)));
        let cmi = if d { [Fp::ZERO; 4] } else { w.cm_in(lane) };
        s = t.block(lane, NF_BLOCK + 1, st(cmi, hi(&s)));
        let pos = Fp::new(if d { 0 } else { x.pos });
        t.block(
            lane,
            NF_BLOCK + 2,
            st([pos, Fp::ZERO, Fp::ZERO, Fp::ZERO], hi(&s)),
        );
    }
    super::fill::rest(&mut t, w, &mut acc_rows);
    t.0
}
