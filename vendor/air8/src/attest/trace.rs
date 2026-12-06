// NONOS Operating System (AGPL-3.0-or-later)

//! The witness trace: the leaf's compression, one per level, then padding
//! compressions with a zero sibling and bit until the last row.

use super::air::{BIT, COLUMNS, SIB};
use super::{Statement, Witness, LEAF_DOMAIN, LOG_ROWS};
use crate::poseidon::{Params, RATE, ROUNDS, WIDTH};
use alloc::vec;
use alloc::vec::Vec;
use stark8::Fp;

/// The columns, or None when the witness does not walk the leaf to the root.
// The trace is column-major and built row by row: the row index addresses
// thirteen columns at once, which an iterator over one of them would hide.
#[allow(clippy::needless_range_loop)]
pub fn trace(st: &Statement, w: &Witness, p: &Params) -> Option<Vec<Vec<Fp>>> {
    if !st.holds(w, p) {
        return None;
    }
    let n = 1usize << LOG_ROWS;
    let mut cols = vec![vec![Fp::ZERO; n]; COLUMNS];
    let d = st.digest;
    let mut s = [
        Fp::new(LEAF_DOMAIN),
        d[0],
        d[1],
        d[2],
        d[3],
        Fp::new(st.kind),
        Fp::ZERO,
        Fp::ZERO,
    ];
    for row in 0..n {
        let (c, r) = (row / ROUNDS, row % ROUNDS);
        let (sib, bit) = match (r == ROUNDS - 1, c) {
            (true, c) if c < w.siblings.len() => (w.siblings[c], w.right[c]),
            _ => ([Fp::ZERO; RATE], false),
        };
        for (i, v) in s.iter().enumerate() {
            cols[i][row] = *v;
        }
        for (i, v) in sib.iter().enumerate() {
            cols[SIB + i][row] = *v;
        }
        cols[BIT][row] = if bit { Fp::ONE } else { Fp::ZERO };
        let y = p.round(&s, &p.rc[r]);
        s = if r < ROUNDS - 1 {
            y
        } else {
            let o: [Fp; RATE] = core::array::from_fn(|i| y[i]);
            let (l, rt) = if bit { (sib, o) } else { (o, sib) };
            core::array::from_fn(|i| if i < RATE { l[i] } else { rt[i - RATE] })
        };
        debug_assert_eq!(s.len(), WIDTH);
    }
    Some(cols)
}
