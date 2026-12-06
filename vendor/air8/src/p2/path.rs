// NONOS Operating System (AGPL-3.0-or-later)

//! Membership in a binary Poseidon2 tree: the rows walk a leaf to a root.
//!
//! Columns: the eight lanes (`p2` rows), four sibling lanes and a direction
//! bit. Permutation k compresses level k: its input is (node ‖ sibling), or
//! (sibling ‖ node) when the bit is set; on the load row after it,
//!
//!   lanes 0..4:  next_i = o_i + b (s_i - o_i)
//!   lanes 4..8:  next_i = s_{i-4} + b (o_{i-4} - s_{i-4})
//!
//! with o the output lanes and s, b read on the load row, and b (b - 1) = 0 on
//! every row. The first permutation's input and the root the last one
//! outputs are boundaries the circuit sets.

use super::{constraints as rows, LOAD};
use stark8::field::Field;

pub const SIB: usize = 8;
pub const BIT: usize = 12;
/// The columns this gadget uses, from column 0.
pub const COLUMNS: usize = 13;
/// The constraints it writes.
pub const CONSTRAINTS: usize = 17;

/// The gadget's constraints between `cur` and `next`.
pub fn constraints<F: Field>(cur: &[F], next: &[F], per: &[F], out: &mut [F]) {
    rows(cur, next, per, &mut out[..8]);
    let (load, b) = (per[LOAD], cur[BIT]);
    for i in 0..4 {
        let (o, s) = (cur[i], cur[SIB + i]);
        out[8 + i] = load * (next[i] - o - b * (s - o));
        out[12 + i] = load * (next[4 + i] - s - b * (o - s));
    }
    out[16] = b * (b - F::ONE);
}
