// NONOS Operating System (AGPL-3.0-or-later)

//! An algebraic intermediate representation over a two-row window.
//!
//! Transition constraints hold on every pair of consecutive rows (the last row
//! has no successor and is exempt); row constraints hold on the pairs at a
//! chosen set of rows, so a circuit with an irregular schedule states each
//! step's rule where it applies; boundary constraints pin one cell to a
//! value. The prover never sees the constraints' shape beyond `max_degree`:
//! it is the degree, in the trace columns, of the highest constraint, and it
//! sets how many chunks the composition is split into.

use crate::field::Field;
use crate::fp::Fp;
use alloc::vec::Vec;

/// A cell pinned to a value: column, row, value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boundary {
    pub column: usize,
    pub row: usize,
    pub value: Fp,
}

pub trait Air: Sync {
    /// The number of trace columns.
    fn width(&self) -> usize;
    /// log2 of the number of rows.
    fn log_rows(&self) -> u32;
    /// The highest constraint degree, at least one.
    fn max_degree(&self) -> usize;
    /// The number of transition constraints `eval` writes.
    fn constraints(&self) -> usize;
    /// Write every transition constraint's value on the window (`cur`, `next`),
    /// with the periodic columns' values at `cur`'s row.
    fn eval<F: Field>(&self, cur: &[F], next: &[F], periodic: &[F], out: &mut [F]);
    /// Columns fixed by the AIR that repeat with a power-of-two period
    /// dividing the row count: round constants, selectors. None by default.
    fn periodic(&self) -> Vec<Vec<Fp>> {
        Vec::new()
    }
    /// Row sets for constraints that hold on chosen rows only: each a list
    /// of rows whose successor is a real row. None by default.
    fn row_sets(&self) -> Vec<Vec<usize>> {
        Vec::new()
    }
    /// For each row constraint `eval_rows` writes, the index of its set in
    /// `row_sets`. A row constraint's degree is at most `max_degree - 1`.
    fn row_constraints(&self) -> Vec<usize> {
        Vec::new()
    }
    /// Write every row constraint's value on the window, as `eval` does; each
    /// must vanish on its set's rows and nowhere else is asked of it.
    fn eval_rows<F: Field>(&self, _cur: &[F], _next: &[F], _periodic: &[F], _out: &mut [F]) {}
    /// The boundary constraints, which carry the statement's public inputs.
    fn boundaries(&self) -> Vec<Boundary>;
    /// The bytes that bind a proof to this statement: the AIR's identity and
    /// its public inputs, absorbed before anything else.
    fn statement(&self) -> Vec<u8>;
}
