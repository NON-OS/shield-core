// NONOS Operating System (AGPL-3.0-or-later)

//! Poseidon2 (stark8::poseidon2) as AIR rows: one permutation every 32 rows.
//!
//! Row 32c + r holds the state before step r of permutation c:
//!
//! | r | step |
//! |---|---|
//! | 0 | the initial external linear layer |
//! | 1 to 4 | external rounds 0 to 3 |
//! | 5 to 26 | internal rounds 0 to 21 |
//! | 27 to 30 | terminal external rounds 0 to 3 |
//! | 31 | the output; the circuit decides the next input (`LOAD`) |
//!
//! Periodic columns (period 32): eight round constants, and the selectors
//! LIN (r = 0), EXT (r in 1..5 or 27..31), INT (r in 5..27) and LOAD
//! (r = 31). The transition is next (1 - LOAD) = LIN L(cur) + EXT E(cur) +
//! INT I(cur): off on a load row, degree eight (a selector times x^7).

pub mod path;
pub mod rows;

pub use rows::{constraints, periodic, step, PERIODIC};

/// The step selectors' indices among the periodic columns, after the eight
/// round constants.
pub const LIN: usize = 8;
pub const EXT: usize = 9;
pub const INT: usize = 10;
pub const LOAD: usize = 11;
/// The row of a permutation's output.
pub const OUT: usize = 31;
pub const PERIOD: usize = 32;
