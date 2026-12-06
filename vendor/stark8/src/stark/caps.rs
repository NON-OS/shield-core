// NONOS Operating System (AGPL-3.0-or-later)

//! The format 8 parameter set and the caps on an AIR it admits, as in
//! `spec/format8/params.txt`. The soundness statement covers every AIR within
//! the caps at once, so a verifier refuses an AIR beyond them rather than
//! check a proof the statement says nothing about.

use super::Params;
use crate::air::Air;

/// Rate 2^-3, 54 queries, every grind 20 bits, a final layer of degree below 8.
pub const FORMAT8: Params = Params {
    log_blowup: 3,
    queries: 54,
    query_grind: 20,
    commit_grind: 20,
    deep_grind: 20,
    final_log: 3,
    log_arity: 1,
};

/// The largest trace: 2^19 rows.
pub const MAX_LOG_ROWS: u32 = 19;
/// The largest commitment and FRI domain: 2^22 points.
pub const MAX_LOG_DOMAIN: u32 = 22;
/// The highest constraint degree.
pub const MAX_DEGREE: usize = 16;
/// Transition constraints, row constraints and boundaries together: the
/// powers of α.
pub const MAX_CONSTRAINTS: usize = 1024;

/// Rows over every row set together: what the verifier's `Z_S(z)` costs, one
/// multiplication a row.
pub const MAX_ROW_SET_ROWS: usize = 4096;

/// Whether `air` under `p` is within the caps.
pub fn admits<A: Air>(air: &A, p: &Params) -> bool {
    air.log_rows() >= 1
        && air.log_rows() <= MAX_LOG_ROWS
        && air.log_rows() + p.log_blowup <= MAX_LOG_DOMAIN
        && (1..=MAX_DEGREE).contains(&air.max_degree())
        && air.constraints() + air.row_constraints().len() + air.boundaries().len()
            <= MAX_CONSTRAINTS
        && air.row_sets().iter().map(|s| s.len()).sum::<usize>() <= MAX_ROW_SET_ROWS
}
