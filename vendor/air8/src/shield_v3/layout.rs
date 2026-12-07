// NONOS Operating System (AGPL-3.0-or-later)

//! The v3 transfer's block schedule and public words; its columns are
//! `shield::layout`'s.
//!
//! Two Poseidon2 lanes run side by side, A and B, one permutation each per
//! 32-row block. Each spends one input (nk, pk, cm, a 32-level path, nf);
//! then A commits outputs 0 and 1 and B output 2; then they build the
//! inserted subtree and walk the insert together, A from the empty slot to
//! R_old and B from the subtree root to R′, on the same siblings and bits.

pub use crate::shield::layout::{
    input_row, output_row, ACC, BIT, BLOCK, CMI, COLUMNS, DUMMY, LANE, LOG_ROWS, NK, RACC, RBIT,
    REGISTERS, V, VALUES, VALUE_LIMIT, W, WT,
};

/// The schedule, by block. Both lanes spend their input over `SPEND`
/// blocks: nk, pk, the three cm absorptions, 32 levels, nf's three.
pub const NK_BLOCK: usize = 0;
pub const PK_BLOCK: usize = 1;
pub const CM_BLOCK: usize = 2;
pub const PATH_BLOCK: usize = 5;
pub const DEPTH: usize = 32;
pub const NF_BLOCK: usize = PATH_BLOCK + DEPTH;
pub const SPEND: usize = NF_BLOCK + 3;
/// Output commitments: A's outputs 0 and 1, B's output 2.
pub const OUT_BLOCKS: [usize; 3] = [SPEND, SPEND + 3, SPEND];
/// The subtree: A node(cm0, cm1) and B node(cm2, 0) together, then B
/// node(those two).
pub const SUB_BLOCK: usize = SPEND + 6;
pub const TOP_BLOCK: usize = SUB_BLOCK + 1;
/// The insert: 30 levels above the subtree, A and B together.
pub const INSERT_BLOCK: usize = TOP_BLOCK + 1;
pub const INSERT_DEPTH: usize = 30;
pub const BLOCKS: usize = INSERT_BLOCK + INSERT_DEPTH;

/// The 66 public words' offsets (the pool's order).
pub mod public {
    pub const R_OLD: usize = 11;
    pub const R_MEM: usize = 15;
    pub const R_NEW: usize = 19;
    pub const N: usize = 23;
    pub const NF: [usize; 2] = [24, 28];
    pub const CM: [usize; 3] = [32, 36, 40];
    pub const FEE: usize = 44;
    pub const TIP: usize = 45;
    pub const AMOUNT_IN: usize = 46;
    pub const AMOUNT_OUT: usize = 47;
    pub const ASSET: usize = 48;
    pub const WORDS: usize = 66;
}
