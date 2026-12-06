// NONOS Operating System (AGPL-3.0-or-later)

//! The transfer AIR's columns, its block schedule and the public words.
//!
//! Two Poseidon2 lanes run side by side, A and B, one permutation each per
//! 32-row block. Each spends one input (nk, pk, cm, a 32-level path, nf);
//! then A commits outputs 0 and 1 and B output 2; then they build the
//! inserted subtree and walk the insert together, A from the empty slot to
//! R_old and B from the subtree root to R′, on the same siblings and bits.

/// Rows: 2^12, 128 blocks, of which `BLOCKS` are used.
pub const LOG_ROWS: u32 = 12;
pub const BLOCK: usize = 32;

/// Lane A's and lane B's state, eight columns each.
pub const LANE: [usize; 2] = [0, 8];
/// Each lane's witness lanes (a sibling or a chunk), read on a load row.
pub const W: [usize; 2] = [16, 20];
/// Each lane's direction bit, read on a load row.
pub const BIT: [usize; 2] = [24, 25];
/// Each lane's position accumulator and the power of two it adds next.
pub const ACC: [usize; 2] = [26, 28];
pub const WT: [usize; 2] = [27, 29];

/// Registers: columns equal on every row.
pub const NK: usize = 30;
/// Each input's commitment.
pub const CMI: [usize; 2] = [34, 38];
/// Values: input 0, input 1, outputs 0, 1 and 2.
pub const V: usize = 42;
pub const VALUES: usize = 5;
/// Each input's dummy flag.
pub const DUMMY: [usize; 2] = [47, 48];
/// The range check: a bit and its accumulator, one 64-row segment a value,
/// the first three bits zero so every value is below 2^61.
pub const RBIT: usize = 49;
pub const RACC: usize = 50;
pub const COLUMNS: usize = 51;
/// Every value, fee, tip and public amount is below this, so six of them
/// sum below p and conservation in the field is conservation in the
/// integers.
pub const VALUE_LIMIT: u64 = 1 << 61;

pub const REGISTERS: [usize; 19] = [
    NK,
    NK + 1,
    NK + 2,
    NK + 3,
    CMI[0],
    CMI[0] + 1,
    CMI[0] + 2,
    CMI[0] + 3,
    CMI[1],
    CMI[1] + 1,
    CMI[1] + 2,
    CMI[1] + 3,
    V,
    V + 1,
    V + 2,
    V + 3,
    V + 4,
    DUMMY[0],
    DUMMY[1],
];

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

/// The input row of block c, and the row its output is on.
pub fn input_row(c: usize) -> usize {
    BLOCK * c
}

pub fn output_row(c: usize) -> usize {
    BLOCK * c + BLOCK - 1
}
