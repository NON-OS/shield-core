// NONOS Operating System (AGPL-3.0-or-later)

//! The transfer AIR's columns, block schedule and public words: two
//! Poseidon2 lanes, their witness lanes, bits and accumulators, the
//! registers and the range check, 51 columns.
//!
//! Each lane spends one input: nk, pk, the owner tag t = H_T(pk, r), the
//! commitment H_CM(t, v, asset), a 32-level path, nf. Then A commits outputs
//! 0 and 1 and B output 2; the lanes build the 8-leaf subtree [q0, q1, q2,
//! q3, o0, o1, o2, 0] and walk the insert, A from the empty slot to R_old
//! and B from the subtree root to R′.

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

pub const NK_BLOCK: usize = 0;
pub const PK_BLOCK: usize = 1;
/// The owner tag's two absorptions: pk, then r.
pub const T_BLOCK: usize = 2;
/// The commitment's two absorptions: t, then (v, the asset's three limbs).
pub const CM_BLOCK: usize = 4;
pub const PATH_BLOCK: usize = 6;
pub const DEPTH: usize = 32;
pub const NF_BLOCK: usize = PATH_BLOCK + DEPTH;
pub const SPEND: usize = NF_BLOCK + 3;
/// Output commitments, two blocks each: A's outputs 0 and 1, B's output 2.
pub const OUT_BLOCKS: [usize; 3] = [SPEND, SPEND + 2, SPEND];
/// The subtree, five blocks from here (`insert`).
pub const SUB_BLOCK: usize = SPEND + 4;
pub const SUB_HEIGHT: usize = 3;
/// The insert: 29 levels above the subtree, A and B together.
pub const INSERT_BLOCK: usize = SUB_BLOCK + 5;
pub const INSERT_DEPTH: usize = DEPTH - SUB_HEIGHT;
pub const BLOCKS: usize = INSERT_BLOCK + INSERT_DEPTH;
/// Queue leaves a transfer inserts.
pub const QUEUE: usize = 4;
/// The four columns that carry the subtree's left half across two blocks:
/// the accumulators, which hold between load rows and are free here.
pub const CARRY: [usize; 4] = [ACC[0], WT[0], ACC[1], WT[1]];
/// The range-check segments that bound each input's position: 64 rows each,
/// inside the blocks where the input's accumulator holds its position.
pub const BOUND_SEGMENTS: [usize; 2] = [NF_BLOCK * BLOCK / 64, NF_BLOCK * BLOCK / 64 + 1];

/// The 80 public words' offsets: v3's order with the asset in three limbs,
/// then the four queue leaves.
pub mod public {
    pub const R_OLD: usize = 11;
    pub const R_MEM: usize = 15;
    pub const R_NEW: usize = 19;
    /// The index of the inserted 8-leaf subtree: its first leaf is 8n.
    pub const N: usize = 23;
    pub const NF: [usize; 2] = [24, 28];
    pub const CM: [usize; 3] = [32, 36, 40];
    pub const FEE: usize = 44;
    pub const TIP: usize = 45;
    pub const AMOUNT_IN: usize = 46;
    pub const AMOUNT_OUT: usize = 47;
    /// The transfer asset: 56, 56 and 48 bits of its address, low first;
    /// zero for ETH.
    pub const ASSET: usize = 48;
    pub const ASSET_BITS: [u32; 3] = [56, 56, 48];
    pub const Q: [usize; 4] = [64, 68, 72, 76];
    pub const WORDS: usize = 80;
}

const _: () = assert!((NF_BLOCK * BLOCK).is_multiple_of(64) && BLOCKS <= 1 << (LOG_ROWS - 5));

/// The input row of block c, and the row its output is on.
pub fn input_row(c: usize) -> usize {
    BLOCK * c
}

pub fn output_row(c: usize) -> usize {
    BLOCK * c + BLOCK - 1
}
