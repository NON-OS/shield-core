// NONOS Operating System (AGPL-3.0-or-later)

//! FRI over F_p³ at radix 8.
//!
//! Layer l is a function on the coset `s_l · <ω_l>` of size N_l, committed as
//! N_l / 8 leaves: leaf i holds the eight values at `x ζ^k`, `x = s_l ω_l^i`,
//! ζ a primitive 8th root, which are the indices `i + k N_l / 8`. One leaf
//! folds to index i of the next layer, on `s_l^8 · <ω_l^8>`.
//!
//! Before each folding challenge the prover grinds `commit_grind` bits; before
//! the query draw, `query_grind` bits. Each grind raises the one round it
//! precedes (`stark_params`). The last layer is sent as its coefficients.

mod fold;
mod prove;
pub mod verify;

pub use fold::fold_leaf;
pub use prove::{prove, prove_with};
pub use verify::{verify, verify_with};

use crate::fp::Fp;
use crate::fp3::Fp3;
use crate::merkle::Digest;
use alloc::vec::Vec;

/// log2 of the folding radix.
pub const FOLD_LOG: u32 = 3;
/// The folding radix.
pub const RADIX: usize = 1 << FOLD_LOG;

/// The shape a prover and verifier share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// log2 of layer 0's size.
    pub log_n: u32,
    /// log2 of the inverse rate: layer 0 has degree below N / 2^rate_bits.
    pub rate_bits: u32,
    /// The last layer's degree is below 2^final_log at most.
    pub final_log: u32,
    pub queries: usize,
    pub commit_grind: u32,
    pub query_grind: u32,
    /// Every Merkle node groups 2^log_arity children.
    pub log_arity: u32,
}

impl Params {
    /// How many folds: enough to bring the degree to 2^final_log or below,
    /// and never below degree one.
    pub fn folds(&self) -> u32 {
        let log_d = self.log_n - self.rate_bits;
        log_d
            .saturating_sub(self.final_log)
            .div_ceil(FOLD_LOG)
            .min(log_d / FOLD_LOG)
    }

    /// log2 of the degree bound of the layer sent in the clear.
    pub fn last_log_degree(&self) -> u32 {
        self.log_n - self.rate_bits - FOLD_LOG * self.folds()
    }
}

/// One query's openings, layer by layer: the eight values of the leaf the
/// query falls in, and that leaf's path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    /// The leaf's salt, opened with it (`stark::salt`).
    pub salt: [crate::fp::Fp; 2],
    pub values: [Fp3; RADIX],
    pub path: Vec<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// One root per committed layer, layer 0 first.
    pub roots: Vec<Digest>,
    /// One grind nonce before each folding challenge.
    pub commit_nonces: Vec<u64>,
    /// The last layer's coefficients, low degree first.
    pub last: Vec<Fp3>,
    pub query_nonce: u64,
    /// `openings[q][l]`: query q's leaf in layer l.
    pub openings: Vec<Vec<Opening>>,
}

/// A leaf's bytes: its eight values' 24 coordinates.
pub fn leaf_row(values: &[Fp3; RADIX]) -> [Fp; 3 * RADIX] {
    let mut row = [Fp::ZERO; 3 * RADIX];
    for (k, v) in values.iter().enumerate() {
        row[3 * k..3 * k + 3].copy_from_slice(&v.c);
    }
    row
}
