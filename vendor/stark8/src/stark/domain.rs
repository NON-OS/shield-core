// NONOS Operating System (AGPL-3.0-or-later)

//! The three domains a proof touches, and the shape zero knowledge gives them.
//!
//! - the trace domain H = <g>, n = 2^log_rows points, of which the last
//!   `zk_rows` are random and no transition reads;
//! - the evaluation domain E = s · <ω_E>, a power of two times n, at least
//!   the composition's degree, where the quotient is computed;
//! - the commitment domain L = s · <ω_L>, n · 2^b points, rate 2^-b, where the
//!   trace and the composition chunks are committed and FRI runs.
//!
//! s is the multiplicative generator, outside every power-of-two subgroup, so
//! E and L never meet H and the quotient's denominators never vanish there.

use super::zk;
use crate::field::Field;
use crate::fp::Fp;

/// The coset shift of E and L.
pub const SHIFT: Fp = Fp::GENERATOR;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domains {
    pub log_rows: u32,
    /// Random rows at the end of the trace.
    pub zk_rows: usize,
    /// The composition's stride: chunk j holds coefficients j·stride onward.
    pub stride: usize,
    /// The number of composition chunks.
    pub chunks: usize,
    /// log2 of E's blowup over H.
    pub log_eval_blowup: u32,
    /// log2 of L's blowup over H: the inverse rate.
    pub log_blowup: u32,
}

impl Domains {
    /// None when n leaves no constrained row or no stride.
    pub fn new(
        log_rows: u32,
        max_degree: usize,
        log_blowup: u32,
        queries: usize,
    ) -> Option<Domains> {
        let n = 1usize.checked_shl(log_rows)?;
        let zk_rows = zk::rows(queries);
        let stride = n
            .checked_sub(zk::chunk_reveals(queries))
            .filter(|&s| s > 0)?;
        if n < zk_rows + 2 {
            return None;
        }
        // A transition's numerator has degree d (n - 1) and its divisor
        // n - (zk_rows + 1); a boundary's quotient is below n - 1.
        let deg = (max_degree.max(1) * (n - 1) + zk_rows + 1)
            .saturating_sub(n)
            .max(n - 2);
        let chunks = (deg + 1).div_ceil(stride);
        let log_eval_blowup = (deg + 1).div_ceil(n).next_power_of_two().trailing_zeros();
        Some(Domains {
            log_rows,
            zk_rows,
            stride,
            chunks,
            log_eval_blowup,
            log_blowup,
        })
    }

    pub fn n(&self) -> usize {
        1 << self.log_rows
    }

    /// The trace domain's generator g.
    pub fn g(&self) -> Fp {
        Fp::root_of_unity(self.log_rows)
    }

    pub fn log_l(&self) -> u32 {
        self.log_rows + self.log_blowup
    }

    /// The point of L at natural index i.
    pub fn l_point(&self, i: usize) -> Fp {
        SHIFT * Fp::root_of_unity(self.log_l()).pow(i as u64)
    }

    /// The rows a transition is not checked from: the last real row, whose
    /// successor is random, and every random row.
    pub fn exempt(&self) -> core::ops::Range<usize> {
        self.n() - self.zk_rows - 1..self.n()
    }

    /// The transition divisor's two parts at x: `x^n - 1`, and the product of
    /// `x - g^i` over the exempt rows, so the divisor is their quotient.
    pub fn transition_parts<F: Field>(&self, x: F) -> (F, F) {
        let mut xn = x;
        for _ in 0..self.log_rows {
            xn = xn.square();
        }
        let g = self.g();
        let mut gi = g.pow(self.exempt().start as u64);
        let mut prod = F::ONE;
        for _ in self.exempt() {
            prod = prod * (x - F::from(gi));
            gi = gi * g;
        }
        (xn - F::ONE, prod)
    }
}
