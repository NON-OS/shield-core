// NONOS Operating System (AGPL-3.0-or-later)

//! Periodic columns: a column that repeats every `len` rows, `len` a power of
//! two dividing n, is `P(x^{n/len})` for the polynomial P of degree below
//! `len` that takes the column's values on `<ω_len>`. The prover evaluates P
//! once per coset; the verifier once at z and once at gz.

use crate::field::Field;
use crate::fp::Fp;
use crate::ntt::{coset_evals, intt};
use alloc::vec::Vec;

/// Each column's P as coefficients.
pub fn coeffs(cols: &[Vec<Fp>]) -> Vec<Vec<Fp>> {
    cols.iter()
        .map(|c| {
            let mut c = c.clone();
            intt(&mut c);
            c
        })
        .collect()
}

/// Whether every column's length is a power of two dividing n.
pub fn fits(cols: &[Vec<Fp>], n: usize) -> bool {
    cols.iter()
        .all(|c| c.len().is_power_of_two() && c.len() <= n)
}

/// Each column on the coset `σ <ω_n>`: point k reads entry `k mod len`.
pub fn on_coset(coeffs: &[Vec<Fp>], sigma: Fp, n: usize) -> Vec<Vec<Fp>> {
    coeffs
        .iter()
        .map(|p| coset_evals(p, sigma.pow((n / p.len()) as u64), p.len()))
        .collect()
}

/// Each column at x.
pub fn at<F: Field>(coeffs: &[Vec<Fp>], x: F, n: usize) -> Vec<F> {
    coeffs
        .iter()
        .map(|p| {
            let mut y = x;
            for _ in 0..(n / p.len()).trailing_zeros() {
                y = y.square();
            }
            p.iter().rev().fold(F::ZERO, |acc, &a| acc * y + F::from(a))
        })
        .collect()
}
