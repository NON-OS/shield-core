// NONOS Operating System (AGPL-3.0-or-later)

//! Poseidon2 over Goldilocks, width 8, x^7 (Grassi, Khovratovich and
//! Schofnegger, 2023), Plonky3's Goldilocks instance: an initial external linear
//! layer, four external rounds, 22 internal rounds and four external rounds.
//!
//! - external round: add a constant to every lane, x^7 every lane, then the
//!   light MDS layer: the circulant M4 on each half, then each lane plus the sum of its
//!   column across the halves;
//! - internal round: add a constant to lane 0, x^7 on lane 0, then lane i
//!   becomes d_i x_i + Σ x.
//!
//! The two-to-one compression is the truncated permutation: the first four
//! lanes of perm(l ‖ r).

pub mod constants;

use crate::field::Field;
use crate::fp::Fp;
use constants::{DIAG, EXTERNAL_FINAL, EXTERNAL_INITIAL, INTERNAL};

pub const WIDTH: usize = 8;
pub const RATE: usize = 4;

fn sbox<F: Field>(x: F) -> F {
    let x2 = x.square();
    x2 * x2 * x2 * x
}

/// M4, the circulant with first row [2 3 1 1], as Plonky3's Goldilocks
/// instance applies it (`MDSMat4`): seven additions and two doublings.
fn m4<F: Field>(x: [F; 4]) -> [F; 4] {
    let t01 = x[0] + x[1];
    let t23 = x[2] + x[3];
    let t0123 = t01 + t23;
    let t01123 = t0123 + x[1];
    let t01233 = t0123 + x[3];
    [
        t01123 + t01,
        t01123 + x[2] + x[2],
        t01233 + t23,
        t01233 + x[0] + x[0],
    ]
}

/// The external linear layer at width 8.
pub fn external<F: Field>(s: &mut [F; WIDTH]) {
    let a = m4([s[0], s[1], s[2], s[3]]);
    let b = m4([s[4], s[5], s[6], s[7]]);
    for i in 0..4 {
        let col = a[i] + b[i];
        s[i] = a[i] + col;
        s[4 + i] = b[i] + col;
    }
}

/// The internal linear layer: x_i to d_i x_i + Σ x.
pub fn internal<F: Field>(s: &mut [F; WIDTH]) {
    let sum = s.iter().fold(F::ZERO, |a, &x| a + x);
    for (x, d) in s.iter_mut().zip(DIAG) {
        *x = *x * F::from(d) + sum;
    }
}

pub fn external_round<F: Field>(s: &mut [F; WIDTH], rc: &[Fp; WIDTH]) {
    for (x, c) in s.iter_mut().zip(rc) {
        *x = sbox(*x + F::from(*c));
    }
    external(s);
}

pub fn internal_round<F: Field>(s: &mut [F; WIDTH], rc: Fp) {
    s[0] = sbox(s[0] + F::from(rc));
    internal(s);
}

/// The permutation.
pub fn permute<F: Field>(mut s: [F; WIDTH]) -> [F; WIDTH] {
    external(&mut s);
    EXTERNAL_INITIAL
        .iter()
        .for_each(|rc| external_round(&mut s, rc));
    INTERNAL.iter().for_each(|&rc| internal_round(&mut s, rc));
    EXTERNAL_FINAL
        .iter()
        .for_each(|rc| external_round(&mut s, rc));
    s
}

/// Two digests to one: the first four lanes of perm(l ‖ r).
pub fn compress(l: &[Fp; RATE], r: &[Fp; RATE]) -> [Fp; RATE] {
    let s = permute([l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3]]);
    [s[0], s[1], s[2], s[3]]
}

/// The empty tree's node at every height: `zeros[0]` the zero leaf
/// [0, 0, 0, 0], `zeros[l + 1] = compress(zeros[l], zeros[l])`; the empty
/// root of a tree of height h is `zeros[h]`.
pub fn zeros(height: usize) -> alloc::vec::Vec<[Fp; RATE]> {
    let mut z = alloc::vec![[Fp::ZERO; RATE]];
    for l in 0..height {
        z.push(compress(&z[l], &z[l]));
    }
    z
}
