// NONOS Operating System (AGPL-3.0-or-later)

//! The number-theoretic transform over Goldilocks, in place.
//!
//! `ntt` takes coefficients to evaluations on the subgroup `<ω>` of size n in
//! natural order; `intt` inverts it. Both are iterative radix-2 with one
//! twiddle table per call, laid out so each layer reads its twiddles with
//! stride one. `coset_evals` evaluates on `s · <ω>`, the step the streamed
//! low-degree extension runs once per coset.

use crate::fp::Fp;
use alloc::vec::Vec;

/// Reverse the low `bits` bits of every index: the permutation between the
/// transform's natural and bit-reversed orders.
pub fn bit_reverse<T>(a: &mut [T]) {
    let n = a.len();
    let bits = n.trailing_zeros();
    if n <= 1 {
        return;
    }
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - bits);
        if i < j {
            a.swap(i, j);
        }
    }
}

/// Twiddles for one transform of size n: `[ω^0, ω^1, …, ω^(n/2 - 1)]` for the
/// primitive n-th root ω (or its inverse).
fn twiddles(n: usize, inverse: bool) -> Vec<Fp> {
    let mut w = Fp::root_of_unity(n.trailing_zeros());
    if inverse {
        w = w.inv();
    }
    let mut t = Vec::with_capacity(n / 2);
    let mut x = Fp::ONE;
    for _ in 0..n / 2 {
        t.push(x);
        x = x * w;
    }
    t
}

/// Decimation in time on bit-reversed input: layer by layer, butterflies of
/// span `half` read every `n / (2·half)`-th twiddle.
fn dit(a: &mut [Fp], tw: &[Fp]) {
    let n = a.len();
    let mut half = 1;
    while half < n {
        let step = n / (2 * half);
        for block in a.chunks_exact_mut(2 * half) {
            let (lo, hi) = block.split_at_mut(half);
            for (k, (x, y)) in lo.iter_mut().zip(hi.iter_mut()).enumerate() {
                let t = *y * tw[k * step];
                *y = *x - t;
                *x = *x + t;
            }
        }
        half *= 2;
    }
}

/// Coefficients to evaluations on `<ω>`, ω a primitive `a.len()`-th root.
/// The length is a power of two no larger than 2^32.
pub fn ntt(a: &mut [Fp]) {
    assert!(
        a.len().is_power_of_two(),
        "the transform's length is a power of two"
    );
    bit_reverse(a);
    dit(a, &twiddles(a.len(), false));
}

/// Evaluations on `<ω>` back to coefficients.
pub fn intt(a: &mut [Fp]) {
    assert!(
        a.len().is_power_of_two(),
        "the transform's length is a power of two"
    );
    bit_reverse(a);
    dit(a, &twiddles(a.len(), true));
    let n_inv = Fp::new(a.len() as u64).inv();
    for x in a.iter_mut() {
        *x = *x * n_inv;
    }
}

/// Evaluations of the polynomial with coefficients `coeffs` on the coset
/// `s · <ω>` of size `n ≥ coeffs.len()`: scale coefficient i by s^i, pad with
/// zeros, transform.
pub fn coset_evals(coeffs: &[Fp], s: Fp, n: usize) -> Vec<Fp> {
    assert!(coeffs.len() <= n, "the coset holds every coefficient");
    let mut out = Vec::with_capacity(n);
    let mut p = Fp::ONE;
    for &c in coeffs {
        out.push(c * p);
        p = p * s;
    }
    out.resize(n, Fp::ZERO);
    ntt(&mut out);
    out
}
