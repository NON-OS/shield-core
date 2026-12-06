// NONOS Operating System (AGPL-3.0-or-later)
//! The transform against the naive O(n²) evaluation, and its inverse.

use stark8::ntt::{coset_evals, intt, ntt};
use stark8::Fp;

fn naive(coeffs: &[Fp], x0: Fp, w: Fp, n: usize) -> Vec<Fp> {
    let mut x = x0;
    (0..n)
        .map(|_| {
            let v = coeffs.iter().rev().fold(Fp::ZERO, |acc, &c| acc * x + c);
            x = x * w;
            v
        })
        .collect()
}

fn coeffs(n: usize, seed: u64) -> Vec<Fp> {
    (0..n as u64)
        .map(|i| Fp::new((i + 1).wrapping_mul(seed) ^ (i << 40)))
        .collect()
}

#[test]
fn ntt_agrees_with_naive_evaluation_and_inverts() {
    for log in 0..=10 {
        let n = 1 << log;
        let c = coeffs(n, 0x9E37_79B9_7F4A_7C15);
        let mut e = c.clone();
        ntt(&mut e);
        assert_eq!(e, naive(&c, Fp::ONE, Fp::root_of_unity(log), n), "n = {n}");
        intt(&mut e);
        assert_eq!(e, c);
    }
}

#[test]
fn coset_evaluations_agree_and_pad() {
    let c = coeffs(64, 12345);
    let s = Fp::GENERATOR;
    let e = coset_evals(&c, s, 512);
    assert_eq!(e, naive(&c, s, Fp::root_of_unity(9), 512));
}
