// NONOS Operating System (AGPL-3.0-or-later)
//! The masks: chunks telescope back to H exactly, every chunk stays below
//! degree n, one entropy gives one proof, and fresh entropy moves every value a
//! proof reveals.

use stark8::stark::zk::{masked_chunks, Rng};
use stark8::{Fp, Fp3};

fn eval(c: &[Fp3], x: Fp3) -> Fp3 {
    c.iter().rev().fold(Fp3::ZERO, |acc, &a| acc * x + a)
}

#[test]
fn masked_chunks_sum_to_h_and_fit_below_n() {
    let mut rng = Rng::new(b"h");
    for (chunks, s, reveal) in [(1, 10, 5), (3, 10, 5), (8, 457, 55)] {
        let h = rng.poly3(chunks * s);
        let parts = masked_chunks(&h, chunks, s, reveal, &mut rng);
        assert_eq!(parts.len(), chunks);
        assert!(parts.iter().all(|p| p.len() == s + reveal));
        let x = rng.fp3();
        let xs = x.pow(s as u64);
        let sum = parts
            .iter()
            .rev()
            .fold(Fp3::ZERO, |acc, p| acc * xs + eval(p, x));
        assert_eq!(sum, eval(&h, x), "chunks {chunks}");
        if chunks > 1 {
            // The mask is there: x^s ρ_0 fills chunk 0 above H's own s
            // coefficients, and chunk 1 starts with H's next s less ρ_0.
            assert!(parts[0][s..].iter().all(|&c| c != Fp3::ZERO));
            assert_ne!(&parts[1][..s], &h[s..2 * s]);
        }
    }
}

#[test]
fn the_stream_is_a_function_of_its_entropy() {
    let (mut a, mut b, mut c) = (Rng::new(b"x"), Rng::new(b"x"), Rng::new(b"y"));
    let va: Vec<Fp> = (0..100).map(|_| a.fp()).collect();
    let vb: Vec<Fp> = (0..100).map(|_| b.fp()).collect();
    let vc: Vec<Fp> = (0..100).map(|_| c.fp()).collect();
    assert_eq!(va, vb);
    assert!(va.iter().zip(&vc).all(|(x, y)| x != y));
}
