// NONOS Operating System (AGPL-3.0-or-later)
//! FRI accepts a low-degree function and refuses a high-degree one, a moved
//! value, a wrong nonce and a wrong shape.

use stark8::fri::{prove, verify, Params};
use stark8::ntt::coset_evals;
use stark8::transcript::Transcript;
use stark8::{Fp, Fp3};

const P: Params = Params {
    log_n: 12,
    rate_bits: 3,
    final_log: 2,
    queries: 24,
    commit_grind: 4,
    query_grind: 6,
    log_arity: 1,
};

/// Evaluations of a random polynomial of `deg` coefficients over F_p³.
fn evals(deg: usize, seed: u64) -> Vec<Fp3> {
    let n = 1 << P.log_n;
    let coeff = |c: u64| -> Vec<Fp> {
        (0..deg as u64)
            .map(|i| Fp::new(((i + 3) * seed) ^ (c << 50) ^ (i << 17)))
            .collect()
    };
    let cols: Vec<Vec<Fp>> = (0..3)
        .map(|c| coset_evals(&coeff(c), Fp::GENERATOR, n))
        .collect();
    (0..n)
        .map(|i| Fp3::new(cols[0][i], cols[1][i], cols[2][i]))
        .collect()
}

fn run(e: Vec<Fp3>) -> Result<(), stark8::fri::verify::Refusal> {
    let (proof, positions) = prove(e, Fp::GENERATOR, &P, &mut Transcript::new(b"fri"));
    let out = verify(&proof, Fp::GENERATOR, &P, &mut Transcript::new(b"fri"))?;
    assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), positions);
    Ok(())
}

#[test]
fn shape_of_the_schedule() {
    assert_eq!(P.folds(), 3);
    assert_eq!(P.last_log_degree(), 0);
    assert_eq!(Params { final_log: 3, ..P }.last_log_degree(), 3);
}

#[test]
fn a_low_degree_function_is_accepted() {
    let d = 1 << (P.log_n - P.rate_bits);
    assert_eq!(run(evals(d, 11)), Ok(()));
    let four = Params { log_arity: 2, ..P };
    let (proof, _) = prove(
        evals(d, 13),
        Fp::GENERATOR,
        &four,
        &mut Transcript::new(b"fri"),
    );
    assert!(verify(&proof, Fp::GENERATOR, &four, &mut Transcript::new(b"fri")).is_ok());
    assert!(verify(&proof, Fp::GENERATOR, &P, &mut Transcript::new(b"fri")).is_err());
    assert_eq!(run(evals(d / 3, 5)), Ok(()));
}

#[test]
fn a_function_above_the_bound_is_refused() {
    let d = 1 << (P.log_n - P.rate_bits);
    assert!(run(evals(4 * d, 11)).is_err());
}

#[test]
fn tampering_is_refused() {
    let d = 1 << (P.log_n - P.rate_bits);
    let (proof, _) = prove(evals(d, 7), Fp::GENERATOR, &P, &mut Transcript::new(b"fri"));
    let check = |p: &stark8::fri::Proof| verify(p, Fp::GENERATOR, &P, &mut Transcript::new(b"fri"));
    let mut bad = proof.clone();
    bad.openings[3][1].values[0] = bad.openings[3][1].values[0] + Fp3::ONE;
    assert!(check(&bad).is_err());
    let mut bad = proof.clone();
    bad.query_nonce ^= 1;
    assert!(check(&bad).is_err());
    let mut bad = proof.clone();
    bad.last[0] = bad.last[0] + Fp3::ONE;
    assert!(check(&bad).is_err());
    let mut bad = proof.clone();
    bad.openings.pop();
    assert!(check(&bad).is_err());
    let mut bad = proof.clone();
    bad.roots[1][0] ^= 1;
    assert!(check(&bad).is_err());
    assert!(verify(&proof, Fp::GENERATOR, &P, &mut Transcript::new(b"other")).is_err());
}
