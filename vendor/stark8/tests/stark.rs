// NONOS Operating System (AGPL-3.0-or-later)

//! End to end: honest traces prove and verify at degree 1 and degree 7; a
//! broken trace is refused by the prover; a false public input, a moved claim
//! and a moved row are refused by the verifier; an AIR beyond the caps is refused.

mod common;

#[allow(unused_imports)]
use common::*;
#[allow(unused_imports)]
use stark8::air::{Air, Boundary};
#[allow(unused_imports)]
use stark8::field::Field;
#[allow(unused_imports)]
use stark8::stark::{prove, verify, Params, ProveError, Refusal};
#[allow(unused_imports)]
use stark8::Fp;

#[test]
fn honest_traces_verify() {
    for pow7 in [false, true] {
        let a = air(8, pow7);
        let proof = prove(&a, &trace(8, pow7), &P, SEED).expect("an honest trace proves");
        assert_eq!(verify(&a, &proof, &P), Ok(()), "pow7 = {pow7}");
    }
}

#[test]
fn a_broken_trace_does_not_prove() {
    let a = air(6, true);
    let mut t = trace(6, true);
    t[2][9] = t[2][9] + Fp::ONE;
    assert_eq!(prove(&a, &t, &P, SEED), Err(ProveError::Unsatisfied));
}

#[test]
fn false_statements_and_tampering_are_refused() {
    let a = air(6, true);
    let proof = prove(&a, &trace(6, true), &P, SEED).unwrap();
    let lie = Fib {
        out: a.out + Fp::ONE,
        ..air(6, true)
    };
    assert!(verify(&lie, &proof, &P).is_err());
    let mut bad = proof.clone();
    bad.trace_z[1] = bad.trace_z[1] + stark8::Fp3::ONE;
    assert_eq!(verify(&a, &bad, &P), Err(Refusal::OutOfDomain));
    let mut bad = proof.clone();
    bad.trace_rows[0].values[0] = bad.trace_rows[0].values[0] + Fp::ONE;
    assert_eq!(verify(&a, &bad, &P), Err(Refusal::Path));
    let mut bad = proof.clone();
    bad.comp_rows.pop();
    assert_eq!(verify(&a, &bad, &P), Err(Refusal::Shape));
    assert!(verify(&a, &proof, &Params { queries: 21, ..P }).is_err());
}

/// An AIR past the caps is refused by both sides, whatever its trace.
struct Wide(Fib);

impl Air for Wide {
    fn width(&self) -> usize {
        self.0.width()
    }
    fn log_rows(&self) -> u32 {
        self.0.log_rows()
    }
    fn max_degree(&self) -> usize {
        stark8::stark::caps::MAX_DEGREE + 1
    }
    fn constraints(&self) -> usize {
        self.0.constraints()
    }
    fn eval<F: Field>(&self, c: &[F], n: &[F], p: &[F], out: &mut [F]) {
        self.0.eval(c, n, p, out)
    }
    fn boundaries(&self) -> Vec<Boundary> {
        self.0.boundaries()
    }
    fn statement(&self) -> Vec<u8> {
        self.0.statement()
    }
}

#[test]
fn an_air_beyond_the_caps_is_refused() {
    let a = air(6, false);
    let proof = prove(&a, &trace(6, false), &P, SEED).unwrap();
    assert_eq!(
        verify(&Wide(air(6, false)), &proof, &P),
        Err(Refusal::Shape)
    );
    assert_eq!(
        prove(&Wide(air(6, false)), &trace(6, false), &P, SEED),
        Err(ProveError::Shape)
    );
}
