// NONOS Operating System (AGPL-3.0-or-later)

//! A boundary on a random row is refused, and Poseidon2 commitments prove and
//! verify.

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

/// A boundary on a random row is outside what format 8 admits.
struct Late(Fib);

impl Air for Late {
    fn width(&self) -> usize {
        3
    }
    fn log_rows(&self) -> u32 {
        self.0.log_rows
    }
    fn max_degree(&self) -> usize {
        self.0.max_degree()
    }
    fn constraints(&self) -> usize {
        3
    }
    fn eval<F: Field>(&self, c: &[F], n: &[F], p: &[F], out: &mut [F]) {
        self.0.eval(c, n, p, out)
    }
    fn boundaries(&self) -> Vec<Boundary> {
        vec![Boundary {
            column: 0,
            row: real_last(self.0.log_rows) + 1,
            value: Fp::ONE,
        }]
    }
    fn statement(&self) -> Vec<u8> {
        Vec::new()
    }
}

#[test]
fn a_boundary_on_a_random_row_is_refused() {
    assert_eq!(
        prove(&Late(air(6, false)), &trace(6, false), &P, SEED),
        Err(ProveError::Shape)
    );
}

#[test]
fn poseidon2_commitments_prove_and_verify() {
    use stark8::hash::{Keccak, Poseidon2};
    use stark8::stark::{prove_with, verify_with};
    let a = air(6, true);
    let proof = prove_with::<Poseidon2, _>(&a, &trace(6, true), &P, SEED).expect("proves");
    assert_eq!(verify_with::<Poseidon2, _>(&a, &proof, &P), Ok(()));
    // The same proof read under Keccak is another transcript: refused.
    assert!(verify_with::<Keccak, _>(&a, &proof, &P).is_err());
    let keccak = prove(&a, &trace(6, true), &P, SEED).unwrap();
    assert!(verify_with::<Poseidon2, _>(&a, &keccak, &P).is_err());
    let mut bad = proof.clone();
    bad.trace_z[0] = bad.trace_z[0] + stark8::Fp3::ONE;
    assert_eq!(
        verify_with::<Poseidon2, _>(&a, &bad, &P),
        Err(Refusal::OutOfDomain)
    );
}
