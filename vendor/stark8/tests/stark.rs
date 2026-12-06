// NONOS Operating System (AGPL-3.0-or-later)
//! End to end: honest traces prove and verify at degree 1 and degree 7; a
//! broken trace is refused by the prover; a false public input, a moved claim
//! and a moved row are refused by the verifier.

use stark8::air::{Air, Boundary};
use stark8::field::Field;
use stark8::stark::{prove, verify, Params, ProveError, Refusal};
use stark8::Fp;

const P: Params = Params {
    log_blowup: 3,
    queries: 20,
    query_grind: 4,
    commit_grind: 2,
    deep_grind: 2,
    final_log: 2,
    log_arity: 1,
};

/// Two columns, (a, b) → (b, a + b), a power-of-x step in a third: x' = x^7 + a.
struct Fib {
    log_rows: u32,
    pow7: bool,
    out: Fp,
}

impl Air for Fib {
    fn width(&self) -> usize {
        3
    }
    fn log_rows(&self) -> u32 {
        self.log_rows
    }
    fn max_degree(&self) -> usize {
        if self.pow7 {
            7
        } else {
            1
        }
    }
    fn constraints(&self) -> usize {
        3
    }
    fn eval<F: Field>(&self, c: &[F], n: &[F], _: &[F], out: &mut [F]) {
        out[0] = n[0] - c[1];
        out[1] = n[1] - c[0] - c[1];
        let x2 = c[2].square();
        out[2] = if self.pow7 {
            n[2] - x2 * x2 * x2 * c[2] - c[0]
        } else {
            n[2] - c[2] - c[0]
        };
    }
    fn boundaries(&self) -> Vec<Boundary> {
        let last = real_last(self.log_rows);
        vec![
            Boundary {
                column: 0,
                row: 0,
                value: Fp::ONE,
            },
            Boundary {
                column: 1,
                row: 0,
                value: Fp::ONE,
            },
            Boundary {
                column: 2,
                row: 0,
                value: Fp::new(3),
            },
            Boundary {
                column: 1,
                row: last,
                value: self.out,
            },
        ]
    }
    fn statement(&self) -> Vec<u8> {
        self.out.value().to_le_bytes().to_vec()
    }
}

fn trace(log_rows: u32, pow7: bool) -> Vec<Vec<Fp>> {
    let mut cols = vec![Vec::new(), Vec::new(), Vec::new()];
    let (mut a, mut b, mut x) = (Fp::ONE, Fp::ONE, Fp::new(3));
    for _ in 0..1 << log_rows {
        cols[0].push(a);
        cols[1].push(b);
        cols[2].push(x);
        x = if pow7 { x.pow(7) + a } else { x + a };
        (a, b) = (b, a + b);
    }
    cols
}

/// The last row the AIR constrains; the rest are the prover's random rows.
fn real_last(log_rows: u32) -> usize {
    (1 << log_rows) - stark8::stark::zk::rows(P.queries) - 1
}

fn air(log_rows: u32, pow7: bool) -> Fib {
    let t = trace(log_rows, pow7);
    Fib {
        log_rows,
        pow7,
        out: t[1][real_last(log_rows)],
    }
}

const SEED: &[u8] = b"test entropy";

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

#[test]
fn entropy_moves_every_revealed_value_and_fixes_the_proof() {
    let a = air(6, true);
    let t = trace(6, true);
    let p1 = prove(&a, &t, &P, b"one").unwrap();
    let p2 = prove(&a, &t, &P, b"two").unwrap();
    assert_eq!(p1, prove(&a, &t, &P, b"one").unwrap());
    assert_eq!(verify(&a, &p2, &P), Ok(()));
    assert!(p1.trace_z.iter().zip(&p2.trace_z).all(|(x, y)| x != y));
    assert!(p1.comp_z.iter().zip(&p2.comp_z).all(|(x, y)| x != y));
    assert_ne!(p1.trace_root, p2.trace_root);
}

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

/// Every digest a proof carries or implies: the roots, every path element,
/// and every opened leaf recomputed from its salt and values.
fn digests(p: &stark8::stark::Proof) -> std::collections::HashSet<[u8; 32]> {
    use stark8::fri::leaf_row;
    use stark8::merkle::leaf;
    use stark8::stark::salt::salted;
    let mut d: std::collections::HashSet<[u8; 32]> =
        [p.trace_root, p.comp_root].into_iter().collect();
    d.extend(p.fri.roots.iter().copied());
    for r in p.trace_rows.iter().chain(&p.comp_rows) {
        d.insert(leaf(&salted(&r.salt, &r.values)));
        d.extend(r.path.iter().copied());
    }
    for o in p.fri.openings.iter().flatten() {
        d.insert(leaf(&salted(&o.salt, &leaf_row(&o.values))));
        d.extend(o.path.iter().copied());
    }
    d
}

#[test]
fn two_proofs_of_one_statement_share_no_digest() {
    let a = air(6, true);
    let t = trace(6, true);
    let (p1, p2) = (
        prove(&a, &t, &P, b"first").unwrap(),
        prove(&a, &t, &P, b"second").unwrap(),
    );
    let (d1, d2) = (digests(&p1), digests(&p2));
    assert!(d1.len() > 100);
    assert!(
        d1.is_disjoint(&d2),
        "{} shared",
        d1.intersection(&d2).count()
    );
}
