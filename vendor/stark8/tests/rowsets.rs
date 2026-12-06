// NONOS Operating System (AGPL-3.0-or-later)
//! Row constraints: a rule that holds on chosen rows proves and verifies; a
//! trace breaking it at one of its rows does not prove; a proof does not
//! verify against another row set; a malformed set is refused.

use stark8::air::{Air, Boundary};
use stark8::field::Field;
use stark8::stark::{prove, verify, Params, ProveError};
use stark8::Fp;

const P: Params = Params {
    log_blowup: 3,
    queries: 12,
    query_grind: 2,
    commit_grind: 2,
    deep_grind: 2,
    final_log: 2,
    log_arity: 1,
};
const LOG: u32 = 6;

/// x' = x² on the rows of `squares`, x' = x + 5 on the rows of `adds`, and
/// free elsewhere; y' = y + x on every row; x starts at 2, y at 0.
struct Steps {
    squares: Vec<usize>,
    adds: Vec<usize>,
}

impl Air for Steps {
    fn width(&self) -> usize {
        2
    }
    fn log_rows(&self) -> u32 {
        LOG
    }
    fn max_degree(&self) -> usize {
        3
    }
    fn constraints(&self) -> usize {
        1
    }
    fn eval<F: Field>(&self, c: &[F], n: &[F], _: &[F], out: &mut [F]) {
        out[0] = n[1] - c[1] - c[0];
    }
    fn row_sets(&self) -> Vec<Vec<usize>> {
        vec![self.squares.clone(), self.adds.clone()]
    }
    fn row_constraints(&self) -> Vec<usize> {
        vec![0, 1]
    }
    fn eval_rows<F: Field>(&self, c: &[F], n: &[F], _: &[F], out: &mut [F]) {
        out[0] = n[0] - c[0] * c[0];
        out[1] = n[0] - c[0] - F::from(Fp::new(5));
    }
    fn boundaries(&self) -> Vec<Boundary> {
        let b = |column, value| Boundary {
            column,
            row: 0,
            value,
        };
        vec![b(0, Fp::new(2)), b(1, Fp::ZERO)]
    }
    fn statement(&self) -> Vec<u8> {
        b"row sets".to_vec()
    }
}

fn trace(a: &Steps) -> Vec<Vec<Fp>> {
    let n = 1usize << LOG;
    let (mut x, mut y) = (vec![Fp::ZERO; n], vec![Fp::ZERO; n]);
    x[0] = Fp::new(2);
    for i in 0..n - 1 {
        x[i + 1] = if a.squares.contains(&i) {
            x[i] * x[i]
        } else if a.adds.contains(&i) {
            x[i] + Fp::new(5)
        } else {
            Fp::new(1000 + i as u64)
        };
        y[i + 1] = y[i] + x[i];
    }
    vec![x, y]
}

fn steps() -> Steps {
    Steps {
        squares: vec![0, 1, 9, 20],
        adds: vec![2, 30],
    }
}

#[test]
fn row_constraints_prove_and_verify() {
    let a = steps();
    let proof = prove(&a, &trace(&a), &P, b"rows").unwrap();
    assert_eq!(verify(&a, &proof, &P), Ok(()));
    let other = Steps {
        squares: vec![0, 1, 9, 21],
        ..steps()
    };
    assert!(verify(&other, &proof, &P).is_err());
}

#[test]
fn a_broken_row_does_not_prove() {
    let a = steps();
    for row in [1, 2, 9, 30] {
        let mut t = trace(&a);
        t[0][row + 1] = t[0][row + 1] + Fp::ONE;
        for i in row + 1..t[1].len() - 1 {
            t[1][i + 1] = t[1][i] + t[0][i];
        }
        assert_eq!(
            prove(&a, &t, &P, b"rows").err(),
            Some(ProveError::Unsatisfied),
            "row {row}"
        );
    }
}

#[test]
fn malformed_sets_are_refused() {
    let t = trace(&steps());
    for bad in [vec![], vec![3, 3], vec![63]] {
        let a = Steps {
            squares: bad,
            ..steps()
        };
        assert_eq!(prove(&a, &t, &P, b"rows").err(), Some(ProveError::Shape));
    }
}
