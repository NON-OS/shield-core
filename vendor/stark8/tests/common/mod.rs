// NONOS Operating System (AGPL-3.0-or-later)

//! What the format 8 engine tests share: a Fibonacci AIR with an optional
//! degree-7 column, its trace, and one parameter set.

#![allow(dead_code)]

use stark8::air::{Air, Boundary};
use stark8::field::Field;
#[allow(unused_imports)]
use stark8::stark::{prove, verify, Params, ProveError, Refusal};
use stark8::Fp;

pub const P: Params = Params {
    log_blowup: 3,
    queries: 20,
    query_grind: 4,
    commit_grind: 2,
    deep_grind: 2,
    final_log: 2,
    log_arity: 1,
};

/// Two columns, (a, b) → (b, a + b), a power-of-x step in a third: x' = x^7 + a.
pub struct Fib {
    pub log_rows: u32,
    pub pow7: bool,
    pub out: Fp,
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

pub fn trace(log_rows: u32, pow7: bool) -> Vec<Vec<Fp>> {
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
pub fn real_last(log_rows: u32) -> usize {
    (1 << log_rows) - stark8::stark::zk::rows(P.queries) - 1
}

pub fn air(log_rows: u32, pow7: bool) -> Fib {
    let t = trace(log_rows, pow7);
    Fib {
        log_rows,
        pow7,
        out: t[1][real_last(log_rows)],
    }
}

pub const SEED: &[u8] = b"test entropy";
