// NONOS Operating System (AGPL-3.0-or-later)
//! The Poseidon2 rows through the format 8 engine: a hash chain
//! h_{k+1} = compress(h_k, m_k) whose last digest is public. The rows agree
//! with the native permutation, prove and verify, and a wrong digest or a
//! broken chain is refused.

use air8::p2::{self, LOAD, OUT, PERIOD, PERIODIC};
use stark8::air::{Air, Boundary};
use stark8::field::Field;
use stark8::poseidon2::compress;
use stark8::stark::{prove, verify, Params, ProveError};
use stark8::Fp;

const P: Params = Params {
    log_blowup: 3,
    queries: 12,
    query_grind: 4,
    commit_grind: 2,
    deep_grind: 2,
    final_log: 3,
    log_arity: 1,
};
const LOG_ROWS: u32 = 9;
const LINKS: usize = 8;

/// Columns: the eight lanes, then four message lanes read at each load row.
struct Chain {
    start: [Fp; 8],
    end: [Fp; 4],
}

impl Air for Chain {
    fn width(&self) -> usize {
        12
    }
    fn log_rows(&self) -> u32 {
        LOG_ROWS
    }
    fn max_degree(&self) -> usize {
        8
    }
    fn constraints(&self) -> usize {
        16
    }
    fn eval<F: Field>(&self, cur: &[F], next: &[F], per: &[F], out: &mut [F]) {
        p2::constraints(cur, next, per, &mut out[..8]);
        let load = per[LOAD];
        for j in 0..8 {
            let want = if j < 4 { cur[j] } else { cur[8 + j - 4] };
            out[8 + j] = load * (next[j] - want);
        }
    }
    fn periodic(&self) -> Vec<Vec<Fp>> {
        p2::periodic()
    }
    fn boundaries(&self) -> Vec<Boundary> {
        let mut b: Vec<Boundary> = (0..8)
            .map(|j| Boundary {
                column: j,
                row: 0,
                value: self.start[j],
            })
            .collect();
        let row = LINKS * PERIOD - 1;
        b.extend((0..4).map(|j| Boundary {
            column: j,
            row,
            value: self.end[j],
        }));
        b
    }
    fn statement(&self) -> Vec<u8> {
        self.end
            .iter()
            .flat_map(|v| v.value().to_be_bytes())
            .collect()
    }
}

fn message(k: usize) -> [Fp; 4] {
    core::array::from_fn(|i| Fp::new((k * 4 + i) as u64 * 0x9E37_79B9 + 1))
}

fn trace(start: [Fp; 8]) -> (Vec<Vec<Fp>>, [Fp; 4]) {
    let mut cols = vec![Vec::new(); 12];
    let mut s = start;
    let mut digest = [Fp::ZERO; 4];
    for row in 0..1usize << LOG_ROWS {
        let (k, r) = (row / PERIOD, row % PERIOD);
        let m = message(k + 1);
        for (col, v) in cols.iter_mut().zip(s.iter().chain(m.iter())) {
            col.push(*v);
        }
        if r < OUT {
            s = p2::step(&s, r);
        } else {
            if k + 1 == LINKS {
                digest = [s[0], s[1], s[2], s[3]];
            }
            s = [s[0], s[1], s[2], s[3], m[0], m[1], m[2], m[3]];
        }
    }
    (cols, digest)
}

#[test]
fn a_chain_agrees_with_compress_proves_and_verifies() {
    let m0 = message(0);
    let h0 = [Fp::new(7), Fp::new(8), Fp::new(9), Fp::new(10)];
    let start = [h0[0], h0[1], h0[2], h0[3], m0[0], m0[1], m0[2], m0[3]];
    let native = (1..LINKS).fold(compress(&h0, &m0), |h, k| compress(&h, &message(k)));
    let (t, digest) = trace(start);
    assert_eq!(digest, native);
    assert_eq!(PERIODIC, p2::periodic().len());
    let air = Chain { start, end: digest };
    let proof = prove(&air, &t, &P, b"p2").expect("proves");
    assert_eq!(verify(&air, &proof, &P), Ok(()));
    let mut wrong = digest;
    wrong[1] = wrong[1] + Fp::ONE;
    assert!(verify(&Chain { start, end: wrong }, &proof, &P).is_err());
    let mut broken = t.clone();
    broken[3][40] = broken[3][40] + Fp::ONE;
    assert_eq!(
        prove(&air, &broken, &P, b"p2"),
        Err(ProveError::Unsatisfied)
    );
}
