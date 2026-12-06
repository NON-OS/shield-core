// NONOS Operating System (AGPL-3.0-or-later)
//! Membership in a Poseidon2 tree through the format 8 engine: a leaf hashed
//! from its preimage, walked eight levels to the root; another root is
//! refused, and a witness for another slot makes no satisfying trace.

use air8::p2::path::{constraints, BIT, COLUMNS, CONSTRAINTS, SIB};
use air8::p2::{self, OUT, PERIOD};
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
const DEPTH: usize = 8;

struct Member {
    pre: [Fp; 8],
    root: [Fp; 4],
}

impl Air for Member {
    fn width(&self) -> usize {
        COLUMNS
    }
    fn log_rows(&self) -> u32 {
        9
    }
    fn max_degree(&self) -> usize {
        8
    }
    fn constraints(&self) -> usize {
        CONSTRAINTS
    }
    fn eval<F: Field>(&self, cur: &[F], next: &[F], per: &[F], out: &mut [F]) {
        constraints(cur, next, per, out);
    }
    fn periodic(&self) -> Vec<Vec<Fp>> {
        p2::periodic()
    }
    fn boundaries(&self) -> Vec<Boundary> {
        let root_row = (1 + DEPTH) * PERIOD;
        let mut b: Vec<Boundary> = (0..8)
            .map(|j| Boundary {
                column: j,
                row: 0,
                value: self.pre[j],
            })
            .collect();
        b.push(Boundary {
            column: BIT,
            row: root_row - 1,
            value: Fp::ZERO,
        });
        b.extend((0..4).map(|j| Boundary {
            column: j,
            row: root_row,
            value: self.root[j],
        }));
        b
    }
    fn statement(&self) -> Vec<u8> {
        self.root
            .iter()
            .flat_map(|v| v.value().to_be_bytes())
            .collect()
    }
}

fn pre(i: u64) -> [Fp; 8] {
    core::array::from_fn(|j| Fp::new(i * 8 + j as u64 + 1))
}

fn leaf(p: &[Fp; 8]) -> [Fp; 4] {
    compress(&[p[0], p[1], p[2], p[3]], &[p[4], p[5], p[6], p[7]])
}

/// The tree's root and the path of slot `at`.
fn tree(at: usize) -> ([Fp; 4], Vec<[Fp; 4]>, Vec<bool>) {
    let mut level: Vec<[Fp; 4]> = (0..1u64 << DEPTH).map(|i| leaf(&pre(i))).collect();
    let (mut sib, mut right, mut i) = (Vec::new(), Vec::new(), at);
    while level.len() > 1 {
        sib.push(level[i ^ 1]);
        right.push(i & 1 == 1);
        i >>= 1;
        level = level.chunks(2).map(|c| compress(&c[0], &c[1])).collect();
    }
    (level[0], sib, right)
}

fn trace(start: [Fp; 8], sib: &[[Fp; 4]], right: &[bool]) -> Vec<Vec<Fp>> {
    let mut cols = vec![Vec::new(); COLUMNS];
    let mut s = start;
    for row in 0..512 {
        let (k, r) = (row / PERIOD, row % PERIOD);
        let (sv, bit) = if r == OUT && k < sib.len() {
            (sib[k], right[k])
        } else {
            ([Fp::ZERO; 4], false)
        };
        let b = if bit { Fp::ONE } else { Fp::ZERO };
        for (j, col) in cols.iter_mut().enumerate() {
            col.push(match j {
                0..=7 => s[j],
                SIB..=11 => sv[j - SIB],
                _ => b,
            });
        }
        s = if r < OUT {
            p2::step(&s, r)
        } else {
            let o = [s[0], s[1], s[2], s[3]];
            let (l, rt) = if bit { (sv, o) } else { (o, sv) };
            [l[0], l[1], l[2], l[3], rt[0], rt[1], rt[2], rt[3]]
        };
    }
    cols
}

#[test]
fn a_slot_walks_to_its_root() {
    let at = 77;
    let (root, sib, right) = tree(at);
    let air = Member {
        pre: pre(at as u64),
        root,
    };
    let t = trace(air.pre, &sib, &right);
    let proof = prove(&air, &t, &P, b"path").expect("proves");
    assert_eq!(verify(&air, &proof, &P), Ok(()));
    let mut other = root;
    other[0] = other[0] + Fp::ONE;
    assert!(verify(
        &Member {
            pre: air.pre,
            root: other
        },
        &proof,
        &P
    )
    .is_err());
    let (_, sib2, right2) = tree(at ^ 1);
    assert_eq!(
        prove(&air, &trace(air.pre, &sib2, &right2), &P, b"path"),
        Err(ProveError::Unsatisfied)
    );
}
