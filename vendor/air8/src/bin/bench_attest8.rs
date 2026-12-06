// NONOS Operating System (AGPL-3.0-or-later)
//! One format 8 attestation proof at the pinned set, for the benchmark table:
//! a slot of a 256-leaf fixture tree, fixed entropy. Prints the encoded size
//! and the prover's wall time, then the verifier's.
//!
//!     bench_attest8

use air8::attest::{trace, AttestAir, Statement, Witness, DEPTH};
use air8::poseidon::{Params, RATE};
use stark8::stark::{prove, verify, FORMAT8};
use stark8::wire::encode;
use stark8::Fp;
use std::time::Instant;

fn main() {
    let p = Params::new();
    let slot = 3usize;
    let leaf = Statement {
        root: [Fp::ZERO; RATE],
        digest: [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)],
        kind: 0,
    };
    let mut level: Vec<[Fp; RATE]> = (0..1u64 << DEPTH)
        .map(|i| {
            if i as usize == slot {
                leaf.leaf(&p)
            } else {
                [Fp::new(i), Fp::ONE, Fp::ZERO, Fp::ZERO]
            }
        })
        .collect();
    let (mut siblings, mut right, mut i) = (Vec::new(), Vec::new(), slot);
    while level.len() > 1 {
        siblings.push(level[i ^ 1]);
        right.push(i & 1 == 1);
        i >>= 1;
        level = level.chunks(2).map(|c| p.compress(&c[0], &c[1])).collect();
    }
    let st = Statement {
        root: level[0],
        ..leaf
    };
    let air = AttestAir::new(st);
    let t = trace(&st, &Witness { siblings, right }, &air.p).expect("a slot");
    let start = Instant::now();
    let proof = prove(&air, &t, &FORMAT8, b"bench").expect("proves");
    let proved = start.elapsed().as_secs_f64();
    let bytes = encode(&proof);
    println!("proved {} bytes in {proved:.3} s", bytes.len());
    let start = Instant::now();
    assert_eq!(verify(&air, &proof, &FORMAT8), Ok(()));
    println!("verified in {:.1} ms", start.elapsed().as_secs_f64() * 1e3);
}
