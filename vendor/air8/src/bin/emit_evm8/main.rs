// NONOS Operating System (AGPL-3.0-or-later)
//! The on-chain verifier's constants and a pinned proof at the measurement
//! set: the attestation statement of format 7's kernel slot, ρ = 2^-12, 13
//! queries after 28 bits, 20-bit fold and DEEP grinds, a last layer below 8,
//! four-ary Merkle trees (`stark_params::points::EVM8_ATTEST`).
//!
//!     emit_evm8 <constants.sol> <proof-dir>

use air8::attest::{trace, AttestAir, Statement, Witness, DEPTH};
use air8::poseidon::{Params as Poseidon, RATE};
use stark8::fp::Fp;
use stark8::keccak::keccak256;
use stark8::stark::{prove, verify, Params};
use stark8::wire::{encode, Shape};

mod constants;

pub const EVM8: Params = Params {
    log_blowup: 12,
    queries: 13,
    query_grind: 28,
    commit_grind: 20,
    deep_grind: 20,
    final_log: 3,
    log_arity: 2,
};

fn words(d: &[u8; 32]) -> [Fp; RATE] {
    core::array::from_fn(|i| {
        Fp::new(u64::from_le_bytes(
            d[8 * i..8 * i + 8].try_into().unwrap_or([0; 8]),
        ))
    })
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (sol, dir) = (
        a.get(1).expect("constants.sol"),
        a.get(2).expect("proof dir"),
    );
    let p = Poseidon::new();
    let digest = |s: &str| keccak256(s.as_bytes());
    let leaf = |kind: u64, d: &[u8; 32]| {
        Statement {
            root: [Fp::ZERO; RATE],
            digest: words(d),
            kind,
        }
        .leaf(&p)
    };
    let mut level: Vec<[Fp; RATE]> = (0..1usize << DEPTH)
        .map(|i| match i {
            3 => leaf(0, &digest("fixture kernel")),
            77 => leaf(1, &digest("fixture capsule")),
            200 => leaf(3, &digest("fixture bootloader")),
            _ => leaf(2, &digest(&format!("fixture pad {i}"))),
        })
        .collect();
    let (mut siblings, mut right, mut i) = (Vec::new(), Vec::new(), 3usize);
    while level.len() > 1 {
        siblings.push(level[i ^ 1]);
        right.push(i & 1 == 1);
        i >>= 1;
        level = level.chunks(2).map(|c| p.compress(&c[0], &c[1])).collect();
    }
    let st = Statement {
        root: level[0],
        digest: words(&digest("fixture kernel")),
        kind: 0,
    };
    let air = AttestAir::new(st);
    let t = trace(&st, &Witness { siblings, right }, &air.p).expect("a slot");
    let proof = prove(&air, &t, &EVM8, b"evm8").expect("proves");
    assert_eq!(verify(&air, &proof, &EVM8), Ok(()));
    let bytes = encode(&proof);
    std::fs::create_dir_all(dir).expect("dir");
    std::fs::write(format!("{dir}/proof.bin"), &bytes).expect("proof");
    let ws: Vec<String> = st.words().iter().map(u64::to_string).collect();
    std::fs::write(
        format!("{dir}/publics.json"),
        format!("{{\"publics\": [{}]}}\n", ws.join(", ")),
    )
    .expect("publics");
    let s = Shape::of(&air, &EVM8).expect("shape");
    let sol_text = constants::text(&air, &p, &EVM8);
    std::fs::write(sol, sol_text).expect("constants");
    println!(
        "proof {} bytes, folds {}, chunks {}",
        bytes.len(),
        s.folds,
        s.chunks
    );
}
