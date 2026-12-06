// NONOS Operating System (AGPL-3.0-or-later)
//! The format 8 attestation circuit against format 7's statement on the
//! fixture tree, and end to end through the format 8 engine.

use air8::attest::{trace, AttestAir, Statement, Witness, DEPTH};
use air8::poseidon::Params;
use stark8::stark::{prove, verify, Params as P8};
use stark8::Fp;
use stark_proofs::attest as f7;
use stark_proofs::crypto::stark::field::Fp as Fp7;

const PARAMS: P8 = P8 {
    log_blowup: 3,
    queries: 54,
    query_grind: 8,
    commit_grind: 4,
    deep_grind: 4,
    final_log: 3,
    log_arity: 1,
};

/// The fixture tree format 7's emitter builds, with the slot at `index`.
fn fixture(kind: u64, index: usize) -> (Statement, Witness) {
    let label = |s: &str| stark_proofs::crypto::stark::hash::keccak256(s.as_bytes());
    let digest = label("fixture slot");
    let mut level: Vec<[Fp7; 4]> = (0..1usize << DEPTH)
        .map(|i| {
            if i == index {
                f7::leaf(kind, &digest)
            } else {
                f7::leaf(f7::KIND_PAD, &label(&format!("pad {i}")))
            }
        })
        .collect();
    let (mut siblings, mut right, mut i) = (Vec::new(), Vec::new(), index);
    let h = stark_proofs::crypto::stark::air::Poseidon::new(5, [Fp7::ZERO; 4]);
    while level.len() > 1 {
        siblings.push(level[i ^ 1].map(|x| Fp::new(x.to_u64())));
        right.push(i & 1 == 1);
        i >>= 1;
        level = level.chunks(2).map(|p| h.compress(&p[0], &p[1])).collect();
    }
    let w = f7::words_of(&digest);
    let st = Statement {
        root: level[0].map(|x| Fp::new(x.to_u64())),
        digest: w.map(|x| Fp::new(x.to_u64())),
        kind,
    };
    (st, Witness { siblings, right })
}

#[test]
fn the_leaf_and_the_walk_match_format_7() {
    let p = Params::new();
    for (kind, index) in [(0, 3), (1, 77), (3, 200), (0, 255), (1, 0)] {
        let (st, w) = fixture(kind, index);
        let digest = stark_proofs::crypto::stark::hash::keccak256(b"fixture slot");
        assert_eq!(
            st.leaf(&p).map(|x| x.value()),
            f7::leaf(kind, &digest).map(|x| x.to_u64())
        );
        assert!(st.holds(&w, &p), "slot {index}");
    }
}

#[test]
fn every_kind_proves_and_verifies() {
    for (kind, index) in [(0, 3), (1, 77), (3, 200)] {
        let (st, w) = fixture(kind, index);
        let air = AttestAir::new(st);
        let t = trace(&st, &w, &air.p).expect("the witness walks to the root");
        let proof = prove(&air, &t, &PARAMS, b"attest entropy").expect("proves");
        assert_eq!(verify(&air, &proof, &PARAMS), Ok(()));
    }
}

#[test]
fn another_statement_is_refused() {
    let (st, w) = fixture(0, 3);
    let air = AttestAir::new(st);
    let proof = prove(
        &air,
        &trace(&st, &w, &air.p).unwrap(),
        &PARAMS,
        b"attest entropy",
    )
    .unwrap();
    let mut root = st;
    root.root[2] = root.root[2] + Fp::ONE;
    assert!(verify(&AttestAir::new(root), &proof, &PARAMS).is_err());
    let kind = Statement { kind: 1, ..st };
    assert!(verify(&AttestAir::new(kind), &proof, &PARAMS).is_err());
    let mut digest = st;
    digest.digest[0] = digest.digest[0] + Fp::ONE;
    assert!(verify(&AttestAir::new(digest), &proof, &PARAMS).is_err());
}

#[test]
fn a_witness_for_another_slot_does_not_make_a_trace() {
    let (st, mut w) = fixture(0, 3);
    w.right[0] = !w.right[0];
    assert!(trace(&st, &w, &Params::new()).is_none());
    assert!(Statement::from_words(&[0; 9]).is_some());
    assert!(Statement::from_words(&[0, 0, 0, 0, 0, 0, 0, 0, 2]).is_none());
    assert!(Statement::from_words(&[u64::MAX, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
}

#[test]
fn the_pinned_poseidon_constants_are_the_engines() {
    use nonos_stark::air::Poseidon as Engine;
    use nonos_stark::field::Fp as Fp7;
    use std::fmt::Write;
    let pinned = include_str!("../../spec/attest8/poseidon.txt");
    assert_eq!(air8::poseidon::Params::new().as_text(), pinned);
    // Format 7's matrix, read off its round on unit vectors with zero
    // constants (M · sbox(e_i) = M e_i, as 1^7 = 1), and its constants.
    let e = Engine::new(air8::poseidon::LOG_ROUNDS, [Fp7::ZERO; 4]);
    let cols: Vec<_> = (0..8)
        .map(|i| {
            let mut unit = [Fp7::ZERO; 8];
            unit[i] = Fp7::ONE;
            e.round_with_rc(&unit, &[Fp7::ZERO; 8])
        })
        .collect();
    let mut text = String::new();
    for j in 0..8 {
        for (i, col) in cols.iter().enumerate() {
            let _ = writeln!(text, "mds {j} {i} {}", col[j].to_u64());
        }
    }
    for r in 0..air8::poseidon::ROUNDS {
        for (i, v) in e.round_constant(r).iter().enumerate() {
            let _ = writeln!(text, "rc {r} {i} {}", v.to_u64());
        }
    }
    assert_eq!(text, pinned);
}
