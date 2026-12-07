// NONOS Operating System (AGPL-3.0-or-later)
//! The v3 transfer AIR (`shield_v3`, kept as a fixture for the pool's v3
//! tests) end to end: an honest transfer (two notes of a sparse
//! tree, three outputs, the insert) proves and verifies; a dummy input
//! proves; a changed public word is refused.

use air8::shield_v3::air::TransferAir;

use air8::shield_v3::trace::trace;
use air8::shield_v3::witness::sparse;
use stark8::stark::{prove, verify, Params};
use stark8::Fp;

const P: Params = Params {
    log_blowup: 3,
    queries: 20,
    query_grind: 4,
    commit_grind: 2,
    deep_grind: 2,
    final_log: 3,
    log_arity: 1,
};

mod common;
use common::{d, witness};

#[test]
fn an_honest_transfer_proves_and_verifies() {
    let w = witness();
    let air = TransferAir::new(&w.words()).unwrap();
    let proof = prove(&air, &trace(&w), &P, b"transfer").expect("proves");
    assert_eq!(verify(&air, &proof, &P), Ok(()));
    let mut words = w.words();
    words[44] += 1;
    let other = TransferAir::new(&words).unwrap();
    assert!(verify(&other, &proof, &P).is_err());
}

/// Every public word the circuit constrains is enforced: the trace of one
/// transfer does not prove another's words. The words it only binds (chain,
/// pool, payee, the asset's address beyond its id, counterparty, the
/// ciphertext's hash) leave it provable, and the transcript binds them.
#[test]
fn every_constrained_word_is_enforced() {
    use air8::shield_v3::layout::public::*;
    use stark8::stark::ProveError;
    let w = witness();
    let t = trace(&w);
    let mut constrained = vec![N, FEE, TIP, AMOUNT_IN, AMOUNT_OUT];
    for at in [R_OLD, R_MEM, R_NEW, NF[0], NF[1], CM[0], CM[1], CM[2]] {
        constrained.extend(at..at + 4);
    }
    for i in 0..WORDS {
        let mut words = w.words();
        words[i] = (words[i] + 1) % stark8::fp::P;
        let air = TransferAir::new(&words).unwrap();
        let r = prove(&air, &t, &P, b"transfer").err();
        if constrained.contains(&i) {
            assert_eq!(r, Some(ProveError::Unsatisfied), "word {i}");
        } else {
            assert_eq!(r, None, "word {i} is only bound");
        }
    }
}

#[test]
fn a_dummy_input_proves_and_must_be_worth_nothing() {
    let mut w = witness();
    w.inputs[1].dummy = true;
    w.inputs[1].v = 0;
    w.inputs[1].seed = d([9, 9, 9, 9]);
    (w.fee, w.tip, w.outputs[2].v) = (0, 0, 0);
    let air = TransferAir::new(&w.words()).unwrap();
    let proof = prove(&air, &trace(&w), &P, b"dummy").expect("proves");
    assert_eq!(verify(&air, &proof, &P), Ok(()));
    // A dummy carrying value, balanced by an output, does not prove.
    w.inputs[1].v = 7;
    w.outputs[2].v = 7;
    let air = TransferAir::new(&w.words()).unwrap();
    assert!(prove(&air, &trace(&w), &P, b"dummy").is_err());
}

#[test]
fn unbalanced_values_do_not_prove() {
    let mut w = witness();
    w.outputs[1].v += 1;
    let air = TransferAir::new(&w.words()).unwrap();
    assert!(prove(&air, &trace(&w), &P, b"unbalanced").is_err());
}

#[test]
fn values_are_below_2_61() {
    use air8::shield_v3::layout::{public, VALUE_LIMIT};
    let mut w = witness();
    // An output of 2^61, balanced, does not prove.
    (w.inputs[0].v, w.outputs[0].v, w.outputs[1].v) = (VALUE_LIMIT + 100, VALUE_LIMIT, 100);
    let air = TransferAir::new(&w.words()).unwrap();
    assert!(prove(&air, &trace(&w), &P, b"limit").is_err());
    // A fee of 2^61 is refused before any proof.
    let mut words = witness().words();
    words[public::FEE] = VALUE_LIMIT;
    assert!(TransferAir::new(&words).is_none());
}

#[test]
fn an_eth_transfer_balances_as_one_asset_and_both_inputs_may_be_dummies() {
    let mut w = witness();
    w.asset = [Fp::ZERO; 5];
    // Input 1 alone pays more than output 2, the fee and the tip; input 0
    // covers less than outputs 0 and 1: only the sum balances.
    (w.inputs[0].v, w.inputs[1].v) = (400, 400);
    let (paths, _) = sparse(&[(5, w.cm_in(0)), (9, w.cm_in(1))], 32, 0);
    w.inputs[0].siblings = paths[0].clone();
    w.inputs[1].siblings = paths[1].clone();
    let air = TransferAir::new(&w.words()).unwrap();
    let proof = prove(&air, &trace(&w), &P, b"eth").expect("proves");
    assert_eq!(verify(&air, &proof, &P), Ok(()));
    let mut w = witness();
    for i in 0..2 {
        (w.inputs[i].dummy, w.inputs[i].v, w.inputs[i].seed) = (true, 0, d([i as u64; 4]));
    }
    (w.amount_in, w.fee, w.tip) = (785, 0, 0);
    w.outputs[2].v = 0;
    w.amount_in = 500;
    let air = TransferAir::new(&w.words()).unwrap();
    let proof = prove(&air, &trace(&w), &P, b"deposit").expect("a deposit proves");
    assert_eq!(verify(&air, &proof, &P), Ok(()));
}

/// The words the circuit only binds: flipping any one of them makes the
/// honest proof fail verification, so the payee, the pool, the chain, the
/// counterparty and the ciphertext cannot be redirected.
#[test]
fn every_bound_word_is_bound_by_the_transcript() {
    let w = witness();
    let air = TransferAir::new(&w.words()).unwrap();
    let proof = prove(&air, &trace(&w), &P, b"bound").unwrap();
    let bound: Vec<usize> = (0..11).chain(48..66).collect();
    for i in bound {
        let mut words = w.words();
        words[i] = (words[i] + 1) % stark8::fp::P;
        let other = TransferAir::new(&words).unwrap();
        assert!(verify(&other, &proof, &P).is_err(), "word {i}");
    }
}

/// An ETH transfer whose one real input (slot 1) pays the payment, the
/// change and the fee proves; the same notes with the transfer asset a
/// token do not balance.
#[test]
fn one_eth_note_pays_everything_only_in_eth() {
    for (asset, ok) in [
        ([Fp::ZERO; 5], true),
        ([7u64, 8, 9, 10, 11].map(Fp::new), false),
    ] {
        let mut w = witness();
        w.asset = asset;
        (w.inputs[0].dummy, w.inputs[0].v, w.inputs[0].seed) = (true, 0, d([3; 4]));
        w.inputs[1].v = 1000;
        (w.outputs[0].v, w.outputs[1].v, w.outputs[2].v) = (600, 0, 385);
        let (paths, _) = sparse(&[(5, w.cm_in(0)), (9, w.cm_in(1))], 32, 0);
        w.inputs[0].siblings = paths[0].clone();
        w.inputs[1].siblings = paths[1].clone();
        let air = TransferAir::new(&w.words()).unwrap();
        let r = prove(&air, &trace(&w), &P, b"eth");
        assert_eq!(r.is_ok(), ok, "asset {asset:?}");
        if let Ok(p) = r {
            assert_eq!(verify(&air, &p, &P), Ok(()));
        }
    }
}

/// The asset id is not the prover's: notes hashed as ETH, one paying
/// everything, published with a token's asset words, make a proof valid for
/// an AIR whose id is forced to 0, and the AIR the words give refuses it.
#[test]
fn a_token_proof_with_the_id_forced_to_zero_is_refused() {
    let mut w = witness();
    w.asset = [Fp::ZERO; 5];
    (w.inputs[0].dummy, w.inputs[0].v, w.inputs[0].seed) = (true, 0, d([3; 4]));
    w.inputs[1].v = 1000;
    (w.outputs[0].v, w.outputs[1].v, w.outputs[2].v) = (600, 0, 385);
    let (paths, _) = sparse(&[(5, w.cm_in(0)), (9, w.cm_in(1))], 32, 0);
    w.inputs[0].siblings = paths[0].clone();
    w.inputs[1].siblings = paths[1].clone();
    let mut words = w.words();
    words[48..53].copy_from_slice(&[7, 8, 9, 10, 11]);
    let forced = TransferAir::with_forced_id(&words, 0).unwrap();
    let proof = prove(&forced, &trace(&w), &P, b"forged").expect("proves under id 0");
    assert_eq!(verify(&forced, &proof, &P), Ok(()));
    let honest = TransferAir::new(&words).unwrap();
    assert!(verify(&honest, &proof, &P).is_err());
}
