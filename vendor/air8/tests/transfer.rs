// NONOS Operating System (AGPL-3.0-or-later)
//! The v4 transfer AIR end to end: an honest transfer with two queued leaves
//! proves and verifies; every word the circuit constrains is enforced; a
//! dummy input proves and must be worth nothing; a transfer may spend a
//! queue leaf it inserts, against R′, but never one of its own outputs.

use air8::shield::air::TransferAir;
use air8::shield::fixture::{d, example, place};
use air8::shield::hash::{pk, tag, Digest};
use air8::shield::layout::public::*;
use air8::shield::trace::trace;
use air8::shield::witness::Witness;
use stark8::stark::{prove, verify, Params, ProveError};

const P: Params = Params {
    log_blowup: 3,
    queries: 20,
    query_grind: 4,
    commit_grind: 2,
    deep_grind: 2,
    final_log: 3,
    log_arity: 1,
};

fn proves(w: &Witness) -> Result<(), ProveError> {
    let air = TransferAir::new(&w.words()).expect("words in range");
    let proof = prove(&air, &trace(w), &P, b"transfer v4")?;
    assert_eq!(verify(&air, &proof, &P), Ok(()));
    Ok(())
}

#[test]
fn an_honest_transfer_proves_and_verifies() {
    let w = example();
    assert_eq!(proves(&w), Ok(()));
    let air = TransferAir::new(&w.words()).unwrap();
    let proof = prove(&air, &trace(&w), &P, b"transfer v4").unwrap();
    let mut words = w.words();
    words[FEE] += 1;
    assert!(verify(&TransferAir::new(&words).unwrap(), &proof, &P).is_err());
}

/// The words it only binds (chain, pool, payee, counterparty, the
/// ciphertext's hash) leave the trace provable; the transcript binds them.
#[test]
fn every_constrained_word_is_enforced() {
    let w = example();
    let t = trace(&w);
    let mut constrained = vec![
        N,
        FEE,
        TIP,
        AMOUNT_IN,
        AMOUNT_OUT,
        ASSET,
        ASSET + 1,
        ASSET + 2,
    ];
    for at in [
        R_OLD, R_MEM, R_NEW, NF[0], NF[1], CM[0], CM[1], CM[2], Q[0], Q[1], Q[2], Q[3],
    ] {
        constrained.extend(at..at + 4);
    }
    for i in 0..WORDS {
        let mut words = w.words();
        words[i] = (words[i] + 1) % stark8::fp::P;
        let air = TransferAir::new(&words).unwrap();
        let r = prove(&air, &t, &P, b"transfer v4").err();
        if constrained.contains(&i) {
            assert_eq!(r, Some(ProveError::Unsatisfied), "word {i}");
        } else {
            assert_eq!(r, None, "word {i} is only bound");
        }
    }
}

#[test]
fn a_dummy_input_proves_and_must_be_worth_nothing() {
    let mut w = example();
    w.inputs[1].dummy = true;
    w.inputs[1].v = 0;
    w.inputs[1].seed = d([9, 9, 9, 9]);
    (w.fee, w.tip, w.outputs[2].v) = (0, 0, 0);
    assert_eq!(proves(&w), Ok(()));
    w.inputs[1].v = 7;
    w.outputs[2].v = 7;
    assert!(proves(&w).is_err());
}

#[test]
fn asset_limbs_past_their_widths_are_refused() {
    let mut words = example().words();
    words[ASSET + 2] = 1 << 48;
    assert!(TransferAir::new(&words).is_none());
    words[ASSET + 2] = (1 << 48) - 1;
    assert!(TransferAir::new(&words).is_some());
}

/// Input 0 spends the note at leaf 8n + slot of the subtree this transfer
/// inserts: queue leaf `slot` for slot < 4, else output 0 or 1 (slot 4 or
/// 5, the outputs in the transfer asset), made the spender's note worth `v`.
fn spend_inserted(slot: u64, v: u64) -> Witness {
    let mut w = example();
    let r: Digest = d([77, 1, 2, 3]);
    w.inputs[0].r = r;
    w.inputs[0].v = v;
    w.inputs[0].pos = 8 * w.n + slot;
    let mine = tag(&pk(&w.nk()), &r);
    if slot < 4 {
        w.queue[slot as usize] = w.cm_in(0);
    } else {
        // Outputs 0 and 1 are in the transfer asset: the spent one carries
        // the whole value and the other none, so the transfer balances.
        let j = slot as usize - 4;
        w.outputs[1 - j].v = 0;
        w.outputs[j] = air8::shield::witness::Output { t: mine, v };
    }
    let before = [(5u64, example().cm_in(0)), (9, w.cm_in(1))];
    let base = 8 * w.n;
    let mut after: Vec<(u64, Digest)> = w
        .queue
        .iter()
        .enumerate()
        .map(|(j, q)| (base + j as u64, *q))
        .collect();
    after.extend((0..3).map(|j| (base + 4 + j as u64, w.cm_out(j))));
    place(&mut w, &before, &after);
    w
}

#[test]
fn a_transfer_may_spend_a_queue_leaf_it_inserts() {
    for slot in [0, 3] {
        let w = spend_inserted(slot, 500);
        let words = w.words();
        assert_eq!(
            words[R_MEM..R_MEM + 4],
            words[R_NEW..R_NEW + 4],
            "slot {slot}"
        );
        assert_eq!(proves(&w), Ok(()), "slot {slot}");
    }
}

#[test]
fn a_transfer_may_not_spend_its_own_output() {
    for slot in [4, 5] {
        let w = spend_inserted(slot, 200);
        let words = w.words();
        assert_eq!(
            words[R_MEM..R_MEM + 4],
            words[R_NEW..R_NEW + 4],
            "slot {slot}"
        );
        assert_eq!(proves(&w), Err(ProveError::Unsatisfied), "slot {slot}");
    }
}
