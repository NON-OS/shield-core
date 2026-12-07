// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One v3 transfer, built and proved on the device: the record the pool reads, the
//! format 8 witness, and the proof. The builder draws the payment blinding and any dummy
//! seed fresh, derives the change blindings and the seal from the sender's outgoing key,
//! seals the payment to its recipient, and refuses to prove unless the record's 66 public
//! words are exactly the witness's.

use air8::shield_v3::air::TransferAir;
use air8::shield_v3::hash::Digest;
use air8::shield_v3::trace::trace;
use air8::shield_v3::witness::{Input, Output, Witness};
use sha3::{Digest as _, Keccak256};
use stark8::hash::Keccak25;
use stark8::stark::{prove_with, Params};
use stark8::wire::encode_compact;
use stark8::Fp;
use x_wing::EncapsulationKey;

use super::hashes::{asset_id, commit, commit_id, dummy_nullifier, keys, nullifier};
use super::record::{public_words, Record, HEADER, NOTES};
use super::tree::Tree;
use super::{payment, seal, P};
use crate::entropy::fill;

/// The format 8 transfer parameters the pool's verifier checks: NON-OS/STARKs' T1 set
/// (`t1lab/src/bin/emit_t1_transfer.rs`), at least 100 provable bits.
pub const T1: Params = Params {
    log_blowup: 6,
    queries: 25,
    query_grind: 26,
    commit_grind: 20,
    deep_grind: 20,
    final_log: 6,
    log_arity: 1,
};

/// A note the sender holds: its value, blinding and leaf position.
#[derive(Clone, Copy)]
pub struct Held {
    pub v: u64,
    pub rho: [u64; 4],
    pub pos: u64,
}

/// What a transfer does. Input 0 and outputs 0 and 1 are in `asset`; input 1 and output
/// 2 are in ETH. `None` is a dummy input. Output 0 pays `pay` to `to_pk`; outputs 1 and 2
/// are the sender's change.
pub struct Plan<'a> {
    pub sk: [u64; 4],
    pub asset: [u8; 20],
    pub inputs: [Option<Held>; 2],
    pub pay: u64,
    pub to_pk: [u64; 4],
    pub to_ek: &'a EncapsulationKey,
    pub change: [u64; 2],
    pub relay: u64,
    pub tip: u64,
    pub amount_in: u64,
    pub amount_out: u64,
    pub counterparty: [u8; 20],
    pub chain_id: u64,
    pub pool: [u8; 20],
    pub payee: [u8; 20],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    Unbalanced,
    Entropy,
    Tree,
    Record,
    Seal,
    Words,
    Prove,
}

fn field4() -> Result<[u64; 4], TransferError> {
    let mut out = [0u64; 4];
    for limb in out.iter_mut() {
        loop {
            let mut b = [0u8; 8];
            fill(&mut b).map_err(|_| TransferError::Entropy)?;
            let x = u64::from_be_bytes(b);
            if x < P {
                *limb = x;
                break;
            }
        }
    }
    Ok(out)
}

fn d(x: &[u64; 4]) -> Digest {
    x.map(Fp::new)
}

fn balanced(p: &Plan) -> bool {
    let v = |i: usize| p.inputs.get(i).copied().flatten().map_or(0u128, |h| u128::from(h.v));
    let [c1, c2] = p.change.map(u128::from);
    let (pay, relay, tip) = (u128::from(p.pay), u128::from(p.relay), u128::from(p.tip));
    let (a_in, a_out) = (u128::from(p.amount_in), u128::from(p.amount_out));
    let lhs_a = v(0).checked_add(a_in);
    let rhs_a = pay.checked_add(c1).and_then(|x| x.checked_add(a_out));
    let rhs_b = c2.checked_add(relay).and_then(|x| x.checked_add(tip));
    if asset_id(&p.asset) == 1 {
        lhs_a == rhs_a && Some(v(1)) == rhs_b
    } else {
        lhs_a.and_then(|l| l.checked_add(v(1)))
            == rhs_a.and_then(|r| rhs_b.and_then(|b| r.checked_add(b)))
    }
}

/// The record and the witness of a transfer inserted at the tree's next index.
pub fn build(p: &Plan, tree: &Tree) -> Result<(Vec<u8>, Witness), TransferError> {
    if !balanced(p) {
        return Err(TransferError::Unbalanced);
    }
    let (nk, pk) = keys(&p.sk);
    let ovk = seal::ovk(&nk).ok_or(TransferError::Seal)?;
    let n = tree.count();
    let id = asset_id(&p.asset);
    let mut inputs = Vec::with_capacity(2);
    let mut nfs = [[0u8; 32]; 2];
    for ((slot, held), nf) in (0usize..).zip(p.inputs).zip(nfs.iter_mut()) {
        let in_id = if slot == 0 { id } else { 0 };
        let input = match held {
            Some(h) => {
                let cm = commit_id(&pk, h.v, in_id, &h.rho);
                *nf = nullifier(&nk, &cm, h.pos);
                let siblings = tree.path(h.pos).ok_or(TransferError::Tree)?;
                Input {
                    dummy: false,
                    v: h.v,
                    rho: d(&h.rho),
                    pos: h.pos,
                    siblings,
                    seed: [Fp::ZERO; 4],
                }
            }
            None => {
                let seed = field4()?;
                *nf = dummy_nullifier(&seed);
                Input {
                    dummy: true,
                    v: 0,
                    rho: [Fp::ZERO; 4],
                    pos: 0,
                    siblings: vec![[Fp::ZERO; 4]; 32],
                    seed: d(&seed),
                }
            }
        };
        inputs.push(input);
    }
    let rho0 = field4()?;
    let cm0 = commit(&p.to_pk, p.pay, &p.asset, &rho0);
    let [rho1, rho2] = seal::blindings(&ovk, &nfs[0], &nfs[1], &cm0).ok_or(TransferError::Seal)?;
    let cm = [
        cm0,
        commit(&pk, p.change[0], &p.asset, &rho1),
        commit(&pk, p.change[1], &[0u8; 20], &rho2),
    ];
    let mut next = tree.clone();
    let new_root = next.insert(&cm);
    let index = u32::try_from(n).map_err(|_| TransferError::Record)?;
    let mut rec = Record {
        insert_index: index,
        root_index: index,
        new_root,
        nf: nfs,
        cm,
        relay: p.relay,
        tip: p.tip,
        asset: p.asset,
        amount_in: p.amount_in,
        amount_out: p.amount_out,
        counterparty: p.counterparty,
        notes: vec![0u8; NOTES],
    };
    let raw = rec.encode().map_err(|_| TransferError::Record)?;
    let header: [u8; HEADER] =
        raw.get(..HEADER).and_then(|h| h.try_into().ok()).ok_or(TransferError::Record)?;
    let key = seal::seal_key(&ovk, &header).ok_or(TransferError::Seal)?;
    let sealed = seal::seal(&key, &[p.pay, p.change[0], p.change[1]]).ok_or(TransferError::Seal)?;
    let blob = payment::seal(p.pay, id, &rho0, p.to_ek, &cm0).map_err(|_| TransferError::Seal)?;
    rec.notes = [blob.as_slice(), sealed.as_slice()].concat();
    let raw = rec.encode().map_err(|_| TransferError::Record)?;
    let c: [u8; 32] = Keccak256::digest(&rec.notes).into();
    let root = tree.root();
    let words = public_words(&rec, p.chain_id, &p.pool, &p.payee, &root, &root, &c);
    let mut asset_limbs = [Fp::ZERO; 5];
    for (l, w) in asset_limbs.iter_mut().zip(words.iter().skip(48)) {
        *l = Fp::new(*w);
    }
    // The words the circuit only binds, and R_mem too when both inputs are dummies: no
    // path then reads it, and the pool takes it from its ring.
    let both_dummy = p.inputs.iter().all(Option::is_none);
    let free = (0usize..11).chain(53..66).chain(if both_dummy { 15..19 } else { 0..0 });
    let bound = free.filter_map(|i| words.get(i).map(|&w| (i, w))).collect();
    let outputs = [(p.to_pk, p.pay, rho0), (pk, p.change[0], rho1), (pk, p.change[1], rho2)]
        .map(|(o_pk, v, rho)| Output { pk: d(&o_pk), v, rho: d(&rho) });
    let inputs: [Input; 2] = inputs.try_into().map_err(|_| TransferError::Record)?;
    let w = Witness {
        sk: d(&p.sk),
        asset: asset_limbs,
        inputs,
        outputs,
        n,
        insert_siblings: tree.insert_siblings(),
        bound,
        // The AIR names the record's relay word `fee`.
        fee: p.relay,
        tip: p.tip,
        amount_in: p.amount_in,
        amount_out: p.amount_out,
    };
    if w.words() != words {
        return Err(TransferError::Words);
    }
    Ok((raw, w))
}

/// The proof of a built transfer, in the compact wire the pool's verifier reads.
pub fn prove(w: &Witness) -> Result<Vec<u8>, TransferError> {
    let air = TransferAir::new(&w.words()).ok_or(TransferError::Words)?;
    let mut entropy = [0u8; 32];
    fill(&mut entropy).map_err(|_| TransferError::Entropy)?;
    let proof = prove_with::<Keccak25, _>(&air, &trace(w), &T1, &entropy)
        .map_err(|_| TransferError::Prove)?;
    encode_compact::<Keccak25, _>(&air, &T1, &proof).ok_or(TransferError::Prove)
}
