// Tests assert by panicking, so those lints are off here only.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used
)]

//! One v3 transfer end to end on the device side: a sender holding two notes in a tree
//! pays a recipient, the record's public words are the witness's, the recipient opens its
//! payment, the sender recovers both change notes from the record alone, and the proof
//! the wallet makes verifies under the format 8 transfer AIR.

use air8::shield_v3::air::TransferAir;
use nox_shield_core::notes::xwing::Opened;
use nox_shield_core::v3::record::{Record, HEADER, PAYMENT};
use nox_shield_core::v3::transfer::{build, prove, Held, Plan, TransferError, T1};
use nox_shield_core::v3::tree::Tree;
use nox_shield_core::v3::{hashes, payment, seal};
use stark8::hash::Keccak25;
use stark8::stark::verify_with;
use stark8::wire::decode_compact;
use x_wing::{DecapsulationKey, Decapsulator};

const TOKEN: [u8; 20] = [0x4e; 20];

fn word(x: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[31] = x;
    w
}

struct World {
    tree: Tree,
    sk: [u64; 4],
    notes: [Held; 2],
}

fn world() -> World {
    let sk = [11, 22, 33, 44];
    let (_, pk) = hashes::keys(&sk);
    let a = Held { v: 500, rho: [5, 1, 2, 3], pos: 5 };
    let b = Held { v: 300, rho: [9, 1, 2, 3], pos: 10 };
    let mut tree = Tree::default();
    tree.insert(&[word(1), word(2), word(3)]);
    tree.insert(&[word(4), hashes::commit(&pk, a.v, &TOKEN, &a.rho), word(5)]);
    tree.insert(&[word(6), word(7), hashes::commit(&pk, b.v, &[0; 20], &b.rho)]);
    World { tree, sk, notes: [a, b] }
}

fn plan<'a>(w: &World, to_pk: [u64; 4], ek: &'a x_wing::EncapsulationKey) -> Plan<'a> {
    Plan {
        sk: w.sk,
        asset: TOKEN,
        inputs: [Some(w.notes[0]), Some(w.notes[1])],
        pay: 200,
        to_pk,
        to_ek: ek,
        change: [300, 285],
        relay: 10,
        tip: 5,
        amount_in: 0,
        amount_out: 0,
        counterparty: [0; 20],
        chain_id: 1,
        pool: [0x50; 20],
        payee: [0x70; 20],
    }
}

#[test]
fn a_transfer_builds_opens_recovers_and_proves() {
    let w = world();
    let (_, to_pk) = hashes::keys(&[7, 7, 7, 7]);
    let dk = DecapsulationKey::from([0x21u8; 32]);
    let ek = dk.encapsulation_key().clone();
    let (raw, witness) = build(&plan(&w, to_pk, &ek), &w.tree).expect("builds");
    let rec = Record::decode(&raw).expect("the pool's shape");
    assert_eq!(rec.insert_index, 3);

    match payment::open(&rec.notes[..PAYMENT], &dk, &rec.cm[0], &to_pk) {
        Opened::Note(o) => assert_eq!((o.value, o.asset_id), (200, 1)),
        _ => panic!("the recipient cannot open its payment"),
    }

    let (nk, pk) = hashes::keys(&w.sk);
    let ovk = seal::ovk(&nk).unwrap();
    let header: [u8; HEADER] = raw[..HEADER].try_into().unwrap();
    let blob: [u8; 48] = rec.notes[PAYMENT..].try_into().unwrap();
    let values =
        seal::open(&seal::seal_key(&ovk, &header).unwrap(), &blob).expect("the sender's seal");
    assert_eq!(values, [200, 300, 285]);
    let [r1, r2] = seal::blindings(&ovk, &rec.nf[0], &rec.nf[1], &rec.cm[0]).unwrap();
    assert_eq!(hashes::commit(&pk, values[1], &TOKEN, &r1), rec.cm[1]);
    assert_eq!(hashes::commit(&pk, values[2], &[0; 20], &r2), rec.cm[2]);

    let proof = prove(&witness).expect("proves");
    let air = TransferAir::new(&witness.words()).unwrap();
    let back = decode_compact::<Keccak25, _>(&proof, &air, &T1).expect("decodes");
    assert_eq!(verify_with::<Keccak25, _>(&air, &back, &T1), Ok(()));
    println!("proof {} bytes", proof.len());
}

#[test]
fn an_unbalanced_transfer_is_refused_before_proving() {
    let w = world();
    let dk = DecapsulationKey::from([0x21u8; 32]);
    let ek = dk.encapsulation_key().clone();
    let mut p = plan(&w, [1, 2, 3, 4], &ek);
    p.change = [301, 285];
    assert_eq!(build(&p, &w.tree).err(), Some(TransferError::Unbalanced));
}

#[test]
fn an_eth_transfer_balances_as_one_asset() {
    let w = world();
    let dk = DecapsulationKey::from([0x21u8; 32]);
    let ek = dk.encapsulation_key().clone();
    let mut p = plan(&w, [1, 2, 3, 4], &ek);
    p.asset = [0; 20];
    p.inputs = [None, Some(w.notes[1])];
    p.pay = 200;
    p.change = [0, 85];
    assert!(build(&p, &w.tree).is_ok());
}

#[test]
fn a_deposit_with_two_dummy_inputs_proves() {
    let w = world();
    let dk = DecapsulationKey::from([0x21u8; 32]);
    let ek = dk.encapsulation_key().clone();
    let (_, own_pk) = hashes::keys(&w.sk);
    let mut p = plan(&w, own_pk, &ek);
    p.asset = [0; 20];
    p.inputs = [None, None];
    p.pay = 1000;
    p.change = [0, 0];
    p.relay = 0;
    p.tip = 0;
    p.amount_in = 1000;
    p.counterparty = [0xa1; 20];
    let (_, witness) = build(&p, &w.tree).expect("builds");
    let proof = prove(&witness).expect("proves");
    let air = TransferAir::new(&witness.words()).unwrap();
    let back = decode_compact::<Keccak25, _>(&proof, &air, &T1).expect("decodes");
    assert_eq!(verify_with::<Keccak25, _>(&air, &back, &T1), Ok(()));
}
