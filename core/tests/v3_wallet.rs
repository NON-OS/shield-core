// Tests assert by panicking, so those lints are off here only.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used
)]

//! Two wallets on the v3 pool, each knowing only its own keys and the settled records:
//! Alice deposits ETH, pays Bob, and Bob withdraws. After every record each wallet's
//! scan finds exactly the notes it holds, unspent or spent, at their leaf positions; and
//! every record goes out as one `settle` call from the user's own account.

use nox_shield_core::v3::record::RECORD;
use nox_shield_core::v3::scan::{read, View};
use nox_shield_core::v3::transfer::{build, Plan};
use nox_shield_core::v3::{fee, hashes, settle};
use x_wing::{DecapsulationKey, Decapsulator, EncapsulationKey};

struct Wallet {
    sk: [u64; 4],
    pk: [u64; 4],
    dk: DecapsulationKey,
    ek: EncapsulationKey,
    view: View,
}

fn wallet(seed: u8) -> Wallet {
    let sk = [u64::from(seed), 2, 3, 4];
    let dk = DecapsulationKey::from([seed; 32]);
    let ek = dk.encapsulation_key().clone();
    Wallet { sk, pk: hashes::keys(&sk).1, dk, ek, view: View::default() }
}

fn plan<'a>(from: &Wallet, to: &'a Wallet) -> Plan<'a> {
    Plan {
        sk: from.sk,
        asset: [0; 20],
        inputs: [None, None],
        pay: 0,
        to_pk: to.pk,
        to_ek: &to.ek,
        change: [0, 0],
        fee: 0,
        tip: 0,
        amount_in: 0,
        amount_out: 0,
        counterparty: [0; 20],
        chain_id: 1,
        pool: [0x50; 20],
        payee: [0x70; 20],
    }
}

fn settle_all(record: &[u8], wallets: &mut [&mut Wallet]) {
    for w in wallets.iter_mut() {
        read(&mut w.view, record, &w.sk, &w.dk).expect("a settled record");
    }
    let call = settle::calldata(record, &[0xab; 100], &[0x70; 20]).unwrap();
    assert_eq!(&call[4..36], &{
        let mut x = [0u8; 32];
        x[31] = 96;
        x
    });
    assert!(call.len() > RECORD);
}

fn values(w: &Wallet) -> Vec<(u64, u64)> {
    w.view.unspent().iter().map(|o| (o.held.v, o.held.pos)).collect()
}

#[test]
fn deposit_pay_and_withdraw_seen_from_each_wallet() {
    let mut alice = wallet(1);
    let mut bob = wallet(2);

    let mut p = plan(&alice, &alice);
    p.pay = 1000;
    p.amount_in = 1000;
    p.counterparty = [0xa1; 20];
    let (deposit, _) = build(&p, &alice.view.tree).expect("deposit");
    assert_eq!(settle::value(Some(1000)), Some(1_003_000_000_000));
    settle_all(&deposit, &mut [&mut alice, &mut bob]);
    assert_eq!(values(&alice), vec![(1000, 0)]);
    assert!(values(&bob).is_empty());

    let note = alice.view.unspent()[0].held;
    let mut p = plan(&alice, &bob);
    p.inputs = [Some(note), None];
    p.pay = 300;
    p.change = [700, 0];
    let (pay, _) = build(&p, &alice.view.tree).expect("payment");
    settle_all(&pay, &mut [&mut alice, &mut bob]);
    assert_eq!(values(&alice), vec![(700, 5)]);
    assert_eq!(values(&bob), vec![(300, 4)]);

    let note = bob.view.unspent()[0].held;
    let mut p = plan(&bob, &bob);
    p.inputs = [Some(note), None];
    p.amount_out = 300;
    p.counterparty = [0xb2; 20];
    let (out, _) = build(&p, &bob.view.tree).expect("withdrawal");
    assert_eq!(fee::withdrawal(300).unwrap().receives, 299_100_000_000);
    settle_all(&out, &mut [&mut alice, &mut bob]);
    assert!(values(&bob).is_empty());
    assert_eq!(values(&alice), vec![(700, 5)]);
    assert_eq!(alice.view.tree.root(), bob.view.tree.root());
}

#[test]
fn a_record_out_of_order_is_refused() {
    let alice = wallet(1);
    let mut p = plan(&alice, &alice);
    p.pay = 5;
    p.amount_in = 5;
    let (r0, _) = build(&p, &alice.view.tree).expect("deposit");
    let mut view = View::default();
    read(&mut view, &r0, &alice.sk, &alice.dk).unwrap();
    assert!(read(&mut view, &r0, &alice.sk, &alice.dk).is_none());
}
