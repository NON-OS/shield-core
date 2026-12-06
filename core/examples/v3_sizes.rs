// An example panics on a bad argument and does plain arithmetic on its own constants,
// so those lints are off here only.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division
)]

//! Measures whether a v3 settlement's size depends on what it carries. It builds and proves
//! transfers of different values, a deposit with two dummy inputs, and the same transfer
//! twice, and prints the record and proof size of each. A record is 1,506 bytes by its
//! layout; this measures the proof.
//!
//!     cargo run --release --example v3_sizes

use nox_shield_core::v3::hashes;
use nox_shield_core::v3::transfer::{build, prove, Held, Plan};
use nox_shield_core::v3::tree::Tree;
use x_wing::{DecapsulationKey, Decapsulator};

const POOL: [u8; 20] = [0x5e; 20];
const TOKEN: [u8; 20] = [0x4e; 20];
const PAYEE: [u8; 20] = [0x70; 20];

fn word(x: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[31] = x;
    w
}

fn main() {
    let sk = [11, 22, 33, 44];
    let (_, pk) = hashes::keys(&sk);
    let dk = DecapsulationKey::from([0x21u8; 32]);
    let ek = dk.encapsulation_key().clone();
    let (_, to_pk) = hashes::keys(&[7, 7, 7, 7]);
    let base = |inputs, pay, change, amount_in| Plan {
        sk,
        asset: TOKEN,
        inputs,
        pay,
        to_pk,
        to_ek: &ek,
        change,
        relay: 0,
        tip: 0,
        amount_in,
        amount_out: 0,
        counterparty: [0; 20],
        chain_id: 1,
        pool: POOL,
        payee: PAYEE,
    };
    let shapes: Vec<(&str, u64, u64)> = vec![
        ("transfer, small values", 500, 300),
        ("transfer, the same again", 500, 300),
        ("transfer, large values", 1 << 60, (1 << 60) - 7),
        ("transfer, one unit", 1, 1),
    ];
    for (name, tv, ev) in shapes {
        let a = Held { v: tv, rho: [5, 1, 2, 3], pos: 5 };
        let b = Held { v: ev, rho: [9, 1, 2, 3], pos: 10 };
        let mut tree = Tree::default();
        tree.insert(&[word(1), word(2), word(3)]);
        tree.insert(&[word(4), hashes::commit(&pk, a.v, &TOKEN, &a.rho), word(5)]);
        tree.insert(&[word(6), word(7), hashes::commit(&pk, b.v, &[0; 20], &b.rho)]);
        let plan = base([Some(a), Some(b)], tv / 2, [tv - tv / 2, ev], 0);
        report(name, &plan, &tree);
    }
    for (name, v) in [("deposit, two dummy inputs", 1_000u64), ("deposit, large", 1 << 60)] {
        report(name, &base([None, None], v, [0, 0], v), &Tree::default());
    }
}

fn report(name: &str, plan: &Plan<'_>, tree: &Tree) {
    match build(plan, tree) {
        Ok((raw, w)) => {
            let proof = prove(&w).expect("proves");
            println!("{name}: record {} bytes, proof {} bytes", raw.len(), proof.len());
        }
        Err(e) => println!("{name}: not built ({e:?})"),
    }
}
