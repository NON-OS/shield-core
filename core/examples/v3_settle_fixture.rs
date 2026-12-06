// An example writes files and panics on a bad argument, so those lints are off here only.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

//! Writes one complete v3 settlement for the pool's end-to-end test (NON-OS/L1-Shield,
//! `test/vyper/test_shield_verifier.py`): a token transfer from a sender holding two notes
//! in a three-transfer tree, its 1,506-byte record and its format 8 proof, for a pool at a
//! fixed address on chain 1. The pool's ring is set to the tree's root at count 3.
//!
//!     cargo run --release --example v3_settle_fixture -- <out-dir>

use nox_shield_core::v3::transfer::{build, prove, Held, Plan};
use nox_shield_core::v3::tree::Tree;
use nox_shield_core::v3::{hashes, record::Record};
use x_wing::{DecapsulationKey, Decapsulator};

const POOL: [u8; 20] = [0x5e, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0xde];
const TOKEN: [u8; 20] = [0x4e; 20];
const PAYEE: [u8; 20] = [0x70; 20];

fn word(x: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[31] = x;
    w
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let out = std::env::args().nth(1).expect("usage: v3_settle_fixture <out-dir>");
    let sk = [11, 22, 33, 44];
    let (_, pk) = hashes::keys(&sk);
    let a = Held { v: 500, rho: [5, 1, 2, 3], pos: 5 };
    let b = Held { v: 300, rho: [9, 1, 2, 3], pos: 10 };
    let mut tree = Tree::default();
    tree.insert(&[word(1), word(2), word(3)]);
    tree.insert(&[word(4), hashes::commit(&pk, a.v, &TOKEN, &a.rho), word(5)]);
    tree.insert(&[word(6), word(7), hashes::commit(&pk, b.v, &[0; 20], &b.rho)]);
    let dk = DecapsulationKey::from([0x21u8; 32]);
    let ek = dk.encapsulation_key().clone();
    let (_, to_pk) = hashes::keys(&[7, 7, 7, 7]);
    let plan = Plan {
        sk,
        asset: TOKEN,
        inputs: [Some(a), Some(b)],
        pay: 200,
        to_pk,
        to_ek: &ek,
        change: [300, 285],
        relay: 10,
        tip: 5,
        amount_in: 0,
        amount_out: 0,
        counterparty: [0; 20],
        chain_id: 1,
        pool: POOL,
        payee: PAYEE,
    };
    let (raw, w) = build(&plan, &tree).expect("builds");
    let proof = prove(&w).expect("proves");
    let rec = Record::decode(&raw).expect("decodes");
    std::fs::create_dir_all(&out).expect("out dir");
    std::fs::write(format!("{out}/proof.bin"), &proof).expect("proof");
    let words: Vec<String> = w.words().iter().map(|x| format!("\"{x}\"")).collect();
    let json = format!(
        "{{\n \"chain_id\": 1,\n \"pool\": \"{}\",\n \"token\": \"{}\",\n \"payee\": \"{}\",\n \"count\": 3,\n \"root\": \"{}\",\n \"record\": \"{}\",\n \"nf\": [\"{}\", \"{}\"],\n \"proof_bytes\": {},\n \"words\": [{}]\n}}\n",
        hex(&POOL), hex(&TOKEN), hex(&PAYEE), hex(&tree.root()), hex(&raw),
        hex(&rec.nf[0]), hex(&rec.nf[1]), proof.len(), words.join(", ")
    );
    std::fs::write(format!("{out}/settle.json"), json).expect("json");
    println!("{} record bytes, {} proof bytes", raw.len(), proof.len());
}
