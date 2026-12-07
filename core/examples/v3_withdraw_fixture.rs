// An example writes files and panics on a bad argument, so those lints are off here only.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

//! Writes one complete v3 withdrawal for the pool's ERC-4337 test (NON-OS/L1-Shield,
//! `vyper/test/test_shield_erc7562_trace.py`): an ETH withdrawal to a fresh address, proved
//! with the EntryPoint v0.7 as payee, its relay covering an operation of 5,000,000
//! verification gas, 100,000 call gas and 1,200,000 pre-verification gas at 10 gwei. The
//! sender holds two ETH notes in a three-transfer tree; the pool is at a fixed address on
//! chain 1 and its ring is set to the tree's root at count 3.
//!
//!     cargo run --release --example v3_withdraw_fixture -- <out-dir>

use nox_shield_core::v3::transfer::{build, prove, Held, Plan};
use nox_shield_core::v3::tree::Tree;
use nox_shield_core::v3::{hashes, record::Record};
use x_wing::{DecapsulationKey, Decapsulator};

const POOL: [u8; 20] = [0x5e, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0xde];
const ENTRY_POINT: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x71, 0x72, 0x7d, 0xe2, 0x2e, 0x5e, 0x9d, 0x8b, 0xaf, 0x0e, 0xda, 0xc6,
    0xf3, 0x7d, 0xa0, 0x32,
];
const TO: [u8; 20] = [0xbe; 20];
const ETH: [u8; 20] = [0; 20];
/// (5,000,000 + 100,000 + 1,200,000) gas at 10 gwei, in units of 10^9 wei.
const RELAY: u64 = 63_000_000;

fn word(x: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[31] = x;
    w
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let out = std::env::args().nth(1).expect("usage: v3_withdraw_fixture <out-dir>");
    let sk = [12, 23, 34, 45];
    let (_, pk) = hashes::keys(&sk);
    let a = Held { v: 1_000_000_000, rho: [5, 1, 2, 3], pos: 5 };
    let b = Held { v: 100_000_000, rho: [9, 1, 2, 3], pos: 10 };
    let mut tree = Tree::default();
    tree.insert(&[word(1), word(2), word(3)]);
    tree.insert(&[word(4), hashes::commit(&pk, a.v, &ETH, &a.rho), word(5)]);
    tree.insert(&[word(6), word(7), hashes::commit(&pk, b.v, &ETH, &b.rho)]);
    let dk = DecapsulationKey::from([0x22u8; 32]);
    let ek = dk.encapsulation_key().clone();
    let (_, to_pk) = hashes::keys(&[8, 8, 8, 8]);
    let plan = Plan {
        sk,
        asset: ETH,
        inputs: [Some(a), Some(b)],
        pay: 0,
        to_pk,
        to_ek: &ek,
        change: [500_000_000, 100_000_000 - RELAY],
        relay: RELAY,
        tip: 0,
        amount_in: 0,
        amount_out: 500_000_000,
        counterparty: TO,
        chain_id: 1,
        pool: POOL,
        payee: ENTRY_POINT,
    };
    let (raw, w) = build(&plan, &tree).expect("builds");
    let proof = prove(&w).expect("proves");
    let rec = Record::decode(&raw).expect("decodes");
    std::fs::create_dir_all(&out).expect("out dir");
    std::fs::write(format!("{out}/proof.bin"), &proof).expect("proof");
    let json = format!(
        "{{\n \"chain_id\": 1,\n \"pool\": \"{}\",\n \"payee\": \"{}\",\n \"to\": \"{}\",\n \"count\": 3,\n \"root\": \"{}\",\n \"record\": \"{}\",\n \"nf\": [\"{}\", \"{}\"],\n \"relay\": {RELAY},\n \"amount_out\": 500000000,\n \"proof_bytes\": {}\n}}\n",
        hex(&POOL), hex(&ENTRY_POINT), hex(&TO), hex(&tree.root()), hex(&raw),
        hex(&rec.nf[0]), hex(&rec.nf[1]), proof.len()
    );
    std::fs::write(format!("{out}/withdraw.json"), json).expect("json");
    println!("{} record bytes, {} proof bytes", raw.len(), proof.len());
}
