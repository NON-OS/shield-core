// An example writes files, does plain arithmetic on its own constants and panics on a bad
// argument, so those lints are off here only.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

//! Writes one complete v4 settlement for the pool's end-to-end tests (NON-OS/L1-Shield,
//! `vyper/test`): an ETH transfer spending two notes at positions 5 and 9 of a tree of two
//! subtrees and inserting its three outputs as subtree 2, for a pool at a fixed address on
//! chain 1. It writes the 80 public words, the ciphertext block the record carries, the
//! payments the pool must queue first (owner tag and value) and the proof at the T1 set.
//! The pool's ring is set to the tree's root at count 2.
//!
//! `settle`: two queued payments inserted, a relay fee of 10 units and a tip of 5.
//! `withdraw`: an ERC-4337 withdrawal of 37,000,000 units to 0xbebe..be, with the
//! EntryPoint v0.7 as payee and a relay of 63,000,000 units, which covers an operation of
//! 5,000,000 validation gas, 100,000 call gas and 2,500,000 pre-verification gas at 8 gwei.
//!
//!     cargo run --release --example v4_settle_fixture -- <settle|withdraw> <out-dir>

use air8::shield::air::TransferAir;
use air8::shield::fixture::place;
use air8::shield::hash::{cm, Digest, ETH};
use air8::shield::trace::trace;
use air8::shield::witness::{Input, Output, Witness};
use stark8::hash::Keccak25;
use stark8::keccak::keccak256;
use stark8::stark::{prove_with, verify_with, Params};
use stark8::wire::{decode_compact, encode_compact};
use stark8::Fp;

const T1: Params = Params {
    log_blowup: 6,
    queries: 27,
    query_grind: 20,
    commit_grind: 20,
    deep_grind: 20,
    final_log: 6,
    log_arity: 1,
};
const CHAIN: u64 = 1;
const POOL: [u8; 20] = [0x5e, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0xd4];
const PAYEE: [u8; 20] = [0x70; 20];
const WITHDRAW_POOL: [u8; 20] =
    [0x5e, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0xde];
const ENTRY_POINT: [u8; 20] = [
    0, 0, 0, 0, 0x71, 0x72, 0x7d, 0xe2, 0x2e, 0x5e, 0x9d, 0x8b, 0xaf, 0x0e, 0xda, 0xc6, 0xf3, 0x7d,
    0xa0, 0x32,
];
const TO: [u8; 20] = [0xbe; 20];
const NOTES: usize = 1234;

fn d(a: [u64; 4]) -> Digest {
    a.map(Fp::new)
}

/// An address as five 32-bit words, low first, at word offset `at`.
fn address(at: usize, a: &[u8; 20]) -> Vec<(usize, u64)> {
    (0..5)
        .map(|i| {
            let b = &a[20 - 4 * (i + 1)..20 - 4 * i];
            (at + i, u64::from(u32::from_be_bytes(b.try_into().unwrap())))
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let usage = "usage: v4_settle_fixture <settle|withdraw> <out-dir>";
    let withdraw = match std::env::args().nth(1).expect(usage).as_str() {
        "settle" => false,
        "withdraw" => true,
        _ => panic!("{usage}"),
    };
    let out = std::env::args().nth(2).expect(usage);
    let (pool, payee) = if withdraw { (WITHDRAW_POOL, ENTRY_POINT) } else { (POOL, PAYEE) };
    let mut notes = Vec::with_capacity(NOTES);
    let mut h = keccak256(b"v4 settle fixture notes");
    while notes.len() < NOTES {
        notes.extend_from_slice(&h);
        h = keccak256(&h);
    }
    notes.truncate(NOTES);
    let c = keccak256(&notes);
    let paid: Vec<(Digest, u64)> = if withdraw {
        Vec::new()
    } else {
        vec![(d([101, 102, 103, 104]), 7), (d([201, 202, 203, 204]), 9)]
    };
    let mut queue = [d([0; 4]); 4];
    for (q, (t, v)) in queue.iter_mut().zip(&paid) {
        *q = cm(t, *v, &ETH);
    }
    let mut bound = vec![(0, CHAIN)];
    bound.extend(address(1, &pool));
    bound.extend(address(6, &payee));
    if withdraw {
        bound.extend(address(51, &TO));
    }
    bound.extend((0..8).map(|i| {
        let b = &c[32 - 4 * (i + 1)..32 - 4 * i];
        (56 + i, u64::from(u32::from_be_bytes(b.try_into().unwrap())))
    }));
    let out_t = |s: u64, v| Output { t: d([s, s + 1, s + 2, s + 3]), v };
    let mut w = Witness {
        sk: d([1, 2, 3, 4]),
        asset: ETH,
        inputs: [
            (5u64, if withdraw { 100_000_000 } else { 500u64 }),
            (9, if withdraw { 1_000 } else { 300 }),
        ]
        .map(|(pos, v)| Input {
            dummy: false,
            v,
            r: d([pos, 1, 2, 3]),
            pos,
            siblings: Vec::new(),
            seed: d([0; 4]),
        }),
        outputs: if withdraw {
            [out_t(20, 200), out_t(40, 300), out_t(60, 500)]
        } else {
            [out_t(20, 200), out_t(40, 300), out_t(60, 285)]
        },
        n: 2,
        insert_siblings: Vec::new(),
        queue,
        bound,
        fee: if withdraw { 63_000_000 } else { 10 },
        tip: if withdraw { 0 } else { 5 },
        amount_in: 0,
        amount_out: if withdraw { 37_000_000 } else { 0 },
    };
    let leaves = [(w.inputs[0].pos, w.cm_in(0)), (w.inputs[1].pos, w.cm_in(1))];
    place(&mut w, &leaves, &[]);
    let words = w.words();
    let air = TransferAir::new(&words).expect("words");
    let proof =
        prove_with::<Keccak25, _>(&air, &trace(&w), &T1, b"v4 settle fixture").expect("proves");
    let bytes = encode_compact::<Keccak25, _>(&air, &T1, &proof).expect("binary trees");
    let back = decode_compact::<Keccak25, _>(&bytes, &air, &T1).expect("decodes");
    assert_eq!(verify_with::<Keccak25, _>(&air, &back, &T1), Ok(()));
    let ws: Vec<String> = words.iter().map(u64::to_string).collect();
    let pays: Vec<String> = paid
        .iter()
        .map(|(t, v)| {
            let t: Vec<String> = t.iter().map(|x| x.value().to_string()).collect();
            format!("{{\"t\": [{}], \"units\": {v}}}", t.join(", "))
        })
        .collect();
    let json = format!(
        "{{\n  \"chain_id\": {CHAIN},\n  \"pool\": \"{}\",\n  \"payee\": \"{}\",\n  \"count\": {},\n  \
         \"root_index\": {},\n  \"pays\": [{}],\n  \"notes\": \"{}\",\n  \"words\": [{}]\n}}\n",
        hex(&pool),
        hex(&payee),
        w.n,
        w.n,
        pays.join(", "),
        hex(&notes),
        ws.join(", ")
    );
    std::fs::create_dir_all(&out).expect("out dir");
    std::fs::write(format!("{out}/settle.json"), json).expect("settle.json");
    std::fs::write(format!("{out}/proof.bin"), &bytes).expect("proof.bin");
    println!("{} bytes, keccak256 {}", bytes.len(), hex(&keccak256(&bytes)));
}
