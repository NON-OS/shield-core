// NONOS Operating System (AGPL-3.0-or-later)
//! The transfer AIR's row rules and periodic columns as a Vyper module, for
//! the on-chain verifier: every rule a short program for a stack machine,
//! every row set its points g^r, every periodic column its nonzero values in
//! barycentric form.
//!
//!     emit_vyper_transfer > evm/vyper/transfer_rules.vy
//!
//! Rules are built with stand-ins for the 80 words and the token flag, so a
//! constant that comes from a word, or the flag, stays a reference the
//! verifier fills from the statement. Ops are 16 bits, sixteen to a word:
//! the high four bits the op, the low twelve its operand.
//!
//! | op | operand | effect |
//! |---|---|---|
//! | 0 | i | push cur[i] |
//! | 1 | i | push next[i] |
//! | 2 | k | push CONSTS[k] |
//! | 3 | w | push the statement's word w |
//! | 4 | | push the token flag (1 if any asset limb is nonzero, else 0) |
//! | 5, 6, 7 | | add, subtract, multiply the top two |
//! | 8 | s | pop a rule's value, over row set s |

use air8::shield::expr::E;
use air8::shield::layout::public::WORDS;
use air8::shield::{rules, stand_in as sentinel, FLAG_STAND_IN as ID};
use stark8::air::Air;
use stark8::fp::Fp;

mod tables;
use tables::{array, barycentric, decimal, pack, pack_terms};

fn emit(e: &E, ops: &mut Vec<u16>, consts: &mut Vec<u64>) {
    let op = |o: u16, x: usize| (o << 12) | x as u16;
    match e {
        E::Cur(i) => ops.push(op(0, *i)),
        E::Next(i) => ops.push(op(1, *i)),
        E::C(v) => {
            if *v == ID {
                ops.push(op(4, 0));
            } else if let Some(w) = (0..WORDS).find(|&i| sentinel(i) == *v) {
                ops.push(op(3, w));
            } else {
                let k = consts.iter().position(|c| c == v).unwrap_or_else(|| {
                    consts.push(*v);
                    consts.len() - 1
                });
                ops.push(op(2, k));
            }
        }
        E::Add(a, b) | E::Sub(a, b) | E::Mul(a, b) => {
            emit(a, ops, consts);
            emit(b, ops, consts);
            ops.push(op(
                match e {
                    E::Add(..) => 5,
                    E::Sub(..) => 6,
                    _ => 7,
                },
                0,
            ));
        }
    }
}

fn main() {
    let mut words: Vec<u64> = (0..WORDS).map(sentinel).collect();
    words.push(ID);
    let r = rules(&words);
    let (sets, which) = r.sets();
    let (mut ops, mut consts) = (Vec::new(), Vec::new());
    for ((e, _), &s) in r.rules.iter().zip(&which) {
        emit(e, &mut ops, &mut consts);
        ops.push((8 << 12) | s as u16);
    }
    assert!(consts.iter().all(|&c| c < stark8::fp::P && c != ID));
    // Op i of a word sits at bits 16 i: the high half holds ops 8 to 15.
    let half = |c: &[u16]| {
        c.iter()
            .enumerate()
            .fold(0u128, |a, (i, &o)| a | (o as u128) << (16 * i))
    };
    let packed: Vec<String> = ops
        .chunks(16)
        .map(|c| {
            let (lo, hi) = c.split_at(c.len().min(8));
            decimal(half(hi), half(lo))
        })
        .collect();
    let g = Fp::root_of_unity(air8::shield::layout::LOG_ROWS);
    let (mut pts, mut starts) = (Vec::new(), vec!["0".to_string()]);
    for s in &sets {
        pts.extend(s.iter().map(|&row| g.pow(row as u64).value().to_string()));
        starts.push(pts.len().to_string());
    }
    let air = air8::shield::air::TransferAir::new(&[0u64; WORDS]).expect("words");
    let (slots, terms) = barycentric(&air.periodic());
    let consts_s: Vec<String> = consts.iter().map(u64::to_string).collect();
    println!("# pragma version 0.4.3\n# SPDX-License-Identifier: AGPL-3.0-or-later\n# NONOS Operating System");
    println!("\"\"\"\n@title The transfer AIR's row rules and periodic columns (generated)\n@notice Written by air8's emit_vyper_transfer from the rules themselves; a test\n        holds this file to it. Ops are 16 bits, sixteen a word, low first.\n\"\"\"\n");
    println!(
        "OPS: constant(uint256) = {}\nRULES: constant(uint256) = {}\nSETS: constant(uint256) = {}\nPER_SLOTS_N: constant(uint256) = {}\nPER_TERMS_N: constant(uint256) = {}",
        ops.len(),
        which.len(),
        sets.len(),
        slots.len(),
        terms.len()
    );
    println!("{}", array("PROG", "uint256", &packed));
    println!(
        "PROG_WORDS: constant(uint256) = {}\nCONSTS_WORDS: constant(uint256) = {}\nPOINTS_WORDS: constant(uint256) = {}\nPER_TERMS_WORDS: constant(uint256) = {}\n",
        packed.len(),
        pack(&consts_s).len(),
        pack(&pts).len(),
        terms.len().div_ceil(3)
    );
    println!("# Index a copy of a table, not the table: Vyper rebuilds a constant array\n# in memory at every dynamic index.");
    println!("# CONSTS and SET_POINTS hold four field elements a word, low first.");
    println!("{}", array("CONSTS", "uint256", &pack(&consts_s)));
    println!("{}", array("SET_START", "uint256", &starts));
    println!("{}", array("SET_POINTS", "uint256", &pack(&pts)));
    println!("# Periodic columns: column c of period m at z is (z^n - 1) times the sum, over\n# its nonzero values v_i, of c_i / (z^(n/m) - w_m^i), c_i = v_i w_m^i / m.\n# PER_SLOTS: w_m^i, plus 2^64 when m = 64 (the point is then z^64, else z^128).\n# PER_TERMS: three terms a word at bits 0, 80, 160: c_i, slot << 64, column << 72.");
    println!("{}", array("PER_SLOTS", "uint256", &slots));
    print!("{}", array("PER_TERMS", "uint256", &pack_terms(&terms)));
}
